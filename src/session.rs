use std::collections::{HashMap, VecDeque};
use std::ffi::{OsStr, OsString};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, WaitTimeoutResult};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use deno_task_shell::parser::{self, CommandInner, PipelineInner, Sequence, Word, WordPart};
use grep_matcher::Matcher;
use grep_regex::{RegexMatcher, RegexMatcherBuilder};

use crate::output;
use crate::runner_win::{self, ChildHooks, ChildMode, ManagedChild, OwnedHandle, PipeSink};
use crate::shell::{self, BatchJob};
use crate::workspace_cache;

const MAX_SESSION_BUF_BYTES: usize = 1024 * 1024;
const EOF_DRAIN_GRACE_MS: u64 = 100;
const MAX_SESSIONS: usize = 32;
const REGEX_SCAN_OVERLAP_BYTES: usize = 2048;

fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn wait_timeout_unpoisoned<'a, T>(
    cvar: &Condvar,
    guard: MutexGuard<'a, T>,
    dur: Duration,
) -> (MutexGuard<'a, T>, WaitTimeoutResult) {
    cvar.wait_timeout(guard, dur)
        .unwrap_or_else(|e| e.into_inner())
}

enum WaitForSpec {
    Port(u16),
    Regex(RegexMatcher),
}

enum SessionLaunch {
    Direct(PathBuf, Vec<OsString>, HashMap<OsString, OsString>),
    CmdRaw(String),
}

#[derive(Default)]
struct SessionOutputState {
    buf: VecDeque<u8>,
    base_offset: u64,
    exited: bool,
    exit_code: Option<i32>,
    stdout_eof: bool,
    stderr_eof: bool,
    generation: u64,
}

impl SessionOutputState {
    fn is_fully_finished(&self) -> bool {
        self.exited && self.stdout_eof && self.stderr_eof
    }

    fn end_offset(&self) -> u64 {
        self.base_offset.saturating_add(self.buf.len() as u64)
    }

    fn trim_front_utf8_continuations(&mut self) -> usize {
        let mut popped = 0usize;
        while popped < 3 {
            match self.buf.front() {
                Some(&b) if (b & 0b1100_0000) == 0b1000_0000 => {
                    self.buf.pop_front();
                    popped += 1;
                }
                _ => break,
            }
        }
        popped
    }

    fn push_bytes(&mut self, data: &[u8]) {
        self.push_bytes_with_cap(data, MAX_SESSION_BUF_BYTES);
    }

    fn push_bytes_with_cap(&mut self, data: &[u8], cap: usize) {
        if data.is_empty() || cap == 0 {
            return;
        }
        self.generation = self.generation.wrapping_add(1);
        if data.len() >= cap {
            let drop_old = self.buf.len();
            let skip_new = data.len() - cap;
            self.buf.clear();
            self.buf.extend(&data[skip_new..]);
            let extra = self.trim_front_utf8_continuations();
            self.base_offset = self
                .base_offset
                .saturating_add((drop_old + skip_new + extra) as u64);
            return;
        }
        let total = self.buf.len() + data.len();
        if total > cap {
            let drop_n = total - cap;
            self.buf.drain(..drop_n);
            self.buf.extend(data);
            let extra = self.trim_front_utf8_continuations();
            self.base_offset = self.base_offset.saturating_add((drop_n + extra) as u64);
        } else {
            self.buf.extend(data);
        }
    }

    /// Extracts raw bytes for an incremental window starting up to `REGEX_SCAN_OVERLAP_BYTES`
    /// before `cursor`, aligned to a UTF-8 char boundary and (when a newline exists in the
    /// overlap) to line start.
    /// Returns `(raw_bytes, window_start_offset, prev_byte_or_nl, end_offset, generation)`.
    fn snapshot_window_raw_from(&self, cursor: u64) -> (Vec<u8>, u64, u8, u64, u64) {
        let end = self.end_offset();
        if self.buf.is_empty() || cursor >= end {
            return (Vec::new(), end, b'\n', end, self.generation);
        }
        let raw_from = cursor
            .saturating_sub(REGEX_SCAN_OVERLAP_BYTES as u64)
            .max(self.base_offset);
        let mut start_idx = (raw_from - self.base_offset) as usize;
        let cursor_idx = (cursor.max(self.base_offset) - self.base_offset)
            .min(self.buf.len() as u64) as usize;

        // Skip up to 3 leading UTF-8 continuation bytes so we start on a char boundary.
        let mut skipped = 0usize;
        while start_idx < self.buf.len() && skipped < 3 {
            if (self.buf[start_idx] & 0b1100_0000) == 0b1000_0000 {
                start_idx += 1;
                skipped += 1;
            } else {
                break;
            }
        }

        // Align to a newline inside [start_idx .. cursor_idx] so multi-line `^` anchors stay exact
        // and no ANSI CSI sequence is split across the window start.
        if start_idx > 0 && self.buf[start_idx - 1] != b'\n' {
            if let Some(rel_nl) = (start_idx..cursor_idx).position(|idx| self.buf[idx] == b'\n') {
                start_idx += rel_nl + 1;
            }
        }

        let at_line_start = start_idx == 0 || self.buf[start_idx - 1] == b'\n';
        let prev_byte = if !at_line_start {
            let b = self.buf[start_idx - 1];
            if b.is_ascii() && b != 0x1b { b } else { b'x' }
        } else {
            b'\n'
        };

        let mut bytes = Vec::with_capacity(self.buf.len() - start_idx);
        let (a, b) = self.buf.as_slices();
        if start_idx < a.len() {
            bytes.extend_from_slice(&a[start_idx..]);
            bytes.extend_from_slice(b);
        } else {
            bytes.extend_from_slice(&b[start_idx - a.len()..]);
        }
        let window_start_offset = self.base_offset.saturating_add(start_idx as u64);
        (bytes, window_start_offset, prev_byte, end, self.generation)
    }

    /// Extracts an incremental window starting up to `REGEX_SCAN_OVERLAP_BYTES` before `cursor`,
    /// aligned to a UTF-8 char boundary and (when a newline exists in the overlap) to line start.
    /// Returns `(text, prev_byte_or_nl, end_offset, generation)`.
    #[cfg(test)]
    fn snapshot_window_from(&self, cursor: u64) -> (String, u8, u64, u64) {
        let (bytes, _, prev_byte, end, gen) = self.snapshot_window_raw_from(cursor);
        if bytes.is_empty() {
            return (String::new(), prev_byte, end, gen);
        }
        let pref = crate::encoding::fallback_preference_from_env_map(None);
        (
            crate::encoding::decode_vec_smart(bytes, pref, true).text,
            prev_byte,
            end,
            gen,
        )
    }

    #[cfg(test)]
    fn snapshot_string(&self) -> String {
        if self.buf.is_empty() {
            return String::new();
        }
        let mut bytes = Vec::with_capacity(self.buf.len());
        let (a, b) = self.buf.as_slices();
        bytes.extend_from_slice(a);
        bytes.extend_from_slice(b);
        let pref = crate::encoding::fallback_preference_from_env_map(None);
        crate::encoding::decode_vec_smart(bytes, pref, true).text
    }

    fn drain_string(&mut self) -> String {
        if self.buf.is_empty() {
            return String::new();
        }
        let len = self.buf.len();
        let bytes: Vec<u8> = self.buf.drain(..).collect();
        self.base_offset = self.base_offset.saturating_add(len as u64);
        let pref = crate::encoding::fallback_preference_from_env_map(None);
        crate::encoding::decode_vec_smart(bytes, pref, true).text
    }
}

struct Session {
    pid: u32,
    job: Arc<OwnedHandle>,
    stdin_write: Arc<Mutex<Option<OwnedHandle>>>,
    shared: Arc<(Mutex<SessionOutputState>, Condvar)>,
    abort_flag: Arc<AtomicBool>,
    shutdown_event: Arc<OwnedHandle>,
    pump_thread: Option<JoinHandle<()>>,
}

type SessionSnapshotRow = (String, u32, Arc<(Mutex<SessionOutputState>, Condvar)>);

/// Manages long-running background sessions separately from one-shot `run` / `run_batch`.
pub struct SessionManager {
    sessions: Mutex<HashMap<String, Session>>,
    next_id: AtomicU64,
    max_sessions: usize,
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}

fn shutdown_session(mut sess: Session) {
    // Terminate job BEFORE taking stdin_write so any blocked WriteFile unblocks with ERROR_BROKEN_PIPE.
    runner_win::terminate_job(&sess.job, 1);
    sess.abort_flag.store(true, Ordering::Release);
    runner_win::signal_event(&sess.shutdown_event);
    drop(lock_unpoisoned(&sess.stdin_write).take());
    if let Some(handle) = sess.pump_thread.take() {
        let _ = handle.join();
    }
    drop(sess.job);
}

fn is_loopback_port_listening(port: u16, probe_timeout: Duration) -> bool {
    let addr_v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let addr_v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&addr_v4, probe_timeout).is_ok()
        || TcpStream::connect_timeout(&addr_v6, probe_timeout).is_ok()
}

impl SessionManager {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            max_sessions: MAX_SESSIONS,
        }
    }

    #[cfg(test)]
    fn with_max_sessions(max_sessions: usize) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            max_sessions: max_sessions.max(1),
        }
    }

    fn reap_exited_locked(guard: &mut HashMap<String, Session>) -> Vec<Session> {
        let exited_ids: Vec<String> = guard
            .iter()
            .filter_map(|(id, sess)| {
                let (lock, _) = &*sess.shared;
                let st = lock_unpoisoned(lock);
                if st.exited {
                    Some(id.clone())
                } else {
                    None
                }
            })
            .collect();
        let mut reaped = Vec::with_capacity(exited_ids.len());
        for id in exited_ids {
            if let Some(sess) = guard.remove(&id) {
                reaped.push(sess);
            }
        }
        reaped
    }

    fn ensure_capacity_before_spawn(&self) -> Result<(), String> {
        let reaped = {
            let mut guard = lock_unpoisoned(&self.sessions);
            if guard.len() < self.max_sessions {
                return Ok(());
            }
            let reaped = Self::reap_exited_locked(&mut guard);
            if guard.len() >= self.max_sessions {
                drop(guard);
                for sess in reaped {
                    shutdown_session(sess);
                }
                return Err(format!(
                    "maximum active sessions ({}) reached; kill or wait for an existing session first",
                    self.max_sessions
                ));
            }
            reaped
        };
        for sess in reaped {
            shutdown_session(sess);
        }
        Ok(())
    }

    pub fn list(&self) -> Result<String, String> {
        let t0 = Instant::now();
        let snap: Vec<SessionSnapshotRow> = {
            let guard = lock_unpoisoned(&self.sessions);
            guard
                .iter()
                .map(|(id, s)| (id.clone(), s.pid, s.shared.clone()))
                .collect()
        };
        let mut rows: Vec<(u64, String, u32, bool, Option<i32>, usize)> =
            Vec::with_capacity(snap.len());
        for (id, pid, shared) in snap {
            let num = id.strip_prefix('s').and_then(|n| n.parse::<u64>().ok()).unwrap_or(u64::MAX);
            let (lock, _) = &*shared;
            let st = lock_unpoisoned(lock);
            rows.push((num, id, pid, st.exited, st.exit_code, st.buf.len()));
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let ms = t0.elapsed().as_millis();
        if rows.is_empty() {
            return Ok(format!("no active sessions\n[{ms}ms · 0 sessions]"));
        }
        let mut out = String::new();
        for (_, id, pid, exited, exit_code, buf_len) in &rows {
            let status = if *exited {
                format!("exited {}", exit_code.unwrap_or(1))
            } else {
                "running".to_string()
            };
            out.push_str(&format!("{id} · pid {pid} · {status} · buffered {buf_len}B\n"));
        }
        let plural = if rows.len() == 1 { "" } else { "s" };
        out.push_str(&format!("[{ms}ms · {} session{plural}]", rows.len()));
        Ok(out)
    }

    #[cfg(test)]
    pub fn start_with_root_opts(
        &self,
        cmd: &str,
        cwd: Option<&str>,
        root: Option<&Path>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
    ) -> Result<String, String> {
        self.start_with_root_opts_cancel(cmd, cwd, root, wait_for, timeout_ms, None)
    }

    #[cfg(test)]
    pub fn start_with_root_opts_cancel(
        &self,
        cmd: &str,
        cwd: Option<&str>,
        root: Option<&Path>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
    ) -> Result<String, String> {
        self.start_with_root_opts_cancel_cap(cmd, cwd, root, wait_for, timeout_ms, cancel, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_with_root_opts_cancel_cap(
        &self,
        cmd: &str,
        cwd: Option<&str>,
        root: Option<&Path>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
        max_output_bytes: Option<usize>,
    ) -> Result<String, String> {
        if is_cancelled(cancel) {
            return Err("session request cancelled".to_string());
        }
        let t0 = Instant::now();
        let resolved_cwd = match (root, cwd) {
            (Some(r), None) => shell::canonicalize_clean(r).unwrap_or_else(|_| r.to_path_buf()),
            (Some(r), Some(raw)) if raw.trim().is_empty() => {
                shell::canonicalize_clean(r).unwrap_or_else(|_| r.to_path_buf())
            }
            (Some(r), Some(raw)) => {
                let p = shell::normalize_windows_path(raw.trim());
                let candidate = if p.is_absolute() { p } else { r.join(p) };
                shell::check_path_within_root(r, &candidate)?
            }
            (None, _) => shell::resolve_cwd(cwd).map_err(|e| e.to_string())?,
        };
        if !resolved_cwd.is_dir() {
            return Err(format!(
                "session cwd is not an existing directory: {}",
                resolved_cwd.display()
            ));
        }

        // Validate wait_for BEFORE spawning so an invalid regex or port:0 never leaks a child.
        let wait_spec = match wait_for {
            Some(pattern) => Some(parse_wait_for(pattern)?),
            None => None,
        };

        if let Some(WaitForSpec::Port(port)) = wait_spec.as_ref() {
            if is_loopback_port_listening(*port, Duration::from_millis(12)) {
                return Err(format!(
                    "port {port} already has an active listener before session start"
                ));
            }
        }

        self.ensure_capacity_before_spawn()?;

        let env = runner_win::cached_process_env();
        let launch = resolve_session_command(cmd, &resolved_cwd, &env)?;

        let mut child = match launch {
            SessionLaunch::Direct(program, args, launch_env) => {
                ManagedChild::spawn(&program, &args, &resolved_cwd, &launch_env)?
            }
            SessionLaunch::CmdRaw(raw_cmd) => {
                ManagedChild::spawn_cmd_raw(&raw_cmd, &resolved_cwd, &env)?
            }
        };
        let pid = child.pid();
        let job = child.job().clone();
        let stdin_h = child.take_stdin_write().expect("stdin_write");
        let abort_flag = Arc::new(AtomicBool::new(false));
        let shutdown_event = Arc::new(runner_win::create_manual_reset_event()?);

        let shared = Arc::new((
            Mutex::new(SessionOutputState {
                buf: VecDeque::with_capacity(4096),
                base_offset: 0,
                exited: false,
                exit_code: None,
                stdout_eof: false,
                stderr_eof: false,
                generation: 0,
            }),
            Condvar::new(),
        ));

        let shared_pump = shared.clone();
        let abort_pump = abort_flag.clone();
        let event_pump = shutdown_event.clone();
        let pump_thread = thread::spawn(move || {
            let mut stdout_sink = PipeSink::stream({
                let sh = shared_pump.clone();
                move |chunk: &[u8]| {
                    let (lock, cvar) = &*sh;
                    let mut guard = lock_unpoisoned(lock);
                    guard.push_bytes(chunk);
                    cvar.notify_all();
                }
            });
            let mut stderr_sink = PipeSink::stream({
                let sh = shared_pump.clone();
                move |chunk: &[u8]| {
                    let (lock, cvar) = &*sh;
                    let mut guard = lock_unpoisoned(lock);
                    guard.push_bytes(chunk);
                    cvar.notify_all();
                }
            });
            let mut on_exit = {
                let sh = shared_pump.clone();
                move |code: i32| {
                    let (lock, cvar) = &*sh;
                    let mut guard = lock_unpoisoned(lock);
                    guard.exited = true;
                    guard.exit_code = Some(code);
                    guard.generation = guard.generation.wrapping_add(1);
                    cvar.notify_all();
                }
            };
            let mut on_stdout_eof = {
                let sh = shared_pump.clone();
                move || {
                    let (lock, cvar) = &*sh;
                    let mut guard = lock_unpoisoned(lock);
                    guard.stdout_eof = true;
                    guard.generation = guard.generation.wrapping_add(1);
                    cvar.notify_all();
                }
            };
            let mut on_stderr_eof = {
                let sh = shared_pump.clone();
                move || {
                    let (lock, cvar) = &*sh;
                    let mut guard = lock_unpoisoned(lock);
                    guard.stderr_eof = true;
                    guard.generation = guard.generation.wrapping_add(1);
                    cvar.notify_all();
                }
            };

            let outcome = child.drive(
                ChildMode::Session,
                &mut stdout_sink,
                &mut stderr_sink,
                None,
                (&abort_pump, Some(&event_pump)),
                ChildHooks {
                    on_primary_exit: Some(&mut on_exit),
                    on_stdout_eof: Some(&mut on_stdout_eof),
                    on_stderr_eof: Some(&mut on_stderr_eof),
                },
            );
            drop(child);

            let (lock, cvar) = &*shared_pump;
            let mut guard = lock_unpoisoned(lock);
            if !guard.exited {
                guard.exited = true;
                guard.exit_code = Some(outcome.exit_code);
            }
            guard.stdout_eof = true;
            guard.stderr_eof = true;
            guard.generation = guard.generation.wrapping_add(1);
            cvar.notify_all();
        });

        let id = format!("s{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        let session = Session {
            pid,
            job,
            stdin_write: Arc::new(Mutex::new(Some(stdin_h))),
            shared: shared.clone(),
            abort_flag,
            shutdown_event,
            pump_thread: Some(pump_thread),
        };

        // Register session BEFORE `wait_for` so concurrent list/drop/capacity checks see it.
        let mut reaped_for_cap = Vec::new();
        let rejected_session: Option<Session> = {
            let mut guard = lock_unpoisoned(&self.sessions);
            if guard.len() >= self.max_sessions {
                reaped_for_cap = Self::reap_exited_locked(&mut guard);
            }
            if guard.len() >= self.max_sessions {
                Some(session)
            } else {
                guard.insert(id.clone(), session);
                None
            }
        };
        for old_sess in reaped_for_cap {
            shutdown_session(old_sess);
        }
        if let Some(rejected) = rejected_session {
            shutdown_session(rejected);
            return Err(format!(
                "maximum active sessions ({}) reached; kill or wait for an existing session first",
                self.max_sessions
            ));
        }

        let (initial_output, exited, exit_code, matched) = if let Some(spec) = wait_spec.as_ref() {
            let cap_ms = timeout_ms.unwrap_or(10_000).clamp(50, 30_000);
            wait_for_session_condition(&shared, spec, cap_ms, None, cancel)
        } else {
            let cap_ms = timeout_ms.unwrap_or(50).min(5_000);
            wait_until_output_or_exit(&shared, cap_ms, cancel)
        };
        if is_cancelled(cancel) {
            let _ = self.kill(&id);
            return Err("session request cancelled".to_string());
        }

        let ms = t0.elapsed().as_millis();
        let status = format_session_status(
            &id,
            Some(pid),
            exited,
            exit_code,
            wait_for.is_some() && !matched,
        );
        let header = format!("session {id} started (pid {pid})\n");
        let footer = format!("[{ms}ms · session {id} · {status}]");
        let clean = cap_session_body(
            initial_output,
            max_output_bytes,
            header.len() + footer.len() + 2,
        );
        let mut out = header;
        if !clean.is_empty() {
            out.push_str(&clean);
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
        out.push_str(&footer);
        Ok(out)
    }

    #[cfg(test)]
    pub fn read_opts(
        &self,
        id: &str,
        wait_ms: Option<u64>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
    ) -> Result<String, String> {
        self.read_opts_cancel(id, wait_ms, wait_for, timeout_ms, None)
    }

    #[cfg(test)]
    pub fn read_opts_cancel(
        &self,
        id: &str,
        wait_ms: Option<u64>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
    ) -> Result<String, String> {
        self.read_opts_cancel_cap(id, wait_ms, wait_for, timeout_ms, cancel, None)
    }

    pub fn read_opts_cancel_cap(
        &self,
        id: &str,
        wait_ms: Option<u64>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
        max_output_bytes: Option<usize>,
    ) -> Result<String, String> {
        let t0 = Instant::now();
        let wait_spec = match wait_for {
            Some(pattern) => Some(parse_wait_for(pattern)?),
            None => None,
        };
        let shared = {
            let guard = lock_unpoisoned(&self.sessions);
            let sess = guard
                .get(id)
                .ok_or_else(|| format!("unknown session '{id}'"))?;
            sess.shared.clone()
        };

        let (text, exited, exit_code, matched) = if let Some(spec) = wait_spec.as_ref() {
            let cap_ms = timeout_ms.or(wait_ms).unwrap_or(10_000).clamp(50, 30_000);
            wait_for_session_condition(&shared, spec, cap_ms, None, cancel)
        } else {
            let wait_cap = wait_ms.or(timeout_ms).unwrap_or(0).min(10_000);
            wait_until_output_or_exit(&shared, wait_cap, cancel)
        };
        if is_cancelled(cancel) {
            return Err("session request cancelled".to_string());
        }

        let ms = t0.elapsed().as_millis();
        let status = format_session_status(
            id,
            None,
            exited,
            exit_code,
            wait_for.is_some() && !matched,
        );
        let footer = format!("[{ms}ms · session {id} · {status}]");
        let clean = cap_session_body(text, max_output_bytes, footer.len() + 2);
        let mut out = String::new();
        if !clean.is_empty() {
            out.push_str(&clean);
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
        out.push_str(&footer);
        Ok(out)
    }

    #[cfg(test)]
    pub fn write(&self, id: &str, input: &str) -> Result<String, String> {
        self.write_opts_cancel(id, input, None, None, None, None)
    }

    #[cfg(test)]
    pub fn write_opts(
        &self,
        id: &str,
        input: &str,
        wait_ms: Option<u64>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
    ) -> Result<String, String> {
        self.write_opts_cancel(id, input, wait_ms, wait_for, timeout_ms, None)
    }

    #[cfg(test)]
    pub fn write_opts_cancel(
        &self,
        id: &str,
        input: &str,
        wait_ms: Option<u64>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
    ) -> Result<String, String> {
        self.write_opts_cancel_cap(id, input, wait_ms, wait_for, timeout_ms, cancel, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn write_opts_cancel_cap(
        &self,
        id: &str,
        input: &str,
        wait_ms: Option<u64>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
        max_output_bytes: Option<usize>,
    ) -> Result<String, String> {
        let t0 = Instant::now();
        let wait_spec = match wait_for {
            Some(pattern) => Some(parse_wait_for(pattern)?),
            None => None,
        };
        let (stdin_arc, shared) = {
            let guard = lock_unpoisoned(&self.sessions);
            let sess = guard
                .get(id)
                .ok_or_else(|| format!("unknown session '{id}'"))?;
            (sess.stdin_write.clone(), sess.shared.clone())
        };
        let start_cursor = lock_unpoisoned(&shared.0).end_offset();
        {
            let stdin_guard = lock_unpoisoned(&stdin_arc);
            let stdin_h = stdin_guard
                .as_ref()
                .ok_or_else(|| format!("session '{id}' stdin is closed"))?;
            runner_win::write_all_handle(stdin_h, input.as_bytes())?;
        }

        if wait_for.is_none() && wait_ms.is_none() && timeout_ms.is_none() {
            let ms = t0.elapsed().as_millis();
            return Ok(format!(
                "wrote {} bytes to session {id}\n[{ms}ms · session {id} · wrote {} bytes]",
                input.len(),
                input.len()
            ));
        }

        let (text, exited, exit_code, matched) = if let Some(spec) = wait_spec.as_ref() {
            let cap_ms = timeout_ms.or(wait_ms).unwrap_or(10_000).clamp(50, 30_000);
            wait_for_session_condition(&shared, spec, cap_ms, Some(start_cursor), cancel)
        } else {
            let wait_cap = wait_ms.or(timeout_ms).unwrap_or(200).min(10_000);
            wait_until_output_or_exit(&shared, wait_cap, cancel)
        };
        if is_cancelled(cancel) {
            return Err("session request cancelled".to_string());
        }

        let ms = t0.elapsed().as_millis();
        let status = format_session_status(
            id,
            None,
            exited,
            exit_code,
            wait_for.is_some() && !matched,
        );
        let footer = format!("[{ms}ms · session {id} · {status}]");
        let clean = cap_session_body(text, max_output_bytes, footer.len() + 2);
        let mut out = String::new();
        if !clean.is_empty() {
            out.push_str(&clean);
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
        out.push_str(&footer);
        Ok(out)
    }

    pub fn kill(&self, id: &str) -> Result<String, String> {
        self.kill_cap(id, None)
    }

    pub fn kill_cap(&self, id: &str, max_output_bytes: Option<usize>) -> Result<String, String> {
        let t0 = Instant::now();
        let sess = {
            let mut guard = lock_unpoisoned(&self.sessions);
            guard
                .remove(id)
                .ok_or_else(|| format!("unknown session '{id}'"))?
        };

        let pid = sess.pid;
        let shared = sess.shared.clone();
        shutdown_session(sess);

        let tail = {
            let (lock, _) = &*shared;
            let mut guard = lock_unpoisoned(lock);
            guard.drain_string()
        };
        let ms = t0.elapsed().as_millis();
        let footer = format!("session {id} (pid {pid}) killed\n[{ms}ms · session {id} killed]");
        let clean_tail = cap_session_body(tail, max_output_bytes, footer.len() + 2);

        let mut out = String::new();
        if !clean_tail.is_empty() {
            out.push_str(&clean_tail);
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
        out.push_str(&footer);
        Ok(out)
    }
}

fn cap_session_body(text: String, max_output_bytes: Option<usize>, overhead: usize) -> String {
    let max_bytes = max_output_bytes
        .unwrap_or_else(|| output::configured_max_output_bytes(output::DEFAULT_RUN_MAX_OUTPUT_BYTES));
    if max_bytes == 0 {
        return text;
    }
    let body_budget = max_bytes.saturating_sub(overhead);
    if body_budget == 0 {
        return String::new();
    }
    output::cap_mcp_output(text, body_budget)
}

fn format_session_status(
    id: &str,
    pid: Option<u32>,
    exited: bool,
    exit_code: Option<i32>,
    wait_for_timed_out: bool,
) -> String {
    match (exited, exit_code, wait_for_timed_out, pid) {
        (true, code, _, _) => format!("exited {}", code.unwrap_or(1)),
        (false, _, true, Some(p)) => format!(
            "pid {p} · wait_for timed out — session still running; call session(action=\"kill\", id=\"{id}\") to stop"
        ),
        (false, _, true, None) => format!(
            "running · wait_for timed out — session still running; call session(action=\"kill\", id=\"{id}\") to stop"
        ),
        (false, _, false, Some(p)) => format!("pid {p}"),
        (false, _, false, None) => "running".to_string(),
    }
}

fn parse_wait_for(wait_for: &str) -> Result<WaitForSpec, String> {
    if let Some(port_str) = wait_for.strip_prefix("port:") {
        let port: u16 = port_str
            .trim()
            .parse()
            .map_err(|_| format!("invalid port in wait_for '{wait_for}'"))?;
        if port == 0 {
            return Err("invalid port 0 in wait_for".to_string());
        }
        return Ok(WaitForSpec::Port(port));
    }
    let matcher = RegexMatcherBuilder::new()
        .multi_line(true)
        .crlf(true)
        .size_limit(2 * 1024 * 1024)
        .dfa_size_limit(2 * 1024 * 1024)
        .build(wait_for)
        .map_err(|e| format!("invalid wait_for regex '{wait_for}': {e}"))?;
    Ok(WaitForSpec::Regex(matcher))
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

fn drain_eof_grace<'a>(
    mut guard: std::sync::MutexGuard<'a, SessionOutputState>,
    cvar: &Condvar,
    cancel: Option<&AtomicBool>,
) -> std::sync::MutexGuard<'a, SessionOutputState> {
    if guard.exited && !(guard.stdout_eof && guard.stderr_eof) && !is_cancelled(cancel) {
        let drain_dl = Instant::now() + Duration::from_millis(EOF_DRAIN_GRACE_MS);
        while !(guard.stdout_eof && guard.stderr_eof) && !is_cancelled(cancel) {
            let now = Instant::now();
            if now >= drain_dl {
                break;
            }
            let (ng, wr) = wait_timeout_unpoisoned(cvar, guard, drain_dl.duration_since(now));
            guard = ng;
            if wr.timed_out() {
                break;
            }
        }
    }
    guard
}

fn wait_until_output_or_exit(
    shared: &Arc<(Mutex<SessionOutputState>, Condvar)>,
    wait_cap_ms: u64,
    cancel: Option<&AtomicBool>,
) -> (String, bool, Option<i32>, bool) {
    let (lock, cvar) = &**shared;
    let mut guard = lock_unpoisoned(lock);
    if wait_cap_ms > 0 {
        let deadline = Instant::now() + Duration::from_millis(wait_cap_ms);
        while guard.buf.is_empty() && !guard.is_fully_finished() && !is_cancelled(cancel) {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let step = if cancel.is_some() {
                deadline.duration_since(now).min(Duration::from_millis(25))
            } else {
                deadline.duration_since(now)
            };
            let (ng, _) = wait_timeout_unpoisoned(cvar, guard, step);
            guard = ng;
        }
    }
    let mut guard = drain_eof_grace(guard, cvar, cancel);
    (guard.drain_string(), guard.exited, guard.exit_code, true)
}

fn next_utf8_char_boundary(bytes: &[u8], pos: usize) -> usize {
    if pos >= bytes.len() {
        return bytes.len();
    }
    let mut next = pos + 1;
    while next < bytes.len() && (bytes[next] & 0b1100_0000) == 0b1000_0000 {
        next += 1;
    }
    next
}

fn decode_window_with_boundary(
    raw: Vec<u8>,
    raw_split: Option<usize>,
    pref: crate::encoding::FallbackPreference,
) -> (String, Option<usize>) {
    use crate::encoding::{self, FallbackPreference, SourceEncoding};
    let Some(split) = raw_split else {
        return (encoding::decode_vec_smart(raw, pref, true).text, None);
    };
    let split = split.min(raw.len());
    let utf8 = |text: String| {
        // A scalar completed after the write belongs to the new side.
        let mut boundary = split.min(text.len());
        while !text.is_char_boundary(boundary) {
            boundary -= 1;
        }
        (text, Some(boundary))
    };
    let explicit_utf16 =
        matches!(pref, FallbackPreference::Explicit(enc) if encoding::is_utf16_encoding(enc));
    let raw = if explicit_utf16 {
        raw
    } else {
        match String::from_utf8(raw) {
            Ok(text) => return utf8(text),
            Err(err) => {
                let invalid = err.utf8_error();
                let mut bytes = err.into_bytes();
                if invalid.error_len().is_none() {
                    // The last 1–3 bytes may already be a complete, unterminated
                    // code-page prompt. Only interpret that suffix as fallback;
                    // the next snapshot can still complete the UTF-8 scalar.
                    let end = invalid.valid_up_to();
                    let suffix = bytes.split_off(end);
                    let (mut text, mut boundary) =
                        utf8(String::from_utf8(bytes).expect("validated UTF-8 prefix"));
                    let (tail, source) =
                        encoding::decode_bytes_smart_with_encoding(&suffix, pref, true);
                    if let (SourceEncoding::Codepage(enc), 0) = (source, tail.invalid_sequences) {
                        if split > end {
                            let prefix = &suffix[..split - end];
                            boundary = Some(end + decoded_prefix_len(enc, prefix));
                        }
                        text.push_str(&tail.text);
                    }
                    return (text, boundary);
                }
                bytes
            }
        }
    };

    // Detect only on the full window. Replay the prefix with that exact encoding
    // and last=false, so a partial code unit at the write is not flushed as U+FFFD.
    let (full, source) = encoding::decode_bytes_smart_with_encoding(&raw, pref, true);
    let (enc, skip) = match source {
        SourceEncoding::Utf8 => (encoding_rs::UTF_8, 0),
        SourceEncoding::Codepage(enc) => (enc, 0),
        SourceEncoding::Utf16Le { bom } => (encoding_rs::UTF_16LE, usize::from(bom) * 2),
        SourceEncoding::Utf16Be { bom } => (encoding_rs::UTF_16BE, usize::from(bom) * 2),
    };
    let prefix = &raw[skip.min(split)..split];
    (full.text, Some(decoded_prefix_len(enc, prefix)))
}

fn decoded_prefix_len(enc: &'static encoding_rs::Encoding, prefix: &[u8]) -> usize {
    let mut decoder = enc.new_decoder_without_bom_handling();
    let capacity = decoder
        .max_utf8_buffer_length(prefix.len())
        .expect("bounded session snapshot");
    let mut decoded = String::with_capacity(capacity);
    let (_, read, _) = decoder.decode_to_string(prefix, &mut decoded, false);
    debug_assert_eq!(read, prefix.len());
    decoded.len()
}

#[cfg(test)]
fn regex_matches_with_min_pos_counted(
    matcher: &RegexMatcher,
    haystack: &[u8],
    search_from: usize,
    min_new_pos: Option<usize>,
    find_at_calls: &mut usize,
) -> bool {
    regex_matches_with_min_pos(matcher, haystack, search_from, min_new_pos, || {
        *find_at_calls += 1;
        true
    })
}

fn regex_matches_with_min_pos(
    matcher: &RegexMatcher,
    haystack: &[u8],
    search_from: usize,
    min_new_pos: Option<usize>,
    mut can_probe: impl FnMut() -> bool,
) -> bool {
    let Some(min_pos) = min_new_pos else {
        return if search_from == 0 {
            matcher.is_match(haystack).unwrap_or(false)
        } else {
            can_probe() && matcher.find_at(haystack, search_from).ok().flatten().is_some()
        };
    };
    // First probe from `search_from` (1 call) so a cross-write match whose first occurrence spans
    // >2 KiB (e.g. #96 multi-line `(?s)BEGIN.*END` across chunks) still succeeds in O(1). If an
    // earlier match lies strictly pre-write, jump retries to at most `REGEX_SCAN_OVERLAP_BYTES`
    // (2 KiB) before `min_pos` so total `find_at` calls stay strictly `<= REGEX_SCAN_OVERLAP_BYTES + 2`
    // even on 16 KiB multi-line windows (`find_at` still consults bytes before `pos` for `^`/`\b`).
    let mut window_floor = search_from.max(min_pos.saturating_sub(REGEX_SCAN_OVERLAP_BYTES));
    while window_floor > search_from
        && window_floor < haystack.len()
        && (haystack[window_floor] & 0b1100_0000) == 0b1000_0000
    {
        window_floor -= 1;
    }
    let mut pos = search_from;
    while pos <= haystack.len() && can_probe() {
        let Ok(Some(m)) = matcher.find_at(haystack, pos) else {
            return false;
        };
        let covers_new = if m.start() == m.end() {
            m.start() >= min_pos
        } else {
            m.end() > min_pos
        };
        if covers_new {
            return true;
        }
        if m.start() >= haystack.len() {
            return false;
        }
        // Advance strictly past `m.start()` by one UTF-8 scalar so overlapping matches
        // that extend into post-write output (e.g. `aba` across `aba` + `ba`) are not skipped,
        // jumping to `window_floor` once a pre-write match earlier than 2 KiB is rejected.
        let next_pos = next_utf8_char_boundary(haystack, m.start()).max(window_floor);
        if next_pos <= pos {
            return false;
        }
        pos = next_pos;
    }
    false
}

fn wait_for_session_condition(
    shared: &Arc<(Mutex<SessionOutputState>, Condvar)>,
    spec: &WaitForSpec,
    cap_ms: u64,
    start_cursor: Option<u64>,
    cancel: Option<&AtomicBool>,
) -> (String, bool, Option<i32>, bool) {
    let deadline = Instant::now() + Duration::from_millis(cap_ms);
    wait_for_session_condition_inner(shared, spec, deadline, start_cursor, cancel, None)
}

fn wait_for_session_condition_inner(
    shared: &Arc<(Mutex<SessionOutputState>, Condvar)>,
    spec: &WaitForSpec,
    deadline: Instant,
    start_cursor: Option<u64>,
    cancel: Option<&AtomicBool>,
    after_snapshot_hook: Option<&dyn Fn()>,
) -> (String, bool, Option<i32>, bool) {
    let (lock, cvar) = &**shared;

    match spec {
        WaitForSpec::Port(port) => {
            let addr_v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, *port));
            let addr_v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, *port));
            let mut connected = false;
            loop {
                if is_cancelled(cancel) {
                    break;
                }
                // Check exited state BEFORE probing loopback so a process that died on EADDRINUSE
                // cannot match a pre-existing or external listener.
                {
                    let guard = lock_unpoisoned(lock);
                    if guard.exited {
                        break;
                    }
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                let probe_timeout = rem.min(Duration::from_millis(10)).max(Duration::from_millis(1));
                let v4_ok = TcpStream::connect_timeout(&addr_v4, probe_timeout).is_ok();
                let v6_ok = if !v4_ok && !is_cancelled(cancel) {
                    let rem_v6 = deadline.saturating_duration_since(Instant::now());
                    let exited = lock_unpoisoned(lock).exited;
                    if exited || rem_v6.is_zero() {
                        false
                    } else {
                        let t6 = rem_v6.min(Duration::from_millis(10)).max(Duration::from_millis(1));
                        TcpStream::connect_timeout(&addr_v6, t6).is_ok()
                    }
                } else {
                    false
                };
                if v4_ok || v6_ok {
                    let guard = lock_unpoisoned(lock);
                    if !guard.exited {
                        connected = true;
                    }
                    break;
                }
                let now = Instant::now();
                if now >= deadline || is_cancelled(cancel) {
                    break;
                }
                let next_probe = (now + Duration::from_millis(25)).min(deadline);
                let mut guard = lock_unpoisoned(lock);
                while !guard.exited && !is_cancelled(cancel) {
                    let cur = Instant::now();
                    if cur >= next_probe {
                        break;
                    }
                    let (ng, wr) =
                        wait_timeout_unpoisoned(cvar, guard, next_probe.duration_since(cur));
                    guard = ng;
                    if wr.timed_out() {
                        break;
                    }
                }
                if guard.exited || is_cancelled(cancel) || Instant::now() >= deadline {
                    break;
                }
            }
            let mut guard = drain_eof_grace(lock_unpoisoned(lock), cvar, cancel);
            (guard.drain_string(), guard.exited, guard.exit_code, connected)
        }
        WaitForSpec::Regex(matcher) => {
            let matched;
            let mut guard = lock_unpoisoned(lock);
            let mut scan_cursor = start_cursor
                .unwrap_or(guard.base_offset)
                .max(guard.base_offset);
            let mut last_gen: Option<u64> = None;
            loop {
                if is_cancelled(cancel) {
                    matched = false;
                    break;
                }
                // Allow the initial poll, but never take a late snapshot, even
                // when every match attempt races with a new generation.
                if last_gen.is_some() && Instant::now() >= deadline {
                    matched = false;
                    break;
                }
                let current_gen = guard.generation;
                if last_gen != Some(current_gen) {
                    let (raw, window_start_offset, prev_byte, end_offset, snap_gen) =
                        guard.snapshot_window_raw_from(scan_cursor);
                    last_gen = Some(snap_gen);
                    if !raw.is_empty() {
                        drop(guard);
                        if let Some(hook) = after_snapshot_hook {
                            hook();
                        }
                        let raw_split = start_cursor.map(|fixed_start| {
                            if fixed_start <= window_start_offset {
                                0
                            } else {
                                (fixed_start - window_start_offset).min(raw.len() as u64) as usize
                            }
                        });
                        let pref = crate::encoding::fallback_preference_from_env_map(None);
                        let (decoded, decoded_split) =
                            decode_window_with_boundary(raw, raw_split, pref);
                        let (cleaned, cleaned_split) = match decoded_split {
                            Some(split) => {
                                let (c, s) = output::strip_ansi_with_offset(&decoded, split);
                                (c, Some(s))
                            }
                            None => (output::strip_ansi(&decoded), None),
                        };
                        // A stale, overlapping pattern can cost thousands of find_at
                        // calls in one snapshot. Check the budget between probes.
                        let mut first = true;
                        let can_probe = || {
                            !is_cancelled(cancel)
                                && (std::mem::take(&mut first) || Instant::now() < deadline)
                        };
                        let is_hit = if prev_byte == b'\n' {
                            regex_matches_with_min_pos(
                                matcher,
                                cleaned.as_bytes(),
                                0,
                                cleaned_split,
                                can_probe,
                            )
                        } else {
                            let mut guarded = Vec::with_capacity(cleaned.len() + 1);
                            guarded.push(prev_byte);
                            guarded.extend_from_slice(cleaned.as_bytes());
                            regex_matches_with_min_pos(
                                matcher,
                                &guarded,
                                1,
                                cleaned_split.map(|s| s + 1),
                                can_probe,
                            )
                        };
                        if is_hit {
                            matched = true;
                            guard = lock_unpoisoned(lock);
                            break;
                        }
                        scan_cursor = end_offset;
                        guard = lock_unpoisoned(lock);
                        if guard.generation != snap_gen {
                            continue;
                        }
                    } else {
                        scan_cursor = end_offset;
                    }
                }
                if guard.is_fully_finished() {
                    matched = false;
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    matched = false;
                    break;
                }
                let rem = deadline.saturating_duration_since(now);
                let wait_step = if cancel.is_some() {
                    rem.min(Duration::from_millis(25))
                } else {
                    rem
                };
                let (ng, _) = wait_timeout_unpoisoned(cvar, guard, wait_step);
                guard = ng;
            }
            (guard.drain_string(), guard.exited, guard.exit_code, matched)
        }
    }
}

impl Drop for SessionManager {
    fn drop(&mut self) {
        let drained: Vec<Session> = {
            let mut guard = lock_unpoisoned(&self.sessions);
            guard.drain().map(|(_, s)| s).collect()
        };
        for sess in drained {
            shutdown_session(sess);
        }
    }
}

fn get_env_case_insensitive(env: &HashMap<OsString, OsString>, key: &str) -> Option<String> {
    env.iter()
        .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case(key))
        .map(|(_, v)| v.to_string_lossy().into_owned())
}

fn set_env_case_insensitive(env: &mut HashMap<OsString, OsString>, key: &str, val: &str) {
    let existing: Vec<OsString> = env
        .keys()
        .filter(|k| k.to_string_lossy().eq_ignore_ascii_case(key))
        .cloned()
        .collect();
    for k in existing {
        env.remove(&k);
    }
    env.insert(OsString::from(key), OsString::from(val));
}

fn eval_session_word(word: &Word, env: &HashMap<OsString, OsString>) -> Option<String> {
    let mut s = String::new();
    for part in word.parts() {
        match part {
            WordPart::Text(t) => s.push_str(t),
            WordPart::Quoted(inner) => {
                for p in inner {
                    match p {
                        WordPart::Text(t) => s.push_str(t),
                        WordPart::Variable(name) => {
                            if let Some(val) = get_env_case_insensitive(env, name) {
                                s.push_str(&val);
                            }
                        }
                        _ => return None,
                    }
                }
            }
            WordPart::Variable(name) => {
                if let Some(val) = get_env_case_insensitive(env, name) {
                    s.push_str(&val);
                }
            }
            _ => return None,
        }
    }
    Some(s)
}

fn try_session_args(words: &[Word], env: &HashMap<OsString, OsString>) -> Option<Vec<String>> {
    let mut out = Vec::with_capacity(words.len());
    for w in words {
        out.push(eval_session_word(w, env)?);
    }
    Some(out)
}

fn is_valid_env_key(key: &str) -> bool {
    !key.is_empty()
        && !key.bytes().next().is_some_and(|b| b.is_ascii_digit())
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn resolve_session_command(
    cmd: &str,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
) -> Result<SessionLaunch, String> {
    let normalized = shell::preprocess_command(cmd);
    if let Ok(list) = parser::parse(&normalized) {
        if list.items.len() == 1 && !list.items[0].is_async {
            match &list.items[0].sequence {
                Sequence::ShellVar(_) => {
                    return Err(
                        "session command has environment assignments without an executable"
                            .to_string(),
                    );
                }
                Sequence::Pipeline(p) => {
                    if !p.negated {
                        if let PipelineInner::Command(c) = &p.inner {
                            if c.redirect.is_some() {
                                if let CommandInner::Simple(s) = &c.inner {
                                    if !s.env_vars.is_empty() {
                                        return Err(
                                            "session command combines inline `KEY=VAL` env assignments with shell redirection (not supported by cmd.exe fallback); pass env vars without redirection (stdout/stderr are already captured by session)"
                                                .to_string(),
                                        );
                                    }
                                }
                            } else {
                                if let CommandInner::Simple(s) = &c.inner {
                                    if s.args.is_empty() {
                                        if !s.env_vars.is_empty() {
                                            return Err(
                                                "session command has environment assignments without an executable"
                                                    .to_string(),
                                            );
                                        }
                                    } else {
                                        let mut eff_env = env.clone();
                                        let mut env_eval_ok = true;
                                        for ev in &s.env_vars {
                                            if let Some(val) = eval_session_word(&ev.value, &eff_env) {
                                                set_env_case_insensitive(&mut eff_env, &ev.name, &val);
                                            } else {
                                                env_eval_ok = false;
                                                break;
                                            }
                                        }
                                        if env_eval_ok {
                                            if let Some(mut parts) = try_session_args(&s.args, &eff_env) {
                                                if parts[0].eq_ignore_ascii_case("env")
                                                    && parts.len() > 1
                                                    && parts[1]
                                                        .split_once('=')
                                                        .is_some_and(|(k, _)| is_valid_env_key(k))
                                                {
                                                    let mut idx = 1usize;
                                                    while idx < parts.len() {
                                                        if let Some((k, v)) = parts[idx].split_once('=')
                                                        {
                                                            if is_valid_env_key(k) {
                                                                set_env_case_insensitive(
                                                                    &mut eff_env,
                                                                    k,
                                                                    v,
                                                                );
                                                                idx += 1;
                                                                continue;
                                                            }
                                                        }
                                                        break;
                                                    }
                                                    if idx >= parts.len() {
                                                        return Err(
                                                            "session command has environment assignments without an executable"
                                                                .to_string(),
                                                        );
                                                    }
                                                    parts.drain(..idx);
                                                }
                                                let prog = runner_win::resolve_executable(
                                                    OsStr::new(&parts[0]),
                                                    cwd,
                                                    &eff_env,
                                                )?;
                                                let args: Vec<OsString> = parts
                                                    .into_iter()
                                                    .skip(1)
                                                    .map(OsString::from)
                                                    .collect();
                                                return Ok(SessionLaunch::Direct(prog, args, eff_env));
                                            }
                                        }
                                        if !s.env_vars.is_empty() {
                                            return Err(
                                                "session command with env assignments contains unsupported shell expansion"
                                                    .to_string(),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Sequence::BooleanList(_) => {}
            }
        }
    }

    Ok(SessionLaunch::CmdRaw(cmd.to_string()))
}

struct DoctorTempFixture {
    path: PathBuf,
}

impl DoctorTempFixture {
    fn create() -> Option<Self> {
        static DOCTOR_SEQ: AtomicU64 = AtomicU64::new(1);
        let pid = std::process::id();
        let seq = DOCTOR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("fastsh_doctor_{pid}_{seq}"));
        let _ = std::fs::remove_dir_all(&dir);
        let sub = dir.join("src");
        std::fs::create_dir_all(&sub).ok()?;
        std::fs::write(
            sub.join("main.rs"),
            "fn main() {\n    println!(\"fastsh doctor probe\");\n}\n",
        )
        .ok()?;
        std::fs::write(
            sub.join("lib.rs"),
            "pub const NAME: &str = \"fastsh\";\npub fn check() -> bool { true }\n",
        )
        .ok()?;
        std::fs::write(
            dir.join("README.md"),
            "# fastsh fixture\nDisposable probe directory for fastsh doctor.\n",
        )
        .ok()?;
        Some(Self { path: dir })
    }
}

impl Drop for DoctorTempFixture {
    fn drop(&mut self) {
        workspace_cache::global().unwatch_root(&self.path);
        workspace_cache::global().invalidate_tree(&self.path);
        if let Ok(canon) = shell::canonicalize_clean(&self.path) {
            if canon != self.path {
                workspace_cache::global().unwatch_root(&canon);
                workspace_cache::global().invalidate_tree(&canon);
            }
        }
        for attempt in 0..10 {
            match std::fs::remove_dir_all(&self.path) {
                Ok(()) => break,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(_) if attempt + 1 < 10 => {
                    std::thread::sleep(Duration::from_millis(10 * (attempt + 1)));
                }
                Err(_) => break,
            }
        }
    }
}

/// Runs a ~1-second latency profiler + Windows 11 Dev Drive & tool check.
pub async fn run_doctor() -> String {
    let total_start = Instant::now();
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let exe_path = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    let mut report = String::new();
    report.push_str("fastsh doctor\n");
    report.push_str("=============\n");
    report.push_str(&format!("Binary:   {exe_path}\n"));
    report.push_str(&format!("OS / CPU: Windows · {cpus} logical threads\n"));
    report.push_str(&format!("CWD:      {}\n", cwd.display()));
    report.push_str(&format!("Web search: {}\n", crate::web::search_provider_status()));

    if let Some((root, fs_name, is_refs)) = runner_win::inspect_volume(&cwd) {
        if is_refs {
            report.push_str(&format!(
                "Storage:  {root} ({fs_name} Dev Drive — optimal for fast builds & Defender async scan)\n"
            ));
        } else {
            report.push_str(&format!(
                "Storage:  {root} ({fs_name} — tip: a Windows 11 ReFS Dev Drive or Defender folder exclusion cuts antivirus scan pauses on tiny spawns)\n"
            ));
        }
    }

    // Isolate all filesystem probes inside a tiny disposable temp fixture so `fastsh doctor`
    // never triggers repo-wide `rg` or `ls` walks on arbitrary `cwd`.
    let fixture = DoctorTempFixture::create();
    let probe_cwd: Option<String> = fixture
        .as_ref()
        .map(|f| f.path.to_string_lossy().into_owned())
        .or_else(|| Some(std::env::temp_dir().to_string_lossy().into_owned()));
    let probe_cwd_ref = probe_cwd.as_deref();

    // Warmup
    let _ = shell::run_command("echo ok", probe_cwd_ref, None).await;

    // 1. Built-in latency (5 runs)
    let mut builtin_samples = Vec::with_capacity(5);
    for _ in 0..5 {
        let t = Instant::now();
        let _ = shell::run_command("echo ok", probe_cwd_ref, None).await;
        builtin_samples.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    builtin_samples.sort_by(|a, b| a.total_cmp(b));
    let builtin_med = builtin_samples[2];

    // 2. Built-in 12x parallel burst (against tiny disposable fixture)
    let jobs: Vec<BatchJob> = (0..12)
        .map(|_| BatchJob {
            id: None,
            cmd: "ls . | wc -l".to_string(),
            cwd: probe_cwd.clone(),
            timeout_ms: None,
            after: Vec::new(),
            after_any: Vec::new(),
        })
        .collect();
    let burst_out = shell::run_batch(jobs, None).await;

    // 2b. Piped rg self-check & 6x parallel rg (cold vs warm cache on tiny disposable fixture)
    let pipe_rg = shell::run_command("echo fastsh_ok | rg fastsh_ok", probe_cwd_ref, None).await;
    let pipe_ok = pipe_rg
        .map(|o| o.exit_code == 0 && o.stdout.trim() == "fastsh_ok")
        .unwrap_or(false);
    let rg_jobs: Vec<BatchJob> = (0..6)
        .map(|_| BatchJob {
            id: None,
            cmd: "rg -c \"fastsh\" .".to_string(),
            cwd: probe_cwd.clone(),
            timeout_ms: Some(5000),
            after: Vec::new(),
            after_any: Vec::new(),
        })
        .collect();
    let rg_cold = shell::run_batch(rg_jobs.clone(), None).await;
    let rg_warm = shell::run_batch(rg_jobs, None).await;

    let temp_cwd = std::env::temp_dir().to_string_lossy().into_owned();
    let temp_cwd_ref = Some(temp_cwd.as_str());

    // 3. External native spawn latency (5 runs — run in temp_dir so child CWD handles never lock `fixture`)
    let mut ext_samples = Vec::with_capacity(5);
    for _ in 0..5 {
        let t = Instant::now();
        let _ = shell::run_command("cmd /c exit 0", temp_cwd_ref, None).await;
        ext_samples.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    ext_samples.sort_by(|a, b| a.total_cmp(b));
    let ext_med = ext_samples[2];

    // 4. PowerShell 5.1 baseline (1 run — run in temp_dir so powershell/conhost handles never lock `fixture`)
    let ps_t = Instant::now();
    let ps_res = shell::run_command(
        "powershell -NoProfile -NonInteractive -Command exit 0",
        temp_cwd_ref,
        Some(5000),
    )
    .await;
    let ps_ms = ps_t.elapsed().as_secs_f64() * 1000.0;
    let ps_note = match ps_res {
        Ok(o) if o.exit_code == 0 => {
            let ratio = ps_ms / builtin_med.max(0.05);
            format!("{ps_ms:.1} ms ({ratio:.0}x slower than fastsh built-in)")
        }
        _ => "unavailable".to_string(),
    };

    let (tc, ec, lb, hits, misses) = workspace_cache::global().stats_summary();
    drop(fixture);

    report.push_str("\nLatency check:\n");
    report.push_str(&format!("  built-in (echo ok, median of 5): {builtin_med:.2} ms\n"));
    report.push_str(&format!(
        "  built-in 12x parallel burst:       {} ms\n",
        burst_out.total_elapsed_ms
    ));
    report.push_str(&format!(
        "  6x parallel rg (cold -> warm):     {} ms -> {} ms\n",
        rg_cold.total_elapsed_ms, rg_warm.total_elapsed_ms
    ));
    report.push_str(&format!(
        "  piped `| rg` self-test:            {}\n",
        if pipe_ok { "PASS" } else { "FAIL" }
    ));
    report.push_str(&format!("  external (cmd /c exit, median 5):  {ext_med:.2} ms\n"));
    report.push_str(&format!("  powershell 5.1 (-NoProfile):       {ps_note}\n"));
    report.push_str(&format!(
        "  workspace cache:                   enabled={} (trees={}, entries={}, lru={}KB, hits={}, misses={})\n",
        workspace_cache::global().is_enabled(),
        tc,
        ec,
        lb / 1024,
        hits,
        misses
    ));

    report.push_str("\nTools on PATH:\n");
    for tool in ["git", "python", "node", "cargo"] {
        match which::which(tool) {
            Ok(p) => report.push_str(&format!("  {tool:<7} -> {}\n", p.display())),
            Err(_) => report.push_str(&format!("  {tool:<7} -> not found\n")),
        }
    }

    let total_ms = total_start.elapsed().as_millis();
    report.push_str(&format!("\n[{total_ms}ms · doctor]"));
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_start_wait_for_banner_and_kill_work() {
        let mgr = SessionManager::new();
        let out = mgr
            .start_with_root_opts(
                "cmd /c echo BEFORE_TOKEN & ping -n 2 127.0.0.1 >nul",
                None,
                None,
                Some("BEFORE_TOKEN"),
                Some(3000),
            )
            .unwrap();
        assert!(out.contains("BEFORE_TOKEN"));
        assert!(!out.contains("wait_for timed out"));
        let id = out
            .split_whitespace()
            .nth(1)
            .expect("session id")
            .to_string();
        let killed = mgr.kill(&id).unwrap();
        assert!(killed.contains("killed"));
    }

    #[test]
    fn kill_unblocks_full_stdin_pipe_writer_without_deadlock() {
        let mgr = Arc::new(SessionManager::new());
        let out = mgr
            .start_with_root_opts(
                "cmd /c ping -n 4 127.0.0.1 >nul",
                None,
                None,
                None,
                Some(200),
            )
            .unwrap();
        let id = out
            .split_whitespace()
            .nth(1)
            .expect("session id")
            .to_string();

        let mgr_writer = mgr.clone();
        let id_writer = id.clone();
        let writer_handle = thread::spawn(move || {
            let big = "x".repeat(128 * 1024);
            mgr_writer.write(&id_writer, &big)
        });

        thread::sleep(Duration::from_millis(120));
        let t0 = Instant::now();
        let killed = mgr.kill(&id).unwrap();
        assert!(killed.contains("killed"));
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "kill took too long ({:?})",
            t0.elapsed()
        );
        let write_res = writer_handle.join().unwrap();
        assert!(write_res.is_err(), "expected blocked write to fail once killed");
    }

    #[test]
    fn wait_for_port_rejects_preexisting_listener_and_exited_process_never_false_matches() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mgr = SessionManager::new();

        // Pre-existing listener must fail before spawning.
        let err = mgr
            .start_with_root_opts(
                "cmd /c echo should_not_run",
                None,
                None,
                Some(&format!("port:{port}")),
                Some(1000),
            )
            .unwrap_err();
        assert!(
            err.contains("already has an active listener"),
            "unexpected error: {err}"
        );
        drop(listener);

        // Exited process must NOT false-positive match even if a listener appears right after exit,
        // and must return exited promptly without 120ms/iter loopback SYN stalls.
        let t0 = Instant::now();
        let out = mgr
            .start_with_root_opts(
                "cmd /c exit 7",
                None,
                None,
                Some(&format!("port:{port}")),
                Some(2000),
            )
            .unwrap();
        assert!(out.contains("exited 7"), "expected exited 7, got: {out}");
        assert!(
            t0.elapsed() < Duration::from_millis(900),
            "port wait on exited process took too long: {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn max_sessions_enforced_auto_reaps_exited_and_list_works() {
        let mgr = SessionManager::with_max_sessions(2);
        assert!(mgr.list().unwrap().contains("0 sessions"));

        let s1 = mgr
            .start_with_root_opts("cmd /c ping -n 5 127.0.0.1 >nul", None, None, None, Some(20))
            .unwrap();
        let id1 = s1.split_whitespace().nth(1).unwrap().to_string();
        let s2 = mgr
            .start_with_root_opts("cmd /c ping -n 5 127.0.0.1 >nul", None, None, None, Some(20))
            .unwrap();
        let id2 = s2.split_whitespace().nth(1).unwrap().to_string();

        let listed = mgr.list().unwrap();
        assert!(listed.contains(&id1) && listed.contains(&id2) && listed.contains("running"));
        assert!(listed.contains("2 sessions"));

        // 3rd live session must fail with MAX_SESSIONS limit.
        let err = mgr
            .start_with_root_opts("cmd /c ping -n 5 127.0.0.1 >nul", None, None, None, Some(20))
            .unwrap_err();
        assert!(err.contains("maximum active sessions"), "got: {err}");

        mgr.kill(&id1).unwrap();
        mgr.kill(&id2).unwrap();

        // Start 2 short-lived sessions that exit quickly, then start a 3rd: auto-reap must free slots!
        let _ = mgr
            .start_with_root_opts("cmd /c exit 0", None, None, None, Some(200))
            .unwrap();
        let _ = mgr
            .start_with_root_opts("cmd /c exit 0", None, None, None, Some(200))
            .unwrap();
        // Wait briefly for watch_threads to record exit.
        let dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl {
            if mgr.list().map(|l| l.contains("exited 0")).unwrap_or(false) {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        let s5 = mgr
            .start_with_root_opts("cmd /c exit 0", None, None, None, Some(200))
            .unwrap();
        assert!(s5.contains("started"));
    }

    #[test]
    fn session_manager_drop_handles_poisoned_mutex_without_panic() {
        let mgr = Arc::new(SessionManager::new());
        let _ = mgr
            .start_with_root_opts("cmd /c ping -n 5 127.0.0.1 >nul", None, None, None, Some(20))
            .unwrap();
        let mgr_poison = mgr.clone();
        let _ = thread::spawn(move || {
            let _guard = mgr_poison.sessions.lock().unwrap();
            panic!("intentional poison");
        })
        .join();
        assert!(mgr.sessions.is_poisoned());
        // Dropping mgr must terminate child job via lock_unpoisoned without panicking.
        drop(mgr);
    }

    #[test]
    fn session_streams_stdout_and_stderr_and_records_fast_exit_via_managed_child() {
        let mgr = SessionManager::new();
        let mut combined = mgr
            .start_with_root_opts(
                "cmd /c \"echo SESS_OUT & echo SESS_ERR 1>&2 & exit 3\"",
                None,
                None,
                None,
                Some(1500),
            )
            .unwrap();
        let id = combined.split_whitespace().nth(1).unwrap().to_string();
        let dl = Instant::now() + Duration::from_secs(3);
        while !combined.contains("exited 3") && Instant::now() < dl {
            let chunk = mgr.read_opts(&id, Some(500), None, None).unwrap();
            combined.push('\n');
            combined.push_str(&chunk);
        }
        assert!(combined.contains("SESS_OUT"), "missing stdout: {combined:?}");
        assert!(combined.contains("SESS_ERR"), "missing stderr: {combined:?}");
        assert!(combined.contains("exited 3"), "expected exited 3: {combined:?}");
        let listed = mgr.list().unwrap();
        assert!(listed.contains("exited 3"), "list missing exited 3: {listed:?}");
    }

    #[test]
    fn session_interactive_write_and_read_roundtrip() {
        let mgr = SessionManager::new();
        let started = mgr
            .start_with_root_opts("cmd /q", None, None, None, Some(150))
            .unwrap();
        let id = started.split_whitespace().nth(1).unwrap().to_string();

        let echoed = mgr
            .write_opts(
                &id,
                "echo PING_ROUNDTRIP\r\n",
                Some(2000),
                Some("PING_ROUNDTRIP"),
                Some(2000),
            )
            .unwrap();
        assert!(echoed.contains("PING_ROUNDTRIP"), "got: {echoed:?}");
        assert!(!echoed.contains("wait_for timed out"), "got: {echoed:?}");

        let killed = mgr.kill(&id).unwrap();
        assert!(killed.contains("killed"), "got: {killed:?}");
    }

    #[test]
    fn wait_for_timeout_footer_reminds_caller_session_still_running_on_start_read_write() {
        let mgr = SessionManager::new();
        let started = mgr
            .start_with_root_opts(
                "cmd /c ping -n 5 127.0.0.1 >nul",
                None,
                None,
                Some("NEVER_MATCHES"),
                Some(80),
            )
            .unwrap();
        let id = started.split_whitespace().nth(1).unwrap().to_string();
        assert!(started.contains("wait_for timed out"), "got: {started:?}");
        assert!(started.contains("session still running"), "got: {started:?}");
        assert!(
            started.contains(&format!("session(action=\"kill\", id=\"{id}\")")),
            "got: {started:?}"
        );

        let read_out = mgr
            .read_opts(&id, None, Some("NEVER_MATCHES"), Some(80))
            .unwrap();
        assert!(read_out.contains("wait_for timed out"), "got: {read_out:?}");
        assert!(read_out.contains("session still running"), "got: {read_out:?}");
        assert!(
            read_out.contains(&format!("session(action=\"kill\", id=\"{id}\")")),
            "got: {read_out:?}"
        );
        mgr.kill(&id).unwrap();

        let repl = mgr
            .start_with_root_opts("cmd /q", None, None, None, Some(150))
            .unwrap();
        let repl_id = repl.split_whitespace().nth(1).unwrap().to_string();
        let write_out = mgr
            .write_opts(
                &repl_id,
                "rem quiet\r\n",
                None,
                Some("NEVER_MATCHES"),
                Some(80),
            )
            .unwrap();
        assert!(write_out.contains("wait_for timed out"), "got: {write_out:?}");
        assert!(write_out.contains("session still running"), "got: {write_out:?}");
        assert!(
            write_out.contains(&format!("session(action=\"kill\", id=\"{repl_id}\")")),
            "got: {write_out:?}"
        );
        mgr.kill(&repl_id).unwrap();

        // Exited process must report `exited <code>`, never `session still running`.
        let exited = mgr
            .start_with_root_opts("cmd /c exit 2", None, None, Some("NEVER_MATCHES"), Some(5000))
            .unwrap();
        assert!(exited.contains("exited 2"), "got: {exited:?}");
        assert!(!exited.contains("session still running"), "got: {exited:?}");
    }

    #[test]
    fn session_routes_env_vars_and_question_bracket_args_without_raw_cmd() {
        let base = std::env::temp_dir().join(format!(
            "fastsh_session_route_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let npm_shim = base.join("npm.cmd");
        std::fs::write(&npm_shim, "@echo off\r\necho PORT=%PORT% ARGS=%*\r\n").unwrap();

        let mut env = runner_win::cached_process_env();
        let orig_path = env
            .iter()
            .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case("PATH"))
            .map(|(_, v)| v.to_string_lossy().into_owned())
            .unwrap_or_default();
        let new_path = format!("{};{orig_path}", base.display());
        set_env_case_insensitive(&mut env, "PATH", &new_path);
        set_env_case_insensitive(&mut env, "port", "9999");

        match resolve_session_command("PORT=3000 npm run dev", &base, &env).unwrap() {
            SessionLaunch::Direct(prog, args, launch_env) => {
                assert!(
                    prog.file_name()
                        .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("npm.cmd")),
                    "unexpected prog: {}",
                    prog.display()
                );
                assert_eq!(
                    args,
                    vec![OsString::from("run"), OsString::from("dev")]
                );
                assert_eq!(
                    get_env_case_insensitive(&launch_env, "PORT").as_deref(),
                    Some("3000")
                );
            }
            SessionLaunch::CmdRaw(raw) => {
                panic!("PORT=3000 npm run dev must NOT fall back to CmdRaw: {raw}");
            }
        }

        match resolve_session_command("env PORT=4567 HOST=127.0.0.1 npm run dev", &base, &env)
            .unwrap()
        {
            SessionLaunch::Direct(prog, args, launch_env) => {
                assert!(prog.ends_with("npm.cmd"));
                assert_eq!(
                    args,
                    vec![OsString::from("run"), OsString::from("dev")]
                );
                assert_eq!(
                    get_env_case_insensitive(&launch_env, "PORT").as_deref(),
                    Some("4567")
                );
                assert_eq!(
                    get_env_case_insensitive(&launch_env, "HOST").as_deref(),
                    Some("127.0.0.1")
                );
            }
            SessionLaunch::CmdRaw(raw) => {
                panic!("env prefix must route via Direct: {raw}");
            }
        }

        match resolve_session_command(
            "cmd /c echo http://127.0.0.1:3000/q?a=1 item[0]",
            &base,
            &env,
        )
        .unwrap()
        {
            SessionLaunch::Direct(_, args, _) => {
                assert_eq!(
                    args,
                    vec![
                        OsString::from("/c"),
                        OsString::from("echo"),
                        OsString::from("http://127.0.0.1:3000/q?a=1"),
                        OsString::from("item[0]"),
                    ]
                );
            }
            SessionLaunch::CmdRaw(raw) => {
                panic!("?/[ args must NOT fall back to CmdRaw: {raw}");
            }
        }

        assert!(
            resolve_session_command("PORT=3000", &base, &env).is_err(),
            "bare env assignment without command must error"
        );

        let mgr = SessionManager::new();
        let started = mgr
            .start_with_root_opts(
                "PORT=3456 cmd /c \"echo PORT=%PORT% & ping -n 2 127.0.0.1 >nul\"",
                None,
                None,
                Some("PORT=3456"),
                Some(3000),
            )
            .unwrap();
        assert!(started.contains("PORT=3456"), "got: {started:?}");
        let id = started.split_whitespace().nth(1).unwrap().to_string();
        let _ = mgr.kill(&id);

        let qb = mgr
            .start_with_root_opts(
                "cmd /c echo query?x=1 arr[0]",
                None,
                None,
                Some(r"query\?x=1 arr\[0\]"),
                Some(3000),
            )
            .unwrap();
        assert!(qb.contains("query?x=1 arr[0]"), "got: {qb:?}");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn ring_buffer_overflow_never_splits_multibyte_utf8_chars() {
        let mut st = SessionOutputState {
            buf: VecDeque::new(),
            base_offset: 0,
            exited: false,
            exit_code: None,
            stdout_eof: false,
            stderr_eof: false,
            generation: 0,
        };

        // Mix 2-byte (`é`), 3-byte (`漢`), 4-byte (`🚀`), and ASCII across tiny ring cap.
        let chunks = ["aé漢", "🚀bc", "漢字é", "🚀xy"];
        for chunk in chunks {
            st.push_bytes_with_cap(chunk.as_bytes(), 10);
            let snap = st.snapshot_string();
            assert!(
                !snap.contains('\u{FFFD}'),
                "ring overflow split UTF-8 char: {snap:?}"
            );
            let raw: Vec<u8> = st.buf.iter().copied().collect();
            assert!(
                std::str::from_utf8(&raw).is_ok(),
                "ring buffer is not valid UTF-8: {raw:?}"
            );
        }

        // Single push larger than ring cap.
        let big = "漢🚀é".repeat(10);
        st.push_bytes_with_cap(big.as_bytes(), 16);
        let drained = st.drain_string();
        assert!(
            !drained.contains('\u{FFFD}'),
            "oversized push split UTF-8 char: {drained:?}"
        );
        assert!(st.buf.is_empty());

        // Split multi-byte char across two non-overflowing pushes stays intact.
        let han = "漢".as_bytes();
        st.push_bytes_with_cap(&han[..2], 64);
        st.push_bytes_with_cap(&han[2..], 64);
        assert_eq!(st.drain_string(), "漢");
    }

    #[test]
    fn incremental_regex_scan_cursor_handles_large_chunks_splits_ansi_and_anchors() {
        let mut st = SessionOutputState {
            buf: VecDeque::new(),
            base_offset: 0,
            exited: false,
            exit_code: None,
            stdout_eof: false,
            stderr_eof: false,
            generation: 0,
        };

        // 1. Push 256 KB of noise in 1 KB chunks; incremental window stays bounded O(1) per chunk.
        let line = format!("{}\n", "noisy_log_line_0123456789abcdef".repeat(32));
        let mut cursor = 0u64;
        for _ in 0..256 {
            st.push_bytes(line.as_bytes());
            let (win, prev_byte, end, _) = st.snapshot_window_from(cursor);
            assert_eq!(prev_byte, b'\n');
            assert!(
                win.len() <= REGEX_SCAN_OVERLAP_BYTES + line.len() + 256,
                "window unexpectedly grew to {} bytes (O(N^2) regression)",
                win.len()
            );
            cursor = end;
        }
        st.push_bytes(b"READY_TOKEN\n");
        let (win, prev_byte, _, _) = st.snapshot_window_from(cursor);
        assert_eq!(prev_byte, b'\n');
        assert!(win.contains("READY_TOKEN"));

        // 2. Live wait_for_session_condition with split token, split ANSI, and ^-anchor.
        let shared = Arc::new((
            Mutex::new(SessionOutputState {
                buf: VecDeque::new(),
                base_offset: 0,
                exited: false,
                exit_code: None,
                stdout_eof: false,
                stderr_eof: false,
                generation: 0,
            }),
            Condvar::new(),
        ));
        let sh_bg = shared.clone();
        let writer = thread::spawn(move || {
            let push = |bytes: &[u8]| {
                let (lock, cvar) = &*sh_bg;
                let mut g = lock_unpoisoned(lock);
                g.push_bytes(bytes);
                cvar.notify_all();
            };
            // Long >4 KB line containing "ANCHORED" mid-line must NOT match `^ANCHORED$`.
            let long_prefix = "x".repeat(5000);
            push(long_prefix.as_bytes());
            thread::sleep(Duration::from_millis(15));
            push(b"ANCHORED\n");
            thread::sleep(Duration::from_millis(15));
            // Split ANSI + token across chunks on its own line.
            push(b"\x1b[32");
            thread::sleep(Duration::from_millis(15));
            push(b"mANC");
            thread::sleep(Duration::from_millis(15));
            push(b"HORED\x1b[0m\n");
        });

        let spec = parse_wait_for("^ANCHORED$").unwrap();
        let (out, _, _, matched) = wait_for_session_condition(&shared, &spec, 2000, None, None);
        writer.join().unwrap();
        assert!(matched, "expected ^ANCHORED$ to match on its own line");
        assert!(out.contains("x".repeat(100).as_str()));
    }

    #[tokio::test]
    async fn doctor_is_isolated_from_cwd_and_excludes_domain_tools() {
        let report = run_doctor().await;
        assert!(report.contains("fastsh doctor"), "got: {report}");
        assert!(
            report.contains("piped `| rg` self-test:") && report.contains("PASS"),
            "missing piped | rg PASS marker: {report}"
        );
        assert!(
            !report.to_ascii_lowercase().contains("rojo"),
            "domain-specific tool should be removed from doctor: {report}"
        );
        let leftover: Vec<_> = std::fs::read_dir(std::env::temp_dir())
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(&format!("fastsh_doctor_{}_", std::process::id()))
            })
            .collect();
        assert!(
            leftover.is_empty(),
            "doctor left behind temp fixture(s): {leftover:?}"
        );
    }

    #[test]
    fn wait_for_respects_start_cursor_and_cancel_and_rejects_env_with_redirect() {
        let shared = Arc::new((
            Mutex::new(SessionOutputState {
                buf: VecDeque::new(),
                base_offset: 0,
                exited: false,
                exit_code: None,
                stdout_eof: false,
                stderr_eof: false,
                generation: 0,
            }),
            Condvar::new(),
        ));
        {
            let mut st = lock_unpoisoned(&shared.0);
            st.push_bytes(b"READY\n");
        }
        let cursor_after_old = lock_unpoisoned(&shared.0).end_offset();

        // Pre-existing "READY" before start_cursor must NOT match, and cancel unblocks promptly.
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = cancel.clone();
        let bg = thread::spawn(move || {
            thread::sleep(Duration::from_millis(40));
            cancel_bg.store(true, Ordering::Relaxed);
        });
        let spec = parse_wait_for("READY").unwrap();
        let t0 = Instant::now();
        let (_, _, _, matched) =
            wait_for_session_condition(&shared, &spec, 5000, Some(cursor_after_old), Some(&cancel));
        bg.join().unwrap();
        assert!(!matched, "stale pre-cursor READY must not match");
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "cancellation should exit wait_for well before 5s cap"
        );

        // Inline KEY=VAL + shell redirect returns a clear error instead of silent cmd.exe failure.
        let env = runner_win::cached_process_env();
        let err = match resolve_session_command("FOO=1 echo hi > out.txt", &std::env::temp_dir(), &env)
        {
            Err(e) => e,
            Ok(_) => panic!("KEY=VAL with redirect must error cleanly"),
        };
        assert!(err.contains("KEY=VAL"), "got: {err}");
    }

    #[test]
    fn split_utf8_does_not_reclassify_an_old_marker_under_fallback() {
        use crate::encoding::FallbackPreference::{Disabled, Explicit};
        let WaitForSpec::Regex(marker) = parse_wait_for("STALE").unwrap() else {
            unreachable!()
        };
        let old = "éSTALE";
        for pref in [Disabled, Explicit(encoding_rs::GBK)] {
            let mut raw = old.as_bytes().to_vec();
            // E4 B8 alone is already a valid GBK prompt. After AD arrives
            // all three bytes belong to one UTF-8 scalar in either mode.
            let partial = if pref == Disabled {
                "éSTALE"
            } else {
                "éSTALE涓"
            };
            for (chunk, expected, fresh) in [
                (&[0xe4, 0xb8][..], partial, false),
                (&[0xad], "éSTALE中", false),
                (b"STA", "éSTALE中STA", false),
                (b"LE", "éSTALE中STALE", true),
            ] {
                raw.extend_from_slice(chunk);
                let (text, boundary) =
                    decode_window_with_boundary(raw.clone(), Some(old.len()), pref);
                assert_eq!(boundary, Some(old.len()));
                assert_eq!(text, expected);
                let hit = regex_matches_with_min_pos(&marker, text.as_bytes(), 0, boundary, || true);
                assert_eq!(hit, fresh, "{text:?}");
            }
        }
    }

    #[test]
    fn complete_codepage_prompts_match_without_a_following_chunk() {
        use crate::encoding::FallbackPreference::Explicit;
        use encoding_rs::{GBK, WINDOWS_1252};
        for (enc, bytes, prompt) in [
            (WINDOWS_1252, &[233][..], "é"),
            (GBK, &[228, 184], "涓"),
            (GBK, &[214, 208], "中"),
        ] {
            let WaitForSpec::Regex(marker) = parse_wait_for(prompt).unwrap() else {
                unreachable!()
            };
            for old in ["", "STALE"] {
                let raw = [old.as_bytes(), bytes].concat();
                let (text, split) =
                    decode_window_with_boundary(raw, Some(old.len()), Explicit(enc));
                assert_eq!(text, format!("{old}{prompt}"));
                assert_eq!(split, Some(old.len()));
                assert!(regex_matches_with_min_pos(
                    &marker,
                    text.as_bytes(),
                    0,
                    split,
                    || true
                ));
            }
        }
        // A split inside the ambiguous suffix may be inside a two-byte
        // character (GBK) or just after a complete one (Windows-1252).
        let raw = vec![228, 184];
        assert_eq!(
            decode_window_with_boundary(raw.clone(), Some(1), Explicit(GBK)),
            ("涓".to_owned(), Some(0))
        );
        assert_eq!(
            decode_window_with_boundary(raw, Some(1), Explicit(WINDOWS_1252)),
            ("ä¸".to_owned(), Some("ä".len()))
        );
        assert_eq!(
            decode_window_with_boundary(vec![228], Some(0), Explicit(GBK)),
            (String::new(), Some(0))
        );
    }

    #[test]
    fn fallback_boundary_tracks_decoder_state_and_partial_code_units() {
        use crate::encoding::FallbackPreference::{Disabled, Explicit};
        let gbk = Explicit(encoding_rs::GBK);
        // The prefix alone is valid UTF-8. The full input requires GBK.
        let raw = b"\xc3\xa9STALE\xd6\xd0";
        for offset in [7, 8] {
            let (text, boundary) = decode_window_with_boundary(raw.to_vec(), Some(offset), gbk);
            assert_eq!(text, "茅STALE中");
            assert_eq!(boundary, Some("茅STALE".len()));
        }
        let (text, split) =
            decode_window_with_boundary("éSTALE中".as_bytes().to_vec(), Some(9), gbk);
        assert_eq!(text, "éSTALE中");
        assert_eq!(split, Some("éSTALE".len()));

        let mut wide = vec![0xff, 0xfe];
        wide.extend("中STALE😀".encode_utf16().flat_map(u16::to_le_bytes));
        let (text, split) =
            decode_window_with_boundary(wide.clone(), Some(wide.len() - 2), Disabled);
        assert_eq!(text, "中STALE😀");
        assert_eq!(split, Some("中STALE".len()));
    }

    #[test]
    fn generation_change_does_not_allow_a_post_deadline_snapshot() {
        let shared = Arc::new((Mutex::new(SessionOutputState::default()), Condvar::new()));
        let cursor = {
            let mut state = lock_unpoisoned(&shared.0);
            state.push_bytes(b"READY");
            let cursor = state.end_offset();
            state.push_bytes(b"noise");
            cursor
        };
        let spec = parse_wait_for("(?s).*READY").unwrap();
        let deadline = Instant::now() + Duration::from_millis(20);
        let snapshots = std::cell::Cell::new(0);
        let hook = || {
            snapshots.set(snapshots.get() + 1);
            if snapshots.get() == 1 {
                lock_unpoisoned(&shared.0).push_bytes(b"x");
                thread::sleep(deadline.saturating_duration_since(Instant::now()));
                assert!(Instant::now() >= deadline);
                lock_unpoisoned(&shared.0).push_bytes(b"LATE_READY");
            }
        };
        let (text, _, _, matched) = wait_for_session_condition_inner(
            &shared,
            &spec,
            deadline,
            Some(cursor),
            None,
            Some(&hook),
        );
        assert!(text.contains("LATE_READY"));
        assert!(!matched);
        assert_eq!(snapshots.get(), 1);

        // An immediate read still gets one poll of the already-buffered data.
        lock_unpoisoned(&shared.0).push_bytes(b"READY");
        assert!(wait_for_session_condition(&shared, &spec, 0, None, None).3);
    }

    #[test]
    fn write_wait_for_ignores_complete_pre_write_marker_after_new_output() {
        let shared = Arc::new((
            Mutex::new(SessionOutputState {
                buf: VecDeque::new(),
                base_offset: 0,
                exited: false,
                exit_code: None,
                stdout_eof: false,
                stderr_eof: false,
                generation: 0,
            }),
            Condvar::new(),
        ));
        {
            let mut st = lock_unpoisoned(&shared.0);
            st.push_bytes(b"STALE_MARKER\n");
        }
        let start_cursor = lock_unpoisoned(&shared.0).end_offset();
        {
            let mut st = lock_unpoisoned(&shared.0);
            st.push_bytes(b"FRESH_RESPONSE\n");
        }
        let spec = parse_wait_for("STALE_MARKER").unwrap();
        let (out, _, _, matched) =
            wait_for_session_condition(&shared, &spec, 60, Some(start_cursor), None);
        assert!(
            !matched,
            "complete pre-write STALE_MARKER must NOT match after unrelated new output; out={out:?}"
        );
        assert!(out.contains("FRESH_RESPONSE"), "got: {out:?}");

        // 1b. Pre-write marker with NO new output also must NOT match.
        {
            let mut st = lock_unpoisoned(&shared.0);
            st.push_bytes(b"STALE_MARKER\n");
        }
        let cursor_no_new = lock_unpoisoned(&shared.0).end_offset();
        let (_, _, _, matched_no_new) =
            wait_for_session_condition(&shared, &spec, 50, Some(cursor_no_new), None);
        assert!(!matched_no_new, "stale marker with no new output must not match");
    }

    #[test]
    fn write_wait_for_matches_new_marker_after_stale_and_split_chunks_and_overlap() {
        let make_shared = || {
            Arc::new((
                Mutex::new(SessionOutputState {
                    buf: VecDeque::new(),
                    base_offset: 0,
                    exited: false,
                    exit_code: None,
                    stdout_eof: false,
                    stderr_eof: false,
                    generation: 0,
                }),
                Condvar::new(),
            ))
        };

        // 1. Same window has pre-write STALE_MARKER followed by post-write STALE_MARKER -> MUST match.
        let sh1 = make_shared();
        {
            let mut st = lock_unpoisoned(&sh1.0);
            st.push_bytes(b"STALE_MARKER\n");
        }
        let c1 = lock_unpoisoned(&sh1.0).end_offset();
        {
            let mut st = lock_unpoisoned(&sh1.0);
            st.push_bytes(b"NOISE\nSTALE_MARKER\n");
        }
        let spec = parse_wait_for("STALE_MARKER").unwrap();
        let (out1, _, _, m1) = wait_for_session_condition(&sh1, &spec, 200, Some(c1), None);
        assert!(m1, "fresh STALE_MARKER after stale one in same window must match");
        assert!(out1.contains("NOISE\nSTALE_MARKER"), "got: {out1:?}");

        // 2. Post-write token split across two chunks (`STA` then `LE_MARKER\n`) after a stale marker -> MUST match.
        let sh2 = make_shared();
        {
            let mut st = lock_unpoisoned(&sh2.0);
            st.push_bytes(b"STALE_MARKER\n");
        }
        let c2 = lock_unpoisoned(&sh2.0).end_offset();
        let sh2_bg = sh2.clone();
        let writer = thread::spawn(move || {
            let push = |b: &[u8]| {
                let (lock, cvar) = &*sh2_bg;
                let mut g = lock_unpoisoned(lock);
                g.push_bytes(b);
                cvar.notify_all();
            };
            thread::sleep(Duration::from_millis(15));
            push(b"STA");
            thread::sleep(Duration::from_millis(20));
            push(b"LE_MARKER\n");
        });
        let (out2, _, _, m2) = wait_for_session_condition(&sh2, &spec, 1_500, Some(c2), None);
        writer.join().unwrap();
        assert!(m2, "split post-write STA + LE_MARKER must match; out={out2:?}");

        // 3. Overlapping match across start_cursor (`aba` pre-write + `ba` post-write for regex `aba`) -> MUST match.
        let sh3 = make_shared();
        {
            let mut st = lock_unpoisoned(&sh3.0);
            st.push_bytes(b"aba");
        }
        let c3 = lock_unpoisoned(&sh3.0).end_offset();
        {
            let mut st = lock_unpoisoned(&sh3.0);
            st.push_bytes(b"ba\n");
        }
        let spec_aba = parse_wait_for("aba").unwrap();
        let (_, _, _, m3) = wait_for_session_condition(&sh3, &spec_aba, 200, Some(c3), None);
        assert!(m3, "overlapping match extending into post-write bytes must match");
    }

    #[test]
    fn write_wait_for_stale_exclusion_handles_ansi_utf8_anchors_ring_eviction_and_read() {
        let make_shared = || {
            Arc::new((
                Mutex::new(SessionOutputState {
                    buf: VecDeque::new(),
                    base_offset: 0,
                    exited: false,
                    exit_code: None,
                    stdout_eof: false,
                    stderr_eof: false,
                    generation: 0,
                }),
                Condvar::new(),
            ))
        };

        // 1. ANSI-wrapped stale marker + ANSI-wrapped unrelated post-write output -> must NOT match.
        let sh_ansi = make_shared();
        {
            let mut st = lock_unpoisoned(&sh_ansi.0);
            st.push_bytes(b"\x1b[32mSTALE_ANSI\x1b[0m\n");
        }
        let c_ansi = lock_unpoisoned(&sh_ansi.0).end_offset();
        {
            let mut st = lock_unpoisoned(&sh_ansi.0);
            st.push_bytes(b"\x1b[31mFRESH_ANSI\x1b[0m\n");
        }
        let spec_ansi = parse_wait_for("STALE_ANSI").unwrap();
        let (_, _, _, m_ansi) =
            wait_for_session_condition(&sh_ansi, &spec_ansi, 50, Some(c_ansi), None);
        assert!(!m_ansi, "ANSI-wrapped pre-write marker must not match");

        // 1b. Split ANSI sequence across start_cursor (`OLD\n\x1b[32` pre + `mNEW_HIT\n` post) -> MUST match NEW_HIT, not OLD.
        let sh_split_ansi = make_shared();
        {
            let mut st = lock_unpoisoned(&sh_split_ansi.0);
            st.push_bytes(b"OLD_HIT\n\x1b[32");
        }
        let c_sa = lock_unpoisoned(&sh_split_ansi.0).end_offset();
        {
            let mut st = lock_unpoisoned(&sh_split_ansi.0);
            st.push_bytes(b"mNEW_HIT\n");
        }
        let (_, _, _, m_old_sa) = wait_for_session_condition(
            &sh_split_ansi,
            &parse_wait_for("OLD_HIT").unwrap(),
            50,
            Some(c_sa),
            None,
        );
        assert!(!m_old_sa, "OLD_HIT before split ANSI must not match");
        {
            let mut st = lock_unpoisoned(&sh_split_ansi.0);
            st.push_bytes(b"OLD_HIT\n\x1b[32");
        }
        let c_sa2 = lock_unpoisoned(&sh_split_ansi.0).end_offset();
        {
            let mut st = lock_unpoisoned(&sh_split_ansi.0);
            st.push_bytes(b"mNEW_HIT\n");
        }
        let (_, _, _, m_new_sa) = wait_for_session_condition(
            &sh_split_ansi,
            &parse_wait_for("NEW_HIT").unwrap(),
            100,
            Some(c_sa2),
            None,
        );
        assert!(m_new_sa, "NEW_HIT after split ANSI must match");

        // 2. Traditional Chinese UTF-8 pre-write marker vs post-write unrelated text.
        let sh_utf8 = make_shared();
        {
            let mut st = lock_unpoisoned(&sh_utf8.0);
            st.push_bytes("舊繁體標記\n".as_bytes());
        }
        let c_utf8 = lock_unpoisoned(&sh_utf8.0).end_offset();
        {
            let mut st = lock_unpoisoned(&sh_utf8.0);
            st.push_bytes("新回應內容\n".as_bytes());
        }
        let spec_zh = parse_wait_for("舊繁體標記").unwrap();
        let (_, _, _, m_zh_stale) =
            wait_for_session_condition(&sh_utf8, &spec_zh, 50, Some(c_utf8), None);
        assert!(!m_zh_stale, "stale Traditional Chinese marker must not match");

        // 2b. `read` (`start_cursor = None`) MUST still match pre-existing buffered data.
        {
            let mut st = lock_unpoisoned(&sh_utf8.0);
            st.push_bytes("舊繁體標記\n".as_bytes());
        }
        let (_, _, _, m_zh_read) =
            wait_for_session_condition(&sh_utf8, &spec_zh, 100, None, None);
        assert!(m_zh_read, "read (start_cursor=None) must still match pre-existing buffer");

        // 3. Line-start `^` boundary preserved across start_cursor.
        let sh_anchor = make_shared();
        {
            let mut st = lock_unpoisoned(&sh_anchor.0);
            st.push_bytes(b"PREFIX_");
        }
        let c_anc = lock_unpoisoned(&sh_anchor.0).end_offset();
        {
            let mut st = lock_unpoisoned(&sh_anchor.0);
            st.push_bytes(b"ANCHORED\n");
        }
        let spec_anc = parse_wait_for("^ANCHORED$").unwrap();
        let (_, _, _, m_mid) =
            wait_for_session_condition(&sh_anchor, &spec_anc, 50, Some(c_anc), None);
        assert!(!m_mid, "^ANCHORED$ must not match when preceded by non-newline pre-write text");

        {
            let mut st = lock_unpoisoned(&sh_anchor.0);
            st.push_bytes(b"OLD_LINE\n");
        }
        let c_anc2 = lock_unpoisoned(&sh_anchor.0).end_offset();
        {
            let mut st = lock_unpoisoned(&sh_anchor.0);
            st.push_bytes(b"ANCHORED\n");
        }
        let (_, _, _, m_bol) =
            wait_for_session_condition(&sh_anchor, &spec_anc, 100, Some(c_anc2), None);
        assert!(m_bol, "^ANCHORED$ must match when pre-write ended with newline");

        // 4. Ring-buffer eviction advances `base_offset` past `start_cursor` cleanly.
        let sh_ring = make_shared();
        {
            let mut st = lock_unpoisoned(&sh_ring.0);
            st.push_bytes_with_cap(b"STALE_RING\n", 64);
        }
        let c_ring = lock_unpoisoned(&sh_ring.0).end_offset();
        {
            let mut st = lock_unpoisoned(&sh_ring.0);
            st.push_bytes_with_cap(&[b'x'; 80], 64);
            st.push_bytes_with_cap(b"\nRING_FRESH\n", 64);
            assert!(
                st.base_offset > c_ring,
                "expected base_offset ({}) > start_cursor ({c_ring})",
                st.base_offset
            );
        }
        let (_, _, _, m_ring) = wait_for_session_condition(
            &sh_ring,
            &parse_wait_for("RING_FRESH").unwrap(),
            100,
            Some(c_ring),
            None,
        );
        assert!(m_ring, "post-eviction fresh token must match when base_offset > start_cursor");
    }

    #[test]
    fn live_session_write_wait_for_ignores_stale_marker_and_matches_fresh() {
        let mgr = SessionManager::new();
        let started = mgr
            .start_with_root_opts(
                r#"cmd /Q /K "echo LIVE_READY""#,
                None,
                None,
                Some("LIVE_READY"),
                Some(5_000),
            )
            .expect("start cmd");
        let id = started.split_whitespace().nth(1).unwrap().to_string();

        // Write a marker without draining it, then wait until buffered.
        mgr.write(&id, "echo STALE_LIVE_77\r\n").expect("write stale");
        let dl = Instant::now() + Duration::from_secs(3);
        loop {
            let has_marker = {
                let g = lock_unpoisoned(&mgr.sessions);
                let sh = g.get(&id).unwrap().shared.clone();
                drop(g);
                let st = lock_unpoisoned(&sh.0);
                st.snapshot_string().contains("STALE_LIVE_77")
            };
            if has_marker {
                break;
            }
            assert!(Instant::now() < dl, "stale marker never arrived in buffer");
            thread::sleep(Duration::from_millis(10));
        }

        // Write unrelated response while waiting for STALE_LIVE_77 -> must time out!
        let stale_reply = mgr
            .write_opts(
                &id,
                "echo FRESH_OTHER_88\r\n",
                None,
                Some("STALE_LIVE_77"),
                Some(350),
            )
            .expect("write_opts");
        assert!(
            stale_reply.contains("wait_for timed out"),
            "expected wait_for timeout for stale pre-write marker, got:\n{stale_reply}"
        );
        assert!(
            stale_reply.contains("FRESH_OTHER_88"),
            "expected FRESH_OTHER_88 in output:\n{stale_reply}"
        );

        // Now actually produce STALE_LIVE_77 post-write -> must match promptly!
        let fresh_reply = mgr
            .write_opts(
                &id,
                "echo STALE_LIVE_77\r\n",
                None,
                Some("STALE_LIVE_77"),
                Some(3_000),
            )
            .expect("fresh write_opts");
        assert!(
            !fresh_reply.contains("wait_for timed out") && fresh_reply.contains("STALE_LIVE_77"),
            "expected fresh STALE_LIVE_77 match, got:\n{fresh_reply}"
        );

        let _ = mgr.kill(&id);
    }

    #[test]
    fn regex_matches_with_min_pos_bounds_find_at_calls_on_large_pre_write_window() {
        let cap = REGEX_SCAN_OVERLAP_BYTES + 2;

        // 1. 16 KiB pre-write ending in READY + unrelated post-write with `(?s).*READY`
        //    (unguarded search_from=0 and guarded search_from=1).
        let mut hay = "a".repeat(16 * 1024);
        hay.push_str("READY\n");
        let min_pos = hay.len();
        hay.push_str("UNRELATED_POST_WRITE\n");
        let m_dot = match parse_wait_for("(?s).*READY").unwrap() {
            WaitForSpec::Regex(m) => m,
            _ => unreachable!(),
        };
        let mut calls = 0usize;
        let hit = regex_matches_with_min_pos_counted(&m_dot, hay.as_bytes(), 0, Some(min_pos), &mut calls);
        assert!(!hit, "stale READY must not match");
        assert!(
            calls <= cap,
            "unbounded scan on (?s).*READY: {calls} find_at calls (cap {cap})"
        );

        let mut guarded = Vec::with_capacity(hay.len() + 1);
        guarded.push(b'x');
        guarded.extend_from_slice(hay.as_bytes());
        let mut calls_g = 0usize;
        let hit_g = regex_matches_with_min_pos_counted(
            &m_dot,
            &guarded,
            1,
            Some(min_pos + 1),
            &mut calls_g,
        );
        assert!(!hit_g, "guarded stale READY must not match");
        assert!(
            calls_g <= cap,
            "unbounded guarded scan on (?s).*READY: {calls_g} find_at calls (cap {cap})"
        );

        // 2. 16 KiB pre-write spaces + READY with `\s*READY`.
        let mut hay_ws = " ".repeat(16 * 1024);
        hay_ws.push_str("READY\n");
        let min_ws = hay_ws.len();
        hay_ws.push_str("OTHER\n");
        let m_ws = match parse_wait_for(r"\s*READY").unwrap() {
            WaitForSpec::Regex(m) => m,
            _ => unreachable!(),
        };
        let mut calls_ws = 0usize;
        let hit_ws = regex_matches_with_min_pos_counted(
            &m_ws,
            hay_ws.as_bytes(),
            0,
            Some(min_ws),
            &mut calls_ws,
        );
        assert!(!hit_ws, "stale ws+READY must not match");
        assert!(
            calls_ws <= cap,
            "unbounded scan on \\s*READY: {calls_ws} find_at calls (cap {cap})"
        );

        // 3. Multi-byte UTF-8 crossing `min_pos - REGEX_SCAN_OVERLAP_BYTES` aligns safely on char boundary.
        let mut hay_zh = "繁".repeat(3000); // 9000 bytes
        hay_zh.push_str("READY\n");
        let min_zh = hay_zh.len();
        hay_zh.push_str("新資料\n");
        let mut calls_zh = 0usize;
        let hit_zh = regex_matches_with_min_pos_counted(
            &m_dot,
            hay_zh.as_bytes(),
            0,
            Some(min_zh),
            &mut calls_zh,
        );
        assert!(!hit_zh, "stale UTF-8 READY must not match");
        assert!(
            calls_zh <= cap,
            "unbounded UTF-8 scan: {calls_zh} find_at calls (cap {cap})"
        );

        // 4. Absolute worst-case regex `a` matching every byte of 16 KiB pre-write -> still <= cap.
        let mut hay_all_a = "a".repeat(16 * 1024);
        let min_a = hay_all_a.len();
        hay_all_a.push('b');
        let m_a = match parse_wait_for("a").unwrap() {
            WaitForSpec::Regex(m) => m,
            _ => unreachable!(),
        };
        let mut calls_a = 0usize;
        let hit_a = regex_matches_with_min_pos_counted(
            &m_a,
            hay_all_a.as_bytes(),
            0,
            Some(min_a),
            &mut calls_a,
        );
        assert!(!hit_a, "stale 'a' must not match");
        assert!(
            calls_a <= cap,
            "worst-case single-byte regex exceeded cap: {calls_a} > {cap}"
        );

        // 5. Cross-write span >2 KiB with no earlier stale match still succeeds on the very first call.
        let mut hay_span = "BEGIN_".to_string();
        hay_span.push_str(&"z".repeat(2200));
        let min_span = hay_span.len();
        hay_span.push_str("_END");
        let m_span = match parse_wait_for("BEGIN_.*_END").unwrap() {
            WaitForSpec::Regex(m) => m,
            _ => unreachable!(),
        };
        let mut calls_span = 0usize;
        let hit_span = regex_matches_with_min_pos_counted(
            &m_span,
            hay_span.as_bytes(),
            0,
            Some(min_span),
            &mut calls_span,
        );
        assert!(hit_span, "cross-write >2 KiB span without prior stale match must hit");
        assert_eq!(calls_span, 1, "expected 1 find_at call for direct cross-write hit");
    }
}
