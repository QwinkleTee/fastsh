use std::collections::{HashMap, VecDeque};
use std::ffi::{OsStr, OsString};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, TryLockError, WaitTimeoutResult};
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CloseReason {
    #[default]
    Open,
    Killed,
    Reaped,
}

impl CloseReason {
    fn is_closed(self) -> bool {
        self != Self::Open
    }

    fn error_message(self, id: &str) -> String {
        match self {
            Self::Reaped => format!("session '{id}' exited and was reaped"),
            Self::Killed | Self::Open => format!("session '{id}' was killed"),
        }
    }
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
    consumer_queue: VecDeque<u64>,
    next_consumer_id: u64,
    close_reason: CloseReason,
    #[cfg(test)]
    on_stdin_blocked: Option<std::sync::mpsc::Sender<()>>,
}

impl SessionOutputState {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: VecDeque::with_capacity(cap),
            ..Self::default()
        }
    }

    fn is_closing(&self) -> bool {
        self.close_reason.is_closed()
    }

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

    /// Extracts an incremental window starting up to `REGEX_SCAN_OVERLAP_BYTES` before `cursor`,
    /// aligned to a UTF-8 char boundary and (when a newline exists in the overlap) to line start.
    /// Returns `(text, prev_byte_or_nl, end_offset, generation)`.
    fn snapshot_window_from(&self, cursor: u64) -> (String, u8, u64, u64) {
        let end = self.end_offset();
        if self.buf.is_empty() || cursor >= end {
            return (String::new(), b'\n', end, self.generation);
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
        let pref = crate::encoding::fallback_preference_from_env_map(None);
        (
            crate::encoding::decode_vec_smart(bytes, pref, true).text,
            prev_byte,
            end,
            self.generation,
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

struct SessionConsumerGuard {
    shared: Arc<(Mutex<SessionOutputState>, Condvar)>,
    ticket: u64,
}

impl Drop for SessionConsumerGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.shared;
        let mut guard = lock_unpoisoned(lock);
        if let Some(pos) = guard.consumer_queue.iter().position(|&t| t == self.ticket) {
            guard.consumer_queue.remove(pos);
        }
        cvar.notify_all();
    }
}

enum ConsumerAcquire {
    Acquired(SessionConsumerGuard),
    TimedOut { exited: bool, exit_code: Option<i32> },
    Cancelled,
    Closing(CloseReason),
}

enum WaitOutcome {
    Done {
        text: String,
        exited: bool,
        exit_code: Option<i32>,
        matched: bool,
    },
    Cancelled,
    Closed(CloseReason),
}

fn reserve_initial_consumer_turn(
    shared: &Arc<(Mutex<SessionOutputState>, Condvar)>,
) -> SessionConsumerGuard {
    let (lock, _) = &**shared;
    let mut guard = lock_unpoisoned(lock);
    let ticket = guard.next_consumer_id;
    guard.next_consumer_id = guard.next_consumer_id.wrapping_add(1);
    guard.consumer_queue.push_back(ticket);
    drop(guard);
    SessionConsumerGuard {
        shared: shared.clone(),
        ticket,
    }
}

fn acquire_consumer_turn(
    shared: &Arc<(Mutex<SessionOutputState>, Condvar)>,
    deadline: Instant,
    cancel: Option<&AtomicBool>,
) -> ConsumerAcquire {
    let (lock, cvar) = &**shared;
    let mut guard = lock_unpoisoned(lock);
    if is_cancelled(cancel) {
        return ConsumerAcquire::Cancelled;
    }
    if guard.is_closing() {
        return ConsumerAcquire::Closing(guard.close_reason);
    }
    // Fast path: when no consumer is active, grant immediately even if `deadline <= now` (e.g. wait_ms=0).
    if guard.consumer_queue.is_empty() {
        let ticket = guard.next_consumer_id;
        guard.next_consumer_id = guard.next_consumer_id.wrapping_add(1);
        guard.consumer_queue.push_back(ticket);
        drop(guard);
        return ConsumerAcquire::Acquired(SessionConsumerGuard {
            shared: shared.clone(),
            ticket,
        });
    }
    if Instant::now() >= deadline {
        return ConsumerAcquire::TimedOut {
            exited: guard.exited,
            exit_code: guard.exit_code,
        };
    }
    let ticket = guard.next_consumer_id;
    guard.next_consumer_id = guard.next_consumer_id.wrapping_add(1);
    guard.consumer_queue.push_back(ticket);
    loop {
        if guard.is_closing() {
            if let Some(pos) = guard.consumer_queue.iter().position(|&t| t == ticket) {
                guard.consumer_queue.remove(pos);
            }
            cvar.notify_all();
            return ConsumerAcquire::Closing(guard.close_reason);
        }
        if is_cancelled(cancel) {
            if let Some(pos) = guard.consumer_queue.iter().position(|&t| t == ticket) {
                guard.consumer_queue.remove(pos);
            }
            cvar.notify_all();
            return ConsumerAcquire::Cancelled;
        }
        if guard.consumer_queue.front() == Some(&ticket) {
            drop(guard);
            return ConsumerAcquire::Acquired(SessionConsumerGuard {
                shared: shared.clone(),
                ticket,
            });
        }
        let now = Instant::now();
        if now >= deadline {
            if let Some(pos) = guard.consumer_queue.iter().position(|&t| t == ticket) {
                guard.consumer_queue.remove(pos);
            }
            cvar.notify_all();
            return ConsumerAcquire::TimedOut {
                exited: guard.exited,
                exit_code: guard.exit_code,
            };
        }
        let rem = deadline.duration_since(now);
        let step = if cancel.is_some() {
            rem.min(Duration::from_millis(25))
        } else {
            rem
        };
        let (ng, _) = wait_timeout_unpoisoned(cvar, guard, step);
        guard = ng;
    }
}

fn write_busy(id: &str, cap_ms: u64) -> String {
    format!(
        "session '{id}' busy: timed out after {cap_ms}ms waiting for another read/write (input not sent); retry later, or omit wait_for/wait_ms/timeout_ms to send without waiting for output"
    )
}

// A writer without an output ticket can still own stdin. Never block on that
// mutex: poll only on contention, with neither the output nor sessions lock held.
fn write_session_input(
    id: &str,
    input: &str,
    stdin: &Mutex<Option<OwnedHandle>>,
    shared: &(Mutex<SessionOutputState>, Condvar),
    budget: Option<(Instant, u64)>,
    cancel: Option<&AtomicBool>,
) -> Result<u64, String> {
    loop {
        let writer = match stdin.try_lock() {
            Ok(guard) => Some(guard),
            Err(TryLockError::Poisoned(err)) => Some(err.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        };
        let state = lock_unpoisoned(&shared.0);
        if is_cancelled(cancel) {
            return Err("session request cancelled".to_string());
        }
        if state.is_closing() {
            return Err(state.close_reason.error_message(id));
        }
        let mut retry = Duration::from_millis(5);
        if let Some((deadline, cap_ms)) = budget {
            let remaining = deadline.saturating_duration_since(Instant::now());
            // An explicit zero allows exactly one uncontended attempt.
            if remaining.is_zero() && (cap_ms != 0 || writer.is_none()) {
                return Err(write_busy(id, cap_ms));
            }
            retry = retry.min(remaining);
        }
        if let Some(writer) = writer {
            let handle = writer
                .as_ref()
                .ok_or_else(|| format!("session '{id}' stdin is closed"))?;
            let cursor = state.end_offset();
            drop(state);
            // Once WriteFile starts we cannot promise to retract the input.
            runner_win::write_all_handle(handle, input.as_bytes())?;
            return Ok(cursor);
        }
        #[cfg(test)]
        if let Some(tx) = &state.on_stdin_blocked {
            let _ = tx.send(());
        }
        drop(state);
        thread::sleep(retry);
    }
}

fn shutdown_session(mut sess: Session, reason: CloseReason) {
    // Mark explicit closing BEFORE terminating so queued/in-flight consumers stop draining
    // and leave the remaining tail strictly for `kill_cap` (distinct from natural process EOF).
    {
        let (lock, cvar) = &*sess.shared;
        let mut guard = lock_unpoisoned(lock);
        if !guard.is_closing() {
            guard.close_reason = reason;
        }
        cvar.notify_all();
    }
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
                    shutdown_session(sess, CloseReason::Reaped);
                }
                return Err(format!(
                    "maximum active sessions ({}) reached; kill or wait for an existing session first",
                    self.max_sessions
                ));
            }
            reaped
        };
        for sess in reaped {
            shutdown_session(sess, CloseReason::Reaped);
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
        self.start_with_root_opts_cancel_cap_inner(
            cmd,
            cwd,
            root,
            wait_for,
            timeout_ms,
            cancel,
            max_output_bytes,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_with_root_opts_cancel_cap_inner(
        &self,
        cmd: &str,
        cwd: Option<&str>,
        root: Option<&Path>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
        max_output_bytes: Option<usize>,
        pre_register_hook: Option<&dyn Fn()>,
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
            Mutex::new(SessionOutputState::with_capacity(4096)),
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

        if let Some(hook) = pre_register_hook {
            hook();
        }

        // Reserve the initial consumer turn BEFORE exposing the session in `self.sessions`
        // so concurrent `read`/`write` calls queue behind `start`'s initial wait.
        let initial_consumer = reserve_initial_consumer_turn(&shared);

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
            shutdown_session(old_sess, CloseReason::Reaped);
        }
        if let Some(rejected) = rejected_session {
            drop(initial_consumer);
            shutdown_session(rejected, CloseReason::Killed);
            return Err(format!(
                "maximum active sessions ({}) reached; kill or wait for an existing session first",
                self.max_sessions
            ));
        }

        // Start the initial wait budget AFTER registration so spawn/validation/probe latency
        // never eats into `timeout_ms` (keep `t0` for the total elapsed footer).
        let wait_t0 = Instant::now();
        let wait_outcome = {
            let _consumer = initial_consumer;
            if let Some(spec) = wait_spec.as_ref() {
                let cap_ms = timeout_ms.unwrap_or(10_000).clamp(50, 30_000);
                let deadline = wait_t0 + Duration::from_millis(cap_ms);
                wait_for_session_condition_deadline(&shared, spec, deadline, None, cancel)
            } else {
                let cap_ms = timeout_ms.unwrap_or(50).min(5_000);
                let deadline = wait_t0 + Duration::from_millis(cap_ms);
                wait_until_output_or_exit_deadline(&shared, deadline, cap_ms > 0, cancel)
            }
        };
        let (initial_output, exited, exit_code, matched) = match wait_outcome {
            WaitOutcome::Cancelled => {
                let _ = self.kill(&id);
                return Err("session request cancelled".to_string());
            }
            WaitOutcome::Closed(reason) => {
                return Err(reason.error_message(&id));
            }
            WaitOutcome::Done {
                text,
                exited,
                exit_code,
                matched,
            } => {
                if is_cancelled(cancel) {
                    let _ = self.kill(&id);
                    return Err("session request cancelled".to_string());
                }
                (text, exited, exit_code, matched)
            }
        };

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
            let deadline = t0 + Duration::from_millis(cap_ms);
            match acquire_consumer_turn(&shared, deadline, cancel) {
                ConsumerAcquire::Cancelled => return Err("session request cancelled".to_string()),
                ConsumerAcquire::Closing(reason) => return Err(reason.error_message(id)),
                ConsumerAcquire::TimedOut { exited, exit_code } => {
                    (String::new(), exited, exit_code, false)
                }
                ConsumerAcquire::Acquired(_consumer) => {
                    match wait_for_session_condition_deadline(&shared, spec, deadline, None, cancel)
                    {
                        WaitOutcome::Cancelled => {
                            return Err("session request cancelled".to_string())
                        }
                        WaitOutcome::Closed(reason) => return Err(reason.error_message(id)),
                        WaitOutcome::Done {
                            text,
                            exited,
                            exit_code,
                            matched,
                        } => (text, exited, exit_code, matched),
                    }
                }
            }
        } else {
            let wait_cap = wait_ms.or(timeout_ms).unwrap_or(0).min(10_000);
            let deadline = t0 + Duration::from_millis(wait_cap);
            match acquire_consumer_turn(&shared, deadline, cancel) {
                ConsumerAcquire::Cancelled => return Err("session request cancelled".to_string()),
                ConsumerAcquire::Closing(reason) => return Err(reason.error_message(id)),
                ConsumerAcquire::TimedOut { exited, exit_code } => {
                    (String::new(), exited, exit_code, true)
                }
                ConsumerAcquire::Acquired(_consumer) => {
                    match wait_until_output_or_exit_deadline(
                        &shared,
                        deadline,
                        wait_cap > 0,
                        cancel,
                    ) {
                        WaitOutcome::Cancelled => {
                            return Err("session request cancelled".to_string())
                        }
                        WaitOutcome::Closed(reason) => return Err(reason.error_message(id)),
                        WaitOutcome::Done {
                            text,
                            exited,
                            exit_code,
                            matched,
                        } => (text, exited, exit_code, matched),
                    }
                }
            }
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
        // Fire-and-forget write (no wait_for/wait_ms/timeout_ms): bypass the output consumer
        // queue so a caller can send stdin to wake a concurrently blocked `read(wait_for)`.
        if wait_for.is_none() && wait_ms.is_none() && timeout_ms.is_none() {
            write_session_input(id, input, &stdin_arc, &shared, None, cancel)?;
            let ms = t0.elapsed().as_millis();
            return Ok(format!(
                "wrote {} bytes to session {id}\n[{ms}ms · session {id} · wrote {} bytes]",
                input.len(),
                input.len()
            ));
        }

        let cap_ms = if wait_spec.is_some() {
            timeout_ms.or(wait_ms).unwrap_or(10_000).clamp(50, 30_000)
        } else {
            wait_ms.or(timeout_ms).unwrap_or(200).min(10_000)
        };
        let deadline = t0 + Duration::from_millis(cap_ms);

        let _consumer = match acquire_consumer_turn(&shared, deadline, cancel) {
            ConsumerAcquire::Cancelled => return Err("session request cancelled".to_string()),
            ConsumerAcquire::Closing(reason) => return Err(reason.error_message(id)),
            ConsumerAcquire::TimedOut { .. } => return Err(write_busy(id, cap_ms)),
            ConsumerAcquire::Acquired(guard) => guard,
        };

        let start_cursor = write_session_input(
            id,
            input,
            &stdin_arc,
            &shared,
            Some((deadline, cap_ms)),
            cancel,
        )?;

        let wait_outcome = if let Some(spec) = wait_spec.as_ref() {
            wait_for_session_condition_deadline(&shared, spec, deadline, Some(start_cursor), cancel)
        } else {
            wait_until_output_or_exit_deadline(&shared, deadline, cap_ms > 0, cancel)
        };
        let (text, exited, exit_code, matched) = match wait_outcome {
            WaitOutcome::Cancelled => return Err("session request cancelled".to_string()),
            WaitOutcome::Closed(reason) => return Err(reason.error_message(id)),
            WaitOutcome::Done {
                text,
                exited,
                exit_code,
                matched,
            } => (text, exited, exit_code, matched),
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
        shutdown_session(sess, CloseReason::Killed);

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
    if guard.exited
        && !(guard.stdout_eof && guard.stderr_eof)
        && !guard.is_closing()
        && !is_cancelled(cancel)
    {
        let drain_dl = Instant::now() + Duration::from_millis(EOF_DRAIN_GRACE_MS);
        while !(guard.stdout_eof && guard.stderr_eof)
            && !guard.is_closing()
            && !is_cancelled(cancel)
        {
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

fn wait_until_output_or_exit_deadline(
    shared: &Arc<(Mutex<SessionOutputState>, Condvar)>,
    deadline: Instant,
    allow_wait: bool,
    cancel: Option<&AtomicBool>,
) -> WaitOutcome {
    let (lock, cvar) = &**shared;
    let mut guard = lock_unpoisoned(lock);
    if allow_wait {
        while guard.buf.is_empty()
            && !guard.is_fully_finished()
            && !guard.is_closing()
            && !is_cancelled(cancel)
        {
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
    if guard.is_closing() {
        return WaitOutcome::Closed(guard.close_reason);
    }
    if is_cancelled(cancel) {
        return WaitOutcome::Cancelled;
    }
    let mut guard = drain_eof_grace(guard, cvar, cancel);
    if guard.is_closing() {
        return WaitOutcome::Closed(guard.close_reason);
    }
    if is_cancelled(cancel) {
        return WaitOutcome::Cancelled;
    }
    let text = guard.drain_string();
    WaitOutcome::Done {
        text,
        exited: guard.exited,
        exit_code: guard.exit_code,
        matched: true,
    }
}

#[cfg(test)]
fn wait_for_session_condition(
    shared: &Arc<(Mutex<SessionOutputState>, Condvar)>,
    spec: &WaitForSpec,
    cap_ms: u64,
    start_cursor: Option<u64>,
    cancel: Option<&AtomicBool>,
) -> (String, bool, Option<i32>, bool) {
    let deadline = Instant::now() + Duration::from_millis(cap_ms);
    match wait_for_session_condition_deadline(shared, spec, deadline, start_cursor, cancel) {
        WaitOutcome::Done {
            text,
            exited,
            exit_code,
            matched,
        } => (text, exited, exit_code, matched),
        WaitOutcome::Cancelled | WaitOutcome::Closed(_) => {
            let guard = lock_unpoisoned(&shared.0);
            (String::new(), guard.exited, guard.exit_code, false)
        }
    }
}

fn wait_for_session_condition_deadline(
    shared: &Arc<(Mutex<SessionOutputState>, Condvar)>,
    spec: &WaitForSpec,
    deadline: Instant,
    start_cursor: Option<u64>,
    cancel: Option<&AtomicBool>,
) -> WaitOutcome {
    wait_for_session_condition_inner(shared, spec, deadline, start_cursor, cancel, None)
}

fn wait_for_session_condition_inner(
    shared: &Arc<(Mutex<SessionOutputState>, Condvar)>,
    spec: &WaitForSpec,
    deadline: Instant,
    start_cursor: Option<u64>,
    cancel: Option<&AtomicBool>,
    after_snapshot_hook: Option<&dyn Fn()>,
) -> WaitOutcome {
    let (lock, cvar) = &**shared;

    match spec {
        WaitForSpec::Port(port) => {
            let addr_v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, *port));
            let addr_v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, *port));
            let mut connected = false;
            loop {
                if is_cancelled(cancel) {
                    return WaitOutcome::Cancelled;
                }
                // Check exited/closing state BEFORE probing loopback so a process that died on EADDRINUSE
                // cannot match a pre-existing or external listener.
                {
                    let guard = lock_unpoisoned(lock);
                    if guard.is_closing() {
                        return WaitOutcome::Closed(guard.close_reason);
                    }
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
                    let (exited, close_reason) = {
                        let g = lock_unpoisoned(lock);
                        (g.exited, g.close_reason)
                    };
                    if close_reason.is_closed() {
                        return WaitOutcome::Closed(close_reason);
                    }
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
                    if guard.is_closing() {
                        return WaitOutcome::Closed(guard.close_reason);
                    }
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
                while !guard.exited && !guard.is_closing() && !is_cancelled(cancel) {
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
                if guard.is_closing() {
                    return WaitOutcome::Closed(guard.close_reason);
                }
                if guard.exited || is_cancelled(cancel) || Instant::now() >= deadline {
                    break;
                }
            }
            let guard = lock_unpoisoned(lock);
            if guard.is_closing() {
                return WaitOutcome::Closed(guard.close_reason);
            }
            if is_cancelled(cancel) {
                return WaitOutcome::Cancelled;
            }
            let mut guard = drain_eof_grace(guard, cvar, cancel);
            if guard.is_closing() {
                return WaitOutcome::Closed(guard.close_reason);
            }
            if is_cancelled(cancel) {
                return WaitOutcome::Cancelled;
            }
            let text = guard.drain_string();
            WaitOutcome::Done {
                text,
                exited: guard.exited,
                exit_code: guard.exit_code,
                matched: connected,
            }
        }
        WaitForSpec::Regex(matcher) => {
            let matched;
            let mut guard = lock_unpoisoned(lock);
            let mut scan_cursor = start_cursor
                .unwrap_or(guard.base_offset)
                .max(guard.base_offset);
            let mut last_gen: Option<u64> = None;
            loop {
                if guard.is_closing() {
                    return WaitOutcome::Closed(guard.close_reason);
                }
                if is_cancelled(cancel) {
                    return WaitOutcome::Cancelled;
                }
                let current_gen = guard.generation;
                if last_gen != Some(current_gen) {
                    let (snap, prev_byte, end_offset, snap_gen) =
                        guard.snapshot_window_from(scan_cursor);
                    last_gen = Some(snap_gen);
                    if !snap.is_empty() {
                        drop(guard);
                        if let Some(hook) = after_snapshot_hook {
                            hook();
                        }
                        let cleaned = output::strip_ansi(&snap);
                        let is_hit = if prev_byte == b'\n' {
                            matcher.is_match(cleaned.as_bytes()).unwrap_or(false)
                        } else {
                            let mut guarded = Vec::with_capacity(cleaned.len() + 1);
                            guarded.push(prev_byte);
                            guarded.extend_from_slice(cleaned.as_bytes());
                            matcher
                                .find_at(&guarded, 1)
                                .ok()
                                .flatten()
                                .is_some()
                        };
                        if is_hit {
                            guard = lock_unpoisoned(lock);
                            if guard.is_closing() {
                                return WaitOutcome::Closed(guard.close_reason);
                            }
                            if is_cancelled(cancel) {
                                return WaitOutcome::Cancelled;
                            }
                            matched = true;
                            break;
                        }
                        scan_cursor = end_offset;
                        guard = lock_unpoisoned(lock);
                        if guard.is_closing() {
                            return WaitOutcome::Closed(guard.close_reason);
                        }
                        if is_cancelled(cancel) {
                            return WaitOutcome::Cancelled;
                        }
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
            if guard.is_closing() {
                return WaitOutcome::Closed(guard.close_reason);
            }
            if is_cancelled(cancel) {
                return WaitOutcome::Cancelled;
            }
            let text = guard.drain_string();
            WaitOutcome::Done {
                text,
                exited: guard.exited,
                exit_code: guard.exit_code,
                matched,
            }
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
            shutdown_session(sess, CloseReason::Killed);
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
        let mut st = SessionOutputState::default();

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
        let mut st = SessionOutputState::default();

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
            Mutex::new(SessionOutputState::default()),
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
            Mutex::new(SessionOutputState::default()),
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
    fn concurrent_write_wait_for_and_read_do_not_steal_each_other_output() {
        let mgr = Arc::new(SessionManager::new());
        let started = mgr
            .start_with_root_opts(
                r#"cmd /Q /K "echo SESS_READY""#,
                None,
                None,
                Some("SESS_READY"),
                Some(5_000),
            )
            .expect("start cmd session");
        let id = started.split_whitespace().nth(1).unwrap().to_string();

        for i in 0..12 {
            let tok = format!("CONC_TOK_{i}");
            let barrier = Arc::new(std::sync::Barrier::new(2));

            let m_w = mgr.clone();
            let id_w = id.clone();
            let tok_w = tok.clone();
            let b_w = barrier.clone();
            let t_w = thread::spawn(move || {
                b_w.wait();
                m_w.write_opts(
                    &id_w,
                    &format!("echo {tok_w}\r\n"),
                    None,
                    Some(&tok_w),
                    Some(2_000),
                )
            });

            let m_r = mgr.clone();
            let id_r = id.clone();
            let b_r = barrier.clone();
            let t_r = thread::spawn(move || {
                b_r.wait();
                m_r.read_opts(&id_r, Some(30), None, None)
            });

            let w_res = t_w.join().unwrap().expect("write should succeed");
            let _r_res = t_r.join().unwrap().expect("read should succeed");
            assert!(
                !w_res.contains("wait_for timed out"),
                "iter {i}: concurrent read stole {tok} causing write timeout:\n{w_res}"
            );
            assert!(
                w_res.contains(&tok),
                "iter {i}: write returned without its own token {tok}:\n{w_res}"
            );
        }

        // Two concurrent write(wait_for) calls on the same session must each receive their own token.
        for i in 0..4 {
            let tok_a = format!("PAR_A_{i}");
            let tok_b = format!("PAR_B_{i}");
            let barrier = Arc::new(std::sync::Barrier::new(2));

            let (ma, ia, ta, ba) = (mgr.clone(), id.clone(), tok_a.clone(), barrier.clone());
            let th_a = thread::spawn(move || {
                ba.wait();
                ma.write_opts(&ia, &format!("echo {ta}\r\n"), None, Some(&ta), Some(3_000))
            });

            let (mb, ib, tb, bb) = (mgr.clone(), id.clone(), tok_b.clone(), barrier.clone());
            let th_b = thread::spawn(move || {
                bb.wait();
                mb.write_opts(&ib, &format!("echo {tb}\r\n"), None, Some(&tb), Some(3_000))
            });

            let ra = th_a.join().unwrap().expect("write A should succeed");
            let rb = th_b.join().unwrap().expect("write B should succeed");
            assert!(
                !ra.contains("wait_for timed out") && ra.contains(&tok_a),
                "write A missed {tok_a}:\n{ra}"
            );
            assert!(
                !rb.contains("wait_for timed out") && rb.contains(&tok_b),
                "write B missed {tok_b}:\n{rb}"
            );
        }

        // Zero-wait poll (`wait_ms=0`) while another consumer holds the turn returns empty without stealing.
        let shared = {
            let g = lock_unpoisoned(&mgr.sessions);
            g.get(&id).unwrap().shared.clone()
        };
        let held = acquire_consumer_turn(&shared, Instant::now() + Duration::from_secs(1), None);
        let held_guard = match held {
            ConsumerAcquire::Acquired(g) => g,
            _ => panic!("expected immediate consumer acquire on idle session"),
        };
        {
            let mut st = lock_unpoisoned(&shared.0);
            st.push_bytes(b"PROTECTED_FOR_HOLDER\n");
        }
        let poll_out = mgr.read_opts(&id, Some(0), None, None).expect("zero-wait read");
        assert!(
            !poll_out.contains("PROTECTED_FOR_HOLDER"),
            "wait_ms=0 poll must not steal holder's buffer: {poll_out}"
        );
        drop(held_guard);
        let holder_after = mgr.read_opts(&id, Some(0), None, None).expect("read after release");
        assert!(
            holder_after.contains("PROTECTED_FOR_HOLDER"),
            "buffer should remain intact for next consumer: {holder_after}"
        );

        // Explicit `write(wait_ms=Some(0))` works on idle session and returns busy error when occupied.
        let idle_zero = mgr
            .write_opts(&id, "echo ZERO_OK\r\n", Some(0), None, None)
            .expect("explicit wait_ms=0 write on idle session should succeed");
        assert!(idle_zero.contains("session"), "got: {idle_zero}");

        // Busy case for explicit `write(wait_ms=Some(0))` (B-3) + actionable busy hint (B-2).
        let busy_holder =
            match acquire_consumer_turn(&shared, Instant::now() + Duration::from_secs(1), None) {
                ConsumerAcquire::Acquired(g) => g,
                _ => panic!("expected acquire for busy zero-wait write test"),
            };
        let err_zero_busy = mgr
            .write_opts(&id, "echo ZERO_BUSY\r\n", Some(0), None, None)
            .expect_err("busy wait_ms=0 write must fail");
        assert!(
            err_zero_busy.contains("busy")
                && err_zero_busy.contains("input not sent")
                && err_zero_busy.contains("omit wait_for/wait_ms/timeout_ms"),
            "unexpected busy zero-wait error: {err_zero_busy}"
        );
        drop(busy_holder);
        let after_zero_busy = mgr
            .write_opts(&id, "echo AFTER_ZERO_CHECK\r\n", None, Some("AFTER_ZERO_CHECK"), Some(3_000))
            .expect("after busy zero-wait check");
        assert!(
            !after_zero_busy.contains("ZERO_BUSY"),
            "busy wait_ms=0 write leaked stdin to child:\n{after_zero_busy}"
        );

        let _ = mgr.kill(&id);
    }

    #[test]
    fn fire_and_forget_write_wakes_blocked_read_and_other_sessions_stay_parallel() {
        let mgr = Arc::new(SessionManager::new());
        let s1 = mgr
            .start_with_root_opts(
                r#"cmd /Q /K "echo S1_READY""#,
                None,
                None,
                Some("S1_READY"),
                Some(5_000),
            )
            .expect("start s1");
        let id1 = s1.split_whitespace().nth(1).unwrap().to_string();

        let s2 = mgr
            .start_with_root_opts(
                r#"cmd /Q /K "echo S2_READY""#,
                None,
                None,
                Some("S2_READY"),
                Some(5_000),
            )
            .expect("start s2");
        let id2 = s2.split_whitespace().nth(1).unwrap().to_string();

        let shared1 = {
            let g = lock_unpoisoned(&mgr.sessions);
            g.get(&id1).unwrap().shared.clone()
        };

        // Start a blocking read(wait_for="WAKE_ME_UP") on s1.
        let m_read = mgr.clone();
        let id1_r = id1.clone();
        let reader = thread::spawn(move || {
            m_read.read_opts(&id1_r, None, Some("WAKE_ME_UP"), Some(5_000))
        });

        // Wait deterministically until reader holds s1's consumer turn.
        let wait_dl = Instant::now() + Duration::from_secs(2);
        while lock_unpoisoned(&shared1.0).consumer_queue.is_empty() {
            assert!(Instant::now() < wait_dl, "reader never acquired consumer turn");
            thread::sleep(Duration::from_millis(5));
        }

        // Other session s2 must stay completely parallel while s1 is blocked.
        let s2_out = mgr
            .write_opts(&id2, "echo OTHER_OK\r\n", None, Some("OTHER_OK"), Some(2_000))
            .expect("s2 write must not block behind s1");
        assert!(s2_out.contains("OTHER_OK") && !s2_out.contains("wait_for timed out"));

        // Fire-and-forget write (no wait_for/wait_ms/timeout_ms) bypasses FIFO and wakes s1 reader.
        let ff_out = mgr
            .write(&id1, "echo WAKE_ME_UP\r\n")
            .expect("fire-and-forget write must bypass FIFO");
        assert!(ff_out.contains("wrote"), "got: {ff_out}");

        let read_out = reader.join().unwrap().expect("reader should finish");
        assert!(
            read_out.contains("WAKE_ME_UP") && !read_out.contains("wait_for timed out"),
            "reader was not woken by fire-and-forget write:\n{read_out}"
        );

        // Initial `start` output must not be stolen by a racing `read` after registration.
        let mgr_start = mgr.clone();
        let t_start = thread::spawn(move || {
            mgr_start.start_with_root_opts(
                r#"cmd /c "ping -n 1 127.0.0.1 >nul & echo START_BANNER_77""#,
                None,
                None,
                Some("START_BANNER_77"),
                Some(5_000),
            )
        });
        let probe_dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < probe_dl {
            let third_id = {
                let g = lock_unpoisoned(&mgr.sessions);
                g.keys()
                    .find(|k| *k != &id1 && *k != &id2)
                    .cloned()
            };
            if let Some(id3) = third_id {
                let _ = mgr.read_opts(&id3, Some(0), None, None);
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        let s3_out = t_start.join().unwrap().expect("start s3");
        assert!(
            s3_out.contains("START_BANNER_77") && !s3_out.contains("wait_for timed out"),
            "start initial output was stolen:\n{s3_out}"
        );
        let id3 = s3_out.split_whitespace().nth(1).unwrap().to_string();

        let _ = mgr.kill(&id1);
        let _ = mgr.kill(&id2);
        let _ = mgr.kill(&id3);
    }

    #[test]
    fn stdin_contention_respects_deadline_zero_wait_and_cancellation_without_delivery() {
        use std::sync::mpsc::channel;

        let mgr = Arc::new(SessionManager::new());
        let started = mgr
            .start_with_root_opts(
                r#"cmd /Q /K "echo INPUT_READY""#,
                None,
                None,
                Some("INPUT_READY"),
                Some(5_000),
            )
            .unwrap();
        let id = started.split_whitespace().nth(1).unwrap().to_owned();
        let (stdin, shared) = {
            let sessions = lock_unpoisoned(&mgr.sessions);
            let session = &sessions[&id];
            (session.stdin_write.clone(), session.shared.clone())
        };
        let bound = Duration::from_secs(2);
        let held = lock_unpoisoned(&stdin);
        for (wait_ms, pattern, should_cancel) in [
            (Some(0), None, false),
            (Some(80), None, false),
            (None, Some("NEVER"), true),
            (None, None, true),
        ] {
            let (blocked, waiting) = channel();
            lock_unpoisoned(&shared.0).on_stdin_blocked = Some(blocked);
            let cancel = Arc::new(AtomicBool::new(false));
            let (tx, rx) = channel();
            let worker = {
                let (mgr, id, flag) = (mgr.clone(), id.clone(), cancel.clone());
                thread::spawn(move || {
                    let result = mgr.write_opts_cancel(
                        &id,
                        "echo FORBIDDEN_INPUT\r\n",
                        wait_ms,
                        pattern,
                        None,
                        Some(&flag),
                    );
                    tx.send(result).unwrap();
                })
            };
            if wait_ms != Some(0) {
                waiting
                    .recv_timeout(bound)
                    .expect("writer did not reach stdin");
                if should_cancel {
                    let state = lock_unpoisoned(&shared.0);
                    assert_eq!(state.consumer_queue.is_empty(), pattern.is_none());
                    cancel.store(true, Ordering::Release);
                }
            }
            let err = rx
                .recv_timeout(bound)
                .expect("writer stuck on stdin")
                .unwrap_err();
            worker.join().unwrap();
            if should_cancel {
                assert!(err.contains("cancelled"), "{err}");
            } else {
                assert!(
                    err.contains("busy") && err.contains("input not sent"),
                    "{err}"
                );
            }
            assert!(lock_unpoisoned(&shared.0).consumer_queue.is_empty());
        }
        drop(held);

        // The zero-budget path must still send when both locks are free.
        let immediate = mgr
            .write_opts(&id, "echo IMMEDIATE_OK\r\n", Some(0), None, None)
            .unwrap();
        let tail = mgr
            .write_opts(&id, "echo END_OK\r\n", None, Some("END_OK"), Some(2_000))
            .unwrap();
        let output = immediate + &tail;
        assert!(
            output.contains("IMMEDIATE_OK") && output.contains("END_OK"),
            "{output}"
        );
        assert!(!output.contains("FORBIDDEN_INPUT"), "{output}");
        mgr.kill(&id).unwrap();
    }

    #[test]
    fn stdin_cursor_includes_output_arriving_during_contention() {
        let mgr = SessionManager::new();
        let started = mgr
            .start_with_root_opts(
                r#"cmd /Q /K "echo CURSOR_READY""#,
                None,
                None,
                Some("CURSOR_READY"),
                Some(5_000),
            )
            .unwrap();
        let id = started.split_whitespace().nth(1).unwrap().to_owned();
        let (stdin, shared) = {
            let sessions = lock_unpoisoned(&mgr.sessions);
            let session = &sessions[&id];
            (session.stdin_write.clone(), session.shared.clone())
        };
        let held = lock_unpoisoned(&stdin);
        let (blocked, waiting) = std::sync::mpsc::channel();
        lock_unpoisoned(&shared.0).on_stdin_blocked = Some(blocked);
        let worker = {
            let (id, stdin, shared) = (id.clone(), stdin.clone(), shared.clone());
            thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(3);
                write_session_input(
                    &id,
                    "echo AFTER_LOCK\r\n",
                    &stdin,
                    &shared,
                    Some((deadline, 3_000)),
                    None,
                )
            })
        };
        waiting.recv_timeout(Duration::from_secs(2)).unwrap();
        let boundary = {
            let mut state = lock_unpoisoned(&shared.0);
            state.push_bytes(b"BEFORE_LOCK\n");
            state.end_offset()
        };
        drop(held);
        assert_eq!(worker.join().unwrap().unwrap(), boundary);
        let text = mgr
            .read_opts(&id, None, Some("AFTER_LOCK"), Some(2_000))
            .unwrap();
        assert!(
            text.contains("BEFORE_LOCK") && text.contains("AFTER_LOCK"),
            "{text}"
        );
        mgr.kill(&id).unwrap();
    }

    #[test]
    fn queued_write_timeout_and_cancel_do_not_send_stdin_and_holder_cancel_preserves_buffer() {
        let mgr = Arc::new(SessionManager::new());
        let started = mgr
            .start_with_root_opts(
                r#"cmd /Q /K "echo Q_READY""#,
                None,
                None,
                Some("Q_READY"),
                Some(5_000),
            )
            .expect("start cmd");
        let id = started.split_whitespace().nth(1).unwrap().to_string();
        let shared = {
            let g = lock_unpoisoned(&mgr.sessions);
            g.get(&id).unwrap().shared.clone()
        };

        // Hold ticket 0 externally so subsequent writes queue deterministically.
        let holder = match acquire_consumer_turn(&shared, Instant::now() + Duration::from_secs(1), None) {
            ConsumerAcquire::Acquired(g) => g,
            _ => panic!("expected acquire"),
        };

        // 1. Queued write that times out must return busy error and NEVER write stdin.
        let err_to = mgr
            .write_opts(&id, "echo NEVER_TIMEOUT_INPUT\r\n", None, Some("NEVER_TIMEOUT_INPUT"), Some(80))
            .expect_err("queued write must time out");
        assert!(
            err_to.contains("busy") && err_to.contains("input not sent"),
            "unexpected timeout error: {err_to}"
        );

        // 2. Queued write that is cancelled must return cancelled error, NEVER write stdin,
        //    and let the next queued write advance once holder releases.
        let cancel_q = Arc::new(AtomicBool::new(false));
        let m_c = mgr.clone();
        let id_c = id.clone();
        let c_flag = cancel_q.clone();
        let th_cancel = thread::spawn(move || {
            m_c.write_opts_cancel(
                &id_c,
                "echo NEVER_CANCEL_INPUT\r\n",
                None,
                Some("NEVER_CANCEL_INPUT"),
                Some(5_000),
                Some(&c_flag),
            )
        });

        let wait_q = Instant::now() + Duration::from_secs(2);
        while lock_unpoisoned(&shared.0).consumer_queue.len() < 2 {
            assert!(Instant::now() < wait_q, "cancelled writer never queued");
            thread::sleep(Duration::from_millis(5));
        }

        // Queue a third write behind the soon-to-be-cancelled write.
        let m_next = mgr.clone();
        let id_next = id.clone();
        let th_next = thread::spawn(move || {
            m_next.write_opts(&id_next, "echo NEXT_OK_99\r\n", None, Some("NEXT_OK_99"), Some(4_000))
        });

        let wait_q3 = Instant::now() + Duration::from_secs(2);
        while lock_unpoisoned(&shared.0).consumer_queue.len() < 3 {
            assert!(Instant::now() < wait_q3, "next writer never queued");
            thread::sleep(Duration::from_millis(5));
        }

        // Cancel the second queued writer, then release ticket 0.
        cancel_q.store(true, Ordering::Relaxed);
        let err_cancel = th_cancel
            .join()
            .unwrap()
            .expect_err("cancelled queued write must error");
        assert!(err_cancel.contains("cancelled"), "got: {err_cancel}");

        drop(holder);
        let next_out = th_next.join().unwrap().expect("next queued write must advance");
        assert!(
            next_out.contains("NEXT_OK_99") && !next_out.contains("wait_for timed out"),
            "next write failed: {next_out}"
        );
        assert!(
            !next_out.contains("NEVER_TIMEOUT_INPUT") && !next_out.contains("NEVER_CANCEL_INPUT"),
            "timed-out or cancelled write leaked stdin to child:\n{next_out}"
        );

        // 3. If the active consumer is cancelled before consuming, buffered data must NOT be drained.
        {
            let mut st = lock_unpoisoned(&shared.0);
            st.push_bytes(b"KEEP_AFTER_CANCEL\n");
        }
        let cancel_holder = Arc::new(AtomicBool::new(false));
        let ch_bg = cancel_holder.clone();
        let bg = thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            ch_bg.store(true, Ordering::Relaxed);
        });
        let res_cancelled = mgr.read_opts_cancel(
            &id,
            None,
            Some("WILL_NOT_APPEAR_XYZ"),
            Some(5_000),
            Some(&cancel_holder),
        );
        bg.join().unwrap();
        assert!(res_cancelled.is_err(), "expected cancelled read error");

        let after_cancel = mgr.read_opts(&id, Some(0), None, None).expect("read after cancel");
        assert!(
            after_cancel.contains("KEEP_AFTER_CANCEL"),
            "cancelled consumer drained unconsumed buffer:\n{after_cancel}"
        );

        let _ = mgr.kill(&id);
    }

    #[test]
    fn kill_during_regex_snapshot_gap_avoids_deadlock_fake_hit_and_duplicate_tail() {
        let mgr = Arc::new(SessionManager::new());
        let started = mgr
            .start_with_root_opts(
                r#"cmd /Q /K "echo KR_READY""#,
                None,
                None,
                Some("KR_READY"),
                Some(5_000),
            )
            .expect("start cmd");
        let id = started.split_whitespace().nth(1).unwrap().to_string();
        let shared = {
            let g = lock_unpoisoned(&mgr.sessions);
            g.get(&id).unwrap().shared.clone()
        };

        // Drain prompt then push a marker that will match regex in the unlocked window.
        let _ = mgr.read_opts(&id, Some(20), None, None);
        {
            let (lock, cvar) = &*shared;
            let mut st = lock_unpoisoned(lock);
            st.push_bytes(b"FINAL_TAIL_TOKEN\n");
            cvar.notify_all();
        }

        let (tx_in_hook, rx_in_hook) = std::sync::mpsc::channel();
        let (tx_resume, rx_resume) = std::sync::mpsc::channel();
        let shared_a = shared.clone();
        let th_a = thread::spawn(move || {
            let spec = parse_wait_for("FINAL_TAIL_TOKEN").unwrap();
            let dl = Instant::now() + Duration::from_secs(5);
            let _guard = match acquire_consumer_turn(&shared_a, dl, None) {
                ConsumerAcquire::Acquired(g) => g,
                _ => panic!("thread A should acquire turn"),
            };
            let hook = || {
                let _ = tx_in_hook.send(());
                let _ = rx_resume.recv_timeout(Duration::from_secs(3));
            };
            wait_for_session_condition_inner(&shared_a, &spec, dl, None, None, Some(&hook))
        });

        rx_in_hook
            .recv_timeout(Duration::from_secs(2))
            .expect("thread A should enter post-snapshot window");

        // Enqueue thread B behind thread A while thread A is paused in regex matching.
        let m_b = mgr.clone();
        let id_b = id.clone();
        let th_b = thread::spawn(move || {
            m_b.write_opts(&id_b, "echo SHOULD_NOT_RUN\r\n", None, Some("SHOULD_NOT_RUN"), Some(5_000))
        });
        let q_dl = Instant::now() + Duration::from_secs(2);
        while lock_unpoisoned(&shared.0).consumer_queue.len() < 2 {
            assert!(Instant::now() < q_dl, "thread B never queued");
            thread::sleep(Duration::from_millis(5));
        }

        // Kill while thread A is in the unlocked regex gap and thread B is queued.
        let t0 = Instant::now();
        let kill_out = mgr.kill(&id).expect("kill must succeed without deadlock");
        let _ = tx_resume.send(());

        let outcome_a = th_a.join().unwrap();
        let res_b = th_b.join().unwrap();
        assert!(t0.elapsed() < Duration::from_secs(3), "kill race took too long");

        assert!(
            matches!(outcome_a, WaitOutcome::Closed(CloseReason::Killed)),
            "thread A must report Closed(Killed) rather than a blank/duplicate hit"
        );
        let err_b = res_b.expect_err("queued thread B must abort on kill");
        assert!(err_b.contains("killed"), "unexpected thread B error: {err_b}");
        assert!(
            kill_out.contains("FINAL_TAIL_TOKEN"),
            "kill must receive the final tail exactly once:\n{kill_out}"
        );
    }

    #[test]
    fn wait_for_dollar_anchor_matches_unterminated_prompt_without_newline() {
        // Documented `$` semantics: `$` matches end-of-current-output even without a trailing
        // newline, which interactive REPL prompts like `PS >` rely on.
        let shared = Arc::new((Mutex::new(SessionOutputState::default()), Condvar::new()));
        {
            let mut st = lock_unpoisoned(&shared.0);
            st.push_bytes(b"PS >");
        }
        let spec = parse_wait_for("^PS >$").unwrap();
        let (out, _, _, matched) = wait_for_session_condition(&shared, &spec, 500, None, None);
        assert!(matched, "expected ^PS >$ to match prompt without trailing newline");
        assert_eq!(out, "PS >");
    }

    #[test]
    fn start_wait_deadline_begins_after_registration_not_before_spawn() {
        let mgr = SessionManager::new();
        // 1. Even if pre-registration work takes 80ms, `start(timeout_ms=60)` without wait_for
        //    must still wait ~60ms AFTER registration (not expire immediately at t0+60ms).
        let after_reg = std::sync::Mutex::new(None::<Instant>);
        let hook = || {
            thread::sleep(Duration::from_millis(80));
            *after_reg.lock().unwrap() = Some(Instant::now());
        };
        let out_quiet = mgr
            .start_with_root_opts_cancel_cap_inner(
                r#"cmd /c "ping -n 2 127.0.0.1 >nul""#,
                None,
                None,
                None,
                Some(60),
                None,
                None,
                Some(&hook),
            )
            .expect("start quiet session");
        let reg_ts = after_reg.lock().unwrap().expect("hook ran");
        let wait_elapsed = reg_ts.elapsed();
        let id1 = out_quiet.split_whitespace().nth(1).unwrap().to_string();
        let _ = mgr.kill(&id1);
        assert!(
            wait_elapsed >= Duration::from_millis(45),
            "start wait expired early (waited only {:?} after registration, expected >= 45ms)",
            wait_elapsed
        );

        // 2. Same 80ms pre-register delay with `cmd /c echo EARLY_77` and `timeout_ms=80` still captures EARLY_77.
        let hook2 = || thread::sleep(Duration::from_millis(80));
        let out_early = mgr
            .start_with_root_opts_cancel_cap_inner(
                r#"cmd /c "echo EARLY_77""#,
                None,
                None,
                None,
                Some(80),
                None,
                None,
                Some(&hook2),
            )
            .expect("start echo session");
        let id2 = out_early.split_whitespace().nth(1).unwrap().to_string();
        let _ = mgr.kill(&id2);
        assert!(
            out_early.contains("EARLY_77"),
            "start missed initial output after pre-register delay:\n{out_early}"
        );
    }

    #[test]
    fn capacity_reap_reports_reaped_instead_of_killed() {
        let mgr = Arc::new(SessionManager::with_max_sessions(1));
        let s1 = mgr
            .start_with_root_opts(r#"cmd /c "echo REAP_DONE""#, None, None, None, Some(500))
            .expect("start s1");
        let id1 = s1.split_whitespace().nth(1).unwrap().to_string();
        let shared1 = {
            let g = lock_unpoisoned(&mgr.sessions);
            g.get(&id1).unwrap().shared.clone()
        };

        // Wait until s1 naturally finishes.
        let dl = Instant::now() + Duration::from_secs(3);
        while !lock_unpoisoned(&shared1.0).is_fully_finished() {
            assert!(Instant::now() < dl, "s1 never exited");
            thread::sleep(Duration::from_millis(10));
        }

        // Hold s1's turn, queue a read, then start s2 to trigger capacity reaping of exited s1.
        let holder =
            match acquire_consumer_turn(&shared1, Instant::now() + Duration::from_secs(1), None) {
                ConsumerAcquire::Acquired(g) => g,
                _ => panic!("expected holder acquire"),
            };
        let m_r = mgr.clone();
        let id1_r = id1.clone();
        let th_r = thread::spawn(move || m_r.read_opts(&id1_r, Some(5_000), None, None));

        let q_dl = Instant::now() + Duration::from_secs(2);
        while lock_unpoisoned(&shared1.0).consumer_queue.len() < 2 {
            assert!(Instant::now() < q_dl, "reader never queued");
            thread::sleep(Duration::from_millis(5));
        }

        let s2 = mgr
            .start_with_root_opts(r#"cmd /Q /K "echo S2_LIVE""#, None, None, Some("S2_LIVE"), Some(5_000))
            .expect("start s2 should reap exited s1");
        let id2 = s2.split_whitespace().nth(1).unwrap().to_string();
        drop(holder);

        let err = th_r.join().unwrap().expect_err("reaped session read should error");
        assert!(
            err.contains("exited and was reaped") && !err.contains("was killed"),
            "expected reaped message, got: {err}"
        );
        let _ = mgr.kill(&id2);
    }
}
