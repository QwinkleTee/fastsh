//! Native Unix/Linux child-process driver mirroring `runner_win.rs`'s API.
//!
//! Uses POSIX process groups (`process_group(0)` + `kill(-pgid, SIGKILL)`), non-blocking
//! anonymous pipes multiplexed with `poll(2)`, and self-pipe events for deterministic
//! cancellation and orphan-pipe cleanup without Win32 dependencies.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{IntoRawFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use crate::session::Stream;
use crate::shell::OutputTap;

/// Maximum bytes captured per pipe (`stdout` / `stderr`) before truncation.
pub(crate) const MAX_PIPE_CAPTURE_BYTES: usize = 16 * 1024 * 1024;

/// How long output pipes may stay open once the primary process has exited.
const LEFT_OPEN_GRACE: Duration = Duration::from_millis(150);
const POLL_SLICE_MS: i32 = 25;

/// Rough estimate of remaining stack space on the current thread.
#[allow(dead_code)]
pub(crate) fn free_stack_bytes() -> usize {
    2 * 1024 * 1024
}

/// Drops an incomplete trailing UTF-8 byte sequence left by byte-level truncation.
pub(crate) fn trim_truncated_utf8_tail(buf: &mut Vec<u8>) {
    if buf.is_empty() {
        return;
    }
    let check_from = buf.len().saturating_sub(4);
    if let Err(err) = std::str::from_utf8(&buf[check_from..]) {
        if err.error_len().is_none() {
            buf.truncate(check_from + err.valid_up_to());
        }
    }
}

/// Unified owned handle wrapping a raw fd, a manual-reset event pipe, or a process-group handle.
pub struct OwnedHandle(HandleInner);

enum HandleInner {
    Fd(RawFd),
    Event {
        read_fd: RawFd,
        write_fd: RawFd,
        signaled: AtomicBool,
    },
    Job {
        pgid: AtomicI32,
        terminated: AtomicBool,
        leader_alive: AtomicBool,
    },
}

impl OwnedHandle {
    pub(crate) fn from_raw_fd(fd: RawFd) -> Self {
        Self(HandleInner::Fd(fd))
    }

    pub(crate) fn raw_fd(&self) -> Option<RawFd> {
        match &self.0 {
            HandleInner::Fd(fd) => Some(*fd),
            HandleInner::Event { read_fd, .. } => Some(*read_fd),
            HandleInner::Job { .. } => None,
        }
    }

    pub(crate) fn is_signaled(&self) -> bool {
        match &self.0 {
            HandleInner::Event { signaled, .. } => signaled.load(Ordering::Acquire),
            _ => false,
        }
    }

    fn new_job(pgid: i32) -> Self {
        Self(HandleInner::Job {
            pgid: AtomicI32::new(pgid),
            terminated: AtomicBool::new(false),
            leader_alive: AtomicBool::new(true),
        })
    }

    fn mark_leader_exited(&self) {
        if let HandleInner::Job { leader_alive, .. } = &self.0 {
            leader_alive.store(false, Ordering::Release);
        }
    }

    fn pgid(&self) -> Option<i32> {
        match &self.0 {
            HandleInner::Job { pgid, .. } => Some(pgid.load(Ordering::Acquire)),
            _ => None,
        }
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            match &self.0 {
                HandleInner::Fd(fd) => {
                    if *fd >= 0 {
                        libc::close(*fd);
                    }
                }
                HandleInner::Event {
                    read_fd, write_fd, ..
                } => {
                    if *read_fd >= 0 {
                        libc::close(*read_fd);
                    }
                    if *write_fd >= 0 {
                        libc::close(*write_fd);
                    }
                }
                HandleInner::Job { .. } => {}
            }
        }
    }
}

unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set_cloexec(fd: RawFd) {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags >= 0 {
        unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
    }
}

/// Creates a manual-reset event backed by a non-blocking self-pipe.
pub fn create_manual_reset_event() -> Result<OwnedHandle, String> {
    let mut fds = [0 as RawFd; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(format!("pipe() failed: {}", io::Error::last_os_error()));
    }
    set_cloexec(fds[0]);
    set_cloexec(fds[1]);
    let _ = set_nonblocking(fds[0]);
    let _ = set_nonblocking(fds[1]);
    Ok(OwnedHandle(HandleInner::Event {
        read_fd: fds[0],
        write_fd: fds[1],
        signaled: AtomicBool::new(false),
    }))
}

/// Signals a manual-reset event (idempotent, async-safe enough for wakeup threads).
pub fn signal_event(handle: &OwnedHandle) {
    if let HandleInner::Event {
        write_fd, signaled, ..
    } = &handle.0
    {
        if !signaled.swap(true, Ordering::AcqRel) {
            let b: [u8; 1] = [1];
            unsafe {
                let _ = libc::write(*write_fd, b.as_ptr().cast(), 1);
            }
        }
    }
}

/// Result from `run_external`.
pub struct ExternalResult {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated_stdout_bytes: u64,
    pub truncated_stderr_bytes: u64,
    pub exit_code: i32,
    pub reaped_helpers: usize,
    pub timed_out: bool,
}

#[allow(dead_code)]
pub struct SpawnedProcess {
    pub stdin_write: Option<OwnedHandle>,
    pub stdout_read: Option<OwnedHandle>,
    pub stderr_read: Option<OwnedHandle>,
}

static CACHED_PROCESS_ENV: OnceLock<HashMap<OsString, OsString>> = OnceLock::new();

pub fn cached_process_env_ref() -> &'static HashMap<OsString, OsString> {
    CACHED_PROCESS_ENV.get_or_init(|| std::env::vars_os().collect())
}

pub fn cached_process_env() -> HashMap<OsString, OsString> {
    cached_process_env_ref().clone()
}

/// Returns the shebang line (without `#!`) if `file` starts with one.
pub(crate) fn first_line(file: &Path) -> Option<String> {
    let mut f = File::open(file).ok()?;
    let mut buf = [0u8; 256];
    let n = f.read(&mut buf).ok()?;
    if n < 2 || &buf[..2] != b"#!" {
        return None;
    }
    let slice = &buf[2..n];
    let end = memchr::memchr(b'\n', slice).unwrap_or(slice.len());
    let line = String::from_utf8_lossy(&slice[..end]).trim().to_string();
    (!line.is_empty()).then_some(line)
}

/// On Unix the kernel executes `#!` shebangs directly, so pass through unchanged.
pub fn with_interpreter(
    _typed: &str,
    exe: PathBuf,
    args: Vec<OsString>,
    _cwd: &Path,
    _env: &HashMap<OsString, OsString>,
) -> Result<(PathBuf, Vec<OsString>), String> {
    Ok((exe, args))
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111) != 0
}

fn path_env_value(env: &HashMap<OsString, OsString>) -> Option<&OsStr> {
    env.get(OsStr::new("PATH")).map(OsString::as_os_str)
}

/// Resolves an executable by path (if it contains `/`) or by searching `PATH`.
pub fn resolve_executable(
    cmd_name: &OsStr,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
) -> Result<PathBuf, String> {
    let name_bytes = cmd_name.as_bytes();
    if name_bytes.is_empty() {
        return Err("command not found".to_string());
    }
    let name_path = Path::new(cmd_name);
    if name_bytes.contains(&b'/') {
        let candidate = if name_path.is_absolute() {
            name_path.to_path_buf()
        } else {
            cwd.join(name_path)
        };
        if !candidate.exists() {
            return Err(format!("{}: No such file or directory", cmd_name.to_string_lossy()));
        }
        if candidate.is_dir() {
            return Err(format!("{}: Is a directory", cmd_name.to_string_lossy()));
        }
        if !is_executable_file(&candidate) {
            return Err(format!("{}: Permission denied", cmd_name.to_string_lossy()));
        }
        return Ok(candidate);
    }

    if let Some(path_var) = path_env_value(env) {
        for dir in std::env::split_paths(path_var) {
            let search_dir = if dir.as_os_str().is_empty() {
                cwd
            } else {
                dir.as_path()
            };
            let candidate = search_dir.join(name_path);
            if is_executable_file(&candidate) {
                return Ok(candidate);
            }
        }
    }

    Err(format!("{}: command not found", cmd_name.to_string_lossy()))
}

/// Resolves all matching executables along `PATH` (for `which -a`).
pub fn resolve_all_executables(
    cmd_name: &OsStr,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let name_bytes = cmd_name.as_bytes();
    if name_bytes.is_empty() {
        return out;
    }
    let name_path = Path::new(cmd_name);
    if name_bytes.contains(&b'/') {
        let candidate = if name_path.is_absolute() {
            name_path.to_path_buf()
        } else {
            cwd.join(name_path)
        };
        if is_executable_file(&candidate) {
            out.push(candidate);
        }
        return out;
    }

    if let Some(path_var) = path_env_value(env) {
        for dir in std::env::split_paths(path_var) {
            let search_dir = if dir.as_os_str().is_empty() {
                cwd
            } else {
                dir.as_path()
            };
            let candidate = search_dir.join(name_path);
            if is_executable_file(&candidate) && !out.contains(&candidate) {
                out.push(candidate);
            }
        }
    }
    out
}

/// On POSIX, bare command names are never resolved from CWD unless `.` or empty is in `PATH`.
pub(crate) fn only_in_cwd(_exe: &Path, _cwd: &Path, _env: &HashMap<OsString, OsString>) -> bool {
    false
}

/// Maps `resolve_executable` error strings to standard POSIX exit statuses (126 vs 127).
pub fn unresolved_status(message: &str) -> i32 {
    if message.contains("Permission denied") || message.contains("Is a directory") {
        126
    } else {
        127
    }
}

pub(crate) type StreamChunkCb = Box<dyn FnMut(&[u8]) + Send>;

pub(crate) enum PipeSink {
    Capped {
        buf: Vec<u8>,
        max_bytes: usize,
        dropped_bytes: u64,
        skip_utf8_trim: bool,
        tap: Option<(OutputTap, Stream)>,
    },
    Stream(StreamChunkCb),
}

impl PipeSink {
    pub(crate) fn capped(max_bytes: usize) -> Self {
        Self::tapped(max_bytes, None)
    }

    fn tapped(max_bytes: usize, tap: Option<(OutputTap, Stream)>) -> Self {
        Self::Capped {
            buf: Vec::new(),
            max_bytes,
            dropped_bytes: 0,
            skip_utf8_trim: false,
            tap,
        }
    }

    pub(crate) fn stream<F: FnMut(&[u8]) + Send + 'static>(f: F) -> Self {
        Self::Stream(Box::new(f))
    }

    fn push(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        match self {
            Self::Capped {
                buf,
                max_bytes,
                dropped_bytes,
                skip_utf8_trim,
                tap,
            } => {
                if let Some((tap, stream)) = tap {
                    tap.send(*stream, chunk);
                }
                let take = chunk.len().min(max_bytes.saturating_sub(buf.len()));
                buf.extend_from_slice(&chunk[..take]);
                *dropped_bytes += (chunk.len() - take) as u64;
                if !*skip_utf8_trim && memchr::memchr(0, chunk).is_some() {
                    *skip_utf8_trim = true;
                }
            }
            Self::Stream(cb) => cb(chunk),
        }
    }

    pub(crate) fn take_bytes(&mut self) -> Vec<u8> {
        match self {
            Self::Capped {
                buf,
                dropped_bytes,
                skip_utf8_trim,
                ..
            } => {
                if *dropped_bytes > 0 && !*skip_utf8_trim {
                    trim_truncated_utf8_tail(buf);
                }
                std::mem::take(buf)
            }
            Self::Stream(_) => Vec::new(),
        }
    }

    pub(crate) fn dropped_bytes(&self) -> u64 {
        match self {
            Self::Capped { dropped_bytes, .. } => *dropped_bytes,
            Self::Stream(_) => 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChildMode {
    OneShot,
    Session,
}

#[derive(Default)]
pub(crate) struct ChildHooks<'a> {
    pub(crate) on_primary_exit: Option<&'a mut (dyn FnMut(i32) + Send)>,
    pub(crate) on_stdout_eof: Option<&'a mut (dyn FnMut() + Send)>,
    pub(crate) on_stderr_eof: Option<&'a mut (dyn FnMut() + Send)>,
}

impl ChildHooks<'_> {
    fn notify_primary_exit(&mut self, code: i32) {
        if let Some(cb) = self.on_primary_exit.as_mut() {
            cb(code);
        }
    }

    fn notify_pipe_eof(&mut self, is_stdout: bool) {
        if is_stdout {
            if let Some(cb) = self.on_stdout_eof.as_mut() {
                cb();
            }
        } else if let Some(cb) = self.on_stderr_eof.as_mut() {
            cb();
        }
    }
}

pub(crate) struct ChildOutcome {
    pub(crate) exit_code: i32,
    pub(crate) reaped_helpers: usize,
    pub(crate) timed_out: bool,
}

/// Child process driver using POSIX process groups and non-blocking `poll(2)` pipe reads.
pub(crate) struct ManagedChild {
    child: Child,
    stdout_fd: Option<RawFd>,
    stderr_fd: Option<RawFd>,
    stdin_write: Option<OwnedHandle>,
    job: Arc<OwnedHandle>,
    pid: u32,
    ends_helpers: bool,
}

impl ManagedChild {
    pub(crate) fn spawn(
        program: &Path,
        args: &[OsString],
        cwd: &Path,
        env: &HashMap<OsString, OsString>,
        _mode: ChildMode,
    ) -> Result<Self, String> {
        Self::spawn_inner(program, args, cwd, env, None, false)
    }

    pub(crate) fn spawn_with_stdin_file(
        program: &Path,
        args: &[OsString],
        cwd: &Path,
        env: &HashMap<OsString, OsString>,
        stdin_file: Option<File>,
    ) -> Result<Self, String> {
        Self::spawn_inner(program, args, cwd, env, stdin_file, true)
    }

    #[allow(dead_code)]
    pub(crate) fn spawn_cmd_raw(
        command: &str,
        cwd: &Path,
        env: &HashMap<OsString, OsString>,
    ) -> Result<Self, String> {
        let args = vec![OsString::from("-c"), OsString::from(command)];
        Self::spawn_inner(Path::new("/bin/sh"), &args, cwd, env, None, false)
    }

    fn spawn_inner(
        program: &Path,
        args: &[OsString],
        cwd: &Path,
        env: &HashMap<OsString, OsString>,
        stdin_file: Option<File>,
        ends_helpers: bool,
    ) -> Result<Self, String> {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .current_dir(cwd)
            .env_clear()
            .envs(env.iter().map(|(k, v)| (k.as_os_str(), v.as_os_str())))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);

        if let Some(file) = stdin_file {
            cmd.stdin(Stdio::from(file));
        } else {
            cmd.stdin(Stdio::piped());
        }

        let mut child = cmd
            .spawn()
            .map_err(|err| format!("failed to spawn '{}': {err}", program.display()))?;
        let pid = child.id();

        let stdin_write = child
            .stdin
            .take()
            .map(|s| OwnedHandle::from_raw_fd(s.into_raw_fd()));
        let stdout_fd = child.stdout.take().map(|s| {
            let fd = s.into_raw_fd();
            let _ = set_nonblocking(fd);
            fd
        });
        let stderr_fd = child.stderr.take().map(|s| {
            let fd = s.into_raw_fd();
            let _ = set_nonblocking(fd);
            fd
        });

        Ok(Self {
            child,
            stdout_fd,
            stderr_fd,
            stdin_write,
            job: Arc::new(OwnedHandle::new_job(pid as i32)),
            pid,
            ends_helpers,
        })
    }

    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    pub(crate) fn job(&self) -> &Arc<OwnedHandle> {
        &self.job
    }

    pub(crate) fn take_stdin_write(&mut self) -> Option<OwnedHandle> {
        self.stdin_write.take()
    }

    pub(crate) fn drive(
        &mut self,
        mode: ChildMode,
        stdout_sink: &mut PipeSink,
        stderr_sink: &mut PipeSink,
        deadline: Option<Instant>,
        abort: (&AtomicBool, Option<&OwnedHandle>),
        mut hooks: ChildHooks<'_>,
    ) -> ChildOutcome {
        let (abort_flag, abort_event) = abort;
        let mut exit_code: Option<i32> = None;
        let mut exit_time: Option<Instant> = None;
        let mut timed_out = false;
        let mut reaped_helpers = 0usize;
        let mut buf = [0u8; 16 * 1024];

        let close_fd = |slot: &mut Option<RawFd>| {
            if let Some(fd) = slot.take() {
                unsafe { libc::close(fd) };
            }
        };

        loop {
            let aborted = abort_flag.load(Ordering::Acquire)
                || abort_event.is_some_and(OwnedHandle::is_signaled);
            let expired = deadline.is_some_and(|dl| Instant::now() >= dl);

            if (aborted || expired) && !timed_out {
                timed_out = true;
                terminate_job(&self.job, 124);
                let _ = self.child.kill();
                close_fd(&mut self.stdout_fd);
                close_fd(&mut self.stderr_fd);
                if exit_code.is_none() {
                    let _ = self.child.wait();
                    self.job.mark_leader_exited();
                    exit_code = Some(124);
                    hooks.notify_primary_exit(124);
                }
                break;
            }

            if exit_code.is_none() {
                if let Ok(Some(status)) = self.child.try_wait() {
                    let code = status_to_exit_code(status);
                    self.job.mark_leader_exited();
                    exit_code = Some(code);
                    exit_time = Some(Instant::now());
                    hooks.notify_primary_exit(code);
                }
            }

            if exit_code.is_some() && self.stdout_fd.is_none() && self.stderr_fd.is_none() {
                if self.ends_helpers || mode == ChildMode::OneShot {
                    let helpers = live_helper_count(&self.job);
                    if helpers > 0 {
                        terminate_job(&self.job, 1);
                        reaped_helpers = helpers;
                    }
                }
                break;
            }

            // If primary exited and pipes are still held open by a detached helper past grace.
            if let Some(t) = exit_time {
                if mode == ChildMode::OneShot && t.elapsed() >= LEFT_OPEN_GRACE {
                    let helpers = live_helper_count(&self.job);
                    if helpers > 0 {
                        terminate_job(&self.job, 1);
                        reaped_helpers = helpers;
                    }
                    close_fd(&mut self.stdout_fd);
                    close_fd(&mut self.stderr_fd);
                    break;
                }
            }

            let mut pfds = Vec::with_capacity(3);
            let out_idx = self.stdout_fd.map(|fd| {
                let idx = pfds.len();
                pfds.push(libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                });
                idx
            });
            let err_idx = self.stderr_fd.map(|fd| {
                let idx = pfds.len();
                pfds.push(libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                });
                idx
            });
            if let Some(ev_fd) = abort_event.and_then(OwnedHandle::raw_fd) {
                pfds.push(libc::pollfd {
                    fd: ev_fd,
                    events: libc::POLLIN,
                    revents: 0,
                });
            }

            let timeout_ms = match deadline {
                Some(dl) => dl
                    .saturating_duration_since(Instant::now())
                    .as_millis()
                    .clamp(1, POLL_SLICE_MS as u128) as i32,
                None => POLL_SLICE_MS,
            };

            if !pfds.is_empty() {
                unsafe {
                    let _ = libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms);
                }
            } else {
                std::thread::sleep(Duration::from_millis(timeout_ms as u64));
            }

            if let Some(idx) = out_idx {
                if pfds[idx].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                    if let Some(fd) = self.stdout_fd {
                        match drain_nonblocking(fd, stdout_sink, &mut buf) {
                            DrainStatus::Eof => {
                                close_fd(&mut self.stdout_fd);
                                hooks.notify_pipe_eof(true);
                            }
                            DrainStatus::Pending => {}
                        }
                    }
                }
            }
            if let Some(idx) = err_idx {
                if pfds[idx].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                    if let Some(fd) = self.stderr_fd {
                        match drain_nonblocking(fd, stderr_sink, &mut buf) {
                            DrainStatus::Eof => {
                                close_fd(&mut self.stderr_fd);
                                hooks.notify_pipe_eof(false);
                            }
                            DrainStatus::Pending => {}
                        }
                    }
                }
            }
        }

        close_fd(&mut self.stdout_fd);
        close_fd(&mut self.stderr_fd);

        ChildOutcome {
            exit_code: exit_code.unwrap_or(0),
            reaped_helpers,
            timed_out,
        }
    }
}

enum DrainStatus {
    Pending,
    Eof,
}

fn drain_nonblocking(fd: RawFd, sink: &mut PipeSink, buf: &mut [u8]) -> DrainStatus {
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            sink.push(&buf[..n as usize]);
        } else if n == 0 {
            return DrainStatus::Eof;
        } else {
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::WouldBlock => return DrainStatus::Pending,
                io::ErrorKind::Interrupted => continue,
                _ => return DrainStatus::Eof,
            }
        }
    }
}

fn status_to_exit_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .or_else(|| status.signal().map(|sig| 128 + sig))
        .unwrap_or(1)
}

/// Returns the number of live processes in the group (0 or 1+ approximation via `kill(-pgid, 0)`).
pub(crate) fn active_process_count(job: &OwnedHandle) -> Option<u32> {
    let pgid = job.pgid()?;
    if pgid <= 0 {
        return Some(0);
    }
    let alive = unsafe { libc::kill(-pgid, 0) } == 0
        || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
    Some(u32::from(alive))
}

/// Returns how many helper processes remain alive after the leader exited.
pub(crate) fn live_helper_count(job: &OwnedHandle) -> usize {
    let leader_alive = match &job.0 {
        HandleInner::Job { leader_alive, .. } => leader_alive.load(Ordering::Acquire),
        _ => return 0,
    };
    let active = active_process_count(job).unwrap_or(0) as usize;
    active.saturating_sub(usize::from(leader_alive))
}

/// Reads an owned pipe handle to EOF.
#[allow(dead_code)]
pub fn read_pipe_to_end(handle: OwnedHandle) -> Vec<u8> {
    let Some(fd) = handle.raw_fd() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            out.extend_from_slice(&buf[..n as usize]);
        } else if n == 0 {
            break;
        } else {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            break;
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteAbortReason {
    TimedOut,
    Cancelled,
    Shutdown,
    Io,
}

#[derive(Debug)]
pub struct OverlappedWriteError {
    pub bytes_written: usize,
    pub reason: WriteAbortReason,
    pub message: String,
    pub delivery_uncertain: bool,
}

/// Writes all bytes to a pipe handle with stall timeout, cancellation, and shutdown wakeup.
pub fn write_all_handle_overlapped_timeout(
    handle: &OwnedHandle,
    data: &[u8],
    stall_timeout: Duration,
    cancel: Option<&AtomicBool>,
    shutdown_event: Option<&OwnedHandle>,
) -> Result<(), OverlappedWriteError> {
    let Some(fd) = handle.raw_fd() else {
        return Err(OverlappedWriteError {
            bytes_written: 0,
            reason: WriteAbortReason::Io,
            message: "invalid pipe handle".to_string(),
            delivery_uncertain: false,
        });
    };
    let _ = set_nonblocking(fd);
    let mut written = 0usize;
    let mut last_progress = Instant::now();

    while written < data.len() {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(OverlappedWriteError {
                bytes_written: written,
                reason: WriteAbortReason::Cancelled,
                message: "write cancelled".to_string(),
                delivery_uncertain: false,
            });
        }
        if shutdown_event.is_some_and(OwnedHandle::is_signaled) {
            return Err(OverlappedWriteError {
                bytes_written: written,
                reason: WriteAbortReason::Shutdown,
                message: "session shutting down".to_string(),
                delivery_uncertain: false,
            });
        }
        let n = unsafe {
            libc::write(
                fd,
                data[written..].as_ptr().cast(),
                data.len() - written,
            )
        };
        if n > 0 {
            written += n as usize;
            last_progress = Instant::now();
            continue;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() != io::ErrorKind::WouldBlock {
            return Err(OverlappedWriteError {
                bytes_written: written,
                reason: WriteAbortReason::Io,
                message: format!("write failed: {err}"),
                delivery_uncertain: false,
            });
        }
        let remaining = stall_timeout.saturating_sub(last_progress.elapsed());
        if remaining.is_zero() {
            return Err(OverlappedWriteError {
                bytes_written: written,
                reason: WriteAbortReason::TimedOut,
                message: "write stalled past timeout".to_string(),
                delivery_uncertain: false,
            });
        }
        let mut pfd = [libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        }];
        let wait_ms = remaining.as_millis().clamp(1, 25) as i32;
        unsafe {
            let _ = libc::poll(pfd.as_mut_ptr(), 1, wait_ms);
        }
    }
    Ok(())
}

/// Blocking write to a pipe handle.
pub fn write_all_handle(handle: &OwnedHandle, mut data: &[u8]) -> Result<(), String> {
    let Some(fd) = handle.raw_fd() else {
        return Err("invalid pipe handle".to_string());
    };
    while !data.is_empty() {
        let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        if n > 0 {
            data = &data[n as usize..];
        } else {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("pipe write failed: {err}"));
        }
    }
    Ok(())
}

/// Runs an external process in its own process group with capped stdout/stderr capture.
#[allow(clippy::too_many_arguments)]
pub fn run_external<R: Read + Send + 'static>(
    program: &Path,
    args: &[OsString],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    stdin_reader: Option<R>,
    deadline: Option<Instant>,
    abort_flag: &AtomicBool,
    abort_event: Option<&OwnedHandle>,
) -> Result<ExternalResult, String> {
    run_external_with_cap(
        program,
        args,
        cwd,
        env,
        stdin_reader,
        deadline,
        abort_flag,
        abort_event,
        MAX_PIPE_CAPTURE_BYTES,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_external_with_cap<R: Read + Send + 'static>(
    program: &Path,
    args: &[OsString],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    stdin_reader: Option<R>,
    deadline: Option<Instant>,
    abort_flag: &AtomicBool,
    abort_event: Option<&OwnedHandle>,
    max_pipe_bytes: usize,
    tap: Option<&OutputTap>,
) -> Result<ExternalResult, String> {
    if abort_flag.load(Ordering::Relaxed) || deadline.is_some_and(|dl| Instant::now() >= dl) {
        return Ok(ExternalResult {
            stdout: Vec::new(),
            stderr: Vec::new(),
            truncated_stdout_bytes: 0,
            truncated_stderr_bytes: 0,
            exit_code: 124,
            reaped_helpers: 0,
            timed_out: true,
        });
    }

    let mut child = ManagedChild::spawn(program, args, cwd, env, ChildMode::OneShot)?;
    let stdin_handle = child.take_stdin_write();

    let writer_handle = stdin_reader.zip(stdin_handle).map(|(mut reader, stdin)| {
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if write_all_handle(&stdin, &buf[..n]).is_err() {
                    break;
                }
            }
            drop(stdin);
        })
    });

    let mut stdout_sink = PipeSink::tapped(max_pipe_bytes, tap.map(|t| (t.clone(), Stream::Stdout)));
    let mut stderr_sink = PipeSink::tapped(max_pipe_bytes, tap.map(|t| (t.clone(), Stream::Stderr)));

    let outcome = child.drive(
        ChildMode::OneShot,
        &mut stdout_sink,
        &mut stderr_sink,
        deadline,
        (abort_flag, abort_event),
        ChildHooks::default(),
    );

    if let Some(h) = writer_handle {
        let _ = h.join();
    }

    let truncated_stdout_bytes = stdout_sink.dropped_bytes();
    let truncated_stderr_bytes = stderr_sink.dropped_bytes();

    Ok(ExternalResult {
        stdout: stdout_sink.take_bytes(),
        stderr: stderr_sink.take_bytes(),
        truncated_stdout_bytes,
        truncated_stderr_bytes,
        exit_code: outcome.exit_code,
        reaped_helpers: outcome.reaped_helpers,
        timed_out: outcome.timed_out,
    })
}

/// Volume inspection stub for Unix (returns `(mount_root, fs_name, is_refs)`).
pub fn inspect_volume(_path: &Path) -> Option<(String, String, bool)> {
    Some(("/".to_string(), "unix".to_string(), false))
}

/// Terminates an entire process group via `SIGKILL`.
pub fn terminate_job(job: &OwnedHandle, _exit_code: u32) {
    if let HandleInner::Job {
        pgid, terminated, ..
    } = &job.0
    {
        terminated.store(true, Ordering::Release);
        let id = pgid.load(Ordering::Acquire);
        if id > 0 {
            unsafe {
                let _ = libc::kill(-id, libc::SIGKILL);
            }
        }
    }
}

#[allow(dead_code)]
pub fn wait_process_exit(process: &OwnedHandle) -> i32 {
    let _ = process;
    0
}

#[allow(dead_code)]
pub fn spawn_isolated(
    program: &Path,
    args: &[OsString],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
) -> Result<SpawnedProcess, String> {
    let mut child = ManagedChild::spawn(program, args, cwd, env, ChildMode::OneShot)?;
    let stdout_read = child.stdout_fd.take().map(OwnedHandle::from_raw_fd);
    let stderr_read = child.stderr_fd.take().map(OwnedHandle::from_raw_fd);
    Ok(SpawnedProcess {
        stdin_write: child.take_stdin_write(),
        stdout_read,
        stderr_read,
    })
}

#[allow(dead_code)]
pub fn spawn_cmd_raw(
    command: &str,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
) -> Result<SpawnedProcess, String> {
    let mut child = ManagedChild::spawn_cmd_raw(command, cwd, env)?;
    let stdout_read = child.stdout_fd.take().map(OwnedHandle::from_raw_fd);
    let stderr_read = child.stderr_fd.take().map(OwnedHandle::from_raw_fd);
    Ok(SpawnedProcess {
        stdin_write: child.take_stdin_write(),
        stdout_read,
        stderr_read,
    })
}
