//! Adapted from GodModeAI2025/fastsh aa07386f (QwinkleTee/fastsh#115, MIT).
//! Native Unix process runner. The owner keeps the group leader waitable until
//! group cleanup is complete, including when a session retains a job handle.
use std::collections::HashMap;
use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::capture::{CappedWriter, ForwardSink, TruncatedStreams, MAX_PIPE_CAPTURE_BYTES};
const FLAG_INTERVAL: Duration = Duration::from_millis(50);
const DRAIN_LIMIT: Duration = Duration::from_millis(150);

pub fn cached_process_env_ref() -> &'static HashMap<OsString, OsString> {
    static ENV: OnceLock<HashMap<OsString, OsString>> = OnceLock::new();
    ENV.get_or_init(|| std::env::vars_os().collect())
}

pub fn cached_process_env() -> HashMap<OsString, OsString> {
    cached_process_env_ref().clone()
}

fn executable_candidates<'a>(
    name: &'a OsStr,
    cwd: &'a Path,
    env: &'a HashMap<OsString, OsString>,
) -> impl Iterator<Item = PathBuf> + 'a {
    let path = if name.as_bytes().contains(&b'/') {
        OsStr::new("") // A single lookup relative to cwd, bypassing PATH.
    } else {
        env.get(OsStr::new("PATH"))
            .map_or(OsStr::new("/usr/bin:/bin"), |p| p.as_os_str())
    };
    let base = std::path::absolute(cwd).ok();
    std::env::split_paths(path).filter_map(move |dir| {
        if name.is_empty() {
            return None;
        }
        let p = base.as_ref()?.join(dir).join(name);
        let c = CString::new(p.as_os_str().as_bytes()).ok()?;
        (p.is_file() && unsafe { libc::access(c.as_ptr(), libc::X_OK) } == 0).then_some(p)
    })
}

pub fn resolve_executable(
    name: &OsStr,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
) -> Result<PathBuf, String> {
    executable_candidates(name, cwd, env)
        .next()
        .ok_or_else(|| format!("{}: command not found", name.to_string_lossy()))
}

pub fn resolve_all_executables(
    name: &OsStr,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
) -> Vec<PathBuf> {
    let mut hits = Vec::new();
    for path in executable_candidates(name, cwd, env) {
        if !hits.contains(&path) {
            hits.push(path);
        }
    }
    hits
}

/// Job handles are shared with session shutdown. Only ManagedChild waits on the PID.
pub struct OwnedHandle(Handle);

enum Handle {
    Job {
        pgid: Mutex<Option<libc::pid_t>>,
        stopping: Arc<AtomicBool>,
    },
    Stdin {
        pipe: File,
        stopping: Arc<AtomicBool>,
    },
    Event {
        reader: UnixStream,
        writer: UnixStream,
        set: AtomicBool,
    },
}

pub fn create_manual_reset_event() -> Result<OwnedHandle, String> {
    let (reader, writer) = UnixStream::pair().map_err(|e| e.to_string())?;
    Ok(OwnedHandle(Handle::Event {
        reader,
        writer,
        set: AtomicBool::new(false),
    }))
}

pub fn signal_event(handle: &OwnedHandle) {
    if let Handle::Event { writer, set, .. } = &handle.0 {
        if !set.swap(true, Ordering::Release) {
            // Persistent EOF wakes every waiter, including those registered later.
            let _ = writer.shutdown(Shutdown::Write);
        }
    }
}

fn cancelled(flag: &AtomicBool, event: Option<&OwnedHandle>) -> bool {
    flag.load(Ordering::Acquire)
        || matches!(event.map(|e| &e.0), Some(Handle::Event { set, .. }) if set.load(Ordering::Acquire))
}

fn kill_group(pgid: libc::pid_t) {
    // process_group(0) made the spawned PID the group ID. Never pass 0 or -1 to kill.
    if pgid > 1 {
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
            // A group leader can join another group in the same login session.
            // Its unreaped PID still identifies our child in that case.
            libc::kill(pgid, libc::SIGKILL);
        }
    }
}

pub fn terminate_job(job: &OwnedHandle, _exit_code: u32) {
    if let Handle::Job { pgid, stopping } = &job.0 {
        let guard = pgid.lock().unwrap_or_else(|e| e.into_inner());
        stopping.store(true, Ordering::Release);
        if let Some(pid) = *guard {
            kill_group(pid);
        }
    }
}

pub fn write_all_handle(handle: &OwnedHandle, mut data: &[u8]) -> Result<(), String> {
    let Handle::Stdin { pipe, stopping } = &handle.0 else {
        return Err("not a stdin handle".into());
    };
    let mut pipe = pipe;
    while !data.is_empty() {
        if stopping.load(Ordering::Acquire) {
            return Err("child stdin is closed".into());
        }
        match pipe.write(data) {
            Ok(0) => return Err("child stdin wrote zero bytes".into()),
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                // A descendant can leave the group and keep stdin open. Check shutdown
                // between waits so session kill can still acquire the caller's stdin lock.
                let mut fd = libc::pollfd {
                    fd: pipe.as_raw_fd(),
                    events: libc::POLLOUT,
                    revents: 0,
                };
                if unsafe { libc::poll(&mut fd, 1, FLAG_INTERVAL.as_millis() as i32) } < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::Interrupted {
                        return Err(e.to_string());
                    }
                }
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

pub(crate) type StreamChunkCb = Box<dyn FnMut(&[u8]) + Send>;

/// Sink for child pipe reads (`run_external` uses `Capped`, shell pipelines use
/// `Forward`, `session.rs` uses `Stream`).
pub(crate) enum PipeSink {
    Capped(CappedWriter),
    Forward(ForwardSink),
    Stream(StreamChunkCb),
}

impl PipeSink {
    pub(crate) fn capped(max_bytes: usize) -> Self {
        Self::Capped(CappedWriter::new(max_bytes))
    }

    pub(crate) fn stream<F: FnMut(&[u8]) + Send + 'static>(f: F) -> Self {
        Self::Stream(Box::new(f))
    }

    fn push(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        match self {
            Self::Capped(writer) => writer.push(chunk),
            Self::Forward(sink) => sink.push(chunk),
            Self::Stream(cb) => cb(chunk),
        }
    }

    fn into_bytes(self) -> Vec<u8> {
        match self {
            Self::Capped(writer) => writer.into_vec(),
            Self::Forward(_) | Self::Stream(_) => Vec::new(),
        }
    }

    /// Delivers anything a forwarding sink still holds.
    pub(crate) fn finish(self) -> std::io::Result<()> {
        match self {
            Self::Forward(sink) => sink.finish(),
            Self::Capped(_) | Self::Stream(_) => Ok(()),
        }
    }

    fn was_truncated(&self) -> bool {
        match self {
            Self::Capped(writer) => writer.was_truncated(),
            Self::Forward(_) | Self::Stream(_) => false,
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

pub(crate) struct ChildOutcome {
    pub(crate) exit_code: i32,
    pub(crate) reaped_helpers: usize,
    pub(crate) timed_out: bool,
}

pub struct ExternalResult {
    pub(crate) truncated: TruncatedStreams,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
    pub reaped_helpers: usize,
    pub timed_out: bool,
}

fn cvt(rc: i32) -> io::Result<i32> {
    if rc == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

#[cfg(target_os = "macos")]
struct Queue(OwnedFd);

#[cfg(target_os = "macos")]
impl Queue {
    fn new() -> io::Result<Self> {
        let fd = unsafe { OwnedFd::from_raw_fd(cvt(libc::kqueue())?) };
        cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
        Ok(Self(fd))
    }

    fn watch(&self, ident: usize, filter: i16, flags: u16, fflags: u32) -> io::Result<()> {
        let event = libc::kevent {
            ident,
            filter,
            flags: flags | libc::EV_ADD,
            fflags,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        cvt(unsafe {
            libc::kevent(
                self.0.as_raw_fd(),
                &event,
                1,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        })?;
        Ok(())
    }

    fn next(&self, timeout: Duration) -> io::Result<Option<libc::kevent>> {
        let ts = libc::timespec {
            tv_sec: timeout.as_secs() as _,
            tv_nsec: timeout.subsec_nanos() as _,
        };
        let mut event = std::mem::MaybeUninit::uninit();
        let n = cvt(unsafe {
            libc::kevent(
                self.0.as_raw_fd(),
                std::ptr::null(),
                0,
                event.as_mut_ptr(),
                1,
                &ts,
            )
        })?;
        Ok((n == 1).then(|| unsafe { event.assume_init() }))
    }
}

/// WNOWAIT leaves the zombie in place, pinning the PID/PGID until cleanup.
fn primary_status(pid: u32) -> io::Result<Option<i32>> {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    cvt(unsafe {
        libc::waitid(
            libc::P_PID,
            pid,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    })?;
    #[cfg(target_os = "macos")]
    let (returned_pid, status) = (info.si_pid, info.si_status);
    #[cfg(target_os = "linux")]
    // waitid initialized the SIGCHLD fields (or left them zero on WNOHANG).
    let (returned_pid, status) = unsafe { (info.si_pid(), info.si_status()) };
    Ok((returned_pid != 0).then_some(if info.si_code == libc::CLD_EXITED {
        status
    } else {
        128 + status
    }))
}

#[cfg(target_os = "macos")]
// libproc reports group members as a snapshot. Grandchildren are reaped by
// their new parent; we report the number of helpers targeted for termination.
fn helper_count(pid: libc::pid_t) -> usize {
    let mut pids = vec![0 as libc::pid_t; 16];
    loop {
        let n = unsafe {
            libc::proc_listpgrppids(
                pid,
                pids.as_mut_ptr().cast(),
                std::mem::size_of_val(pids.as_slice()) as i32,
            )
        }
        .max(0) as usize;
        if n < pids.len() {
            return pids[..n].iter().filter(|&&p| p != pid && p > 0).count();
        }
        pids.resize(pids.len() * 2, 0);
    }
}

#[cfg(target_os = "linux")]
struct LinuxEvents {
    exit: Option<OwnedFd>,
}

#[cfg(target_os = "linux")]
impl LinuxEvents {
    fn new(pid: u32) -> Self {
        // pidfds are available since 5.3. Older kernels and restricted containers
        // still use waitid(WNOWAIT), with bounded polling for a quiet child.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
        Self {
            exit: (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd as i32) }),
        }
    }

    fn wait(
        &self,
        stdout: Option<&std::process::ChildStdout>,
        stderr: Option<&std::process::ChildStderr>,
        event: Option<&OwnedHandle>,
        await_exit: bool,
        timeout: Duration,
    ) -> io::Result<[Option<i32>; 2]> {
        let cancel = match event {
            Some(OwnedHandle(Handle::Event { reader, .. })) => reader.as_raw_fd(),
            _ => -1,
        };
        let exit = self.exit.as_ref().filter(|_| await_exit).map_or(-1, AsRawFd::as_raw_fd);
        let mut fds = [
            stdout.map_or(-1, AsRawFd::as_raw_fd),
            stderr.map_or(-1, AsRawFd::as_raw_fd),
            cancel,
            exit,
        ].map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
        let wait = if await_exit && exit == -1 {
            timeout.min(Duration::from_millis(8))
        } else {
            timeout
        };
        // poll also wakes on HUP/ERR; drain both ready pipes before checking
        // cancellation again, so a busy stdout cannot starve stderr.
        let ms = wait.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
        cvt(unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) })?;
        Ok(std::array::from_fn(|i| (fds[i].revents != 0).then_some(fds[i].fd)))
    }
}

// Linux has no libproc process-group query. When a pipe still has writers,
// count only processes in our child's group, without opening process files.
#[cfg(target_os = "linux")]
fn helper_count(pid: libc::pid_t) -> usize {
    let Ok(entries) = std::fs::read_dir("/proc") else { return 0 };
    entries.filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str()?.parse::<libc::pid_t>().ok())
        .filter(|&member| member > 1 && member != pid && unsafe { libc::getpgid(member) } == pid)
        .count()
}

pub(crate) struct ManagedChild {
    child: Child,
    job: Arc<OwnedHandle>,
    stdin: Option<OwnedHandle>,
    #[cfg(target_os = "macos")]
    queue: Queue,
    #[cfg(target_os = "linux")]
    events: LinuxEvents,
}

impl ManagedChild {
    pub(crate) fn spawn(
        program: &Path,
        args: &[OsString],
        cwd: &Path,
        env: &HashMap<OsString, OsString>,
    ) -> Result<Self, String> {
        #[cfg(target_os = "macos")]
        let queue = Queue::new().map_err(|e| e.to_string())?;
        let resolved;
        let program = if program.is_absolute() {
            program
        } else {
            resolved = resolve_executable(program.as_os_str(), cwd, env)?;
            &resolved
        };
        let mut child = Command::new(program)
            .args(args)
            .env_clear()
            .envs(env)
            .current_dir(cwd)
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("{}: {e}", program.display()))?;
        let stopping = Arc::new(AtomicBool::new(false));
        let job = Arc::new(OwnedHandle(Handle::Job {
            pgid: Mutex::new(Some(child.id() as i32)),
            stopping: stopping.clone(),
        }));
        let pipe = File::from(OwnedFd::from(child.stdin.take().expect("piped stdin")));
        let fd = pipe.as_raw_fd();
        let child = Self {
            #[cfg(target_os = "linux")]
            events: LinuxEvents::new(child.id()),
            child,
            job,
            stdin: Some(OwnedHandle(Handle::Stdin { pipe, stopping })),
            #[cfg(target_os = "macos")]
            queue,
        };
        // Establish RAII ownership before any fallible post-spawn setup.
        let setup = || -> io::Result<()> {
            let flags = cvt(unsafe { libc::fcntl(fd, libc::F_GETFL) })?;
            cvt(unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) })?;
            #[cfg(target_os = "macos")]
            for fd in [
                child.child.stdout.as_ref().unwrap().as_raw_fd(),
                child.child.stderr.as_ref().unwrap().as_raw_fd(),
            ] {
                child.queue.watch(fd as usize, libc::EVFILT_READ, 0, 0)?;
            }
            #[cfg(target_os = "linux")]
            { Ok(()) }
            #[cfg(target_os = "macos")]
            match child.queue.watch(
                child.pid() as usize,
                libc::EVFILT_PROC,
                libc::EV_ONESHOT,
                libc::NOTE_EXIT,
            ) {
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Ok(()), // already exited
                other => other,
            }
        };
        setup().map_err(|e| format!("child process setup: {e}"))?;
        Ok(child)
    }

    pub(crate) fn spawn_cmd_raw(
        cmd: &str,
        cwd: &Path,
        env: &HashMap<OsString, OsString>,
    ) -> Result<Self, String> {
        Self::spawn(Path::new("/bin/sh"), &["-c".into(), cmd.into()], cwd, env)
    }

    pub(crate) fn pid(&self) -> u32 {
        self.child.id()
    }
    pub(crate) fn job(&self) -> &Arc<OwnedHandle> {
        &self.job
    }
    pub(crate) fn take_stdin_write(&mut self) -> Option<OwnedHandle> {
        self.stdin.take()
    }

    fn finish(&mut self, count: bool) -> usize {
        let Handle::Job { pgid, stopping } = &self.job.0 else {
            unreachable!()
        };
        let mut guard = pgid.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pid) = guard.take() else { return 0 };
        stopping.store(true, Ordering::Release);
        let helpers = if count { helper_count(pid) } else { 0 };
        kill_group(pid);
        // No other job handle can signal this numeric ID after wait releases it.
        drop(guard);
        let _ = self.child.wait();
        helpers
    }

    pub(crate) fn drive(
        &mut self,
        mode: ChildMode,
        stdout: &mut PipeSink,
        stderr: &mut PipeSink,
        deadline: Option<Instant>,
        abort: (&AtomicBool, Option<&OwnedHandle>),
        mut hooks: ChildHooks<'_>,
    ) -> ChildOutcome {
        let mut output = self.child.stdout.take();
        let mut error = self.child.stderr.take();
        let mut primary = None;
        let mut drain_until = None;
        let mut aborted = false;
        let mut timed_out = false;
        let mut helpers = 0;
        #[cfg(target_os = "macos")]
        if let Some(OwnedHandle(Handle::Event { reader, .. })) = abort.1 {
            // The atomic flag check also works if registration is unavailable.
            let _ = self.queue.watch(
                reader.as_raw_fd() as usize,
                libc::EVFILT_READ,
                libc::EV_ONESHOT,
                0,
            );
        }

        loop {
            if !aborted {
                // Latch the reason before draining. A later deadline cannot turn
                // an earlier caller cancellation into a timeout.
                let cancel = cancelled(abort.0, abort.1);
                if cancel || deadline.is_some_and(|d| Instant::now() >= d) {
                    aborted = true;
                    timed_out = !cancel;
                    helpers += self.finish(true);
                    drain_until = Some(Instant::now() + DRAIN_LIMIT);
                }
            }
            if !aborted && primary.is_none() {
                match primary_status(self.pid()) {
                    Ok(Some(code)) => {
                        primary = Some(code);
                        if let Some(cb) = &mut hooks.on_primary_exit {
                            cb(code);
                        }
                        if mode == ChildMode::OneShot {
                            helpers = self.finish(output.is_some() || error.is_some());
                            drain_until = Some(Instant::now() + DRAIN_LIMIT);
                        }
                    }
                    Ok(None) => {}
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            if (aborted || primary.is_some()) && output.is_none() && error.is_none() {
                break;
            }
            let now = Instant::now();
            if drain_until.is_some_and(|d| d <= now) {
                drain_buffered(output.as_mut(), stdout);
                drain_buffered(error.as_mut(), stderr);
                break;
            }
            let mut wait = FLAG_INTERVAL;
            if let Some(d) = drain_until {
                wait = wait.min(d.saturating_duration_since(now));
            }
            if let Some(d) = deadline.filter(|_| !aborted) {
                wait = wait.min(d.saturating_duration_since(now));
            }
            #[cfg(target_os = "linux")]
            {
                let ready = self.events.wait(
                    output.as_ref(), error.as_ref(), abort.1.filter(|_| !aborted),
                    primary.is_none() && !aborted, wait,
                );
                match ready {
                    Ok([out, err]) => {
                        if let Some(fd) = out {
                            read_ready(fd, &mut output, stdout, &mut hooks.on_stdout_eof);
                        }
                        if let Some(fd) = err {
                            read_ready(fd, &mut error, stderr, &mut hooks.on_stderr_eof);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            #[cfg(target_os = "macos")]
            {
            let event = match self.queue.next(wait) {
                Ok(Some(e)) if e.filter == libc::EVFILT_READ => e,
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            let fd = event.ident as i32;
            read_ready(fd, &mut output, stdout, &mut hooks.on_stdout_eof);
            read_ready(fd, &mut error, stderr, &mut hooks.on_stderr_eof);
            }
        }

        helpers += self.finish(output.is_some() || error.is_some());
        let exit_code = if aborted { 124 } else { primary.unwrap_or(1) };
        if primary.is_none() {
            if let Some(cb) = hooks.on_primary_exit {
                cb(exit_code);
            }
        }
        if output.is_some() {
            if let Some(cb) = hooks.on_stdout_eof {
                cb();
            }
        }
        if error.is_some() {
            if let Some(cb) = hooks.on_stderr_eof {
                cb();
            }
        }
        ChildOutcome {
            exit_code,
            reaped_helpers: helpers,
            timed_out,
        }
    }
}

// On forced close, keep the bytes already in each pipe. Limiting the read to
// this snapshot lets an escaped writer neither delay shutdown nor grow the drain.
fn drain_buffered<R: Read + AsRawFd>(pipe: Option<&mut R>, sink: &mut PipeSink) {
    let Some(reader) = pipe else { return };
    let mut available: libc::c_int = 0;
    if unsafe { libc::ioctl(reader.as_raw_fd(), libc::FIONREAD, &mut available) } < 0
        || available <= 0
    {
        return;
    }
    let mut pending = reader.take(available as u64);
    let mut buf = [0; 16 * 1024];
    loop {
        match pending.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => sink.push(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn read_ready<R: Read + AsRawFd>(
    fd: i32,
    pipe: &mut Option<R>,
    sink: &mut PipeSink,
    eof: &mut Option<&mut (dyn FnMut() + Send)>,
) {
    let Some(reader) = pipe.as_mut().filter(|p| p.as_raw_fd() == fd) else {
        return;
    };
    // This is the only reader. Read one ready chunk to keep both streams and cancellation responsive.
    let mut buf = [0; 16 * 1024];
    match reader.read(&mut buf) {
        Ok(0) => {}
        Ok(n) => {
            sink.push(&buf[..n]);
            return;
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) =>
        {
            return
        }
        Err(_) => {}
    }
    *pipe = None;
    if let Some(cb) = eof.take() {
        cb();
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        self.finish(false);
    }
}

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
    )
}

#[allow(clippy::too_many_arguments)]
fn run_external_with_cap<R: Read + Send + 'static>(
    program: &Path,
    args: &[OsString],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    stdin_reader: Option<R>,
    deadline: Option<Instant>,
    abort_flag: &AtomicBool,
    abort_event: Option<&OwnedHandle>,
    max_pipe_bytes: usize,
) -> Result<ExternalResult, String> {
    let mut stdout_sink = PipeSink::capped(max_pipe_bytes);
    let mut stderr_sink = PipeSink::capped(max_pipe_bytes);
    let outcome = run_external_into(
        program,
        args,
        cwd,
        env,
        stdin_reader,
        deadline,
        abort_flag,
        abort_event,
        &mut stdout_sink,
        &mut stderr_sink,
    )?;
    Ok(ExternalResult {
        truncated: TruncatedStreams {
            stdout: stdout_sink.was_truncated(),
            stderr: stderr_sink.was_truncated(),
        },
        stdout: stdout_sink.into_bytes(),
        stderr: stderr_sink.into_bytes(),
        exit_code: outcome.exit_code,
        reaped_helpers: outcome.reaped_helpers,
        timed_out: outcome.timed_out,
    })
}

/// Runs an external executable, handing its output to caller-owned sinks.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_external_into<R: Read + Send + 'static>(
    program: &Path,
    args: &[OsString],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    stdin_reader: Option<R>,
    deadline: Option<Instant>,
    abort_flag: &AtomicBool,
    abort_event: Option<&OwnedHandle>,
    stdout_sink: &mut PipeSink,
    stderr_sink: &mut PipeSink,
) -> Result<ChildOutcome, String> {
    let cancel = cancelled(abort_flag, abort_event);
    if cancel || deadline.is_some_and(|d| Instant::now() >= d) {
        return Ok(ChildOutcome {
            exit_code: 124,
            reaped_helpers: 0,
            timed_out: !cancel,
        });
    }
    let mut child = ManagedChild::spawn(program, args, cwd, env)?;
    let stdin = child.take_stdin_write().expect("piped stdin");
    if let Some(mut reader) = stdin_reader {
        // A caller-supplied Read can block independently of the child. Never join it on cancellation.
        thread::Builder::new()
            .spawn(move || {
                let mut buf = [0; 16 * 1024];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) if write_all_handle(&stdin, &buf[..n]).is_ok() => {}
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        _ => break,
                    }
                }
            })
            .map_err(|e| format!("start child stdin writer: {e}"))?;
    } else {
        drop(stdin);
    }
    Ok(child.drive(
        ChildMode::OneShot,
        stdout_sink,
        stderr_sink,
        deadline,
        (abort_flag, abort_event),
        ChildHooks::default(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::PermissionsExt;

    fn limit() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    #[test]
    fn resolution_uses_child_path_permissions_and_raw_bytes() {
        let cwd = std::env::temp_dir().join(format!("fastsh-path-{}", std::process::id()));
        std::fs::create_dir(&cwd).unwrap();
        let name = OsString::from("tool�");
        for dir in ["", "blocked", "bin"] {
            let dir = cwd.join(dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join(&name);
            std::fs::write(&path, b"").unwrap();
            let mode = if dir.ends_with("blocked") {
                0o600
            } else {
                0o700
            };
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let env = HashMap::from([("PATH".into(), "blocked:bin::bin".into())]);
        let invalid = OsString::from_vec(b"tool\xff".to_vec());
        assert!(resolve_executable(&invalid, &cwd, &env).is_err());
        assert_eq!(
            resolve_all_executables(&name, &cwd, &env),
            [cwd.join("bin").join(&name), cwd.join(&name)]
        );
        assert_eq!(
            resolve_executable(&name, &cwd, &env).unwrap(),
            cwd.join("bin").join(&name)
        );
        assert!(resolve_executable(OsStr::new("./bin"), &cwd, &env).is_err());
        let only_blocked = HashMap::from([("PATH".into(), "blocked".into())]);
        assert!(resolve_executable(&name, &cwd, &only_blocked).is_err());
        assert!(resolve_executable(cwd.join(&name).as_os_str(), &cwd, &only_blocked).is_ok());
        std::fs::remove_dir_all(cwd).unwrap();
    }

    #[test]
    fn direct_command_preserves_argv_env_cwd_and_binary_stdin() {
        let env = HashMap::from([("TEST_VALUE".into(), "child value".into())]);
        let args = ["-c", r#"printf '%s\n' "$1" "$TEST_VALUE" "${HOME-unset}"; /bin/pwd -P; /bin/cat; printf err >&2; exit 23"#,
                    "sh", "$(exit 99); *"].map(OsString::from);
        let cwd = std::env::temp_dir().canonicalize().unwrap();
        let result = run_external(
            Path::new("/bin/sh"),
            &args,
            &cwd,
            &env,
            Some(io::Cursor::new(b"\0\xff")),
            Some(limit()),
            &AtomicBool::new(false),
            None,
        )
        .unwrap();
        let mut expected = b"$(exit 99); *\nchild value\nunset\n".to_vec();
        expected.extend_from_slice(cwd.as_os_str().as_bytes());
        expected.extend_from_slice(b"\n\0\xff");
        assert_eq!(result.stdout, expected);
        assert_eq!(result.stderr, b"err");
        assert_eq!(result.exit_code, 23);
        assert!(!result.timed_out);
        assert_eq!(result.reaped_helpers, 0);
    }

    #[test]
    fn capped_sinks_drain_both_pipes_and_preserve_exit_status() {
        let mut child = raw("printf 'a日'; /bin/dd if=/dev/zero bs=65536 count=4 2>/dev/null; /bin/dd if=/dev/zero bs=65536 count=4 >&2 2>/dev/null; exit 124");
        let (mut out, mut err) = (PipeSink::capped(3), PipeSink::capped(7));
        let result = child.drive(
            ChildMode::OneShot,
            &mut out,
            &mut err,
            Some(limit()),
            (&AtomicBool::new(false), None),
            ChildHooks::default(),
        );
        assert_eq!(out.into_bytes(), b"a");
        assert_eq!(err.into_bytes(), [0; 7]);
        assert_eq!(result.exit_code, 124);
        assert!(!result.timed_out);
    }

    fn raw(script: &str) -> ManagedChild {
        ManagedChild::spawn_cmd_raw(script, Path::new("/"), cached_process_env_ref()).unwrap()
    }

    #[test]
    fn session_streams_before_exit_and_drains_inherited_pipes() {
        let mut child = raw("printf ready; read -r line; printf '%s' \"$line\" >&2; (sleep .1; printf tail) & exit 7");
        let stdin = child.take_stdin_write().unwrap();
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let captured = bytes.clone();
        let mut out = PipeSink::stream(move |chunk| {
            let mut captured = captured.lock().unwrap();
            captured.extend_from_slice(chunk);
            if captured.as_slice() == b"ready" {
                write_all_handle(&stdin, b"ack\n").unwrap();
            }
        });
        let mut err = PipeSink::capped(100);
        let (mut exits, mut out_eof, mut err_eof) = (Vec::new(), 0, 0);
        let result = child.drive(
            ChildMode::Session,
            &mut out,
            &mut err,
            Some(limit()),
            (&AtomicBool::new(false), None),
            ChildHooks {
                on_primary_exit: Some(&mut |code| exits.push(code)),
                on_stdout_eof: Some(&mut || out_eof += 1),
                on_stderr_eof: Some(&mut || err_eof += 1),
            },
        );
        assert!(!result.timed_out);
        assert_eq!(exits, [7]);
        assert_eq!((out_eof, err_eof), (1, 1));
        assert_eq!(*bytes.lock().unwrap(), b"readytail");
        assert_eq!(err.into_bytes(), b"ack");
    }

    fn assert_group_gone(pgid: u32) {
        let end = limit();
        loop {
            // Signal zero checks existence without sending a signal.
            if unsafe { libc::kill(-(pgid as i32), 0) } == -1
                && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            {
                return;
            }
            assert!(Instant::now() < end, "process group {pgid} survived");
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn oneshot_cleans_background_group_and_retired_job_is_inert() {
        let mut child = raw("sleep 30 & printf done; exit 9");
        let pid = child.pid();
        let job = child.job().clone();
        let mut out = PipeSink::capped(100);
        let result = child.drive(
            ChildMode::OneShot,
            &mut out,
            &mut PipeSink::capped(0),
            Some(limit()),
            (&AtomicBool::new(false), None),
            ChildHooks::default(),
        );
        assert_eq!(result.exit_code, 9);
        assert_eq!(out.into_bytes(), b"done");
        assert_eq!(result.reaped_helpers, 1);
        terminate_job(&job, 1);
        assert_group_gone(pid);
    }

    #[test]
    fn dropping_undriven_child_kills_and_waits_even_with_shared_job() {
        let child = raw("exec sleep 30");
        let pid = child.pid();
        let job = child.job().clone();
        assert_eq!(unsafe { libc::getpgid(pid as i32) }, pid as i32);
        drop(child);
        assert_group_gone(pid);
        terminate_job(&job, 1);
    }

    #[test]
    fn deadline_flag_and_manual_reset_event_each_cancel_idle_group() {
        for cause in ["deadline", "flag", "event"] {
            let mut child = raw("sleep 30 & wait");
            let pid = child.pid();
            let flag = AtomicBool::new(false);
            let event = create_manual_reset_event().unwrap();
            let start = Instant::now();
            let result = thread::scope(|scope| {
                let mut deadline = limit();
                if cause == "deadline" {
                    deadline = start + Duration::from_millis(80);
                } else {
                    scope.spawn(|| {
                        thread::sleep(Duration::from_millis(80));
                        if cause == "flag" {
                            flag.store(true, Ordering::Release);
                        } else {
                            signal_event(&event);
                        }
                    });
                }
                child.drive(
                    ChildMode::OneShot,
                    &mut PipeSink::capped(0),
                    &mut PipeSink::capped(0),
                    Some(deadline),
                    (&flag, (cause == "event").then_some(&event)),
                    ChildHooks::default(),
                )
            });
            assert_eq!(result.timed_out, cause == "deadline", "{cause}");
            assert_eq!(result.exit_code, 124);
            assert!(start.elapsed() < Duration::from_secs(2), "{cause}");
            assert_group_gone(pid);
        }
    }

    #[test]
    fn already_cancelled_request_skips_spawn() {
        let result = run_external::<io::Empty>(
            Path::new("/no-such-executable"),
            &[],
            Path::new("/"),
            &HashMap::new(),
            None,
            None,
            &AtomicBool::new(true),
            None,
        )
        .unwrap();
        assert!(!result.timed_out);
        assert_eq!(result.exit_code, 124);
    }

    #[test]
    fn full_stdin_pipe_and_stdout_pipe_make_progress_together() {
        let payload = vec![0x9a; 512 * 1024];
        let result = run_external(
            Path::new("/bin/cat"),
            &[],
            Path::new("/"),
            &HashMap::new(),
            Some(io::Cursor::new(payload.clone())),
            Some(limit()),
            &AtomicBool::new(false),
            None,
        )
        .unwrap();
        assert_eq!(result.exit_code, 0);
        assert!(result.stdout == payload);
    }

    #[test]
    fn timeout_returns_while_upstream_stdin_is_still_open() {
        let (reader, writer) = io::pipe().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        thread::scope(|scope| {
            scope.spawn(move || {
                let result = run_external(
                    Path::new("/bin/cat"),
                    &[],
                    Path::new("/"),
                    &HashMap::new(),
                    Some(reader),
                    Some(Instant::now() + Duration::from_millis(80)),
                    &AtomicBool::new(false),
                    None,
                );
                let _ = tx.send(result);
            });
            let result = rx.recv_timeout(Duration::from_secs(2));
            drop(writer);
            let result = result.unwrap().unwrap();
            assert!(result.timed_out);
            assert_eq!(result.exit_code, 124);
        });
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn escaped_pipe_holder_cannot_stall_oneshot_or_be_killed_as_a_group_member() {
        let mut child = raw("set -m; (read -r done || :) & printf %s \"$!\"; exit 11");
        let stdin = child.take_stdin_write().unwrap();
        let mut out = PipeSink::capped(64);
        let result = child.drive(
            ChildMode::OneShot,
            &mut out,
            &mut PipeSink::capped(64),
            Some(limit()),
            (&AtomicBool::new(false), None),
            ChildHooks::default(),
        );
        let helper: u32 = std::str::from_utf8(&out.into_bytes())
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(unsafe { libc::getpgid(helper as i32) }, helper as i32);
        assert_eq!(result.exit_code, 11);
        assert_eq!(result.reaped_helpers, 0);
        drop(stdin); // EOF releases the helper in its separate group.
        assert_group_gone(helper);
    }

    #[test]
    fn signalled_child_preserves_both_large_outputs_and_shell_exit_code() {
        let mut child = raw("/bin/dd if=/dev/zero bs=65536 count=4 2>/dev/null; /bin/dd if=/dev/zero bs=65536 count=4 >&2 2>/dev/null; kill -TERM $$");
        let (mut out, mut err) = (
            PipeSink::capped(MAX_PIPE_CAPTURE_BYTES),
            PipeSink::capped(MAX_PIPE_CAPTURE_BYTES),
        );
        let result = child.drive(
            ChildMode::OneShot,
            &mut out,
            &mut err,
            Some(limit()),
            (&AtomicBool::new(false), None),
            ChildHooks::default(),
        );
        assert_eq!(result.exit_code, 128 + libc::SIGTERM);
        assert!(!result.timed_out);
        for bytes in [out.into_bytes(), err.into_bytes()] {
            assert_eq!(bytes.len(), 4 * 65536);
            assert!(bytes.iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn delayed_drain_preserves_bytes_already_buffered_at_exit() {
        let mut child = raw("printf out; printf err >&2");
        let end = limit();
        while primary_status(child.pid()).unwrap().is_none() {
            assert!(Instant::now() < end);
            thread::yield_now();
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let sink = |tx: std::sync::mpsc::Sender<Vec<u8>>| {
            PipeSink::stream(move |bytes| {
                tx.send(bytes.to_vec()).unwrap();
                thread::sleep(DRAIN_LIMIT + Duration::from_millis(10));
            })
        };
        child.drive(
            ChildMode::OneShot,
            &mut sink(tx.clone()),
            &mut sink(tx),
            Some(end),
            (&AtomicBool::new(false), None),
            ChildHooks::default(),
        );
        let mut chunks: Vec<_> = rx.iter().collect();
        chunks.sort();
        assert_eq!(chunks, [b"err", b"out"]);
    }
}
