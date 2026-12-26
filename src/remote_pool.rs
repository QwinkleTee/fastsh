//! A stdio MCP server leases each WSL/SSH shell to one command at a time.
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::remote::{posix_single_quote, RemoteLaunchPlan};
use crate::runner_win::{
    self, ChildHooks, ChildMode, ExternalResult, ManagedChild, OwnedHandle, PipeSink,
};
use crate::session::Stream;
use crate::shell::OutputTap;

const MAX_WORKERS: usize = 8;
const IDLE: Duration = Duration::from_secs(60);
static POOL: OnceLock<Mutex<Pool>> = OnceLock::new();

#[derive(Default)]
struct Pool {
    idle: Vec<Worker>,
    busy: usize,
    stopped: bool,
}

pub(crate) fn start() {
    let pool = POOL.get_or_init(Default::default);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let mut pool = pool.lock();
            if pool.stopped {
                break;
            }
            pool.idle.retain(Worker::healthy);
        }
    });
}

pub(crate) fn shutdown() {
    if let Some(pool) = POOL.get() {
        let mut pool = pool.lock();
        pool.stopped = true;
        pool.idle.clear();
    }
}

// NUL separates request fields. Arbitrary scripts get a fresh interpreter,
// with no access to the control pipe. Drain both streams before sending the
// status so a late writer can't put bytes into the following response.
const WORKER: &str = r#"
finish() {
    builtin printf '\036%s%03d\037' "$1" "$2"
    builtin printf '\036%s%03d\037' "$1" "$2" >&2
}
finish ready 0
while IFS= read -r -d '' tag && IFS= read -r -d '' mode; do
    if [[ $mode == b ]]; then
        IFS=' ' read -r -d '' -a words || exit 1
        builtin "${words[@]}" </dev/null
        status=$?
    else
        IFS= read -r -d '' script || exit 1
        exec 3> >(cat)
        out=$!
        exec 4> >(cat >&2)
        err=$!
        bash --noprofile --norc -c "$script" </dev/null >&3 2>&4 3>&- 4>&-
        status=$?
        exec 3>&- 4>&-
        wait "$err" "$out" || exit 1
    fi
    finish "$tag" "$status"
done
"#;

// Only stateless builtins with literal words can run in the dispatcher.
// Shell syntax, quoting, substitutions and assignments go to a fresh Bash.
fn literal_builtin(script: &[u8]) -> bool {
    let name = script.split(|&b| b == b' ').next().unwrap_or_default();
    matches!(name, b"echo" | b"pwd" | b"true" | b"false" | b":")
        && script
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b" ./_+-=".contains(b))
}

struct Frame {
    sink: PipeSink,
    pending: Vec<u8>,
    status: Option<i32>,
}

impl Frame {
    fn new(stream: Stream, tap: Option<&OutputTap>) -> Self {
        Self {
            sink: PipeSink::tapped(
                runner_win::MAX_PIPE_CAPTURE_BYTES,
                tap.cloned().map(|tap| (tap, stream)),
            ),
            pending: Vec::new(),
            status: None,
        }
    }

    // Hold only a possible partial delimiter across IOCP completions.
    fn feed(&mut self, prefix: &[u8], chunk: &[u8]) -> Result<(), String> {
        if self.status.is_some() {
            return Err("unexpected data after remote command".into());
        }
        if self.pending.is_empty() && !chunk.contains(&0x1e) {
            self.sink.push(chunk);
            return Ok(());
        }
        self.pending.extend_from_slice(chunk);
        let mut rest = self.pending.as_slice();
        while let Some(at) = memchr::memchr(0x1e, rest) {
            self.sink.push(&rest[..at]);
            rest = &rest[at..];
            let n = rest.len().min(prefix.len());
            if rest[..n] != prefix[..n] {
                self.sink.push(&rest[..1]);
                rest = &rest[1..];
                continue;
            }
            if rest.len() < prefix.len() + 4 {
                let count = rest.len();
                self.pending.drain(..self.pending.len() - count);
                return Ok(());
            }
            let tail = &rest[prefix.len()..];
            if tail.len() != 4 || tail[3] != 0x1f || !tail[..3].iter().all(u8::is_ascii_digit) {
                return Err("invalid remote command status".into());
            }
            self.status = Some(
                tail[..3]
                    .iter()
                    .fold(0, |v, b| v * 10 + i32::from(b - b'0')),
            );
            self.pending.clear();
            return Ok(());
        }
        self.sink.push(rest);
        self.pending.clear();
        Ok(())
    }
}

enum Message {
    Data(Stream, Vec<u8>),
    Exit(i32),
}

struct Worker {
    program: PathBuf,
    args: Vec<OsString>,
    cwd: PathBuf,
    last_use: Instant,
    input: OwnedHandle,
    output: mpsc::Receiver<Message>,
    stop: Arc<AtomicBool>,
    event: Arc<OwnedHandle>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        runner_win::signal_event(&self.event);
    }
}

impl Worker {
    fn healthy(&self) -> bool {
        self.last_use.elapsed() < IDLE
            && matches!(self.output.try_recv(), Err(mpsc::TryRecvError::Empty))
    }

    fn matches(&self, plan: &RemoteLaunchPlan) -> bool {
        self.program == plan.program && self.args == plan.args && self.cwd == plan.host_cwd
    }

    fn spawn(plan: &RemoteLaunchPlan, ssh: bool) -> Result<Self, String> {
        let mut args = plan.args.clone();
        if ssh {
            args.splice(
                0..0,
                [
                    OsString::from("-o"),
                    OsString::from("ServerAliveInterval=15"),
                    OsString::from("-o"),
                    OsString::from("ServerAliveCountMax=2"),
                ],
            );
        }
        let bootstrap = format!(
            "command -v bash >/dev/null 2>&1 || exit 125\nexec bash --noprofile --norc -c {}",
            posix_single_quote(WORKER)
        );
        *args.last_mut().expect("remote bootstrap") = if ssh {
            format!("sh -c {}", posix_single_quote(&bootstrap)).into()
        } else {
            bootstrap.into()
        };
        let mut child = ManagedChild::spawn(
            &plan.program,
            &args,
            &plan.host_cwd,
            &plan.env,
            ChildMode::Session,
        )?;
        let input = child.take_stdin_write().expect("session input");
        let (sender, output) = mpsc::sync_channel(32);
        let stop = Arc::new(AtomicBool::new(false));
        let event = Arc::new(runner_win::create_manual_reset_event()?);
        let pump_stop = stop.clone();
        let pump_event = event.clone();
        std::thread::Builder::new()
            .name("fastsh-remote".into())
            .spawn(move || {
                let sink = |stream| {
                    let sender = sender.clone();
                    PipeSink::stream(move |bytes| {
                        let _ = sender.send(Message::Data(stream, bytes.to_vec()));
                    })
                };
                let outcome = child.drive(
                    ChildMode::Session,
                    &mut sink(Stream::Stdout),
                    &mut sink(Stream::Stderr),
                    None,
                    (&pump_stop, Some(&pump_event)),
                    ChildHooks::default(),
                );
                let _ = sender.send(Message::Exit(outcome.exit_code));
            })
            .map_err(|err| err.to_string())?;
        Ok(Self {
            program: plan.program.clone(),
            args: plan.args.clone(),
            cwd: plan.host_cwd.clone(),
            last_use: Instant::now(),
            input,
            output,
            stop,
            event,
        })
    }

    fn receive(&self, tag: &str, request: &Request<'_>) -> Result<(ExternalResult, bool), String> {
        let prefix = format!("\x1e{tag}");
        let mut stdout = Frame::new(Stream::Stdout, request.tap);
        let mut stderr = Frame::new(Stream::Stderr, request.tap);
        let (code, reusable) = loop {
            if request.cancelled() {
                break (124, false);
            }
            match self.output.recv_timeout(Duration::from_millis(10)) {
                Ok(Message::Data(stream, bytes)) => {
                    let frame = match stream {
                        Stream::Stdout => &mut stdout,
                        Stream::Stderr => &mut stderr,
                    };
                    frame.feed(prefix.as_bytes(), &bytes)?;
                    if let (Some(out), Some(err)) = (stdout.status, stderr.status) {
                        if out != err || out > 255 {
                            return Err("inconsistent remote command status".into());
                        }
                        break (out, true);
                    }
                }
                Ok(Message::Exit(code)) => {
                    stderr
                        .sink
                        .push(b"\nremote channel closed before response completed\n");
                    break (if code == 0 { 1 } else { code }, false);
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err("remote reader stopped".into())
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
            }
        };
        let result = ExternalResult {
            stdout: stdout.sink.take_bytes(),
            stderr: stderr.sink.take_bytes(),
            truncated_stdout_bytes: stdout.sink.dropped_bytes(),
            truncated_stderr_bytes: stderr.sink.dropped_bytes(),
            exit_code: code,
            timed_out: !reusable && request.expired(),
            reaped_helpers: 0,
        };
        Ok((result, reusable))
    }
}

pub(crate) struct Request<'a> {
    pub ssh: bool,
    pub deadline: Option<Instant>,
    pub abort: &'a AtomicBool,
    pub event: Option<&'a OwnedHandle>,
    pub tap: Option<&'a OutputTap>,
}

impl Request<'_> {
    fn expired(&self) -> bool {
        self.deadline.is_some_and(|end| Instant::now() >= end)
    }

    fn cancelled(&self) -> bool {
        self.abort.load(Ordering::Acquire) || self.expired()
    }
}

struct Lease {
    pool: &'static Mutex<Pool>,
    worker: Option<Worker>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut pool = self.pool.lock();
        pool.busy -= 1;
        if let Some(mut worker) = self.worker.take().filter(|_| !pool.stopped) {
            worker.last_use = Instant::now();
            pool.idle.push(worker);
        }
    }
}

// None requests the normal one-shot path. This is safe only before sending
// any of the user's command, including on hosts without a Bash interpreter.
pub(crate) fn try_run(
    plan: &RemoteLaunchPlan,
    request: Request<'_>,
) -> Result<Option<ExternalResult>, String> {
    let Some(pool) = POOL.get() else {
        return Ok(None);
    };
    let Some(script) = &plan.script_stdin else {
        return Ok(None);
    };
    if script.contains(&0) || request.cancelled() {
        return Ok(None);
    }
    let existing = {
        let mut state = pool.lock();
        if state.stopped || state.busy >= MAX_WORKERS {
            return Ok(None);
        }
        state.idle.retain(Worker::healthy);
        let index = state.idle.iter().rposition(|w| w.matches(plan));
        let existing = index.map(|i| state.idle.remove(i));
        if state.busy + state.idle.len() >= MAX_WORKERS {
            state.idle.remove(0);
        }
        state.busy += 1;
        existing
    };
    let mut lease = Lease { pool, worker: None };
    let worker = if let Some(worker) = existing {
        worker
    } else {
        let worker = Worker::spawn(plan, request.ssh)?;
        let handshake_deadline = Instant::now() + Duration::from_secs(30);
        let handshake = Request {
            deadline: Some(
                request
                    .deadline
                    .map_or(handshake_deadline, |d| d.min(handshake_deadline)),
            ),
            tap: None,
            ..request
        };
        let (ready, connected) = worker.receive("ready", &handshake)?;
        if !connected {
            return Ok((ready.exit_code != 125).then_some(ready));
        }
        worker
    };
    let tag = crate::shell::random_name(24)?;
    let mut data = Vec::with_capacity(script.len() + tag.len() + 4);
    data.extend_from_slice(tag.as_bytes());
    data.push(0);
    data.push(if literal_builtin(script) { b'b' } else { b's' });
    data.push(0);
    data.extend_from_slice(script);
    data.push(0);
    if request.cancelled() {
        return Ok(None);
    }
    runner_win::write_all_handle_overlapped_timeout(
        &worker.input,
        &data,
        Duration::from_secs(10),
        Some(request.abort),
        request.event,
    )
    .map_err(|err| format!("remote write failed (delivery uncertain): {}", err.message))?;
    let (result, complete) = worker.receive(&tag, &request)?;
    if complete {
        lease.worker = Some(worker);
    }
    Ok(Some(result))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_preserve_binary_partial_prefix_and_split_status_at_every_byte() {
        let payload = b"text\0\xff\x1epar\x1epartial-no-newline";
        let bytes = [payload.as_slice(), b"\x1epartial-tag042\x1f"].concat();
        for boundary in 0..bytes.len() {
            let mut frame = Frame::new(Stream::Stdout, None);
            frame.feed(b"\x1epartial-tag", &bytes[..boundary]).unwrap();
            assert!(frame.status.is_none());
            frame.feed(b"\x1epartial-tag", &bytes[boundary..]).unwrap();
            assert_eq!(frame.status, Some(42));
            assert_eq!(frame.sink.take_bytes(), payload);
            assert!(frame.feed(b"\x1epartial-tag", b"late").is_err());
        }
    }

    #[test]
    fn malformed_status_and_trailing_output_retire_the_worker() {
        for data in [
            b"\x1etagabc\x1f".as_slice(),
            b"\x1etag000\x1fmore",
            b"\x1etag000!",
        ] {
            let mut frame = Frame::new(Stream::Stderr, None);
            assert!(frame.feed(b"\x1etag", data).is_err());
        }
    }

    #[test]
    fn only_literal_stateless_commands_may_share_dispatcher_state() {
        for script in ["echo ok", "pwd", "false", "echo -n a/b", "true"] {
            assert!(literal_builtin(script.as_bytes()));
        }
        for script in [
            "echo *",
            "echo $PWD",
            "echo a; exit",
            "cd /",
            "echo ~",
            "echo hi\npwd",
            "echo 'words'",
            "export V=1",
            "read v",
            "echo hi >out",
            "echo ok | cat",
        ] {
            assert!(!literal_builtin(script.as_bytes()));
        }
    }

    #[test]
    fn reuse_local_bash_and_discard_on_timeout() {
        // Exercise the actual Windows IOCP transport without credentials or a distro.
        let env = runner_win::cached_process_env();
        let cwd = std::env::temp_dir();
        let Ok(program) = runner_win::resolve_executable(std::ffi::OsStr::new("sh"), &cwd, &env)
        else {
            return;
        };
        if crate::remote::is_wsl_executable(&program) {
            return;
        }
        let mut plan = RemoteLaunchPlan {
            program,
            args: vec!["-c".into(), "unused".into()],
            host_cwd: cwd,
            env,
            script_stdin: None,
        };
        let abort = AtomicBool::new(false);
        let pool = POOL.get_or_init(Default::default);
        let mut execute = |cmd: &str, ms| {
            plan.script_stdin = Some(cmd.as_bytes().to_vec());
            let req = Request {
                ssh: false,
                deadline: Some(Instant::now() + Duration::from_millis(ms)),
                abort: &abort,
                event: None,
                tap: None,
            };
            try_run(&plan, req).unwrap().unwrap()
        };
        let first = execute("echo ok", 10000);
        assert_eq!(
            first.stdout,
            b"ok\n",
            "{}",
            String::from_utf8_lossy(&first.stderr)
        );
        let before = execute("echo \"$PPID\"; pwd", 10000);
        assert_eq!(before.exit_code, 0);
        let changed = execute(
            "cd /; export LEAK=1; printf err >&2; printf end; exit 42",
            10000,
        );
        assert_eq!(changed.stdout, b"end");
        assert_eq!(changed.stderr, b"err");
        assert_eq!(changed.exit_code, 42);
        let after = execute("echo \"$PPID\"; pwd; test -z \"$LEAK\"", 10000);
        assert_eq!(after.stdout, before.stdout);
        assert_eq!(after.exit_code, 0);
        assert_eq!(pool.lock().idle.len(), 1);
        let timeout = execute("sleep 5", 100);
        assert!(timeout.timed_out);
        assert_eq!(timeout.exit_code, 124);
        assert!(pool.lock().idle.is_empty());
        assert_eq!(execute("echo recovered", 10000).stdout, b"recovered\n");
        let mut guard = pool.lock();
        guard.idle[0].last_use -= IDLE;
        guard.idle.retain(Worker::healthy);
        assert!(guard.idle.is_empty());
    }
}
