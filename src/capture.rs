//! Bounded byte capture shared by direct builtins, shell pipes and Win32 IOCP.

use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

pub(crate) const MAX_PIPE_CAPTURE_BYTES: usize = 16 * 1024 * 1024;

/// Limit for commands that need their whole piped input in memory.
pub(crate) const MAX_PIPED_INPUT_BYTES: usize = 256 * 1024 * 1024;

/// Buffers piped input, failing instead of exhausting memory or using a prefix.
pub(crate) fn read_piped_input(reader: &mut (impl Read + ?Sized), buf: &mut Vec<u8>) -> io::Result<usize> {
    read_input_with_limit(reader, buf, MAX_PIPED_INPUT_BYTES)
}

fn read_input_with_limit(
    reader: &mut (impl Read + ?Sized),
    buf: &mut Vec<u8>,
    limit: usize,
) -> io::Result<usize> {
    let read = reader.take(limit as u64 + 1).read_to_end(buf)?;
    if read > limit {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            format!("piped input exceeds {limit} bytes; write it to a file or filter it first"),
        ));
    }
    Ok(read)
}

/// Loss observed at any capture boundary during a command. Never insert
/// warning text into an intermediate stream or into redirected stdout.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct TruncatedStreams {
    pub stdout: bool,
    pub stderr: bool,
}

impl TruncatedStreams {
    pub(crate) fn append_warning(self, stderr: &mut String) {
        let streams = match (self.stdout, self.stderr) {
            (false, false) => return,
            (true, false) => "stdout",
            (false, true) => "stderr",
            (true, true) => "stdout and stderr",
        };
        if !stderr.is_empty() && !stderr.ends_with('\n') {
            stderr.push('\n');
        }
        let _ = writeln!(
            stderr,
            "[fastsh: {streams} truncated at {MAX_PIPE_CAPTURE_BYTES} bytes per stream; output is incomplete]"
        );
    }
}

/// Retain a prefix, but consume every chunk so producers can drain to EOF.
pub(crate) struct CappedWriter {
    buf: Vec<u8>,
    cap: usize,
    truncated: bool,
}

impl CappedWriter {
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            buf: Vec::new(),
            cap,
            truncated: false,
        }
    }

    pub(crate) fn push(&mut self, chunk: &[u8]) {
        let take = chunk.len().min(self.cap - self.buf.len());
        self.buf.extend_from_slice(&chunk[..take]);
        if take < chunk.len() {
            self.truncated = true;
        }
    }

    #[cfg(test)]
    fn into_raw_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Before decoding, discard only a partial UTF-8 suffix caused by the cap.
    /// Invalid bytes elsewhere must still reach the legacy/binary decoder.
    pub(crate) fn into_vec(mut self) -> Vec<u8> {
        // A partial UTF-8 code point cannot end in ASCII. Avoid validating
        // the entire capture for the common case of a truncated plain log.
        if self.truncated && self.buf.last().is_some_and(|byte| !byte.is_ascii()) {
            if let Err(err) = std::str::from_utf8(&self.buf) {
                if err.error_len().is_none() {
                    self.buf.truncate(err.valid_up_to());
                }
            }
        }
        self.buf
    }

    pub(crate) fn was_truncated(&self) -> bool {
        self.truncated
    }
}

impl Write for CappedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.push(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Chunks queued between the process driver and a slow downstream reader.
const FORWARD_QUEUE_CHUNKS: usize = 64;

// A generic Write cannot be interrupted inside a system call. Keep its
// permit until it really returns, even if the command has stopped waiting.
// Batch concurrency tops out at 32 jobs. Budget a stdout/stderr pair for
// each. Multiple batches or longer pipelines may need more: fail explicitly
// instead of queuing behind a writer that needs this very output drained.
static FORWARD_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(64);
// Keep two stream pairs warm, not the peak batch thread count.
const MAX_IDLE_WRITERS: usize = 4;
const FORWARD_POLL: Duration = Duration::from_millis(5);
type ForwardJob = Box<dyn FnOnce() + Send>;
static IDLE_WRITERS: parking_lot::Mutex<Vec<SyncSender<ForwardJob>>> =
    parking_lot::const_mutex(Vec::new());

// Reuse a few idle threads for ordinary buffered writes. Each idle mailbox
// is handed to exactly one caller and has room for its job without waiting.
fn submit_forward(mut job: ForwardJob) -> io::Result<()> {
    let idle = IDLE_WRITERS.lock().pop();
    if let Some(idle) = idle {
        return idle.try_send(job).map_err(|_| io::Error::other("forward writer stopped"));
    }
    thread::Builder::new()
        .name("fastsh-forward".into())
        .spawn(move || {
            let (ready, jobs) = sync_channel(1);
            loop {
                job();
                {
                    let mut idle = IDLE_WRITERS.lock();
                    if idle.len() >= MAX_IDLE_WRITERS {
                        return;
                    }
                    idle.push(ready.clone());
                }
                let Ok(next) = jobs.recv() else { return };
                job = next;
            }
        })
        .map(drop)
}

struct ForwardWriter {
    abandoned: Arc<AtomicBool>,
    done: Receiver<io::Result<()>>,
}

impl ForwardWriter {
    fn start(
        mut out: Box<dyn Write + Send>,
        head: Vec<u8>,
        tail: Option<Receiver<Vec<u8>>>,
    ) -> io::Result<Self> {
        let slot = FORWARD_SLOTS
            .try_acquire()
            .map_err(|_| io::Error::other("too many pending pipe writes"))?;
        let abandoned = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&abandoned);
        let (send, done) = sync_channel(1);
        submit_forward(Box::new(move || {
            // One writer owns the buffered prefix and its FIFO tail. Recheck
            // abandonment between short writes as well as between chunks.
            let mut chunks = std::iter::once(head).chain(tail.into_iter().flatten());
            let result: io::Result<()> = chunks.try_for_each(|chunk| {
                let mut rest = chunk.as_slice();
                while !rest.is_empty() {
                    if stop.load(Ordering::Acquire) {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    match out.write(&rest[..rest.len().min(64 * 1024)]) {
                        Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                        Ok(n) => rest = &rest[n..],
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                Ok(())
            });
            drop(chunks);
            drop(out);
            drop(slot);
            let _ = send.send(result);
        }))?;
        Ok(Self { abandoned, done })
    }

    fn wait(self, stop: &dyn Fn() -> bool) -> io::Result<()> {
        // Give ready output priority, including partial output on cancellation.
        // Poll the caller's existing stop condition, not a fresh drain timeout.
        loop {
            match self.done.recv_timeout(FORWARD_POLL) {
                Ok(result) => return result,
                Err(RecvTimeoutError::Timeout) if stop() => {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(io::Error::other("forward writer stopped"));
                }
            }
        }
    }
}

impl Drop for ForwardWriter {
    fn drop(&mut self) {
        self.abandoned.store(true, Ordering::Release);
    }
}

type ForwardStream = (SyncSender<Vec<u8>>, io::Result<ForwardWriter>);

/// Lossless hand-off of one child stream to the next pipe or redirect.
///
/// Output up to `cap` is held until the child exits, so cache invalidation and
/// stdout-before-stderr ordering stay unchanged. Larger output is streamed by a
/// writer thread, keeping memory bounded without dropping bytes.
pub(crate) struct ForwardSink {
    out: Option<Box<dyn Write + Send>>,
    buf: Vec<u8>,
    cap: usize,
    stop: Box<dyn Fn() -> bool + Send>,
    stream: Option<ForwardStream>,
}

impl ForwardSink {
    /// `stop` reports an abort or timeout. It must unblock `push`, because the
    /// process driver cannot kill the child while it waits for the reader.
    pub(crate) fn new(
        cap: usize,
        out: impl Write + Send + 'static,
        stop: impl Fn() -> bool + Send + 'static,
    ) -> Self {
        Self {
            out: Some(Box::new(out)),
            buf: Vec::new(),
            cap,
            stop: Box::new(stop),
            stream: None,
        }
    }

    pub(crate) fn push(&mut self, chunk: &[u8]) {
        if self.stream.is_none() && chunk.len() <= self.cap - self.buf.len() {
            self.buf.extend_from_slice(chunk);
            return;
        }
        let (tx, writer) = self.stream.get_or_insert_with(|| {
            let out = self.out.take().expect("forward target");
            let head = std::mem::take(&mut self.buf);
            let (tx, rx) = sync_channel::<Vec<u8>>(FORWARD_QUEUE_CHUNKS);
            let writer = ForwardWriter::start(out, head, Some(rx));
            (tx, writer)
        });
        let Ok(writer) = writer else { return };
        if writer.abandoned.load(Ordering::Acquire) {
            return;
        }
        let mut pending = chunk.to_vec();
        loop {
            match tx.try_send(pending) {
                // Disconnected: the writer failed and `finish` reports why. Keep
                // consuming so the child can still run to completion.
                Ok(()) | Err(TrySendError::Disconnected(_)) => return,
                Err(TrySendError::Full(chunk)) => {
                    if (self.stop)() {
                        writer.abandoned.store(true, Ordering::Release);
                        return;
                    }
                    pending = chunk;
                    thread::sleep(Duration::from_millis(1));
                }
            }
        }
    }

    /// Delivers the rest. A reader that closed early (`| head`) is not an error.
    pub(crate) fn finish(self) -> io::Result<()> {
        let writer = match (self.stream, self.out) {
            (Some((tx, writer)), _) => {
                drop(tx);
                writer?
            }
            (None, Some(out)) if !self.buf.is_empty() => ForwardWriter::start(out, self.buf, None)?,
            _ => return Ok(()),
        };
        match writer.wait(&self.stop) {
            Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn piped_input_over_the_limit_is_an_error_not_a_prefix() {
        for (len, ok) in [(0usize, true), (8, true), (9, false), (100, false)] {
            let data = vec![b'x'; len];
            let mut buf = Vec::new();
            let res = read_input_with_limit(&mut data.as_slice(), &mut buf, 8);
            assert_eq!(res.is_ok(), ok, "len={len}");
            match res {
                Ok(read) => assert_eq!((read, buf), (len, data)),
                Err(err) => assert!(err.to_string().contains("exceeds 8 bytes")),
            }
        }
    }

    #[test]
    fn forward_sink_delivers_every_byte_below_and_above_the_cap() {
        for total in [0usize, 7, 8, 9, 5000] {
            let data: Vec<u8> = (0..total).map(|i| i as u8).collect();
            let (mut reader, writer) = io::pipe().unwrap();
            let collector = thread::spawn(move || {
                let mut got = Vec::new();
                reader.read_to_end(&mut got).unwrap();
                got
            });
            let mut sink = ForwardSink::new(8, writer, || false);
            for chunk in data.chunks(3) {
                sink.push(chunk);
            }
            sink.finish().unwrap();
            assert_eq!(collector.join().unwrap(), data, "total={total}");
        }
    }

    #[test]
    fn forward_sink_tolerates_closed_reader_and_reports_other_errors() {
        struct Failing(io::ErrorKind);
        impl Write for Failing {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(self.0.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        for cap in [4, 1024] {
            for (kind, ok) in [
                (io::ErrorKind::BrokenPipe, true),
                (io::ErrorKind::StorageFull, false),
            ] {
                let mut sink = ForwardSink::new(cap, Failing(kind), || false);
                for _ in 0..200 {
                    sink.push(b"data");
                }
                assert_eq!(sink.finish().is_ok(), ok, "cap={cap} {kind:?}");
            }
        }
    }

    #[test]
    fn forward_sink_push_returns_on_stop_while_the_reader_is_stalled() {
        let (reader, writer) = io::pipe().unwrap();
        let mut sink = ForwardSink::new(0, writer, || true);
        for _ in 0..FORWARD_QUEUE_CHUNKS * 4 {
            sink.push(&[b'x'; 16 * 1024]);
        }
        drop(reader);
        // The closed reader and the stop notification can race.
        if let Err(err) = sink.finish() {
            assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        }
    }

    #[test]
    fn forward_finish_stops_waiting_and_discards_pending_writes() {
        struct Paused {
            entered: SyncSender<()>,
            resume: Receiver<()>,
            closed: SyncSender<usize>,
            writes: usize,
        }
        impl Write for Paused {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.writes += 1;
                if self.writes == 1 {
                    self.entered.send(()).unwrap();
                    self.resume.recv_timeout(Duration::from_secs(5)).unwrap();
                    return Ok(1); // No suffix retry after cancellation.
                }
                Ok(data.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl Drop for Paused {
            fn drop(&mut self) {
                let _ = self.closed.send(self.writes);
            }
        }

        for cap in [0, 1024] {
            let (entered, ready) = sync_channel(1);
            let (release, resume) = sync_channel(1);
            let (closed, dropped) = sync_channel(1);
            let (sent, returned) = sync_channel(1);
            let cancel = Arc::new(AtomicBool::new(false));
            let stop = Arc::clone(&cancel);
            let writer = Paused { entered, resume, closed, writes: 0 };
            let mut sink = ForwardSink::new(cap, writer, move || stop.load(Ordering::Acquire));
            sink.push(b"first");
            sink.push(b"second");
            let caller = thread::spawn(move || sent.send(sink.finish()).unwrap());

            let limit = Duration::from_secs(2);
            ready.recv_timeout(limit).unwrap();
            cancel.store(true, Ordering::Release);
            let outcome = returned.recv_timeout(limit);
            // Always release the synthetic writer, even if the wait regresses.
            let _ = release.send(());
            caller.join().unwrap();
            assert_eq!(outcome.unwrap().unwrap_err().kind(), io::ErrorKind::Interrupted);
            assert_eq!(dropped.recv_timeout(limit).unwrap(), 1);
        }
    }

    #[test]
    fn chunk_boundaries_do_not_change_raw_or_decoded_prefixes() {
        let text = "aé日🦀z";
        let bytes = text.as_bytes();
        for cap in 0..=bytes.len() + 1 {
            for split in 0..=bytes.len() {
                let mut raw = CappedWriter::new(cap);
                let mut decoded = CappedWriter::new(cap);
                for chunk in [&bytes[..split], &[], &bytes[split..]] {
                    raw.push(chunk);
                    assert_eq!(decoded.write(chunk).unwrap(), chunk.len());
                }
                let end = cap.min(bytes.len());
                assert_eq!(raw.was_truncated(), cap < bytes.len());
                assert_eq!(raw.into_raw_bytes(), &bytes[..end]);
                let valid_end = (0..=end).rev().find(|&i| text.is_char_boundary(i)).unwrap();
                assert_eq!(decoded.into_vec(), &bytes[..valid_end]);
            }
        }
    }

    #[test]
    fn truncation_warning_preserves_stderr_and_identifies_lost_streams() {
        let mut stderr = "original".to_owned();
        TruncatedStreams::default().append_warning(&mut stderr);
        assert_eq!(stderr, "original");
        for (out, err, expected) in [
            (true, false, "stdout"),
            (false, true, "stderr"),
            (true, true, "stdout and stderr"),
        ] {
            let mut text = stderr.clone();
            TruncatedStreams {
                stdout: out,
                stderr: err,
            }
            .append_warning(&mut text);
            assert!(text.starts_with(&format!("original\n[fastsh: {expected} truncated")));
            assert_eq!(text.lines().count(), 2);
        }
    }

    #[test]
    fn incomplete_input_and_non_utf8_data_are_not_repaired() {
        for (cap, input, expected) in [
            (2, &[b'a', 0xe6][..], &[b'a', 0xe6][..]),
            (2, &[0xff, 0xe6, 0x97][..], &[0xff, 0xe6][..]),
        ] {
            let mut writer = CappedWriter::new(cap);
            writer.push(input);
            assert_eq!(writer.into_vec(), expected);
        }
    }
}
