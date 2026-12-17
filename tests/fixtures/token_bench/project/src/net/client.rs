//! Blocking HTTP-ish client adapter used by integration tests.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// A minimal line-oriented client.
pub struct Client {
    stream: TcpStream,
    buffer: Vec<u8>,
    retries_left: u32,
}

impl Client {
    /// Connects to `addr`, retrying with a short fixed backoff.
    pub fn connect(addr: &str, retries: u32) -> std::io::Result<Self> {
        let mut last = None;
        for attempt in 0..=retries {
            match TcpStream::connect(addr) {
                Ok(stream) => {
                    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
                    return Ok(Self {
                        stream,
                        buffer: Vec::with_capacity(4096),
                        retries_left: retries.saturating_sub(attempt),
                    });
                }
                Err(e) => {
                    last = Some(e);
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
        Err(last.unwrap_or_else(|| std::io::Error::other("connect failed")))
    }

    /// Sends one framed request.
    pub fn send(&mut self, request: &str) -> std::io::Result<()> {
        self.stream.write_all(request.as_bytes())?;
        self.stream.write_all(b"\n")?;
        self.stream.flush()
    }

    /// Reads one newline-terminated response line.
    pub fn recv_line(&mut self) -> std::io::Result<String> {
        let mut out = String::new();
        let mut byte = [0u8; 1];
        loop {
            let n = self.stream.read(&mut byte)?;
            if n == 0 {
                break;
            }
            if byte[0] == b'\n' {
                break;
            }
            self.buffer.push(byte[0]);
        }
        out.push_str(&String::from_utf8_lossy(&self.buffer));
        self.buffer.clear();
        Ok(out)
    }

    pub fn retries_left(&self) -> u32 {
        self.retries_left
    }
}
