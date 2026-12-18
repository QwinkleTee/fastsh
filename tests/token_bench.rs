//! Black-box MCP token benchmark for `fastsh`.
//!
//! The harness speaks the real MCP stdio protocol to a `fastsh mcp` child
//! process: `initialize` (with a pinned client identity), `notifications/initialized`,
//! `tools/list`, and `tools/call` for `run`, `run_batch`, and `session`. Every
//! scenario is deterministic, offline, and driven by the pinned fixtures under
//! `tests/fixtures/token_bench/`.
//!
//! Two measurements are taken for every exchange:
//!
//! * **text** - the bytes of `result.content[*].text` (what the model reads), and
//! * **wire** - the bytes of the complete JSON-RPC response line.
//!
//! Three dependency-free estimators are applied to both channels:
//! `chars/4`, `fastsh_ratio` (shell bytes / 3.3, web bytes / 4.2), and a
//! heuristic BPE splitter that approximates cl100k/o200k segmentation.
//!
//! `token_bench_smoke` runs the suite against `CARGO_BIN_EXE_fastsh`, checks
//! determinism (after canonicalizing timing digits and spill paths only), and
//! verifies every scenario plus diagnostic preservation. `token_bench_compare`
//! is `#[ignore]`d and compares `FASTSH_BENCH_BASELINE_BIN` with
//! `FASTSH_BENCH_CANDIDATE_BIN`, printing per-scenario and token-weighted
//! aggregate reductions and writing `target/token-bench/report.json`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};

// ---------------------------------------------------------------------------
// Pinned corpus constants
// ---------------------------------------------------------------------------

/// Every fixture file gets this mtime so `ls -l` output is identical on every
/// machine and every checkout (2020-01-02T03:04:05Z, safely in the "old" format).
const FIXED_MTIME_SECS: u64 = 1_577_934_245;

/// Pinned protocol version used for the handshake.
const PROTOCOL_VERSION: &str = "2024-11-05";

/// Request timeout; local fixtures answer in milliseconds.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

const WEB_DOC: &str = include_str!("fixtures/token_bench/web/docs.html");

static WORKSPACE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Client identities the driver can pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientKind {
    Antigravity,
    ClaudeCode,
}

impl ClientKind {
    fn name(self) -> &'static str {
        match self {
            ClientKind::Antigravity => "antigravity",
            ClientKind::ClaudeCode => "claude-code",
        }
    }

    fn version(self) -> &'static str {
        "1.0"
    }

    fn from_env() -> Self {
        match std::env::var("FASTSH_BENCH_CLIENT")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "claude-code" | "claude_code" | "claude" => ClientKind::ClaudeCode,
            _ => ClientKind::Antigravity,
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal JSON parser (integration tests only get std)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(items) => Some(items),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn parse(input: &'a str) -> Result<Json, String> {
        let mut parser = Self::new(input);
        let value = parser.value()?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(format!("trailing data at byte {}", parser.pos));
        }
        Ok(value)
    }

    fn value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        match self.bytes.get(self.pos).copied() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => self.string().map(Json::Str),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(other) => Err(format!("unexpected byte {:?} at {}", other as char, self.pos)),
            None => Err("unexpected end of input".to_string()),
        }
    }

    fn literal(&mut self, word: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(format!("expected {word} at {}", self.pos))
        }
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        while matches!(
            self.bytes.get(self.pos),
            Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
        ) {
            self.pos += 1;
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| e.to_string())?;
        Ok(Json::Num(raw.to_string()))
    }

    fn array(&mut self) -> Result<Json, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.bytes.get(self.pos) == Some(&b']') {
                self.pos += 1;
                return Ok(Json::Arr(items));
            }
            items.push(self.value()?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(format!("expected ',' or ']' at {}", self.pos)),
            }
        }
    }

    fn object(&mut self) -> Result<Json, String> {
        self.pos += 1; // '{'
        let mut fields = Vec::new();
        loop {
            self.skip_ws();
            if self.bytes.get(self.pos) == Some(&b'}') {
                self.pos += 1;
                return Ok(Json::Obj(fields));
            }
            let key = self.string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(format!("expected ':' at {}", self.pos));
            }
            self.pos += 1;
            fields.push((key, self.value()?));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Obj(fields));
                }
                _ => return Err(format!("expected ',' or '}}' at {}", self.pos)),
            }
        }
    }

    fn hex4(&mut self) -> Result<u16, String> {
        let end = self.pos + 4;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| "short \\u escape".to_string())?;
        let raw = std::str::from_utf8(slice).map_err(|e| e.to_string())?;
        let value = u16::from_str_radix(raw, 16).map_err(|e| e.to_string())?;
        self.pos = end;
        Ok(value)
    }

    fn string(&mut self) -> Result<String, String> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(format!("expected string at {}", self.pos));
        }
        self.pos += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let byte = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| "unterminated string".to_string())?;
            self.pos += 1;
            match byte {
                b'"' => {
                    return String::from_utf8(out).map_err(|e| e.to_string());
                }
                b'\\' => {
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| "unterminated escape".to_string())?;
                    self.pos += 1;
                    let ch = match esc {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hi = self.hex4()?;
                            if (0xD800..=0xDBFF).contains(&hi)
                                && self.bytes.get(self.pos) == Some(&b'\\')
                                && self.bytes.get(self.pos + 1) == Some(&b'u')
                            {
                                self.pos += 2;
                                let lo = self.hex4()?;
                                let cp = 0x1_0000
                                    + ((u32::from(hi) - 0xD800) << 10)
                                    + (u32::from(lo) - 0xDC00);
                                char::from_u32(cp).unwrap_or('\u{FFFD}')
                            } else {
                                char::from_u32(u32::from(hi)).unwrap_or('\u{FFFD}')
                            }
                        }
                        other => return Err(format!("bad escape \\{}", other as char)),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                raw => out.push(raw),
            }
        }
    }
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// Token estimators
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Estimates {
    chars4: u64,
    fastsh_ratio: u64,
    heuristic_bpe: u64,
}

impl Estimates {
    const COUNT: usize = 3;

    fn labels() -> [&'static str; Self::COUNT] {
        ["chars/4", "fastsh_ratio", "heuristic_bpe"]
    }

    fn values(self) -> [u64; Self::COUNT] {
        [self.chars4, self.fastsh_ratio, self.heuristic_bpe]
    }
}

fn estimate(text: &str, web: bool) -> Estimates {
    Estimates {
        chars4: est_chars4(text),
        fastsh_ratio: est_fastsh_ratio(text, web),
        heuristic_bpe: est_heuristic_bpe(text),
    }
}

/// `(chars).div_ceil(4)` - the widely used rough English/code proxy.
fn est_chars4(s: &str) -> u64 {
    (s.chars().count() as u64).div_ceil(4)
}

/// fastsh's own planning ratio: shell/code text at 3.3 bytes/token, distilled
/// web text at 4.2 bytes/token.
fn est_fastsh_ratio(s: &str, web: bool) -> u64 {
    let bytes = s.len() as f64;
    let divisor = if web { 4.2 } else { 3.3 };
    (bytes / divisor).ceil() as u64
}

/// Keep in sync with `fastsh::metrics::estimate_tokens_bpe`.
///
/// Whitespace run: 1 token if it contains a newline or is 2+ characters (a
/// single space is free). Identifiers, including underscores: 1 token per 6
/// characters. Punctuation runs: 1 token per 2 characters. Each non-ASCII
/// character is 1 token.
fn est_heuristic_bpe(s: &str) -> u64 {
    let mut tokens = 0u64;
    let mut ident = 0usize;
    let mut punct = 0usize;
    let mut ws = 0usize;
    let mut ws_nl = false;

    fn flush_ident(n: &mut usize, tokens: &mut u64) {
        if *n > 0 {
            *tokens += n.div_ceil(6) as u64;
            *n = 0;
        }
    }
    fn flush_punct(n: &mut usize, tokens: &mut u64) {
        if *n > 0 {
            *tokens += n.div_ceil(2) as u64;
            *n = 0;
        }
    }
    fn flush_ws(n: &mut usize, nl: &mut bool, tokens: &mut u64) {
        if *n > 0 {
            if *nl || *n >= 2 {
                *tokens += 1;
            }
            *n = 0;
            *nl = false;
        }
    }

    for c in s.chars() {
        if c.is_whitespace() {
            flush_ident(&mut ident, &mut tokens);
            flush_punct(&mut punct, &mut tokens);
            ws += 1;
            if c == '\n' || c == '\r' {
                ws_nl = true;
            }
            continue;
        }
        flush_ws(&mut ws, &mut ws_nl, &mut tokens);
        if !c.is_ascii() {
            flush_ident(&mut ident, &mut tokens);
            flush_punct(&mut punct, &mut tokens);
            tokens += 1;
            continue;
        }
        if c.is_ascii_alphanumeric() || c == '_' {
            flush_punct(&mut punct, &mut tokens);
            ident += 1;
        } else {
            flush_ident(&mut ident, &mut tokens);
            punct += 1;
        }
    }
    flush_ident(&mut ident, &mut tokens);
    flush_punct(&mut punct, &mut tokens);
    flush_ws(&mut ws, &mut ws_nl, &mut tokens);
    tokens
}

// ---------------------------------------------------------------------------
// Determinism canonicalization (timing digits + volatile paths only)
// ---------------------------------------------------------------------------

/// Replaces volatile substrings so two runs can be compared for determinism:
/// timing digits (`[123ms` / `[1.2ms` -> `[0ms`), the isolated workspace path,
/// spill file names, loopback ports, and pids. Real byte counts are never
/// canonicalized - this is only used by the determinism assertion.
fn canonicalize(input: &str, workspace_root: &Path) -> String {
    let root = workspace_root.to_string_lossy();
    let mut out = input.to_string();
    if !root.is_empty() {
        out = out.replace(root.as_ref(), "<TMP>");
        // The wire channel carries JSON-escaped backslashes.
        let escaped = root.replace('\\', "\\\\");
        if escaped != root {
            out = out.replace(&escaped, "<TMP>");
        }
        // Also canonicalize a forward-slash spelling of the same path.
        let forward = root.replace('\\', "/");
        if forward != root {
            out = out.replace(&forward, "<TMP>");
        }
    }
    out = canonicalize_spill_names(&out);
    out = canonicalize_timing(&out);
    out = canonicalize_ports(&out);
    canonicalize_pids(&out)
}

fn canonicalize_spill_names(s: &str) -> String {
    const PREFIX: &str = "fastsh-out-";
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find(PREFIX) {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos + PREFIX.len()..];
        let end = tail
            .find(".txt")
            .filter(|&dot| {
                dot > 0
                    && tail[..dot]
                        .bytes()
                        .all(|b| b.is_ascii_digit() || b == b'-')
            })
            .map(|dot| dot + 4);
        match end {
            Some(end) => {
                out.push_str("fastsh-out-N.txt");
                rest = &tail[end..];
            }
            None => {
                out.push_str(PREFIX);
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    out
}

fn canonicalize_timing(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let mut last = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            let mut j = i + 1;
            let mut saw_digit = false;
            while matches!(bytes.get(j), Some(b'0'..=b'9' | b'.')) {
                saw_digit |= bytes[j].is_ascii_digit();
                j += 1;
            }
            if saw_digit && s[j..].starts_with("ms") {
                out.push_str(&s[last..=i]);
                out.push('0');
                out.push_str("ms");
                i = j + 2;
                last = i;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&s[last..]);
    out
}

fn canonicalize_ports(s: &str) -> String {
    const HOST: &str = "127.0.0.1:";
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find(HOST) {
        out.push_str(&rest[..pos + HOST.len()]);
        let tail = &rest[pos + HOST.len()..];
        let digits = tail.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 {
            out.push('0');
            rest = &tail[digits..];
        } else {
            rest = tail;
        }
    }
    out.push_str(rest);
    out
}

fn canonicalize_pids(s: &str) -> String {
    const MARKER: &str = "pid ";
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find(MARKER) {
        out.push_str(&rest[..pos + MARKER.len()]);
        let tail = &rest[pos + MARKER.len()..];
        let digits = tail.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 {
            out.push('0');
            rest = &tail[digits..];
        } else {
            rest = tail;
        }
    }
    out.push_str(rest);
    out
}

// ---------------------------------------------------------------------------
// Isolated workspace
// ---------------------------------------------------------------------------

struct IsolatedWorkspace {
    root: PathBuf,
    temp: PathBuf,
    local_app_data: PathBuf,
    project: PathBuf,
}

impl IsolatedWorkspace {
    fn new(label: &str) -> Self {
        let seq = WORKSPACE_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "fastsh-token-bench-{}-{}-{}",
            std::process::id(),
            seq,
            label
        ));
        let _ = fs::remove_dir_all(&root);
        let temp = root.join("tmp");
        let local_app_data = root.join("localappdata");
        let project = root.join("ws").join("project");
        for dir in [&temp, &local_app_data, &project] {
            fs::create_dir_all(dir).expect("create isolated workspace dir");
        }
        copy_tree(&fixtures_dir().join("project"), &project);
        set_tree_mtime(
            &project,
            SystemTime::UNIX_EPOCH + Duration::from_secs(FIXED_MTIME_SECS),
        );
        Self {
            root,
            temp,
            local_app_data,
            project,
        }
    }
}

impl Drop for IsolatedWorkspace {
    fn drop(&mut self) {
        // The child can still be releasing its cwd when this runs. A single
        // remove_dir_all then leaves `fastsh-token-bench-*` behind on Windows.
        for _ in 0..10 {
            match fs::remove_dir_all(&self.root) {
                Ok(()) => return,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
                Err(_) => thread::sleep(Duration::from_millis(20)),
            }
        }
    }
}

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("token_bench")
}

fn copy_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create fixture destination");
    let entries = fs::read_dir(src).unwrap_or_else(|e| panic!("read {}: {e}", src.display()));
    for entry in entries {
        let entry = entry.expect("fixture dir entry");
        let file_type = entry.file_type().expect("fixture file type");
        let to = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_tree(&entry.path(), &to);
        } else if file_type.is_file() {
            fs::copy(entry.path(), &to).expect("copy fixture file");
        }
    }
}

fn set_tree_mtime(path: &Path, when: SystemTime) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    if meta.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                set_tree_mtime(&entry.path(), when);
            }
        }
    } else {
        let Ok(file) = fs::OpenOptions::new().write(true).open(path) else {
            return;
        };
        let _ = file.set_modified(when);
    }
}

// ---------------------------------------------------------------------------
// Loopback fixture server
// ---------------------------------------------------------------------------

struct FixtureServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    log: Arc<Mutex<String>>,
}

impl FixtureServer {
    fn start(body: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fixture server");
        listener
            .set_nonblocking(true)
            .expect("nonblocking fixture server");
        let addr = listener.local_addr().expect("fixture server addr");
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let log = Arc::new(Mutex::new(String::new()));
        let thread_log = Arc::clone(&log);
        let handle = thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((socket, _)) => {
                        let conn_log = Arc::clone(&thread_log);
                        thread::spawn(move || serve_doc(socket, body, &conn_log));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => {
                        push_log(&thread_log, &format!("accept error: {e}"));
                        break;
                    }
                }
            }
        });
        Self {
            addr,
            stop,
            handle: Some(handle),
            log,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{}", self.addr.port(), path)
    }

    fn log_snapshot(&self) -> String {
        self.log.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

fn push_log(log: &Mutex<String>, line: &str) {
    if let Ok(mut buf) = log.lock() {
        buf.push_str(line);
        buf.push('\n');
    }
}

impl Drop for FixtureServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn serve_doc(mut socket: TcpStream, body: &'static str, log: &Mutex<String>) {
    // Windows may hand back a socket that inherited the listener's non-blocking
    // mode; force blocking so reads wait for the request head.
    let _ = socket.set_nonblocking(false);
    let _ = socket.set_read_timeout(Some(Duration::from_secs(5)));
    let mut pending: Vec<u8> = Vec::new();
    loop {
        // Read one request head (requests are bodiless GETs in this fixture).
        let header_end = loop {
            if let Some(pos) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                break Some(pos + 4);
            }
            let mut chunk = [0u8; 1024];
            match socket.read(&mut chunk) {
                Ok(0) => break None,
                Ok(n) => pending.extend_from_slice(&chunk[..n]),
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(e) => {
                    push_log(log, &format!("read error: {e}"));
                    break None;
                }
            }
            if pending.len() > 64 * 1024 {
                break None;
            }
        };
        let Some(header_end) = header_end else {
            push_log(log, "connection closed before headers");
            return;
        };
        let head = String::from_utf8_lossy(&pending[..header_end]).to_ascii_lowercase();
        pending.drain(..header_end);
        push_log(
            log,
            &format!("request: {}", head.lines().next().unwrap_or_default()),
        );
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        if let Err(e) = socket
            .write_all(response.as_bytes())
            .and_then(|()| socket.flush())
        {
            push_log(log, &format!("write error: {e}"));
            return;
        }
        push_log(log, "response written");
        if head.contains("connection: close") {
            let _ = socket.shutdown(Shutdown::Both);
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// Black-box MCP stdio client
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ToolReply {
    text: String,
    wire: String,
    is_error: bool,
}

struct RpcReply {
    value: Json,
    wire: String,
}

struct McpClient {
    child: Child,
    stdin: ChildStdin,
    responses: Receiver<std::io::Result<String>>,
    stderr: Arc<Mutex<String>>,
    next_id: u64,
}

impl McpClient {
    fn spawn(binary: &Path, workspace: &IsolatedWorkspace) -> Self {
        let mut command = Command::new(binary);
        command
            .arg("mcp")
            .current_dir(&workspace.project)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        apply_isolated_env(&mut command, workspace);
        let mut child = command
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {} mcp: {e}", binary.display()));
        let stdin = child.stdin.take().expect("child stdin");
        let stdout = child.stdout.take().expect("child stdout");
        let stderr_pipe = child.stderr.take().expect("child stderr");

        let (tx, responses) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let stderr = Arc::new(Mutex::new(String::new()));
        let stderr_sink = Arc::clone(&stderr);
        thread::spawn(move || {
            let mut reader = BufReader::new(stderr_pipe);
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                if let Ok(mut buf) = stderr_sink.lock() {
                    buf.push_str(&line);
                }
                line.clear();
            }
        });

        Self {
            child,
            stdin,
            responses,
            stderr,
            next_id: 1,
        }
    }

    fn stderr_snapshot(&self) -> String {
        self.stderr.lock().map(|s| s.clone()).unwrap_or_default()
    }

    fn write_line(&mut self, line: &str) {
        self.stdin
            .write_all(line.as_bytes())
            .and_then(|()| self.stdin.write_all(b"\n"))
            .and_then(|()| self.stdin.flush())
            .unwrap_or_else(|e| panic!("write MCP request: {e}\nstderr:\n{}", self.stderr_snapshot()));
    }

    fn notify(&mut self, method: &str) {
        let line = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":{}}}",
            json_string(method)
        );
        self.write_line(&line);
    }

    fn request(&mut self, method: &str, params: Option<&str>) -> RpcReply {
        let id = self.next_id;
        self.next_id += 1;
        let line = match params {
            Some(params) => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":{},\"params\":{params}}}",
                json_string(method)
            ),
            None => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":{}}}",
                json_string(method)
            ),
        };
        self.write_line(&line);
        loop {
            let line = self
                .responses
                .recv_timeout(REQUEST_TIMEOUT)
                .unwrap_or_else(|_| {
                    panic!(
                        "timed out waiting for MCP response to {method}\nstderr:\n{}",
                        self.stderr_snapshot()
                    )
                })
                .unwrap_or_else(|e| panic!("read MCP response: {e}"));
            let value = JsonParser::parse(&line)
                .unwrap_or_else(|e| panic!("invalid JSON-RPC line: {e}\n{line}"));
            if json_id_matches(&value, id) {
                return RpcReply { value, wire: line };
            }
        }
    }

    fn handshake(&mut self, client: ClientKind) -> (ToolReply, ToolReply) {
        let params = format!(
            "{{\"protocolVersion\":{},\"capabilities\":{{}},\"clientInfo\":{{\"name\":{},\"version\":{}}}}}",
            json_string(PROTOCOL_VERSION),
            json_string(client.name()),
            json_string(client.version())
        );
        let init = self.request("initialize", Some(&params));
        self.notify("notifications/initialized");
        let tools = self.request("tools/list", Some("{}"));
        (ToolReply::from_rpc(init), ToolReply::from_rpc(tools))
    }

    fn call_tool(&mut self, name: &str, arguments: &str) -> ToolReply {
        let params = format!(
            "{{\"name\":{},\"arguments\":{arguments}}}",
            json_string(name)
        );
        ToolReply::from_rpc(self.request("tools/call", Some(&params)))
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn json_id_matches(value: &Json, id: u64) -> bool {
    let expected = id.to_string();
    match value.get("id") {
        Some(Json::Num(raw)) => raw == &expected,
        Some(Json::Str(raw)) => raw == &expected,
        _ => false,
    }
}

impl ToolReply {
    fn from_rpc(reply: RpcReply) -> Self {        let content_text = reply
            .value
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(Json::as_array)
            .map(|blocks| {
                let mut text = String::new();
                for block in blocks {
                    if block.get("type").and_then(Json::as_str) == Some("text") {
                        if let Some(part) = block.get("text").and_then(Json::as_str) {
                            text.push_str(part);
                        }
                    }
                }
                text
            })
            .unwrap_or_default();
        let is_error = reply
            .value
            .get("result")
            .and_then(|r| r.get("isError"))
            .and_then(Json::as_bool)
            .unwrap_or(false)
            || reply.value.get("error").is_some();
        let text = if content_text.is_empty() {
            reply.wire.clone()
        } else {
            content_text
        };
        Self {
            text,
            wire: reply.wire,
            is_error,
        }
    }
}

fn apply_isolated_env(command: &mut Command, workspace: &IsolatedWorkspace) {
    command
        .env("LOCALAPPDATA", &workspace.local_app_data)
        .env("TEMP", &workspace.temp)
        .env("TMP", &workspace.temp)
        .env("USERNAME", "dev")
        .env("FASTSH_NO_METRICS", "1")
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("no_proxy", "127.0.0.1,localhost");
    for var in [
        "FASTSH_MAX_OUTPUT_BYTES",
        "FASTSH_ROOT",
        "FASTSH_SSRF_ALLOW_CIDRS",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        command.env_remove(var);
    }
}

// Argument helpers -----------------------------------------------------------

fn run_args(cmd: &str) -> String {
    format!("{{\"cmd\":{}}}", json_string(cmd))
}

fn run_args_compact(cmd: &str, compact: bool) -> String {
    format!(
        "{{\"cmd\":{},\"compact\":{compact}}}",
        json_string(cmd)
    )
}

fn batch_args(jobs: &[(&str, &str)]) -> String {
    let mut out = String::from("{\"jobs\":[");
    for (idx, (id, cmd)) in jobs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"id\":{},\"cmd\":{}}}",
            json_string(id),
            json_string(cmd)
        );
    }
    out.push_str("],\"max_concurrency\":4}");
    out
}

// ---------------------------------------------------------------------------
// Samples and scenarios
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Sample {
    label: String,
    text: String,
    wire: String,
    web: bool,
}

impl Sample {
    fn new(label: &str) -> Self {
        Self {
            label: label.to_string(),
            text: String::new(),
            wire: String::new(),
            web: false,
        }
    }

    fn web(label: &str, reply: &ToolReply) -> Self {
        let mut sample = Self::from_reply(label, reply);
        sample.web = true;
        sample
    }

    fn from_reply(label: &str, reply: &ToolReply) -> Self {
        let mut sample = Self::new(label);
        sample.push_reply(reply);
        sample
    }

    fn push_reply(&mut self, reply: &ToolReply) {
        if !self.text.is_empty() && !self.text.ends_with('\n') {
            self.text.push('\n');
        }
        self.text.push_str(&reply.text);
        if !self.wire.is_empty() {
            self.wire.push('\n');
        }
        self.wire.push_str(&reply.wire);
    }
}

struct Scenario {
    name: &'static str,
    samples: Vec<Sample>,
    workspace_root: PathBuf,
}

struct Suite {
    scenarios: Vec<Scenario>,
}

const SCENARIOS: [&str; 14] = [
    "mcp_static_schema",
    "cargo_build_warnings",
    "cargo_test_pass",
    "cargo_test_fail",
    "jest_pytest_logs",
    "git_diff_with_lockfile",
    "rg_deep_search",
    "fd_ls_path_list",
    "outline_symbols",
    "json_pretty_jq",
    "run_batch_inspect",
    "web_fetch_and_query",
    "repeat_agent_loop",
    "negative_controls",
];

fn run_suite(binary: &Path, client: ClientKind, label: &str, candidate_invariants: bool) -> Suite {
    let mut scenarios = Vec::with_capacity(SCENARIOS.len());
    for name in SCENARIOS {
        let workspace = IsolatedWorkspace::new(label);
        let mut mcp = McpClient::spawn(binary, &workspace);
        let samples = if name == "mcp_static_schema" {
            scenario_static_schema(&mut mcp, client)
        } else {
            let _handshake = mcp.handshake(client);
            match name {
                "cargo_build_warnings" => scenario_cargo_build(&mut mcp, candidate_invariants),
                "cargo_test_pass" => scenario_cargo_test_pass(&mut mcp),
                "cargo_test_fail" => scenario_cargo_test_fail(&mut mcp),
                "jest_pytest_logs" => scenario_jest_pytest(&mut mcp),
                "git_diff_with_lockfile" => scenario_diff(&mut mcp, candidate_invariants),
                "rg_deep_search" => scenario_rg(&mut mcp),
                "fd_ls_path_list" => scenario_fd_ls(&mut mcp),
                "outline_symbols" => scenario_outline(&mut mcp),
                "json_pretty_jq" => scenario_jq(&mut mcp, candidate_invariants),
                "run_batch_inspect" => scenario_batch(&mut mcp),
                "web_fetch_and_query" => scenario_web(&mut mcp),
                "repeat_agent_loop" => scenario_repeat(&mut mcp, candidate_invariants),
                "negative_controls" => scenario_negative_controls(&mut mcp),
                other => panic!("unhandled scenario {other}"),
            }
        };
        assert!(
            !samples.is_empty(),
            "scenario {name} produced no samples"
        );
        let workspace_root = workspace.root.clone();
        drop(mcp);
        drop(workspace);
        scenarios.push(Scenario {
            name,
            samples,
            workspace_root,
        });
    }
    Suite { scenarios }
}

fn scenario_static_schema(mcp: &mut McpClient, client: ClientKind) -> Vec<Sample> {
    let (init, tools) = mcp.handshake(client);
    assert!(!init.is_error, "initialize failed: {}", init.text);
    assert!(!tools.is_error, "tools/list failed: {}", tools.text);
    assert_eq!(
        count_tools(&tools.text),
        3,
        "expected run, run_batch, session in tools/list"
    );

    let mut static_tax = Sample::new("static_1x");
    static_tax.push_reply(&init);
    static_tax.push_reply(&tools);

    let mut session = static_tax.clone();
    session.label = "session_15_turns".to_string();
    for turn in 0..15 {
        let reply = mcp.call_tool("run", &run_args(&format!("echo turn-{turn}")));
        assert!(!reply.is_error, "turn {turn} failed: {}", reply.text);
        session.push_reply(&reply);
    }
    vec![static_tax, session]
}

/// Counts `"name":"..."` entries inside the tools/list payload without a full
/// schema dependency: the wire text is valid JSON, so walk it as a value.
fn count_tools(tools_wire: &str) -> usize {
    let Ok(value) = JsonParser::parse(tools_wire) else {
        return 0;
    };
    let tools = value
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(Json::as_array);
    tools.map_or(0, <[Json]>::len)
}

fn scenario_cargo_build(mcp: &mut McpClient, candidate_invariants: bool) -> Vec<Sample> {
    let mut out = Vec::new();
    for (label, cmd) in [
        ("build", "tools/cargo.cmd build"),
        ("clippy", "tools/cargo.cmd clippy"),
    ] {
        let reply = mcp.call_tool("run", &run_args(cmd));
        assert!(!reply.is_error, "{label} failed: {}", reply.text);
        assert!(
            reply.text.contains("Finished"),
            "{label} lost the build summary: {}",
            preview(&reply.text)
        );
        if candidate_invariants && label == "clippy" {
            for marker in ["help:", "note:", "40 |"] {
                assert!(
                    reply.text.contains(marker),
                    "clippy lost {marker:?}: {}",
                    preview(&reply.text)
                );
            }
        }
        out.push(Sample::from_reply(label, &reply));
    }
    out
}

fn scenario_cargo_test_pass(mcp: &mut McpClient) -> Vec<Sample> {
    let reply = mcp.call_tool("run", &run_args("tools/cargo-test-pass.cmd test"));
    assert!(!reply.is_error, "cargo test pass failed: {}", reply.text);
    assert!(
        reply.text.contains("test result: ok. 120 passed"),
        "pass summary lost: {}",
        preview(&reply.text)
    );
    vec![Sample::from_reply("test_pass", &reply)]
}

fn scenario_cargo_test_fail(mcp: &mut McpClient) -> Vec<Sample> {
    let reply = mcp.call_tool("run", &run_args("tools/cargo-test-fail.cmd test"));
    for marker in [
        "retry_policy_caps_exponential_backoff",
        "panicked at src/engine.rs:151:9",
        "assertion `left == right` failed",
        "left: 655360",
        "right: 1048576",
        "cache::tests::evicts_least_recently_used_entry",
        "assertion failed: cache.get",
        "test result: FAILED",
    ] {
        assert!(
            reply.text.contains(marker),
            "failure diagnostic {marker:?} was not preserved: {}",
            preview(&reply.text)
        );
    }
    vec![Sample::from_reply("test_fail", &reply)]
}

fn scenario_jest_pytest(mcp: &mut McpClient) -> Vec<Sample> {
    let jest = mcp.call_tool("run", &run_args("tools/jest.cmd --runInBand"));
    assert!(!jest.is_error, "jest failed to run: {}", jest.text);
    for marker in [
        "parses nested stream",
        "Expected: <= 1000",
        "Received:    655360",
        "tests/engine.test.ts:88:15",
        "Test Suites: 1 failed",
    ] {
        assert!(
            jest.text.contains(marker),
            "jest diagnostic {marker:?} was not preserved: {}",
            preview(&jest.text)
        );
    }

    let pytest = mcp.call_tool("run", &run_args("tools/pytest.cmd -q"));
    assert!(!pytest.is_error, "pytest failed to run: {}", pytest.text);
    for marker in [
        "test_retry_policy_cap",
        "AssertionError: unexpected delay: 655360",
        "assert 655360 == 1024",
        "tests/test_engine.py:142: AssertionError",
        "1 failed, 83 passed",
    ] {
        assert!(
            pytest.text.contains(marker),
            "pytest diagnostic {marker:?} was not preserved: {}",
            preview(&pytest.text)
        );
    }
    vec![
        Sample::from_reply("jest", &jest),
        Sample::from_reply("pytest", &pytest),
    ]
}

fn scenario_diff(mcp: &mut McpClient, candidate_invariants: bool) -> Vec<Sample> {
    let reply = mcp.call_tool("run", &run_args("cat diff/combined.diff"));
    assert!(!reply.is_error, "diff read failed: {}", reply.text);
    assert!(
        reply.text.contains("diff --git a/src/engine.rs b/src/engine.rs"),
        "diff header lost: {}",
        preview(&reply.text)
    );
    // `cat` is a file read. Lockfile hunks and index lines stay; they are not
    // treated as a git diff to reduce. origin/main may still digest a large cat.
    if candidate_invariants {
        assert!(
            reply.text.contains("Cargo.lock"),
            "cat of a diff dropped the lockfile: {}",
            preview(&reply.text)
        );
        assert!(
            !reply.text.contains("[omitted generated"),
            "cat of a diff ran the git reducer: {}",
            preview(&reply.text)
        );
    }
    vec![Sample::from_reply("diff", &reply)]
}

fn scenario_rg(mcp: &mut McpClient) -> Vec<Sample> {
    let cmd = "rg -n \"retry|backoff|queue|cache|stream|attempt|fn |pub |self\" src tests vendor";
    let reply = mcp.call_tool("run", &run_args(cmd));
    assert!(!reply.is_error, "rg failed: {}", reply.text);
    assert!(
        reply.text.contains("src/engine.rs:") || reply.text.contains("src/engine.rs ("),
        "rg lost the engine matches: {}",
        preview(&reply.text)
    );
    assert!(
        reply.text.contains("RetryPolicy"),
        "rg lost the matched content: {}",
        preview(&reply.text)
    );
    vec![Sample::from_reply("rg", &reply)]
}

fn scenario_fd_ls(mcp: &mut McpClient) -> Vec<Sample> {
    let fd = mcp.call_tool("run", &run_args("fd . ."));
    assert!(!fd.is_error, "fd failed: {}", fd.text);
    // Accept both flat paths (`src/engine.rs`) and directory-grouped listings
    // (`src/` + `engine.rs`), but never lose the files themselves.
    assert!(
        fd.text.contains("engine.rs")
            && fd.text.contains("vendor")
            && fd.text.contains("dep-00")
            && fd.text.contains("lib.rs"),
        "fd listing incomplete: {}",
        preview(&fd.text)
    );

    let ls_cmd =
        "ls -l src/*.rs src/net/*.rs tests/*.rs vendor/*/src/*.rs README.md Cargo.toml";
    let ls = mcp.call_tool("run", &run_args(ls_cmd));
    assert!(!ls.is_error, "ls failed: {}", ls.text);
    // `ls -l` may keep its columns or drop uniform owner/group/mode columns;
    // either way every requested entry must survive.
    assert!(
        ls.text.contains("engine.rs") && ls.text.contains("Cargo.toml") && ls.text.contains("README.md"),
        "ls -l lost entries: {}",
        preview(&ls.text)
    );
    assert!(
        ls.text.contains("dev group") || ls.text.contains(" src") || ls.text.contains("src\\") || ls.text.contains("src/"),
        "ls -l lost the file paths: {}",
        preview(&ls.text)
    );
    vec![
        Sample::from_reply("fd", &fd),
        Sample::from_reply("ls_long", &ls),
    ]
}

fn scenario_outline(mcp: &mut McpClient) -> Vec<Sample> {
    let reply = mcp.call_tool("run", &run_args("outline src tests"));
    assert!(!reply.is_error, "outline failed: {}", reply.text);
    assert!(
        reply.text.contains("pub fn step") && reply.text.contains("struct Engine"),
        "outline lost declarations: {}",
        preview(&reply.text)
    );
    vec![Sample::from_reply("outline", &reply)]
}

fn scenario_jq(mcp: &mut McpClient, candidate_invariants: bool) -> Vec<Sample> {
    let reply = mcp.call_tool("run", &run_args("jq . data/payload.json"));
    assert!(!reply.is_error, "jq failed: {}", reply.text);
    assert!(
        reply.text.contains("\"retry_policy\"") && reply.text.contains("\"stream-node-00\""),
        "jq output lost the payload: {}",
        preview(&reply.text)
    );
    // The fixture minifies to more than the 8.8 KB cap. The candidate spills a
    // compact skeleton; origin/main already emits its own pretty skeleton, so
    // element 39 is not required of either binary.
    if candidate_invariants {
        assert!(
            reply.text.contains("[full:"),
            "over-cap jq omitted the spill path: {}",
            preview(&reply.text)
        );
        assert!(
            reply.text.contains("+39 more items"),
            "over-cap jq did not skeletonize the array: {}",
            preview(&reply.text)
        );
        assert!(
            !reply.text.contains("stream-node-39"),
            "over-cap jq inlined element 39 past the cap: {}",
            preview(&reply.text)
        );
    }
    vec![Sample::from_reply("jq", &reply)]
}

fn scenario_batch(mcp: &mut McpClient) -> Vec<Sample> {
    let jobs: [(&str, &str); 8] = [
        ("a", "cat src/lib.rs"),
        ("b", "wc -l src/engine.rs"),
        ("c", "rg -n retry src/engine.rs"),
        ("d", "cat empty.txt"),
        ("e", "cat src/lib.rs"),
        ("f", "cat missing.txt"),
        ("g", "echo ok"),
        ("h", "outline src/parser.rs"),
    ];
    let reply = mcp.call_tool("run_batch", &batch_args(&jobs));
    // Empty or folded jobs may be reported inline (`[4 · d] (ok)`) instead of
    // under a full `=== [4 · d] ===` header; the job id must still appear.
    for marker in ["=== [1 · a]", "[4 · d]", "=== [8 · h]", "missing.txt", "ok"] {
        assert!(
            reply.text.contains(marker),
            "batch output lost {marker:?}: {}",
            preview(&reply.text)
        );
    }
    assert!(
        !reply.is_error,
        "batch with mixed results must not be a global error: {}",
        reply.text
    );
    vec![Sample::from_reply("batch", &reply)]
}

fn scenario_web(mcp: &mut McpClient) -> Vec<Sample> {
    let server = FixtureServer::start(WEB_DOC);
    let url = server.url("/docs/retry-and-backoff");
    let check = |reply: &ToolReply, what: &str| {
        assert!(
            !reply.is_error,
            "{what} failed: {}\nfixture server log:\n{}",
            reply.text,
            server.log_snapshot()
        );
    };
    let mut out = Vec::new();

    let full = mcp.call_tool("run", &run_args(&format!("fetch {url} --fresh")));
    check(&full, "fetch");
    assert!(
        full.text.contains("Retry and backoff"),
        "fetch lost the document title: {}",
        preview(&full.text)
    );
    out.push(Sample::web("fetch_full", &full));

    let query = mcp.call_tool(
        "run",
        &run_args(&format!("fetch {url} --query \"retry backoff delay\" --fresh")),
    );
    check(&query, "fetch --query");
    assert!(
        query.text.to_ascii_lowercase().contains("retry"),
        "fetch --query lost the matching section: {}",
        preview(&query.text)
    );
    out.push(Sample::web("fetch_query", &query));

    let find = mcp.call_tool(
        "run",
        &run_args(&format!("fetch {url} --find \"backoff\" --fresh")),
    );
    check(&find, "fetch --find");
    assert!(
        find.text.to_ascii_lowercase().contains("backoff"),
        "fetch --find lost matching lines: {}",
        preview(&find.text)
    );
    out.push(Sample::web("fetch_find", &find));

    let section = mcp.call_tool(
        "run",
        &run_args(&format!("fetch {url} --section \"Configuration\" --fresh")),
    );
    check(&section, "fetch --section");
    assert!(
        section.text.contains("Configuration"),
        "fetch --section lost the heading: {}",
        preview(&section.text)
    );
    out.push(Sample::web("fetch_section", &section));
    out
}

fn scenario_repeat(mcp: &mut McpClient, candidate_invariants: bool) -> Vec<Sample> {
    let first = mcp.call_tool("run", &run_args("tools/cargo-test-pass.cmd test"));
    let second = mcp.call_tool("run", &run_args("tools/cargo-test-pass.cmd test"));
    let delta = mcp.call_tool("run", &run_args("tools/cargo-test-fail.cmd test"));
    for (label, reply) in [("repeat_1", &first), ("repeat_2", &second), ("repeat_delta", &delta)] {
        assert!(!reply.is_error, "{label} failed: {}", reply.text);
        assert!(!reply.text.is_empty(), "{label} produced no text");
    }
    // Presentation-layer dedup may replace an identical repeat with a
    // one-line note or a compact success delta; otherwise the text must match
    // the first call modulo timing.
    let unchanged_or_delta = second.text.starts_with("[unchanged from call #1")
        || second.text.starts_with("[delta vs call #1");
    assert!(
        unchanged_or_delta
            || canonicalize(&first.text, Path::new(""))
                == canonicalize(&second.text, Path::new("")),
        "identical repeated commands must return identical text or a delta vs call #1"
    );
    // A different (failing) command is never dedup-collapsed: every failure
    // diagnostic must survive.
    assert!(
        delta.text.contains("test result: FAILED") && delta.text.contains("panicked at"),
        "repeat_delta lost failure diagnostics: {}",
        preview(&delta.text)
    );
    if candidate_invariants {
        assert!(
            !delta.text.starts_with("[unchanged") && !delta.text.starts_with("[delta"),
            "a failing command must not be dedup-stubbed: {}",
            preview(&delta.text)
        );
        if unchanged_or_delta {
            assert!(
                second.text.contains("compact:false"),
                "dedup stub must name the bypass: {}",
                preview(&second.text)
            );
        }
    }
    vec![
        Sample::from_reply("repeat_1", &first),
        Sample::from_reply("repeat_2", &second),
        Sample::from_reply("repeat_delta", &delta),
    ]
}

fn scenario_negative_controls(mcp: &mut McpClient) -> Vec<Sample> {
    let mut out = Vec::new();

    let echo = mcp.call_tool("run", &run_args("echo ok"));
    assert!(echo.text.starts_with("ok\n"), "echo corrupted: {:?}", echo.text);
    out.push(Sample::from_reply("echo_ok", &echo));

    let tiny = mcp.call_tool("run", &run_args("cat tiny.txt"));
    assert!(
        tiny.text.starts_with("alpha\nbeta\ngamma\n"),
        "tiny file corrupted: {:?}",
        tiny.text
    );
    out.push(Sample::from_reply("tiny_file", &tiny));

    let ansi = mcp.call_tool("run", &run_args_compact("cat ansi/colored.txt", false));
    assert!(
        ansi.text.contains("red line") && ansi.text.contains("plain tail"),
        "ansi content lost: {:?}",
        ansi.text
    );
    assert!(
        !ansi.text.contains('\u{1b}'),
        "escape sequences leaked into the MCP text channel: {:?}",
        ansi.text
    );
    out.push(Sample::from_reply("ansi_file", &ansi));

    let raw = mcp.call_tool(
        "run",
        &run_args_compact("awk '{print}' repeat.txt", false),
    );
    let folded = mcp.call_tool("run", &run_args_compact("awk '{print}' repeat.txt", true));
    let repeated = "worker heartbeat: queue=0 retries=0";
    assert_eq!(
        raw.text.matches(repeated).count(),
        6,
        "compact:false must keep every repeated line: {}",
        preview(&raw.text)
    );
    assert!(
        folded.text.matches(repeated).count() < 6
            && (folded.text.contains("[repeated") || folded.text.contains("[×6]")),
        "compact:true must fold repeats: {}",
        preview(&folded.text)
    );
    assert!(
        folded.text.contains("unique tail line: shutdown requested"),
        "compact:true must keep unique lines: {}",
        preview(&folded.text)
    );
    out.push(Sample::from_reply("raw_repeat", &raw));
    out.push(Sample::from_reply("compact_repeat", &folded));

    let sessions = mcp.call_tool("session", "{\"action\":\"list\"}");
    assert!(!sessions.is_error, "session list failed: {}", sessions.text);
    assert!(
        sessions.text.contains("no active sessions") || sessions.text.contains("0 sessions"),
        "unexpected empty session listing: {}",
        preview(&sessions.text)
    );
    out.push(Sample::from_reply("session_list", &sessions));
    out
}

fn preview(text: &str) -> String {
    const LIMIT: usize = 600;
    if text.len() <= LIMIT {
        return text.to_string();
    }
    let cut = (0..=LIMIT)
        .rev()
        .find(|&i| text.is_char_boundary(i))
        .unwrap_or(0);
    format!("{}…", &text[..cut])
}

// ---------------------------------------------------------------------------
// Comparison and reporting
// ---------------------------------------------------------------------------

struct Row {
    scenario: &'static str,
    sample: String,
    web: bool,
    base_text: String,
    cand_text: String,
    base_wire: String,
    cand_wire: String,
}

impl Row {
    fn base_text_est(&self) -> Estimates {
        estimate(&self.base_text, self.web)
    }

    fn cand_text_est(&self) -> Estimates {
        estimate(&self.cand_text, self.web)
    }

    fn base_wire_est(&self) -> Estimates {
        estimate(&self.base_wire, false)
    }

    fn cand_wire_est(&self) -> Estimates {
        estimate(&self.cand_wire, false)
    }
}

fn compare_suites(base: &Suite, cand: &Suite) -> Vec<Row> {
    let mut base_map: BTreeMap<(&str, &str), &Sample> = BTreeMap::new();
    for scenario in &base.scenarios {
        for sample in &scenario.samples {
            base_map.insert((scenario.name, sample.label.as_str()), sample);
        }
    }
    let mut cand_map: BTreeMap<(&str, &str), &Sample> = BTreeMap::new();
    for scenario in &cand.scenarios {
        for sample in &scenario.samples {
            cand_map.insert((scenario.name, sample.label.as_str()), sample);
        }
    }
    assert_eq!(
        base_map.keys().collect::<Vec<_>>(),
        cand_map.keys().collect::<Vec<_>>(),
        "baseline and candidate produced different scenario/sample sets"
    );
    base_map
        .into_iter()
        .map(|(key, base_sample)| {
            let cand_sample = cand_map.get(&key).expect("candidate sample");
            Row {
                scenario: key.0,
                sample: key.1.to_string(),
                web: base_sample.web,
                base_text: base_sample.text.clone(),
                cand_text: cand_sample.text.clone(),
                base_wire: base_sample.wire.clone(),
                cand_wire: cand_sample.wire.clone(),
            }
        })
        .collect()
}

fn reduction(base: u64, cand: u64) -> f64 {
    if base == 0 {
        0.0
    } else {
        1.0 - (cand as f64 / base as f64)
    }
}

#[derive(Default, Clone, Copy)]
struct Totals {
    base: u64,
    cand: u64,
}

impl Totals {
    fn add(&mut self, base: u64, cand: u64) {
        self.base += base;
        self.cand += cand;
    }

    fn reduction(self) -> f64 {
        reduction(self.base, self.cand)
    }
}

struct Aggregates {
    text: [Totals; Estimates::COUNT],
    wire: [Totals; Estimates::COUNT],
}

fn aggregate(rows: &[Row]) -> Aggregates {
    let mut text = [Totals::default(); Estimates::COUNT];
    let mut wire = [Totals::default(); Estimates::COUNT];
    for row in rows {
        let base_text = row.base_text_est().values();
        let cand_text = row.cand_text_est().values();
        let base_wire = row.base_wire_est().values();
        let cand_wire = row.cand_wire_est().values();
        for idx in 0..Estimates::COUNT {
            text[idx].add(base_text[idx], cand_text[idx]);
            wire[idx].add(base_wire[idx], cand_wire[idx]);
        }
    }
    Aggregates { text, wire }
}

fn percent(value: f64) -> String {
    format!("{:.1}%", value * 100.0)
}

fn print_report(rows: &[Row], aggregates: &Aggregates, client: ClientKind) {
    println!();
    println!("## fastsh MCP token benchmark (client: {})", client.name());
    println!();
    println!("### Text channel (result.content text)");
    println!();
    println!("| Scenario · sample | base B | cand B | chars/4 | fastsh_ratio | heuristic_bpe |");
    println!("| --- | ---: | ---: | ---: | ---: | ---: |");
    for row in rows {
        let b = row.base_text_est();
        let c = row.cand_text_est();
        println!(
            "| `{}` · {} | {} | {} | {} | {} | {} |",
            row.scenario,
            row.sample,
            row.base_text.len(),
            row.cand_text.len(),
            percent(reduction(b.chars4, c.chars4)),
            percent(reduction(b.fastsh_ratio, c.fastsh_ratio)),
            percent(reduction(b.heuristic_bpe, c.heuristic_bpe)),
        );
    }
    print_aggregate_row(&aggregates.text);
    println!();

    println!("### Wire channel (full JSON-RPC line)");
    println!();
    println!("| Scenario · sample | base B | cand B | chars/4 | fastsh_ratio | heuristic_bpe |");
    println!("| --- | ---: | ---: | ---: | ---: | ---: |");
    for row in rows {
        let b = row.base_wire_est();
        let c = row.cand_wire_est();
        println!(
            "| `{}` · {} | {} | {} | {} | {} | {} |",
            row.scenario,
            row.sample,
            row.base_wire.len(),
            row.cand_wire.len(),
            percent(reduction(b.chars4, c.chars4)),
            percent(reduction(b.fastsh_ratio, c.fastsh_ratio)),
            percent(reduction(b.heuristic_bpe, c.heuristic_bpe)),
        );
    }
    print_aggregate_row(&aggregates.wire);
    println!();

    println!("### Static schema tax, amortized over 15 turns");
    println!();
    println!("| estimator | base tok/turn | cand tok/turn | reduction |");
    println!("| --- | ---: | ---: | ---: |");
    if let Some(row) = rows
        .iter()
        .find(|r| r.scenario == "mcp_static_schema" && r.sample == "static_1x")
    {
        let b = row.base_text_est();
        let c = row.cand_text_est();
        for (idx, label) in Estimates::labels().into_iter().enumerate() {
            let base = b.values()[idx].div_ceil(15);
            let cand = c.values()[idx].div_ceil(15);
            println!(
                "| {label} | {base} | {cand} | {} |",
                percent(reduction(base, cand))
            );
        }
    }
    println!();
}

fn print_aggregate_row(totals: &[Totals; Estimates::COUNT]) {
    let cells: Vec<String> = totals
        .iter()
        .map(|t| format!("{} ({}/{})", percent(t.reduction()), t.cand, t.base))
        .collect();
    println!(
        "| **Aggregate (sum of estimator tokens, not bytes)** | **{}** | **{}** | **{}** | **{}** | **{}** |",
        totals.iter().map(|t| t.base).sum::<u64>(),
        totals.iter().map(|t| t.cand).sum::<u64>(),
        cells[0],
        cells[1],
        cells[2],
    );
}

fn write_report_json(
    path: &Path,
    rows: &[Row],
    aggregates: &Aggregates,
    baseline: &Path,
    candidate: &Path,
    client: ClientKind,
) {
    let mut out = String::new();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"client\": {},", json_string(client.name()));
    let _ = writeln!(
        out,
        "  \"baseline\": {},",
        json_string(&baseline.display().to_string())
    );
    let _ = writeln!(
        out,
        "  \"candidate\": {},",
        json_string(&candidate.display().to_string())
    );
    out.push_str("  \"rows\": [\n");
    for (idx, row) in rows.iter().enumerate() {
        let bt = row.base_text_est();
        let ct = row.cand_text_est();
        let bw = row.base_wire_est();
        let cw = row.cand_wire_est();
        let _ = writeln!(
            out,
            "    {{\"scenario\": {}, \"sample\": {}, \"web\": {}, \"base_text_bytes\": {}, \"cand_text_bytes\": {}, \"base_wire_bytes\": {}, \"cand_wire_bytes\": {}, \"base_text\": {}, \"cand_text\": {}, \"base_wire\": {}, \"cand_wire\": {}}}{}",
            json_string(row.scenario),
            json_string(&row.sample),
            row.web,
            row.base_text.len(),
            row.cand_text.len(),
            row.base_wire.len(),
            row.cand_wire.len(),
            estimates_json(bt),
            estimates_json(ct),
            estimates_json(bw),
            estimates_json(cw),
            if idx + 1 == rows.len() { "" } else { "," }
        );
    }
    out.push_str("  ],\n");
    out.push_str("  \"aggregate\": {\n");
    out.push_str("    \"text\": ");
    out.push_str(&aggregate_json(&aggregates.text));
    out.push_str(",\n    \"wire\": ");
    out.push_str(&aggregate_json(&aggregates.wire));
    out.push('\n');
    out.push_str("  }\n");
    out.push_str("}\n");
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(path, out).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
}

fn estimates_json(est: Estimates) -> String {
    format!(
        "{{\"chars4\": {}, \"fastsh_ratio\": {}, \"heuristic_bpe\": {}}}",
        est.chars4, est.fastsh_ratio, est.heuristic_bpe
    )
}

fn aggregate_json(totals: &[Totals; Estimates::COUNT]) -> String {
    let labels = Estimates::labels();
    let mut out = String::from("{");
    for (idx, (label, total)) in labels.iter().zip(totals.iter()).enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(
            out,
            "{}: {{\"base\": {}, \"cand\": {}, \"reduction\": {:.6}}}",
            json_string(label),
            total.base,
            total.cand,
            total.reduction()
        );
    }
    out.push('}');
    out
}

fn report_path() -> PathBuf {
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("target"));
    target.join("token-bench").join("report.json")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn candidate_binary() -> PathBuf {
    std::env::var_os("FASTSH_BENCH_CANDIDATE_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_fastsh")))
}

fn baseline_binary() -> Option<PathBuf> {
    std::env::var_os("FASTSH_BENCH_BASELINE_BIN").map(PathBuf::from)
}

#[test]
fn token_bench_smoke() {
    let binary = candidate_binary();
    assert!(binary.exists(), "candidate binary missing: {}", binary.display());

    let first = run_suite(&binary, ClientKind::Antigravity, "run1", true);
    let second = run_suite(&binary, ClientKind::Antigravity, "run2", true);
    assert_suites_deterministic(&first, &second);

    // Every scenario must have produced non-empty text and wire channels.
    for scenario in &first.scenarios {
        for sample in &scenario.samples {
            assert!(
                !sample.text.is_empty(),
                "{} · {} produced empty text",
                scenario.name,
                sample.label
            );
            assert!(
                !sample.wire.is_empty(),
                "{} · {} produced empty wire",
                scenario.name,
                sample.label
            );
        }
    }

    // The alternate pinned client identity must negotiate the same tool set.
    let workspace = IsolatedWorkspace::new("claude");
    let mut mcp = McpClient::spawn(&binary, &workspace);
    let (init, tools) = mcp.handshake(ClientKind::ClaudeCode);
    assert!(!init.is_error, "claude-code initialize failed: {}", init.text);
    assert!(!tools.is_error, "claude-code tools/list failed: {}", tools.text);
    assert_eq!(count_tools(&tools.text), 3);
    drop(mcp);
    drop(workspace);

    println!(
        "token_bench_smoke: {} scenarios deterministic across two runs",
        first.scenarios.len()
    );
}

fn assert_suites_deterministic(first: &Suite, second: &Suite) {
    assert_eq!(first.scenarios.len(), second.scenarios.len());
    for (a, b) in first.scenarios.iter().zip(second.scenarios.iter()) {
        assert_eq!(a.name, b.name);
        assert_eq!(
            a.samples.len(),
            b.samples.len(),
            "{} sample count changed",
            a.name
        );
        for (sa, sb) in a.samples.iter().zip(b.samples.iter()) {
            assert_eq!(sa.label, sb.label, "{} sample order changed", a.name);
            let ca = canonicalize(&sa.text, &a.workspace_root);
            let cb = canonicalize(&sb.text, &b.workspace_root);
            assert_eq!(
                ca, cb,
                "{} · {} text is not deterministic",
                a.name, sa.label
            );
            let wa = canonicalize(&sa.wire, &a.workspace_root);
            let wb = canonicalize(&sb.wire, &b.workspace_root);
            assert_eq!(
                wa, wb,
                "{} · {} wire is not deterministic",
                a.name, sa.label
            );
        }
    }
}

#[test]
#[ignore = "compares two binaries; set FASTSH_BENCH_BASELINE_BIN (optional FASTSH_BENCH_MIN_PCT floor)"]
fn token_bench_compare() {
    let Some(baseline) = baseline_binary() else {
        eprintln!(
            "token_bench_compare: FASTSH_BENCH_BASELINE_BIN is not set; skipping comparison"
        );
        return;
    };
    let candidate = candidate_binary();
    assert!(baseline.exists(), "baseline binary missing: {}", baseline.display());
    assert!(
        candidate.exists(),
        "candidate binary missing: {}",
        candidate.display()
    );

    let client = ClientKind::from_env();
    let base_suite = run_suite(&baseline, client, "base", false);
    let cand_suite = run_suite(&candidate, client, "cand", true);
    let rows = compare_suites(&base_suite, &cand_suite);
    let aggregates = aggregate(&rows);
    print_report(&rows, &aggregates, client);
    let path = report_path();
    write_report_json(&path, &rows, &aggregates, &baseline, &candidate, client);
    println!("report written to {}", path.display());

    // Report-only unless a positive floor is configured. Shared correctness
    // checks run for both binaries. Candidate-only invariants run only for the
    // candidate suite.
    if let Ok(raw) = std::env::var("FASTSH_BENCH_MIN_PCT") {
        if let Ok(floor) = raw.parse::<f64>() {
            if floor > 0.0 {
                for (channel, totals) in [("text", &aggregates.text), ("wire", &aggregates.wire)] {
                    for (idx, label) in Estimates::labels().into_iter().enumerate() {
                        let total = totals[idx];
                        let pct = total.reduction() * 100.0;
                        assert!(
                            pct + 1e-9 >= floor,
                            "aggregate {channel} reduction for {label} is {pct:.1}% (< {floor:.1}%); base={} cand={}",
                            total.base,
                            total.cand
                        );
                    }
                }
            }
        }
    }
}
