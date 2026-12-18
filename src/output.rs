use std::borrow::Cow;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::digest::{self, JumpHint};
use crate::shell::{BatchJob, BatchOutput, RunOutput, SourceRef};
use crate::web;

pub const DEFAULT_RUN_MAX_OUTPUT_BYTES: usize = 16_384;
pub const DEFAULT_BATCH_MAX_OUTPUT_BYTES: usize = 8_800;
pub const DEFAULT_CONSERVATIVE_MCP_MTU_BYTES: usize = 8_800;
const MAX_CMD_HEADER_CHARS: usize = 48;
const COMPACT_CMD_HEADER_CHARS: usize = 28;
const OVERFLOW_RETENTION_SECS: u64 = 6 * 3600;
const OVERFLOW_MAX_FILES: usize = 256;
const MAX_ANSI_STRING_SEQ_BYTES: usize = 4096;
const MAX_CSI_SEQ_BYTES: usize = 256;

static OVERFLOW_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn env_max_output_bytes() -> Option<usize> {
    std::env::var("FASTSH_MAX_OUTPUT_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
}

pub fn configured_max_output_bytes(default_bytes: usize) -> usize {
    env_max_output_bytes().unwrap_or(default_bytes)
}

/// Returns the default MCP wire MTU for a normalized client slug.
/// Confirmed large-window hosts (`claude-code`, `claude-desktop`, `codex`, `cursor`)
/// get `16,384 B`; Antigravity and unknown/unidentified clients default conservatively
/// to `8,800 B` so Antigravity's 10 KB inline spill cliff is never crossed accidentally.
pub fn host_default_run_mtu(client: &str) -> usize {
    match client {
        "claude-code" | "claude-desktop" | "codex" | "cursor" => DEFAULT_RUN_MAX_OUTPUT_BYTES,
        _ => DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
    }
}

fn is_fastsh_overflow_filename(name: &str) -> bool {
    let Some(stem) = name
        .strip_prefix("fastsh-out-")
        .and_then(|rest| rest.strip_suffix(".txt"))
    else {
        return false;
    };
    let mut parts = stem.split('-');
    let (Some(pid), Some(ms), Some(seq), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    [pid, ms, seq]
        .into_iter()
        .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
}

fn gc_overflow_files_in_dir(dir: &std::path::Path, max_age_secs: u64, max_files: usize) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let now = SystemTime::now();
    let max_age = Duration::from_secs(max_age_secs);
    let mut kept: Vec<(SystemTime, PathBuf)> = Vec::new();

    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !is_fastsh_overflow_filename(name_str) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let modified = meta.modified().unwrap_or(UNIX_EPOCH);
        let expired = now
            .duration_since(modified)
            .is_ok_and(|age| age > max_age);
        if expired {
            let _ = std::fs::remove_file(&path);
        } else {
            kept.push((modified, path));
        }
    }

    if kept.len() > max_files {
        kept.sort_by_key(|(mtime, _)| *mtime);
        let excess = kept.len() - max_files;
        for (_, path) in kept.into_iter().take(excess) {
            let _ = std::fs::remove_file(path);
        }
    }
}

pub fn save_overflow_file(text: &str) -> Result<PathBuf, std::io::Error> {
    save_overflow_file_with_writer(|w| w.write_all(text.as_bytes()))
}

/// Creates a unique spill file and streams its content through `write_fn`, so callers with
/// several pieces (stdout + stderr, batch jobs) never render a full-body copy just to spill it.
pub fn save_overflow_file_with_writer<F>(write_fn: F) -> Result<PathBuf, std::io::Error>
where
    F: FnOnce(&mut dyn Write) -> Result<(), std::io::Error>,
{
    let temp_dir = std::env::temp_dir();
    let pid = std::process::id();
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();

    let peek = OVERFLOW_SEQ.load(Ordering::Relaxed);
    if peek == 1 || peek.is_multiple_of(32) {
        gc_overflow_files_in_dir(&temp_dir, OVERFLOW_RETENTION_SECS, OVERFLOW_MAX_FILES);
    }

    let mut last_err = None;
    let mut opened: Option<(std::fs::File, PathBuf)> = None;
    for _ in 0..8 {
        let seq = OVERFLOW_SEQ.fetch_add(1, Ordering::Relaxed);
        let save_path = temp_dir.join(format!("fastsh-out-{pid}-{ms}-{seq}.txt"));
        match OpenOptions::new().write(true).create_new(true).open(&save_path) {
            Ok(f) => {
                opened = Some((f, save_path));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
            }
            Err(e) => return Err(e),
        }
    }

    let Some((f, save_path)) = opened else {
        return Err(last_err.unwrap_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "failed to create unique overflow file",
            )
        }));
    };
    let mut w = std::io::BufWriter::with_capacity(64 * 1024, f);
    write_fn(&mut w)?;
    w.flush()?;
    Ok(save_path)
}

/// Strips ANSI/VT CSI, OSC, DCS, APC, PM, SOS, and ISO-2022 escape sequences while preserving plain UTF-8 text.
pub fn strip_ansi(input: &str) -> String {
    strip_ansi_cow(input).into_owned()
}

/// `Cow` variant of [`strip_ansi`]: borrows `input` unchanged when it contains no ESC byte, so
/// the common plain-text path avoids a full copy.
pub fn strip_ansi_cow(input: &str) -> Cow<'_, str> {
    if !input.as_bytes().contains(&0x1b) {
        return Cow::Borrowed(input);
    }
    Cow::Owned(strip_ansi_with_offset(input, 0).0)
}

/// Strips ANSI escape sequences from `input` while mapping byte offset `split_byte` in `input`
/// to the corresponding byte offset in the returned cleaned string.
pub(crate) fn strip_ansi_with_offset(input: &str, split_byte: usize) -> (String, usize) {
    let clamped_split = split_byte.min(input.len());
    if !input.as_bytes().contains(&0x1b) {
        return (input.to_string(), clamped_split);
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut mapped_split: Option<usize> = None;
    let mut i = 0;
    while i < bytes.len() {
        if mapped_split.is_none() && i >= clamped_split {
            mapped_split = Some(out.len());
        }
        if bytes[i] == 0x1b {
            if i + 1 >= bytes.len() {
                break;
            }
            match bytes[i + 1] {
                b'[' => {
                    // CSI: ESC [ (params 0x30..=0x3f)* (inter 0x20..=0x2f)* (final 0x40..=0x7e)
                    let scan_end = i.saturating_add(2 + MAX_CSI_SEQ_BYTES).min(bytes.len());
                    let mut j = i + 2;
                    while j < scan_end && (0x20..=0x3f).contains(&bytes[j]) {
                        j += 1;
                    }
                    if j < scan_end && (0x40..=0x7e).contains(&bytes[j]) {
                        i = j + 1;
                    } else if j >= bytes.len() {
                        i = bytes.len();
                    } else {
                        i += 2;
                    }
                }
                b']' | b'P' | b'_' | b'^' | b'X' => {
                    // String-terminated control sequences: OSC (]), DCS (P), APC (_), PM (^), SOS (X).
                    // Bounded scan stops on BEL (0x07), ST (ESC \), or `\n` (preserving `\n`).
                    let scan_end = i
                        .saturating_add(2 + MAX_ANSI_STRING_SEQ_BYTES)
                        .min(bytes.len());
                    let mut j = i + 2;
                    let mut closed = false;
                    while j < scan_end {
                        if bytes[j] == 0x07 {
                            j += 1;
                            closed = true;
                            break;
                        }
                        if bytes[j] == 0x1b && j + 1 < bytes.len() && bytes[j + 1] == b'\\' {
                            j += 2;
                            closed = true;
                            break;
                        }
                        if bytes[j] == b'\n' {
                            closed = true;
                            break;
                        }
                        j += 1;
                    }
                    if closed {
                        i = j;
                    } else if j >= bytes.len() {
                        i = bytes.len();
                    } else {
                        i += 2;
                    }
                }
                _ => {
                    let b1 = bytes[i + 1];
                    if (0x20..=0x2f).contains(&b1) {
                        // ECMA-48 intermediate bytes (e.g. `ESC ( B` ISO-2022 charset switch) + final byte
                        let scan_end = i.saturating_add(2 + MAX_CSI_SEQ_BYTES).min(bytes.len());
                        let mut j = i + 2;
                        while j < scan_end && (0x20..=0x2f).contains(&bytes[j]) {
                            j += 1;
                        }
                        if j < scan_end && (0x30..=0x7e).contains(&bytes[j]) {
                            i = j + 1;
                        } else if j >= bytes.len() {
                            i = bytes.len();
                        } else {
                            i += 2;
                        }
                    } else if (0x30..=0x7e).contains(&b1) {
                        i += 2;
                    } else {
                        // Do not eat lead byte of a following UTF-8 char or control sequence.
                        i += 1;
                    }
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let cleaned_split = mapped_split.unwrap_or(out.len());
    let text =
        String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
    let mut safe_split = cleaned_split.min(text.len());
    while safe_split > 0 && !text.is_char_boundary(safe_split) {
        safe_split -= 1;
    }
    (text, safe_split)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum SignalLevel {
    None,
    Warning,
    Error,
}

fn is_ident_word_boundary(raw_bytes: &[u8], lower_bytes: &[u8], pos: usize, end: usize) -> bool {
    let left_ok = pos == 0
        || (!lower_bytes[pos - 1].is_ascii_alphanumeric() && lower_bytes[pos - 1] != b'_')
        || (raw_bytes[pos].is_ascii_uppercase() && raw_bytes[pos - 1].is_ascii_lowercase());
    let right_ok = end >= lower_bytes.len()
        || (!lower_bytes[end].is_ascii_alphanumeric() && lower_bytes[end] != b'_');
    left_ok && right_ok
}

fn has_signal_word(trimmed: &str, lower: &str, kw: &str, suffixes: &[&str]) -> bool {
    let raw_bytes = trimmed.as_bytes();
    let lower_bytes = lower.as_bytes();
    if raw_bytes.len() != lower_bytes.len() {
        return lower.contains(kw);
    }
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(kw) {
        let pos = start + rel;
        let base_end = pos + kw.len();
        for suf in suffixes {
            if lower[base_end..].starts_with(suf) {
                let end = base_end + suf.len();
                if is_ident_word_boundary(raw_bytes, lower_bytes, pos, end) {
                    return true;
                }
            }
        }
        start = pos + 1;
    }
    false
}

fn contains_keyword_outside_zero_count(trimmed: &str, lower: &str, kw: &str, allow_plural_s: bool) -> bool {
    let raw_bytes = trimmed.as_bytes();
    let bytes = lower.as_bytes();
    let same_len = raw_bytes.len() == bytes.len();
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(kw) {
        let pos = start + rel;
        let mut after = pos + kw.len();
        if allow_plural_s && bytes.get(after) == Some(&b's') {
            after += 1;
        }
        if same_len && !is_ident_word_boundary(raw_bytes, bytes, pos, after) {
            start = pos + 1;
            continue;
        }

        // Ignore `<standalone '0'> <kw>` (e.g. "0 failed", "0 errors") while keeping "10 failed".
        let mut preceded_by_zero = false;
        let mut p = pos;
        while p > 0 && (bytes[p - 1] == b' ' || bytes[p - 1] == b'\t') {
            p -= 1;
        }
        if p > 0 && bytes[p - 1] == b'0' {
            let before_zero_is_boundary = p < 2 || !bytes[p - 2].is_ascii_alphanumeric();
            if before_zero_is_boundary {
                preceded_by_zero = true;
            }
        }

        // Ignore `<kw>[s][:|=] <standalone '0'>` (e.g. "Errors: 0", "failed: 0").
        let mut followed_by_zero = false;
        let mut q = pos + kw.len();
        if q < bytes.len() && bytes[q] == b's' {
            q += 1;
        }
        if q < bytes.len() && (bytes[q] == b':' || bytes[q] == b'=') {
            q += 1;
            while q < bytes.len() && (bytes[q] == b' ' || bytes[q] == b'\t') {
                q += 1;
            }
            if q < bytes.len() && bytes[q] == b'0' {
                let after_zero_is_boundary =
                    q + 1 >= bytes.len() || !bytes[q + 1].is_ascii_alphanumeric();
                if after_zero_is_boundary {
                    followed_by_zero = true;
                }
            }
        }

        if !preceded_by_zero && !followed_by_zero {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn contains_cjk_error_outside_zero(trimmed: &str, kw: &str) -> bool {
    let mut start = 0usize;
    while let Some(rel) = trimmed[start..].find(kw) {
        let pos = start + rel;
        let before = trimmed[..pos].trim_end();
        let zero_prefixed = before
            .strip_suffix('0')
            .is_some_and(|rest| rest.chars().next_back().is_none_or(|c| !c.is_ascii_alphanumeric()))
            || before
                .strip_suffix("0个")
                .is_some_and(|rest| {
                    rest.chars().next_back().is_none_or(|c| !c.is_ascii_alphanumeric())
                })
            || before.ends_with('无')
            || before.ends_with("没有");
        if !zero_prefixed {
            return true;
        }
        start = pos + kw.len();
    }
    false
}

fn is_build_chatter_shape(trimmed: &str, lower: &str) -> bool {
    let prefix_match = trimmed.starts_with("Compiling ")
        || trimmed.starts_with("Downloading ")
        || trimmed.starts_with("Downloaded ")
        || trimmed.starts_with("Updating ")
        || trimmed.starts_with("Blocking waiting for file lock")
        || trimmed.starts_with("Locking ")
        || trimmed.starts_with("Fresh ")
        || trimmed.starts_with("Checking ")
        || trimmed.starts_with("Resolving ")
        || trimmed.starts_with("Fetching ")
        || trimmed.starts_with("Extracting ")
        || trimmed.starts_with("Linking ")
        || trimmed.starts_with("go: downloading ")
        || trimmed.starts_with("Progress: resolved")
        || trimmed.starts_with("Progress: downloaded")
        || (trimmed.starts_with("added ") && trimmed.contains("package"))
        || (trimmed.starts_with("removed ") && trimmed.contains("package"))
        || trimmed.starts_with("make[")
        || (trimmed.starts_with('#')
            && trimmed[1..].starts_with(|c: char| c.is_ascii_digit())
            && trimmed.contains("]"))
        || (trimmed.starts_with("Step ")
            && trimmed.contains('/')
            && trimmed.contains(':'));
    prefix_match
        && !lower.contains("error:")
        && !lower.contains("error[")
        && !contains_keyword_outside_zero_count(trimmed, lower, "failed", false)
        && !has_signal_word(trimmed, lower, "fatal", &[""])
        && !has_signal_word(trimmed, lower, "panic", &["", "s", "ked", "king"])
        && !lower.contains("warning:")
}

fn is_passing_test_shape(trimmed: &str, lower: &str) -> bool {
    let dot_run = trimmed.len() >= 2
        && trimmed.bytes().all(|b| matches!(b, b'.' | b's' | b'x'))
        && trimmed.matches('.').count() >= 2;
    let pass_shape = dot_run
        || (trimmed.starts_with("test ") && trimmed.ends_with("... ok"))
        || trimmed.starts_with("PASS ")
        || trimmed == "PASS"
        || trimmed.starts_with("PASSED ")
        || trimmed.ends_with(" PASSED")
        || (trimmed.contains(" PASSED [") && trimmed.ends_with("%]"))
        || trimmed.starts_with("--- PASS")
        || (trimmed.starts_with("ok  ") && trimmed.contains('\t'))
        || trimmed.starts_with("ok\t")
        || trimmed.starts_with("✓ ")
        || trimmed.starts_with("✔ ")
        || (trimmed.contains("Test #") && trimmed.ends_with("Passed"));
    pass_shape
        && !contains_keyword_outside_zero_count(trimmed, lower, "failed", false)
        && !has_signal_word(trimmed, lower, "panic", &["", "s", "ked", "king"])
        && !lower.contains("error:")
        && !has_signal_word(trimmed, lower, "traceback", &[""])
        && !has_signal_word(trimmed, lower, "assertion", &["", "s"])
}

pub(crate) fn classify_signal_line_lower(trimmed: &str, lower: &str) -> SignalLevel {
    if is_build_chatter_shape(trimmed, lower) || is_passing_test_shape(trimmed, lower) {
        return SignalLevel::None;
    }

    let starts_hard = lower.starts_with("error")
        || lower.starts_with("fatal")
        || lower.starts_with("panic")
        || lower.starts_with("fail")
        || trimmed.starts_with("--- FAIL:")
        || trimmed.starts_with("--- FAIL ")
        || trimmed.starts_with("● ")
        || trimmed.starts_with("× ")
        || trimmed.starts_with("✕ ");
    let explicit_warning_prefix = !starts_hard
        && !lower.contains("fatal error")
        && !lower.contains(": error:")
        && !lower.contains("error[")
        && (lower.starts_with("warning:")
            || lower.starts_with("warning[")
            || lower.starts_with("warn:")
            || lower.starts_with("warn ")
            || lower.starts_with("[warn")
            || lower.contains(": warning:")
            || lower.contains(": warning ")
            || lower.contains("] warn")
            || trimmed.starts_with("警告")
            || trimmed.starts_with("[警告"));
    if explicit_warning_prefix {
        return SignalLevel::Warning;
    }

    let has_exit_err = (lower.contains(" exit ")
        || lower.contains("exit code")
        || lower.contains("exit status"))
        && !lower.contains("exit code 0")
        && !lower.contains("exit code: 0")
        && !lower.contains("exit status 0")
        && !lower.contains("exit status: 0");

    let is_hard = contains_keyword_outside_zero_count(trimmed, lower, "error", true)
        || contains_keyword_outside_zero_count(trimmed, lower, "failed", false)
        || contains_keyword_outside_zero_count(trimmed, lower, "failure", true)
        || has_signal_word(trimmed, lower, "panic", &["", "s", "ked", "king"])
        || has_signal_word(trimmed, lower, "traceback", &[""])
        || has_signal_word(trimmed, lower, "assertion", &["", "s"])
        || has_signal_word(trimmed, lower, "exception", &["", "s"])
        || has_signal_word(trimmed, lower, "fatal", &[""])
        || lower.contains("caused by:")
        || has_signal_word(trimmed, lower, "segfault", &["", "ed"])
        || lower.contains("segmentation fault")
        || lower.contains("core dumped")
        || lower.contains("stack overflow")
        || lower.contains("out of memory")
        || has_signal_word(trimmed, lower, "unhandled", &[""])
        || has_signal_word(trimmed, lower, "aborted", &[""])
        || lower.contains("abort trap")
        || lower.contains("undefined reference")
        || lower.contains("unresolved external")
        || lower.contains("cannot find")
        || lower.contains("no such file")
        || lower.contains("permission denied")
        || lower.contains("command not found")
        || lower == "fail"
        || lower.starts_with("fail ")
        || lower.starts_with("fail:")
        || lower.starts_with("fail\t")
        || trimmed.starts_with("--- FAIL:")
        || trimmed.starts_with("--- FAIL ")
        || trimmed.starts_with("● ")
        || trimmed.starts_with("× ")
        || trimmed.starts_with("✕ ")
        || lower.starts_with("err:")
        || lower.starts_with("err ")
        || lower.starts_with("[err]")
        || trimmed.starts_with("E   ")
        || has_exit_err
        || contains_cjk_error_outside_zero(trimmed, "错误")
        || trimmed.contains("异常")
        || contains_cjk_error_outside_zero(trimmed, "失败")
        || trimmed.contains("致命")
        || trimmed.contains("报错")
        || trimmed.contains("崩溃")
        || contains_cjk_error_outside_zero(trimmed, "エラー")
        || contains_cjk_error_outside_zero(trimmed, "失敗")
        || trimmed.contains("例外")
        || trimmed.contains("致命的");
    if is_hard {
        return SignalLevel::Error;
    }

    if lower.contains("warning:")
        || lower.contains("[warn]")
        || lower.contains("warn:")
        || trimmed.contains("警告:")
        || trimmed.contains("警告：")
    {
        return SignalLevel::Warning;
    }

    SignalLevel::None
}

pub(crate) fn classify_signal_line(trimmed: &str) -> SignalLevel {
    if trimmed.is_empty() {
        return SignalLevel::None;
    }
    let lower = trimmed.to_ascii_lowercase();
    classify_signal_line_lower(trimmed, &lower)
}

pub(crate) fn is_hard_error_line(trimmed: &str) -> bool {
    classify_signal_line(trimmed) == SignalLevel::Error
}

fn is_structured_error_line_lower(trimmed: &str, lower: &str) -> bool {
    lower.starts_with("error:")
        || lower.starts_with("error[")
        || lower.starts_with("fatal:")
        || lower.starts_with("fatal error")
        || lower.starts_with("traceback (most recent call last)")
        || lower.starts_with("thread '")
        || lower.starts_with("failed ")
        || lower.starts_with("failed:")
        || lower == "fail"
        || lower.starts_with("fail ")
        || lower.starts_with("fail:")
        || lower.starts_with("fail\t")
        || trimmed.starts_with("--- FAIL:")
        || trimmed.starts_with("--- FAIL ")
        || trimmed.starts_with("● ")
        || trimmed.starts_with("× ")
        || trimmed.starts_with("✕ ")
        || lower.starts_with("panic:")
        || lower.starts_with("panicked at")
        || lower.starts_with("caused by:")
        || lower.starts_with("[error]")
        || lower.starts_with("[err]")
        || lower.starts_with("[fatal]")
        || lower.starts_with("err:")
        || lower.starts_with("exception:")
        || lower.starts_with("unhandled")
        || trimmed.starts_with("E   ")
        || trimmed.starts_with("错误:")
        || trimmed.starts_with("错误：")
        || trimmed.starts_with("异常:")
        || trimmed.starts_with("异常：")
        || trimmed.starts_with("致命")
        || trimmed.starts_with("报错")
        || trimmed.starts_with("エラー:")
        || trimmed.starts_with("失敗:")
        || trimmed.starts_with("例外:")
        || lower.contains(" [error]")
        || lower.contains(" [fatal]")
        || lower.contains(" error ")
        || lower.contains(": error:")
        || lower.contains(": error ")
        || lower.contains(": fatal error")
        || lower.contains("]: error")
}

#[allow(dead_code)]
pub(crate) fn is_structured_error_line(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    classify_signal_line_lower(trimmed, &lower) == SignalLevel::Error
        && is_structured_error_line_lower(trimmed, &lower)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LineSignal {
    pub level: SignalLevel,
    pub is_chatter_or_pass: bool,
    pub is_structured_error: bool,
}

pub(crate) fn analyze_signal_line_with_buf(trimmed: &str, lower_buf: &mut String) -> LineSignal {
    if trimmed.is_empty() {
        return LineSignal {
            level: SignalLevel::None,
            is_chatter_or_pass: false,
            is_structured_error: false,
        };
    }
    lower_buf.clear();
    lower_buf.push_str(trimmed);
    lower_buf.make_ascii_lowercase();
    let lower = lower_buf.as_str();
    if is_build_chatter_shape(trimmed, lower) || is_passing_test_shape(trimmed, lower) {
        return LineSignal {
            level: SignalLevel::None,
            is_chatter_or_pass: true,
            is_structured_error: false,
        };
    }
    let level = classify_signal_line_lower(trimmed, lower);
    let is_structured_error =
        level == SignalLevel::Error && is_structured_error_line_lower(trimmed, lower);
    LineSignal {
        level,
        is_chatter_or_pass: false,
        is_structured_error,
    }
}

pub(crate) fn is_build_chatter(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    is_build_chatter_shape(trimmed, &lower)
}

pub(crate) fn is_passing_test_line(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    is_passing_test_shape(trimmed, &lower)
}

fn is_build_chatter_buf(trimmed: &str, lower_buf: &mut String) -> bool {
    if trimmed.is_empty() {
        return false;
    }
    lower_buf.clear();
    lower_buf.push_str(trimmed);
    lower_buf.make_ascii_lowercase();
    is_build_chatter_shape(trimmed, lower_buf.as_str())
}

fn is_passing_test_line_buf(trimmed: &str, lower_buf: &mut String) -> bool {
    if trimmed.is_empty() {
        return false;
    }
    lower_buf.clear();
    lower_buf.push_str(trimmed);
    lower_buf.make_ascii_lowercase();
    is_passing_test_shape(trimmed, lower_buf.as_str())
}

fn is_stack_frame_line(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with("at ") || trimmed.starts_with("File \"") {
        return true;
    }
    // Rust backtrace: `   0: std::panicking::...`
    let digits: usize = trimmed.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits > 0 && trimmed[digits..].starts_with(": ") {
        return true;
    }
    // Go goroutine frames: `main.foo(0x1)` / `created by ...`
    trimmed.starts_with("created by ")
        || (trimmed.contains('(')
            && trimmed.ends_with(')')
            && trimmed.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && !trimmed.contains(' '))
}

fn normalize_fold_lines(input: &str) -> Vec<String> {
    input
        .lines()
        .map(|raw| {
            let visible = match raw.rfind('\r') {
                Some(pos) => &raw[pos + 1..],
                None => raw,
            };
            visible.trim_end_matches([' ', '\t', '\r']).to_string()
        })
        .collect()
}

/// CR-collapse, blank-run collapse, and consecutive duplicate lines (`[×N]`).
/// Later copies of a line that is not adjacent stay in place.
pub(crate) fn fold_cr_consecutive(input: &str) -> String {
    let raw_lines = normalize_fold_lines(input);
    if raw_lines.is_empty() {
        return String::new();
    }
    let mut out: Vec<String> = Vec::with_capacity(raw_lines.len());
    let mut i = 0usize;
    while i < raw_lines.len() {
        let line = &raw_lines[i];
        if line.trim().is_empty() {
            while i < raw_lines.len() && raw_lines[i].trim().is_empty() {
                i += 1;
            }
            if i < raw_lines.len() {
                out.push(String::new());
            }
            continue;
        }
        let mut rep = 1usize;
        while i + rep < raw_lines.len() && raw_lines[i + rep] == *line {
            rep += 1;
        }
        if rep >= 2 {
            out.push(format!("{line} [×{rep}]"));
        } else {
            out.push(line.clone());
        }
        i += rep;
    }
    out.join("\n")
}

/// Deterministic CLI noise compressor: folds verbose build/test chatter and
/// consecutive duplicate lines while preserving failure diagnostics and the
/// order of non-adjacent repeats.
pub fn fold_compact(input: &str) -> String {
    fold_compact_with_warnings(input, true)
}

pub(crate) fn fold_compact_with_warnings(input: &str, _preserve_warnings: bool) -> String {
    // Non-adjacent lines are always kept, so this flag no longer deletes warnings.
    let had_trailing_nl = input.ends_with('\n');
    let raw_lines = normalize_fold_lines(input);
    if raw_lines.is_empty() {
        return String::new();
    }

    let mut out: Vec<String> = Vec::with_capacity(raw_lines.len());
    let mut lower_buf = String::with_capacity(128);
    let mut i = 0;
    while i < raw_lines.len() {
        let line = &raw_lines[i];
        let trimmed = line.trim();

        if trimmed.is_empty() {
            let start = i;
            while i < raw_lines.len() && raw_lines[i].trim().is_empty() {
                i += 1;
            }
            // Collapse >1 blank to 1; drop a trailing blank run entirely.
            if i < raw_lines.len() && i - start >= 1 {
                out.push(String::new());
            }
            continue;
        }

        if is_stack_frame_line(trimmed) {
            let start = i;
            while i < raw_lines.len() && is_stack_frame_line(raw_lines[i].trim()) {
                i += 1;
            }
            let count = i - start;
            if count > 12 {
                for l in &raw_lines[start..start + 6] {
                    out.push(l.clone());
                }
                out.push(format!("... [+{} frames]", count - 8));
                for l in &raw_lines[i - 2..i] {
                    out.push(l.clone());
                }
            } else {
                for l in &raw_lines[start..i] {
                    out.push(l.clone());
                }
            }
            continue;
        }

        if is_build_chatter_buf(trimmed, &mut lower_buf) {
            let start = i;
            while i < raw_lines.len() && is_build_chatter_buf(raw_lines[i].trim(), &mut lower_buf)
            {
                i += 1;
            }
            let count = i - start;
            if count >= 2 {
                out.push(format!("[folded {count} build/compile progress lines]"));
            } else {
                out.push(raw_lines[start].clone());
            }
            continue;
        }

        if is_passing_test_line_buf(trimmed, &mut lower_buf) {
            let start = i;
            while i < raw_lines.len()
                && is_passing_test_line_buf(raw_lines[i].trim(), &mut lower_buf)
            {
                i += 1;
            }
            let count = i - start;
            if count >= 2 {
                out.push(format!("[folded {count} passing test lines]"));
            } else {
                out.push(raw_lines[start].clone());
            }
            continue;
        }

        // Consecutive duplicates only. A later copy that is not adjacent stays.
        let mut rep = 1usize;
        while i + rep < raw_lines.len() && raw_lines[i + rep] == *line {
            rep += 1;
        }
        if rep >= 2 {
            out.push(format!("{line} [×{rep}]"));
        } else {
            out.push(line.clone());
        }
        i += rep;
    }

    let mut joined = out.join("\n");
    if had_trailing_nl && !joined.is_empty() {
        joined.push('\n');
    }
    joined
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CutMode {
    Head,
    HeadTail,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct BudgetFrame<'a> {
    pub header: &'a str,
    pub body: &'a str,
    pub footer: &'a str,
}

impl<'a> BudgetFrame<'a> {
    #[allow(dead_code)]
    pub(crate) fn body_budget(&self, max_bytes: usize) -> usize {
        if max_bytes == 0 {
            return 0;
        }
        max_bytes.saturating_sub(self.header.len() + self.footer.len())
    }

    pub(crate) fn render(&self, max_bytes: usize, mode: CutMode) -> String {
        self.render_with_note(max_bytes, mode, "")
    }

    pub(crate) fn render_with_note(&self, max_bytes: usize, mode: CutMode, note: &str) -> String {
        if max_bytes == 0 {
            return String::new();
        }
        let fixed = self.header.len() + self.footer.len();
        if fixed >= max_bytes {
            if self.header.is_empty() && self.footer.len() <= max_bytes {
                return fit_utf8_fence_safe(self.footer, max_bytes, CutMode::Head);
            }
            let combined = format!("{}{}", self.header, self.footer);
            return fit_utf8_fence_safe(&combined, max_bytes, CutMode::Head);
        }
        let body_budget = max_bytes - fixed;
        let fitted_body = if self.body.is_empty() {
            String::new()
        } else {
            match mode {
                CutMode::Head => fit_utf8_fence_safe(self.body, body_budget, CutMode::Head),
                CutMode::HeadTail => fit_head_tail_with_note(self.body, body_budget, note),
            }
        };
        let mut out =
            String::with_capacity(self.header.len() + fitted_body.len() + self.footer.len());
        out.push_str(self.header);
        out.push_str(&fitted_body);
        out.push_str(self.footer);
        if out.len() > max_bytes
            || ((out.contains("```") || out.contains("~~~"))
                && scan_unclosed_fence(&out).is_some())
        {
            let safe_body = fit_utf8_fence_safe(&fitted_body, body_budget, CutMode::Head);
            let mut rebuilt =
                String::with_capacity(self.header.len() + safe_body.len() + self.footer.len());
            rebuilt.push_str(self.header);
            rebuilt.push_str(&safe_body);
            rebuilt.push_str(self.footer);
            if rebuilt.len() <= max_bytes
                && (!(rebuilt.contains("```") || rebuilt.contains("~~~"))
                    || scan_unclosed_fence(&rebuilt).is_none())
            {
                rebuilt
            } else {
                fit_utf8_fence_safe(&rebuilt, max_bytes, CutMode::Head)
            }
        } else {
            out
        }
    }
}

fn scan_unclosed_fence(s: &str) -> Option<(usize, String)> {
    if !s.contains("```") && !s.contains("~~~") {
        return None;
    }
    let mut ft = digest::FenceTracker::default();
    let mut open_byte_start: Option<usize> = None;
    let mut offset = 0usize;
    for seg in s.split_inclusive('\n') {
        let line = seg.trim_end_matches(['\n', '\r']);
        let was_active = ft.closing_fence().is_some();
        ft.feed_line(line);
        let is_active = ft.closing_fence().is_some();
        if !was_active && is_active {
            open_byte_start = Some(offset);
        } else if was_active && !is_active {
            open_byte_start = None;
        }
        offset += seg.len();
    }
    ft.closing_fence()
        .map(|close| (open_byte_start.unwrap_or(0), close))
}

pub(crate) fn fit_utf8_fence_safe(text: &str, max_bytes: usize, mode: CutMode) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    match mode {
        CutMode::Head => fit_head_utf8_fence_safe(text, max_bytes),
        CutMode::HeadTail => fit_head_tail_with_note(text, max_bytes, ""),
    }
}

fn fit_head_utf8_fence_safe(text: &str, max_bytes: usize) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    let mut limit = max_bytes.min(text.len());
    if text.len() <= max_bytes {
        match scan_unclosed_fence(text) {
            None => return text.to_string(),
            Some((open_start, close)) => {
                let trimmed = text.trim_end_matches(['\r', '\n']);
                let need = close.len() + 1;
                if trimmed.len() + need <= max_bytes {
                    return format!("{trimmed}\n{close}");
                }
                if max_bytes > need {
                    limit = (max_bytes - need).min(text.len());
                } else {
                    return text[..open_start].trim_end_matches(['\r', '\n']).to_string();
                }
            }
        }
    }

    for _ in 0..4 {
        let cut = floor_char_boundary(text, limit);
        let snapped = if cut < text.len() {
            if let Some(nl) = text[..cut].rfind('\n') {
                if nl > 0 && nl >= cut / 3 {
                    nl
                } else {
                    cut
                }
            } else {
                cut
            }
        } else {
            cut
        };
        let prefix = text[..snapped].trim_end_matches('\r');
        match scan_unclosed_fence(prefix) {
            None => {
                if prefix.len() <= max_bytes {
                    return prefix.to_string();
                }
                limit = floor_char_boundary(prefix, max_bytes);
            }
            Some((open_start, close)) => {
                let trimmed = prefix.trim_end_matches('\n');
                let need = close.len() + 1;
                if trimmed.len() + need <= max_bytes {
                    return format!("{trimmed}\n{close}");
                }
                if max_bytes > need {
                    let next_limit = max_bytes - need;
                    if next_limit < limit {
                        limit = next_limit;
                        continue;
                    }
                }
                return prefix[..open_start]
                    .trim_end_matches(['\r', '\n'])
                    .to_string();
            }
        }
    }

    let fallback = text[..floor_char_boundary(text, max_bytes)].trim_end_matches('\r');
    if let Some((open_start, _)) = scan_unclosed_fence(fallback) {
        return fallback[..open_start]
            .trim_end_matches(['\r', '\n'])
            .to_string();
    }
    fallback.to_string()
}

pub fn truncate_cmd_header(cmd: &str, max_chars: usize) -> String {
    let single_line: String = cmd.split_whitespace().collect::<Vec<_>>().join(" ");
    let count = single_line.chars().count();
    if count <= max_chars || max_chars < 4 {
        return single_line;
    }
    let cut_byte = single_line
        .char_indices()
        .nth(max_chars - 1)
        .map(|(i, _)| i)
        .unwrap_or(single_line.len());
    BudgetFrame {
        header: "",
        body: &single_line[..cut_byte],
        footer: "…",
    }
    .render(cut_byte + "…".len(), CutMode::Head)
}

pub(crate) fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

pub(crate) fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

fn balance_head_tail_fences(text: &str, head_end: usize, tail_start: usize) -> (String, String) {
    let head_raw = text[..head_end].trim_end_matches('\n');
    let mut head_ft = digest::FenceTracker::default();
    for line in head_raw.lines() {
        head_ft.feed_line(line);
    }
    let head = if let Some(close) = head_ft.closing_fence() {
        format!("{head_raw}\n{close}")
    } else {
        head_raw.to_string()
    };

    let tail_raw = text[tail_start..].trim_start_matches('\n');
    if tail_raw.is_empty() {
        return (head, String::new());
    }
    let mut pre_tail_ft = digest::FenceTracker::default();
    for line in text[..tail_start].lines() {
        pre_tail_ft.feed_line(line);
    }
    let mut tail = if let Some(open) = pre_tail_ft.closing_fence() {
        format!("{open}\n{tail_raw}")
    } else {
        tail_raw.to_string()
    };
    let mut tail_ft = digest::FenceTracker::default();
    for line in tail.lines() {
        tail_ft.feed_line(line);
    }
    if let Some(close) = tail_ft.closing_fence() {
        let trimmed_end = tail.trim_end_matches(['\r', '\n']);
        tail = format!("{trimmed_end}\n{close}");
    }
    (head, tail)
}

fn fit_head_tail_with_note(text: &str, max_bytes: usize, note: &str) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    if text.len() <= max_bytes {
        return fit_head_utf8_fence_safe(text, max_bytes);
    }

    let total = text.len();
    let make_marker = |omitted: usize| -> String {
        if note.is_empty() {
            format!("\n\n... [output capped: {total} bytes total, {omitted} bytes omitted] ...\n\n")
        } else {
            format!(
                "\n\n... [output capped: {total} bytes total, {omitted} bytes omitted; {note}] ...\n\n"
            )
        }
    };
    let probe_marker = make_marker(total);
    if max_bytes > probe_marker.len() + 32 {
        let mut reserve = 0usize;
        for _ in 0..3 {
            let body_budget = max_bytes.saturating_sub(probe_marker.len() + reserve);
            if body_budget < 24 {
                break;
            }
            let head_target = body_budget / 2;
            let tail_target = body_budget - head_target;

            let mut head_end = floor_char_boundary(text, head_target);
            if let Some(nl) = text[..head_end].rfind('\n') {
                if nl > head_end / 3 {
                    head_end = nl + 1;
                }
            }

            let raw_tail_start = total.saturating_sub(tail_target);
            let mut tail_start = ceil_char_boundary(text, raw_tail_start.max(head_end));
            if let Some(nl) = text[tail_start..].find('\n') {
                if tail_start + nl + 1 < total {
                    tail_start += nl + 1;
                }
            }

            let (head, tail) = balance_head_tail_fences(text, head_end, tail_start);
            let omitted = total.saturating_sub(head_end + total.saturating_sub(tail_start));
            let marker = make_marker(omitted);
            let candidate = if tail.is_empty() {
                format!("{head}{}", marker.trim_end_matches('\n'))
            } else {
                format!("{head}{marker}{tail}")
            };
            if candidate.len() <= max_bytes {
                return candidate;
            }
            reserve += candidate.len() - max_bytes + 4;
        }
    }

    let compact_marker = if note.is_empty() {
        format!("\n... [capped: {total}B] ...")
    } else {
        format!("\n... [capped: {total}B; {note}] ...")
    };
    if max_bytes > compact_marker.len() + 8 {
        let candidate = BudgetFrame {
            header: "",
            body: text,
            footer: &compact_marker,
        }
        .render(max_bytes, CutMode::Head);
        if candidate.len() <= max_bytes {
            return candidate;
        }
    }

    if !note.is_empty() {
        let short = format!("[capped: {total}B; {note}]");
        if short.len() <= max_bytes {
            return short;
        }
    }
    let minimal = format!("[capped: {total}B]");
    if minimal.len() <= max_bytes {
        return minimal;
    }
    fit_head_utf8_fence_safe(text, max_bytes)
}

/// Strictly truncates UTF-8 `text` keeping head and tail so the returned string is NEVER longer
/// than `max_bytes` (when `max_bytes > 0`).
pub(crate) fn truncate_head_tail_strict(text: &str, max_bytes: usize, note: &str) -> String {
    if max_bytes == 0 || text.len() <= max_bytes {
        return text.to_string();
    }
    fit_head_tail_with_note(text, max_bytes, note)
}

#[allow(dead_code)]
pub fn cap_mcp_output(text: String, max_bytes: usize) -> String {
    // No ESC byte: reuse the owned input instead of copying it.
    let cleaned = if text.as_bytes().contains(&0x1b) {
        strip_ansi(&text)
    } else {
        text
    };
    if max_bytes == 0 || cleaned.len() <= max_bytes {
        return cleaned;
    }
    let saved_note = match save_overflow_file(&cleaned) {
        Ok(p) => format!(
            "full output saved to: {} — inspect with rg/head/slice",
            p.display()
        ),
        Err(e) => format!("failed to save full output: {e}"),
    };
    truncate_head_tail_strict(&cleaned, max_bytes, &saved_note)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExactReadKind {
    Diff,
    Cat,
    Lines,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OutputCodec {
    Slice,
    Search,
    ExactRead {
        kind: ExactReadKind,
        single_file: Option<String>,
    },
    BuildLog {
        preserve_warnings: bool,
    },
    Auto,
}

impl OutputCodec {
    pub(crate) fn is_exact(&self) -> bool {
        matches!(
            self,
            OutputCodec::Slice | OutputCodec::Search | OutputCodec::ExactRead { .. }
        )
    }

    fn preserve_warnings(&self) -> bool {
        matches!(
            self,
            OutputCodec::BuildLog {
                preserve_warnings: true
            }
        )
    }
}

fn split_shell_top_level(cmd: &str, split_pipes: bool) -> Vec<&str> {
    let bytes = cmd.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut paren_depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if in_double {
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => {
                in_single = true;
                i += 1;
            }
            b'"' => {
                in_double = true;
                i += 1;
            }
            b'(' => {
                paren_depth += 1;
                i += 1;
            }
            b')' => {
                paren_depth = paren_depth.saturating_sub(1);
                i += 1;
            }
            b';' | b'\n' if !split_pipes && paren_depth == 0 => {
                let seg = cmd[start..i].trim();
                if !seg.is_empty() {
                    parts.push(seg);
                }
                i += 1;
                start = i;
            }
            b'&' if !split_pipes && paren_depth == 0 && bytes.get(i + 1) == Some(&b'&') => {
                let seg = cmd[start..i].trim();
                if !seg.is_empty() {
                    parts.push(seg);
                }
                i += 2;
                start = i;
            }
            b'|' if paren_depth == 0 => {
                let is_or = bytes.get(i + 1) == Some(&b'|');
                if !split_pipes && is_or {
                    let seg = cmd[start..i].trim();
                    if !seg.is_empty() {
                        parts.push(seg);
                    }
                    i += 2;
                    start = i;
                } else if split_pipes && !is_or {
                    let seg = cmd[start..i].trim();
                    if !seg.is_empty() {
                        parts.push(seg);
                    }
                    i += if bytes.get(i + 1) == Some(&b'&') { 2 } else { 1 };
                    start = i;
                } else {
                    i += if is_or { 2 } else { 1 };
                }
            }
            _ => i += 1,
        }
    }
    let tail = cmd[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn tokenize_stage_without_redirects(stage: &str) -> Vec<String> {
    let mut raw_tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut has_token = false;
    let mut chars = stage.chars().peekable();

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
            has_token = true;
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                if let Some(&next) = chars.peek() {
                    if matches!(next, '"' | '\\' | '$' | '`') {
                        cur.push(chars.next().unwrap());
                    } else {
                        cur.push(c);
                    }
                } else {
                    cur.push(c);
                }
            } else {
                cur.push(c);
            }
            has_token = true;
            continue;
        }
        match c {
            '\'' => {
                in_single = true;
                has_token = true;
            }
            '"' => {
                in_double = true;
                has_token = true;
            }
            '\\' => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                    has_token = true;
                }
            }
            ch if ch.is_ascii_whitespace() => {
                if has_token {
                    raw_tokens.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            '>' | '<' => {
                let fd_prefix = !cur.is_empty() && cur.bytes().all(|b| b.is_ascii_digit());
                let amp_prefix = cur == "&" && c == '>';
                if has_token && !fd_prefix && !amp_prefix {
                    raw_tokens.push(std::mem::take(&mut cur));
                }
                cur.push(c);
                if matches!(chars.peek(), Some('>' | '&' | '<')) {
                    cur.push(chars.next().unwrap());
                }
                // Consume inline fd/target like `2>&1` or `>/dev/null` as part of this redirect token
                while let Some(&p) = chars.peek() {
                    if p.is_ascii_whitespace() || matches!(p, '>' | '<') {
                        break;
                    }
                    cur.push(chars.next().unwrap());
                }
                raw_tokens.push(std::mem::take(&mut cur));
                has_token = false;
            }
            _ => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        raw_tokens.push(cur);
    }

    let mut out = Vec::with_capacity(raw_tokens.len());
    let mut skip_next = false;
    for tok in raw_tokens {
        if skip_next {
            skip_next = false;
            continue;
        }
        let is_bare_redir = matches!(
            tok.as_str(),
            ">" | ">>" | "<" | "<<" | "&>" | "&>>" | "1>" | "1>>" | "2>" | "2>>" | "<>"
        );
        if is_bare_redir {
            skip_next = true;
            continue;
        }
        let is_attached_redir = tok.starts_with(['>', '<'])
            || tok.starts_with("&>")
            || tok.split_once(['>', '<']).is_some_and(|(lhs, _)| {
                !lhs.is_empty() && lhs.bytes().all(|b| b.is_ascii_digit())
            });
        if is_attached_redir {
            continue;
        }
        out.push(tok);
    }
    out
}

fn is_env_assignment_tok(tok: &str) -> bool {
    let Some((k, _)) = tok.split_once('=') else {
        return false;
    };
    !k.is_empty()
        && k.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn normalize_cmd_verb(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let low = base.to_ascii_lowercase();
    low.strip_suffix(".exe")
        .or_else(|| low.strip_suffix(".cmd"))
        .or_else(|| low.strip_suffix(".bat"))
        .unwrap_or(&low)
        .to_string()
}

fn args_request_warnings(args: &[String], env_has_warnings: bool) -> bool {
    if env_has_warnings {
        return true;
    }
    let mut prev_cap_d = false;
    for a in args {
        let low = a.to_ascii_lowercase();
        if prev_cap_d {
            prev_cap_d = false;
            if low == "warnings" || low.starts_with("clippy::") {
                return true;
            }
        }
        if low == "--warnings"
            || low == "-dwarnings"
            || low.starts_with("--max-warnings")
            || a.starts_with("-W")
            || low.contains("clippy::")
        {
            return true;
        }
        if a == "-D" {
            prev_cap_d = true;
        }
    }
    false
}

fn first_subcommand_skipping<'a>(
    args: &'a [String],
    flags_with_val: &[&str],
) -> Option<(usize, &'a str)> {
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            return None;
        }
        if flags_with_val.contains(&a) {
            i += 2;
            continue;
        }
        if a.starts_with('-') || a.starts_with('+') {
            i += 1;
            continue;
        }
        return Some((i, a));
    }
    None
}

pub(crate) fn classify_command_codec(cmd: &str) -> OutputCodec {
    let cmds = split_shell_top_level(cmd, false);
    let Some(&last_cmd) = cmds.last() else {
        return OutputCodec::Auto;
    };
    let stages = split_shell_top_level(last_cmd, true);
    let Some(&final_stage) = stages.last() else {
        return OutputCodec::Auto;
    };
    let tokens = tokenize_stage_without_redirects(final_stage);
    if tokens.is_empty() {
        return OutputCodec::Auto;
    }

    let mut idx = 0usize;
    let mut env_has_warnings = false;
    loop {
        while idx < tokens.len() && is_env_assignment_tok(&tokens[idx]) {
            let low = tokens[idx].to_ascii_lowercase();
            if low.contains("warnings") || low.contains("clippy::") {
                env_has_warnings = true;
            }
            idx += 1;
        }
        if idx >= tokens.len() {
            return OutputCodec::Auto;
        }
        let v = normalize_cmd_verb(&tokens[idx]);
        match v.as_str() {
            "env" => {
                idx += 1;
                while idx < tokens.len() {
                    if tokens[idx] == "-u" || tokens[idx] == "-C" {
                        idx += 2;
                    } else if tokens[idx].starts_with('-') {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            "command" | "exec" | "nohup" | "time" => {
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    idx += 1;
                }
            }
            "nice" => {
                idx += 1;
                if tokens.get(idx).is_some_and(|t| t == "-n") {
                    idx += 2;
                } else if tokens.get(idx).is_some_and(|t| t.starts_with('-')) {
                    idx += 1;
                }
            }
            "stdbuf" => {
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    let take_val = matches!(tokens[idx].as_str(), "-i" | "-o" | "-e");
                    idx += if take_val { 2 } else { 1 };
                }
            }
            "timeout" => {
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    let take_val = matches!(tokens[idx].as_str(), "-k" | "-s" | "--kill-after" | "--signal");
                    idx += if take_val { 2 } else { 1 };
                }
                if idx < tokens.len() {
                    idx += 1; // duration arg
                }
            }
            _ => break,
        }
    }
    if idx >= tokens.len() {
        return OutputCodec::Auto;
    }

    let verb = normalize_cmd_verb(&tokens[idx]);
    let args = &tokens[idx + 1..];

    match verb.as_str() {
        "slice" => OutputCodec::Slice,
        "rg" | "grep" | "egrep" | "fgrep" | "ripgrep" => OutputCodec::Search,
        "diff" => OutputCodec::ExactRead {
            kind: ExactReadKind::Diff,
            single_file: None,
        },
        "outline" | "fd" | "find" | "ls" | "dir" | "head" | "tail" | "nl" => {
            OutputCodec::ExactRead {
                kind: ExactReadKind::Lines,
                single_file: None,
            }
        }
        "cat" => {
            let mut squeezes = false;
            let mut files: Vec<&str> = Vec::new();
            let mut after_dd = false;
            for a in args {
                if !after_dd && a == "--" {
                    after_dd = true;
                    continue;
                }
                if !after_dd && a.starts_with('-') && a.len() > 1 {
                    if a == "-s" || a == "--squeeze-blank" {
                        squeezes = true;
                    }
                    continue;
                }
                files.push(a.as_str());
            }
            let single_file = if !squeezes && files.len() == 1 && files[0] != "-" {
                Some(files[0].to_string())
            } else {
                None
            };
            OutputCodec::ExactRead {
                kind: ExactReadKind::Cat,
                single_file,
            }
        }
        "git" => {
            let sub = first_subcommand_skipping(
                args,
                &["-C", "-c", "--git-dir", "--work-tree", "--namespace"],
            )
            .map(|(_, s)| s);
            match sub {
                Some("grep") => OutputCodec::Search,
                Some("diff" | "show") => OutputCodec::ExactRead {
                    kind: ExactReadKind::Diff,
                    single_file: None,
                },
                Some("status" | "ls-files" | "blame" | "log") => OutputCodec::ExactRead {
                    kind: ExactReadKind::Lines,
                    single_file: None,
                },
                _ => OutputCodec::Auto,
            }
        }
        "cargo" => {
            let sub = first_subcommand_skipping(
                args,
                &["-C", "--manifest-path", "--color", "--config", "--target-dir"],
            )
            .map(|(_, s)| s);
            match sub {
                Some("clippy") => OutputCodec::BuildLog {
                    preserve_warnings: true,
                },
                Some(
                    "test" | "t" | "nextest" | "build" | "b" | "check" | "c" | "run" | "r"
                    | "bench" | "doc" | "rustc" | "fix" | "install",
                ) => OutputCodec::BuildLog {
                    preserve_warnings: args_request_warnings(args, env_has_warnings),
                },
                _ => OutputCodec::Auto,
            }
        }
        "go" => {
            let sub = first_subcommand_skipping(args, &["-C"]).map(|(_, s)| s);
            match sub {
                Some("vet") => OutputCodec::BuildLog {
                    preserve_warnings: true,
                },
                Some("test" | "build" | "run" | "generate" | "install") => OutputCodec::BuildLog {
                    preserve_warnings: args_request_warnings(args, env_has_warnings),
                },
                _ => OutputCodec::Auto,
            }
        }
        "rustc" | "pytest" | "py.test" | "vitest" | "jest" | "mocha" | "ava" | "tsc" | "javac"
        | "gcc" | "g++" | "clang" | "clang++" | "cl" | "msbuild" | "make" | "cmake" | "ninja"
        | "bazel" | "gradle" | "gradlew" | "mvn" | "mvnw" | "dotnet" | "ctest" => {
            OutputCodec::BuildLog {
                preserve_warnings: args_request_warnings(args, env_has_warnings),
            }
        }
        "eslint" | "ruff" | "flake8" | "mypy" | "pylint" | "pyright" | "biome" | "oxlint"
        | "golangci-lint" | "clippy-driver" => OutputCodec::BuildLog {
            preserve_warnings: true,
        },
        "npm" | "pnpm" | "yarn" | "bun" | "npx" | "pnpx" | "uv" | "poetry" => {
            let sub = first_subcommand_skipping(args, &["-C", "--prefix", "--dir", "--cwd"]);
            match sub {
                Some((sub_idx, s)) => {
                    let s_low = s.to_ascii_lowercase();
                    let script = if s_low == "run" || s_low == "exec" {
                        args.get(sub_idx + 1)
                            .map(|x| x.to_ascii_lowercase())
                            .unwrap_or_default()
                    } else {
                        s_low.clone()
                    };
                    if matches!(
                        script.as_str(),
                        "lint" | "eslint" | "ruff" | "flake8" | "mypy" | "pylint" | "pyright"
                            | "biome" | "oxlint"
                    ) || script.starts_with("lint:")
                    {
                        OutputCodec::BuildLog {
                            preserve_warnings: true,
                        }
                    } else if matches!(
                        script.as_str(),
                        "test" | "build" | "check" | "typecheck" | "tsc" | "vitest" | "jest"
                            | "pytest" | "mocha"
                    ) || script.starts_with("test:")
                        || script.starts_with("build:")
                    {
                        OutputCodec::BuildLog {
                            preserve_warnings: args_request_warnings(args, env_has_warnings),
                        }
                    } else {
                        OutputCodec::Auto
                    }
                }
                None => OutputCodec::Auto,
            }
        }
        "python" | "python3" | "py" => {
            if let Some(m_pos) = args.iter().position(|a| a == "-m") {
                if let Some(mod_name) = args.get(m_pos + 1).map(|s| s.to_ascii_lowercase()) {
                    if matches!(
                        mod_name.as_str(),
                        "mypy" | "ruff" | "flake8" | "pylint" | "pyright"
                    ) {
                        return OutputCodec::BuildLog {
                            preserve_warnings: true,
                        };
                    }
                    if matches!(mod_name.as_str(), "pytest" | "unittest") {
                        return OutputCodec::BuildLog {
                            preserve_warnings: args_request_warnings(args, env_has_warnings),
                        };
                    }
                }
            }
            OutputCodec::Auto
        }
        _ => OutputCodec::Auto,
    }
}

/// Cleaned stdout/stderr of one run. Plain (ANSI-free, unfolded) streams borrow straight from
/// the `RunOutput` so formatting never copies a multi-MB body just to inspect it.
#[derive(Debug, Clone)]
pub(crate) struct StreamBody<'a> {
    pub stdout: Cow<'a, str>,
    pub stderr: Cow<'a, str>,
}

impl<'a> StreamBody<'a> {
    pub(crate) fn from_run_for_codec(
        out: &'a RunOutput,
        compact: bool,
        codec: &OutputCodec,
    ) -> Self {
        let fold_stdout = compact && !codec.is_exact();
        let preserve_warnings = codec.preserve_warnings();
        let clean_stream = |raw: &'a str, do_fold: bool| -> Cow<'a, str> {
            if raw.is_empty() {
                return Cow::Borrowed("");
            }
            let cleaned = strip_ansi_cow(raw);
            if do_fold {
                Cow::Owned(fold_compact_with_warnings(&cleaned, preserve_warnings))
            } else {
                cleaned
            }
        };
        Self {
            stdout: clean_stream(&out.stdout, fold_stdout),
            stderr: clean_stream(&out.stderr, compact),
        }
    }

    pub(crate) fn from_error(err: &str) -> Self {
        Self {
            stdout: Cow::Owned(format!("{err}\n")),
            stderr: Cow::Borrowed(""),
        }
    }

    /// Visits the exact pieces of the combined `stdout` / `[stderr]` / `stderr` rendering in
    /// order and returns its line count (the number of `\n` bytes emitted).
    fn try_for_each_combined_piece<E>(
        &self,
        mut emit: impl FnMut(&str) -> Result<(), E>,
    ) -> Result<usize, E> {
        let mut lines = 0usize;
        let mut piece = |s: &str| -> Result<(), E> {
            lines += s.bytes().filter(|&b| b == b'\n').count();
            emit(s)
        };
        if !self.stdout.is_empty() {
            piece(&self.stdout)?;
            if !self.stdout.ends_with('\n') {
                piece("\n")?;
            }
        }
        if !self.stderr.is_empty() {
            if !self.stdout.is_empty() {
                piece("[stderr]\n")?;
            }
            piece(&self.stderr)?;
            if !self.stderr.ends_with('\n') {
                piece("\n")?;
            }
        }
        Ok(lines)
    }

    /// Streams the combined rendering (same bytes as [`Self::render_combined`]) into `out`,
    /// returning its line count.
    pub(crate) fn write_combined_to<W: Write + ?Sized>(
        &self,
        out: &mut W,
    ) -> Result<usize, std::io::Error> {
        self.try_for_each_combined_piece(|s| out.write_all(s.as_bytes()))
    }

    /// Line count of the combined rendering without building it.
    pub(crate) fn combined_line_count(&self) -> usize {
        match self.try_for_each_combined_piece(|_| Ok::<(), std::convert::Infallible>(())) {
            Ok(lines) => lines,
            Err(never) => match never {},
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.stdout.is_empty() && self.stderr.is_empty()
    }

    pub(crate) fn has_both_streams(&self) -> bool {
        !self.stdout.is_empty() && !self.stderr.is_empty()
    }

    #[allow(dead_code)]
    pub(crate) fn ends_with_newline(&self) -> bool {
        !self.is_empty()
    }

    pub(crate) fn combined_len(&self) -> usize {
        let mut len = 0usize;
        if !self.stdout.is_empty() {
            len += self.stdout.len();
            if !self.stdout.ends_with('\n') {
                len += 1;
            }
        }
        if !self.stderr.is_empty() {
            if !self.stdout.is_empty() {
                len += "[stderr]\n".len();
            }
            len += self.stderr.len();
            if !self.stderr.ends_with('\n') {
                len += 1;
            }
        }
        len
    }

    pub(crate) fn push_combined_into(&self, out: &mut String) -> usize {
        match self.try_for_each_combined_piece(|s| {
            out.push_str(s);
            Ok::<(), std::convert::Infallible>(())
        }) {
            Ok(lines) => lines,
            Err(never) => match never {},
        }
    }

    pub(crate) fn render_combined(&self) -> String {
        let mut out = String::with_capacity(self.combined_len());
        self.push_combined_into(&mut out);
        out
    }
}

pub(crate) fn render_source_ref(src: &SourceRef, body: &str, budget: usize) -> String {
    let hint = JumpHint::Web {
        url: src.url.clone(),
        compact_only: budget < 1_500 || src.url.len() > 100,
    };
    let is_raw = src.kind == "raw";
    let kind_hint = Some(src.kind.as_str());
    let rendered = if let Some(ref q) = src.query {
        if !src.filtered {
            if let Some(full) = web::read_cached_display_body(
                &src.url,
                is_raw,
                src.keep_links,
                src.cache_path.as_deref(),
            ) {
                digest::extract_query_chunks(&full, q, budget, kind_hint, 0, &hint)
            } else {
                digest::extract_query_chunks(body, q, budget, kind_hint, 0, &hint)
            }
        } else {
            digest::extract_query_chunks(body, q, budget, kind_hint, 0, &hint)
        }
    } else {
        digest::smart_digest(body, budget, kind_hint, 0, &hint)
    };
    if budget > 0 && rendered.len() > budget {
        fit_utf8_fence_safe(&rendered, budget, CutMode::HeadTail)
    } else {
        rendered
    }
}

/// Combined stdout/stderr exactly as captured (ANSI-stripped, unfolded), with the
/// same `[stderr]` separator and trailing-newline rules as [`StreamBody`].
fn raw_combined_stripped(out: &RunOutput) -> String {
    fn push(text: &mut String, raw: &str) {
        if raw.is_empty() {
            return;
        }
        text.push_str(&strip_ansi(raw));
        if !raw.ends_with('\n') {
            text.push('\n');
        }
    }
    let mut text = String::new();
    push(&mut text, &out.stdout);
    if !out.stderr.is_empty() {
        if !out.stdout.is_empty() {
            text.push_str("[stderr]\n");
        }
        push(&mut text, &out.stderr);
    }
    text
}

/// True pre-ANSI, pre-fold, pre-reducer combined length (+ separators + timing footer).
fn true_raw_run_bytes(out: &RunOutput, timing_footer: &str) -> usize {
    let mut len = 0usize;
    if !out.stdout.is_empty() {
        len += out.stdout.len();
        if !out.stdout.ends_with('\n') {
            len += 1;
        }
    }
    if !out.stderr.is_empty() {
        if !out.stdout.is_empty() {
            len += "[stderr]\n".len();
        }
        len += out.stderr.len();
        if !out.stderr.ends_with('\n') {
            len += 1;
        }
    }
    len + timing_footer.len()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SemanticKind {
    SearchGrouped,
    GitDiff,
    GitStatus,
    GitLog,
    PathList,
    OutlineKind,
    JsonCompact,
    DiskUsage,
    BuildLogReduce,
}

impl SemanticKind {
    pub(crate) fn soft_threshold(self) -> usize {
        match self {
            SemanticKind::BuildLogReduce => 1_200,
            _ => 600,
        }
    }
}

fn cmd_verb_args(cmd: &str) -> (String, Vec<String>) {
    let cmds = split_shell_top_level(cmd, false);
    let Some(&last_cmd) = cmds.last() else {
        return (String::new(), Vec::new());
    };
    let stages = split_shell_top_level(last_cmd, true);
    let Some(&final_stage) = stages.last() else {
        return (String::new(), Vec::new());
    };
    let tokens = tokenize_stage_without_redirects(final_stage);
    let mut idx = 0usize;
    loop {
        while idx < tokens.len() && is_env_assignment_tok(&tokens[idx]) {
            idx += 1;
        }
        if idx >= tokens.len() {
            return (String::new(), Vec::new());
        }
        match normalize_cmd_verb(&tokens[idx]).as_str() {
            "env" | "command" | "exec" | "nohup" | "time" => {
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    idx += 1;
                }
            }
            "timeout" => {
                idx += 1;
                while idx < tokens.len() && tokens[idx].starts_with('-') {
                    idx += 1;
                }
                if idx < tokens.len() {
                    idx += 1;
                }
            }
            _ => break,
        }
    }
    if idx >= tokens.len() {
        return (String::new(), Vec::new());
    }
    (
        normalize_cmd_verb(&tokens[idx]),
        tokens[idx + 1..].to_vec(),
    )
}

fn git_subcommand(args: &[String]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if matches!(a.as_str(), "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace") {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        return Some(a.to_ascii_lowercase());
    }
    None
}

pub(crate) fn semantic_kind_for(
    cmd: Option<&str>,
    codec: &OutputCodec,
    _body: &str,
) -> Option<SemanticKind> {
    let (verb, args) = cmd.map(cmd_verb_args).unwrap_or_default();
    let has_flag = |f: &str| args.iter().any(|a| a == f);
    if verb == "jq" {
        return Some(SemanticKind::JsonCompact);
    }
    if verb == "du" {
        return Some(SemanticKind::DiskUsage);
    }
    if verb == "outline" {
        return Some(SemanticKind::OutlineKind);
    }
    if verb == "git" {
        return match git_subcommand(&args).as_deref() {
            Some("grep") => {
                if has_flag("--json") || has_flag("-o") || has_flag("--only-matching") {
                    None
                } else {
                    Some(SemanticKind::SearchGrouped)
                }
            }
            Some("diff") | Some("show") => Some(SemanticKind::GitDiff),
            Some("status") => Some(SemanticKind::GitStatus),
            Some("log") => Some(SemanticKind::GitLog),
            Some("ls-files") => Some(SemanticKind::PathList),
            _ => None,
        };
    }
    if verb == "rg" || verb == "grep" || verb == "egrep" || verb == "fgrep" {
        if has_flag("--files") {
            return Some(SemanticKind::PathList);
        }
        if has_flag("--json") || has_flag("-o") || has_flag("--only-matching") {
            return None;
        }
        return Some(SemanticKind::SearchGrouped);
    }
    if matches!(verb.as_str(), "fd" | "find" | "ls" | "dir") {
        return Some(SemanticKind::PathList);
    }
    if verb == "diff" {
        return Some(SemanticKind::GitDiff);
    }
    match codec {
        OutputCodec::Search => Some(SemanticKind::SearchGrouped),
        OutputCodec::ExactRead { kind, .. } if *kind == ExactReadKind::Diff => {
            Some(SemanticKind::GitDiff)
        }
        OutputCodec::BuildLog { .. } => Some(SemanticKind::BuildLogReduce),
        // File reads (`cat`, `head`, `tail`, `sed`, …) stay verbatim. Semantic
        // reducers run only for a recognized command or codec above.
        _ => None,
    }
}

fn parse_search_line(line: &str) -> Option<(String, Option<usize>, String)> {
    // file:line:text — scan colon positions for `:digits:` (text may contain colons,
    // and Windows paths contain a drive colon that is not followed by digits).
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b':' && i > 0 {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + 1 && (j == bytes.len() || bytes[j] == b':') && !line[..i].is_empty() {
                if let Ok(n) = line[i + 1..j].parse::<usize>() {
                    let text = if j < bytes.len() {
                        line[j + 1..].to_string()
                    } else {
                        String::new()
                    };
                    return Some((line[..i].to_string(), Some(n), text));
                }
            }
        }
        i += 1;
    }
    // file:text (no line number; file must look path-like)
    if let Some(pos) = line.find(':') {
        let file = &line[..pos];
        if file.contains('/') || file.contains('\\') || file.contains('.') {
            return Some((
                file.to_string(),
                None,
                line[pos + 1..].to_string(),
            ));
        }
    }
    None
}

fn reduce_search_grouped(body: &str) -> Option<String> {
    let lines: Vec<&str> = body.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.is_empty() {
        return None;
    }
    let mut parsed: Vec<(String, Option<usize>, String)> = Vec::with_capacity(lines.len());
    let mut matched = 0usize;
    for l in &lines {
        match parse_search_line(l) {
            Some(p) => {
                matched += 1;
                parsed.push(p);
            }
            None => parsed.push((String::new(), None, (*l).to_string())),
        }
    }
    if matched * 100 < lines.len() * 60 {
        return None;
    }
    let mut order: Vec<String> = Vec::new();
    let mut groups: std::collections::HashMap<String, Vec<(Option<usize>, String)>> =
        std::collections::HashMap::new();
    let mut seen_in_group: std::collections::HashMap<String, std::collections::HashSet<(Option<usize>, String)>> =
        std::collections::HashMap::new();
    for (file, num, text) in &parsed {
        if file.is_empty() {
            continue;
        }
        if !groups.contains_key(file) {
            order.push(file.clone());
        }
        let key = (*num, text.clone());
        if seen_in_group.entry(file.clone()).or_default().insert(key.clone()) {
            groups.entry(file.clone()).or_default().push(key);
        }
    }
    // A normal refactor fits. The cap is a last resort and names what it dropped.
    const SEARCH_SOFT_MAX_BYTES: usize = 12_288;
    const SEARCH_PER_FILE_CAP: usize = 48;
    let mut out = String::new();
    let mut omitted: Vec<(String, usize, Vec<usize>)> = Vec::new();
    for file in &order {
        let entries = &groups[file];
        if out.len() >= SEARCH_SOFT_MAX_BYTES {
            let lines = entries.iter().filter_map(|(n, _)| *n).take(8).collect();
            omitted.push((file.clone(), entries.len(), lines));
            continue;
        }
        out.push_str(&format!("{} ({})\n", file, entries.len()));
        let shown = entries.len().min(SEARCH_PER_FILE_CAP);
        for (num, text) in entries.iter().take(shown) {
            match num {
                Some(n) => {
                    if text.starts_with(' ') {
                        out.push_str(&format!("L{n}:{text}\n"));
                    } else {
                        out.push_str(&format!("L{n}: {text}\n"));
                    }
                }
                None => out.push_str(&format!("{text}\n")),
            }
        }
        if entries.len() > shown {
            let hidden = &entries[shown..];
            let lines = hidden.iter().filter_map(|(n, _)| *n).take(8).collect();
            omitted.push((file.clone(), hidden.len(), lines));
        }
    }
    if !omitted.is_empty() {
        let mut parts = Vec::new();
        for (file, count, lines) in omitted.iter().take(20) {
            let locs = if lines.is_empty() {
                String::new()
            } else {
                let rendered: Vec<String> = lines.iter().map(|n| format!("L{n}")).collect();
                format!(" {}", rendered.join(","))
            };
            parts.push(format!("{file} ({count} matches){locs}"));
        }
        let extra = omitted.len().saturating_sub(20);
        let more = if extra > 0 {
            format!("; +{extra} more files")
        } else {
            String::new()
        };
        out.push_str(&format!(
            "truncated — pass compact:false or read {}\nomitted: {}{more}\n",
            omitted[0].0, parts.join(", ")
        ));
    }
    Some(out.trim_end_matches('\n').to_string())
}

fn is_generated_path(path: &str) -> bool {
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
    matches!(
        base,
        "Cargo.lock"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "bun.lockb"
            | "composer.lock"
            | "Pipfile.lock"
            | "poetry.lock"
            | "go.sum"
    ) || base.ends_with(".min.js")
        || base.ends_with(".min.css")
}

fn parse_diff_b_path(header: &str, body: &str) -> String {
    // `diff --git a/x b/y` -> y; fall back to `+++ b/y` in section.
    if let Some(rest) = header.strip_prefix("diff --git ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() >= 2 {
            return parts[1].strip_prefix("b/").unwrap_or(parts[1]).to_string();
        }
    }
    for line in body.lines() {
        if let Some(p) = line.strip_prefix("+++ ") {
            return p.strip_prefix("b/").unwrap_or(p).trim().to_string();
        }
    }
    header.to_string()
}

fn reduce_git_diff(body: &str) -> Option<String> {
    if !body.contains("@@") && !body.contains("diff --git") && !body.starts_with("---") {
        return None;
    }
    // Keep the hunk body that the `@@` header describes. Dropping context
    // without rewriting the counts produces a diff that will not apply.
    // Split into file sections on `diff --git` (or whole body when absent).
    let mut sections: Vec<Vec<&str>> = Vec::new();
    for line in body.lines() {
        if line.starts_with("diff --git ") || sections.is_empty() {
            sections.push(Vec::new());
        }
        sections.last_mut().unwrap().push(line);
    }
    let mut out_lines: Vec<String> = Vec::new();
    for sec in &sections {
        if sec.is_empty() {
            continue;
        }
        let header = sec[0];
        let sec_text = sec.join("\n");
        let path = parse_diff_b_path(header, &sec_text);
        if is_generated_path(&path) {
            let added = sec
                .iter()
                .filter(|l| l.starts_with('+') && !l.starts_with("+++"))
                .count();
            let removed = sec
                .iter()
                .filter(|l| l.starts_with('-') && !l.starts_with("---"))
                .count();
            if header.starts_with("diff --git") {
                out_lines.push(header.to_string());
            }
            out_lines.push(format!(
                "[omitted generated/lockfile: +{added}/-{removed} lines] {path}"
            ));
            continue;
        }
        let mut kept: Vec<String> = Vec::with_capacity(sec.len());
        let mut idx = 0usize;
        while idx < sec.len() {
            let line = sec[idx];
            if line.starts_with("index ") && line.contains("..") {
                idx += 1;
                continue;
            }
            kept.push(line.to_string());
            idx += 1;
        }
        out_lines.extend(kept);
    }
    let out = out_lines.join("\n");
    if out.len() >= body.len() {
        None
    } else {
        Some(out)
    }
}

fn parent_dir_of(path: &str) -> (String, String) {
    match path.rfind(['/', '\\']) {
        Some(pos) => (path[..pos].to_string(), path[pos + 1..].to_string()),
        None => (String::new(), path.to_string()),
    }
}

fn reduce_git_status(body: &str) -> Option<String> {
    let mut order: Vec<String> = Vec::new();
    let mut groups: std::collections::HashMap<String, Vec<(String, String)>> =
        std::collections::HashMap::new();
    let mut passthrough: Vec<String> = Vec::new();
    let mut entries = 0usize;
    let mut parsed = 0usize;
    for line in body.lines() {
        entries += 1;
        let t = line.trim();
        // Porcelain: `XY path` or `XY orig -> new`.
        if line.len() >= 4 && line.as_bytes().get(2) == Some(&b' ') {
            let status = line[..2].trim().to_string();
            let path = line[3..].trim();
            let display = match path.split_once(" -> ") {
                Some((_, new)) => new.to_string(),
                None => path.to_string(),
            };
            if !status.is_empty() && !display.is_empty() {
                let (dir, base) = parent_dir_of(&display);
                if !groups.contains_key(&dir) {
                    order.push(dir.clone());
                }
                groups.entry(dir).or_default().push((status, base));
                parsed += 1;
                continue;
            }
        }
        // Long format: `modified:   path`
        let long_statuses = [
            "modified", "new file", "deleted", "renamed", "typechange", "copied",
        ];
        let mut hit = false;
        for kw in long_statuses {
            if let Some(rest) = t.strip_prefix(kw).and_then(|r| r.strip_prefix(':')) {
                let path = rest.trim();
                let (dir, base) = parent_dir_of(path);
                if !groups.contains_key(&dir) {
                    order.push(dir.clone());
                }
                groups
                    .entry(dir)
                    .or_default()
                    .push((kw.to_string(), base));
                parsed += 1;
                hit = true;
                break;
            }
        }
        if !hit {
            passthrough.push(line.to_string());
        }
    }
    if entries == 0 || parsed * 100 < entries * 50 {
        return None;
    }
    let mut out: Vec<String> = Vec::new();
    out.extend(passthrough);
    for dir in &order {
        let items = &groups[dir];
        let label = if dir.is_empty() { ".".to_string() } else { dir.clone() };
        if items.len() > 8 {
            let first3: Vec<String> = items.iter().take(3).map(|(_, b)| b.clone()).collect();
            out.push(format!(
                "{label}/: {} entries ({})",
                items.len(),
                first3.join(", ")
            ));
        } else {
            if !dir.is_empty() {
                out.push(format!("{label}/:"));
            }
            for (st, base) in items {
                out.push(format!("  {st} {base}"));
            }
        }
    }
    let joined = out.join("\n");
    if joined.len() >= body.len() {
        None
    } else {
        Some(joined)
    }
}

fn compact_log_date(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 10 && t.as_bytes().get(4) == Some(&b'-') && t.as_bytes().get(7) == Some(&b'-') {
        return t[..10].to_string();
    }
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let toks: Vec<&str> = t.split_whitespace().collect();
    for (i, tok) in toks.iter().enumerate() {
        if let Some(m) = months.iter().position(|&m| m == *tok) {
            let day = toks.get(i + 1).unwrap_or(&"");
            let year = toks.iter().rev().find(|x| x.len() == 4 && x.bytes().all(|b| b.is_ascii_digit()));
            if let (Some(y), Ok(d)) = (year, day.parse::<u32>()) {
                return format!("{y}-{:02}-{d:02}", m + 1);
            }
        }
    }
    t.chars().take(16).collect()
}

fn reduce_git_log(body: &str) -> Option<String> {
    let mut out: Vec<String> = Vec::new();
    let mut hash: Option<String> = None;
    let mut author = String::new();
    let mut date = String::new();
    let mut subject: Vec<String> = Vec::new();
    let mut saw_header = false;
    let mut flush = |out: &mut Vec<String>,
                     hash: &mut Option<String>,
                     author: &mut String,
                     date: &mut String,
                     subject: &mut Vec<String>| {
        if let Some(h) = hash.take() {
            saw_header = true;
            let subj = subject.join(" ");
            let subj: String = subj.chars().take(120).collect();
            let mut parts: Vec<String> = vec![h.chars().take(8).collect()];
            if !date.is_empty() {
                parts.push(date.clone());
            }
            if !author.is_empty() {
                parts.push(format!("{author}:"));
            }
            if !subj.is_empty() {
                parts.push(subj);
            }
            out.push(parts.join(" "));
            author.clear();
            date.clear();
            subject.clear();
        }
    };
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix("commit ") {
            flush(&mut out, &mut hash, &mut author, &mut date, &mut subject);
            hash = Some(rest.split_whitespace().next().unwrap_or("").to_string());
        } else if hash.is_some() && line.starts_with("Author:") {
            author = line[7..].trim().to_string();
        } else if hash.is_some() && line.starts_with("Date:") {
            date = compact_log_date(&line[5..]);
        } else if hash.is_some() && (line.starts_with(' ') || line.starts_with('\t')) {
            let t = line.trim();
            if !t.is_empty() {
                subject.push(t.to_string());
            }
        } else if hash.is_some() && line.trim().is_empty() {
            // separator inside commit block; ignore
        } else {
            flush(&mut out, &mut hash, &mut author, &mut date, &mut subject);
            if !line.trim().is_empty() {
                out.push(line.to_string());
            }
        }
    }
    flush(&mut out, &mut hash, &mut author, &mut date, &mut subject);
    if !saw_header {
        return None;
    }
    let joined = out.join("\n");
    if joined.len() >= body.len() {
        None
    } else {
        Some(joined)
    }
}

fn reduce_path_list(body: &str) -> Option<String> {
    let lines: Vec<&str> = body.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() <= 10 {
        return None;
    }
    // `ls -l` long format: strip uniform perm/owner/group columns.
    let is_long = |l: &str| -> bool {
        let b = l.as_bytes();
        b.len() > 10
            && matches!(b[0], b'-' | b'd' | b'l' | b'b' | b'c' | b'p' | b's')
            && b[1..10].iter().all(|&c| matches!(c, b'r' | b'w' | b'x' | b'-' | b's' | b'S' | b't' | b'T'))
    };
    if lines.iter().filter(|l| is_long(l)).count() * 100 >= lines.len() * 90 {
        let rows: Vec<Vec<&str>> = lines.iter().map(|l| l.split_whitespace().collect()).collect();
        if rows.iter().all(|r| r.len() >= 9) {
            let uniform = |col: usize| -> bool {
                rows.iter().all(|r| r[col] == rows[0][col])
            };
            let drop_cols: Vec<usize> = [0usize, 1, 2, 3]
                .into_iter()
                .filter(|&c| uniform(c))
                .collect();
            if !drop_cols.is_empty() {
                let out: Vec<String> = rows
                    .iter()
                    .map(|r| {
                        r.iter()
                            .enumerate()
                            .filter(|(i, _)| !drop_cols.contains(i))
                            .map(|(_, f)| *f)
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .collect();
                let joined = out.join("\n");
                if joined.len() < body.len() {
                    return Some(joined);
                }
            }
        }
        return None;
    }
    // Common directory prefix hoisting + grouping by next directory.
    let first = lines[0];
    let mut common = first.len();
    for l in &lines[1..] {
        let mut n = 0usize;
        for (a, b) in first.bytes().zip(l.bytes()) {
            if a == b {
                n += 1;
            } else {
                break;
            }
        }
        common = common.min(n);
    }
    let prefix = match first[..common.min(first.len())].rfind(['/', '\\']) {
        Some(p) => &first[..p + 1],
        None => "",
    };
    let mut order: Vec<String> = Vec::new();
    let mut groups: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    for l in &lines {
        let rest = l.strip_prefix(prefix).unwrap_or(l);
        let (dir, base) = parent_dir_of(rest);
        let key = if dir.is_empty() {
            prefix.to_string()
        } else {
            format!("{prefix}{dir}/")
        };
        if !groups.contains_key(&key) {
            order.push(key.clone());
        }
        groups.entry(key).or_default().push(base);
    }
    let mut rows: Vec<(String, String)> = Vec::new();
    for key in &order {
        let bases = &groups[key];
        let header = if key.is_empty() { "./".to_string() } else { key.clone() };
        rows.push((header, bases.join(", ")));
    }

    // Collapse runs of sibling directories that differ only by a trailing
    // number (`vendor/dep-00/`, `dep-01/`, ... -> `vendor/dep-{00..29}/`).
    fn trailing_number(s: &str) -> Option<(&str, u64, usize, &str)> {
        let slash = s.trim_end_matches('/');
        let suffix = &s[slash.len()..];
        let pos = slash.rfind(|c: char| !c.is_ascii_digit())?;
        let digits = &slash[pos + 1..];
        if digits.is_empty() {
            return None;
        }
        let num = digits.parse::<u64>().ok()?;
        Some((&slash[..pos + 1], num, digits.len(), suffix))
    }
    let mut collapsed: Vec<(String, String)> = Vec::with_capacity(rows.len());
    let mut i = 0usize;
    while i < rows.len() {
        let (header, bases) = &rows[i];
        let Some((prefix, first, width, suffix)) = trailing_number(header) else {
            collapsed.push((header.clone(), bases.clone()));
            i += 1;
            continue;
        };
        let mut end = i + 1;
        while end < rows.len() {
            let (h, b) = &rows[end];
            match trailing_number(h) {
                Some((p, n, w, sfx))
                    if p == prefix
                        && sfx == suffix
                        && b == bases
                        && w == width
                        && n == first + (end - i) as u64 => {}
                _ => break,
            }
            end += 1;
        }
        if end - i >= 3 {
            let last = first + (end - i - 1) as u64;
            collapsed.push((
                format!("{prefix}{{{first:0width$}..{last:0width$}}}{suffix}"),
                bases.clone(),
            ));
            i = end;
        } else {
            collapsed.push((header.clone(), bases.clone()));
            i += 1;
        }
    }

    const PATH_SOFT_MAX_BYTES: usize = 1_600;
    let mut out: Vec<String> = Vec::new();
    let mut used = 0usize;
    let mut omitted = 0usize;
    for (header, bases) in &collapsed {
        if used >= PATH_SOFT_MAX_BYTES {
            omitted += 1;
            continue;
        }
        let line = format!("{header}: {bases}");
        used += line.len() + 1;
        out.push(line);
    }
    if omitted > 0 {
        out.push(format!("... +{omitted} more entries"));
    }
    let joined = out.join("\n");
    if joined.len() >= body.len() {
        None
    } else {
        Some(joined)
    }
}

fn reduce_outline(body: &str) -> Option<String> {
    let mut order: Vec<String> = Vec::new();
    let mut groups: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    let mut matched = 0usize;
    let mut total = 0usize;
    for line in body.lines() {
        if line.trim().is_empty() {
            continue;
        }
        total += 1;
        match parse_search_line(line) {
            Some((file, num, text)) if num.is_some() => {
                matched += 1;
                if !groups.contains_key(&file) {
                    order.push(file.clone());
                }
                groups
                    .entry(file)
                    .or_default()
                    .push(format!("L{}: {}", num.unwrap(), text.trim()));
            }
            _ => return None,
        }
    }
    if total == 0 || matched * 100 < total * 60 {
        return None;
    }
    const OUTLINE_SOFT_MAX_BYTES: usize = 12_288;
    let mut out: Vec<String> = Vec::new();
    let mut used = 0usize;
    let mut omitted: Vec<String> = Vec::new();
    for file in &order {
        let header = format!("{file}:");
        if used >= OUTLINE_SOFT_MAX_BYTES {
            omitted.push(format!("{file} ({} symbols)", groups[file].len()));
            continue;
        }
        used += header.len() + 1;
        out.push(header);
        for e in &groups[file] {
            if used >= OUTLINE_SOFT_MAX_BYTES {
                omitted.push(format!("{file} {e}"));
                continue;
            }
            let line = format!("  {e}");
            used += line.len() + 1;
            out.push(line);
        }
    }
    if !omitted.is_empty() {
        let shown: Vec<&String> = omitted.iter().take(20).collect();
        let extra = omitted.len().saturating_sub(20);
        let more = if extra > 0 {
            format!("; +{extra} more")
        } else {
            String::new()
        };
        let path = order.first().map(String::as_str).unwrap_or(".");
        let listed: Vec<String> = shown.iter().map(|s| (*s).clone()).collect();
        out.push(format!(
            "truncated — pass compact:false or read {path}\nomitted: {}{more}",
            listed.join(", ")
        ));
    }
    let joined = out.join("\n");
    if joined.len() >= body.len() {
        None
    } else {
        Some(joined)
    }
}

fn minify_json_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_str = false;
    let mut esc = false;
    for c in input.chars() {
        if in_str {
            out.push(c);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
        } else if c == '"' {
            in_str = true;
            out.push(c);
        } else if !c.is_whitespace() {
            out.push(c);
        }
    }
    out
}

fn reduce_json(body: &str) -> Option<String> {
    let t = body.trim();
    if !(t.starts_with('{') || t.starts_with('[')) {
        return None;
    }
    // Minify only. Sampling keys or array elements hides values an agent
    // needs; the hard MCP cap is the only place a document is spilled.
    let minified = minify_json_text(body);
    if minified.len() < body.len() {
        Some(minified)
    } else {
        None
    }
}

fn parse_du_size(s: &str) -> Option<u64> {
    let mut mult: u64 = 1;
    let mut digits = s;
    if let Some(last) = s.chars().last() {
        match last {
            'K' | 'k' => {
                mult = 1024;
                digits = &s[..s.len() - 1];
            }
            'M' | 'm' => {
                mult = 1024 * 1024;
                digits = &s[..s.len() - 1];
            }
            'G' | 'g' => {
                mult = 1024 * 1024 * 1024;
                digits = &s[..s.len() - 1];
            }
            'T' | 't' => {
                mult = 1024u64 * 1024 * 1024 * 1024;
                digits = &s[..s.len() - 1];
            }
            _ => {}
        }
    }
    let n: u64 = digits.trim().parse().ok()?;
    Some(n.saturating_mul(mult))
}

fn reduce_disk_usage(body: &str) -> Option<String> {
    let mut rows: Vec<(u64, String)> = Vec::new();
    let mut total = 0usize;
    for line in body.lines() {
        if line.trim().is_empty() {
            continue;
        }
        total += 1;
        let mut parts = line.splitn(2, [' ', '\t']);
        let size_s = parts.next().unwrap_or("").trim();
        let path = parts.next().unwrap_or("").trim();
        match (parse_du_size(size_s), path.is_empty()) {
            (Some(n), false) => rows.push((n, line.trim_end().to_string())),
            _ => return None,
        }
    }
    if total == 0 || rows.len() * 100 < total * 80 {
        return None;
    }
    rows.sort_by_key(|r| std::cmp::Reverse(r.0));
    let keep = rows.len().min(15);
    let mut out: Vec<String> = rows[..keep].iter().map(|(_, l)| l.clone()).collect();
    if rows.len() > keep {
        out.push(format!("[+{} smaller dirs]", rows.len() - keep));
    }
    let joined = out.join("\n");
    if joined.len() >= body.len() {
        None
    } else {
        Some(joined)
    }
}

fn is_summary_line(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    lower.contains("test result:")
        || lower.contains("tests:") && lower.contains("passed")
        || lower.contains("passed;")
        || (lower.starts_with('=') && lower.contains("passed"))
        || lower.starts_with("finished")
        || lower.starts_with("build finished")
        || lower.contains("could not compile")
        || (lower.starts_with("running ") && lower.contains("test"))
}

fn is_diag_header(trimmed: &str) -> bool {
    let t = trimmed.trim_start();
    let lower = t.to_ascii_lowercase();
    lower.starts_with("warning:")
        || lower.starts_with("warning[")
        || lower.starts_with("error:")
        || lower.starts_with("error[")
}

fn reduce_build_log(body: &str, preserve_warnings: bool) -> Option<String> {
    let lines: Vec<&str> = body.lines().collect();
    let mut keep: Vec<bool> = vec![false; lines.len()];
    let mut warn_folded = 0usize;
    let mut first_warn_fold: Option<usize> = None;
    let mut lower_buf = String::with_capacity(256);
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        if is_diag_header(trimmed) {
            let lower = trimmed.to_ascii_lowercase();
            let is_warning = lower.starts_with("warning:") || lower.starts_with("warning[");
            let keep_block = !is_warning || preserve_warnings;
            let end = {
                let mut j = i + 1;
                while j < lines.len() {
                    let t = lines[j].trim();
                    if t.is_empty() || is_diag_header(t) {
                        break;
                    }
                    j += 1;
                }
                j
            };
            if keep_block {
                for slot in &mut keep[i..end] {
                    *slot = true;
                }
            } else {
                warn_folded += 1;
                if first_warn_fold.is_none() {
                    first_warn_fold = Some(i);
                }
            }
            i = end;
            continue;
        }
        let sig = analyze_signal_line_with_buf(trimmed, &mut lower_buf);
        if sig.is_chatter_or_pass && !is_summary_line(trimmed) {
            if sig.level == SignalLevel::Warning {
                warn_folded += 1;
                if first_warn_fold.is_none() {
                    first_warn_fold = Some(i);
                }
            }
            i += 1;
            continue;
        }
        match sig.level {
            SignalLevel::Error | SignalLevel::Warning => {
                let keep_block = sig.level == SignalLevel::Error || preserve_warnings;
                if !keep_block {
                    warn_folded += 1;
                    if first_warn_fold.is_none() {
                        first_warn_fold = Some(i);
                    }
                    i += 1;
                    continue;
                }
                keep[i] = true;
                let mut j = i + 1;
                while j < lines.len() {
                    let t = lines[j].trim();
                    if t.is_empty() || is_diag_header(t) {
                        break;
                    }
                    keep[j] = true;
                    j += 1;
                }
                i = j;
            }
            SignalLevel::None => {
                if is_summary_line(trimmed) {
                    keep[i] = true;
                }
                i += 1;
            }
        }
    }
    let any_keep = keep.iter().any(|&k| k);
    if !any_keep {
        let stripped: Vec<&str> = lines
            .iter()
            .copied()
            .filter(|l| {
                let t = l.trim();
                !is_build_chatter(l.trim()) && !is_passing_test_line(t)
            })
            .collect();
        let joined = stripped.join("\n");
        if joined.len() < body.len() && !joined.trim().is_empty() {
            return Some(joined);
        }
        return None;
    }
    let mut out: Vec<String> = Vec::new();
    let mut inserted_warn = false;
    for (idx, line) in lines.iter().enumerate() {
        if !preserve_warnings && first_warn_fold == Some(idx) && !inserted_warn {
            out.push(format!("[{warn_folded} warning(s) folded]"));
            inserted_warn = true;
        }
        if keep[idx] {
            out.push((*line).to_string());
        }
    }
    if !preserve_warnings && warn_folded > 0 && !inserted_warn {
        out.push(format!("[{warn_folded} warning(s) folded]"));
    }
    let joined = out.join("\n");
    if joined.len() >= body.len() {
        None
    } else {
        Some(joined)
    }
}

pub(crate) fn apply_semantic_reducer(
    kind: SemanticKind,
    body: &str,
    preserve_warnings: bool,
) -> Option<String> {
    let reduced = match kind {
        SemanticKind::SearchGrouped => reduce_search_grouped(body),
        SemanticKind::GitDiff => reduce_git_diff(body),
        SemanticKind::GitStatus => reduce_git_status(body),
        SemanticKind::GitLog => reduce_git_log(body),
        SemanticKind::PathList => reduce_path_list(body),
        SemanticKind::OutlineKind => reduce_outline(body),
        SemanticKind::JsonCompact => reduce_json(body),
        SemanticKind::DiskUsage => reduce_disk_usage(body),
        SemanticKind::BuildLogReduce => reduce_build_log(body, preserve_warnings),
    }?;
    if reduced.len() < body.len() {
        Some(reduced)
    } else {
        None
    }
}

pub struct FormattedOutput {
    pub text: String,
    pub raw_bytes: usize,
    pub sent_bytes: usize,
    pub spilled: bool,
    /// FNV-1a of the pre-reduce stdout and stderr. Dedup compares this, not the
    /// text a reducer already shortened.
    pub pre_reduce_hash: u64,
    /// True when folding, a semantic reducer, or the hard cap dropped body bytes.
    /// JSON minification is lossless and stays false.
    pub lossy_reduced: bool,
}

#[cfg(test)]
pub fn format_capped_run(out: &RunOutput, max_bytes: usize, compact: bool) -> String {
    format_capped_run_measured_for_cmd(out, None, max_bytes, compact).text
}

#[cfg(test)]
pub fn format_capped_run_for_cmd(
    out: &RunOutput,
    cmd: &str,
    max_bytes: usize,
    compact: bool,
) -> String {
    format_capped_run_measured_for_cmd(out, Some(cmd), max_bytes, compact).text
}

pub fn format_capped_run_measured(
    out: &RunOutput,
    max_bytes: usize,
    compact: bool,
) -> FormattedOutput {
    format_capped_run_measured_for_cmd(out, None, max_bytes, compact)
}

pub fn format_capped_run_measured_for_cmd(
    out: &RunOutput,
    cmd: Option<&str>,
    max_bytes: usize,
    compact: bool,
) -> FormattedOutput {
    let codec = cmd.map(classify_command_codec).unwrap_or(OutputCodec::Auto);
    let streams = StreamBody::from_run_for_codec(out, compact, &codec);
    let timing_footer = out.timing_footer();
    let raw_bytes = true_raw_run_bytes(out, &timing_footer);
    let folded_bytes = streams.combined_len() + timing_footer.len();
    let pre_reduce_hash = crate::dedup::hash_streams(&out.stdout, &out.stderr);
    let rendered = streams.render_combined();
    // Consecutive folding and chatter folding drop bytes. Dedup must not
    // delta a body that no longer contains every original line.
    let fold_lossy = compact && rendered != raw_combined_stripped(out);

    // MCP-only pre-cap semantic reducers at a soft budget (compact mode only).
    if compact && max_bytes > 0 && out.source_ref.is_none() && !streams.is_empty() {
        if let Some(kind) = semantic_kind_for(cmd, &codec, &rendered) {
            // JSON minification reads the original document. Line folding can
            // insert repeat markers that are not valid JSON.
            let semantic_body = if kind == SemanticKind::JsonCompact {
                raw_combined_stripped(out)
            } else {
                rendered.clone()
            };
            if semantic_body.len() > kind.soft_threshold() {
                if let Some(reduced) =
                    apply_semantic_reducer(kind, &semantic_body, codec.preserve_warnings())
                {
                    if kind == SemanticKind::JsonCompact {
                        // Minify is lossless. Return it whole whenever the minified
                        // document and the timing footer fit the hard cap.
                        let mut text = String::new();
                        text.push_str(reduced.trim_end_matches('\n'));
                        text.push('\n');
                        text.push_str(&timing_footer);
                        if text.len() <= max_bytes {
                            let sent_bytes = text.len();
                            return FormattedOutput {
                                text,
                                raw_bytes,
                                sent_bytes,
                                spilled: false,
                                pre_reduce_hash,
                                lossy_reduced: false,
                            };
                        }
                        // Minified JSON still overflows. Spill the original document
                        // and emit a compact skeleton. A head/tail slice of the
                        // minified text is not valid JSON.
                        let spill_path = save_overflow_file(&semantic_body);
                        let notice = match &spill_path {
                            Ok(p) => format!("[full: {}]", p.display()),
                            Err(_) => "[full: unavailable]".to_string(),
                        };
                        let tail = format!("\n{notice}\n{timing_footer}");
                        let mut capped = digest::compact_json_skeleton(&semantic_body)
                            .unwrap_or_else(|| "[json: unparsed]".to_string());
                        if capped.len() + tail.len() > max_bytes {
                            let budget = max_bytes.saturating_sub(tail.len());
                            capped = fit_utf8_fence_safe(&capped, budget, CutMode::Head);
                        }
                        capped.push_str(&tail);
                        if capped.len() > max_bytes {
                            capped = fit_utf8_fence_safe(&capped, max_bytes, CutMode::Head);
                        }
                        let sent_bytes = capped.len();
                        return FormattedOutput {
                            text: capped,
                            raw_bytes,
                            sent_bytes,
                            spilled: true,
                            pre_reduce_hash,
                            lossy_reduced: true,
                        };
                    } else {
                        let spill_path = save_overflow_file(&semantic_body);
                        let notice = match &spill_path {
                            Ok(p) => format!("[full: {}]", p.display()),
                            Err(_) => "[full: unavailable]".to_string(),
                        };
                        let mut text = reduced.trim_end_matches('\n').to_string();
                        text.push('\n');
                        text.push_str(&notice);
                        text.push('\n');
                        text.push_str(&timing_footer);
                        if text.len() <= max_bytes
                            && !(text.contains("```") || text.contains("~~~"))
                        {
                            let sent_bytes = text.len();
                            return FormattedOutput {
                                text,
                                raw_bytes,
                                sent_bytes,
                                spilled: true,
                                pre_reduce_hash,
                                lossy_reduced: true,
                            };
                        }
                        if text.len() <= max_bytes {
                            let fitted = fit_utf8_fence_safe(&text, max_bytes, CutMode::Head);
                            let sent_bytes = fitted.len();
                            return FormattedOutput {
                                text: fitted,
                                raw_bytes,
                                sent_bytes,
                                spilled: true,
                                pre_reduce_hash,
                                lossy_reduced: true,
                            };
                        }
                    }
                }
            }
        }
    }

    // A fetch that already fits the caller cap is returned whole: plain pages
    // and focused --query / --section / --find extracts. Only a body past
    // max_bytes takes the hard-cap digest below.
    if max_bytes == 0 || folded_bytes <= max_bytes {
        let mut text = rendered;
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&timing_footer);
        let sent_bytes = text.len();
        return FormattedOutput {
            text,
            raw_bytes,
            sent_bytes,
            spilled: false,
            pre_reduce_hash,
            lossy_reduced: fold_lossy,
        };
    }

    let is_web_source = out.source_ref.is_some();
    let reserved_footer = if streams.is_empty() {
        timing_footer.clone()
    } else {
        format!("\n{timing_footer}")
    };
    let body_budget = max_bytes.saturating_sub(reserved_footer.len());

    let digested_body = if body_budget >= 32 {
        digest_for_run_with_codec(out, &streams, &codec, body_budget)
    } else {
        String::new()
    };

    let cut_mode = if codec.is_exact() {
        CutMode::Head
    } else {
        CutMode::HeadTail
    };

    let text = if !digested_body.is_empty() {
        let body_trimmed = digested_body.trim_end_matches('\n');
        let frame_footer = if body_trimmed.is_empty() {
            timing_footer.as_str()
        } else {
            reserved_footer.as_str()
        };
        BudgetFrame {
            header: "",
            body: body_trimmed,
            footer: frame_footer,
        }
        .render(max_bytes, cut_mode)
    } else {
        let full_body = streams.render_combined();
        let body_trimmed = full_body.trim_end_matches('\n');
        let frame_footer = if body_trimmed.is_empty() {
            timing_footer.as_str()
        } else {
            reserved_footer.as_str()
        };
        BudgetFrame {
            header: "",
            body: body_trimmed,
            footer: frame_footer,
        }
        .render(max_bytes, cut_mode)
    };

    let sent_bytes = text.len();
    FormattedOutput {
        text,
        raw_bytes,
        sent_bytes,
        spilled: !is_web_source,
        pre_reduce_hash,
        lossy_reduced: true,
    }
}

fn spill_footer_for_hint(hint: &JumpHint) -> String {
    match hint {
        JumpHint::SpillFile {
            path,
            is_batch: false,
        } => format!("\n[full output saved to: {path}]"),
        _ => String::new(),
    }
}

fn shell_quote_slice_target(file: &str, start: usize, end: usize) -> String {
    let needs_quote = file.is_empty()
        || file.bytes().any(|b| {
            b.is_ascii_whitespace()
                || matches!(
                    b,
                    b'\'' | b'"' | b'$' | b'`' | b'&' | b'|' | b';' | b'(' | b')' | b'<' | b'>'
                )
        });
    if needs_quote {
        let escaped = file.replace('\'', "'\"'\"'");
        format!("'{escaped}:{start}-{end}'")
    } else {
        format!("{file}:{start}-{end}")
    }
}

#[derive(Debug, Clone)]
struct SliceSection<'a> {
    file: &'a str,
    start_line: usize,
    end_line: usize,
    past_eof: bool,
    header_idx: usize,
    body_start_idx: usize,
    body_end_idx: usize,
}

fn parse_slice_header_line(line: &str) -> Option<(&str, usize, usize, bool)> {
    let inner = line.strip_prefix("==> ")?.strip_suffix(" <==")?;
    let (spec_part, meta_part) = inner.rsplit_once(" (of ")?;
    let past_eof = meta_part.contains("past EOF");
    let colon = spec_part.rfind(':')?;
    let file = &spec_part[..colon];
    let range = &spec_part[colon + 1..];
    if file.is_empty() {
        return None;
    }
    let (s_str, e_str) = range.split_once('-')?;
    let start = s_str.trim().parse::<usize>().ok()?;
    let end = e_str.trim().parse::<usize>().ok()?;
    Some((file, start, end, past_eof))
}

fn parse_slice_sections<'a>(lines: &[&'a str]) -> Vec<SliceSection<'a>> {
    let mut raw: Vec<(usize, &'a str, usize, usize, bool)> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if let Some((file, s, e, past_eof)) = parse_slice_header_line(line) {
            raw.push((idx, file, s, e, past_eof));
        }
    }
    let mut sections = Vec::with_capacity(raw.len());
    for i in 0..raw.len() {
        let (header_idx, file, start_line, end_line, past_eof) = raw[i];
        let body_start_idx = header_idx + 1;
        let next_hdr = raw.get(i + 1).map(|r| r.0).unwrap_or(lines.len());
        let body_end_idx = if past_eof {
            body_start_idx.min(next_hdr)
        } else {
            let expected = end_line.saturating_sub(start_line).saturating_add(1);
            let capped = body_start_idx.saturating_add(expected).min(next_hdr);
            // Exclude the single blank separator line between multi-target sections if present.
            if next_hdr < lines.len() && capped == next_hdr && next_hdr > body_start_idx && lines[next_hdr - 1].is_empty() {
                next_hdr - 1
            } else {
                capped
            }
        };
        sections.push(SliceSection {
            file,
            start_line,
            end_line,
            past_eof,
            header_idx,
            body_start_idx,
            body_end_idx,
        });
    }
    sections
}

fn take_lossless_line_prefix(lines: &[&str], byte_cap: usize) -> (usize, String) {
    if byte_cap == 0 || lines.is_empty() {
        return (0, String::new());
    }
    let mut out = String::new();
    let mut kept = 0usize;
    for line in lines {
        let add = line.len() + usize::from(kept > 0);
        if out.len() + add > byte_cap {
            break;
        }
        if kept > 0 {
            out.push('\n');
        }
        out.push_str(line);
        kept += 1;
    }
    if kept == 0 {
        let head = fit_head_utf8_fence_safe(lines[0], byte_cap);
        return (usize::from(!head.is_empty()), head);
    }
    // Close any open markdown code fence without exceeding `byte_cap`.
    if (out.contains("```") || out.contains("~~~")) && scan_unclosed_fence(&out).is_some() {
        while kept > 0 {
            match scan_unclosed_fence(&out) {
                None => break,
                Some((_, close)) => {
                    if out.len() + 1 + close.len() <= byte_cap {
                        out.push('\n');
                        out.push_str(&close);
                        break;
                    }
                    kept -= 1;
                    if let Some(nl) = out.rfind('\n') {
                        out.truncate(nl);
                    } else {
                        out.clear();
                    }
                }
            }
        }
        if out.is_empty() {
            let head = fit_head_utf8_fence_safe(lines[0], byte_cap);
            return (usize::from(!head.is_empty()), head);
        }
    }
    (kept, out)
}

fn build_slice_cursor(
    sections: &[SliceSection<'_>],
    kept_lines: usize,
    max_cursor_bytes: usize,
) -> (usize, String) {
    // Avoid leaving an orphan `==> file:s-e <==` header with 0 body lines beneath it.
    let mut eff_kept = kept_lines;
    for sec in sections {
        if eff_kept == sec.body_start_idx && !sec.past_eof && sec.body_end_idx > sec.body_start_idx {
            eff_kept = sec.header_idx;
            break;
        }
    }

    let mut cut_label: Option<String> = None;
    let mut rem_targets: Vec<String> = Vec::new();
    let mut last_completed: Option<(&str, usize)> = None;

    for sec in sections {
        if sec.past_eof {
            continue;
        }
        if eff_kept >= sec.body_end_idx {
            last_completed = Some((sec.file, sec.end_line));
            continue;
        }
        if eff_kept > sec.body_start_idx {
            let shown = eff_kept - sec.body_start_idx;
            let last_src = sec.start_line + shown - 1;
            let next_src = last_src + 1;
            cut_label = Some(format!("truncated at L{last_src}/{}", sec.end_line));
            if next_src <= sec.end_line {
                rem_targets.push(shell_quote_slice_target(sec.file, next_src, sec.end_line));
            }
        } else {
            if cut_label.is_none() {
                if let Some((prev_f, prev_e)) = last_completed {
                    cut_label = Some(format!("truncated after {prev_f}:L{prev_e}"));
                } else {
                    cut_label = Some(format!("truncated before {}:L{}", sec.file, sec.start_line));
                }
            }
            rem_targets.push(shell_quote_slice_target(sec.file, sec.start_line, sec.end_line));
        }
    }

    if rem_targets.is_empty() {
        return (eff_kept, String::new());
    }
    let prefix = format!(
        "[{} — continue: slice ",
        cut_label.unwrap_or_else(|| "truncated".to_string())
    );
    let mut targets_str = String::new();
    let mut included = 0usize;
    let avail = max_cursor_bytes.saturating_sub(prefix.len() + 24);
    for t in &rem_targets {
        let sep = usize::from(!targets_str.is_empty());
        if included > 0 && targets_str.len() + sep + t.len() > avail {
            break;
        }
        if sep > 0 {
            targets_str.push(' ');
        }
        targets_str.push_str(t);
        included += 1;
    }
    let omitted_targets = rem_targets.len().saturating_sub(included);
    let cursor = if omitted_targets > 0 {
        format!("{prefix}{targets_str} (+{omitted_targets} more target(s))]")
    } else {
        format!("{prefix}{targets_str}]")
    };
    (eff_kept, cursor)
}

fn format_slice_overflow(text: &str, budget: usize, hint: &JumpHint) -> String {
    if budget == 0 || text.len() <= budget {
        return text.to_string();
    }
    let lines: Vec<&str> = text.lines().collect();
    let sections = parse_slice_sections(&lines);
    if sections.is_empty() {
        return format_exact_read_overflow(text, &ExactReadKind::Lines, None, budget, hint);
    }

    let spill_footer = spill_footer_for_hint(hint);
    let cursor_cap = (budget / 4).clamp(96, 360);
    let mut reserve = spill_footer.len() + cursor_cap.min(180) + 8;

    for _ in 0..3 {
        let body_cap = budget.saturating_sub(reserve);
        if body_cap < 24 {
            break;
        }
        let (kept_raw, mut body) = take_lossless_line_prefix(&lines, body_cap);
        let (eff_kept, mut cursor) = build_slice_cursor(&sections, kept_raw, cursor_cap);
        // A section header fit but its first body line alone exceeds the budget (e.g. a minified
        // 10 KB line 1): dropping the orphan header would emit 0 body bytes plus a self-referential
        // `continue: slice file:1-N` cursor that can never make progress. Clip that line instead
        // and point the cursor past it.
        let clipped_first = sections
            .iter()
            .find(|s| {
                eff_kept == s.header_idx
                    && kept_raw == s.body_start_idx
                    && !s.past_eof
                    && s.body_end_idx > s.body_start_idx
                    && s.body_start_idx < lines.len()
            })
            .and_then(|sec| {
                let prefix = lines[..sec.body_start_idx].join("\n");
                let line_cap = body_cap.checked_sub(prefix.len() + 1)?;
                if line_cap < 16 {
                    return None;
                }
                let clipped = fit_head_utf8_fence_safe(lines[sec.body_start_idx], line_cap);
                if clipped.is_empty() {
                    return None;
                }
                let (_, next_cursor) =
                    build_slice_cursor(&sections, sec.body_start_idx + 1, cursor_cap);
                let next_cursor = match next_cursor.strip_prefix('[') {
                    Some(rest) => format!("[L{} clipped mid-line; {rest}", sec.start_line),
                    None => format!("[truncated mid-line at {}:L{}]", sec.file, sec.start_line),
                };
                Some((format!("{prefix}\n{clipped}"), next_cursor))
            });
        if let Some((clipped_body, next_cursor)) = clipped_first {
            body = clipped_body;
            cursor = next_cursor;
        } else if eff_kept < kept_raw {
            // Trim orphan trailing header & preceding blank separator line.
            let mut trimmed_kept = eff_kept;
            while trimmed_kept > 0 && lines[trimmed_kept - 1].is_empty() {
                trimmed_kept -= 1;
            }
            let (_, rebuilt) = take_lossless_line_prefix(&lines[..trimmed_kept], body_cap);
            body = rebuilt;
        }
        let mut footer = String::new();
        if !cursor.is_empty() {
            footer.push('\n');
            footer.push_str(&cursor);
        }
        footer.push_str(&spill_footer);
        let candidate = if body.is_empty() {
            footer.trim_start_matches('\n').to_string()
        } else {
            format!("{body}{footer}")
        };
        if candidate.len() <= budget {
            // If we left noticeable slack because initial reserve was conservative, tighten once.
            let slack = budget - candidate.len();
            if slack > 128 && reserve > footer.len() + 6 {
                reserve = footer.len() + 6;
                continue;
            }
            return candidate;
        }
        reserve = footer.len() + 12;
    }

    let footer = if spill_footer.is_empty() {
        "[slice output truncated]".to_string()
    } else {
        format!("[slice output truncated]{spill_footer}")
    };
    BudgetFrame {
        header: "",
        body: text.trim_end_matches('\n'),
        footer: &format!("\n{footer}"),
    }
    .render(budget, CutMode::Head)
}

fn extract_grep_file_prefix(line: &str) -> Option<&str> {
    if line.is_empty() || line == "--" || line.starts_with(char::is_whitespace) {
        return None;
    }
    let bytes = line.as_bytes();
    let scan_start = if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        3
    } else {
        0
    };
    let rel_colon = line[scan_start..].find(':')?;
    let colon = scan_start + rel_colon;
    let cand = &line[..colon];
    let rest = &line[colon + 1..];
    if cand.is_empty()
        || cand.len() > 260
        || cand.bytes().all(|b| b.is_ascii_digit())
        || cand.contains(['\t', '"', '\''])
    {
        return None;
    }
    // Check `file:123:match` (strongest signal, works even for extensionless files like `Makefile`)
    let has_line_num_after = rest.split_once(':').is_some_and(|(num, _)| {
        !num.is_empty() && num.len() <= 8 && num.bytes().all(|b| b.is_ascii_digit())
    });
    if has_line_num_after {
        return Some(cand);
    }
    // Otherwise accept path-shaped prefixes (`dir/file`, `file.rs`) without spaces (unless path has separator)
    let has_sep = cand.contains('/') || cand.contains('\\');
    let has_ext = cand
        .rsplit_once('.')
        .is_some_and(|(stem, ext)| !stem.is_empty() && !ext.is_empty() && ext.len() <= 12 && ext.bytes().all(|b| b.is_ascii_alphanumeric()));
    if (has_sep || (has_ext && !cand.contains(' '))) && !rest.is_empty() {
        return Some(cand);
    }
    None
}

fn is_grep_file_prefixed(lines: &[&str]) -> bool {
    let mut checked = 0usize;
    let mut hits = 0usize;
    for l in lines {
        if l.is_empty() || *l == "--" {
            continue;
        }
        checked += 1;
        if extract_grep_file_prefix(l).is_some() {
            hits += 1;
        }
        if checked >= 24 {
            break;
        }
    }
    checked > 0 && hits * 100 / checked >= 60
}

fn format_search_remaining_summary(
    rem_lines: &[&str],
    kept: usize,
    total_lines: usize,
    file_prefixed: bool,
    max_bytes: usize,
) -> String {
    if rem_lines.is_empty() {
        return String::new();
    }
    if !file_prefixed {
        return format!(
            "... [truncated at line {kept}/{total_lines} — +{} more line(s)]",
            rem_lines.len()
        );
    }
    let mut counts: std::collections::HashMap<&str, (usize, usize)> = std::collections::HashMap::new();
    let mut total_matches = 0usize;
    for (ord, l) in rem_lines.iter().enumerate() {
        if l.is_empty() || *l == "--" {
            continue;
        }
        total_matches += 1;
        let key = extract_grep_file_prefix(l).unwrap_or("(other)");
        counts
            .entry(key)
            .and_modify(|(c, _)| *c += 1)
            .or_insert((1, ord));
    }
    if total_matches == 0 || counts.is_empty() {
        return format!(
            "... [truncated at line {kept}/{total_lines} — +{} more line(s)]",
            rem_lines.len()
        );
    }
    let mut ranked: Vec<(&str, usize, usize)> = counts
        .into_iter()
        .map(|(f, (c, ord))| (f, c, ord))
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.2.cmp(&b.2)));

    let file_count = ranked.len();
    let header = format!("... +{total_matches} more match(es) across {file_count} file(s): ");
    if max_bytes <= header.len() + 12 {
        return format!("... +{total_matches} more match(es) across {file_count} file(s)");
    }
    let mut out = header;
    let mut shown = 0usize;
    let tail_reserve = 26usize;
    for (file, cnt, _) in &ranked {
        let entry = format!("{file} ({cnt})");
        let sep = if shown > 0 { ", " } else { "" };
        if shown > 0 && out.len() + sep.len() + entry.len() + tail_reserve > max_bytes {
            break;
        }
        if shown == 0 && out.len() + entry.len() > max_bytes {
            return format!("... +{total_matches} more match(es) across {file_count} file(s)");
        }
        out.push_str(sep);
        out.push_str(&entry);
        shown += 1;
    }
    let omitted = file_count.saturating_sub(shown);
    if omitted > 0 {
        out.push_str(&format!(", +{omitted} more file(s)"));
    }
    out
}

fn format_search_overflow(text: &str, budget: usize, hint: &JumpHint) -> String {
    if budget == 0 || text.len() <= budget {
        return text.to_string();
    }
    let lines: Vec<&str> = text.lines().collect();
    let total_lines = lines.len();
    let file_prefixed = is_grep_file_prefixed(&lines);
    let spill_footer = spill_footer_for_hint(hint);
    let usable = budget.saturating_sub(spill_footer.len());
    if usable < 48 {
        return fit_head_utf8_fence_safe(text, budget);
    }

    let hist_cap = if usable >= 600 {
        (usable / 4).clamp(160, 1_800)
    } else {
        (usable / 3).max(64)
    };
    let initial_prefix_cap = usable.saturating_sub(hist_cap + 2);
    let (mut kept, mut body) = take_lossless_line_prefix(&lines, initial_prefix_cap);
    let mut summary = format_search_remaining_summary(
        &lines[kept.min(total_lines)..],
        kept,
        total_lines,
        file_prefixed,
        hist_cap,
    );

    // Reclaim unused histogram space when remaining files fit in a short summary.
    let used = body.len() + usize::from(!summary.is_empty()) + summary.len();
    if used + 128 < usable && kept < total_lines {
        let expanded_cap = usable.saturating_sub(summary.len() + 32);
        let (k2, b2) = take_lossless_line_prefix(&lines, expanded_cap);
        if k2 > kept {
            let s2 = format_search_remaining_summary(
                &lines[k2.min(total_lines)..],
                k2,
                total_lines,
                file_prefixed,
                usable.saturating_sub(b2.len() + 2),
            );
            let cand_len = b2.len() + usize::from(!s2.is_empty()) + s2.len();
            if cand_len <= usable {
                kept = k2;
                body = b2;
                summary = s2;
            }
        }
    }

    let mut out = body;
    if !summary.is_empty() && kept < total_lines {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&summary);
    }
    if !spill_footer.is_empty() && out.len() + spill_footer.len() <= budget {
        out.push_str(&spill_footer);
    }
    if out.len() > budget {
        fit_head_utf8_fence_safe(&out, budget)
    } else {
        out
    }
}

fn format_exact_read_overflow(
    text: &str,
    kind: &ExactReadKind,
    single_file: Option<&str>,
    budget: usize,
    hint: &JumpHint,
) -> String {
    if budget == 0 || text.len() <= budget {
        return text.to_string();
    }
    let lines: Vec<&str> = text.lines().collect();
    let total_lines = lines.len();
    let spill_footer = spill_footer_for_hint(hint);
    let mut reserve = spill_footer.len() + 140;

    for _ in 0..2 {
        let body_cap = budget.saturating_sub(reserve);
        if body_cap < 24 {
            break;
        }
        let (kept, body) = take_lossless_line_prefix(&lines, body_cap);
        let rem = total_lines.saturating_sub(kept);
        let marker = if rem == 0 {
            String::new()
        } else {
            match (kind, single_file) {
                (ExactReadKind::Cat, Some(file)) if kept > 0 => {
                    let target = shell_quote_slice_target(file, kept + 1, total_lines);
                    format!("[truncated at L{kept}/{total_lines} — continue: slice {target}]")
                }
                (ExactReadKind::Diff, _) => {
                    let mut rem_files: Vec<&str> = Vec::new();
                    for l in &lines[kept..] {
                        if let Some(rest) = l.strip_prefix("diff --git ") {
                            let f = rest
                                .split_whitespace()
                                .nth(1)
                                .unwrap_or(rest)
                                .trim_start_matches("b/");
                            if !rem_files.contains(&f) {
                                rem_files.push(f);
                            }
                        } else if let Some(f) = l.strip_prefix("+++ b/") {
                            if !rem_files.contains(&f) {
                                rem_files.push(f);
                            }
                        }
                    }
                    if rem_files.is_empty() {
                        format!("[truncated at line {kept}/{total_lines} (+{rem} more lines)]")
                    } else {
                        let shown: Vec<&str> = rem_files.iter().copied().take(6).collect();
                        let extra = rem_files.len().saturating_sub(shown.len());
                        if extra > 0 {
                            format!(
                                "[truncated at line {kept}/{total_lines} (+{rem} more lines); +{} more file(s) in diff: {}, +{extra} more]",
                                rem_files.len(),
                                shown.join(", ")
                            )
                        } else {
                            format!(
                                "[truncated at line {kept}/{total_lines} (+{rem} more lines); +{} more file(s) in diff: {}]",
                                rem_files.len(),
                                shown.join(", ")
                            )
                        }
                    }
                }
                _ => format!("[truncated at line {kept}/{total_lines} (+{rem} more lines)]"),
            }
        };

        let mut footer = String::new();
        if !marker.is_empty() {
            footer.push('\n');
            footer.push_str(&marker);
        }
        footer.push_str(&spill_footer);
        let cand = if body.is_empty() {
            footer.trim_start_matches('\n').to_string()
        } else {
            format!("{body}{footer}")
        };
        if cand.len() <= budget {
            let slack = budget - cand.len();
            if slack > 128 && reserve > footer.len() + 6 {
                reserve = footer.len() + 6;
                continue;
            }
            return cand;
        }
        reserve = footer.len() + 12;
    }

    BudgetFrame {
        header: "",
        body: text.trim_end_matches('\n'),
        footer: &format!("\n[truncated]{spill_footer}"),
    }
    .render(budget, CutMode::Head)
}

fn count_stream_diagnostics(text: &str) -> (usize, usize) {
    let mut errs = 0usize;
    let mut warns = 0usize;
    let mut lower_buf = String::with_capacity(256);
    for line in text.lines() {
        let tr = line.trim();
        if tr.is_empty() {
            continue;
        }
        let sig = analyze_signal_line_with_buf(tr, &mut lower_buf);
        if sig.is_chatter_or_pass {
            continue;
        }
        match sig.level {
            SignalLevel::Error => errs += 1,
            SignalLevel::Warning => warns += 1,
            SignalLevel::None => {}
        }
    }
    (errs, warns)
}

fn render_exact_stdout_body(
    stdout_part: &str,
    codec: &OutputCodec,
    budget: usize,
    hint: &JumpHint,
) -> String {
    match codec {
        OutputCodec::Slice => format_slice_overflow(stdout_part, budget, hint),
        OutputCodec::Search => format_search_overflow(stdout_part, budget, hint),
        OutputCodec::ExactRead { kind, single_file } => {
            format_exact_read_overflow(stdout_part, kind, single_file.as_deref(), budget, hint)
        }
        _ => fit_head_utf8_fence_safe(stdout_part, budget),
    }
}

const MIN_SPLIT_STREAM_BYTES: usize = 240;

fn digest_local_output_with_codec(
    streams: &StreamBody,
    codec: &OutputCodec,
    exit_failed: bool,
    budget: usize,
    line_offset: usize,
    hint: &JumpHint,
) -> String {
    if budget == 0 {
        return String::new();
    }
    let log_policy = digest::BuildLogPolicy {
        exit_failed,
        preserve_warnings: codec.preserve_warnings(),
        force_fold_warnings: false,
    };

    // Exact-read / search / slice commands NEVER pass stdout through `BuildLog` or middle-folding.
    if codec.is_exact() {
        let mut rendered = if streams.has_both_streams() && budget >= MIN_SPLIT_STREAM_BYTES {
            let stdout_part: &str = &streams.stdout;
            let stderr_part: &str = &streams.stderr;
            let marker = "\n[stderr]\n";
            let stderr_cap = (budget / 4).min(stderr_part.len() + 24).max(80).min(budget / 3);
            let stderr_rendered = if stderr_part.len() <= stderr_cap {
                stderr_part.trim_end_matches('\n').to_string()
            } else {
                fit_head_utf8_fence_safe(stderr_part, stderr_cap)
            };
            let spill_footer = spill_footer_for_hint(hint);
            let stdout_budget = budget.saturating_sub(
                stderr_rendered.len() + marker.len() + spill_footer.len() + 2,
            );
            let stdout_rendered = if stdout_part.len() <= stdout_budget {
                stdout_part.trim_end_matches('\n').to_string()
            } else {
                render_exact_stdout_body(stdout_part, codec, stdout_budget, &JumpHint::None)
            };
            format!(
                "{}{}{}{}",
                stdout_rendered.trim_end_matches('\n'),
                marker,
                stderr_rendered,
                spill_footer
            )
        } else if !streams.stdout.is_empty() {
            render_exact_stdout_body(&streams.stdout, codec, budget, hint)
        } else {
            // Empty stdout, non-empty stderr (e.g. slice/rg CLI error)
            format_exact_read_overflow(
                &streams.stderr,
                &ExactReadKind::Lines,
                None,
                budget,
                hint,
            )
        };
        if rendered.len() > budget {
            rendered = fit_head_utf8_fence_safe(&rendered, budget);
        }
        return rendered;
    }

    let is_build_log_cmd = matches!(codec, OutputCodec::BuildLog { .. });
    let kind_hint = if exit_failed || is_build_log_cmd {
        Some("log")
    } else {
        None
    };

    let mut rendered = if streams.has_both_streams() && budget >= MIN_SPLIT_STREAM_BYTES {
        let stdout_part: &str = &streams.stdout;
        let stderr_part: &str = &streams.stderr;
        let marker = "\n[stderr]\n";
        let stdout_newlines = stdout_part.bytes().filter(|&b| b == b'\n').count()
            + usize::from(!stdout_part.ends_with('\n'));
        let stderr_line_offset = line_offset + stdout_newlines + 1;

        let (stdout_errs, _) = count_stream_diagnostics(stdout_part);
        let (stderr_errs, stderr_warns) = count_stream_diagnostics(stderr_part);

        // Cross-stream failure-first policy:
        // If stderr only has warnings (0 errors) while stdout has errors (or a passing build log
        // overflowed on stderr warnings without warning-audit intent), collapse stderr to a 1-line
        // counter so stdout (e.g. `cargo test` FAILED panic/assertion diff) gets ~95% of the MTU.
        let collapse_warning_only_stderr = stderr_errs == 0
            && stderr_warns > 0
            && !log_policy.preserve_warnings
            && (stdout_errs > 0 || (is_build_log_cmd && !exit_failed));

        if collapse_warning_only_stderr {
            let stderr_rendered = format!(
                "[{stderr_warns} warning(s) on stderr folded — re-run with clippy/--warnings or inspect spill file]"
            );
            let stdout_budget = budget.saturating_sub(stderr_rendered.len() + marker.len() + 2);
            let stdout_rendered = if stdout_part.len() <= stdout_budget {
                stdout_part.trim_end_matches('\n').to_string()
            } else if is_build_log_cmd || stdout_errs > 0 {
                digest::digest_build_log_strict(
                    stdout_part,
                    stdout_budget,
                    line_offset,
                    hint,
                    log_policy,
                )
            } else {
                digest::smart_digest_with_policy(
                    stdout_part,
                    stdout_budget,
                    kind_hint,
                    line_offset,
                    hint,
                    log_policy,
                )
            };
            format!(
                "{}{}{}",
                stdout_rendered.trim_end_matches('\n'),
                marker,
                stderr_rendered
            )
        } else {
            // Prioritize whichever stream carries errors; when stdout has errors and stderr is
            // warning-heavy (e.g. cargo test's 90 warnings + trailing `error: test failed`),
            // give stderr a compact log cap so warnings fold and stdout gets ~85%+ of budget.
            let stderr_max_share = if stdout_errs > 0 && stderr_warns > stderr_errs * 2 {
                (budget * 30 / 100).max(240)
            } else if stdout_errs == 0
                && (stderr_errs > 0 || ((exit_failed || log_policy.preserve_warnings) && stderr_warns > 0))
            {
                (budget * 78 / 100).max(240)
            } else {
                budget / 2
            };
            let stderr_budget = stderr_max_share
                .min(stderr_part.len() + 24)
                .max(120)
                .min(budget.saturating_sub(80));
            let min_stdout_budget = budget.saturating_sub(stderr_budget + marker.len() + 2);
            let stdout_will_omit_or_digest =
                min_stdout_budget < 64 || stdout_part.len() > min_stdout_budget;
            let stderr_hint = if stderr_part.len() > stderr_budget && !stdout_will_omit_or_digest {
                hint
            } else {
                &JumpHint::None
            };
            let fold_stderr_warns = is_build_log_cmd
                && stderr_warns >= 5
                && !log_policy.preserve_warnings
                && (stdout_errs > 0 || stderr_errs > 0);
            let stderr_policy = digest::BuildLogPolicy {
                exit_failed: exit_failed && stdout_errs == 0,
                preserve_warnings: log_policy.preserve_warnings,
                force_fold_warnings: fold_stderr_warns,
            };
            let stderr_rendered = if stderr_part.len() <= stderr_budget && !fold_stderr_warns {
                stderr_part.trim_end_matches('\n').to_string()
            } else if is_build_log_cmd || exit_failed {
                digest::digest_build_log_strict(
                    stderr_part,
                    stderr_budget,
                    stderr_line_offset,
                    stderr_hint,
                    stderr_policy,
                )
            } else {
                digest::smart_digest_with_policy(
                    stderr_part,
                    stderr_budget,
                    Some("log"),
                    stderr_line_offset,
                    stderr_hint,
                    stderr_policy,
                )
            };
            let stdout_budget = budget.saturating_sub(stderr_rendered.len() + marker.len() + 2);
            if stdout_budget >= 64 {
                let stdout_hint = if matches!(stderr_hint, JumpHint::None) {
                    hint
                } else {
                    &JumpHint::None
                };
                let stdout_rendered = if stdout_part.len() <= stdout_budget {
                    stdout_part.trim_end_matches('\n').to_string()
                } else if is_build_log_cmd {
                    digest::digest_build_log_strict(
                        stdout_part,
                        stdout_budget,
                        line_offset,
                        stdout_hint,
                        log_policy,
                    )
                } else {
                    digest::smart_digest_with_policy(
                        stdout_part,
                        stdout_budget,
                        kind_hint,
                        line_offset,
                        stdout_hint,
                        log_policy,
                    )
                };
                format!(
                    "{}{}{}",
                    stdout_rendered.trim_end_matches('\n'),
                    marker,
                    stderr_rendered
                )
            } else {
                let stderr_only = if stderr_part.len() > budget.saturating_sub(10) {
                    digest::smart_digest_with_policy(
                        stderr_part,
                        budget.saturating_sub(10),
                        Some("log"),
                        stderr_line_offset,
                        hint,
                        log_policy,
                    )
                } else {
                    stderr_rendered
                };
                format!("[stderr]\n{stderr_only}")
            }
        }
    } else {
        // Single stream: digest it in place (same text `render_combined` would build) and only
        // copy when a trailing newline must be added. Both stream shapes keep the same
        // failure-first `log_policy` (e.g. `-D warnings` keeps warnings inline).
        let single: &str = if streams.stdout.is_empty() {
            &streams.stderr
        } else {
            &streams.stdout
        };
        let combined: Cow<'_, str> = if !streams.has_both_streams()
            && (single.is_empty() || single.ends_with('\n'))
        {
            Cow::Borrowed(single)
        } else {
            Cow::Owned(streams.render_combined())
        };
        if is_build_log_cmd {
            digest::digest_build_log_strict(&combined, budget, line_offset, hint, log_policy)
        } else {
            digest::smart_digest_with_policy(
                &combined,
                budget,
                kind_hint,
                line_offset,
                hint,
                log_policy,
            )
        }
    };

    if let JumpHint::SpillFile {
        path,
        is_batch: false,
    } = hint
    {
        if !rendered.contains(path.as_str()) {
            let spill_line = format!("\n[full output saved to: {path}]");
            if rendered.len() + spill_line.len() <= budget {
                rendered.push_str(&spill_line);
            } else if budget > spill_line.len() + 24 {
                rendered = BudgetFrame {
                    header: "",
                    body: rendered.trim_end_matches('\n'),
                    footer: &spill_line,
                }
                .render(budget, CutMode::HeadTail);
            }
        }
    }

    if rendered.len() > budget {
        fit_utf8_fence_safe(&rendered, budget, CutMode::HeadTail)
    } else {
        rendered
    }
}

fn digest_for_run_with_codec(
    out: &RunOutput,
    streams: &StreamBody,
    codec: &OutputCodec,
    body_budget: usize,
) -> String {
    if body_budget == 0 {
        return String::new();
    }
    let rendered = if let Some(ref src) = out.source_ref {
        let body = streams.render_combined();
        render_source_ref(src, &body, body_budget)
    } else {
        // Stream stdout/stderr straight into the spill file (no full-body render copy).
        let hint = match save_overflow_file_with_writer(|w| {
            streams.write_combined_to(w)?;
            Ok(())
        }) {
            Ok(p) => JumpHint::SpillFile {
                path: p.display().to_string(),
                is_batch: false,
            },
            Err(_) => JumpHint::None,
        };
        let exit_failed = out.exit_code != 0 || out.timed_out;
        digest_local_output_with_codec(streams, codec, exit_failed, body_budget, 0, &hint)
    };
    let mode = if codec.is_exact() {
        CutMode::Head
    } else {
        CutMode::HeadTail
    };
    if rendered.len() > body_budget {
        fit_utf8_fence_safe(&rendered, body_budget, mode)
    } else {
        rendered
    }
}

/// Bytes of body every unreserved `run_batch` job keeps before sibling reservations are
/// honored (bodies this short also stay verbatim in the tight-budget fallback).
const BATCH_MIN_VISIBLE_BYTES: usize = 256;

struct BatchBudgetPlan {
    /// Byte cap assigned to each job's body (`>= body_lens[i]` renders verbatim).
    alloc: Vec<usize>,
    /// Reserved byte floor granted to each job (`> 0` only when the job opted into
    /// `reserve_output_bytes`, produced non-empty output and the budget had room).
    reserved: Vec<usize>,
}

fn allocate_batch_body_budgets(
    body_lens: &[usize],
    requests: &[usize],
    body_budget: usize,
) -> BatchBudgetPlan {
    let n = body_lens.len();
    if n == 0 {
        return BatchBudgetPlan {
            alloc: Vec::new(),
            reserved: Vec::new(),
        };
    }

    let need: Vec<usize> = body_lens
        .iter()
        .zip(requests.iter())
        .map(|(&len, &req)| req.min(len))
        .collect();
    let total_need: usize = need.iter().copied().fold(0usize, usize::saturating_add);

    // Default allocation (no opt-in reservations): keep existing two-pass water-filling exact.
    if total_need == 0 {
        let mut locked = vec![None::<usize>; n];
        let mut rem = body_budget;
        let mut remaining = n;
        loop {
            if remaining == 0 {
                break;
            }
            let fair_share = rem / remaining;
            let mut changed = false;
            for i in 0..n {
                if locked[i].is_none() && body_lens[i] <= fair_share {
                    locked[i] = Some(body_lens[i]);
                    rem = rem.saturating_sub(body_lens[i]);
                    remaining -= 1;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let fallback_share = rem.checked_div(remaining).unwrap_or(0);
        let alloc = (0..n)
            .map(|i| locked[i].unwrap_or(fallback_share))
            .collect();
        return BatchBudgetPlan {
            alloc,
            reserved: vec![0; n],
        };
    }

    // Reservations active. Share the body budget in three tiers:
    //   1. visibility: every unreserved job keeps up to `BATCH_MIN_VISIBLE_BYTES` of its body;
    //   2. reservations: filled smallest-first, so a small reservation is honored in full
    //      before a larger one takes the rest (ties split evenly);
    //   3. leftover: water-filled across all jobs, lowest allocation first.
    // Under pressure each pool gets at least half, capped at its demand.
    // The visibility pool gets the odd byte when both pools need it.
    let vis_caps: Vec<usize> = (0..n)
        .map(|i| {
            if need[i] == 0 {
                body_lens[i].min(BATCH_MIN_VISIBLE_BYTES)
            } else {
                0
            }
        })
        .collect();
    let total_vis: usize = vis_caps.iter().copied().fold(0usize, usize::saturating_add);
    let vis_budget = total_vis.min(body_budget - total_need.min(body_budget / 2));
    let res_budget = total_need.min(body_budget - vis_budget);

    let mut alloc = vec![0usize; n];
    let vis_idx: Vec<usize> = (0..n).filter(|&i| vis_caps[i] > 0).collect();
    let vis_left = water_fill_budget(&mut alloc, &vis_caps, vis_idx, vis_budget);

    let mut order: Vec<usize> = (0..n).filter(|&i| need[i] > 0).collect();
    order.sort_by_key(|&i| (need[i], i));
    let mut res_rem = res_budget;
    let mut filled = 0;
    // Only commit a whole group. Funding part of a tie in input order could
    // otherwise leave the last job with nothing when the budget increases.
    for group in order.chunk_by(|&a, &b| need[a] == need[b]) {
        let amount = need[group[0]];
        if amount > res_rem / group.len() {
            break;
        }
        for &i in group {
            alloc[i] = amount;
        }
        res_rem -= amount * group.len();
        filled += group.len();
    }
    // Share the remainder across the first group that did not fit and all larger needs.
    let res_left = water_fill_budget(&mut alloc, &need, order[filled..].to_vec(), res_rem);

    let reserved: Vec<usize> = (0..n).map(|i| alloc[i].min(need[i])).collect();
    let leftover = body_budget - vis_budget - res_budget + vis_left + res_left;
    let all_idx: Vec<usize> = (0..n).collect();
    water_fill_budget(&mut alloc, body_lens, all_idx, leftover);

    BatchBudgetPlan { alloc, reserved }
}

/// Error-weighted variant: failed jobs are funded before passing jobs (passing jobs
/// keep a small visibility floor first), falling back to plain fairness otherwise.
#[cfg(test)]
fn allocate_batch_body_budgets_weighted(
    body_lens: &[usize],
    requests: &[usize],
    body_budget: usize,
    failed: &[bool],
) -> BatchBudgetPlan {
    allocate_batch_body_budgets_weighted_impl(body_lens, requests, body_budget, failed)
}

fn allocate_batch_body_budgets_weighted_impl(
    body_lens: &[usize],
    requests: &[usize],
    body_budget: usize,
    failed: &[bool],
) -> BatchBudgetPlan {
    let n = body_lens.len();
    let any_failed = failed.iter().any(|&f| f);
    let total_need: usize = body_lens
        .iter()
        .zip(requests.iter())
        .map(|(&len, &req)| req.min(len))
        .fold(0usize, usize::saturating_add);
    if !any_failed || total_need > 0 || n == 0 {
        return allocate_batch_body_budgets(body_lens, requests, body_budget);
    }
    let mut alloc = vec![0usize; n];
    // Visibility floor for passing jobs: up to 128 B each, at most a quarter of budget.
    let passing: Vec<usize> = (0..n).filter(|&i| !failed[i] && body_lens[i] > 0).collect();
    let floor_caps: Vec<usize> = body_lens
        .iter()
        .enumerate()
        .map(|(i, &len)| if failed[i] { 0 } else { len.min(128) })
        .collect();
    let floor_budget = floor_caps.iter().sum::<usize>().min(body_budget / 4);
    let floor_left = water_fill_budget(&mut alloc, &floor_caps, passing.clone(), floor_budget);
    // Fund failed jobs next (fair among themselves) with everything but the floor.
    let failed_idx: Vec<usize> = (0..n).filter(|&i| failed[i]).collect();
    let after_floor = body_budget.saturating_sub(floor_budget - floor_left);
    let fail_left = water_fill_budget(&mut alloc, body_lens, failed_idx, after_floor);
    // Leftover (incl. any unspent floor) goes to passing jobs.
    let _ = floor_left;
    water_fill_budget(&mut alloc, body_lens, passing, fail_left);
    BatchBudgetPlan {
        alloc,
        reserved: vec![0; n],
    }
}

/// Raises the lowest `alloc[i]` among `idx` first (max-min fairness), never past `caps[i]`,
/// until `rem` is spent or every job in `idx` is capped. Returns the unspent bytes.
fn water_fill_budget(alloc: &mut [usize], caps: &[usize], idx: Vec<usize>, mut rem: usize) -> usize {
    let mut active: Vec<usize> = idx.into_iter().filter(|&i| alloc[i] < caps[i]).collect();
    while rem > 0 && !active.is_empty() {
        let min_cur = active.iter().map(|&i| alloc[i]).min().unwrap_or(0);
        let band: Vec<usize> = active
            .iter()
            .copied()
            .filter(|&i| alloc[i] == min_cur)
            .collect();
        let band_cap = band.iter().map(|&i| caps[i]).min().unwrap_or(min_cur);
        let next_floor = active
            .iter()
            .filter(|&&i| alloc[i] > min_cur)
            .map(|&i| alloc[i])
            .min()
            .unwrap_or(usize::MAX);
        let target = band_cap.min(next_floor);
        let step = target - min_cur;

        // Check affordability before multiplying, even when rem == usize::MAX.
        if step <= rem / band.len() {
            for &i in &band {
                alloc[i] = target;
            }
            rem -= step * band.len();
        } else {
            let each = rem / band.len();
            let extra = rem % band.len();
            for (pos, &i) in band.iter().enumerate() {
                alloc[i] += each + usize::from(pos < extra);
            }
            rem = 0;
        }
        active.retain(|&i| alloc[i] < caps[i]);
    }
    rem
}

/// Formats `run_batch` output while enforcing an optional total byte budget across all jobs
/// with optional best-effort reservations via `BatchJob::reserve_output_bytes`.
#[cfg(test)]
pub fn format_budgeted_batch(
    batch: &BatchOutput,
    jobs: &[BatchJob],
    total_budget: usize,
    compact: bool,
) -> String {
    format_budgeted_batch_measured(batch, jobs, total_budget, compact).text
}

pub fn format_budgeted_batch_measured(
    batch: &BatchOutput,
    jobs: &[BatchJob],
    total_budget: usize,
    compact: bool,
) -> FormattedOutput {
    let codecs: Vec<OutputCodec> = jobs
        .iter()
        .map(|j| classify_command_codec(&j.cmd))
        .collect();
    let mut headers = Vec::with_capacity(jobs.len());
    let mut streams_list: Vec<StreamBody> = Vec::with_capacity(jobs.len());
    let mut footers = Vec::with_capacity(jobs.len());
    let mut src_refs: Vec<Option<&SourceRef>> = Vec::with_capacity(jobs.len());
    let mut exit_failed_flags: Vec<bool> = Vec::with_capacity(jobs.len());

    let mut builtin_count = 0usize;
    let mut external_count = 0usize;
    let mut error_count = 0usize;
    let mut skipped_count = 0usize;
    let mut empty_collapse_flags: Vec<bool> = Vec::with_capacity(jobs.len());

    let build_headers = |limit: usize, collapse: &[bool]| -> Vec<String> {
        jobs.iter()
            .enumerate()
            .map(|(i, job)| {
                if collapse.get(i).copied().unwrap_or(false) {
                    let short_cmd = truncate_cmd_header(&job.cmd, limit);
                    return match &job.id {
                        Some(id) => format!("[{} · {id}] {short_cmd} (ok)", i + 1),
                        None => format!("[{}] {short_cmd} (ok)", i + 1),
                    };
                }
                let short_cmd = truncate_cmd_header(&job.cmd, limit);
                match &job.id {
                    Some(id) => format!("=== [{} · {id}] {short_cmd} ===\n", i + 1),
                    None => format!("=== [{}] {short_cmd} ===\n", i + 1),
                }
            })
            .collect()
    };

    for (idx, res) in batch.results.iter().enumerate() {
        let codec = codecs.get(idx).unwrap_or(&OutputCodec::Auto);
        match res {
            Ok(run) => {
                if run.used_external {
                    external_count += 1;
                } else {
                    builtin_count += 1;
                }
                let failed = run.exit_code != 0 || run.timed_out;
                if failed {
                    error_count += 1;
                }
                exit_failed_flags.push(failed);
                let streams = StreamBody::from_run_for_codec(run, compact, codec);
                let is_empty = streams.is_empty();
                let has_hint = run.hint.as_deref().is_some_and(|h| !h.is_empty());
                let collapse = is_empty && !failed && !has_hint && !run.timed_out;
                empty_collapse_flags.push(collapse);
                let fast_ok = !failed && run.elapsed_ms < 1000 && !run.timed_out;
                streams_list.push(streams);
                if collapse || fast_ok {
                    footers.push(String::new());
                } else {
                    footers.push(run.timing_footer());
                }
                src_refs.push(run.source_ref.as_ref());
            }
            Err(err) => {
                error_count += 1;
                if err.starts_with("skipped:") {
                    skipped_count += 1;
                }
                exit_failed_flags.push(true);
                empty_collapse_flags.push(false);
                streams_list.push(StreamBody::from_error(err));
                footers.push("[0ms · error]".to_string());
                src_refs.push(None);
            }
        }
    }

    headers.extend(build_headers(
        MAX_CMD_HEADER_CHARS,
        &empty_collapse_flags,
    ));

    // Intra-batch dedup: identical non-empty bodies collapse to `[same as #k]`.
    let mut dup_of: Vec<Option<usize>> = vec![None; streams_list.len()];
    for i in 0..streams_list.len() {
        if streams_list[i].is_empty() || empty_collapse_flags.get(i).copied().unwrap_or(false) {
            continue;
        }
        if exit_failed_flags.get(i).copied().unwrap_or(false) {
            continue;
        }
        for j in 0..i {
            if exit_failed_flags.get(j).copied().unwrap_or(false) {
                continue;
            }
            if streams_list[j].combined_len() == streams_list[i].combined_len()
                && streams_list[j].stdout == streams_list[i].stdout
                && streams_list[j].stderr == streams_list[i].stderr
            {
                dup_of[i] = Some(j);
                break;
            }
        }
    }

    // MCP-only semantic reducers (compact) for jobs over their soft threshold.
    let semantic_reduced: Vec<Option<String>> = (0..jobs.len())
        .map(|i| {
            if !compact || i >= streams_list.len() {
                return None;
            }
            let codec = codecs.get(i).unwrap_or(&OutputCodec::Auto);
            let combined_len = streams_list[i].combined_len();
            if combined_len <= 600 {
                return None;
            }
            let combined = streams_list[i].render_combined();
            let kind = semantic_kind_for(Some(&jobs[i].cmd), codec, &combined)?;
            if combined_len <= kind.soft_threshold() {
                return None;
            }
            apply_semantic_reducer(kind, &combined, codec.preserve_warnings())
        })
        .collect();
    let any_semantic = semantic_reduced.iter().any(|r| r.is_some());

    // True pre-fold raw length for metrics (original run bytes + lean framing).
    let true_raw_len: usize = {
        let mut total_raw = 0usize;
        for (i, res) in batch.results.iter().enumerate() {
            total_raw += headers.get(i).map(|h| h.len()).unwrap_or(0);
            match res {
                Ok(run) => {
                    let f = if empty_collapse_flags.get(i).copied().unwrap_or(false)
                        || footers.get(i).is_some_and(|x| x.is_empty())
                    {
                        String::new()
                    } else {
                        run.timing_footer()
                    };
                    total_raw += true_raw_run_bytes(run, &f);
                }
                Err(_) => {
                    total_raw += streams_list[i].combined_len()
                        + footers.get(i).map(|f| f.len()).unwrap_or(0);
                }
            }
            if i > 0 {
                total_raw += 1;
            }
        }
        total_raw
    };

    let total = batch.results.len();
    let mut footer_parts = vec![
        format!("{}ms", batch.total_elapsed_ms),
        format!("{total} jobs"),
    ];
    if external_count == 0 {
        footer_parts.push(format!("{builtin_count} built-in"));
    } else if builtin_count == 0 {
        footer_parts.push(format!("{external_count} external"));
    } else {
        footer_parts.push(format!("{builtin_count} built-in, {external_count} external"));
    }
    if error_count > 0 {
        footer_parts.push(format!("{error_count} failed"));
    }
    if skipped_count > 0 {
        footer_parts.push(format!("{skipped_count} skipped"));
    }
    let batch_footer = format!("\n[{}]", footer_parts.join(" · "));

    let body_lens: Vec<usize> = streams_list.iter().map(|s| s.combined_len()).collect();
    let raw_len: usize = headers.iter().map(|h| h.len()).sum::<usize>()
        + body_lens.iter().sum::<usize>()
        + footers.iter().map(|f| f.len()).sum::<usize>()
        + jobs.len().saturating_sub(1)
        + batch_footer.len();

    let assemble_with = |hdrs: &[String], cur_bodies: &[String], extra_note: Option<&str>| -> String {
        let mut out = String::new();
        for i in 0..jobs.len() {
            if i > 0 {
                out.push('\n');
            }
            out.push_str(&hdrs[i]);
            let b = &cur_bodies[i];
            if !b.is_empty() {
                out.push_str(b);
                if !b.ends_with('\n') {
                    out.push('\n');
                }
            }
            out.push_str(&footers[i]);
        }
        out.push_str(&batch_footer);
        if let Some(note) = extra_note {
            out.push('\n');
            out.push_str(note);
        }
        out
    };

    if total_budget == 0 || raw_len <= total_budget {
        if any_semantic {
            // Lossy pre-cap reduction: spill the raw lean batch first.
            let spill = save_overflow_file_with_writer(|w| {
                for i in 0..jobs.len() {
                    if i > 0 {
                        w.write_all(b"\n")?;
                    }
                    w.write_all(headers[i].as_bytes())?;
                    streams_list[i].write_combined_to(&mut *w)?;
                    w.write_all(footers[i].as_bytes())?;
                }
                w.write_all(batch_footer.as_bytes())
            });
            let notice = match &spill {
                Ok(p) => format!("[full: {}]", p.display()),
                Err(_) => "[full: unavailable]".to_string(),
            };
            let bodies: Vec<String> = (0..jobs.len())
                .map(|i| {
                    if let Some(k) = dup_of[i] {
                        format!("[same as #{}]", k + 1)
                    } else if let Some(red) = &semantic_reduced[i] {
                        red.clone()
                    } else {
                        streams_list[i].render_combined()
                    }
                })
                .collect();
            let text = assemble_with(&headers, &bodies, Some(&notice));
            if total_budget == 0 || text.len() <= total_budget {
                let sent_bytes = text.len();
                return FormattedOutput {
                    text,
                    raw_bytes: true_raw_len + batch_footer.len(),
                    sent_bytes,
                    spilled: true,
                    pre_reduce_hash: 0,
                    lossy_reduced: true,
                };
            }
            // Notice pushed us over: fall through to the capped path.
        } else {
            let mut text = String::with_capacity(raw_len);
            for i in 0..jobs.len() {
                if i > 0 {
                    text.push('\n');
                }
                text.push_str(&headers[i]);
                if let Some(k) = dup_of[i] {
                    text.push_str(&format!("[same as #{}]\n", k + 1));
                } else {
                    streams_list[i].push_combined_into(&mut text);
                }
                text.push_str(&footers[i]);
            }
            text.push_str(&batch_footer);
            let len = text.len();
            return FormattedOutput {
                text,
                raw_bytes: true_raw_len + batch_footer.len(),
                sent_bytes: len,
                spilled: false,
                pre_reduce_hash: 0,
                lossy_reduced: false,
            };
        }
    }

    // Record the exact 0-based line offset of each job body, then stream the raw output straight
    // into the spill file (no full-batch render copy). `raw_full_bytes` is exact: `body_lens`
    // are the byte lengths `write_combined_to` emits.
    let mut job_line_offsets = Vec::with_capacity(jobs.len());
    let mut cur_lines = 0usize;
    for i in 0..jobs.len() {
        if i > 0 {
            cur_lines += 1;
        }
        cur_lines += headers[i].bytes().filter(|&c| c == b'\n').count();
        job_line_offsets.push(cur_lines);
        cur_lines += streams_list[i].combined_line_count();
        cur_lines += footers[i].bytes().filter(|&c| c == b'\n').count();
    }
    let raw_full_bytes = true_raw_len + batch_footer.len();
    let spill_path = save_overflow_file_with_writer(|w| {
        for i in 0..jobs.len() {
            if i > 0 {
                w.write_all(b"\n")?;
            }
            w.write_all(headers[i].as_bytes())?;
            streams_list[i].write_combined_to(&mut *w)?;
            w.write_all(footers[i].as_bytes())?;
        }
        w.write_all(batch_footer.as_bytes())
    });
    let (spill_path_str, spill_note) = match &spill_path {
        Ok(p) => {
            let s = p.display().to_string();
            (Some(s.clone()), format!("full batch saved to: {s}"))
        }
        Err(e) => (None, format!("failed to save batch: {e}")),
    };
    let footer_hint =
        format!("[capped {total_budget}B/{raw_len}B · {spill_note}]");

    let calc_fixed_overhead = |hdrs: &[String]| -> usize {
        hdrs.iter().map(|h| h.len()).sum::<usize>()
            + footers.iter().map(|f| f.len() + 1).sum::<usize>()
            + jobs.len().saturating_sub(1)
            + batch_footer.len()
            + footer_hint.len()
            + 8
    };

    let mut fixed_overhead = calc_fixed_overhead(&headers);
    if fixed_overhead.saturating_mul(2) > total_budget && jobs.len() >= 8 {
        headers = build_headers(COMPACT_CMD_HEADER_CHARS, &empty_collapse_flags);
        fixed_overhead = calc_fixed_overhead(&headers);
    }

    let body_budget = total_budget.saturating_sub(fixed_overhead);

    let requests: Vec<usize> = jobs
        .iter()
        .map(|j| j.reserve_output_bytes.unwrap_or(0))
        .collect();
    let mut plan = allocate_batch_body_budgets_weighted_impl(
        &body_lens,
        &requests,
        body_budget,
        &exit_failed_flags,
    );
    let has_reservations = plan.reserved.iter().any(|&r| r > 0);
    let hint = match spill_path_str {
        Some(path) => JumpHint::SpillFile {
            path,
            is_batch: true,
        },
        None => JumpHint::None,
    };
    let render_body = |i: usize, share: usize| {
        let s = &streams_list[i];
        let codec = codecs.get(i).unwrap_or(&OutputCodec::Auto);
        if let Some(k) = dup_of[i] {
            let marker = format!("[same as #{}]", k + 1);
            if share >= marker.len() {
                return marker;
            }
            return String::new();
        }
        if body_lens[i] <= share {
            if let Some(red) = &semantic_reduced[i] {
                red.clone()
            } else {
                s.render_combined()
            }
        } else if share == 0 {
            String::new()
        } else if let Some(src) = src_refs[i] {
            render_source_ref(src, &s.render_combined(), share)
        } else if has_reservations
            && exit_failed_flags[i]
            && codec.is_exact()
            && share < MIN_SPLIT_STREAM_BYTES
            && !s.stderr.trim().is_empty()
        {
            // Below the normal split threshold an exact read would show stdout alone.
            // Keep the error first in the budget, even if the stream marker cannot fit.
            let err = s.stderr.trim_end_matches(['\r', '\n']);
            if s.stdout.is_empty() || err.len() + "\n[stderr]\n".len() >= share {
                return fit_head_utf8_fence_safe(err, share);
            }
            BudgetFrame {
                header: "",
                body: &s.stdout,
                footer: &format!("\n[stderr]\n{err}"),
            }
            .render(share, CutMode::Head)
        } else {
            digest_local_output_with_codec(
                s,
                codec,
                exit_failed_flags[i],
                share,
                job_line_offsets[i],
                &hint,
            )
        }
    };

    // A tiny request can replace a larger default preview. Defer these bodies so
    // bytes left unused by line/UTF-8 truncation can top them up without taking
    // another job's grant or rendering a body twice.
    let mut deferred = Vec::new();
    let mut spare = 0;
    let mut capped_bodies = Vec::with_capacity(jobs.len());
    for (i, &share) in plan.alloc.iter().enumerate() {
        if requests[i] > 0
            && requests[i] <= share
            && share < body_lens[i].min(BATCH_MIN_VISIBLE_BYTES)
        {
            deferred.push(i);
            capped_bodies.push(String::new());
        } else {
            let body = render_body(i, share);
            spare += share.saturating_sub(body.len());
            capped_bodies.push(body);
        }
    }
    if !deferred.is_empty() {
        if spare > 0 {
            let caps: Vec<_> = body_lens
                .iter()
                .map(|&len| len.min(BATCH_MIN_VISIBLE_BYTES))
                .collect();
            water_fill_budget(&mut plan.alloc, &caps, deferred.clone(), spare);
        }
        for i in deferred {
            capped_bodies[i] = render_body(i, plan.alloc[i]);
        }
    }

    let assembled = assemble_with(&headers, &capped_bodies, Some(&footer_hint));
    if assembled.len() <= total_budget {
        let sent_bytes = assembled.len();
        return FormattedOutput {
            text: assembled,
            raw_bytes: raw_full_bytes,
            sent_bytes,
            spilled: true,
            pre_reduce_hash: 0,
            lossy_reduced: true,
        };
    }

    // Tight budget fallback 1: if reservations are active, trim only non-reserved headroom first
    // so reserved jobs stay intact before falling back to uniform compaction.
    if has_reservations {
        let mut excess = assembled.len() - total_budget;
        let mut trimmed = capped_bodies.clone();
        let mut trim_order: Vec<usize> = (0..trimmed.len())
            .filter(|&i| trimmed[i].len() > plan.reserved[i])
            .collect();
        trim_order.sort_by(|&a, &b| {
            let ha = trimmed[a].len().saturating_sub(plan.reserved[a]);
            let hb = trimmed[b].len().saturating_sub(plan.reserved[b]);
            hb.cmp(&ha).then_with(|| a.cmp(&b))
        });
        for i in trim_order {
            if excess == 0 {
                break;
            }
            let headroom = trimmed[i].len().saturating_sub(plan.reserved[i]);
            if headroom == 0 {
                continue;
            }
            let cut = headroom.min(excess);
            let target = trimmed[i].len().saturating_sub(cut);
            let before_len = trimmed[i].len();
            trimmed[i] = if target == 0 {
                String::new()
            } else {
                truncate_head_tail_strict(&trimmed[i], target, "")
            };
            excess = excess.saturating_sub(before_len.saturating_sub(trimmed[i].len()));
        }
        let retry_reserved = assemble_with(&headers, &trimmed, Some(&footer_hint));
        if retry_reserved.len() <= total_budget {
            let sent_bytes = retry_reserved.len();
            return FormattedOutput {
                text: retry_reserved,
                raw_bytes: raw_full_bytes,
                sent_bytes,
                spilled: true,
                pre_reduce_hash: 0,
                lossy_reduced: true,
            };
        }
    }

    // Tight budget fallback 2: preserve reserved and short verbatim jobs, shrink oversized bodies
    let compacted_bodies: Vec<String> = capped_bodies
        .iter()
        .enumerate()
        .map(|(i, b)| {
            if (plan.reserved[i] > 0 && b.len() <= plan.reserved[i])
                || (body_lens[i] <= plan.alloc[i] && b.len() <= BATCH_MIN_VISIBLE_BYTES)
            {
                b.clone()
            } else if exit_failed_flags[i] && b.len() > 512 {
                truncate_head_tail_strict(b, 512, "")
            } else if b.len() > 128 {
                truncate_head_tail_strict(b, 128, "")
            } else {
                b.clone()
            }
        })
        .collect();
    let retry = assemble_with(&headers, &compacted_bodies, Some(&footer_hint));
    if retry.len() <= total_budget {
        let sent_bytes = retry.len();
        return FormattedOutput {
            text: retry,
            raw_bytes: raw_full_bytes,
            sent_bytes,
            spilled: true,
            pre_reduce_hash: 0,
            lossy_reduced: true,
        };
    }
    let text = truncate_head_tail_strict(&assembled, total_budget, &spill_note);
    let sent_bytes = text.len();
    FormattedOutput {
        text,
        raw_bytes: raw_full_bytes,
        sent_bytes,
        spilled: true,
        pre_reduce_hash: 0,
        lossy_reduced: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_run(stdout: &str) -> RunOutput {
        RunOutput {
            stdout: stdout.to_string(),
            raw_stdout_bytes: None,
            stderr: String::new(),
            exit_code: 0,
            elapsed_ms: 5,
            elapsed_us: 5000,
            used_builtin: true,
            used_external: false,
            reaped_helpers: 0,
            timed_out: false,
            web_tag: None,
            hint: None,
            source_ref: None,
            web_raw_bytes: 0,
            web_hits: 0,
            web_cached_hits: 0,
        }
    }

    #[test]
    fn strip_ansi_removes_colors_and_osc() {
        let raw = "\x1b[31merror\x1b[0m: plain \x1b]0;title\x07text\n";
        assert_eq!(strip_ansi(raw), "error: plain text\n");
    }

    #[test]
    fn zero_copy_stream_body_matches_rendered_bytes_and_streams_spill() {
        // Plain text borrows; ANSI text is stripped into an owned copy.
        assert!(matches!(strip_ansi_cow("plain text"), Cow::Borrowed("plain text")));
        assert!(matches!(strip_ansi_cow("\x1b[31mred\x1b[0m"), Cow::Owned(ref s) if s == "red"));
        assert_eq!(cap_mcp_output("\x1b[1mbold\x1b[0m".to_string(), 0), "bold");

        let mut out = mk_run("line one\nno trailing newline");
        out.stderr = "\x1b[33mwarn\x1b[0m".to_string();
        let streams = StreamBody::from_run_for_codec(&out, false, &OutputCodec::Auto);
        assert!(matches!(streams.stdout, Cow::Borrowed(_)), "plain stdout must borrow");
        assert!(matches!(streams.stderr, Cow::Owned(_)), "ANSI stderr must be stripped");

        let rendered = streams.render_combined();
        assert_eq!(rendered, "line one\nno trailing newline\n[stderr]\nwarn\n");
        assert_eq!(rendered.len(), streams.combined_len());
        let mut written = Vec::new();
        let lines = streams.write_combined_to(&mut written).unwrap();
        assert_eq!(written, rendered.as_bytes());
        assert_eq!(lines, rendered.matches('\n').count());
        assert_eq!(streams.combined_line_count(), lines);
        let mut pushed = String::new();
        assert_eq!(streams.push_combined_into(&mut pushed), lines);
        assert_eq!(pushed, rendered);

        let path = save_overflow_file_with_writer(|w| {
            streams.write_combined_to(w)?;
            Ok(())
        })
        .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), rendered);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn single_stream_buildlog_preserve_warnings_keeps_warnings_inline() {
        let codec = OutputCodec::BuildLog {
            preserve_warnings: true,
        };
        let mut stderr = String::from("error[E0308]: mismatched types\n  --> src/lib.rs:1:1\n");
        for i in 0..120 {
            if i == 17 {
                stderr.push_str("warning: SENTINEL_WARN_17 unused variable\n");
            } else {
                stderr.push_str(&format!("warning: unused variable `v{i}` padding text\n"));
            }
            stderr.push_str(&format!("  --> src/lib.rs:{}:5\n", i + 2));
        }
        assert!(stderr.len() > 3000, "stderr {} bytes", stderr.len());
        let mut out = mk_run("");
        out.stderr = stderr;
        let streams = StreamBody::from_run_for_codec(&out, false, &codec);
        assert!(!streams.has_both_streams());
        let rendered =
            digest_local_output_with_codec(&streams, &codec, false, 3000, 0, &JumpHint::None);
        assert!(
            rendered.contains("SENTINEL_WARN_17"),
            "preserved warning dropped:\n{rendered}"
        );
        assert!(
            !rendered.contains("warning(s) folded"),
            "warnings folded despite preserve_warnings:\n{rendered}"
        );
    }

    #[test]
    fn fold_compact_collapses_chatter_but_keeps_errors() {
        let mut lines = Vec::new();
        for i in 0..10 {
            lines.push(format!("   Compiling crate_{i} v0.1.0"));
        }
        lines.push("error[E0308]: mismatched types".to_string());
        for _ in 0..8 {
            lines.push("test mod::ok_test ... ok".to_string());
        }
        let folded = fold_compact(&lines.join("\n"));
        assert!(folded.contains("folded 10 build/compile"));
        assert!(folded.contains("error[E0308]: mismatched types"));
        assert!(folded.contains("folded 8 passing test lines"));
    }

    #[test]
    fn fold_compact_pytest_passes_but_keeps_all_failures() {
        let mut lines = Vec::new();
        for i in 0..400 {
            lines.push(format!("PASSED tests/test_mod{}.py::test_case_{i}", i % 40));
        }
        lines.push("FAILED tests/test_mod0.py::test_case_0 - AssertionError: expected 200, got 500".to_string());
        for i in 400..800 {
            lines.push(format!("tests/test_mod{}.py::test_case_{i} PASSED [ 50%]", i % 40));
        }
        let folded = fold_compact(&lines.join("\n"));
        assert_eq!(
            folded.matches("folded 400 passing test lines").count(),
            2,
            "{folded}"
        );
        assert!(folded.contains("FAILED tests/test_mod0.py::test_case_0"), "{folded}");
        assert!(folded.len() < 800, "pytest log should fold to a few lines, got {}", folded.len());
    }

    #[test]
    fn budgeted_batch_preserves_short_jobs_and_caps_total() {
        let jobs = vec![
            BatchJob { id: None, cmd: "short_one".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec![], reserve_output_bytes: None },
            BatchJob { id: None, cmd: "huge_one".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec![], reserve_output_bytes: None },
            BatchJob { id: None, cmd: "short_two".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec![], reserve_output_bytes: None },
        ];
        let huge = (0..1000).map(|i| format!("HUGE_LINE_{i:04}_ABCDEFGHIJKLMNOPQRSTUVWXYZ\n")).collect::<String>();
        let batch = BatchOutput {
            results: vec![
                Ok(mk_run("EXACT_SHORT_1\n")),
                Ok(mk_run(&huge)),
                Ok(mk_run("EXACT_SHORT_2\n")),
            ],
            total_elapsed_ms: 12,
        };

        let out = format_budgeted_batch(&batch, &jobs, 4096, false);
        assert!(out.len() <= 4096, "got {}", out.len());
        assert!(out.contains("EXACT_SHORT_1"));
        assert!(out.contains("EXACT_SHORT_2"));
        assert!(out.contains("full batch saved to:"));

        // Clean up spill file
        if let Some(start) = out.find("full batch saved to: ") {
            let rest = &out[start + "full batch saved to: ".len()..];
            let end = rest.find(']').unwrap_or(rest.len());
            let _ = std::fs::remove_file(rest[..end].trim());
        }
    }

    #[test]
    fn strict_caps_never_exceed_budget() {
        let big = "αβγδεζηθικλμνξοπρστυφχψω\n".repeat(400);
        let run = mk_run(&big);
        let cleanup_spill = |s: &str| {
            if let Some(start) = s.find("full output saved to: ") {
                let rest = &s[start + "full output saved to: ".len()..];
                if let Some(end) = rest.find(" — ") {
                    let _ = std::fs::remove_file(rest[..end].trim());
                }
            }
        };
        for cap in [200usize, 512, 1024, 4096] {
            let formatted = format_capped_run(&run, cap, false);
            cleanup_spill(&formatted);
            assert!(formatted.len() <= cap, "run cap {cap} exceeded: {}", formatted.len());
            let capped_only = cap_mcp_output(big.clone(), cap);
            cleanup_spill(&capped_only);
            assert!(capped_only.len() <= cap, "mcp cap {cap} exceeded: {}", capped_only.len());
        }
    }

    #[test]
    fn format_capped_run_with_source_ref_avoids_duplicate_spill_file() {
        let mut big_md = String::from("# Web Guide\n\n");
        for i in 0..80 {
            big_md.push_str(&format!(
                "## Topic {i}\nDetailed explanation of subsystem {i} with concrete examples and APIs.\n\n"
            ));
        }
        assert!(big_md.len() > 5_000);
        let mut run = mk_run(&big_md);
        run.source_ref = Some(SourceRef {
            url: "https://docs.example.test/guide".into(),
            cache_path: None,
            kind: "md".into(),
            query: None,
            keep_links: false,
            filtered: false,
        });
        let formatted = format_capped_run(&run, 2_200, false);
        assert!(formatted.len() <= 2_200, "got {}B", formatted.len());
        assert!(formatted.contains("https://docs.example.test/guide"));
        assert!(!formatted.contains("full output saved to:"));
    }

    #[test]
    fn under_cap_fetch_keeps_readme_example_and_query_signature() {
        let mut readme = String::from(
            "# Serde\n\nbadges\n\n## Serde in action\n\n```rust\nstruct Point { x: i32, y: i32 }\nfn main() { let _ = Point { x: 1, y: 2 }; }\n```\n\n",
        );
        for i in 0..70 {
            readme.push_str(&format!("more prose line {i} about serialize and deserialize.\n"));
        }
        assert!(
            readme.len() > 3_000 && readme.len() < 8_000,
            "{}",
            readme.len()
        );
        let mut run = mk_run(&readme);
        run.source_ref = Some(SourceRef {
            url: "https://raw.githubusercontent.com/serde-rs/serde/master/README.md".into(),
            cache_path: None,
            kind: "md".into(),
            query: None,
            keep_links: false,
            filtered: false,
        });
        let kept = format_capped_run_measured(&run, 8_800, true);
        assert!(kept.text.contains("struct Point"), "{}", kept.text);
        assert!(kept.text.contains("fn main()"), "{}", kept.text);
        assert!(!kept.text.contains("--- map"), "{}", kept.text);
        assert!(!kept.lossy_reduced);

        let mut query_body = String::from("# String\n\n");
        for i in 0..90 {
            query_body.push_str(&format!("context line {i} about utf-8 validity.\n"));
        }
        query_body.push_str(
            "END_MARKER pub fn from_utf8(vec: Vec<u8>) -> Result<String, FromUtf8Error>\n",
        );
        assert!(
            query_body.len() > 3_000 && query_body.len() < 8_000,
            "{}",
            query_body.len()
        );
        let mut query = mk_run(&query_body);
        query.source_ref = Some(SourceRef {
            url: "https://doc.rust-lang.org/std/string/struct.String.html".into(),
            cache_path: None,
            kind: "md".into(),
            query: Some("from_utf8".into()),
            keep_links: false,
            filtered: false,
        });
        let q = format_capped_run_measured(&query, 8_800, true);
        assert!(
            q.text.contains("pub fn from_utf8(vec: Vec<u8>) -> Result<String, FromUtf8Error>"),
            "{}",
            q.text
        );
        assert!(
            q.text.contains(query_body.trim()),
            "under-cap query was re-cut"
        );
        assert!(!q.lossy_reduced);

        let mut huge = String::from("# Big\n\n");
        for i in 0..80 {
            huge.push_str(&format!(
                "## Topic {i}\nDetailed explanation of subsystem {i} with concrete examples and APIs.\n\n"
            ));
        }
        assert!(huge.len() > 5_000, "{}", huge.len());
        let mut over = mk_run(&huge);
        over.source_ref = Some(SourceRef {
            url: "https://docs.example.test/huge".into(),
            cache_path: None,
            kind: "md".into(),
            query: None,
            keep_links: false,
            filtered: false,
        });
        let digested = format_capped_run(&over, 2_200, true);
        assert!(digested.len() <= 2_200, "{}", digested.len());
        assert!(
            digested.contains("[map ") || digested.contains("--- map"),
            "{digested}"
        );
    }

    #[test]
    fn mixed_17_job_batch_at_8800_keeps_short_verbatim_compacts_urls_and_maps_spill_lines() {
        let mut jobs = Vec::new();
        let mut results = Vec::new();

        // 12 short jobs
        for i in 0..12 {
            let cmd = format!("echo short_{i:02}");
            let body = format!("SHORT_OK_{i:02}\n");
            jobs.push(BatchJob {
                id: Some(format!("s{i:02}")),
                cmd,
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: None,
            });
            results.push(Ok(mk_run(&body)));
        }

        // Job 13 (idx 12): huge local build log
        let mut build_log = String::new();
        for i in 0..90 {
            build_log.push_str(&format!("   Compiling crate_{i:02} v0.1.0\n"));
        }
        build_log.push_str("error[E0308]: mismatched types in core/src/lib.rs:42\n");
        jobs.push(BatchJob {
            id: Some("bld".into()),
            cmd: "cargo build".into(),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
            reserve_output_bytes: None,
        });
        results.push(Ok(mk_run(&build_log)));

        // Job 14 (idx 13): huge local Markdown doc
        let mut local_md = String::from("# Local Spec\n\nIntro summary line.\n\n");
        for i in 0..36 {
            local_md.push_str(&format!("## Section {i:02}\nBody paragraph {i} describing config options and benchmarks in detail.\nLine extra A{i}.\nLine extra B{i}.\n\n"));
        }
        jobs.push(BatchJob {
            id: Some("md".into()),
            cmd: "render-spec spec.md".into(),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
            reserve_output_bytes: None,
        });
        results.push(Ok(mk_run(&local_md)));

        // Job 15 (idx 14): huge local Rust source
        let mut local_rs = String::from("pub mod core_engine {\n");
        for i in 0..140 {
            local_rs.push_str(&format!(
                "    pub fn handler_{i:03}(x: usize) -> usize {{\n        x + {i}\n    }}\n"
            ));
        }
        local_rs.push_str("}\n");
        jobs.push(BatchJob {
            id: Some("rs".into()),
            cmd: "cat src/engine.rs".into(),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
            reserve_output_bytes: None,
        });
        results.push(Ok(mk_run(&local_rs)));

        // Job 16 (idx 15): huge web doc (non-query) with 140+ char URL
        let long_url_a = format!(
            "https://docs.very-long-domain.example.test/api/v2/reference/{}",
            "segment_alpha_".repeat(8)
        );
        assert!(long_url_a.len() > 140);
        let mut web_a = String::from("# Remote API Reference\n\n");
        for i in 0..32 {
            web_a.push_str(&format!("## Endpoint {i}\nReturns JSON payload {i} for orchestration.\n\n"));
        }
        let mut run_web_a = mk_run(&web_a);
        run_web_a.source_ref = Some(SourceRef {
            url: long_url_a.clone(),
            cache_path: None,
            kind: "md".into(),
            query: None,
            keep_links: false,
            filtered: false,
        });
        jobs.push(BatchJob {
            id: Some("wa".into()),
            cmd: format!("fetch {long_url_a}"),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
            reserve_output_bytes: None,
        });
        results.push(Ok(run_web_a));

        // Job 17 (idx 16): huge web doc with query + cached .txt file (rendered once at exact batch share)
        let long_url_b = format!(
            "https://wiki.very-long-domain.example.test/articles/system/{}",
            "watcher_notes_".repeat(8)
        );
        assert!(long_url_b.len() > 140);
        let full_cached_b = "# System Notes\n\nFiller intro.\n\n## File Watcher\nUses ReadDirectoryChangesW overlapped IO and queue_events cleanly.\n\n## Footer\nEnd notes.\n".to_string()
            + &"More unrelated filler text paragraph here.\n\n".repeat(60);
        let tmp_txt = std::env::temp_dir().join(format!("fastsh-batch-query-{}.txt", std::process::id()));
        std::fs::write(&tmp_txt, &full_cached_b).unwrap();
        let mut run_web_b = mk_run(&"x".repeat(4000));
        run_web_b.source_ref = Some(SourceRef {
            url: long_url_b.clone(),
            cache_path: Some(tmp_txt.clone()),
            kind: "md".into(),
            query: Some("ReadDirectoryChangesW watcher".into()),
            keep_links: false,
            filtered: false,
        });
        jobs.push(BatchJob {
            id: Some("wb".into()),
            cmd: format!("fetch {long_url_b} --query watcher"),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
            reserve_output_bytes: None,
        });
        results.push(Ok(run_web_b));

        let batch = BatchOutput {
            results,
            total_elapsed_ms: 42,
        };
        let rendered = format_budgeted_batch(&batch, &jobs, DEFAULT_BATCH_MAX_OUTPUT_BYTES, false);
        assert!(
            rendered.len() <= DEFAULT_BATCH_MAX_OUTPUT_BYTES,
            "exceeded 8800B: got {}B",
            rendered.len()
        );
        for i in 0..12 {
            assert!(
                rendered.contains(&format!("SHORT_OK_{i:02}")),
                "short job {i} was lost!"
            );
        }
        assert!(rendered.contains("error[E0308]"));
        // Web digest cards must stay compact and NOT repeat long URLs inside the body
        assert!(!rendered.contains(&long_url_a));
        assert!(!rendered.contains(&long_url_b));
        assert!(rendered.contains("ReadDirectoryChangesW"));

        // Verify spill file L<s-e> offsets match exact lines in saved batch spill file
        let marker = "full batch saved to: ";
        let s_pos = rendered.find(marker).expect("missing batch spill marker") + marker.len();
        let e_pos = rendered[s_pos..].find(']').unwrap() + s_pos;
        let spill_path = PathBuf::from(rendered[s_pos..e_pos].trim());
        let spill_text = std::fs::read_to_string(&spill_path).unwrap();
        let spill_lines: Vec<&str> = spill_text.lines().collect();

        // Extract job [14 · md] section from rendered output and verify every L<s-e> marker!
        let j14_start = rendered.find("=== [14").unwrap();
        let j15_start = rendered.find("=== [15").unwrap();
        let j14_slice = &rendered[j14_start..j15_start];
        let mut checked = 0usize;
        for line in j14_slice.lines() {
            if let Some(rest) = line.strip_prefix('L') {
                if let Some((range, heading)) = rest.split_once(' ') {
                    if let Some((s_str, _)) = range.split_once('-') {
                        if let Ok(line_no) = s_str.parse::<usize>() {
                            let hd = heading.split(" — ").next().unwrap_or(heading).trim();
                            let hd_clean = hd.split(" [").next().unwrap_or(hd).trim();
                            if hd_clean.starts_with('#') {
                                assert_eq!(
                                    spill_lines[line_no - 1].trim(),
                                    hd_clean,
                                    "spill L{line_no} mismatch for {hd_clean}"
                                );
                                checked += 1;
                            }
                        }
                    }
                }
            }
        }
        assert!(checked >= 1, "expected at least 1 L<s-e> heading check in j14:\n{j14_slice}");

        let _ = std::fs::remove_file(&spill_path);
        let _ = std::fs::remove_file(&tmp_txt);
    }

    #[test]
    fn strip_ansi_preserves_utf8_and_strips_iso2022_and_zero_share_batch_caps() {
        assert_eq!(strip_ansi("\x1b(Bhello\x1bé world\x1b[31m!"), "helloé world!");

        let long = "line\n".repeat(400);
        let jobs: Vec<BatchJob> = (0..10)
            .map(|i| BatchJob {
                id: Some(format!("j{i}")),
                cmd: format!("echo {i}"),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: None,
            })
            .collect();
        let batch = BatchOutput {
            results: (0..10).map(|_| Ok(mk_run(&long))).collect(),
            total_elapsed_ms: 10,
        };
        // Very tight budget where remaining share can hit 0: must never emit full untruncated bodies.
        let rendered = format_budgeted_batch(&batch, &jobs, 160, false);
        assert!(rendered.len() <= 160, "rendered len {}", rendered.len());
        if let Some(start) = rendered.find("full batch saved to: ") {
            let rest = &rendered[start + "full batch saved to: ".len()..];
            let end = rest.find(']').unwrap_or(rest.len());
            let _ = std::fs::remove_file(rest[..end].trim());
        }
    }

    #[test]
    fn stderr_error_survives_huge_stdout_and_passing_error_names_fold() {
        // 1. Huge stdout + failing stderr capped at 2000B preserves stderr FatalError
        let big_stdout = (0..600)
            .map(|i| format!("stdout progress record number {i:04} padding payload text\n"))
            .collect::<String>();
        assert!(big_stdout.len() > 25_000);
        let mut run = mk_run(&big_stdout);
        run.stderr = "FatalError: disk full at writer.rs:99\n".to_string();
        run.exit_code = 1;

        let formatted = format_capped_run(&run, 2000, false);
        assert!(formatted.len() <= 2000, "got {}B", formatted.len());
        assert!(
            formatted.contains("FatalError: disk full at writer.rs:99"),
            "stderr error was dropped:\n{formatted}"
        );
        if let Some(start) = formatted.find("full output saved to: ") {
            let rest = &formatted[start + "full output saved to: ".len()..];
            if let Some(end) = rest.find(" — ") {
                let _ = std::fs::remove_file(rest[..end].trim());
            }
        }

        // 2. Compiling thiserror & passing tests with `_errors` in name fold cleanly
        let mut lines = vec!["   Compiling thiserror v2.0.0".to_string()];
        for i in 0..9 {
            lines.push(format!("   Compiling crate_{i} v0.1.0"));
        }
        lines.push("test output::tests::keeps_errors ... ok".to_string());
        for i in 0..9 {
            lines.push(format!("test output::tests::ok_{i} ... ok"));
        }
        let folded = fold_compact(&lines.join("\n"));
        assert!(folded.contains("folded 10 build/compile progress lines"), "{folded}");
        assert!(folded.contains("folded 10 passing test lines"), "{folded}");

        // 3. SignalLevel unit checks
        assert_eq!(classify_signal_line("test result: ok. 10 passed; 0 failed"), SignalLevel::None);
        assert_eq!(
            classify_signal_line("test result: FAILED. 9 passed; 1 failed"),
            SignalLevel::Error
        );
        assert_eq!(classify_signal_line("10 failed"), SignalLevel::Error);
        assert_eq!(
            classify_signal_line("warning: unused variable: error_count"),
            SignalLevel::Warning
        );
        assert_eq!(classify_signal_line("Errors: 0"), SignalLevel::None);

        // 4. Multi-job batch forcing Zoom 2 (<1200B) share preserves failing job's error[E0599]
        let mut batch_jobs = Vec::new();
        let mut batch_results = Vec::new();
        for i in 0..7 {
            batch_jobs.push(BatchJob {
                id: Some(format!("j{i}")),
                cmd: format!("echo big_{i}"),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: None,
            });
            let big = (0..120)
                .map(|k| format!("job {i} regular output line {k:03} filler content\n"))
                .collect::<String>();
            batch_results.push(Ok(mk_run(&big)));
        }
        let mut fail_log = String::new();
        for i in 0..30 {
            fail_log.push_str(&format!("warning: field `f{i}` is never read\n"));
        }
        fail_log.push_str("error[E0599]: no method named `bogus` found\n");
        let mut fail_run = mk_run(&fail_log);
        fail_run.exit_code = 1;
        batch_jobs.push(BatchJob {
            id: Some("fail".into()),
            cmd: "cargo check".into(),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
            reserve_output_bytes: None,
        });
        batch_results.push(Ok(fail_run));

        let batch = BatchOutput {
            results: batch_results,
            total_elapsed_ms: 25,
        };
        let rendered = format_budgeted_batch(&batch, &batch_jobs, DEFAULT_BATCH_MAX_OUTPUT_BYTES, false);
        assert!(
            rendered.len() <= DEFAULT_BATCH_MAX_OUTPUT_BYTES,
            "exceeded 8800B: {}B",
            rendered.len()
        );
        assert!(rendered.contains("error[E0599]"), "batch dropped error[E0599]:\n{rendered}");
        if let Some(start) = rendered.find("full batch saved to: ") {
            let rest = &rendered[start + "full batch saved to: ".len()..];
            let end = rest.find(']').unwrap_or(rest.len());
            let _ = std::fs::remove_file(rest[..end].trim());
        }
    }

    #[test]
    fn go_test_jest_vitest_and_word_boundary_signals() {
        // go test failures
        assert_eq!(classify_signal_line("--- FAIL: TestAdd (0.01s)"), SignalLevel::Error);
        assert_eq!(classify_signal_line("FAIL\texample.com/pkg\t0.123s"), SignalLevel::Error);
        assert_eq!(classify_signal_line("FAIL"), SignalLevel::Error);
        assert!(is_structured_error_line("--- FAIL: TestAdd (0.01s)"));
        assert!(is_structured_error_line("FAIL\texample.com/pkg\t0.123s"));

        // Jest & Vitest failures
        assert_eq!(classify_signal_line("FAIL  src/auth.test.ts"), SignalLevel::Error);
        assert_eq!(classify_signal_line("● AuthService › rejects expired token"), SignalLevel::Error);
        assert_eq!(classify_signal_line("× adds numbers 2ms"), SignalLevel::Error);
        assert_eq!(classify_signal_line("✕ handles null input"), SignalLevel::Error);
        assert!(is_structured_error_line("● AuthService › rejects expired token"));
        assert!(is_structured_error_line("× adds numbers 2ms"));

        // Word-boundary false positives eliminated
        assert_eq!(classify_signal_line("INFO loaded thiserror v2.0.0"), SignalLevel::None);
        assert_eq!(classify_signal_line("DEBUG strerror(0) ok"), SignalLevel::None);
        assert_eq!(classify_signal_line("INFO error_count initialized"), SignalLevel::None);
        assert_eq!(classify_signal_line("INFO nonfatal check passed"), SignalLevel::None);
        assert_eq!(classify_signal_line("INFO hispanic locale loaded"), SignalLevel::None);

        // Real error tokens still caught
        assert_eq!(classify_signal_line("TypeError: undefined is not a function"), SignalLevel::Error);
        assert_eq!(classify_signal_line("2 errors generated."), SignalLevel::Error);
        assert_eq!(classify_signal_line("thread 'main' panicked at src/main.rs:10"), SignalLevel::Error);
    }

    #[test]
    fn short_stdout_huge_stderr_preserves_spill_path() {
        let mut run = mk_run("ok\n");
        let mut big_err = String::new();
        for i in 0..450 {
            big_err.push_str(&format!("worker stderr line {i:04}: processing step\n"));
        }
        big_err.push_str("FatalError: connection reset at stream.rs:55\n");
        run.stderr = big_err;
        run.exit_code = 1;

        let formatted = format_capped_run(&run, 1800, false);
        assert!(formatted.len() <= 1800, "exceeded 1800B: {}", formatted.len());
        assert!(
            formatted.contains("full output saved to:"),
            "spill path dropped on short stdout + huge stderr:\n{formatted}"
        );
        assert!(
            formatted.contains("FatalError: connection reset"),
            "stderr error dropped:\n{formatted}"
        );

        if let Some(start) = formatted.find("full output saved to: ") {
            let rest = &formatted[start + "full output saved to: ".len()..];
            let end = rest.find([' ', ']', '\n']).unwrap_or(rest.len());
            let _ = std::fs::remove_file(rest[..end].trim());
        }
    }

    #[test]
    fn save_overflow_file_uses_pid_and_lazy_gc() {
        let p = save_overflow_file("overflow payload").unwrap();
        let fname = p.file_name().unwrap().to_str().unwrap();
        let pid_prefix = format!("fastsh-out-{}-", std::process::id());
        assert!(fname.starts_with(&pid_prefix), "missing PID in spill filename: {fname}");
        let _ = std::fs::remove_file(&p);

        // Lazy GC retention test on an isolated directory
        let gc_dir = std::env::temp_dir().join(format!("fastsh_gc_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&gc_dir);
        std::fs::create_dir_all(&gc_dir).unwrap();
        for i in 0..5 {
            std::fs::write(gc_dir.join(format!("fastsh-out-1-1-{i}.txt")), b"old").unwrap();
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
        // Cap max_files to 2 so oldest 3 are evicted while newest 2 stay
        gc_overflow_files_in_dir(&gc_dir, 3600, 2);
        let remaining: Vec<_> = std::fs::read_dir(&gc_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(remaining.len(), 2, "expected 2 files kept after GC, got {}", remaining.len());
        let _ = std::fs::remove_dir_all(&gc_dir);
    }

    #[test]
    fn truncate_head_tail_strict_closes_open_fences() {
        let mut md = String::from("# Code Sample\n\n```rust\n");
        for i in 0..80 {
            md.push_str(&format!("let var_{i:02} = {i};\n"));
        }
        md.push_str("```\n\nTrailing summary line.\n");

        for cap in [260usize, 420] {
            let capped = truncate_head_tail_strict(&md, cap, "saved to x.txt");
            assert!(capped.len() <= cap, "exceeded {cap}: {}", capped.len());
            let fence_count = capped.lines().filter(|l| l.trim() == "```" || l.trim().starts_with("```rust")).count();
            assert_eq!(fence_count % 2, 0, "unbalanced fences in {cap}B output:\n{capped}");
        }
    }

    #[test]
    fn budget_frame_and_fit_utf8_fence_safe_invariants() {
        assert_eq!(fit_utf8_fence_safe("hello", 0, CutMode::Head), "");
        assert_eq!(fit_utf8_fence_safe("hello", 0, CutMode::HeadTail), "");

        let fenced = "intro\n```rust\nlet x = \"🦀αβγ\";\nlet y = 2;\n```\n";
        for mode in [CutMode::Head, CutMode::HeadTail] {
            for cap in [4usize, 6, 10, 18, 30, 48] {
                let out = fit_utf8_fence_safe(fenced, cap, mode);
                assert!(out.len() <= cap, "mode {mode:?} cap {cap} exceeded: {}", out.len());
                let opens = out
                    .lines()
                    .filter(|l| l.trim_start().starts_with("```"))
                    .count();
                assert_eq!(opens % 2, 0, "unbalanced fence in {mode:?} {cap}B:\n{out}");
            }
        }

        let tilde_fenced = "header\n~~~~python\nprint('🦀')\nprint('ok')\n";
        for cap in [5usize, 12, 24, 64] {
            let out = fit_utf8_fence_safe(tilde_fenced, cap, CutMode::Head);
            assert!(out.len() <= cap, "tilde cap {cap} exceeded: {}", out.len());
            let opens = out
                .lines()
                .filter(|l| l.trim_start().starts_with("~~~~"))
                .count();
            assert_eq!(opens % 2, 0, "unbalanced tilde fence at {cap}B:\n{out}");
        }

        // BudgetFrame reserves header + footer before budgeting body
        let body = "```rust\n".to_string() + &"let v = 123;\n".repeat(40) + "```";
        let frame = BudgetFrame {
            header: "=== HDR ===\n",
            body: &body,
            footer: "\n[full output saved to: spill.txt]\n[5ms · built-in]",
        };
        let rendered = frame.render(140, CutMode::Head);
        assert!(rendered.len() <= 140, "frame exceeded 140B: {}", rendered.len());
        assert!(rendered.starts_with("=== HDR ==="), "header dropped:\n{rendered}");
        assert!(
            rendered.contains("[full output saved to: spill.txt]\n[5ms · built-in]"),
            "footer dropped:\n{rendered}"
        );
        let fence_cnt = rendered
            .lines()
            .filter(|l| l.trim_start().starts_with("```"))
            .count();
        assert_eq!(fence_cnt % 2, 0, "unbalanced fence in frame:\n{rendered}");

        assert_eq!(truncate_cmd_header("echo   αβγδεζηθ", 8), "echo αβ…");
    }

    #[test]
    fn stream_body_preserves_literal_stderr_marker_in_stdout() {
        let mut stdout = String::new();
        for i in 0..120 {
            stdout.push_str(&format!("stdout line {i:03} padding content\n"));
        }
        stdout.push_str("\n[stderr]\nFAKE_EMBEDDED_STDERR_MARKER\n");
        for i in 120..200 {
            stdout.push_str(&format!("stdout trailing line {i:03} padding\n"));
        }
        let mut run = mk_run(&stdout);
        run.stderr = "FatalError: real stderr failure at io.rs:77\n".to_string();
        run.exit_code = 1;

        let formatted = format_capped_run(&run, 1_200, false);
        assert!(formatted.len() <= 1_200, "got {}B", formatted.len());
        assert!(
            formatted.contains("FatalError: real stderr failure at io.rs:77"),
            "real stderr lost due to embedded marker:\n{formatted}"
        );
        if let Some(start) = formatted.find("full output saved to: ") {
            let rest = &formatted[start + "full output saved to: ".len()..];
            if let Some(end) = rest.find([' ', '\n', '—']) {
                let _ = std::fs::remove_file(rest[..end].trim());
            }
        }
    }

    #[test]
    fn render_source_ref_respects_filtered_and_raw_semantics() {
        let pid = std::process::id();
        let cache_file = std::env::temp_dir().join(format!("fastsh-render-src-{pid}.txt"));
        let full_doc = "# Full Document\n\n## Alpha Section\nContains alpha_secret_token here.\n\n## Beta Section\nContains beta_only_token with [DocLink](https://docs.example.test/sub).\n";
        std::fs::write(&cache_file, full_doc).unwrap();

        // 1. filtered: true must NOT replace filtered body with unfiltered cache
        let filtered_src = SourceRef {
            url: "https://docs.example.test/page".into(),
            cache_path: Some(cache_file.clone()),
            kind: "md".into(),
            query: Some("alpha_secret_token".into()),
            keep_links: false,
            filtered: true,
        };
        let filtered_body = "## Beta Section\nContains beta_only_token.\n";
        let out_filtered = render_source_ref(&filtered_src, filtered_body, 600);
        assert!(
            out_filtered.contains("beta_only_token"),
            "filtered body was lost:\n{out_filtered}"
        );
        assert!(
            !out_filtered.contains("alpha_secret_token"),
            "unfiltered cache leaked past filtered=true:\n{out_filtered}"
        );

        // 2. filtered: false uses cached full body for query re-ranking
        let unfiltered_src = SourceRef {
            filtered: false,
            ..filtered_src
        };
        let out_unfiltered = render_source_ref(&unfiltered_src, "placeholder", 600);
        assert!(
            out_unfiltered.contains("alpha_secret_token"),
            "expected cached query match:\n{out_unfiltered}"
        );

        // 3. kind: "raw" preserves raw markdown links (does not strip same-origin links)
        let raw_src = SourceRef {
            url: "https://docs.example.test/page".into(),
            cache_path: Some(cache_file.clone()),
            kind: "raw".into(),
            query: Some("beta_only_token".into()),
            keep_links: false,
            filtered: false,
        };
        let out_raw = render_source_ref(&raw_src, "placeholder", 600);
        assert!(
            out_raw.contains("https://docs.example.test/sub"),
            "raw mode stripped link:\n{out_raw}"
        );

        let _ = std::fs::remove_file(&cache_file);
    }

    #[test]
    fn strip_ansi_bounds_unterminated_string_and_csi_sequences_without_corrupting_utf8() {
        // 1. Unterminated OSC/DCS/APC/PM/SOS (>4 KiB single line with multibyte UTF-8):
        //    drops only the 2-byte introducer so the UTF-8 payload survives intact.
        let utf8_body = "🦀αβγ-payload-".repeat(320);
        assert!(utf8_body.len() > MAX_ANSI_STRING_SEQ_BYTES);
        for intro in ["\x1b]", "\x1bP", "\x1b_", "\x1b^", "\x1bX"] {
            let raw = format!("pre{intro}{utf8_body}");
            let cleaned = strip_ansi(&raw);
            assert_eq!(cleaned, format!("pre{utf8_body}"), "intro={intro:?}");
            // Truncated short sequence at EOF within 4 KiB is stripped cleanly.
            assert_eq!(strip_ansi(&format!("pre{intro}short-eof")), "pre");
        }

        // 2. Runaway CSI (>256 B) and runaway intermediate escape (>256 B):
        //    drops only the 2-byte introducer; short truncated CSI at EOF is dropped.
        let runaway_csi_body = format!("{}🦀tail", "1;".repeat(160));
        assert!(runaway_csi_body.len() > MAX_CSI_SEQ_BYTES);
        assert_eq!(
            strip_ansi(&format!("A\x1b[{runaway_csi_body}")),
            format!("A{runaway_csi_body}")
        );
        assert_eq!(strip_ansi("A\x1b[31;1"), "A");

        let runaway_inter_body = format!("{}🦀end", " ".repeat(MAX_CSI_SEQ_BYTES + 24));
        assert_eq!(
            strip_ansi(&format!("B\x1b({runaway_inter_body}")),
            format!("B{runaway_inter_body}")
        );
        assert_eq!(strip_ansi("B\x1b((("), "B");

        // 3. Valid BEL-, ST-, and newline-terminated OSC/DCS/APC/PM/SOS sequences.
        assert_eq!(strip_ansi("a\x1b]0;title\x07b"), "ab");
        assert_eq!(
            strip_ansi("a\x1b]8;;https://example.test\x1b\\link\x1b]8;;\x1b\\b"),
            "alinkb"
        );
        assert_eq!(strip_ansi("a\x1bP1$r0 m\x1b\\b"), "ab");
        assert_eq!(strip_ansi("a\x1b_Gi=1;AAAA\x1b\\b"), "ab");
        assert_eq!(strip_ansi("a\x1b^priv\x1b\\b\x1bXsos\x1b\\c"), "abc");
        assert_eq!(strip_ansi("a\x1b]0;unclosed\nb"), "a\nb");
        assert_eq!(strip_ansi("a\x1bPunclosed\nb"), "a\nb");
        assert_eq!(strip_ansi("a\x1b_unclosed\nb"), "a\nb");

        // ST starting at `scan_end - 1` still closes cleanly across the cap boundary.
        let boundary_dcs = format!("x\x1bP{}\x1b\\y", "a".repeat(MAX_ANSI_STRING_SEQ_BYTES - 1));
        assert_eq!(strip_ansi(&boundary_dcs), "xy");
    }

    #[test]
    fn overflow_filename_matcher_and_gc_leaves_unrelated_files_untouched() {
        // Matcher unit checks
        assert!(is_fastsh_overflow_filename("fastsh-out-1234-1700000000000-1.txt"));
        assert!(is_fastsh_overflow_filename("fastsh-out-0-0-0.txt"));
        assert!(!is_fastsh_overflow_filename("fastsh-out-1234-1.txt"));
        assert!(!is_fastsh_overflow_filename("fastsh-out-1234-1700000000000-1-2.txt"));
        assert!(!is_fastsh_overflow_filename("fastsh-out-notes.txt"));
        assert!(!is_fastsh_overflow_filename("fastsh-out-1234-abc-1.txt"));
        assert!(!is_fastsh_overflow_filename("fastsh-out-1234-1700000000000-1a.txt"));
        assert!(!is_fastsh_overflow_filename("fastsh-out--1700000000000-1.txt"));
        assert!(!is_fastsh_overflow_filename("fastsh-out-1234--1.txt"));
        assert!(!is_fastsh_overflow_filename("fastsh-out-1234-1700000000000-.txt"));
        assert!(!is_fastsh_overflow_filename("fastsh-out-.txt"));
        assert!(!is_fastsh_overflow_filename("other-1234-1700000000000-1.txt"));
        assert!(!is_fastsh_overflow_filename("fastsh-out-1234-1700000000000-1.log"));

        // Isolated GC directory test
        let gc_dir =
            std::env::temp_dir().join(format!("fastsh_gc_strict_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&gc_dir);
        std::fs::create_dir_all(&gc_dir).unwrap();

        let unrelated = gc_dir.join("fastsh-out-notes.txt");
        let expired_spill = gc_dir.join("fastsh-out-1234-1700000000000-1.txt");
        let fresh_spill = gc_dir.join("fastsh-out-1234-1700000000000-2.txt");

        let old_time = SystemTime::now()
            .checked_sub(Duration::from_secs(3600))
            .unwrap_or(UNIX_EPOCH);
        for p in [&unrelated, &expired_spill] {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(p)
                .unwrap();
            f.write_all(b"old").unwrap();
            f.flush().unwrap();
            f.set_modified(old_time).unwrap();
        }
        std::fs::write(&fresh_spill, b"fresh").unwrap();

        gc_overflow_files_in_dir(&gc_dir, 60, 10);

        assert!(unrelated.exists(), "unrelated fastsh-out-notes.txt should remain untouched");
        assert!(!expired_spill.exists(), "expired overflow file should be deleted");
        assert!(fresh_spill.exists(), "fresh overflow file should be kept");

        let _ = std::fs::remove_dir_all(&gc_dir);
    }

    fn cleanup_test_spill(text: &str) {
        for marker in ["full output saved to: ", "full batch saved to: "] {
            let mut search = text;
            while let Some(pos) = search.find(marker) {
                let rest = &search[pos + marker.len()..];
                let end = rest.find([']', '\n']).unwrap_or(rest.len());
                let raw = rest[..end].trim();
                let path_part = raw.split(" — ").next().unwrap_or(raw).trim();
                let _ = std::fs::remove_file(path_part);
                search = &rest[end..];
            }
        }
    }

    fn make_multiline_rustc_warnings(count: usize) -> String {
        let mut s = String::new();
        for i in 1..=count {
            s.push_str(&format!(
                "warning: unused variable: `tmp_{i:03}`\n \
                 --> src/mod_{i:03}.rs:{i}:9\n  \
                  |\n\
                {i} |     let tmp_{i:03} = compute_value({i});\n  \
                  |         ^^^^^^^ help: if this is intentional, prefix it with an underscore: `_tmp_{i:03}`\n  \
                  |\n  \
                  = note: `#[warn(unused_variables)]` on by default\n\n"
            ));
        }
        s
    }

    #[test]
    fn host_default_run_mtu_negotiates_conservative_8800_vs_16384_large_hosts() {
        assert_eq!(host_default_run_mtu("antigravity"), 8_800);
        assert_eq!(host_default_run_mtu("other"), 8_800);
        assert_eq!(host_default_run_mtu(""), 8_800);
        assert_eq!(host_default_run_mtu("windsurf"), 8_800);
        assert_eq!(host_default_run_mtu("claude-code"), 16_384);
        assert_eq!(host_default_run_mtu("claude-desktop"), 16_384);
        assert_eq!(host_default_run_mtu("codex"), 16_384);
        assert_eq!(host_default_run_mtu("cursor"), 16_384);
    }

    #[test]
    fn classify_command_codec_uses_final_pipeline_stage_and_warning_flags() {
        assert_eq!(classify_command_codec("slice a.rs:1-80 b.rs:20-90"), OutputCodec::Slice);
        assert_eq!(classify_command_codec("cd src && slice a.rs:1-50 2>&1"), OutputCodec::Slice);
        assert_eq!(classify_command_codec("slice a.rs:1-300 | rg -n warning:"), OutputCodec::Search);
        assert_eq!(classify_command_codec("cargo test 2>&1 | rg FAILED"), OutputCodec::Search);
        assert_eq!(
            classify_command_codec("rg -n foo src/ | head -n 50"),
            OutputCodec::ExactRead {
                kind: ExactReadKind::Lines,
                single_file: None,
            }
        );
        assert_eq!(
            classify_command_codec("git -C repo diff HEAD~1"),
            OutputCodec::ExactRead {
                kind: ExactReadKind::Diff,
                single_file: None,
            }
        );
        assert_eq!(classify_command_codec("git grep warning"), OutputCodec::Search);
        assert_eq!(
            classify_command_codec("cat src/main.rs"),
            OutputCodec::ExactRead {
                kind: ExactReadKind::Cat,
                single_file: Some("src/main.rs".into()),
            }
        );
        assert_eq!(
            classify_command_codec("outline --match 'fn ' src/"),
            OutputCodec::ExactRead {
                kind: ExactReadKind::Lines,
                single_file: None,
            }
        );
        assert_eq!(
            classify_command_codec("fd -t f src/"),
            OutputCodec::ExactRead {
                kind: ExactReadKind::Lines,
                single_file: None,
            }
        );
        assert_eq!(
            classify_command_codec("cargo test --locked"),
            OutputCodec::BuildLog {
                preserve_warnings: false,
            }
        );
        assert_eq!(
            classify_command_codec("cargo clippy --all-targets"),
            OutputCodec::BuildLog {
                preserve_warnings: true,
            }
        );
        assert_eq!(
            classify_command_codec("RUSTFLAGS=\"-D warnings\" cargo check"),
            OutputCodec::BuildLog {
                preserve_warnings: true,
            }
        );
        assert_eq!(classify_command_codec("cargo metadata --format-version 1"), OutputCodec::Auto);
        assert_eq!(
            classify_command_codec("timeout 30 env CI=1 pytest tests/"),
            OutputCodec::BuildLog {
                preserve_warnings: false,
            }
        );
        assert_eq!(
            classify_command_codec("eslint --max-warnings=0 src/"),
            OutputCodec::BuildLog {
                preserve_warnings: true,
            }
        );
    }

    #[test]
    fn slice_20kb_overflow_is_lossless_with_multi_target_continuation_cursor() {
        // 1. Single-target 20 KB slice with both compact=false and compact=true
        let mut body = String::from("==> src/matcher.rs:1-400 (of 500) <==\n");
        for i in 1..=400 {
            body.push_str(&format!(
                "{i}:     let line_{i:03} = \"error: warning: test payload padding for lossless slice check\";\n"
            ));
        }
        assert!(body.len() > 20_000, "fixture too small: {}", body.len());
        let run = mk_run(&body);

        for compact in [false, true] {
            let out = format_capped_run_for_cmd(
                &run,
                "slice src/matcher.rs:1-400",
                DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
                compact,
            );
            cleanup_test_spill(&out);
            assert!(
                out.len() <= DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
                "compact={compact} exceeded 8800B: {}",
                out.len()
            );
            assert!(!out.contains("middle anchors"), "middle-folded slice:\n{out}");
            assert!(!out.contains("middle diagnostics"), "diag-folded slice:\n{out}");
            assert!(!out.contains("[build/test log"), "misclassified slice:\n{out}");
            assert!(out.contains("==> src/matcher.rs:1-400 (of 500) <=="));
            assert!(out.contains("1:     let line_001 ="));
            assert!(out.contains("full output saved to:"), "missing spill path:\n{out}");

            // Verify contiguous lines 1..=last with zero gaps and exact cursor `next = last + 1`
            let mut last_seen = 0usize;
            for line in out.lines() {
                if let Some((num_s, _)) = line.split_once(": ") {
                    if let Ok(n) = num_s.parse::<usize>() {
                        assert_eq!(n, last_seen + 1, "gap or reorder in slice output at {n}:\n{out}");
                        last_seen = n;
                    }
                }
            }
            assert!(last_seen > 50, "expected >50 contiguous lines, got {last_seen}");
            let expected_cursor = format!(
                "[truncated at L{last_seen}/400 — continue: slice src/matcher.rs:{}-400]",
                last_seen + 1
            );
            assert!(
                out.contains(&expected_cursor),
                "expected cursor `{expected_cursor}` in:\n{out}"
            );
        }

        // 2. Multi-target slice overflowing mid-first-target preserves ALL remaining targets
        let mut multi = String::from("==> src/a.rs:1-200 (of 300) <==\n");
        for i in 1..=200 {
            multi.push_str(&format!("{i}: fn alpha_{i:03}() {{ let x = \"padding_payload_text_here\"; }}\n"));
        }
        multi.push_str("\n==> my dir/b.rs:10-90 (of 120) <==\n");
        for i in 10..=90 {
            multi.push_str(&format!("{i}: fn beta_{i:03}() {{}}\n"));
        }
        let multi_run = mk_run(&multi);
        let multi_out = format_capped_run_for_cmd(
            &multi_run,
            "slice src/a.rs:1-200 'my dir/b.rs:10-90'",
            DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            false,
        );
        cleanup_test_spill(&multi_out);
        assert!(multi_out.len() <= DEFAULT_CONSERVATIVE_MCP_MTU_BYTES);
        assert!(
            multi_out.contains("continue: slice src/a.rs:")
                && multi_out.contains("'my dir/b.rs:10-90'"),
            "multi-target cursor lost second target:\n{multi_out}"
        );

        // 3. Multi-target cut right at boundary trims orphan second header cleanly
        let mut boundary = String::from("==> src/first.rs:1-12 (of 12) <==\n");
        for i in 1..=12 {
            boundary.push_str(&format!("{i}: let a = \"{}\";\n", "x".repeat(48)));
        }
        boundary.push_str("\n==> src/second.rs:10-200 (of 200) <==\n");
        for i in 10..=200 {
            boundary.push_str(&format!("{i}: let b = \"{}\";\n", "y".repeat(48)));
        }
        let b_run = mk_run(&boundary);
        // Tight budget big enough for all of first.rs (~750B) + header of second.rs, not body of second.rs
        let b_out = format_capped_run_for_cmd(&b_run, "slice src/first.rs:1-12 src/second.rs:10-200", 1_000, false);
        cleanup_test_spill(&b_out);
        assert!(b_out.len() <= 1_000, "got {}", b_out.len());
        assert!(
            b_out.contains("12: let a ="),
            "first target lost:\n{b_out}"
        );
        assert!(
            !b_out.contains("==> src/second.rs:10-200"),
            "orphan second header should be trimmed:\n{b_out}"
        );
        assert!(
            b_out.contains("continue: slice src/second.rs:10-200"),
            "expected clean second-target continuation:\n{b_out}"
        );
    }

    #[test]
    fn rg_with_warning_and_error_lines_and_outline_never_trigger_build_log() {
        let mut rg_out = String::new();
        let files = [
            ("src/alpha.rs", 80),
            ("src/beta.rs", 120),
            ("src/gamma.rs", 65),
            ("src/delta.rs", 40),
        ];
        for (f, n) in files {
            for i in 1..=n {
                rg_out.push_str(&format!(
                    "{f}:{i}:    // warning: deprecated error: FAILED check item {i} padding payload\n"
                ));
            }
        }
        assert!(rg_out.len() > 22_000);
        let run = mk_run(&rg_out);
        let formatted = format_capped_run_for_cmd(
            &run,
            "rg -n \"warning:|error:\" src/",
            DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            false,
        );
        cleanup_test_spill(&formatted);
        assert!(formatted.len() <= DEFAULT_CONSERVATIVE_MCP_MTU_BYTES);
        assert!(!formatted.contains("[build/test log"), "rg misclassified as BuildLog:\n{formatted}");
        assert!(!formatted.contains("middle diagnostics"), "rg middle-folded:\n{formatted}");
        assert!(!formatted.contains("middle anchors"), "rg middle-folded:\n{formatted}");
        assert!(formatted.contains("src/alpha.rs:1:"));
        assert!(
            formatted.contains("more match(es) across") && formatted.contains("src/beta.rs ("),
            "expected remaining-file histogram:\n{formatted}"
        );

        // Single-file `rg -n` (line numbers only, no file prefix) falls back cleanly to line count
        let single_rg: String = (1..=400)
            .map(|i| format!("{i}: warning: matched line number {i} with padding content here\n"))
            .collect();
        let single_fmt = format_capped_run_for_cmd(
            &mk_run(&single_rg),
            "rg -n warning src/alpha.rs",
            DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            false,
        );
        cleanup_test_spill(&single_fmt);
        assert!(single_fmt.len() <= DEFAULT_CONSERVATIVE_MCP_MTU_BYTES);
        assert!(!single_fmt.contains("[build/test log"));
        assert!(single_fmt.contains("1: warning: matched line number 1"));
        assert!(single_fmt.contains("truncated at line"), "{single_fmt}");

        // `outline` containing `Error` / `Failure` symbols never triggers middle diagnostics
        let outline_out: String = (1..=350)
            .map(|i| format!("src/mod.rs:{i}: pub fn handle_error_{i:03}() -> Result<(), Error>\n"))
            .collect();
        let outline_fmt = format_capped_run_for_cmd(
            &mk_run(&outline_out),
            "outline src/mod.rs",
            DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            false,
        );
        cleanup_test_spill(&outline_fmt);
        assert!(outline_fmt.len() <= DEFAULT_CONSERVATIVE_MCP_MTU_BYTES);
        assert!(!outline_fmt.contains("middle diagnostics"), "{outline_fmt}");
        assert!(!outline_fmt.contains("[build/test log"), "{outline_fmt}");
        assert!(outline_fmt.contains("src/mod.rs:1: pub fn handle_error_001"));
    }

    #[test]
    fn failing_cargo_test_with_90_warnings_surfaces_failed_panic_and_respects_clippy_and_d_warnings() {
        let warnings_90 = make_multiline_rustc_warnings(90);
        assert!(warnings_90.len() > 20_000, "fixture too small: {}", warnings_90.len());

        let failed_stdout = "\
running 12 tests
test parser::ok_1 ... ok
test parser::ok_2 ... ok
test parser::rejects_bad_escape ... FAILED

failures:

---- parser::rejects_bad_escape stdout ----

thread 'parser::rejects_bad_escape' panicked at src/parser.rs:142:9:
custom panic reason: unexpected escaped quote
assertion `left == right` failed
  left: \"escaped_bad\"
 right: \"escaped_ok\"
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace


failures:
    parser::rejects_bad_escape

test result: FAILED. 11 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s
";

        // 1. Two-stream `cargo test` (90 warnings + `error: test failed` on stderr, FAILED panic on stdout)
        let mut two_stream = mk_run(failed_stdout);
        two_stream.stderr = format!("{warnings_90}error: test failed, to rerun pass `--lib`\n");
        two_stream.exit_code = 101;
        two_stream.used_builtin = false;
        two_stream.used_external = true;

        let out_two = format_capped_run_for_cmd(
            &two_stream,
            "cargo test --locked",
            DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            false,
        );
        cleanup_test_spill(&out_two);
        assert!(out_two.len() <= DEFAULT_CONSERVATIVE_MCP_MTU_BYTES, "got {}B", out_two.len());
        assert!(out_two.contains("parser::rejects_bad_escape"), "{out_two}");
        assert!(out_two.contains("custom panic reason: unexpected escaped quote"), "{out_two}");
        assert!(out_two.contains("left: \"escaped_bad\""), "{out_two}");
        assert!(out_two.contains("right: \"escaped_ok\""), "{out_two}");
        assert!(out_two.contains("warning(s) folded"), "expected folded warning counter:\n{out_two}");
        assert!(
            !out_two.contains("#[warn(unused_variables)]"),
            "rustc warning body leaked into failing cargo test output:\n{out_two}"
        );

        // 2. Single combined stream (`cargo test 2>&1`) with 90 multi-line warnings + FAILED panic
        let mut merged = mk_run(&format!("{warnings_90}{failed_stdout}"));
        merged.exit_code = 101;
        merged.used_builtin = false;
        merged.used_external = true;

        let out_merged = format_capped_run_for_cmd(
            &merged,
            "cargo test 2>&1",
            DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            false,
        );
        cleanup_test_spill(&out_merged);
        assert!(out_merged.len() <= DEFAULT_CONSERVATIVE_MCP_MTU_BYTES, "got {}B", out_merged.len());
        assert!(out_merged.contains("thread 'parser::rejects_bad_escape' panicked at"), "{out_merged}");
        assert!(out_merged.contains("custom panic reason: unexpected escaped quote"), "{out_merged}");
        assert!(out_merged.contains("left: \"escaped_bad\""), "{out_merged}");
        assert!(out_merged.contains("90 warning(s) folded"), "{out_merged}");
        assert!(
            !out_merged.contains("#[warn(unused_variables)]"),
            "warning continuation leaked:\n{out_merged}"
        );

        // 3. `cargo clippy` (exit 0, 90 warnings): MUST preserve warnings inline
        let mut clippy_run = mk_run("");
        clippy_run.stderr = warnings_90.clone();
        clippy_run.exit_code = 0;
        let out_clippy = format_capped_run_for_cmd(
            &clippy_run,
            "cargo clippy --all-targets",
            DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            false,
        );
        cleanup_test_spill(&out_clippy);
        assert!(out_clippy.len() <= DEFAULT_CONSERVATIVE_MCP_MTU_BYTES);
        assert!(out_clippy.contains("warning: unused variable: `tmp_001`"), "{out_clippy}");
        assert!(out_clippy.contains("#[warn(unused_variables)]"), "{out_clippy}");
        assert!(!out_clippy.contains("warning(s) folded"), "{out_clippy}");

        // 4. Anti-collapse guard: exit != 0 with 0 error blocks and ONLY warnings (e.g. -D warnings / --max-warnings=0)
        let mut warn_only_fail = mk_run("");
        warn_only_fail.stderr = warnings_90.clone();
        warn_only_fail.exit_code = 1;
        let out_wfail = format_capped_run_for_cmd(
            &warn_only_fail,
            "cargo check",
            DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            false,
        );
        cleanup_test_spill(&out_wfail);
        assert!(out_wfail.len() <= DEFAULT_CONSERVATIVE_MCP_MTU_BYTES);
        assert!(
            out_wfail.contains("warning: unused variable: `tmp_001`"),
            "exit!=0 with 0 errors must never hide warnings:\n{out_wfail}"
        );
        assert!(!out_wfail.contains("warning(s) folded"), "{out_wfail}");

        // 5. Passing `cargo test` (exit 0) with 90 stderr warnings + passing stdout folds warnings cleanly
        let mut pass_run = mk_run("running 12 tests\ntest result: ok. 12 passed; 0 failed; 0 ignored\n");
        pass_run.stderr = warnings_90;
        pass_run.exit_code = 0;
        let out_pass = format_capped_run_for_cmd(
            &pass_run,
            "cargo test",
            DEFAULT_CONSERVATIVE_MCP_MTU_BYTES,
            false,
        );
        cleanup_test_spill(&out_pass);
        assert!(out_pass.len() <= DEFAULT_CONSERVATIVE_MCP_MTU_BYTES);
        assert!(out_pass.contains("test result: ok. 12 passed; 0 failed"), "{out_pass}");
        assert!(out_pass.contains("warning(s) on stderr folded"), "{out_pass}");
    }

    #[test]
    fn mixed_run_batch_applies_exact_codec_to_slice_and_log_codec_to_cargo_test() {
        let mut slice_body = String::from("==> src/core.rs:1-300 (of 400) <==\n");
        for i in 1..=300 {
            slice_body.push_str(&format!("{i}: pub fn item_{i:03}() {{ /* padding line content */ }}\n"));
        }
        let mut cargo_run = mk_run(
            "running 5 tests\ntest core::boom ... FAILED\n\nfailures:\n---- core::boom stdout ----\nthread 'core::boom' panicked at src/core.rs:99:5:\nassertion failed: expected 42\n\ntest result: FAILED. 4 passed; 1 failed\n",
        );
        cargo_run.stderr = format!(
            "{}error: test failed, to rerun pass `--lib`\n",
            make_multiline_rustc_warnings(60)
        );
        cargo_run.exit_code = 101;
        cargo_run.used_builtin = false;
        cargo_run.used_external = true;

        let jobs = vec![
            BatchJob {
                id: Some("code".into()),
                cmd: "slice src/core.rs:1-300".into(),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: None,
            },
            BatchJob {
                id: Some("test".into()),
                cmd: "cargo test".into(),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: None,
            },
        ];
        let batch = BatchOutput {
            results: vec![Ok(mk_run(&slice_body)), Ok(cargo_run)],
            total_elapsed_ms: 95,
        };

        for compact in [false, true] {
            let rendered = format_budgeted_batch(&batch, &jobs, DEFAULT_BATCH_MAX_OUTPUT_BYTES, compact);
            cleanup_test_spill(&rendered);
            assert!(
                rendered.len() <= DEFAULT_BATCH_MAX_OUTPUT_BYTES,
                "compact={compact} exceeded 8800B: {}",
                rendered.len()
            );
            assert!(!rendered.contains("middle anchors"), "{rendered}");
            assert!(!rendered.contains("middle diagnostics"), "{rendered}");
            assert!(
                rendered.contains("continue: slice src/core.rs:"),
                "slice job missing continuation cursor:\n{rendered}"
            );
            assert!(
                rendered.contains("assertion failed: expected 42"),
                "cargo test job lost FAILED panic:\n{rendered}"
            );
            assert!(
                rendered.contains("warning(s) folded"),
                "cargo test job did not fold warnings:\n{rendered}"
            );
        }
    }

    #[test]
    fn allocate_batch_body_budgets_handles_default_reserved_overflow_and_oversubscribed_issue109() {
        // 1. Default (no reservations): matches classic water-filling.
        let def = allocate_batch_body_budgets(&[100, 3000, 200], &[0, 0, 0], 1000);
        assert_eq!(def.alloc, vec![100, 700, 200]);
        assert_eq!(def.reserved, vec![0, 0, 0]);

        // 2. Single reservation where actual output < reservation: unused bytes return to other job.
        let p = allocate_batch_body_budgets(&[660, 3550], &[900, 0], 1242);
        assert_eq!(p.alloc, vec![660, 582]);
        assert_eq!(p.reserved, vec![660, 0]);

        // 3. Reserved job overflows its own reservation: unreserved job catches up on remainder
        //    rather than reserved job double-dipping beyond its floor.
        let p = allocate_batch_body_budgets(&[2000, 2000], &[900, 0], 1200);
        assert_eq!(p.alloc, vec![900, 300]);
        assert_eq!(p.reserved, vec![900, 0]);

        // 4. Abundant budget: unreserved job catches up to 900, then both split the surplus evenly.
        let p = allocate_batch_body_budgets(&[2000, 2000], &[900, 0], 2400);
        assert_eq!(p.alloc, vec![1200, 1200]);
        assert_eq!(p.reserved, vec![900, 0]);

        // 5. Short unreserved job stays verbatim and its unused remainder flows back to reserved job.
        let p = allocate_batch_body_budgets(&[2000, 150], &[900, 0], 1200);
        assert_eq!(p.alloc, vec![1050, 150]);
        assert_eq!(p.reserved, vec![900, 0]);

        // 6. Empty reserved job wastes zero bytes.
        let p = allocate_batch_body_budgets(&[0, 2000], &[900, 0], 1000);
        assert_eq!(p.alloc, vec![0, 1000]);
        assert_eq!(p.reserved, vec![0, 0]);

        // 7. Over-subscribed reservations fill smallest-first: the small one is honored in full,
        //    the larger one takes what is left.
        let p = allocate_batch_body_budgets(&[900, 300], &[900, 300], 800);
        assert_eq!(p.alloc, vec![500, 300]);
        assert_eq!(p.reserved, vec![500, 300]);

        // 8. A sibling asking for `usize::MAX` cannot starve a small reservation.
        let p = allocate_batch_body_budgets(&[600, 5000], &[600, usize::MAX], 1000);
        assert_eq!(p.alloc, vec![600, 400]);
        assert_eq!(p.reserved, vec![600, 400]);

        // 9. Equal reservations that don't fit split evenly.
        let p = allocate_batch_body_budgets(&[5000, 5000], &[usize::MAX, usize::MAX], 1001);
        assert_eq!(p.alloc, vec![501, 500]);

        // 10. Unreserved jobs keep up to BATCH_MIN_VISIBLE_BYTES (a failed job's short error
        //     line stays verbatim) even when a reservation asks for everything.
        let p = allocate_batch_body_budgets(&[3000, 37], &[usize::MAX, 0], 1500);
        assert_eq!(p.alloc, vec![1463, 37]);
        assert_eq!(p.reserved, vec![1463, 0]);

        let p = allocate_batch_body_budgets(&[3000, 20], &[1000, 0], 1000);
        assert_eq!(p.alloc, vec![980, 20]);

        let p = allocate_batch_body_budgets(&[500, 3000, 2000], &[900, 300, 0], 700);
        assert_eq!(p.alloc, vec![144, 300, 256]);
        assert_eq!(p.reserved, vec![144, 300, 0]);

        // 11. Under pressure, visibility and reservations each keep at least half the budget.
        let mut lens = vec![300; 10];
        lens.push(2000);
        let mut reqs = vec![0; 10];
        reqs.push(2000);
        let p = allocate_batch_body_budgets(&lens, &reqs, 2000);
        assert_eq!(p.alloc[10], 1000);
        assert!(p.alloc[..10].iter().all(|&a| a == 100), "{:?}", p.alloc);

        // 12. Zero budget allocates nothing.
        let p = allocate_batch_body_budgets(&[100, 200], &[usize::MAX, 0], 0);
        assert_eq!(p.alloc, vec![0, 0]);
        assert_eq!(p.reserved, vec![0, 0]);
    }

    #[test]
    fn batch_reservation_ties_are_funded_as_a_group_issue109() {
        for (budget, expected) in [
            (599, [300, 299]),
            (600, [300, 300]),
            (601, [301, 300]),
            (1000, [500, 500]),
            (1200, [600, 600]),
        ] {
            let p = allocate_batch_body_budgets(&[3000; 2], &[600; 2], budget);
            assert_eq!(p.alloc, expected, "budget={budget}");
            assert_eq!(p.reserved, expected, "budget={budget}");
        }

        // A smaller group fits first. The two equal needs come from different requests.
        let p = allocate_batch_body_budgets(&[600, 200, 800], &[usize::MAX, 200, 600], 800);
        assert_eq!(p.alloc, [300, 200, 300]);
        assert_eq!(p.reserved, p.alloc);

        // The first group that does not fit shares with the larger need too.
        let p = allocate_batch_body_budgets(&[400, 300, 300], &[400, 300, 300], 500);
        assert_eq!(p.alloc, [166, 167, 167]);
        assert_eq!(p.reserved, p.alloc);
    }

    #[test]
    fn batch_water_fill_respects_usize_max_issue109() {
        let max = usize::MAX;
        let mut alloc = [0; 2];
        let left = water_fill_budget(&mut alloc, &[max; 2], vec![0, 1], max);
        assert_eq!(left, 0);
        assert_eq!(alloc, [max / 2 + 1, max / 2]);

        let p = allocate_batch_body_budgets(&[max; 2], &[max; 2], max);
        assert_eq!(p.alloc, alloc);
        assert_eq!(p.reserved, alloc);
    }

    #[test]
    fn budgeted_batch_reservation_keeps_sibling_error_visible_issue109() {
        let big: String = (0..400)
            .map(|i| format!("{i}: bulk line payload payload payload\n"))
            .collect();
        let mut failed = mk_run("");
        failed.stderr = "error[E0425]: cannot find value `x` in this scope\n".into();
        failed.exit_code = 101;
        let batch = BatchOutput {
            results: vec![Ok(mk_run(&big)), Ok(failed)],
            total_elapsed_ms: 2,
        };
        let jobs = vec![
            BatchJob {
                id: None,
                cmd: "slice big.txt:1-400".into(),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: Some(usize::MAX),
            },
            BatchJob {
                id: None,
                cmd: "cargo check".into(),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: None,
            },
        ];
        // Exact line truncation leaves enough spare space to restore the short
        // error even when job 2 explicitly requested just one byte.
        for request in [None, Some(0), Some(1), Some(32)] {
            let mut jobs = jobs.clone();
            jobs[1].reserve_output_bytes = request;
            let out = format_budgeted_batch(&batch, &jobs, 1500, false);
            cleanup_test_spill(&out);
            assert!(out.len() <= 1500, "len={}:\n{out}", out.len());
            let job2 = &out[out.find("=== [2] cargo check ===").expect("missing job 2")..];
            assert!(
                job2.contains("error[E0425]: cannot find value `x` in this scope"),
                "failed sibling lost its error with request={request:?}:\n{job2}"
            );
            assert!(out.contains("0: bulk line"), "reserved job lost its head:\n{out}");
        }
    }

    #[test]
    fn tight_batch_keeps_failed_exact_read_stderr_issue109() {
        let bulk = "line of stdout\n".repeat(400);
        let mut failed = mk_run(&bulk);
        failed.stderr = "missing.txt: 無法開啟檔案\n".into();
        failed.exit_code = 1;
        let batch = BatchOutput {
            results: vec![Ok(mk_run(&bulk)), Ok(failed)],
            total_elapsed_ms: 2,
        };
        let first = BatchJob {
            id: None,
            cmd: "cat a.txt".into(),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
            reserve_output_bytes: Some(usize::MAX),
        };
        let second = BatchJob {
            cmd: "cat b.txt missing.txt".into(),
            reserve_output_bytes: None,
            ..first.clone()
        };
        let jobs = [first, second];
        // With both headers, footers and spill note, job 2 has less than 240 B.
        for compact in [false, true] {
            let out = format_budgeted_batch(&batch, &jobs, 650, compact);
            cleanup_test_spill(&out);
            assert!(out.len() <= 650, "{out}");
            let (_, second) = out.split_once("=== [2] cat b.txt missing.txt ===").unwrap();
            assert!(second.contains("[stderr]\nmissing.txt: 無法開啟檔案"), "{second}");
        }
    }

    #[test]
    fn budgeted_batch_reserve_output_bytes_repro_issue109() {
        // Exact Issue #109 sample.txt fixture:
        // line 1: "func(test)\n", lines 2..=101: "line001 example data 012345678901234567890123456789\n"
        let mut slice1 = String::from("==> sample.txt:1-12 (of 101) <==\n1: func(test)\n");
        for i in 1..=11 {
            slice1.push_str(&format!(
                "{}: line{i:03} example data 012345678901234567890123456789\n",
                i + 1
            ));
        }
        let mut slice2 = String::from("==> sample.txt:13-75 (of 101) <==\n");
        for i in 12..=74 {
            slice2.push_str(&format!(
                "{}: line{i:03} example data 012345678901234567890123456789\n",
                i + 1
            ));
        }

        let batch = BatchOutput {
            results: vec![Ok(mk_run(&slice1)), Ok(mk_run(&slice2))],
            total_elapsed_ms: 2,
        };

        // 1. Default allocation (no reservation) and explicit `Some(0)` remain identical.
        let default_jobs = vec![
            BatchJob {
                id: None,
                cmd: "slice sample.txt:1-12".into(),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: None,
            },
            BatchJob {
                id: None,
                cmd: "slice sample.txt:13-75".into(),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
                reserve_output_bytes: None,
            },
        ];
        let zero_jobs = vec![
            BatchJob {
                reserve_output_bytes: Some(0),
                ..default_jobs[0].clone()
            },
            BatchJob {
                reserve_output_bytes: Some(0),
                ..default_jobs[1].clone()
            },
        ];
        let default_out = format_budgeted_batch(&batch, &default_jobs, 1500, false);
        let zero_out = format_budgeted_batch(&batch, &zero_jobs, 1500, false);
        cleanup_test_spill(&default_out);
        cleanup_test_spill(&zero_out);
        assert!(default_out.len() <= 1500, "default_out len={}", default_out.len());
        assert!(
            !default_out.contains("12: line011"),
            "default equal split should spill the tail of slice 1:\n{default_out}"
        );
        // Strip spill filename before comparing structural equality with Some(0).
        let strip_spill_path = |s: &str| {
            s.split("full batch saved to:").next().unwrap_or(s).to_string()
        };
        assert_eq!(strip_spill_path(&default_out), strip_spill_path(&zero_out));

        // 2. Reserving 900 bytes for the first slice keeps ALL 12 lines inline AND preserves a preview of slice 2.
        let reserved_jobs = vec![
            BatchJob {
                reserve_output_bytes: Some(900),
                ..default_jobs[0].clone()
            },
            default_jobs[1].clone(),
        ];
        let reserved_out = format_budgeted_batch(&batch, &reserved_jobs, 1500, false);
        cleanup_test_spill(&reserved_out);
        assert!(
            reserved_out.len() <= 1500,
            "reserved_out exceeded 1500B ({}B):\n{reserved_out}",
            reserved_out.len()
        );
        assert!(reserved_out.contains("1: func(test)"), "{reserved_out}");
        assert!(
            reserved_out.contains("12: line011 example data 012345678901234567890123456789"),
            "first slice lost its last line:\n{reserved_out}"
        );
        // Verify job 1 section itself has no truncation marker while job 2 has a preview + batch spill.
        let job2_pos = reserved_out
            .find("=== [2] slice sample.txt:13-75 ===")
            .expect("missing job 2 header");
        let job1_section = &reserved_out[..job2_pos];
        let job2_section = &reserved_out[job2_pos..];
        assert!(
            !job1_section.contains("[truncated"),
            "job 1 should be verbatim:\n{job1_section}"
        );
        assert!(
            job2_section.contains("13: line012"),
            "job 2 lost its preview:\n{job2_section}"
        );
        assert!(
            reserved_out.contains("full batch saved to:"),
            "missing batch spill footer:\n{reserved_out}"
        );
    }

    #[test]
    fn slice_overflow_oversized_first_line_emits_clipped_content_not_self_loop() {
        let huge_line = "a".repeat(10_000);
        let text = format!("==> minified.js:1-2 (of 2) <==\n{huge_line}\nb\n");
        let rendered = format_slice_overflow(&text, 1024, &JumpHint::None);
        assert!(rendered.len() <= 1024, "exceeded budget: {}", rendered.len());
        assert!(rendered.contains("==> minified.js:1-2"), "missing header: {rendered}");
        assert!(rendered.contains("aaaaaaaaaa"), "missing clipped line content: {rendered}");
        assert!(rendered.contains("clipped mid-line"), "missing clip marker: {rendered}");
        assert!(
            !rendered.contains("continue: slice minified.js:1-2"),
            "self-referential cursor: {rendered}"
        );
        assert!(
            rendered.contains("continue: slice minified.js:2-2"),
            "expected continuation at line 2: {rendered}"
        );

        // Same oversized first line in a later section: earlier sections stay intact and the
        // cursor advances past the clipped line instead of re-requesting it.
        let text2 = format!(
            "==> a.txt:1-1 (of 1) <==\nshort\n\n==> b.js:1-3 (of 3) <==\n{huge_line}\nx\ny\n"
        );
        let rendered2 = format_slice_overflow(&text2, 1024, &JumpHint::None);
        assert!(rendered2.len() <= 1024, "exceeded budget: {}", rendered2.len());
        assert!(rendered2.contains("short"), "lost earlier section: {rendered2}");
        assert!(rendered2.contains("aaaaaaaaaa"), "missing clipped content: {rendered2}");
        assert!(
            !rendered2.contains("b.js:1-3]") && rendered2.contains("continue: slice b.js:2-3"),
            "cursor must advance past clipped line: {rendered2}"
        );

        // Single-line slice: nothing left to continue, so mark the mid-line truncation.
        let text3 = format!("==> one.js:1-1 (of 1) <==\n{huge_line}\n");
        let rendered3 = format_slice_overflow(&text3, 1024, &JumpHint::None);
        assert!(rendered3.len() <= 1024, "exceeded budget: {}", rendered3.len());
        assert!(rendered3.contains("aaaaaaaaaa"), "{rendered3}");
        assert!(rendered3.contains("[truncated mid-line at one.js:L1]"), "{rendered3}");
    }

    #[test]
    fn fold_compact_cr_blanks_dups_and_stack_trim() {
        let input = "progress 10%\rprogress 90% done  \r\n\r\n\r\nsame line here for dedup\r\nsame line here for dedup\r\nsame line here for dedup\n";
        let folded = fold_compact(input);
        assert!(folded.contains("progress 90% done"), "{folded}");
        assert!(!folded.contains("progress 10%"), "{folded}");
        assert!(folded.contains("same line here for dedup [×3]"), "{folded}");
        assert!(!folded.contains("\n\n\n"), "{folded}");

        let mut stack = String::from("panic: boom\n");
        for i in 0..20 {
            stack.push_str(&format!("   {i}: frame_{i} at src/x.rs:{i}\n"));
        }
        stack.push_str("error[E000]: tail\n");
        let folded = fold_compact(&stack);
        assert!(folded.contains("[+12 frames]"), "{folded}");
        assert!(folded.contains("frame_0"), "{folded}");
        assert!(folded.contains("frame_19"), "{folded}");
        assert!(!folded.contains("frame_10 at"), "{folded}");
    }

    #[test]
    fn fold_compact_folds_at_two_and_nonconsecutive_repeats() {
        let input = "   Compiling a v1\n   Compiling b v1\ntest x::a ... ok\ntest x::b ... ok\nboilerplate warning style line repeated\nmiddle unique line\nboilerplate warning style line repeated\n";
        let folded = fold_compact(input);
        assert!(folded.contains("folded 2 build/compile progress lines"), "{folded}");
        assert!(folded.contains("folded 2 passing test lines"), "{folded}");
        assert_eq!(
            folded.matches("boilerplate warning style line repeated").count(),
            2,
            "{folded}"
        );
        assert!(!folded.contains("[×2]"), "{folded}");
        // Warnings preserved verbatim when preserve_warnings is set.
        let warn = "warning: unused thing here ok\nunique middle line\nwarning: unused thing here ok\n";
        let kept = fold_compact_with_warnings(warn, true);
        assert_eq!(kept.matches("warning: unused thing here ok").count(), 2, "{kept}");
    }

    #[test]
    fn semantic_search_grouped_caps_and_dedupes() {
        let mut body = String::new();
        for f in 0..3 {
            for i in 0..12 {
                body.push_str(&format!("src/f{f}.rs:{}: match text {f} {i} padding\n", i + 1));
            }
        }
        body.push_str("src/f0.rs:1: match text 0 0 padding\n");
        let out = reduce_search_grouped(&body).expect("search reducer");
        assert!(out.contains("src/f0.rs (12)"), "{out}");
        assert!(out.contains("L1: match text 0 0 padding"), "{out}");
        assert!(out.contains("L12: match text 2 11 padding"), "{out}");
        assert!(!out.contains("+8 more"), "{out}");
        assert!(!out.contains("truncated —"), "{out}");
    }

    #[test]
    fn semantic_git_diff_strips_index_context_and_lockfiles() {
        let mut body = String::from(
            "diff --git a/src/main.rs b/src/main.rs\nindex abc1234..def5678 100644\n@@ -1,7 +1,7 @@\n ctx1\n ctx2\n ctx3\n-old line here\n+new line here padded text\n ctx4\n ctx5\n ctx6\n",
        );
        body.push_str("diff --git a/Cargo.lock b/Cargo.lock\nindex 111..222 100644\n--- a/Cargo.lock\n+++ b/Cargo.lock\n");
        for i in 0..40 {
            body.push_str(&format!("+lock line {i} with some content\n"));
        }
        // Pad past 1.5KB so context trimming engages.
        body.push_str("diff --git a/src/big.rs b/src/big.rs\n@@ -1,3 +1,3 @@\n");
        for i in 0..60 {
            body.push_str(&format!("+added big line {i} padding text here\n"));
        }
        let out = reduce_git_diff(&body).expect("diff reducer");
        assert!(!out.contains("index abc1234"), "{out}");
        assert!(out.contains("[omitted generated/lockfile: +40/-0 lines]"), "{out}");
        assert!(out.contains("+new line here padded text"), "{out}");
        assert!(out.len() < body.len(), "{} vs {}", out.len(), body.len());
    }

    #[test]
    fn semantic_git_status_log_paths_outline_json_du_buildlog() {
        // PathList
        let mut paths = String::new();
        for i in 0..8 {
            paths.push_str(&format!("src/sub/alpha_{i}.rs\n"));
        }
        for i in 0..8 {
            paths.push_str(&format!("src/beta_{i}.rs\n"));
        }
        let out = reduce_path_list(&paths).expect("pathlist");
        assert!(out.contains("src/sub/:"), "{out}");
        assert!(out.contains("alpha_0.rs"), "{out}");
        assert!(out.len() < paths.len(), "{} vs {}", out.len(), paths.len());

        // Outline
        let outline_body = (0..6)
            .map(|i| format!("src/lib.rs:{}: pub fn handler_{i}() -> usize", i + 1))
            .collect::<Vec<_>>()
            .join("\n");
        let out = reduce_outline(&outline_body).expect("outline");
        assert_eq!(out.matches("src/lib.rs:").count(), 1, "{out}");
        assert!(out.contains("L1: pub fn handler_0"), "{out}");

        // Git log
        let log_body = "commit abcdef1234567890\nAuthor: Jane Doe <j@x.io>\nDate:   Mon Jan 2 15:04:05 2026 +0000\n\n    Fix the thing\n\ncommit 1234567890abcdef\nAuthor: Bob\nDate:   2026-02-03\n\n    Second fix\n";
        let out = reduce_git_log(log_body).expect("gitlog");
        assert!(out.contains("abcdef12 2026-01-02 Jane Doe <j@x.io>: Fix the thing"), "{out}");
        assert!(out.contains("12345678 2026-02-03 Bob: Second fix"), "{out}");

        // JSON minify + skeleton
        let pretty = "{\n  \"name\": \"x\",\n  \"items\": [\n    1,\n    2,\n    3\n  ]\n}\n";
        let out = reduce_json(pretty).expect("json minify");
        assert_eq!(out, "{\"name\":\"x\",\"items\":[1,2,3]}");
        let big_items: Vec<String> = (0..50).map(|i| format!("    {{\"id\": {i}, \"pad\": \"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\"}}")).collect();
        let big = format!("{{\n  \"items\": [\n{}\n  ]\n}}", big_items.join(",\n"));
        let out = reduce_json(&big).expect("json minify");
        assert!(out.contains("\"id\":0") && out.contains("\"id\":49"), "{out}");
        assert!(!out.contains("+49 more") && !out.contains("_more"), "{out}");
        assert!(out.len() < big.len(), "{} vs {}", out.len(), big.len());

        // Disk usage
        let mut du = String::new();
        for i in 0..40 {
            du.push_str(&format!("{}\tdir_{i:02}\n", 1000 - i * 10));
        }
        let out = reduce_disk_usage(&du).expect("du");
        assert!(out.starts_with("1000"), "{out}");
        assert!(out.contains("[+25 smaller dirs]"), "{out}");

        // BuildLog: failing keeps errors, strips passing/chatter; warnings folded unless preserved.
        let mut log = String::new();
        for i in 0..30 {
            log.push_str(&format!("   Compiling crate_{i} v0.1.0\n"));
            log.push_str(&format!("test mod::t{i} ... ok\n"));
        }
        log.push_str("warning: SENTINEL_WARN unused\n");
        log.push_str("error[E0308]: mismatched types\n");
        log.push_str("  --> src/lib.rs:42:5\n");
        log.push_str("test result: FAILED. 30 passed; 1 failed\n");
        let out = reduce_build_log(&log, false).expect("buildlog");
        assert!(out.contains("error[E0308]: mismatched types"), "{out}");
        assert!(out.contains("test result: FAILED"), "{out}");
        assert!(!out.contains("Compiling crate_3"), "{out}");
        assert!(!out.contains("SENTINEL_WARN"), "{out}");
        assert!(out.contains("warning(s) folded"), "{out}");
        let kept = reduce_build_log(&log, true).expect("buildlog preserve");
        assert!(kept.contains("SENTINEL_WARN"), "{kept}");
    }

    #[test]
    fn raw_bytes_is_true_pre_fold_length() {
        let mut stdout = String::from("\x1b[31m");
        for i in 0..20 {
            stdout.push_str(&format!("   Compiling crate_{i} v0.1.0\n"));
        }
        stdout.push_str("\x1b[0m");
        let run = mk_run(&stdout);
        let measured = format_capped_run_measured_for_cmd(&run, Some("cargo build"), 16_384, true);
        assert_eq!(
            measured.raw_bytes,
            stdout.len() + 1 + run.timing_footer().len(),
            "raw_bytes must be pre-ANSI/pre-fold"
        );
        assert!(measured.sent_bytes < measured.raw_bytes, "folding should shrink");
    }

    #[test]
    fn semantic_reducer_soft_budget_and_compact_escape() {
        // >600B of rg output under a 16KB cap: grouped in compact mode, verbatim otherwise.
        let mut body = String::new();
        for f in 0..4 {
            for i in 0..15 {
                body.push_str(&format!(
                    "very/deep/project/path/module_file_{f}.rs:{}: needle match {f} {i} with padding text\n",
                    i + 1
                ));
            }
        }
        let run = mk_run(&body);
        let compacted = format_capped_run_measured_for_cmd(&run, Some("rg needle src"), 16_384, true);
        assert!(compacted.text.contains("module_file_0.rs (15)"), "{}", compacted.text);
        assert!(compacted.text.contains("[full: "), "{}", compacted.text);
        assert!(compacted.spilled);
        let verbatim = format_capped_run_measured_for_cmd(&run, Some("rg needle src"), 16_384, false);
        assert!(verbatim.text.contains("module_file_0.rs:1: needle match 0"), "{}", verbatim.text);
        assert!(!verbatim.spilled);
    }

    #[test]
    fn batch_dedup_empty_collapse_and_error_weighted_alloc() {
        let plan = allocate_batch_body_budgets_weighted(
            &[5000, 5000],
            &[0, 0],
            1000,
            &[true, false],
        );
        assert!(plan.alloc[0] > plan.alloc[1], "failed job must win: {plan:?}", plan = plan.alloc);

        let jobs = vec![
            BatchJob { id: None, cmd: "echo same".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec![], reserve_output_bytes: None },
            BatchJob { id: None, cmd: "echo same2".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec![], reserve_output_bytes: None },
            BatchJob { id: None, cmd: "true".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec![], reserve_output_bytes: None },
        ];
        let batch = BatchOutput {
            results: vec![Ok(mk_run("SAME_BODY\n")), Ok(mk_run("SAME_BODY\n")), Ok(mk_run(""))],
            total_elapsed_ms: 9,
        };
        let out = format_budgeted_batch(&batch, &jobs, 4096, false);
        assert!(out.contains("[same as #1]"), "{out}");
        assert!(out.contains("[3] true (ok)"), "{out}");
        assert_eq!(out.matches("SAME_BODY").count(), 1, "{out}");
    }

    #[test]
    fn batch_semantic_reducer_compacts_search_job() {
        let mut body = String::new();
        for f in 0..4 {
            for i in 0..15 {
                body.push_str(&format!(
                    "very/deep/project/path/module_file_{f}.rs:{}: needle {f} {i} padding here\n",
                    i + 1
                ));
            }
        }
        let jobs = vec![BatchJob {
            id: None,
            cmd: "rg needle".into(),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
            reserve_output_bytes: None,
        }];
        let batch = BatchOutput {
            results: vec![Ok(mk_run(&body))],
            total_elapsed_ms: 9,
        };
        let out = format_budgeted_batch(&batch, &jobs, 16_384, true);
        assert!(out.contains("module_file_0.rs (15)"), "{out}");
        assert!(out.len() < body.len(), "{} vs {}", out.len(), body.len());
    }

    #[test]
    fn fold_compact_keeps_nonconsecutive_duplicates_in_order() {
        let input = "state=idle waiting for work\nheartbeat tick from worker\nstate=busy handling request\nheartbeat tick from worker\n";
        let folded = fold_compact(input);
        assert_eq!(
            folded.matches("heartbeat tick from worker").count(),
            2,
            "{folded}"
        );
        assert!(
            folded.find("state=idle").unwrap() < folded.find("state=busy").unwrap(),
            "{folded}"
        );
        let idle = folded.find("state=idle").unwrap();
        let first_beat = folded.find("heartbeat tick from worker").unwrap();
        let busy = folded.find("state=busy").unwrap();
        let second_beat = folded.rfind("heartbeat tick from worker").unwrap();
        assert!(idle < first_beat && first_beat < busy && busy < second_beat, "{folded}");
        assert!(!folded.contains("[×"), "{folded}");
    }

    #[test]
    fn clippy_compact_preserves_help_notes_and_source_spans() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/token_bench/project/logs/cargo_build_warnings.txt");
        let log = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let help_n = log.matches("help:").count();
        let note_n = log.matches("note:").count();
        assert!(help_n >= 1 && note_n >= 1 && log.contains("40 |"));

        let kept = reduce_build_log(&log, true).expect("clippy log should shrink by dropping chatter");
        assert_eq!(kept.matches("help:").count(), help_n, "{kept}");
        assert_eq!(kept.matches("note:").count(), note_n, "{kept}");
        assert!(kept.contains("40 |         let retry_budget"), "{kept}");
        assert!(kept.contains("--> src/engine.rs:40:13"), "{kept}");

        let run = mk_run(&log);
        let formatted = format_capped_run_measured_for_cmd(
            &run,
            Some("cargo clippy -- -D warnings"),
            64_000,
            true,
        );
        assert!(formatted.text.contains("help:"), "{}", formatted.text);
        assert!(formatted.text.contains("note:"), "{}", formatted.text);
        assert!(formatted.text.contains("40 |"), "{}", formatted.text);
        assert_eq!(formatted.text.matches("help:").count(), help_n, "{}", formatted.text);
    }

    #[test]
    fn git_diff_keeps_three_context_lines_valid_hunks_and_svg() {
        let diff = "\
diff --git a/icons/mark.svg b/icons/mark.svg
index abc1234..def5678 100644
--- a/icons/mark.svg
+++ b/icons/mark.svg
@@ -1,7 +1,7 @@
 <svg>
 ctx-a
 ctx-b
-old-path
+new-path
 ctx-c
 ctx-d
 </svg>
diff --git a/Cargo.lock b/Cargo.lock
index 1111111..2222222 100644
--- a/Cargo.lock
+++ b/Cargo.lock
+lock-only-line
";
        let out = reduce_git_diff(diff).expect("reducer");
        assert!(!out.contains("index abc1234"), "{out}");
        assert!(out.contains("<svg>"), "{out}");
        assert!(out.contains("ctx-a") && out.contains("ctx-b"), "{out}");
        assert!(out.contains("-old-path") && out.contains("+new-path"), "{out}");
        assert!(out.contains("ctx-c") && out.contains("ctx-d") && out.contains("</svg>"), "{out}");
        assert!(out.contains("@@ -1,7 +1,7 @@"), "{out}");
        assert!(out.contains("[omitted generated/lockfile:"), "{out}");
        assert!(!out.contains("mark.svg") || !out.contains("omitted generated/lockfile: +1/-0 lines] icons/mark.svg"), "{out}");
        assert!(out.contains("icons/mark.svg") || out.contains("a/icons/mark.svg"), "{out}");

        let lines: Vec<&str> = out.lines().collect();
        let mut i = 0usize;
        let mut checked = 0usize;
        while i < lines.len() {
            if !lines[i].starts_with("@@") {
                i += 1;
                continue;
            }
            let header = lines[i];
            let inner = header.trim().trim_matches('@').trim();
            let mut expect_old = 0usize;
            let mut expect_new = 0usize;
            for part in inner.split_whitespace() {
                if let Some(rest) = part.strip_prefix('-') {
                    expect_old = rest.split(',').nth(1).unwrap_or("1").parse().unwrap_or(1);
                } else if let Some(rest) = part.strip_prefix('+') {
                    expect_new = rest.split(',').nth(1).unwrap_or("1").parse().unwrap_or(1);
                }
            }
            i += 1;
            let mut old_n = 0usize;
            let mut new_n = 0usize;
            while i < lines.len()
                && !lines[i].starts_with("@@")
                && !lines[i].starts_with("diff --git")
                && !lines[i].starts_with("[omitted")
            {
                let l = lines[i];
                if l.starts_with('+') && !l.starts_with("+++") {
                    new_n += 1;
                } else if l.starts_with('-') && !l.starts_with("---") {
                    old_n += 1;
                } else if !l.starts_with('\\') {
                    old_n += 1;
                    new_n += 1;
                }
                i += 1;
            }
            assert_eq!((old_n, new_n), (expect_old, expect_new), "hunk {header} in {out}");
            checked += 1;
        }
        assert!(checked >= 1, "{out}");
    }

    #[test]
    fn file_reads_are_not_rewritten_by_semantic_reducers() {
        let patch = "\
diff --git a/src/a.rs b/src/a.rs
index abc1234..def5678 100644
@@ -1,3 +1,3 @@
 ctx
-old
+new
";
        let cat = format_capped_run_measured_for_cmd(&mk_run(patch), Some("cat change.patch"), 64_000, true);
        assert!(!cat.lossy_reduced, "{}", cat.text);
        assert!(cat.text.contains("index abc1234"), "{}", cat.text);
        assert!(!cat.text.contains("[omitted generated"), "{}", cat.text);

        let pretty = "{\n  \"name\": \"payload\",\n  \"items\": [1, 2, 3]\n}\n";
        let head = format_capped_run_measured_for_cmd(
            &mk_run(pretty),
            Some("head -n 40 payload.json"),
            64_000,
            true,
        );
        assert!(!head.lossy_reduced, "{}", head.text);
        assert!(head.text.contains("  \"name\": \"payload\""), "{}", head.text);
        assert!(!head.text.contains("[full:"), "{}", head.text);

        let tail = format_capped_run_measured_for_cmd(&mk_run(pretty), Some("tail -n 20 data.json"), 64_000, true);
        assert!(!tail.lossy_reduced, "{}", tail.text);
        assert!(tail.text.contains("\"items\""), "{}", tail.text);

        let log = "\
warning: unused variable: `retry_budget`
  --> src/engine.rs:40:13
   |
40 |         let retry_budget = self.advance(attempt, frame);
   |             ^^^^^^^^^^^^^^^^ help: if this is intentional, prefix it with an underscore: `_retry_budget`
   |
   = note: `#[warn(unused_variables)]` on by default
";
        let sed = format_capped_run_measured_for_cmd(
            &mk_run(log),
            Some("sed -n '1,40p' build.log"),
            64_000,
            true,
        );
        assert!(!sed.lossy_reduced, "{}", sed.text);
        assert!(sed.text.contains("help:"), "{}", sed.text);
        assert!(sed.text.contains("40 |         let retry_budget"), "{}", sed.text);
        assert!(sed.text.contains("note:"), "{}", sed.text);
    }

    /// Removes the spill file named by `[full: ...]`, including when the test fails.
    struct SpillFile {
        path: Option<std::path::PathBuf>,
    }

    impl SpillFile {
        fn from_text(text: &str) -> Self {
            let path = text.split("[full: ").nth(1).and_then(|rest| {
                let end = rest.find(']')?;
                let raw = rest[..end].trim();
                if raw.is_empty() || raw == "unavailable" {
                    None
                } else {
                    Some(std::path::PathBuf::from(raw))
                }
            });
            Self { path }
        }
    }

    impl Drop for SpillFile {
        fn drop(&mut self) {
            if let Some(path) = self.path.take() {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    /// origin/main `digest::json_skeleton`: depth 4, 12 keys, 80-byte strings, pretty-printed.
    /// Used to check the over-cap jq frame does not grow past that baseline.
    fn origin_main_pretty_json_digest(text: &str) -> String {
        fn skeleton(val: &serde_json::Value, depth: usize) -> serde_json::Value {
            const MAX_DEPTH: usize = 4;
            const MAX_KEYS: usize = 12;
            const MAX_STR_BYTES: usize = 80;
            match val {
                serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
                    val.clone()
                }
                serde_json::Value::String(s) => {
                    if s.len() <= MAX_STR_BYTES {
                        serde_json::Value::String(s.clone())
                    } else {
                        let cut = floor_char_boundary(s, MAX_STR_BYTES - 1);
                        serde_json::Value::String(format!("{}…", &s[..cut]))
                    }
                }
                serde_json::Value::Array(arr) => {
                    if arr.is_empty() {
                        return serde_json::Value::Array(Vec::new());
                    }
                    if depth >= MAX_DEPTH {
                        return serde_json::Value::String(format!("[array: {} items]", arr.len()));
                    }
                    let sample_count = if arr[0].is_object() || arr[0].is_array() {
                        1
                    } else {
                        arr.len().min(3)
                    };
                    let mut out: Vec<serde_json::Value> = arr[..sample_count]
                        .iter()
                        .map(|item| skeleton(item, depth + 1))
                        .collect();
                    if arr.len() > sample_count {
                        out.push(serde_json::Value::String(format!(
                            "… (+{} more items)",
                            arr.len() - sample_count
                        )));
                    }
                    serde_json::Value::Array(out)
                }
                serde_json::Value::Object(map) => {
                    if depth >= MAX_DEPTH {
                        return serde_json::Value::String(format!("{{object: {} keys}}", map.len()));
                    }
                    let mut out = serde_json::Map::new();
                    for (k, v) in map.iter().take(MAX_KEYS) {
                        out.insert(k.clone(), skeleton(v, depth + 1));
                    }
                    if map.len() > MAX_KEYS {
                        out.insert(
                            "…".to_string(),
                            serde_json::Value::String(format!("+{} more keys", map.len() - MAX_KEYS)),
                        );
                    }
                    serde_json::Value::Object(out)
                }
            }
        }

        let trimmed = text.trim();
        let val: serde_json::Value = serde_json::from_str(trimmed).expect("json");
        let shape = match &val {
            serde_json::Value::Array(a) => format!("array({} items)", a.len()),
            serde_json::Value::Object(m) => format!("object({} keys)", m.len()),
            _ => "value".to_string(),
        };
        let pretty = serde_json::to_string_pretty(&skeleton(&val, 0)).expect("pretty");
        let total_bytes = text.len();
        let total_lines = text.lines().count().max(1);
        format!("[json {shape} · {total_bytes}B, {total_lines} lines]\n{pretty}")
    }

    #[test]
    fn jq_minify_keeps_every_array_element_when_it_fits() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/token_bench/project/data/payload.json");
        let raw = std::fs::read_to_string(&path).unwrap();
        let minified = minify_json_text(&raw);
        assert!(minified.len() < 64_000, "{}", minified.len());
        let run = mk_run(&raw);
        let out = format_capped_run_measured_for_cmd(&run, Some("jq . data/payload.json"), 64_000, true);
        assert!(!out.lossy_reduced, "{}", out.text);
        assert!(!out.spilled, "{}", out.text);
        assert!(!out.text.contains("[full:"), "{}", out.text);
        assert!(!out.text.contains("+39 more") && !out.text.contains("\"_more\""), "{}", out.text);
        let doc = out.text.lines().next().expect("minified document");
        let emitted: serde_json::Value = serde_json::from_str(doc).expect("minified json");
        let original: serde_json::Value = serde_json::from_str(&raw).expect("payload");
        assert_eq!(emitted, original);

        // Pretty JSON that minifies to more than 2 KB and still fits the 8.8 KB cap.
        let mut items = Vec::new();
        for i in 0..20 {
            items.push(serde_json::json!({
                "id": i,
                "name": format!("node-{i:02}"),
                "tags": ["alpha", "beta", "gamma", "delta"],
                "note": format!("node-note-{i:02}-{}", "p".repeat(90)),
            }));
        }
        let original = serde_json::Value::Array(items);
        let pretty = serde_json::to_string_pretty(&original).unwrap();
        let minified = minify_json_text(&pretty);
        assert!(minified.len() > 2_048, "minified {}", minified.len());
        assert!(minified.len() < 8_800, "minified {}", minified.len());
        assert!(pretty.len() > minified.len());
        let under = format_capped_run_measured_for_cmd(&mk_run(&pretty), Some("jq . small.json"), 8_800, true);
        assert!(!under.lossy_reduced, "{}", under.text);
        assert!(!under.spilled, "{}", under.text);
        assert!(!under.text.contains("[full:"), "{}", under.text);
        let doc = under.text.lines().next().expect("minified document");
        let emitted: serde_json::Value = serde_json::from_str(doc).expect("under-cap json");
        assert_eq!(emitted, original);
    }

    #[test]
    fn jq_over_cap_uses_compact_skeleton_not_chopped_json() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/token_bench/project/data/payload.json");
        let raw = std::fs::read_to_string(&path).unwrap();
        let minified = minify_json_text(&raw);
        assert!(
            minified.len() > 8_800,
            "fixture must overflow the hard cap once minified: {}",
            minified.len()
        );
        let run = mk_run(&raw);
        let capped = format_capped_run_measured_for_cmd(&run, Some("jq . data/payload.json"), 8_800, true);
        let _spill = SpillFile::from_text(&capped.text);
        assert!(capped.lossy_reduced && capped.spilled, "{}", capped.text);
        assert!(capped.text.contains("[full:"), "{}", capped.text);
        assert!(capped.text.contains("+39 more items"), "{}", capped.text);
        assert!(capped.text.contains("\"stream-node-00\""), "{}", capped.text);
        assert!(capped.text.contains("\"retry_policy\"") || capped.text.contains("retry_policy"), "{}", capped.text);
        assert!(!capped.text.contains("stream-node-39"), "{}", capped.text);
        assert!(!capped.text.contains("\"id\":39"), "{}", capped.text);
        let skeleton_line = capped
            .text
            .lines()
            .find(|line| line.starts_with('[') && line.ends_with(']') && line.contains("\"id\""))
            .expect("compact skeleton line");
        serde_json::from_str::<serde_json::Value>(skeleton_line).expect("skeleton must be valid JSON");
        assert!(capped.text.len() <= 8_800, "{}", capped.text.len());

        // origin/main framed this payload as a pretty depth-4 skeleton plus the timing footer.
        let main_body = origin_main_pretty_json_digest(&raw);
        let main_framed = format!("{}\n{}", main_body.trim_end_matches('\n'), run.timing_footer());
        assert!(
            capped.text.len() <= main_framed.len(),
            "over-cap jq is {} B, origin/main pretty skeleton is {} B\n{}",
            capped.text.len(),
            main_framed.len(),
            capped.text
        );
    }

    #[test]
    fn rg_deep_search_command_groups_and_cat_does_not() {
        let cmd = "rg -n \"retry|backoff|queue|cache|stream|attempt|fn |pub |self\" src tests vendor";
        let codec = classify_command_codec(cmd);
        assert_eq!(
            semantic_kind_for(Some(cmd), &codec, "src/engine.rs:1: retry\n"),
            Some(SemanticKind::SearchGrouped)
        );
        let grep_cmd = "grep -n \"retry|backoff\" src";
        let grep_codec = classify_command_codec(grep_cmd);
        assert_eq!(
            semantic_kind_for(Some(grep_cmd), &grep_codec, "src/engine.rs:1: retry\n"),
            Some(SemanticKind::SearchGrouped)
        );
        let files_cmd = "rg --files src";
        let files_codec = classify_command_codec(files_cmd);
        assert_eq!(
            semantic_kind_for(Some(files_cmd), &files_codec, "src/engine.rs\n"),
            Some(SemanticKind::PathList)
        );

        let body = "src/engine.rs:12: pub struct RetryPolicy\n";
        let cat = format_capped_run_measured_for_cmd(&mk_run(body), Some("cat hits.txt"), 8_800, true);
        assert!(!cat.lossy_reduced, "{}", cat.text);
        assert!(cat.text.contains("src/engine.rs:12:"), "{}", cat.text);
        assert!(!cat.text.contains("src/engine.rs ("), "{}", cat.text);
    }

    #[test]
    fn rg_sub_cap_output_groups_by_file_without_dropping_matches() {
        // ~3–7 KB of `file:line:text`. The deep-search fixture is ~39 KB; grouping's
        // 12 KB soft budget still exceeds the 8.8 KB hard cap, so that scenario
        // falls through to the generic cap. This size fits after grouping.
        let mut body = String::new();
        let mut counts = [0usize; 5];
        let mut n = 0usize;
        while body.len() < 4_500 {
            n += 1;
            let file = n % 5;
            counts[file] += 1;
            body.push_str(&format!(
                "src/mod_{file}/engine.rs:{n}: needle hit {n} padding-text-xxxxxx\n"
            ));
        }
        assert!(
            (3_000..7_000).contains(&body.len()),
            "synthetic rg body is {} B",
            body.len()
        );
        assert!(counts.iter().all(|c| *c > 0 && *c <= 48), "{counts:?}");

        let grouped = format_capped_run_measured_for_cmd(&mk_run(&body), Some("rg needle src"), 8_800, true);
        let _spill = SpillFile::from_text(&grouped.text);
        assert!(grouped.text.len() <= 8_800, "{}", grouped.text.len());
        assert!(
            grouped.text.len() < body.len(),
            "grouped {} B did not shrink raw {} B\n{}",
            grouped.text.len(),
            body.len(),
            grouped.text
        );
        assert!(!grouped.text.contains("truncated —"), "{}", grouped.text);
        for (file, count) in counts.iter().enumerate() {
            let header = format!("src/mod_{file}/engine.rs ({count})");
            assert!(grouped.text.contains(&header), "missing {header}\n{}", grouped.text);
            assert_eq!(
                grouped.text.matches(&format!("src/mod_{file}/engine.rs")).count(),
                1,
                "path repeated instead of grouped\n{}",
                grouped.text
            );
        }
        for hit in 1..=n {
            let needle = format!("needle hit {hit}");
            assert!(
                grouped.text.contains(&needle),
                "dropped {needle}\n{}",
                grouped.text
            );
        }

        let cat = format_capped_run_measured_for_cmd(&mk_run(&body), Some("cat hits.txt"), 8_800, true);
        assert!(!cat.lossy_reduced, "{}", cat.text);
        assert!(cat.text.contains("src/mod_0/engine.rs:5:"), "{}", cat.text);
        assert!(!cat.text.contains("src/mod_0/engine.rs ("), "{}", cat.text);
    }

    #[test]
    fn rg_dedup_does_not_hide_a_change_past_the_kept_window() {
        use crate::dedup::{hash_streams, CacheKey, OutputDedupCache};
        use std::time::{Duration, Instant};

        fn rg_body(changed: &str) -> String {
            let mut body = String::new();
            for i in 1..=60 {
                let text = if i == 55 { changed } else { "stable-hit" };
                body.push_str(&format!("src/engine.rs:{i}: {text}\n"));
            }
            body
        }
        let raw_a = rg_body("alpha-match-55");
        let raw_b = rg_body("beta-match-55-changed");
        let a = format_capped_run_measured_for_cmd(&mk_run(&raw_a), Some("rg stable-hit src"), 64_000, true);
        let b = format_capped_run_measured_for_cmd(&mk_run(&raw_b), Some("rg stable-hit src"), 64_000, true);
        assert!(a.lossy_reduced && b.lossy_reduced);
        assert_ne!(a.pre_reduce_hash, b.pre_reduce_hash);
        let preview_a = a.text.split("\n[full:").next().unwrap_or(a.text.as_str());
        let preview_b = b.text.split("\n[full:").next().unwrap_or(b.text.as_str());
        assert_eq!(preview_a, preview_b);
        assert!(!preview_a.contains("beta-match-55-changed"), "{}", a.text);
        assert!(raw_b.contains("beta-match-55-changed"));
        assert!(
            preview_a.contains("truncated — pass compact:false or read src/engine.rs"),
            "{}",
            a.text
        );

        let mut cache = OutputDedupCache::new();
        let key = CacheKey::new("rg stable-hit src", None, None);
        let now = Instant::now();
        let shown = preview_a;
        assert!(
            cache
                .present_with(key.clone(), 0, shown, a.pre_reduce_hash, true, now)
                .is_none()
        );
        let stub = cache.present_with(key.clone(), 0, shown, b.pre_reduce_hash, true, now);
        assert!(stub.is_none(), "changed match past the cap stubbed as {stub:?}");

        let mut fails = OutputDedupCache::new();
        let err = "FAILED\npanicked at src/lib.rs:3:1\n";
        let err_hash = hash_streams(err, "");
        assert!(fails.present_with(key.clone(), 1, err, err_hash, false, now).is_none());
        assert!(
            fails.present_with(key.clone(), 1, err, err_hash, false, now).is_none(),
            "non-zero exit must not stub"
        );

        let mut aged = OutputDedupCache::new();
        let same = "identical body line\n".repeat(40);
        let same_hash = hash_streams(&same, "");
        assert!(aged.present_with(key.clone(), 0, &same, same_hash, false, now).is_none());
        let fresh = aged.present_with(key.clone(), 0, &same, same_hash, false, now).expect("in-window exact repeat");
        assert!(fresh.contains("compact:false"), "{fresh}");
        let expired = aged.present_with(
            key.clone(),
            0,
            &same,
            same_hash,
            false,
            now + Duration::from_secs(301),
        );
        assert!(expired.is_none(), "ttl expiry stubbed as {expired:?}");

        let mut distant = OutputDedupCache::new();
        assert!(distant.present_with(key.clone(), 0, &same, same_hash, false, now).is_none());
        for n in 0..8 {
            let other = CacheKey::new(&format!("other-cmd-{n}"), None, None);
            let _ = distant.present_with(other, 0, "x\n", n as u64, false, now);
        }
        let too_far = distant.present_with(key, 0, &same, same_hash, false, now);
        assert!(too_far.is_none(), "turn distance stubbed as {too_far:?}");
    }

    #[test]
    fn batch_does_not_collapse_failing_jobs() {
        let jobs = vec![
            BatchJob { id: None, cmd: "echo boom".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec![], reserve_output_bytes: None },
            BatchJob { id: None, cmd: "echo boom2".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec![], reserve_output_bytes: None },
            BatchJob { id: None, cmd: "echo ok".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec![], reserve_output_bytes: None },
        ];
        let mut fail = mk_run("boom\n");
        fail.exit_code = 1;
        let mut fail2 = mk_run("boom\n");
        fail2.exit_code = 2;
        let mut ok = mk_run("boom\n");
        ok.exit_code = 0;
        let batch = BatchOutput {
            results: vec![Ok(fail), Ok(fail2), Ok(ok)],
            total_elapsed_ms: 4,
        };
        let out = format_budgeted_batch(&batch, &jobs, 8_000, false);
        assert!(!out.contains("[same as #"), "{out}");
        assert_eq!(out.lines().filter(|l| *l == "boom").count(), 3, "{out}");
    }
}
