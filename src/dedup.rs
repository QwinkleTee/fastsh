//! Presentation-layer repeat-output dedup for MCP `run`.
//!
//! The command is always executed fresh by the caller; this cache only
//! decides how the fresh formatted text is presented. Identical repeats
//! collapse to a one-line note and near repeats (success only) collapse
//! to a compact line delta when that delta is much smaller than the
//! full body. Failures are never delta-collapsed.

use std::collections::VecDeque;

use crate::diff::{compute_diff_ops_with_mode, DiffOp, WhitespaceMode};

pub const DEDUP_CAPACITY: usize = 64;
pub const DEDUP_MAX_RETAINED_BYTES: usize = 2 * 1024 * 1024;
pub const DELTA_MIN_BODY_BYTES: usize = 512;
const DELTA_MAX_FRACTION_PCT: usize = 45;
const DELTA_CONTEXT_LINES: usize = 2;
const DELTA_MAX_LINE_BYTES: usize = 512;

/// Normalized identity of a repeatable command invocation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheKey {
    cmd: String,
    cwd: String,
    root: String,
}

impl CacheKey {
    pub fn new(cmd: &str, cwd: Option<&str>, root: Option<&str>) -> Self {
        Self {
            cmd: cmd.trim().to_string(),
            cwd: normalize_path(cwd.unwrap_or("")),
            root: normalize_path(root.unwrap_or("")),
        }
    }
}

fn normalize_path(raw: &str) -> String {
    raw.trim().replace('\\', "/").to_ascii_lowercase()
}

#[derive(Clone, Debug)]
struct Entry {
    key: CacheKey,
    call_no: u64,
    exit_code: i32,
    text: String,
}

/// Ring-buffer cache of the last presented output per [`CacheKey`].
/// Guarded by a `Mutex` in `FastshMcp`; never held across `.await`.
#[derive(Debug, Default)]
pub struct OutputDedupCache {
    entries: VecDeque<Entry>,
    call_seq: u64,
}

impl OutputDedupCache {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    pub fn retained_bytes(&self) -> usize {
        self.entries.iter().map(|e| e.text.len()).sum()
    }

    /// Record `text` as the latest output for `key`, evicting oldest
    /// entries past capacity / retained-byte bounds. A single body
    /// larger than the whole retained budget is never cached.
    pub fn store(&mut self, key: CacheKey, exit_code: i32, text: &str) {
        if text.len() > DEDUP_MAX_RETAINED_BYTES {
            return;
        }
        self.call_seq += 1;
        let call_no = self.call_seq;
        if let Some(pos) = self.entries.iter().rposition(|e| e.key == key) {
            self.entries.remove(pos);
        }
        self.entries.push_back(Entry {
            key,
            call_no,
            exit_code,
            text: text.to_string(),
        });
        self.evict_overflow();
    }

    fn evict_overflow(&mut self) {
        while self.entries.len() > DEDUP_CAPACITY
            || self.retained_bytes() > DEDUP_MAX_RETAINED_BYTES
        {
            if self.entries.pop_front().is_none() {
                break;
            }
        }
    }

    /// Compare freshly produced `text` against the last entry for `key`.
    /// Returns replacement presentation text when the repeat collapses
    /// (byte-identical, or a compact success delta); `None` means the
    /// caller must show the full fresh text. Either way the fresh text
    /// becomes the cached entry for `key` (except that an identical
    /// repeat keeps its body and only advances the call number).
    pub fn present(&mut self, key: CacheKey, exit_code: i32, text: &str) -> Option<String> {
        let prev = self
            .entries
            .iter()
            .rev()
            .find(|e| e.key == key)
            .map(|e| (e.call_no, e.exit_code, e.text.clone()));

        let Some((prev_call, prev_exit, prev_text)) = prev else {
            self.store(key, exit_code, text);
            return None;
        };

        if prev_exit == exit_code && prev_text == text {
            self.call_seq += 1;
            let call_no = self.call_seq;
            if let Some(pos) = self.entries.iter().rposition(|e| e.key == key) {
                let mut entry = self.entries.remove(pos).expect("entry present");
                entry.call_no = call_no;
                self.entries.push_back(entry);
            }
            return Some(format!(
                "[unchanged from call #{prev_call} — identical {} B, exit {}]",
                text.len(),
                exit_code
            ));
        }

        if exit_code == 0 && prev_exit == 0 && text.len() > DELTA_MIN_BODY_BYTES {
            if let Some((delta, deleted, inserted)) = render_line_delta(&prev_text, text) {
                let full = format!(
                    "[delta vs call #{prev_call}: -{deleted}/+{inserted} lines]\n{delta}"
                );
                if full.len() * 100 < text.len() * DELTA_MAX_FRACTION_PCT {
                    self.store(key, exit_code, text);
                    return Some(full);
                }
            }
        }

        self.store(key, exit_code, text);
        None
    }
}

/// Truncate to at most `max_bytes` without splitting a UTF-8 codepoint.
fn safe_truncate(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

#[derive(Clone, Copy)]
enum DeltaLine<'a> {
    Ctx(&'a str),
    Del(&'a str),
    Ins(&'a str),
}

impl DeltaLine<'_> {
    fn is_change(self) -> bool {
        !matches!(self, Self::Ctx(_))
    }
    fn old_counts(self) -> (usize, usize) {
        match self {
            Self::Ctx(_) => (1, 1),
            Self::Del(_) => (1, 0),
            Self::Ins(_) => (0, 1),
        }
    }
    fn render(self, out: &mut String) {
        let (prefix, line) = match self {
            Self::Ctx(line) => (' ', line),
            Self::Del(line) => ('-', line),
            Self::Ins(line) => ('+', line),
        };
        out.push(prefix);
        out.push_str(&safe_truncate(line, DELTA_MAX_LINE_BYTES));
        out.push('\n');
    }
}

/// Unified-style hunks (2 context lines) between `old` and `new`.
/// Returns `(hunks, deleted_lines, inserted_lines)`.
fn render_line_delta(old: &str, new: &str) -> Option<(String, usize, usize)> {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let ops = compute_diff_ops_with_mode(
        &owned_lines(&old_lines),
        &owned_lines(&new_lines),
        false,
        WhitespaceMode::Exact,
    );
    let mut items: Vec<DeltaLine<'_>> = Vec::new();
    let mut deleted = 0usize;
    let mut inserted = 0usize;
    for op in ops {
        match op {
            DiffOp::Equal(a, _) => items.push(DeltaLine::Ctx(old_lines[a])),
            DiffOp::Delete(a) => {
                items.push(DeltaLine::Del(old_lines[a]));
                deleted += 1;
            }
            DiffOp::Insert(b) => {
                items.push(DeltaLine::Ins(new_lines[b]));
                inserted += 1;
            }
        }
    }
    if deleted == 0 && inserted == 0 {
        return None;
    }

    // Hunk ranges over `items`, expanded by context and merged when close.
    let mut hunks: Vec<(usize, usize)> = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        if !item.is_change() {
            continue;
        }
        let start = idx.saturating_sub(DELTA_CONTEXT_LINES);
        let end = (idx + 1 + DELTA_CONTEXT_LINES).min(items.len());
        match hunks.last_mut() {
            Some((_, last_end)) if start <= *last_end => *last_end = end.max(*last_end),
            _ => hunks.push((start, end)),
        }
    }

    let mut out = String::new();
    for (start, end) in hunks {
        let (mut old_start, mut new_start) = (0usize, 0usize);
        for item in &items[..start] {
            let (o, n) = item.old_counts();
            old_start += o;
            new_start += n;
        }
        let (mut old_count, mut new_count) = (0usize, 0usize);
        for item in &items[start..end] {
            let (o, n) = item.old_counts();
            old_count += o;
            new_count += n;
        }
        out.push_str(&format!(
            "@@ -{},{} +{},{} @@\n",
            old_start + 1,
            old_count,
            new_start + 1,
            new_count
        ));
        for item in &items[start..end] {
            item.render(&mut out);
        }
    }
    Some((out, deleted, inserted))
}

fn owned_lines(lines: &[&str]) -> Vec<String> {
    lines.iter().map(|l| (*l).to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(cmd: &str) -> CacheKey {
        CacheKey::new(cmd, Some("C:\\repo"), None)
    }

    fn body(lines: usize, tag: &str) -> String {
        (0..lines)
            .map(|i| format!("{tag} line {i:03} padding-padding\n"))
            .collect()
    }

    #[test]
    fn exact_repeat_collapses_to_unchanged_note() {
        let mut cache = OutputDedupCache::new();
        let text = body(20, "same");
        assert!(cache.present(key("ls"), 0, &text).is_none());
        let note = cache.present(key("ls"), 0, &text).expect("exact repeat");
        assert_eq!(
            note,
            format!("[unchanged from call #1 — identical {} B, exit 0]", text.len())
        );
        assert!(note.len() < text.len() / 10);
        // Third identical call references the second call number.
        let note3 = cache.present(key("ls"), 0, &text).expect("exact repeat 3");
        assert!(note3.starts_with("[unchanged from call #2 "), "{note3}");
    }

    #[test]
    fn exact_repeat_of_failure_collapses_but_keeps_exit_visible() {
        let mut cache = OutputDedupCache::new();
        let text = body(20, "err");
        assert!(cache.present(key("boom"), 1, &text).is_none());
        let note = cache.present(key("boom"), 1, &text).expect("exact repeat");
        assert!(note.contains("exit 1"), "{note}");
    }

    #[test]
    fn near_repeat_success_collapses_to_delta() {
        let mut cache = OutputDedupCache::new();
        let mut new_text = body(40, "row");
        assert!(cache.present(key("cat f"), 0, &new_text).is_none());
        new_text = new_text.replacen("row line 010", "row line X10", 1);
        let delta = cache.present(key("cat f"), 0, &new_text).expect("delta");
        assert!(delta.starts_with("[delta vs call #1: -1/+1 lines]"), "{delta}");
        assert!(delta.contains("-row line 010"), "{delta}");
        assert!(delta.contains("+row line X10"), "{delta}");
        assert!(delta.len() * 100 < new_text.len() * 45, "{delta}");
    }

    #[test]
    fn near_repeat_below_delta_min_body_is_not_collapsed() {
        let mut cache = OutputDedupCache::new();
        let text = "alpha\nbeta\ngamma\n";
        assert!(cache.present(key("echo"), 0, text).is_none());
        assert!(cache.present(key("echo"), 0, "alpha\nbeta\ndelta\n").is_none());
    }

    #[test]
    fn large_change_is_not_collapsed_to_delta() {
        let mut cache = OutputDedupCache::new();
        assert!(cache.present(key("cat f"), 0, &body(40, "old")).is_none());
        assert!(cache.present(key("cat f"), 0, &body(40, "new")).is_none());
    }

    #[test]
    fn failures_are_never_delta_collapsed() {
        // Non-zero fresh exit, small change vs previous non-zero exit.
        let mut cache = OutputDedupCache::new();
        assert!(cache.present(key("make"), 1, &body(40, "err")).is_none());
        let changed = body(40, "err").replacen("err line 005", "err line Z05", 1);
        assert!(cache.present(key("make"), 1, &changed).is_none());
        // Previous success, fresh failure with a small change.
        let mut cache2 = OutputDedupCache::new();
        assert!(cache2.present(key("make"), 0, &body(40, "ok")).is_none());
        let changed2 = body(40, "ok").replacen("ok line 005", "ok line Z05", 1);
        assert!(cache2.present(key("make"), 1, &changed2).is_none());
    }

    #[test]
    fn different_key_is_not_compared() {
        let mut cache = OutputDedupCache::new();
        let text = body(20, "same");
        assert!(cache.present(key("ls a"), 0, &text).is_none());
        assert!(cache.present(key("ls b"), 0, &text).is_none());
        // cwd is part of the key (slash/case normalized).
        let other_cwd = CacheKey::new("ls a", Some("c:/other"), None);
        assert!(cache.present(other_cwd, 0, &text).is_none());
        let same_cwd = CacheKey::new("  ls a  ", Some("c:\\REPO"), None);
        assert!(cache.present(same_cwd, 0, &text).is_some());
    }

    #[test]
    fn store_refresh_updates_reference_call() {
        // `compact: false` bypass path in the handler calls `store`
        // directly and shows the full text; the next identical repeat
        // must reference that refreshed call.
        let mut cache = OutputDedupCache::new();
        let text = body(20, "same");
        assert!(cache.present(key("ls"), 0, &text).is_none()); // call #1
        cache.store(key("ls"), 0, &text); // call #2 (forced full output)
        let note = cache.present(key("ls"), 0, &text).expect("exact repeat");
        assert!(note.starts_with("[unchanged from call #2 "), "{note}");
    }

    #[test]
    fn capacity_evicts_oldest_entries() {
        let mut cache = OutputDedupCache::new();
        let text = body(10, "cap");
        for i in 0..(DEDUP_CAPACITY + 6) {
            cache.store(CacheKey::new(&format!("cmd{i}"), None, None), 0, &text);
        }
        assert_eq!(cache.entry_count(), DEDUP_CAPACITY);
        // Oldest key was evicted: presenting it again is a first sighting.
        assert!(cache
            .present(CacheKey::new("cmd0", None, None), 0, &text)
            .is_none());
        // Newest key still collapses.
        let newest = format!("cmd{}", DEDUP_CAPACITY + 5);
        assert!(cache
            .present(CacheKey::new(&newest, None, None), 0, &text)
            .is_some());
    }

    #[test]
    fn retained_byte_cap_evicts_and_rejects_oversized_bodies() {
        let mut cache = OutputDedupCache::new();
        let big = "a".repeat(1_200_000);
        cache.store(CacheKey::new("one", None, None), 0, &big);
        cache.store(CacheKey::new("two", None, None), 0, &big);
        assert!(cache.retained_bytes() <= DEDUP_MAX_RETAINED_BYTES);
        assert_eq!(cache.entry_count(), 1);
        let oversized = "b".repeat(DEDUP_MAX_RETAINED_BYTES + 1);
        cache.store(CacheKey::new("three", None, None), 0, &oversized);
        assert_eq!(cache.entry_count(), 1);
    }

    #[test]
    fn utf8_multibyte_delta_and_truncation_are_safe() {
        let mut old = body(30, "ligne");
        old.push_str("héllo 🌍 ünïcodé テキスト\n");
        let mut new_text = old.clone();
        new_text = new_text.replacen("ligne line 003", "lïgne 🌍 line 003", 1);
        let mut cache = OutputDedupCache::new();
        assert!(cache.present(key("cat f"), 0, &old).is_none());
        let delta = cache.present(key("cat f"), 0, &new_text).expect("delta");
        assert!(delta.contains("🌍"), "{delta}");
        // Truncation never splits a codepoint.
        let cut = safe_truncate("héllo🌍world", 7);
        assert!(cut.starts_with("héllo"));
        assert!(std::str::from_utf8(cut.as_bytes()).is_ok());
        assert!(cut.len() < "héllo🌍world".len());
    }
}
