//! Presentation-layer repeat-output dedup for MCP `run`.
//!
//! The command is always executed fresh. This cache only decides how the
//! fresh text is presented. Identity is the pre-reduce raw output, so two
//! searches that collapse to the same preview after a lossy reducer do not
//! report `[unchanged]`. Non-zero exits are never stubbed or delta-collapsed.
//! An entry is eligible only when it is both recent (`<= 8` calls) and young
//! (`<= 300s`). Myers diffs run on a cloned prior body, never while the
//! caller's `Mutex` is held.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::diff::{compute_diff_ops_with_mode, DiffOp, WhitespaceMode};

pub const DEDUP_CAPACITY: usize = 64;
pub const DEDUP_MAX_RETAINED_BYTES: usize = 2 * 1024 * 1024;
pub const DELTA_MIN_BODY_BYTES: usize = 512;
pub const DEDUP_MAX_TURN_DISTANCE: u64 = 8;
pub const DEDUP_TTL: Duration = Duration::from_secs(300);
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

/// FNV-1a over stdout then stderr. Process-stable, used only to tell two
/// raw command outputs apart inside one MCP server lifetime.
pub fn hash_streams(stdout: &str, stderr: &str) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for b in stdout.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h ^= 0xff;
    h = h.wrapping_mul(0x100000001b3);
    for b in stderr.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[derive(Clone, Debug)]
struct Entry {
    key: CacheKey,
    call_no: u64,
    exit_code: i32,
    text: Arc<str>,
    pre_hash: u64,
    at: Instant,
}

/// Prior body cloned out from under the cache lock. Diff it after the guard drops.
#[derive(Clone, Debug)]
pub struct CachedOutput {
    pub call_no: u64,
    pub exit_code: i32,
    pub text: Arc<str>,
    pub pre_hash: u64,
    pub at: Instant,
}

/// What the caller should show. Computed with no cache lock held.
#[derive(Clone, Debug)]
pub enum DedupDecision {
    Full,
    Replace(String),
}

/// Ring-buffer cache of the last raw output per [`CacheKey`].
/// The `Mutex` in `FastshMcp` must cover only [`lookup`] / [`commit`],
/// never [`plan`] (which may run a Myers diff).
#[derive(Debug)]
pub struct OutputDedupCache {
    entries: VecDeque<Entry>,
    call_seq: u64,
}

impl Default for OutputDedupCache {
    fn default() -> Self {
        Self::new()
    }
}

impl OutputDedupCache {
    pub fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            call_seq: 0,
        }
    }

    #[cfg(test)]
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    pub fn retained_bytes(&self) -> usize {
        self.entries.iter().map(|e| e.text.len()).sum()
    }

    pub fn call_seq(&self) -> u64 {
        self.call_seq
    }

    /// Clone the prior entry for `key`. Cheap: the body is an `Arc`.
    pub fn lookup(&self, key: &CacheKey) -> Option<CachedOutput> {
        self.entries.iter().rev().find(|e| &e.key == key).map(|e| CachedOutput {
            call_no: e.call_no,
            exit_code: e.exit_code,
            text: Arc::clone(&e.text),
            pre_hash: e.pre_hash,
            at: e.at,
        })
    }

    /// Record `text` as the latest output for `key`. A single body larger
    /// than the retained budget is never cached.
    #[cfg(test)]
    pub fn store(&mut self, key: CacheKey, exit_code: i32, text: &str, pre_hash: u64) {
        self.commit(key, exit_code, text, pre_hash, Instant::now());
    }

    pub fn commit(
        &mut self,
        key: CacheKey,
        exit_code: i32,
        text: &str,
        pre_hash: u64,
        now: Instant,
    ) {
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
            text: Arc::from(text),
            pre_hash,
            at: now,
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

    /// Decide the presentation. `next_seq` is the call number [`commit`] will
    /// assign (`call_seq + 1` before that commit). Myers work happens here.
    pub fn plan(
        prior: Option<&CachedOutput>,
        next_seq: u64,
        now: Instant,
        exit_code: i32,
        text: &str,
        pre_hash: u64,
        lossy: bool,
    ) -> DedupDecision {
        let Some(prev) = prior else {
            return DedupDecision::Full;
        };
        // Failures always travel in full. A success is not collapsed against
        // a previous failure either: the exit change is the information.
        if exit_code != 0 || prev.exit_code != 0 {
            return DedupDecision::Full;
        }
        if now.saturating_duration_since(prev.at) > DEDUP_TTL {
            return DedupDecision::Full;
        }
        if next_seq.saturating_sub(prev.call_no) > DEDUP_MAX_TURN_DISTANCE {
            return DedupDecision::Full;
        }
        if prev.pre_hash == pre_hash {
            return DedupDecision::Replace(format!(
                "[unchanged from call #{} — identical {} B, exit {}; pass compact:false for full]",
                prev.call_no,
                text.len(),
                exit_code
            ));
        }
        // A lossy reducer already dropped part of the body. A line delta of
        // that preview can hide a change outside the kept window.
        if lossy || text.len() <= DELTA_MIN_BODY_BYTES {
            return DedupDecision::Full;
        }
        if let Some((delta, deleted, inserted)) = render_line_delta(&prev.text, text) {
            let full = format!(
                "[delta vs call #{}: -{deleted}/+{inserted} lines; pass compact:false for full]\n{delta}",
                prev.call_no
            );
            if full.len() * 100 < text.len() * DELTA_MAX_FRACTION_PCT {
                return DedupDecision::Replace(full);
            }
        }
        DedupDecision::Full
    }

    /// Test/helper path: lookup, plan, and commit with no mutex involved.
    #[cfg(test)]
    pub fn present(&mut self, key: CacheKey, exit_code: i32, text: &str) -> Option<String> {
        self.present_with(
            key,
            exit_code,
            text,
            hash_streams(text, ""),
            false,
            Instant::now(),
        )
    }

    #[cfg(test)]
    pub fn present_with(
        &mut self,
        key: CacheKey,
        exit_code: i32,
        text: &str,
        pre_hash: u64,
        lossy: bool,
        now: Instant,
    ) -> Option<String> {
        let prior = self.lookup(&key);
        let next_seq = self.call_seq + 1;
        let decision = Self::plan(
            prior.as_ref(),
            next_seq,
            now,
            exit_code,
            text,
            pre_hash,
            lossy,
        );
        self.commit(key, exit_code, text, pre_hash, now);
        match decision {
            DedupDecision::Full => None,
            DedupDecision::Replace(note) => Some(note),
        }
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

    fn unchanged_note(call: u64, text: &str) -> String {
        format!(
            "[unchanged from call #{call} — identical {} B, exit 0; pass compact:false for full]",
            text.len()
        )
    }

    #[test]
    fn exact_repeat_collapses_to_unchanged_note() {
        let mut cache = OutputDedupCache::new();
        let text = body(80, "same");
        assert!(cache.present(key("ls"), 0, &text).is_none());
        let note = cache.present(key("ls"), 0, &text).expect("exact repeat");
        assert_eq!(note, unchanged_note(1, &text));
        assert!(note.contains("compact:false"), "{note}");
        assert!(note.len() < text.len() / 10);
        let note3 = cache.present(key("ls"), 0, &text).expect("exact repeat 3");
        assert!(note3.starts_with("[unchanged from call #2 "), "{note3}");
        assert!(note3.contains("compact:false"), "{note3}");
    }

    #[test]
    fn exact_repeat_of_failure_is_not_stubbed() {
        let mut cache = OutputDedupCache::new();
        let text = body(20, "err");
        assert!(cache.present(key("boom"), 1, &text).is_none());
        assert!(
            cache.present(key("boom"), 1, &text).is_none(),
            "non-zero exit must keep the full body"
        );
    }

    #[test]
    fn near_repeat_success_collapses_to_delta() {
        let mut cache = OutputDedupCache::new();
        let mut new_text = body(40, "row");
        assert!(cache.present(key("cat f"), 0, &new_text).is_none());
        new_text = new_text.replacen("row line 010", "row line X10", 1);
        let delta = cache.present(key("cat f"), 0, &new_text).expect("delta");
        assert!(
            delta.starts_with("[delta vs call #1: -1/+1 lines; pass compact:false for full]"),
            "{delta}"
        );
        assert!(delta.contains("compact:false"), "{delta}");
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
        let mut cache = OutputDedupCache::new();
        assert!(cache.present(key("make"), 1, &body(40, "err")).is_none());
        let changed = body(40, "err").replacen("err line 005", "err line Z05", 1);
        assert!(cache.present(key("make"), 1, &changed).is_none());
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
        let other_cwd = CacheKey::new("ls a", Some("c:/other"), None);
        assert!(cache.present(other_cwd, 0, &text).is_none());
        let same_cwd = CacheKey::new("  ls a  ", Some("c:\\REPO"), None);
        assert!(cache.present(same_cwd, 0, &text).is_some());
    }

    #[test]
    fn store_refresh_updates_reference_call() {
        let mut cache = OutputDedupCache::new();
        let text = body(20, "same");
        let hash = hash_streams(&text, "");
        assert!(cache.present(key("ls"), 0, &text).is_none());
        cache.store(key("ls"), 0, &text, hash);
        let note = cache.present(key("ls"), 0, &text).expect("exact repeat");
        assert!(note.starts_with("[unchanged from call #2 "), "{note}");
        assert!(note.contains("compact:false"), "{note}");
    }

    #[test]
    fn capacity_evicts_oldest_entries() {
        let mut cache = OutputDedupCache::new();
        let text = body(10, "cap");
        let hash = hash_streams(&text, "");
        for i in 0..(DEDUP_CAPACITY + 6) {
            cache.store(CacheKey::new(&format!("cmd{i}"), None, None), 0, &text, hash);
        }
        assert_eq!(cache.entry_count(), DEDUP_CAPACITY);
        assert!(cache
            .present(CacheKey::new("cmd0", None, None), 0, &text)
            .is_none());
        let newest = format!("cmd{}", DEDUP_CAPACITY + 5);
        assert!(cache
            .present(CacheKey::new(&newest, None, None), 0, &text)
            .is_some());
    }

    #[test]
    fn retained_byte_cap_evicts_and_rejects_oversized_bodies() {
        let mut cache = OutputDedupCache::new();
        let big = "a".repeat(1_200_000);
        let hash = hash_streams(&big, "");
        cache.store(CacheKey::new("one", None, None), 0, &big, hash);
        cache.store(CacheKey::new("two", None, None), 0, &big, hash);
        assert!(cache.retained_bytes() <= DEDUP_MAX_RETAINED_BYTES);
        assert_eq!(cache.entry_count(), 1);
        let oversized = "b".repeat(DEDUP_MAX_RETAINED_BYTES + 1);
        cache.store(
            CacheKey::new("three", None, None),
            0,
            &oversized,
            hash_streams(&oversized, ""),
        );
        assert_eq!(cache.entry_count(), 1);
    }

    #[test]
    fn utf8_multibyte_delta_and_truncation_are_safe() {
        let mut old = body(30, "ligne");
        old.push_str("héllo 🌍 ünïcodé テキスト\n");
        let new_text = old.replacen("ligne line 003", "lïgne 🌍 line 003", 1);
        let mut cache = OutputDedupCache::new();
        assert!(cache.present(key("cat f"), 0, &old).is_none());
        let delta = cache.present(key("cat f"), 0, &new_text).expect("delta");
        assert!(delta.contains("🌍"), "{delta}");
        let cut = safe_truncate("héllo🌍world", 7);
        assert!(cut.starts_with("héllo"));
        assert!(std::str::from_utf8(cut.as_bytes()).is_ok());
        assert!(cut.len() < "héllo🌍world".len());
    }

    #[test]
    fn truncated_preview_with_a_different_raw_hash_is_not_unchanged() {
        // Two rg runs whose reducer kept the same first hits while a later
        // hit changed. The presented text matches; the raw output does not.
        let mut cache = OutputDedupCache::new();
        let shown = "src/a.rs (4)\nL1: hit one\nL2: hit two\nL3: hit three\nL4: hit four\n";
        let t0 = Instant::now();
        assert!(cache
            .present_with(key("rg needle"), 0, shown, 0x1111, true, t0)
            .is_none());
        let second = cache.present_with(key("rg needle"), 0, shown, 0x2222, true, t0);
        assert!(
            second.is_none(),
            "changed raw output must not collapse to unchanged: {second:?}"
        );
    }

    #[test]
    fn identical_raw_hash_still_stubs_and_names_the_bypass() {
        let mut cache = OutputDedupCache::new();
        let shown = "src/a.rs (4)\nL1: hit\n";
        let t0 = Instant::now();
        assert!(cache
            .present_with(key("rg needle"), 0, shown, 0xabcd, true, t0)
            .is_none());
        let note = cache
            .present_with(key("rg needle"), 0, shown, 0xabcd, true, t0)
            .expect("identical raw");
        assert!(note.contains("compact:false"), "{note}");
        assert!(note.contains("exit 0"), "{note}");
    }

    #[test]
    fn entries_older_than_turn_or_ttl_window_are_not_stubbed() {
        let mut cache = OutputDedupCache::new();
        let text = body(20, "same");
        let hash = hash_streams(&text, "");
        let t0 = Instant::now();
        assert!(cache
            .present_with(key("rg"), 0, &text, hash, false, t0)
            .is_none());

        let mut aged = OutputDedupCache::new();
        assert!(aged
            .present_with(key("rg"), 0, &text, hash, false, t0)
            .is_none());
        assert!(
            aged.present_with(
                key("rg"),
                0,
                &text,
                hash,
                false,
                t0 + DEDUP_TTL + Duration::from_secs(1),
            )
            .is_none(),
            "ttl expiry must show the full body"
        );

        // Eight later calls on other keys push the original outside the window.
        for i in 0..DEDUP_MAX_TURN_DISTANCE {
            cache.present_with(
                CacheKey::new(&format!("other{i}"), None, None),
                0,
                "other output that is long enough to store in the ring buffer entry!!\n",
                1000 + i,
                false,
                t0,
            );
        }
        assert!(
            cache
                .present_with(key("rg"), 0, &text, hash, false, t0)
                .is_none(),
            "turn distance above {DEDUP_MAX_TURN_DISTANCE} must not stub"
        );
    }

    #[test]
    fn plan_does_not_require_the_cache_lock() {
        // The Myers decision is a pure function of a cloned prior.
        let mut cache = OutputDedupCache::new();
        let old = body(40, "row");
        let now = Instant::now();
        cache.present_with(key("cat f"), 0, &old, hash_streams(&old, ""), false, now);
        let prior = cache.lookup(&key("cat f")).expect("stored");
        let new_text = old.replacen("row line 010", "row line X10", 1);
        let decision = OutputDedupCache::plan(
            Some(&prior),
            cache.call_seq() + 1,
            now,
            0,
            &new_text,
            hash_streams(&new_text, ""),
            false,
        );
        match decision {
            DedupDecision::Replace(note) => {
                assert!(note.contains("compact:false"), "{note}");
                assert!(note.contains("+row line X10"), "{note}");
            }
            DedupDecision::Full => panic!("expected a delta computed off the lock"),
        }
    }
}
