//! Function previews for retained rg examples. The matcher owns hit selection.
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hash::{DefaultHasher, Hasher};
use std::sync::{Arc, OnceLock};

use parking_lot::Mutex;
use std::fmt::Write as _;
use std::path::Path;

use super::Example;

const MAX_SOURCE: usize = 1024 * 1024;
const MAX_LINES: usize = 32_768;
const _: () = assert!(MAX_LINES <= u16::MAX as usize);
const MAX_CONTEXT: usize = 6144;

type Spans = Arc<Vec<(u16, u16)>>;

const CACHE_BYTES: usize = 8 * 1024 * 1024;
const CACHE_ENTRIES: usize = 128;

#[derive(Default)]
pub(crate) struct ScopeCache(Mutex<VecDeque<Arc<Snapshot>>>);

// Only parser results are reusable. Matching, hit selection and preview text
// always use the current walk. No cached paths, hit lists or rendered blocks.
struct Snapshot {
    hash: u64,
    ext: Box<str>,
    bytes: Box<[u8]>,
    // One-based end (zero for no body) and work charged to the scan budget.
    ends: Box<[OnceLock<(u16, u16)>]>,
    python: OnceLock<Vec<bool>>,
    owners: OnceLock<Spans>,
}

impl Snapshot {
    fn charge(&self) -> usize {
        // Reserve for both lazy tables even before they are materialized.
        std::mem::size_of::<Self>()
            + self.bytes.len()
            + self.ext.len()
            + std::mem::size_of_val(&*self.ends)
            + self.ends.len() * (std::mem::size_of::<(u16, u16)>() + 1)
    }
}

impl ScopeCache {
    pub(crate) fn clear(&self) {
        self.0.lock().clear();
    }

    fn lookup(&self, source: &Source, lines: usize) -> Arc<Snapshot> {
        let mut hash = DefaultHasher::new();
        hash.write(&source.bytes);
        self.lookup_hash(source, lines, hash.finish())
    }

    fn lookup_hash(&self, source: &Source, lines: usize, hash: u64) -> Arc<Snapshot> {
        let candidate = {
            let mut entries = self.0.lock();
            entries
                .iter()
                .position(|s| {
                    s.hash == hash && *s.ext == *source.ext && s.bytes.len() == source.bytes.len()
                })
                .map(|i| {
                    let hit = entries.remove(i).unwrap();
                    entries.push_front(hit.clone());
                    hit
                })
        };
        // The hash is only a lookup hint. Compare all the decoded bytes outside
        // the lock, even for same-size rewrites with a restored timestamp.
        if let Some(hit) = candidate {
            if *hit.bytes == *source.bytes {
                return hit;
            }
        }
        let snapshot = Arc::new(Snapshot {
            hash,
            ext: source.ext.as_str().into(),
            bytes: source.bytes.as_slice().into(),
            ends: (0..lines).map(|_| OnceLock::new()).collect(),
            python: OnceLock::new(),
            owners: OnceLock::new(),
        });
        let mut entries = self.0.lock();
        // A worker may have inserted the same source while we allocated.
        // Reuse its OnceLocks. Collisions can coexist within the LRU.
        if let Some(existing) = entries
            .iter()
            .find(|s| s.hash == hash && s.ext == snapshot.ext && s.bytes == snapshot.bytes)
        {
            return existing.clone();
        }
        let mut charge = snapshot.charge() + entries.iter().map(|s| s.charge()).sum::<usize>();
        while entries.len() >= CACHE_ENTRIES || charge > CACHE_BYTES {
            let Some(old) = entries.pop_back() else {
                return snapshot;
            };
            charge -= old.charge();
        }
        entries.push_front(snapshot.clone());
        snapshot
    }
}

pub(super) struct Source {
    ext: String,
    bytes: Vec<u8>,
}

impl Source {
    pub(super) fn new(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "rs" | "py" | "pyi" | "go" | "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "c"
            | "cpp" | "cc" | "h" | "hpp" | "cs" | "java" => Some(Self {
                ext,
                bytes: Vec::new(),
            }),
            _ => None,
        }
    }

    // Capture the exact decoded lines seen by the matcher, including on the
    // streaming path. A later read could point into a different file revision.
    pub(super) fn push(&mut self, number: usize, line: &[u8]) -> bool {
        if number > MAX_LINES || self.bytes.len() + line.len() >= MAX_SOURCE {
            return false;
        }
        self.bytes.extend_from_slice(line);
        self.bytes.push(b'\n');
        true
    }

    pub(super) fn index<'a>(&'a self, cache: Option<&'a ScopeCache>) -> Index<'a> {
        Index {
            source: self,
            cache,
            data: OnceCell::new(),
        }
    }
}

pub(super) struct Index<'a> {
    source: &'a Source,
    cache: Option<&'a ScopeCache>,
    data: OnceCell<Functions<'a>>,
}

#[derive(Default)]
struct Functions<'a> {
    lines: Vec<&'a str>,
    spans: Spans,
}

struct Parser<'a> {
    ext: &'a str,
    lines: &'a [&'a str],
    snapshot: Option<&'a Snapshot>,
    python: Option<std::borrow::Cow<'a, [bool]>>,
}

impl<'a> Parser<'a> {
    fn new(ext: &'a str, lines: &'a [&'a str], snapshot: Option<&'a Snapshot>) -> Self {
        use std::borrow::Cow;
        let python = matches!(ext, "py" | "pyi").then(|| {
            let build = || crate::builtins_code::python_statement_starts(lines);
            match snapshot {
                Some(s) => Cow::Borrowed(s.python.get_or_init(build).as_slice()),
                None => Cow::Owned(build()),
            }
        });
        Self {
            ext,
            lines,
            snapshot,
            python,
        }
    }

    fn end(&self, idx: usize, budget: &mut usize) -> Option<usize> {
        if self.python.as_ref().is_some_and(|starts| !starts[idx]) {
            return None;
        }
        let Some(snapshot) = self.snapshot else {
            return crate::builtins_code::function_end(self.ext, self.lines, idx, budget);
        };
        // Preserve the cold path's work limit even if a different query
        // initialized this line (including incomplete declarations).
        let &(end, cost) = snapshot.ends[idx].get_or_init(|| {
            let mut remaining = self.lines.len();
            let end = crate::builtins_code::function_end(self.ext, self.lines, idx, &mut remaining);
            (
                end.unwrap_or(0) as u16,
                (self.lines.len() - remaining) as u16,
            )
        });
        *budget = budget.saturating_sub(cost as usize);
        (end != 0).then_some(end as usize)
    }
}

impl Index<'_> {
    pub(super) fn visit(&self, complete: bool, mut visit: impl FnMut(&[u8], usize, Option<&Self>)) {
        let mut start = 0;
        for (i, end) in memchr::memchr_iter(b'\n', &self.source.bytes).enumerate() {
            visit(
                &self.source.bytes[start..end],
                i + 1,
                complete.then_some(self),
            );
            start = end + 1;
        }
    }

    // Built only for a hit that can still affect the sample. One bounded table
    // per file, shared by all patterns. Zero denotes an unscoped line.
    pub(super) fn owner(&self, number: usize) -> u16 {
        let data = self.data.get_or_init(|| {
            let Ok(text) = std::str::from_utf8(&self.source.bytes) else {
                return Functions::default();
            };
            let lines: Vec<_> = text.lines().collect();
            let snapshot = self
                .cache
                .map(|cache| cache.lookup(self.source, lines.len()));
            let build = || {
                let parser = Parser::new(&self.source.ext, &lines, snapshot.as_deref());
                let mut budget = lines.len() * 4;
                let mut spans = vec![(0, 0); lines.len()];
                for idx in (0..lines.len()).rev() {
                    if budget == 0 {
                        break;
                    }
                    if let Some(end) = parser.end(idx, &mut budget) {
                        for slot in &mut spans[idx..end] {
                            if slot.0 == 0 {
                                *slot = ((idx + 1) as u16, end as u16);
                            }
                        }
                    }
                }
                Arc::new(spans)
            };
            let spans = match &snapshot {
                Some(entry) => entry.owners.get_or_init(build).clone(),
                None => build(),
            };
            Functions { lines, spans }
        });
        data.spans.get(number - 1).map_or(0, |span| span.0)
    }

    pub(super) fn attach(self, path: &str, samples: &mut [Vec<Example>]) {
        let mut pending = BTreeMap::<usize, Vec<&mut Example>>::new();
        for row in samples
            .iter_mut()
            .flatten()
            .filter(|r| r.path == path && r.scope.is_none())
        {
            pending.entry(row.number).or_default().push(row);
        }
        let Some((&last, _)) = pending.last_key_value() else {
            return;
        };
        if let Some(data) = self.data.get() {
            // Selection already resolved the innermost span of each sampled line.
            for (hit, rows) in pending {
                if let Some(&(start, end)) = data.spans.get(hit - 1) {
                    if start != 0 {
                        attach_hit(&data.lines, start as usize - 1, end as usize, hit, rows);
                    }
                }
            }
            return;
        }
        let Ok(text) = std::str::from_utf8(&self.source.bytes) else {
            return;
        };
        let lines: Vec<_> = text.lines().collect();
        // Walk backwards so nested functions win. Bound repeated span scans
        // on deeply nested or malformed input. Unresolved hits stay plain.
        let snapshot = self
            .cache
            .map(|cache| cache.lookup(self.source, lines.len()));
        let parser = Parser::new(&self.source.ext, &lines, snapshot.as_deref());
        let mut budget = lines.len() * 4;
        for idx in (0..last.min(lines.len())).rev() {
            if pending.is_empty() || budget == 0 {
                break;
            }
            if pending.last_key_value().is_some_and(|(&n, _)| n <= idx) {
                continue;
            }
            let Some(end) = parser.end(idx, &mut budget) else {
                continue;
            };
            while let Some((&hit, _)) = pending.range(idx + 1..=end).next() {
                let rows = pending.remove(&hit).unwrap();
                attach_hit(&lines, idx, end, hit, rows);
            }
        }
    }
}

fn attach_hit(lines: &[&str], idx: usize, end: usize, hit: usize, rows: Vec<&mut Example>) {
    // Distant matches on a long line may have different windows.
    // Keep both verbatim rather than hiding one behind a shared line.
    if rows.iter().any(|row| row.text != rows[0].text) {
        return;
    }
    let mut context = Vec::new();
    let mut add = |n: usize| {
        if n == hit {
            return;
        }
        let line = lines[n - 1];
        let preview = if line.len() > 200 {
            let mut cut = 200;
            while !line.is_char_boundary(cut) {
                cut -= 1;
            }
            format!("{}…", &line[..cut])
        } else {
            line.to_owned()
        };
        context.push((n, preview));
    };
    if end - idx <= 12 {
        (idx + 1..=end).for_each(add);
    } else {
        add(idx + 1);
        add(idx + 2);
        (hit.saturating_sub(2).max(idx + 3)..=(hit + 2).min(end)).for_each(add);
    }
    let snippet = std::sync::Arc::new(Snippet {
        start: idx + 1,
        end,
        context,
    });
    for row in rows {
        row.scope = Some(snippet.clone());
    }
}

pub(super) struct Snippet {
    start: usize,
    end: usize,
    context: Vec<(usize, String)>,
}

type Key<'a> = (&'a str, usize, usize);

impl Example {
    fn key(&self) -> Option<Key<'_>> {
        self.scope
            .as_ref()
            .map(|s| (self.path.as_str(), s.start, s.end))
    }
}

#[derive(Default)]
pub(super) struct Blocks<'a> {
    rendered: BTreeSet<Key<'a>>,
    pub(super) text: String,
}

impl<'a> Blocks<'a> {
    pub(super) fn new(samples: &'a [Vec<Example>]) -> Self {
        let mut groups = BTreeMap::<Key<'_>, BTreeMap<usize, (bool, &str)>>::new();
        for row in samples.iter().flatten() {
            if let (Some(key), Some(scope)) = (row.key(), &row.scope) {
                let lines = groups.entry(key).or_default();
                for (n, line) in &scope.context {
                    lines.entry(*n).or_insert((false, line));
                }
                lines.insert(row.number, (true, &row.text));
            }
        }
        let mut blocks = Self::default();
        for (key @ (path, start, end), lines) in groups {
            let mut body = format!("==> {path}:{start}-{end} <==\n");
            let mut next = start;
            for (n, (hit, line)) in lines {
                if n != next {
                    body.push_str("  …\n");
                }
                let marker = if hit { '>' } else { ' ' };
                let _ = writeln!(body, "{marker} {n}: {line}");
                next = n + 1;
            }
            if next <= end {
                body.push_str("  …\n");
            }
            // Never emit a reference to a block that didn't fit.
            if blocks.text.len() + body.len() <= MAX_CONTEXT {
                blocks.text.push_str(&body);
                blocks.rendered.insert(key);
            }
        }
        blocks
    }

    pub(super) fn contains(&self, row: &Example) -> bool {
        row.key().is_some_and(|key| self.rendered.contains(&key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(file: &str, input: &str) -> Source {
        let mut source = Source::new(Path::new(file)).unwrap();
        for (i, line) in input.lines().enumerate() {
            assert!(source.push(i + 1, line.as_bytes()));
        }
        source
    }

    #[test]
    fn scope_cache_reuses_owners_only_for_the_same_content_and_language() {
        let cache = ScopeCache::default();
        let body = "fn x() {\n    hit();\n}\n// note!\n";
        let a = source("a.rs", body);
        let renamed = source("moved.rs", body);
        let other_language = source("a.py", body);
        let b = source("a.rs", "// note!\nfn x() {\n    hit();\n}\n");
        assert_eq!(a.bytes.len(), b.bytes.len());
        let first = a.index(Some(&cache));
        assert_eq!(first.owner(2), 1);
        let second = renamed.index(Some(&cache));
        assert_eq!(second.owner(2), 1);
        assert!(Arc::ptr_eq(
            &first.data.get().unwrap().spans,
            &second.data.get().unwrap().spans
        ));
        assert_eq!(b.index(Some(&cache)).owner(3), 2);
        assert_eq!(other_language.index(Some(&cache)).owner(2), 0);
        assert_eq!(first.owner(3), 1);
        // A lookup hint can collide. This must still compare every byte.
        let x = cache.lookup_hash(&a, 4, 42);
        let y = cache.lookup_hash(&b, 4, 42);
        assert!(!Arc::ptr_eq(&x, &y));
        assert_eq!(&*y.bytes, b.bytes);
        assert!(Arc::ptr_eq(&x, &cache.lookup_hash(&a, 4, 42)));
        cache.clear();
        assert!(cache.0.lock().is_empty());
        assert_eq!(a.index(None).owner(2), 1);
        assert!(cache.0.lock().is_empty());
    }

    #[test]
    fn scope_cache_reuses_declarations_without_caching_hit_text_or_budget() {
        let cache = ScopeCache::default();
        let src = source("a.py", "def real():\n    first()\n    next()\n");
        let example = |number, text: &str| Example {
            path: "a.py".into(),
            number,
            text: text.into(),
            scope: None,
            function: 0,
            rank: (0, 0),
        };
        let mut a = vec![vec![example(2, "    first()")]];
        src.index(Some(&cache)).attach("a.py", &mut a);
        let entry = cache.lookup(&src, 3);
        assert_eq!(entry.ends[0].get(), Some(&(3, 3)));
        assert!(entry.owners.get().is_none());
        assert_eq!(src.index(Some(&cache)).owner(3), 1);
        assert!(entry.owners.get().is_some());
        let mut b = vec![vec![example(3, "    next()")]];
        src.index(Some(&cache)).attach("a.py", &mut b);
        assert!(Blocks::new(&a).text.contains("> 2:     first()"));
        assert!(Blocks::new(&b).text.contains("> 3:     next()"));
        let incomplete = source("x.rs", "fn open() {\n    first();\n");
        let memo = cache.lookup(&incomplete, 2);
        let lines = ["fn open() {", "    first();"];
        for budget in [1, 10] {
            let (mut warm, mut cold) = (budget, budget);
            assert_eq!(
                Parser::new("rs", &lines, Some(&memo)).end(0, &mut warm),
                Parser::new("rs", &lines, None).end(0, &mut cold)
            );
            assert_eq!(warm, cold);
        }
    }

    #[test]
    fn scope_cache_bounds_storage_and_keeps_active_readers_valid() {
        let cache = ScopeCache::default();
        let first = source("a.rs", "fn first() {}\n");
        let active = cache.lookup(&first, 1);
        for i in 0..CACHE_ENTRIES {
            cache.lookup(&source("a.rs", &format!("fn f{i}() {{}}")), 1);
        }
        assert_eq!(cache.0.lock().len(), CACHE_ENTRIES);
        assert!(!Arc::ptr_eq(&active, &cache.lookup(&first, 1)));
        for i in 0..12 {
            cache.lookup(
                &source("x.rs", &format!("// {i}{}", "x".repeat(800_000))),
                1,
            );
        }
        let entries = cache.0.lock();
        assert!(entries.len() < 12);
        assert!(entries.iter().map(|s| s.charge()).sum::<usize>() <= CACHE_BYTES);
        assert_eq!(&*active.bytes, first.bytes);
    }

    #[test]
    fn scope_cache_parallel_searches_do_not_mix_revisions() {
        let cache = ScopeCache::default();
        let src = source("race.rs", "fn shared() { hit(); }");
        std::thread::scope(|scope| {
            let jobs: Vec<_> = (0..6)
                .map(|_| scope.spawn(|| cache.lookup(&src, 1)))
                .collect();
            let hits: Vec<_> = jobs.into_iter().map(|job| job.join().unwrap()).collect();
            assert!(hits.iter().all(|hit| Arc::ptr_eq(hit, &hits[0])));
        });
        std::thread::scope(|scope| {
            for n in 0..6 {
                let cache = &cache;
                scope.spawn(move || {
                    for i in 0..40 {
                        let code = if (n + i) % 2 == 0 {
                            "fn a() {\n hit();\n}\n//\n"
                        } else {
                            "//\nfn b() {\n hit();\n}\n"
                        };
                        let src = source("same.rs", code);
                        let index = src.index(Some(cache));
                        assert_eq!(index.owner(3), src.index(None).owner(3));
                        if i % 11 == 0 {
                            cache.clear();
                        }
                    }
                });
            }
        });
    }
}
