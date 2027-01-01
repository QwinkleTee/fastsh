//! Function previews for retained rg examples. The matcher owns hit selection.
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use super::Example;

const MAX_SOURCE: usize = 1024 * 1024;
const MAX_LINES: usize = 32_768;
const _: () = assert!(MAX_LINES <= u16::MAX as usize);
const MAX_CONTEXT: usize = 6144;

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

    pub(super) fn index(&self) -> Index<'_> {
        Index {
            source: self,
            data: OnceCell::new(),
        }
    }
}

pub(super) struct Index<'a> {
    source: &'a Source,
    data: OnceCell<Functions<'a>>,
}

#[derive(Default)]
struct Functions<'a> {
    lines: Vec<&'a str>,
    spans: Vec<(u16, u16)>,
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
            let python_starts = matches!(self.source.ext.as_str(), "py" | "pyi")
                .then(|| crate::builtins_code::python_statement_starts(&lines));
            let mut budget = lines.len() * 4;
            let mut spans = vec![(0, 0); lines.len()];
            for idx in (0..lines.len()).rev() {
                if budget == 0 {
                    break;
                }
                if python_starts.as_ref().is_some_and(|starts| !starts[idx]) {
                    continue;
                }
                if let Some(end) =
                    crate::builtins_code::function_end(&self.source.ext, &lines, idx, &mut budget)
                {
                    for slot in &mut spans[idx..end] {
                        if slot.0 == 0 {
                            *slot = ((idx + 1) as u16, end as u16);
                        }
                    }
                }
            }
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
        let python_starts = matches!(self.source.ext.as_str(), "py" | "pyi")
            .then(|| crate::builtins_code::python_statement_starts(&lines));
        let mut budget = lines.len() * 4;
        for idx in (0..last.min(lines.len())).rev() {
            if pending.is_empty() || budget == 0 {
                break;
            }
            if python_starts.as_ref().is_some_and(|starts| !starts[idx]) {
                continue;
            }
            if pending.last_key_value().is_some_and(|(&n, _)| n <= idx) {
                continue;
            }
            let Some(end) =
                crate::builtins_code::function_end(&self.source.ext, &lines, idx, &mut budget)
            else {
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
