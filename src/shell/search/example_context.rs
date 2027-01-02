//! Streaming neighbors for retained --counts --examples hits.
//! No file reopens: one bounded history and one queue of future rows per worker.
use super::Example;
use std::collections::VecDeque;
use std::fmt::Write;
use std::sync::{Arc, OnceLock};

type FutureRow = Arc<OnceLock<String>>;

pub(super) struct Window {
    before: Vec<String>,
    after: Vec<FutureRow>,
}

pub(super) struct Context {
    before: usize,
    after: usize,
    history: VecDeque<Vec<u8>>,
    pending: VecDeque<FutureRow>,
    current: Option<Arc<Window>>,
}

const WIDTH: usize = 240;

fn neighbor(line: &[u8]) -> String {
    if line.len() <= WIDTH {
        return String::from_utf8_lossy(line).into_owned();
    }
    let mut end = WIDTH;
    while end > WIDTH - 3 && line[end] & 0xc0 == 0x80 {
        end -= 1;
    }
    format!("{}…", String::from_utf8_lossy(&line[..end]))
}

impl Context {
    pub(super) fn new((before, after): (usize, usize)) -> Option<Self> {
        (before + after > 0).then(|| Self {
            before,
            after,
            history: VecDeque::new(),
            pending: VecDeque::new(),
            current: None,
        })
    }

    pub(super) fn begin(&mut self, number: usize, line: &[u8]) {
        self.current = None;
        if number == 1 {
            // A worker can be reused for another operand. Leave unfilled
            // slots at EOF empty, even if the very same path is visited again.
            self.history.clear();
            self.pending.clear();
        } else if let Some(slot) = self.pending.pop_front() {
            let _ = slot.set(neighbor(line));
        }
    }

    // Called only after the top-N check. Multiple patterns selecting this
    // same row share a window. Adjacent windows also share their future rows.
    pub(super) fn capture(&mut self) -> Arc<Window> {
        Arc::clone(self.current.get_or_insert_with(|| {
            self.pending.resize_with(self.after, FutureRow::default);
            Arc::new(Window {
                before: self.history.iter().map(|s| neighbor(s)).collect(),
                after: self.pending.iter().cloned().collect(),
            })
        }))
    }

    pub(super) fn finish(&mut self, line: &[u8]) {
        if self.before == 0 {
            return;
        }
        let mut buf = if self.history.len() == self.before {
            self.history.pop_front().unwrap()
        } else {
            Vec::new()
        };
        buf.clear();
        // A lookahead byte lets neighbor distinguish exact fits and UTF-8 cuts.
        buf.extend_from_slice(&line[..line.len().min(WIDTH + 1)]);
        self.history.push_back(buf);
    }
}

pub(super) fn render(patterns: &[String], totals: &[usize], examples: &[Vec<Example>]) -> String {
    let first = examples.iter().flatten().next();
    let single = first.is_some_and(|head| examples.iter().flatten().all(|r| r.path == head.path));
    let mut out = String::new();
    let mut lines = Vec::new();
    for ((pattern, total), rows) in patterns.iter().zip(totals).zip(examples) {
        let _ = write!(out, "{pattern}\t{total}");
        for (i, row) in rows.iter().enumerate() {
            let path = row.path.as_str();
            if single {
                out.push(if i == 0 { '\t' } else { ' ' });
                let _ = write!(out, "L{}", row.number);
            } else {
                let _ = write!(out, "\n  {path}:{}", row.number);
            }
            lines.push((path, row.number, false, row.text.as_str()));
            if let Some(window) = &row.window {
                for (i, line) in window.before.iter().enumerate() {
                    lines.push((
                        path,
                        row.number - window.before.len() + i,
                        true,
                        line.as_str(),
                    ));
                }
                for (i, slot) in window.after.iter().enumerate() {
                    if let Some(line) = slot.get() {
                        lines.push((path, row.number + i + 1, true, line.as_str()));
                    }
                }
            }
        }
        out.push('\n');
    }

    // Hits sort ahead of context. A very long row may have two different
    // match-centered excerpts: keep both rather than hiding a distant hit.
    lines.sort_unstable();
    lines.dedup();
    let mut prev = None;
    for (path, n, context, text) in lines {
        match prev {
            Some((p, last)) if p == path => {
                if context && last == n {
                    continue;
                }
                if n > last + 1 {
                    out.push_str("--\n");
                }
            }
            _ => {
                let _ = writeln!(out, "{path}");
            }
        }
        let sep = if context { '-' } else { ':' };
        let _ = writeln!(out, "{n}{sep}{text}");
        prev = Some((path, n));
    }
    out
}
