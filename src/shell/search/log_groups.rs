//! Opt-in aggregation of matching physical lines from one decoded log.
use super::{for_each_decoded_line, parse_civil_time, EncodingMode};
use crate::output::floor_char_boundary;
use grep_matcher::Matcher;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt::Write;
use std::io::{self, Read};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};

const MAX_KEYS: usize = 4096;
const MAX_BYTES: usize = 2 * 1024 * 1024;

// Only drop a complete timestamp token. Leave all message bytes (including
// identifiers, case, extra spaces and numeric status codes) in the key.
fn message(line: &[u8]) -> &[u8] {
    let bracketed = line.starts_with(b"[");
    let s = &line[usize::from(bracketed)..];
    if !s.first().is_some_and(u8::is_ascii_digit) {
        return line;
    }
    let android = s.get(2) == Some(&b'-');
    let start = if android { 14 } else { 19 };
    let Some(rest) = s.get(start..s.len().min(42)) else {
        return line;
    };
    let Some(end) = rest.iter().position(|&b| b == b' ' || b == b'\t') else {
        return line;
    };
    let (token, body) = s.split_at(start + end);
    let stamp = if bracketed {
        let Some(t) = token.strip_suffix(b"]") else {
            return line;
        };
        t
    } else {
        token
    };
    let mut dated = *b"2000-00-00 00:00:00.000";
    let stamp = if android {
        // logcat MM-DD HH:MM:SS.mmm. Use a leap year for calendar validation.
        if stamp.len() != 18 || stamp[5] != b' ' || stamp[14] != b'.' {
            return line;
        }
        dated[5..].copy_from_slice(stamp);
        &dated[..]
    } else {
        stamp
    };
    if stamp.get(16) != Some(&b':')
        || !std::str::from_utf8(stamp).is_ok_and(|t| parse_civil_time(t).is_ok())
        || body.len() == 1
    {
        return line;
    }
    &body[1..]
}

const HEAD: usize = 160;
const TAIL: usize = 80;
const GUARD: usize = 4;

fn preview(text: &[u8]) -> String {
    let content = String::from_utf8_lossy(text);
    let mut out = String::new();
    let mut append = |s: &str| {
        for c in s.chars() {
            if c.is_control() {
                out.extend(c.escape_debug());
            } else {
                out.push(c);
            }
        }
    };
    if content.len() > HEAD + TAIL {
        append(&content[..floor_char_boundary(&content, HEAD)]);
        append("…");
        append(&content[floor_char_boundary(&content, content.len() - TAIL)..]);
    } else {
        append(&content);
    }
    out
}

#[derive(Default)]
struct Hits {
    count: usize,
    first: usize,
    last: usize,
}

impl Hits {
    fn add(&mut self, line: usize) {
        if self.count == 0 {
            self.first = line;
        }
        self.count += 1;
        self.last = line;
    }
}

type Row = (usize, Rc<Vec<u8>>);

#[derive(Default)]
struct Neighbors {
    before: usize,
    after: usize,
    recent: VecDeque<Row>,
    latest: usize,
    // At most two windows per tracked key, indexed by the hit line.
    windows: HashMap<usize, Vec<Row>>,
}

impl Neighbors {
    fn capture(&mut self, n: usize, previous: Option<usize>) {
        let mut window = previous
            .and_then(|old| self.windows.remove(&old))
            .unwrap_or_default();
        window.clear();
        window.extend(self.recent.iter().cloned());
        self.windows.insert(n, window);
        self.latest = n;
    }

    fn finish_line(&mut self, n: usize, body: &[u8]) {
        // Reuse history storage on nonmatches. Share overlapping rows and
        // defer escaping until we know which groups made the cut.
        let pending = self.after > 0 && n - self.latest <= self.after;
        if !pending && self.before == 0 {
            return;
        }
        let mut data: Rc<Vec<u8>> = if self.before > 0 && self.recent.len() == self.before {
            self.recent.pop_front().unwrap().1
        } else {
            Rc::default()
        };
        let buf = Rc::make_mut(&mut data);
        buf.clear();
        // Preserve complete UTF-8 characters around both preview cuts.
        if body.len() > HEAD + TAIL + 2 * GUARD {
            buf.extend_from_slice(&body[..HEAD + GUARD]);
            buf.extend_from_slice(&body[body.len() - TAIL - GUARD..]);
        } else {
            buf.extend_from_slice(body);
        }
        if pending {
            for hit in n.saturating_sub(self.after)..n {
                if let Some(window) = self.windows.get_mut(&hit) {
                    window.push((n, Rc::clone(&data)));
                }
            }
        }
        if self.before > 0 {
            self.recent.push_back((n, data));
        }
    }
}

#[derive(Default)]
struct Groups {
    keys: HashMap<Vec<u8>, Hits>,
    bytes: usize,
    total: usize,
    overflow: Hits,
    neighbors: Option<Neighbors>,
}

impl Groups {
    fn add(&mut self, n: usize, key: &[u8]) {
        self.total += 1;
        if let Some(row) = self.keys.get_mut(key) {
            if let Some(ctx) = &mut self.neighbors {
                ctx.capture(n, (row.count > 1).then_some(row.last));
            }
            row.add(n);
        } else if self.keys.len() >= MAX_KEYS || key.len() > MAX_BYTES - self.bytes {
            // Never evict a key: every reported frequency remains exact.
            self.overflow.add(n);
        } else {
            if let Some(ctx) = &mut self.neighbors {
                ctx.capture(n, None);
            }
            self.bytes += key.len();
            self.keys.insert(
                key.to_vec(),
                Hits {
                    count: 1,
                    first: n,
                    last: n,
                },
            );
        }
    }

    fn render(self, label: &str, limit: usize) -> String {
        let mut rows: Vec<_> = self.keys.into_iter().collect();
        rows.sort_unstable_by_key(|(_, g)| (g.count, Reverse(g.first)));
        let mut out = format!(
            "{label}: {} matching lines, showing {}/{} tracked groups (leading timestamps ignored)\n",
            self.total, rows.len().min(limit), rows.len()
        );
        let extra = self.overflow;
        if extra.count != 0 {
            let _ = writeln!(
                out,
                "{} ungrouped lines (key limit), first L{}, last L{}",
                extra.count, extra.first, extra.last
            );
        }
        // With few slots, keep a late singleton and a frequent cause visible.
        let mut context = BTreeMap::new();
        let mut iter = rows.into_iter();
        for i in 0..limit {
            let next = if i % 2 == 0 {
                iter.next()
            } else {
                iter.next_back()
            };
            let Some((text, g)) = next else { break };
            let _ = write!(out, "{}x L{}", g.count, g.first);
            if g.first != g.last {
                let _ = write!(out, " last L{}", g.last);
            }
            let _ = writeln!(out, " {}", preview(&text));
            if let Some(ctx) = &self.neighbors {
                for hit in [g.first, g.last] {
                    // A summary already accounts for this line, even when a
                    // different selected group includes it as a neighbor.
                    context.insert(hit, None);
                    for (line, text) in &ctx.windows[&hit] {
                        context.entry(*line).or_insert(Some(text));
                    }
                }
            }
        }
        for (line, text) in context {
            if let Some(text) = text {
                let _ = writeln!(out, "L{line}- {}", preview(text));
            }
        }
        out
    }
}

struct Checked<'a>(&'a mut dyn Read, &'a AtomicBool);

impl Read for Checked<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.1.load(Ordering::Relaxed) {
            return Ok(0);
        }
        self.0.read(buf)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run(
    input: &mut dyn Read,
    label: &str,
    matcher: &grep_regex::RegexMatcher,
    mode: EncodingMode,
    fallback: Option<&'static encoding_rs::Encoding>,
    text_mode: bool,
    keep_cr: bool,
    limit: usize,
    context: (usize, usize),
    abort: &AtomicBool,
) -> Result<(i32, String, String), (i32, String)> {
    let mut groups = Groups {
        neighbors: (context != (0, 0)).then(|| Neighbors {
            before: context.0,
            after: context.1,
            ..Neighbors::default()
        }),
        ..Groups::default()
    };
    let mut n = 0;
    for_each_decoded_line(Checked(input, abort), mode, fallback, text_mode, |line| {
        n += 1;
        let body = line.strip_suffix(b"\r").unwrap_or(line);
        let candidate = if keep_cr { line } else { body };
        if matcher
            .is_match(candidate)
            .expect("RegexMatcher is infallible")
        {
            groups.add(n, message(body));
        }
        if let Some(ctx) = &mut groups.neighbors {
            ctx.finish_line(n, body);
        }
    })
    .map_err(|e| (2, format!("rg: {label}: {e}")))?;
    if abort.load(Ordering::Relaxed) {
        return Ok((124, String::new(), String::new()));
    }
    Ok((
        i32::from(groups.total == 0),
        groups.render(label, limit),
        String::new(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_groups_only_ignore_complete_leading_timestamps() {
        for prefix in [
            "2024-02-29T23:59:59.000123Z ",
            "[2024-02-29 12:34:56+08:00] ",
            "02-29 12:34:56.789 ",
        ] {
            let line = format!("{prefix} ERROR host=10.0.0.1:9010 code=007");
            assert_eq!(
                message(line.as_bytes()),
                b" ERROR host=10.0.0.1:9010 code=007"
            );
        }
        for raw in [
            "2023-02-29T10:00:00Z invalid day",
            "2024-01-01T25:00:00Z invalid hour",
            "2024-10-10 10:20 no seconds",
            "2024-01-01T10:00:00Zmissing separator",
            "key=2024-01-01T10:00:00Z mid-line",
            "[01-01 01:01:01.123 no closing bracket",
            "13-01 04:05:06.123 invalid",
            "01-02 03:04:05.006 ",
            "127.0.0.1:8080 ERROR",
            "[",
            "",
            "界",
        ] {
            assert_eq!(message(raw.as_bytes()), raw.as_bytes());
        }
    }

    #[test]
    fn log_groups_bound_keys_and_disclose_overflow_without_evicting() {
        let mut groups = Groups::default();
        for i in 1..=MAX_KEYS {
            groups.add(i, format!("status {i}").as_bytes());
        }
        groups.add(MAX_KEYS + 1, b"unknown");
        groups.add(MAX_KEYS + 2, b"status 1");
        groups.add(MAX_KEYS + 3, b"unknown");
        let out = groups.render("@1", 2);
        assert!(out.contains("4099 matching lines, showing 2/4096"));
        assert!(out.contains("2 ungrouped lines (key limit), first L4097, last L4099"));
        assert!(out.contains("2x L1 last L4098 status 1"));
        let mut groups = Groups::default();
        groups.add(1, &vec![b'x'; MAX_BYTES + 1]);
        groups.add(2, b"known");
        assert_eq!(
            (groups.total, groups.overflow.count, groups.bytes),
            (2, 1, 5)
        );
    }

    #[test]
    fn log_groups_keep_full_keys_and_escape_control_bytes() {
        let mut groups = Groups::default();
        for n in 1..=2 {
            let key = format!("a{}\x1b[31m\r\tcode={n}", "界".repeat(1000));
            groups.add(n, key.as_bytes());
        }
        let out = groups.render("x", 2);
        assert!(out.contains("showing 2/2") && out.contains("code=1") && out.contains("code=2"));
        assert!(out.contains('…') && out.len() < 700 && !out.contains(['�', '\x1b', '\r', '\t']));
    }

    #[test]
    fn log_groups_bound_history_and_preserve_preview_edges() {
        let mut groups = Groups {
            neighbors: Some(Neighbors {
                before: 5,
                after: 5,
                ..Default::default()
            }),
            ..Default::default()
        };
        for n in 1..=1000 {
            groups.add(n, b"hit");
            groups.neighbors.as_mut().unwrap().finish_line(n, b"hit");
        }
        groups.add(1001, &vec![0; MAX_BYTES + 1]);
        let ctx = groups.neighbors.as_mut().unwrap();
        assert_eq!(ctx.windows.len(), 2);
        assert_eq!(ctx.recent.len(), 5);
        let body = format!("start{}\\end\x1b", "界🙂".repeat(500));
        ctx.finish_line(1001, body.as_bytes());
        let data = &ctx.windows[&1000].last().unwrap().1;
        assert!(data.len() <= 248);
        assert_eq!(preview(data), preview(body.as_bytes()));
    }

    #[test]
    fn log_groups_do_not_publish_partial_results_on_abort() {
        let matcher = grep_regex::RegexMatcher::new("X").unwrap();
        let mut data = &b"X\nX\n"[..];
        let result = run(
            &mut data,
            "-",
            &matcher,
            EncodingMode::Auto,
            None,
            false,
            false,
            1,
            (1, 1),
            &AtomicBool::new(true),
        )
        .unwrap();
        assert_eq!(result, (124, String::new(), String::new()));
    }
}
