//! Native `for` / `while read` loops.
//!
//! `deno_task_shell` has no loops, so a command with one used to run whole in Git Bash,
//! where every `rg`/`wc` inside the loop is a separate process spawn (seconds for a few
//! hundred iterations). This module recognises the common shapes agents write and splits
//! them into pieces fastsh runs natively:
//!
//! ```text
//! [plain ;|&&|| ...] for NAME in WORDS; do BODY; done [| CONSUMER] [;|&&|| plain ...]
//! [plain ...] PRODUCER | while [IFS=] read [-r] NAME...; do BODY; done [| CONSUMER] ...
//! ... while [IFS=] read [-r] NAME...; do BODY; done < FILE ...
//! ```
//!
//! Anything else (nested loops, `break`, `if`, `case`, heredocs, background `&`,
//! state that bash would carry between pieces such as `cd`, `export` or a variable set in
//! one piece and read in another) returns `None`, and the caller keeps the exact Git Bash
//! fallback. Correctness first: a loop runs natively only when the result is the same.

/// How a piece is joined to the previous one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Join {
    /// `;` or newline: always run.
    Seq,
    /// `&&`: run when the previous exit code is 0.
    And,
    /// `||`: run when the previous exit code is not 0.
    Or,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LoopKind {
    /// `for NAME in WORDS`: WORDS is shell text, expanded by fastsh.
    For { var: String, words: String },
    /// `while [IFS=] read [-r] NAMES`: lines come from `producer` (a pipeline) or `< file`.
    WhileRead { vars: Vec<String>, raw: bool, keep_ifs: bool, producer: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Loop {
    pub kind: LoopKind,
    pub body: String,
    /// `done | CONSUMER`: a pipeline that reads the loop's stdout.
    pub consumer: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Item {
    Plain(String),
    Loop(Loop),
}

/// A command split into pieces, each joined to the previous one by `Join` (the first
/// join is ignored).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Script {
    pub items: Vec<(Join, Item)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sep {
    Seq,
    And,
    Or,
    Pipe,
}

struct Segment<'a> {
    text: &'a str,
    /// The separator that ends this segment (`None` for the last one).
    sep: Option<Sep>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ctx {
    Dq,
    Sub,
    Bt,
}

/// Splits at top-level `;`, newline, `&&`, `||` and `|`, respecting quotes, `$(...)`,
/// `(...)` and backticks. `None` for syntax this module never handles (`&`, `;;`, `<<`).
fn split_top(cmd: &str) -> Option<Vec<Segment<'_>>> {
    let b = cmd.as_bytes();
    let mut segs = Vec::new();
    let mut stack: Vec<Ctx> = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let top = stack.last().copied();
        match top {
            Some(Ctx::Dq) => match c {
                b'\\' => i += 1,
                b'"' => {
                    stack.pop();
                }
                b'$' if b.get(i + 1) == Some(&b'(') => {
                    stack.push(Ctx::Sub);
                    i += 1;
                }
                b'`' => stack.push(Ctx::Bt),
                _ => {}
            },
            Some(Ctx::Bt) => match c {
                b'\\' => i += 1,
                b'`' => {
                    stack.pop();
                }
                _ => {}
            },
            None | Some(Ctx::Sub) => {
                let word_start = i == 0 || matches!(b[i - 1], b' ' | b'\t' | b'\n' | b';' | b'|' | b'&' | b'(');
                match c {
                    b'\\' => i += 1,
                    b'\'' => {
                        i += 1;
                        while i < b.len() && b[i] != b'\'' {
                            i += 1;
                        }
                        if i >= b.len() {
                            return None;
                        }
                    }
                    b'"' => stack.push(Ctx::Dq),
                    b'`' => stack.push(Ctx::Bt),
                    b'(' => stack.push(Ctx::Sub),
                    b')' => {
                        if top != Some(Ctx::Sub) {
                            return None;
                        }
                        stack.pop();
                    }
                    b'#' if word_start => {
                        while i < b.len() && b[i] != b'\n' {
                            i += 1;
                        }
                        continue;
                    }
                    b'<' if b.get(i + 1) == Some(&b'<') => return None,
                    _ if top.is_some() => {}
                    b';' => {
                        if b.get(i + 1) == Some(&b';') {
                            return None;
                        }
                        segs.push(Segment { text: &cmd[start..i], sep: Some(Sep::Seq) });
                        start = i + 1;
                    }
                    b'\n' => {
                        segs.push(Segment { text: &cmd[start..i], sep: Some(Sep::Seq) });
                        start = i + 1;
                    }
                    b'&' => {
                        let prev = if i > 0 { b[i - 1] } else { 0 };
                        if b.get(i + 1) == Some(&b'&') {
                            segs.push(Segment { text: &cmd[start..i], sep: Some(Sep::And) });
                            i += 2;
                            start = i;
                            continue;
                        }
                        // `2>&1`, `&>file`, `>&2` are redirections, not background jobs.
                        if prev != b'>' && prev != b'<' && b.get(i + 1) != Some(&b'>') {
                            return None;
                        }
                    }
                    b'|' => {
                        if b.get(i + 1) == Some(&b'|') {
                            segs.push(Segment { text: &cmd[start..i], sep: Some(Sep::Or) });
                            i += 2;
                            start = i;
                            continue;
                        }
                        if i > 0 && b[i - 1] == b'>' {
                            // `>|` clobber redirection
                        } else {
                            segs.push(Segment { text: &cmd[start..i], sep: Some(Sep::Pipe) });
                            start = i + 1;
                        }
                    }
                    _ => {}
                }
            }
        }
        i += 1;
    }
    if !stack.is_empty() {
        return None;
    }
    segs.push(Segment { text: &cmd[start..], sep: None });
    Some(segs)
}

const RESERVED: &[&str] = &[
    "for", "while", "until", "do", "done", "if", "then", "else", "elif", "fi", "case", "esac",
    "select", "function", "{", "}", "!", "[[", "]]", "break", "continue", "return", "exit", "time",
    "coproc",
];

fn first_word(s: &str) -> &str {
    s.split_whitespace().next().unwrap_or("")
}

fn is_name(s: &str) -> bool {
    let mut ch = s.chars();
    matches!(ch.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && ch.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Commands that change state bash would carry into later pieces (cwd, exported or set
/// variables, options), which separate native runs would lose.
fn changes_shell_state(text: &str) -> bool {
    let Some(segs) = split_top(text) else { return true };
    segs.iter().any(|s| {
        let w = first_word(s.text);
        matches!(w, "cd" | "pushd" | "popd" | "export" | "unset" | "set" | "source" | "." | "shopt" | "alias" | "declare" | "local" | "readonly" | "trap" | "umask")
            || assigned_name(s.text).is_some()
    })
}

/// `NAME=value ...` at the start of a command: the assigned name. `NAME=value cmd`
/// (a prefix assignment for one command) counts too; it is harmless but rare.
fn assigned_name(seg: &str) -> Option<&str> {
    let t = seg.trim_start();
    let eq = t.find('=')?;
    let name = &t[..eq];
    is_name(name).then_some(name)
}

/// Positions where `$NAME` / `${NAME` is read in `text`.
fn first_ref(text: &str, name: &str) -> Option<usize> {
    let b = text.as_bytes();
    let mut i = 0;
    while let Some(p) = text[i..].find('$') {
        let at = i + p;
        let rest = &text[at + 1..];
        let rest = rest.strip_prefix('{').unwrap_or(rest);
        if rest.starts_with(name) {
            let end = rest.as_bytes().get(name.len()).copied();
            if !end.is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_') {
                return Some(at);
            }
        }
        i = at + 1;
        if i >= b.len() {
            break;
        }
    }
    None
}

fn sep_text(s: Sep) -> &'static str {
    match s {
        Sep::Seq => "; ",
        Sep::And => " && ",
        Sep::Or => " || ",
        Sep::Pipe => " | ",
    }
}

enum Unit {
    Cmd(String),
    Loop { header: String, body: String, redirect_in: Option<String> },
}

/// Recognises the loop shapes in the module docs. `None` when the command has no loop or
/// uses anything this module does not reproduce exactly.
pub(crate) fn plan(cmd: &str) -> Option<Script> {
    let segs = split_top(cmd)?;
    if !segs.iter().any(|s| matches!(first_word(s.text), "for" | "while")) {
        return None;
    }

    // 1. Units joined by separators: plain commands and whole loops.
    let mut units: Vec<(Unit, Option<Sep>)> = Vec::new();
    let mut i = 0;
    while i < segs.len() {
        let seg = &segs[i];
        let w = first_word(seg.text);
        if w == "for" || w == "while" {
            if !matches!(seg.sep, Some(Sep::Seq)) {
                return None;
            }
            let header = seg.text.trim().to_string();
            i += 1;
            // `do` may start the next segment.
            let first = segs.get(i)?;
            let after_do = first.text.trim_start().strip_prefix("do")?;
            if !after_do.is_empty() && !after_do.starts_with([' ', '\t']) {
                return None;
            }
            let mut body = String::new();
            let mut pending: Option<Sep> = None;
            let mut text = after_do.trim();
            let mut cur = i;
            loop {
                let s = &segs[cur];
                if cur != i {
                    text = s.text.trim();
                }
                let fw = first_word(text);
                if fw == "done" {
                    let rest = text["done".len()..].trim();
                    let redirect_in = if rest.is_empty() {
                        None
                    } else {
                        let file = rest.strip_prefix('<')?.trim();
                        if file.is_empty() || file.contains(char::is_whitespace) {
                            return None;
                        }
                        Some(file.to_string())
                    };
                    if body.trim().is_empty() {
                        return None;
                    }
                    units.push((Unit::Loop { header: header.clone(), body: body.clone(), redirect_in }, s.sep));
                    i = cur + 1;
                    break;
                }
                if RESERVED.contains(&fw) {
                    return None;
                }
                if !text.is_empty() {
                    if let Some(p) = pending.take() {
                        if !body.is_empty() {
                            body.push_str(sep_text(p));
                        }
                    }
                    body.push_str(text);
                    pending = s.sep;
                } else if pending.is_none() {
                    pending = s.sep;
                }
                cur += 1;
                if cur >= segs.len() {
                    return None;
                }
            }
            continue;
        }
        if RESERVED.contains(&w) {
            return None;
        }
        let t = seg.text.trim();
        if t.is_empty() {
            // `a;; b` was rejected above; an empty segment here is a trailing `;` / newline.
            if seg.sep.is_some() && seg.sep != Some(Sep::Seq) {
                return None;
            }
            if let Some(last) = units.last_mut() {
                if last.1 == Some(Sep::Seq) || last.1.is_none() {
                    last.1 = seg.sep.or(last.1);
                }
            }
            i += 1;
            continue;
        }
        units.push((Unit::Cmd(t.to_string()), seg.sep));
        i += 1;
    }

    // 2. Group units into pipelines, then into items.
    let mut items: Vec<(Join, Item)> = Vec::new();
    let mut join = Join::Seq;
    let mut u = 0;
    while u < units.len() {
        let mut pipe: Vec<&Unit> = vec![&units[u].0];
        let mut end_sep = units[u].1;
        while end_sep == Some(Sep::Pipe) {
            u += 1;
            let next = units.get(u)?;
            pipe.push(&next.0);
            end_sep = next.1;
        }
        u += 1;
        let loop_pos: Vec<usize> = pipe
            .iter()
            .enumerate()
            .filter(|(_, x)| matches!(x, Unit::Loop { .. }))
            .map(|(k, _)| k)
            .collect();
        let item = match loop_pos.as_slice() {
            [] => Item::Plain(
                pipe.iter()
                    .map(|x| match x {
                        Unit::Cmd(t) => t.as_str(),
                        Unit::Loop { .. } => unreachable!(),
                    })
                    .collect::<Vec<_>>()
                    .join(" | "),
            ),
            [k] => {
                let Unit::Loop { header, body, redirect_in } = pipe[*k] else { unreachable!() };
                let join_cmds = |xs: &[&Unit]| -> Option<String> {
                    let mut v = Vec::new();
                    for x in xs {
                        match x {
                            Unit::Cmd(t) => v.push(t.as_str()),
                            Unit::Loop { .. } => return None,
                        }
                    }
                    Some(v.join(" | "))
                };
                let before = join_cmds(&pipe[..*k])?;
                let after = join_cmds(&pipe[*k + 1..])?;
                let kind = parse_header(header, before, redirect_in.as_deref())?;
                Item::Loop(Loop {
                    kind,
                    body: body.clone(),
                    consumer: (!after.is_empty()).then_some(after),
                })
            }
            _ => return None,
        };
        items.push((join, item));
        join = match end_sep {
            Some(Sep::And) => Join::And,
            Some(Sep::Or) => Join::Or,
            _ => Join::Seq,
        };
    }

    let script = Script { items };
    validate_state(&script)?;
    Some(script)
}

/// `for NAME in WORDS` / `while [IFS=] read [-r] NAMES` plus where its input comes from.
fn parse_header(header: &str, before: String, redirect_in: Option<&str>) -> Option<LoopKind> {
    let mut words = header.split_whitespace();
    match words.next()? {
        "for" => {
            if !before.is_empty() || redirect_in.is_some() {
                return None;
            }
            let var = words.next()?;
            if !is_name(var) || words.next()? != "in" {
                return None;
            }
            let after_in = header.trim_start()["for".len()..].trim_start()[var.len()..].trim_start()["in".len()..]
                .trim()
                .to_string();
            Some(LoopKind::For { var: var.to_string(), words: after_in })
        }
        "while" => {
            let mut w = words.next()?;
            let mut keep_ifs = false;
            if w == "IFS=" {
                keep_ifs = true;
                w = words.next()?;
            }
            if w != "read" {
                return None;
            }
            let mut raw = false;
            let mut vars = Vec::new();
            for a in words {
                if a == "-r" {
                    raw = true;
                } else if is_name(a) {
                    vars.push(a.to_string());
                } else {
                    return None;
                }
            }
            if vars.is_empty() {
                vars.push("REPLY".to_string());
            }
            let producer = match (before.is_empty(), redirect_in) {
                (false, None) => before,
                (true, Some(f)) => format!("cat {f}"),
                _ => return None,
            };
            Some(LoopKind::WhileRead { vars, raw, keep_ifs, producer })
        }
        _ => None,
    }
}

/// Rejects scripts whose pieces would share shell state in bash.
fn validate_state(script: &Script) -> Option<()> {
    for (_, item) in &script.items {
        match item {
            Item::Plain(t) => {
                if changes_shell_state(t) {
                    return None;
                }
            }
            Item::Loop(l) => {
                let words_or_producer = match &l.kind {
                    LoopKind::For { words, .. } => words,
                    LoopKind::WhileRead { producer, .. } => producer,
                };
                if changes_shell_state(words_or_producer) || l.consumer.as_deref().is_some_and(changes_shell_state) {
                    return None;
                }
                let body_segs = split_top(&l.body)?;
                for s in &body_segs {
                    let w = first_word(s.text);
                    if matches!(w, "cd" | "pushd" | "popd" | "export" | "unset" | "set" | "source" | "." | "shopt" | "read" | "declare" | "local" | "readonly" | "trap") {
                        return None;
                    }
                }
                // A variable the body assigns must be assigned before it is read
                // (bash would carry it over from the previous iteration otherwise) and
                // must not be read after the loop.
                let assigned: Vec<&str> = body_segs.iter().filter_map(|s| assigned_name(s.text)).collect();
                for name in &assigned {
                    let set_at = l.body.find(&format!("{name}="))?;
                    if first_ref(&l.body, name).is_some_and(|r| r < set_at) {
                        return None;
                    }
                }
                let mut loop_vars: Vec<&str> = assigned.clone();
                match &l.kind {
                    LoopKind::For { var, .. } => loop_vars.push(var),
                    LoopKind::WhileRead { vars, .. } => loop_vars.extend(vars.iter().map(String::as_str)),
                }
                let later: Vec<&str> = script
                    .items
                    .iter()
                    .skip_while(|(_, it)| !std::ptr::eq(it, item))
                    .skip(1)
                    .flat_map(|(_, it)| match it {
                        Item::Plain(t) => vec![t.as_str()],
                        Item::Loop(l2) => vec![l2.body.as_str()],
                    })
                    .chain(l.consumer.as_deref())
                    .collect();
                for name in &loop_vars {
                    if later.iter().any(|t| first_ref(t, name).is_some()) {
                        return None;
                    }
                }
            }
        }
    }
    Some(())
}

/// Splits one input line the way `read [-r] NAMES` does with the default IFS (or keeps
/// it whole with `IFS=`), returning one value per name.
pub(crate) fn read_fields(line: &str, n: usize, raw: bool, keep_ifs: bool) -> Vec<String> {
    let line = if raw {
        line.to_string()
    } else {
        let mut s = String::with_capacity(line.len());
        let mut chars = line.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(n) = chars.next() {
                    s.push(n);
                }
            } else {
                s.push(c);
            }
        }
        s
    };
    if keep_ifs {
        let mut out = vec![line];
        out.resize(n.max(1), String::new());
        return out;
    }
    let is_ws = |c: char| c == ' ' || c == '\t' || c == '\n';
    let mut out = Vec::with_capacity(n);
    let mut rest = line.trim_start_matches(is_ws);
    for k in 0..n {
        if k + 1 == n {
            out.push(rest.trim_end_matches(is_ws).to_string());
            break;
        }
        let end = rest.find(is_ws).unwrap_or(rest.len());
        out.push(rest[..end].to_string());
        rest = rest[end..].trim_start_matches(is_ws);
    }
    out
}

/// Lines `read` would consume from producer output: only newline-terminated ones (a
/// final line without `\n` makes `read` fail, ending the loop before the body runs).
pub(crate) fn input_lines(out: &str, raw: bool) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut parts: Vec<&str> = out.split('\n').collect();
    parts.pop();
    let mut cont = String::new();
    for p in parts {
        if !raw && p.ends_with('\\') && !p.ends_with("\\\\") {
            cont.push_str(&p[..p.len() - 1]);
            continue;
        }
        if cont.is_empty() {
            lines.push(p.to_string());
        } else {
            cont.push_str(p);
            lines.push(std::mem::take(&mut cont));
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lp(s: &Script, k: usize) -> &Loop {
        match &s.items[k].1 {
            Item::Loop(l) => l,
            Item::Plain(p) => panic!("item {k} is plain: {p}"),
        }
    }

    #[test]
    fn plans_for_loop_with_neighbours_and_consumer() {
        let s = plan(r#"rg -c x f.txt; for n in A 'B C' $(cat l); do echo "== $n: $(rg -n -w "$n" f | awk -F: '{print $1}' | tr '\n' ' ')"; done | sort; echo done"#).unwrap();
        assert_eq!(s.items.len(), 3);
        assert_eq!(s.items[0].1, Item::Plain("rg -c x f.txt".into()));
        let l = lp(&s, 1);
        assert_eq!(l.kind, LoopKind::For { var: "n".into(), words: "A 'B C' $(cat l)".into() });
        assert!(l.body.starts_with("echo \"== $n:"));
        assert_eq!(l.consumer.as_deref(), Some("sort"));
        assert_eq!(s.items[2], (Join::Seq, Item::Plain("echo done".into())));
    }

    #[test]
    fn plans_while_read_with_producer_and_redirect() {
        let s = plan("awk -F: '{print $1}' w.txt | sort -u | while read f; do echo \"$f $(wc -l < $f)\"; done").unwrap();
        let l = lp(&s, 0);
        assert_eq!(
            l.kind,
            LoopKind::WhileRead { vars: vec!["f".into()], raw: false, keep_ifs: false, producer: "awk -F: '{print $1}' w.txt | sort -u".into() }
        );
        let s = plan("while IFS= read -r line; do echo \"[$line]\"; done < in.txt && echo ok").unwrap();
        match &lp(&s, 0).kind {
            LoopKind::WhileRead { producer, raw, keep_ifs, .. } => {
                assert_eq!(producer, "cat in.txt");
                assert!(*raw && *keep_ifs);
            }
            k => panic!("{k:?}"),
        }
        assert_eq!(s.items[1].0, Join::And);
    }

    #[test]
    fn body_assignment_then_test_is_native_but_carried_state_is_not() {
        let s = plan(r#"for f in $(rg -o x src | sort -u); do c=$(rg -c -w "$f" a.cpp); [ "$c" -le 1 ] && echo "$f $c"; done; echo done"#);
        assert!(s.is_some());
        // read before assignment: bash carries the previous iteration's value
        assert!(plan("for f in a b; do echo $c; c=$f; done").is_none());
        // loop variable read after the loop
        assert!(plan("for f in a b; do echo $f; done; echo $f").is_none());
        // state changes and nesting
        assert!(plan("cd src && for f in *.rs; do wc -l $f; done").is_none());
        assert!(plan("n=0; for f in a; do echo $f; done").is_none());
        assert!(plan("for f in a; do for g in b; do echo $g; done; done").is_none());
        assert!(plan("for f in a; do if true; then echo; fi; done").is_none());
        assert!(plan("for f in a; do break; done").is_none());
        assert!(plan("while true; do echo; done").is_none());
        assert!(plan("for ((i=0;i<3;i++)); do echo $i; done").is_none());
        assert!(plan("for f in a; do echo $f; done &").is_none());
        assert!(plan("cat <<EOF | while read l; do echo $l; done\nx\nEOF").is_none());
        // no loop at all
        assert!(plan("rg 'for x in' file; echo while").is_none());
    }

    #[test]
    fn read_splits_like_bash() {
        assert_eq!(read_fields("  a  b c  ", 1, true, false), vec!["a  b c"]);
        assert_eq!(read_fields("  a  b c  ", 2, true, false), vec!["a", "b c"]);
        assert_eq!(read_fields("a", 3, true, false), vec!["a", "", ""]);
        assert_eq!(read_fields("  x\\y ", 1, true, true), vec!["  x\\y "]);
        assert_eq!(read_fields("x\\y", 1, false, false), vec!["xy"]);
        assert_eq!(input_lines("a\nb\npartial", true), vec!["a", "b"]);
        assert_eq!(input_lines("a\\\nb\n", false), vec!["ab"]);
    }
}
