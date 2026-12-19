//! Opt-in summaries of known human-readable command formats. Operate on captured
//! text only: never launch a second process or change a command's exit status.
use super::{
    first_subcommand_skipping, normalize_cmd_verb, split_shell_top_level,
    tokenize_stage_without_redirects,
};
use std::collections::HashMap;
use std::fmt::Write;

#[derive(Clone, Copy)]
pub(super) enum Summary {
    Status,
    Diff,
    Log,
    TypeScript,
    Go,
    Tests,
    Lint,
    Install,
}

impl Summary {
    pub fn classify(cmd: &str) -> Option<Self> {
        if split_shell_top_level(cmd, false).len() != 1
            || split_shell_top_level(cmd, true).len() != 1
        {
            return None;
        }
        let tokens = tokenize_stage_without_redirects(cmd);
        let (program, args) = tokens.split_first()?;
        let verb = normalize_cmd_verb(program);
        if args.iter().any(|a| {
            matches!(
                a.as_str(),
                "-json" | "--json" | "--porcelain" | "--format" | "-z" | "--message-format=json"
            ) || a.starts_with("--format=")
                || a.starts_with("--porcelain=")
        }) {
            return None;
        }
        let sub = first_subcommand_skipping(
            args,
            &[
                "-C",
                "--cwd",
                "--prefix",
                "--dir",
                "-c",
                "--git-dir",
                "--work-tree",
            ],
        );
        let tool = match verb.as_str() {
            "git" => {
                let (idx, operation) = sub?;
                if args[idx + 1..].iter().any(|a| {
                    a.starts_with('-')
                        && !matches!(a.as_str(), "--cached" | "--staged" | "--no-color" | "--")
                }) {
                    return None;
                }
                return match operation {
                    "status" => Some(Self::Status),
                    "diff" => Some(Self::Diff),
                    "log" => Some(Self::Log),
                    _ => None,
                };
            }
            "go" if sub?.1 == "test" => return Some(Self::Go),
            "cargo" if sub?.1 == "test" => return Some(Self::Tests),
            "python" | "py" | "python3" if args.first()?.as_str() == "-m" => args.get(1)?.as_str(),
            "npx" | "pnpx" | "pnpm" | "npm" | "yarn" | "bun" => {
                let (idx, sub) = sub?;
                match sub {
                    "exec" | "run" => args.get(idx + 1)?.as_str(),
                    "install" | "i" | "ci" | "add" => return Some(Self::Install),
                    _ => sub,
                }
            }
            _ => verb.as_str(),
        };
        match tool {
            "tsc" | "typecheck" => Some(Self::TypeScript),
            "eslint" | "lint" => Some(Self::Lint),
            "pytest" | "py.test" => Some(Self::Tests),
            _ => None,
        }
    }
    pub fn render(self, text: &str) -> Option<String> {
        if text.len() < 80 || text.contains('\0') {
            return None;
        }
        let mut out = match self {
            Self::Status => status(text),
            Self::Log => log(text),
            Self::Diff => diff(text),
            Self::TypeScript | Self::Lint => diagnostics(text, matches!(self, Self::Lint)),
            _ => progress(text, self),
        };
        if !text.ends_with('\n') {
            out.pop();
        }
        (out.len() < text.len()).then_some(out)
    }
}

fn status(text: &str) -> String {
    let mut out = String::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let section = match line {
            "Changes to be committed:" => "staged",
            "Changes not staged for commit:" => "unstaged",
            "Untracked files:" => "untracked",
            "Unmerged paths:" => "conflicts",
            _ => {
                writeln!(out, "{line}").unwrap();
                continue;
            }
        };
        while lines
            .peek()
            .is_some_and(|s| s.starts_with("  (use ") && s.ends_with(')'))
        {
            lines.next();
        }
        let mut files = Vec::new();
        while let Some(file) = lines.peek().and_then(|s| s.strip_prefix('\t')) {
            files.push(file);
            lines.next();
        }
        writeln!(out, "[{section}: {}]", files.len()).unwrap();
        for file in files {
            writeln!(out, "{file}").unwrap();
        }
    }
    out
}

// Only collapse the redundant headers of a same-path text patch. Renames,
// binary patches, mode changes and unusual quoted paths stay intact.
fn diff(text: &str) -> String {
    let mut out = String::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if let Some((a, b)) = line
            .strip_prefix("diff --git a/")
            .and_then(|v| v.split_once(" b/"))
        {
            let mut probe = lines.clone();
            if a == b
                && probe.next().is_some_and(|v| v.starts_with("index "))
                && probe.next().and_then(|v| v.strip_prefix("--- a/")) == Some(a)
                && probe.next().and_then(|v| v.strip_prefix("+++ b/")) == Some(b)
                && probe.clone().next().is_some_and(|s| s.starts_with("@@ "))
            {
                writeln!(out, "[diff: {a}]").unwrap();
                lines = probe;
                continue;
            }
        }
        writeln!(out, "{line}").unwrap();
    }
    out
}

fn log(text: &str) -> String {
    let mut out = String::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let mut probe = lines.clone();
        if let Some(hash) = line
            .strip_prefix("commit ")
            .filter(|h| matches!(h.len(), 40 | 64) && h.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            if let (Some(author), Some(date), Some("")) = (
                probe.next().and_then(|s| s.strip_prefix("Author: ")),
                probe.next().and_then(|s| s.strip_prefix("Date: ")),
                probe.next(),
            ) {
                writeln!(out, "{hash} | {author} | {}", date.trim()).unwrap();
                lines = probe;
                continue;
            }
        }
        writeln!(out, "{line}").unwrap();
    }
    out
}

fn numeric_pair(value: &str, sep: char) -> bool {
    value.split_once(sep).is_some_and(|(line, col)| {
        [line, col]
            .iter()
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    })
}

fn diagnostic(line: &str, lint: bool) -> Option<(&str, &str)> {
    if lint {
        let trimmed = line.trim_start();
        let pos = trimmed.find(char::is_whitespace)?;
        let message = trimmed[pos..].trim_start();
        if !numeric_pair(&trimmed[..pos], ':')
            || !matches!(
                message.split_ascii_whitespace().next()?,
                "error" | "warning"
            )
        {
            return None;
        }
        return Some((&trimmed[..pos], message));
    }
    let (path, rest) = line.split_once(": error TS")?;
    let (code, _) = rest.split_once(": ")?;
    if code.is_empty() || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (_, coords) = path.strip_suffix(')')?.rsplit_once('(')?;
    numeric_pair(coords, ',').then_some((path, &line[path.len() + 2..]))
}

// Only group uninterrupted diagnostic blocks. A filename, caret or indented
// continuation belongs to its original location, not to the preceding group.
fn diagnostics(text: &str, lint: bool) -> String {
    let mut out = String::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let Some((pos, msg)) = diagnostic(line, lint) else {
            writeln!(out, "{line}").unwrap();
            continue;
        };
        let mut groups = vec![(msg, vec![pos])];
        let mut index = HashMap::from([(msg, 0)]);
        let mut last = 0;
        while let Some((pos, msg)) = lines.peek().and_then(|line| diagnostic(line, lint)) {
            lines.next();
            let idx = *index.entry(msg).or_insert_with(|| {
                groups.push((msg, Vec::new()));
                groups.len() - 1
            });
            groups[idx].1.push(pos);
            last = idx;
        }
        if !lint
            && lines
                .peek()
                .is_some_and(|s| s.starts_with(char::is_whitespace))
        {
            // Don't move the final diagnostic away from its continuation.
            let last_pos = groups[last].1.pop().unwrap();
            let last_msg = groups[last].0;
            groups.push((last_msg, vec![last_pos]));
        }
        for (msg, positions) in groups {
            if positions.is_empty() {
                continue;
            }
            writeln!(out, "{}: {msg}", positions.join(", ")).unwrap();
        }
    }
    out
}

fn progress_kind(line: &str, tool: Summary) -> Option<&'static str> {
    match tool {
        Summary::Go if line.starts_with("ok  \t") || line.starts_with("ok\t") => {
            Some("packages passed")
        }
        Summary::Go if line.starts_with("?   \t") && line.ends_with("[no test files]") => {
            Some("packages without tests")
        }
        Summary::Go if line.starts_with("--- PASS: ") && line.ends_with("s)") => {
            Some("tests passed")
        }
        Summary::Tests if line.starts_with("test ") && line.ends_with(" ... ok") => {
            Some("tests passed")
        }
        Summary::Tests
            if line.contains("::") && line.split_ascii_whitespace().nth(1) == Some("PASSED") =>
        {
            Some("tests passed")
        }
        Summary::Install
            if line.starts_with("Progress: resolved ")
                && line.contains(", downloaded ")
                && !line.ends_with("done") =>
        {
            Some("progress updates")
        }
        Summary::Install if line.starts_with("npm http fetch GET 200 ") => {
            Some("successful downloads")
        }
        _ => None,
    }
}
fn progress(text: &str, tool: Summary) -> String {
    let mut out = String::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let Some(kind) = progress_kind(line, tool) else {
            writeln!(out, "{line}").unwrap();
            continue;
        };
        let mut count = 1;
        while lines
            .peek()
            .is_some_and(|s| progress_kind(s, tool) == Some(kind))
        {
            lines.next();
            count += 1;
        }
        if count > 1 {
            writeln!(out, "[{count} {kind}]").unwrap();
        } else {
            writeln!(out, "{line}").unwrap();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostics_keep_locations_codes_and_continuations() {
        let msg = "error TS1234: Type 'x' is not assignable to type 'y'.";
        let raw=format!("一.ts(1,1): {msg}\r\nb.ts(2,2): error TS1235: unrelated\r\nc.ts(3,3): {msg}\r\nd.ts(4,4): {msg}\r\n  children differ\r\n");
        let output = Summary::classify("pnpm exec tsc --noEmit --pretty false")
            .unwrap()
            .render(&raw)
            .unwrap();
        assert!(output.contains("一.ts(1,1), c.ts(3,3): error TS1234"));
        assert!(output.contains("b.ts(2,2): error TS1235: unrelated"));
        assert!(output.contains(&format!("d.ts(4,4): {msg}\n  children differ")));
        assert!(Summary::classify("tsc | head").is_none());
        assert!(Summary::classify("git status && tsc").is_none());
    }

    #[test]
    fn separate_lint_files_and_preserve_test_failures() {
        let msg = "error  Avoid using any as a type   @typescript-eslint/no-explicit-any";
        let lint = format!("x.ts\n  1:2  {msg}\n  2:3  {msg}\ny.ts\n  4:5  {msg}\n");
        let out = Summary::Lint.render(&lint).unwrap();
        assert!(out.contains("1:2, 2:3: error"));
        assert!(out.contains("y.ts\n4:5: error"));
        for (command, line) in [
            ("go test ./...", "ok  \texample.com/a\t0.001s"),
            ("cargo test", "test net::test_x ... ok"),
            ("python -m pytest -v", "test_a.py::test_b PASSED [ 20%]"),
            (
                "pnpm install",
                "Progress: resolved 99, reused 0, downloaded 32, added 31",
            ),
        ] {
            let raw = format!(
                "{}--- FAIL: TestRead\n    a.go:77: wrong result\npanic: trace\n",
                format!("{line}\n").repeat(8)
            );
            let out = Summary::classify(command).unwrap().render(&raw).unwrap();
            assert!(out.starts_with("[8 "), "{out}");
            assert!(out.ends_with("--- FAIL: TestRead\n    a.go:77: wrong result\npanic: trace\n"));
        }
        assert!(Summary::classify("go test -json ./...").is_none());
    }
}
