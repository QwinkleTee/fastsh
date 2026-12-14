//! Shared, non-executing command inspection for output selection and metrics.
//! Never expands variables or substitutions. The metrics layer must still
//! allowlist the returned verb before retaining it, and must not store arguments.
use std::borrow::Cow;

/// A word boundary also starts arguments and comments. Only a new command
/// (possibly after shell keywords) can introduce a standalone shell group.
fn command_position(prefix: &str) -> bool {
    let mut after_time = false;
    prefix.split_whitespace().all(|word| {
        let valid = matches!(
            word, "!" | "{" | "if" | "then" | "else" | "elif" | "while" | "until" | "do" | "time"
        ) || (after_time && word == "-p");
        after_time = word == "time";
        valid
    })
}

fn keyword_at(input: &str, keyword: &str) -> bool {
    let Some(rest) = input.strip_prefix(keyword) else { return false };
    rest.is_empty() || rest.starts_with(|c: char| c.is_whitespace() || ";|&<>()".contains(c))
}

/// Unquoted top-level commands and pipeline stages, borrowed from the input.
/// No argument lists are built for stages the caller skips.
pub(crate) fn stages(mut input: &str) -> impl Iterator<Item = &str> {
    // Bare shell groups span stages. Parentheses attached to a word, such
    // as $(...) substitutions, remain opaque within a single argument.
    let mut groups = 0usize;
    let mut case_pattern = false;
    std::iter::from_fn(move || {
        while !input.is_empty() {
            let mut quote = None;
            let mut depth = 0usize;
            let mut boundary = true;
            let mut in_test = false;
            // A case header may span lines. Never emit its subject, 'in' or patterns
            // as a command. A body ending in ';;' is still a real stage.
            let mut skip_header = case_pattern;
            let mut end = input.len();
            let mut next = end;
            let mut chars = input.char_indices().peekable();
            while let Some((i, c)) = chars.next() {
                if c == '\\' && quote != Some('\'') {
                    chars.next();
                    boundary = false;
                    continue;
                }
                if let Some(q) = quote {
                    if c == q {
                        quote = None;
                    }
                    continue;
                }
                match c {
                    '\'' | '"' | '`' => quote = Some(c),
                    '[' if boundary && depth == 0 && keyword_at(&input[i..], "[[")
                        && command_position(&input[..i]) => in_test = true,
                    // The ')' of a grouped condition can touch ']]', but a pattern
                    // like ']]foo' isn't the closing token.
                    ']' if in_test && depth == 0 && (boundary || input[..i].ends_with(')'))
                        && keyword_at(&input[i..], "]]") => in_test = false,
                    'c' if boundary && depth == 0 && keyword_at(&input[i..], "case")
                        && command_position(&input[..i]) => {
                        case_pattern = true;
                        skip_header = true;
                    }
                    // 'esac' may follow 'in' directly for an empty case. Don't
                    // mistake the subject or a parenthesized label for that keyword.
                    'e' if case_pattern && boundary && depth == 0 && keyword_at(&input[i..], "esac")
                        && matches!(input[..i].split_whitespace().next_back(), None | Some("in")) => {
                        case_pattern = false;
                    }
                    // The optional opening parenthesis can be adjacent to 'in'.
                    '(' if case_pattern && depth == 0
                        && (boundary || input[..i].split_whitespace().next_back() == Some("in")) => {}
                    ')' if case_pattern && depth == 0 => {
                        case_pattern = false;
                        end = 0;
                        next = i + 1;
                        break;
                    }
                    '|' if case_pattern => {}
                    '(' if depth == 0 && (boundary || input[..i].ends_with("-p"))
                        && command_position(&input[..i]) => {
                        groups += 1;
                        // The prefix (including 'time -p') is not a separate verb.
                        end = 0;
                        next = i + 1;
                        break;
                    }
                    ')' if groups != 0 && depth == 0 => {
                        groups -= 1;
                        end = i;
                        next = i + 1;
                        break;
                    }
                    '(' => depth += 1,
                    ')' => depth = depth.saturating_sub(1),
                    '#' if boundary && depth == 0 && !in_test => {
                        end = i;
                        next = input[i..].find('\n').map_or(input.len(), |n| i + n + 1);
                        break;
                    }
                    ';' | '\n' | '|' | '&' if depth == 0 && !in_test => {
                        // Do not treat a redirection like 2>&1, &>log or >|log as a separator.
                        let following = chars.peek().map(|&(_, b)| b);
                        let previous = i.checked_sub(1).map(|p| input.as_bytes()[p]);
                        if (c == '&' && (following == Some('>') || matches!(previous, Some(b'<' | b'>'))))
                            || (c == '|' && previous == Some(b'>'))
                        {
                            boundary = false;
                            continue;
                        }
                        end = i;
                        next = i + 1;
                        if c == ';' && matches!(following, Some(';' | '&')) {
                            case_pattern = true;
                            next += if input[i..].starts_with(";;&") { 2 } else { 1 };
                        } else if matches!((c, following), ('&', Some('&')) | ('|', Some('|' | '&'))) {
                            next += 1;
                        }
                        break;
                    }
                    _ => {}
                }
                boundary = c.is_whitespace() || matches!(c, '(' | '{');
            }
            let stage = input[..end].trim();
            input = &input[next..];
            if !skip_header && !stage.is_empty() {
                return Some(stage);
            }
        }
        None
    })
}

pub(crate) struct Words<'a>(&'a str);

impl<'a> Words<'a> {
    /// Return one word, borrowing it unless quoting or escapes need decoding.
    fn word(&mut self) -> Option<Cow<'a, str>> {
        let raw = self.0.trim_start();
        let mut chars = raw.char_indices().peekable();
        let mut quote = None;
        let mut piece = 0;
        let mut end = raw.len();
        let mut cooked = String::new();
        while let Some((i, c)) = chars.next() {
            if quote.is_none()
                && (c.is_whitespace() || matches!(c, '>' | '<')
                    || (c == '&' && raw[i..].starts_with("&>")))
            {
                end = i;
                break;
            }
            if quote == Some(c) {
                quote = None;
            } else if quote.is_none() && matches!(c, '\'' | '"') {
                quote = Some(c);
            } else if c == '\\' && quote != Some('\'') {
                let Some(&(_, escaped)) = chars.peek() else { continue };
                // Preserve literal Windows separators and POSIX double-quoted backslashes.
                if !matches!(escaped, '"' | '\\' | '$' | '`')
                    && (quote.is_some() || !(escaped.is_whitespace()
                        || matches!(escaped, '\'' | '#' | '|' | ';' | '&' | '<' | '>' | '(' | ')')))
                {
                    continue;
                }
                chars.next();
            } else {
                continue;
            }
            cooked.push_str(&raw[piece..i]);
            piece = i + c.len_utf8();
        }
        self.0 = &raw[end..];
        if end == 0 {
            None
        } else if piece == 0 {
            Some(Cow::Borrowed(&raw[..end]))
        } else {
            cooked.push_str(&raw[piece..end]);
            Some(Cow::Owned(cooked))
        }
    }
}

impl<'a> Iterator for Words<'a> {
    type Item = Cow<'a, str>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let raw = self.0.trim_start();
            let redirect = if raw.starts_with("&>") {
                &raw[1..]
            } else {
                raw.trim_start_matches(|c: char| c.is_ascii_digit())
            };
            if !redirect.starts_with(['<', '>']) {
                return self.word();
            }
            self.0 = ["<<<", ">>", "<<", "<>", ">&", "<&", ">|"]
                .iter()
                .find_map(|op| redirect.strip_prefix(*op))
                .unwrap_or(&redirect[1..]);
            // Consume exactly one target, including quoted spaces. A quoted
            // argument such as '>' is never examined as a redirect operator.
            let _ = self.word();
        }
    }
}

fn is_env_assignment(tok: &str) -> bool {
    let Some((key, _)) = tok.split_once('=') else { return false };
    let mut bytes = key.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn normalized_verb(raw: &str) -> String {
    let raw = raw.trim_matches(['`', '(', ')', '{', '}']);
    match raw {
        "[" | "[[" => return "test".into(),
        "." => return "source".into(),
        _ if raw.contains("://") || raw.starts_with(['$', '<', '>', '-']) => return "cmd".into(),
        _ => {}
    }
    let mut leaf = raw.rsplit(['/', '\\']).next().unwrap_or(raw).to_ascii_lowercase();
    for suffix in [".exe", ".cmd", ".bat", ".ps1"] {
        if leaf.len() > suffix.len() && leaf.ends_with(suffix) {
            leaf.truncate(leaf.len() - suffix.len());
            break;
        }
    }
    leaf
}

/// Commands and shell prefixes that launch the command named by their remaining arguments.
fn is_command_wrapper(verb: &str) -> bool {
    matches!(
        verb,
        "env" | "nice" | "nohup" | "sudo" | "timeout" | "time" | "command" | "exec" | "builtin" | "stdbuf"
    )
}

/// Whether `flag` of `wrapper` consumes the following token as its value.
fn wrapper_flag_takes_value(wrapper: &str, flag: &str) -> bool {
    match wrapper {
        "env" => matches!(flag, "-u" | "-C" | "-S" | "--unset" | "--chdir" | "--split-string"),
        "nice" => matches!(flag, "-n" | "--adjustment"),
        "timeout" => matches!(flag, "-s" | "-k" | "--signal" | "--kill-after"),
        "exec" => flag == "-a",
        "stdbuf" => matches!(flag, "-i" | "-o" | "-e" | "--input" | "--output" | "--error"),
        "sudo" => matches!(
            flag,
            "-u" | "-g"
                | "-C"
                | "-D"
                | "-p"
                | "-r"
                | "-t"
                | "-T"
                | "-U"
                | "--user"
                | "--group"
                | "--close-from"
                | "--chdir"
                | "--prompt"
                | "--role"
                | "--type"
                | "--command-timeout"
                | "--other-user"
        ),
        _ => false,
    }
}

pub(crate) struct Head<'a> {
    pub(crate) verb: String,
    pub(crate) args: Words<'a>,
    pub(crate) env_has_warnings: bool,
}

/// Skip shell preambles and wrapper arguments. Preserve the marked argument
/// cursor so codec selection and metric attribution agree on what was run.
pub(crate) fn head(stage: &str) -> Option<Head<'_>> {
    let mut args = Words(stage);
    let mut verb = None;
    let mut wrapper: Option<String> = None;
    let mut fallback = None;
    let mut accepts_flags = false;
    let mut skip_value = false;
    let mut skip_duration = false;
    let mut env_has_warnings = false;

    for word in args.by_ref() {
        let tok = word.as_ref();
        if skip_value {
            skip_value = false;
            continue;
        }
        if let Some(w) = wrapper.as_deref() {
            if accepts_flags && tok.starts_with('-') {
                if tok == "--" {
                    accepts_flags = false;
                } else {
                    skip_value = !tok.contains('=') && wrapper_flag_takes_value(w, tok);
                }
                continue;
            }
            if skip_duration {
                skip_duration = false;
                continue;
            }
        } else {
            if tok == "for" {
                return None;
            }
            if tok.ends_with(')') && !tok.starts_with(['(', '$']) {
                continue;
            }
        }
        if is_env_assignment(tok) {
            let low = tok.to_ascii_lowercase();
            env_has_warnings |= low.contains("warnings") || low.contains("clippy::");
            continue;
        }
        if matches!(tok, "!" | "(" | ")" | "{" | "}" | "&" | "if" | "then" | "else" | "elif"
            | "fi" | "while" | "until" | "do" | "done" | "esac")
        {
            continue;
        }
        let current = normalized_verb(tok);
        if !is_command_wrapper(&current) {
            verb = Some(current);
            break;
        }
        if fallback.is_none() && !matches!(current.as_str(), "command" | "exec" | "builtin") {
            fallback = Some(current.clone());
        }
        skip_duration = current == "timeout";
        accepts_flags = true;
        wrapper = Some(current);
    }
    Some(Head { verb: verb.or(fallback)?, args, env_has_warnings })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stages_preserve_quotes_substitutions_redirects_and_hash_arguments() {
        assert_eq!(
            stages(r#"echo 'a|b' && echo $(printf 'x;y') |& rg "a#b" 2>&1 # skip ; cargo test"#)
                .collect::<Vec<_>>(),
            ["echo 'a|b'", "echo $(printf 'x;y')", r#"rg "a#b" 2>&1"#]
        );
        assert_eq!(
            stages("echo a\\|b &>log || rg a#b >|out\n# skip ; x\ncat f").collect::<Vec<_>>(),
            ["echo a\\|b &>log", "rg a#b >|out", "cat f"]
        );
    }

    #[test]
    fn plain_words_borrow_and_quoted_redirects_are_literals() {
        let mut words = Words(r#"cat '>' 'a b' 2>"error log" 3>&1 &>> "other file""#);
        assert!(matches!(words.next(), Some(Cow::Borrowed("cat"))));
        assert_eq!(words.next().as_deref(), Some(">"));
        assert_eq!(words.next().as_deref(), Some("a b"));
        assert_eq!(words.next(), None);
        assert_eq!(Words(">> >").next(), None);
        let mut path = head(r#"C:\tools\RG.EXE a\ b 'c\d' "#).unwrap();
        assert_eq!(path.verb, "rg");
        assert_eq!(path.args.next().as_deref(), Some("a b"));
        assert_eq!(path.args.next().as_deref(), Some(r"c\d"));
    }
}
