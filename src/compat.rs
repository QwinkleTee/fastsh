//! Compatibility layer: decides *before execution* whether fastsh can run a command
//! faithfully, and locates the real tools to delegate to when it cannot.
//!
//! Contract: a built-in that shares its name with a real tool (`rg`, `grep`, `sed`, …)
//! either behaves like that tool or does not run at all. Unknown or not-faithfully
//! implemented flags are routed to the same-named executable on `PATH` (tier 1), and
//! syntax that `deno_task_shell` cannot execute (`if`/`for`, `${VAR}`, heredocs, …) is
//! routed to Git Bash (tier 2). Delegation never happens under `--root`, and
//! `FASTSH_NO_FALLBACK=1` turns it off entirely.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::runner_win;

/// Built-ins that shadow a real, same-named tool. Only these are delegated.
pub(crate) fn shadows_real_tool(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "rg" | "grep"
            | "fd"
            | "find"
            | "ls"
            | "cat"
            | "head"
            | "tail"
            | "wc"
            | "sort"
            | "uniq"
            | "sed"
            | "diff"
            | "cut"
            | "tr"
            | "tee"
            | "xargs"
            | "nl"
            | "du"
            | "basename"
            | "dirname"
            | "realpath"
            | "touch"
            | "printf"
            | "which"
            | "env"
            | "fold"
            | "awk"
            | "jq"
            | "iconv"
            | "mkdir"
            | "rm"
            | "cp"
            | "mv"
    )
}

/// A printf format escape the built-in cannot reproduce: `\NNN` above 0x7F (the real
/// printf writes that raw byte; the built-in output is UTF-8 text) and `\x`, `\u`, `\U`,
/// `\c`, `\e`, `\E`, which it does not implement.
fn printf_unsupported_escape(fmt: &str) -> Option<String> {
    let b = fmt.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] != b'\\' {
            i += 1;
            continue;
        }
        let next = b[i + 1];
        match next {
            b'0'..=b'7' => {
                let mut v = 0u32;
                let mut n = 0;
                while n < 3 && i + 1 + n < b.len() && (b'0'..=b'7').contains(&b[i + 1 + n]) {
                    v = v * 8 + u32::from(b[i + 1 + n] - b'0');
                    n += 1;
                }
                if v > 0x7f {
                    return Some(format!("\\{} (raw byte)", &fmt[i + 1..i + 1 + n]));
                }
                i += 1 + n;
            }
            b'x' => {
                // Native printf emits `\xHH` as a character, so only ASCII values match bash.
                let mut v = 0u32;
                let mut n = 0;
                while n < 2 && i + 2 + n < b.len() && b[i + 2 + n].is_ascii_hexdigit() {
                    v = v * 16 + char::from(b[i + 2 + n]).to_digit(16).unwrap_or(0);
                    n += 1;
                }
                if v > 0x7f {
                    return Some(format!("\\x{} (raw byte)", &fmt[i + 2..i + 2 + n]));
                }
                i += 2 + n;
            }
            b'c' => return Some("\\c escape".to_string()),
            _ => i += 2,
        }
    }
    None
}

/// A lone `--help` (or `-h` where it means help) for a built-in with native usage text:
/// the native text describes what fastsh actually implements, so it is not delegated.
fn native_help_request(name_lower: &str, args: &[String]) -> bool {
    const HELP_TOOLS: &[&str] = &[
        "awk", "printf", "tr", "cut", "tee", "xargs", "nl", "stat", "du", "basename", "dirname",
        "realpath", "touch", "which", "env", "fold", "compact", "jq",
    ];
    match args {
        [a] if a == "--help" => HELP_TOOLS.contains(&name_lower),
        // `du -h` is human-readable sizes, not help.
        [a] if a == "-h" => name_lower != "du" && HELP_TOOLS.contains(&name_lower),
        _ => false,
    }
}

/// Built-ins whose delegated run may change files, so the workspace cache must be dropped.
pub(crate) fn mutates_files(name_lower: &str) -> bool {
    matches!(name_lower, "sed" | "tee" | "touch" | "mkdir" | "rm" | "cp" | "mv" | "iconv")
}

pub(crate) fn fallback_disabled() -> bool {
    std::env::var("FASTSH_NO_FALLBACK")
        .map(|v| {
            let v = v.trim();
            !v.is_empty() && v != "0" && !v.eq_ignore_ascii_case("false")
        })
        .unwrap_or(false)
}

/// Delegation is allowed only without a `--root` fence (external tools are not fenced).
pub(crate) fn fallback_allowed(has_root: bool) -> bool {
    !has_root && !fallback_disabled()
}

/// Whether text uses CRLF line endings: its first line break is `\r\n`.
pub(crate) fn is_crlf_text(bytes: &[u8]) -> bool {
    match bytes.iter().position(|&b| b == b'\n') {
        Some(i) => i > 0 && bytes[i - 1] == b'\r',
        None => false,
    }
}

/// The files a `sed -i` command line edits that are CRLF now, so a delegated GNU sed
/// (which writes LF) can be followed by [`restore_crlf`]. Empty without `-i`.
pub(crate) fn sed_inplace_crlf_files(args: &[String], cwd: &Path) -> Vec<PathBuf> {
    let mut in_place = false;
    let mut has_script_opt = false;
    let mut positional: Vec<&str> = Vec::new();
    let mut dashdash = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if dashdash || a == "-" || !a.starts_with('-') {
            positional.push(a);
        } else if a == "--" {
            dashdash = true;
        } else if a == "-e" || a == "-f" {
            has_script_opt = true;
            i += 1;
        } else if a == "-l" {
            i += 1;
        } else if a.starts_with("--expression") || a.starts_with("--file") {
            has_script_opt = true;
        } else if a == "--in-place" || a.starts_with("--in-place=") {
            in_place = true;
        } else if !a.starts_with("--") && a[1..].contains('i') {
            in_place = true;
            if a[1..].starts_with('e') || a[1..].starts_with('f') {
                has_script_opt = true;
            }
        }
        i += 1;
    }
    if !in_place {
        return Vec::new();
    }
    let files = if has_script_opt { &positional[..] } else { positional.get(1..).unwrap_or(&[]) };
    files
        .iter()
        .map(|f| {
            let p = PathBuf::from(f.replace('/', "\\"));
            if p.is_absolute() { p } else { cwd.join(p) }
        })
        .filter(|p| std::fs::read(p).is_ok_and(|b| is_crlf_text(&b)))
        .collect()
}

/// Rewrites bare `\n` line breaks as `\r\n` in files that were CRLF before a delegated
/// `sed -i` ran.
pub(crate) fn restore_crlf(files: &[PathBuf]) {
    for p in files {
        let Ok(bytes) = std::fs::read(p) else { continue };
        if is_crlf_text(&bytes) && !bytes.windows(2).any(|w| w[1] == b'\n' && w[0] != b'\r') {
            continue;
        }
        let mut out = Vec::with_capacity(bytes.len() + bytes.len() / 32);
        let mut prev = 0u8;
        for &b in &bytes {
            if b == b'\n' && prev != b'\r' {
                out.push(b'\r');
            }
            out.push(b);
            prev = b;
        }
        let _ = std::fs::write(p, out);
    }
}

/// Resolves an external command like [`runner_win::resolve_executable`], then, for a bare
/// name that is not on `PATH`, falls back to Git for Windows' `usr\bin` (`file`, `od`,
/// `xxd`, `md5sum`, ...), which Git Bash would find. Off under `--root` and
/// `FASTSH_NO_FALLBACK`, like the other fallbacks.
pub(crate) fn resolve_command(
    name: &str,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    has_root: bool,
) -> Result<PathBuf, String> {
    let err = match runner_win::resolve_executable(OsStr::new(name), cwd, env) {
        Ok(p) => return Ok(p),
        Err(e) => e,
    };
    let bare = !name.is_empty() && !name.contains(['/', '\\', ':', '.']);
    if bare && err.contains("command not found") && fallback_allowed(has_root) {
        if let Some(root) = git_root() {
            let p = root.join("usr").join("bin").join(format!("{}.exe", name.to_ascii_lowercase()));
            if p.is_file() {
                return Ok(p);
            }
        }
    }
    Err(err)
}

// ============================================================================
// Locating real tools
// ============================================================================

fn env_lookup<'a>(env: &'a HashMap<OsString, OsString>, key: &str) -> Option<&'a OsStr> {
    env.iter()
        .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_os_str())
}

fn path_starts_with_ci(candidate: &Path, prefix: &Path) -> bool {
    let c = candidate.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    let mut p = prefix.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    if p.is_empty() {
        return false;
    }
    if !p.ends_with('\\') {
        p.push('\\');
    }
    c.starts_with(&p)
}

/// `C:\Windows\System32\find.exe`, `sort.exe` and WSL's `bash.exe` share names with
/// POSIX tools but are entirely different programs.
fn is_windows_system_tool(p: &Path) -> bool {
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("windir"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    path_starts_with_ci(p, &root)
}

fn is_self_exe(p: &Path) -> bool {
    static SELF: OnceLock<Option<PathBuf>> = OnceLock::new();
    let me = SELF.get_or_init(|| std::env::current_exe().ok().and_then(|p| p.canonicalize().ok()));
    match (me, p.canonicalize().ok()) {
        (Some(me), Some(other)) => me == &other,
        _ => false,
    }
}

fn git_root_from_git_exe(git: &Path) -> Option<PathBuf> {
    // <root>\cmd\git.exe, <root>\bin\git.exe, <root>\mingw64\bin\git.exe
    let mut dir = git.parent()?;
    for _ in 0..3 {
        if dir.join("usr").join("bin").join("bash.exe").is_file() {
            return Some(dir.to_path_buf());
        }
        dir = dir.parent()?;
    }
    None
}

/// Git for Windows installation root (contains `usr\bin` with GNU tools and `bin\bash.exe`).
pub(crate) fn git_root() -> Option<&'static Path> {
    static ROOT: OnceLock<Option<PathBuf>> = OnceLock::new();
    ROOT.get_or_init(|| {
        if let Some(r) = std::env::var_os("FASTSH_GIT_ROOT").map(PathBuf::from) {
            if r.join("usr").join("bin").is_dir() {
                return Some(r);
            }
        }
        if let Ok(git) = which::which("git") {
            if let Some(r) = git_root_from_git_exe(&git) {
                return Some(r);
            }
        }
        let mut candidates: Vec<PathBuf> = Vec::new();
        for var in ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"] {
            if let Some(v) = std::env::var_os(var) {
                candidates.push(PathBuf::from(v).join("Git"));
            }
        }
        if let Some(v) = std::env::var_os("LOCALAPPDATA") {
            candidates.push(PathBuf::from(v).join("Programs").join("Git"));
        }
        if let Some(v) = std::env::var_os("USERPROFILE") {
            candidates.push(PathBuf::from(v).join("scoop").join("apps").join("git").join("current"));
        }
        candidates
            .into_iter()
            .find(|r| r.join("usr").join("bin").join("bash.exe").is_file())
    })
    .as_deref()
}

/// Git Bash launcher. `bin\bash.exe` sets up `/usr/bin` + `/mingw64/bin` on `PATH`, unlike
/// `usr\bin\bash.exe`. `FASTSH_BASH` overrides.
pub(crate) fn bash_path() -> Option<&'static Path> {
    static BASH: OnceLock<Option<PathBuf>> = OnceLock::new();
    BASH.get_or_init(|| {
        if let Some(b) = std::env::var_os("FASTSH_BASH").map(PathBuf::from) {
            if b.is_file() && !is_windows_system_tool(&b) {
                return Some(b);
            }
        }
        let root = git_root()?;
        [root.join("bin").join("bash.exe"), root.join("usr").join("bin").join("bash.exe")]
            .into_iter()
            .find(|p| p.is_file())
    })
    .as_deref()
}

/// The real, same-named tool to delegate to: first on `PATH` (skipping Windows' own
/// `find.exe`/`sort.exe` and fastsh itself), then Git for Windows' `usr\bin`.
pub(crate) fn resolve_real_tool(
    name_lower: &str,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
) -> Option<PathBuf> {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    use std::sync::Mutex;
    type ToolCache = Mutex<HashMap<(String, u64), Option<PathBuf>>>;
    static CACHE: OnceLock<ToolCache> = OnceLock::new();
    let mut h = DefaultHasher::new();
    env_lookup(env, "PATH").hash(&mut h);
    let key = (name_lower.to_string(), h.finish());
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(hit) = cache.lock().ok().and_then(|g| g.get(&key).cloned()) {
        if hit.as_ref().is_none_or(|p| p.is_file()) {
            return hit;
        }
    }
    let found = resolve_real_tool_uncached(name_lower, cwd, env);
    if let Ok(mut g) = cache.lock() {
        if g.len() > 256 {
            g.clear();
        }
        g.insert(key, found.clone());
    }
    found
}

fn resolve_real_tool_uncached(
    name_lower: &str,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
) -> Option<PathBuf> {
    if let Some(path_var) = env_lookup(env, "PATH") {
        if let Ok(found) = which::which_in_all(name_lower, Some(path_var), cwd) {
            for p in found {
                if !is_windows_system_tool(&p) && !is_self_exe(&p) {
                    return Some(p);
                }
            }
        }
    } else if let Ok(p) = runner_win::resolve_executable(OsStr::new(name_lower), cwd, env) {
        if !is_windows_system_tool(&p) && !is_self_exe(&p) {
            return Some(p);
        }
    }
    let git_tool = git_root()?.join("usr").join("bin").join(format!("{name_lower}.exe"));
    git_tool.is_file().then_some(git_tool)
}

/// The environment for a delegated real tool. A tool taken from Git for Windows'
/// `usr\bin` (which is usually not on `PATH`) gets that directory prepended to its
/// `PATH`, as in Git Bash, so it can find sibling tools (`xargs wc`, `find -exec grep`).
/// `None` means the environment needs no change.
pub(crate) fn tool_env(
    exe: &Path,
    env: &HashMap<OsString, OsString>,
) -> Option<HashMap<OsString, OsString>> {
    let dir = exe.parent()?;
    let usr_bin = git_root()?.join("usr").join("bin");
    let norm = |p: &OsStr| {
        p.to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    let dir_n = norm(dir.as_os_str());
    if dir_n != norm(usr_bin.as_os_str()) {
        return None;
    }
    let key = env
        .keys()
        .find(|k| k.to_string_lossy().eq_ignore_ascii_case("PATH"))
        .cloned()
        .unwrap_or_else(|| OsString::from("PATH"));
    let old = env.get(&key).cloned().unwrap_or_default();
    if std::env::split_paths(&old).any(|p| norm(p.as_os_str()) == dir_n) {
        return None;
    }
    let mut new = dir.as_os_str().to_os_string();
    if !old.is_empty() {
        new.push(";");
        new.push(&old);
    }
    let mut out = env.clone();
    out.insert(key, new);
    Some(out)
}

// ============================================================================
// Tier 2: syntax deno_task_shell cannot execute faithfully
// ============================================================================

/// Command words that only a real bash can execute (keywords and shell builtins that
/// `deno_task_shell` lacks). In fastsh they would turn into "command not found".
pub(crate) fn bash_only_command(word: &str) -> bool {
    matches!(
        word,
        "[[" | "]]"
            | "{"
            | "}"
            | "!"
            | "function"
            | "eval"
            | "source"
            | "."
            | "trap"
            | "read"
            | "shift"
            | "let"
            | "time"
            | "wait"
            | "pushd"
            | "popd"
            | "dirs"
            | "exec"
            | "local"
            | "declare"
            | "typeset"
            | "readonly"
            | "return"
            | "getopts"
            | "ulimit"
            | "umask"
            | "alias"
            | "unalias"
            | "type"
            | "hash"
            | "command"
            | "builtin"
            | "mapfile"
            | "readarray"
            | "jobs"
            | "fg"
            | "bg"
            | "disown"
            | "compgen"
            | "caller"
            | "enable"
            | "times"
            | "coproc"
            | "select"
            | "if"
            | "then"
            | "elif"
            | "else"
            | "fi"
            | "for"
            | "while"
            | "until"
            | "do"
            | "done"
            | "case"
            | "esac"
            | "in"
    )
}

/// `set` options `deno_task_shell` implements; anything else (`-u`, `-x`, `-euo`) is bash-only.
pub(crate) fn set_args_supported(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-e" | "+e" => {}
            "-o" | "+o" if args.get(i + 1).map(String::as_str) == Some("pipefail") => i += 1,
            _ => return false,
        }
        i += 1;
    }
    true
}

const BASH_SPECIAL_VARS: &[&str] = &[
    "RANDOM",
    "SECONDS",
    "LINENO",
    "PIPESTATUS",
    "FUNCNAME",
    "BASH_SOURCE",
    "BASH_REMATCH",
    "BASH_VERSION",
    "BASHPID",
    "EPOCHSECONDS",
    "EPOCHREALTIME",
    "OSTYPE",
    "HOSTNAME",
];

/// Scans a command for constructs `deno_task_shell` misexecutes *silently* (prints
/// `${HOME}` literally, treats `((i++))` as a command, …). Returns a short
/// description of the first one found.
pub(crate) fn bash_only_syntax(cmd: &str) -> Option<&'static str> {
    let b = cmd.as_bytes();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    while i < b.len() {
        let c = b[i];
        if in_single {
            if c == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        let at_word_start = i == 0
            || matches!(b[i - 1], b' ' | b'\t' | b'\n' | b'\r' | b';' | b'|' | b'&' | b'(' | b')');
        match c {
            b'\\' => {
                i += 2;
                continue;
            }
            b'\'' if !in_double => in_single = true,
            b'"' => in_double = !in_double,
            b'#' if !in_double && at_word_start => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'$' => {
                let next = b.get(i + 1).copied();
                match next {
                    Some(b'{') => return Some("${...} parameter expansion"),
                    Some(b'@' | b'*' | b'#' | b'$' | b'!' | b'-') => return Some("special parameter ($@, $#, $$, ...)"),
                    Some(b'\'') if !in_double => return Some("$'...' quoting"),
                    Some(n) if n.is_ascii_uppercase() => {
                        let start = i + 1;
                        let mut end = start;
                        while end < b.len() && (b[end].is_ascii_alphanumeric() || b[end] == b'_') {
                            end += 1;
                        }
                        let name = &cmd[start..end];
                        if BASH_SPECIAL_VARS.contains(&name) {
                            return Some("bash special variable");
                        }
                    }
                    _ => {}
                }
            }
            b'(' if !in_double && b.get(i + 1) == Some(&b'(') && at_word_start => {
                return Some("((...)) arithmetic");
            }
            b'(' if !in_double && i > 0 && b[i - 1] == b'=' => {
                // NAME=(a b c) array assignment (but not `$(`, handled by `$` above).
                let mut j = i - 1;
                while j > 0 && (b[j - 1].is_ascii_alphanumeric() || b[j - 1] == b'_') {
                    j -= 1;
                }
                if j < i - 1 {
                    return Some("array assignment");
                }
            }
            b'<' | b'>' if !in_double && b.get(i + 1) == Some(&b'(') => {
                return Some("process substitution");
            }
            b'<' if !in_double && b.get(i + 1) == Some(&b'<') => return Some("heredoc"),
            _ => {}
        }
        i += 1;
    }
    None
}

/// Text handed to Git Bash: only unquoted/double-quoted `X:\path` backslashes are
/// normalized (bash would otherwise eat them); `/dev/null` and `/c/...` stay as-is.
pub(crate) fn command_for_bash(cmd: &str) -> String {
    let b = cmd.as_bytes();
    let mut out = String::with_capacity(cmd.len());
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    while i < b.len() {
        let ch = cmd[i..].chars().next().unwrap_or('\0');
        let len = ch.len_utf8();
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            out.push(ch);
            i += len;
            continue;
        }
        match ch {
            '\'' if !in_double => {
                in_single = true;
                out.push(ch);
                i += len;
                continue;
            }
            '"' => {
                in_double = !in_double;
                out.push(ch);
                i += len;
                continue;
            }
            '\\' => {
                // keep escapes intact (`\"`, `\$`, `\\`)
                out.push(ch);
                if let Some(n) = cmd[i + 1..].chars().next() {
                    out.push(n);
                    i += 1 + n.len_utf8();
                } else {
                    i += 1;
                }
                continue;
            }
            _ => {}
        }
        let at_boundary = i == 0
            || matches!(b[i - 1], b' ' | b'\t' | b'\n' | b'\r' | b'=' | b'>' | b'<' | b'(' | b'"' | b';' | b'|' | b'&');
        if at_boundary
            && ch.is_ascii_alphabetic()
            && b.get(i + 1) == Some(&b':')
            && b.get(i + 2) == Some(&b'\\')
        {
            out.push(ch);
            out.push(':');
            i += 2;
            while i < b.len() {
                let n = cmd[i..].chars().next().unwrap_or('\0');
                let stop = if in_double {
                    n == '"' || n == '\n'
                } else {
                    matches!(n, ' ' | '\t' | '\n' | '\r' | '|' | '&' | ';' | '>' | '<' | ')' | '"' | '\'')
                };
                if stop {
                    break;
                }
                out.push(if n == '\\' { '/' } else { n });
                i += n.len_utf8();
            }
            continue;
        }
        out.push(ch);
        i += len;
    }
    out
}

// ============================================================================
// Tier 1: per-command flag support ("support list")
// ============================================================================

/// getopt-style description of exactly what a built-in implements faithfully.
struct Spec<'a> {
    /// Boolean short flags, clusterable (`-la`).
    short: &'a str,
    /// Short flags taking a value, attached (`-n5`) or separate (`-n 5`).
    short_val: &'a str,
    /// Boolean long flags.
    long: &'a [&'a str],
    /// Long flags taking the next argument as value.
    long_val: &'a [&'a str],
    /// Long flags accepting `--flag=value`.
    long_eq: &'a [&'a str],
    /// Whether short flags may be clustered (`-la`); otherwise each must stand alone.
    cluster: bool,
}

/// Scans `args` against `spec`. Returns the first unsupported token, or the positionals.
fn scan<'s>(spec: &Spec, args: &'s [String]) -> Result<Vec<&'s str>, String> {
    let mut pos = Vec::new();
    let mut i = 0;
    let mut dashdash = false;
    while i < args.len() {
        let a = args[i].as_str();
        if dashdash || a == "-" || !a.starts_with('-') {
            pos.push(a);
        } else if a == "--" {
            dashdash = true;
        } else if let Some(long) = a.strip_prefix("--") {
            let name = long.split('=').next().unwrap_or("");
            let flag = format!("--{name}");
            if long.contains('=') {
                if !spec.long_eq.contains(&flag.as_str()) {
                    return Err(flag);
                }
            } else if spec.long_val.contains(&a) {
                i += 1;
            } else if !spec.long.contains(&a) {
                return Err(a.to_string());
            }
        } else if !spec.cluster {
            let mut chars = a[1..].chars();
            let c = chars.next().unwrap_or('-');
            let rest = chars.as_str();
            if spec.short_val.contains(c) {
                if rest.is_empty() {
                    i += 1;
                }
            } else if !(spec.short.contains(c) && rest.is_empty()) {
                return Err(a.to_string());
            }
        } else {
            let chars: Vec<char> = a[1..].chars().collect();
            let mut j = 0;
            while j < chars.len() {
                let c = chars[j];
                if spec.short_val.contains(c) {
                    if j + 1 == chars.len() {
                        i += 1;
                    }
                    break;
                }
                if !spec.short.contains(c) {
                    return Err(format!("-{c}"));
                }
                j += 1;
            }
        }
        i += 1;
    }
    Ok(pos)
}

fn simple(spec: &Spec, args: &[String]) -> Option<String> {
    scan(spec, args).err()
}

fn no_flags(args: &[String]) -> Option<String> {
    for a in args {
        if a == "--" {
            return None;
        }
        if a.starts_with('-') && a != "-" {
            return Some(a.clone());
        }
    }
    None
}

fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn check_head_tail(is_head: bool, args: &[String]) -> Option<String> {
    let count_ok = |v: &str| is_digits(v) || (!is_head && v.strip_prefix('+').is_some_and(is_digits));
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-q" | "--quiet" | "--silent" | "-v" | "--verbose" | "-" => {}
            "-n" | "--lines" => {
                i += 1;
                if !args.get(i).is_some_and(|v| count_ok(v)) {
                    return Some(format!("{a} {}", args.get(i).map(String::as_str).unwrap_or("")));
                }
            }
            "-c" | "--bytes" => {
                i += 1;
                if !args.get(i).is_some_and(|v| is_digits(v)) {
                    return Some(format!("{a} {}", args.get(i).map(String::as_str).unwrap_or("")));
                }
            }
            s if s.starts_with("-n") && s.len() > 2 && !count_ok(&s[2..]) => {
                return Some(s.to_string());
            }
            s if s.starts_with("-n") && s.len() > 2 => {}
            s if s.starts_with('-') && s.len() > 1 && !is_digits(&s[1..]) => {
                return Some(s.to_string());
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn sort_key_ok(spec: &str) -> bool {
    // Faithful subset: `N`, `N,M` (M >= N) with optional global modifiers n/r/h/f.
    let (fields, mods) = spec.split_at(spec.find(|c: char| !c.is_ascii_digit() && c != ',').unwrap_or(spec.len()));
    if !mods.chars().all(|c| matches!(c, 'n' | 'r' | 'h' | 'f')) {
        return false;
    }
    let mut parts = fields.split(',');
    let start = parts.next().unwrap_or("");
    let end = parts.next();
    if parts.next().is_some() || !is_digits(start) || start == "0" {
        return false;
    }
    match end {
        None => true,
        Some(e) => is_digits(e) && e.parse::<usize>().ok() >= start.parse::<usize>().ok(),
    }
}

fn check_sort(args: &[String]) -> Option<String> {
    let mut keys = 0;
    let mut i = 0;
    let mut dashdash = false;
    while i < args.len() {
        let a = args[i].as_str();
        if dashdash || a == "-" || !a.starts_with('-') {
            i += 1;
            continue;
        }
        if a == "--" {
            dashdash = true;
        } else if a == "-k" || (a.starts_with("-k") && a.len() > 2) {
            let spec = if a == "-k" {
                i += 1;
                args.get(i).map(String::as_str).unwrap_or("")
            } else {
                &a[2..]
            };
            keys += 1;
            if !sort_key_ok(spec) || keys > 1 {
                return Some(format!("-k {spec}"));
            }
        } else if a == "-t" || (a.starts_with("-t") && a.len() > 2) {
            let sep = if a == "-t" {
                i += 1;
                args.get(i).map(String::as_str).unwrap_or("")
            } else {
                &a[2..]
            };
            if sep.chars().count() != 1 {
                return Some(format!("-t {sep}"));
            }
        } else {
            for c in a[1..].chars() {
                match c {
                    'n' | 'h' | 'r' | 'u' | 'f' => {}
                    other => return Some(format!("-{other}")),
                }
            }
        }
        i += 1;
    }
    None
}

fn check_sed(args: &[String]) -> Option<String> {
    let mut scripts: Vec<&str> = Vec::new();
    let mut extended = false;
    let mut first_pos: Option<&str> = None;
    let mut i = 0;
    let mut dashdash = false;
    while i < args.len() {
        let a = args[i].as_str();
        if dashdash || a == "-" || !a.starts_with('-') {
            if first_pos.is_none() {
                first_pos = Some(a);
            }
        } else if a == "--" {
            dashdash = true;
        } else {
            match a {
                "-n" | "--quiet" | "--silent" | "-i" | "--in-place" => {}
                "-E" | "-r" => extended = true,
                "-e" => {
                    i += 1;
                    scripts.push(args.get(i).map(String::as_str).unwrap_or(""));
                }
                s if s.starts_with("--in-place=") => {}
                s if s.starts_with("-i") && s.len() > 2 => {}
                s => return Some(s.to_string()),
            }
        }
        i += 1;
    }
    if scripts.is_empty() {
        scripts.extend(first_pos);
    }
    for s in scripts {
        if let Err(e) = crate::shell::sed_script_supported(s, extended) {
            return Some(format!("script ({e})"));
        }
    }
    None
}

fn check_find(args: &[String]) -> Option<String> {
    let mut i = 0;
    while i < args.len() && !(args[i].starts_with('-') || args[i] == "!") {
        i += 1;
    }
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "!" | "-not" | "-print" | "-a" | "-and" => {}
            "-maxdepth" | "-mindepth" => {
                i += 1;
                if !args.get(i).is_some_and(|v| is_digits(v)) {
                    return Some(a.to_string());
                }
            }
            "-type" => {
                i += 1;
                if !matches!(args.get(i).map(String::as_str), Some("f" | "d" | "l")) {
                    return Some(format!("-type {}", args.get(i).map(String::as_str).unwrap_or("")));
                }
            }
            "-name" | "-iname" | "-path" => i += 1,
            "-exec" => {
                i += 1;
                while i < args.len() && args[i] != ";" && args[i] != "+" {
                    i += 1;
                }
            }
            other => return Some(other.to_string()),
        }
        i += 1;
    }
    None
}

fn check_diff(args: &[String]) -> Option<String> {
    let mut unified = false;
    let mut brief = false;
    let mut i = 0;
    let mut dashdash = false;
    while i < args.len() {
        let a = args[i].as_str();
        if dashdash || a == "-" || !a.starts_with('-') {
            i += 1;
            continue;
        }
        match a {
            "--" => dashdash = true,
            "-u" | "--unified" => unified = true,
            "-q" | "--brief" => brief = true,
            "-i" => {}
            "-U" => {
                i += 1;
                if !args.get(i).is_some_and(|v| is_digits(v)) {
                    return Some("-U".to_string());
                }
                unified = true;
            }
            s if s.starts_with("-U") && is_digits(&s[2..]) => unified = true,
            s => return Some(s.to_string()),
        }
        i += 1;
    }
    // Only the unified and brief formats are implemented; GNU's default is "normal" format.
    if !unified && !brief {
        return Some("normal output format".to_string());
    }
    None
}

fn check_xargs(args: &[String]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-0" | "--null" | "-r" | "--no-run-if-empty" => {}
            "-n" | "--max-args" | "-P" | "--max-procs" | "-I" => i += 1,
            "--" => return None,
            s if (s.starts_with("-n") || s.starts_with("-P") || s.starts_with("-I")) && s.len() > 2 => {}
            s if s.starts_with('-') && s.len() > 1 => return Some(s.to_string()),
            _ => return None, // command starts here; it is checked when dispatched
        }
        i += 1;
    }
    None
}

fn check_env(args: &[String]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-i" | "--ignore-environment" => {}
            "-u" => i += 1,
            "--" => return None,
            s if s.starts_with("--unset=") || (s.starts_with("-u") && s.len() > 2) => {}
            s if s.starts_with('-') && s.len() > 1 => return Some(s.to_string()),
            _ => return None,
        }
        i += 1;
    }
    None
}

fn check_awk(args: &[String]) -> Option<String> {
    let mut i = 0;
    let mut program: Option<&str> = None;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-F" | "-v" => i += 1,
            "--" => {
                program = args.get(i + 1).map(String::as_str);
                break;
            }
            s if (s.starts_with("-F") || s.starts_with("-v")) && s.len() > 2 => {}
            s if s.starts_with('-') && s.len() > 1 => return Some(s.to_string()),
            s => {
                program = Some(s);
                break;
            }
        }
        i += 1;
    }
    if let Some(p) = program {
        if let Err(e) = crate::builtins_text::awk_program_supported(p) {
            return Some(format!("program ({e})"));
        }
    }
    None
}

fn check_jq(args: &[String]) -> Option<String> {
    let spec = Spec {
        short: "rcnseMSh",
        short_val: "",
        long: &[
            "--raw-output",
            "--compact-output",
            "--null-input",
            "--slurp",
            "--exit-status",
            "--monochrome-output",
            "--sort-keys",
            "--help",
        ],
        long_val: &[],
        long_eq: &[],
        cluster: true,
    };
    match scan(&spec, args) {
        Err(tok) => Some(tok),
        Ok(pos) => {
            let filter = pos.first().copied().unwrap_or(".");
            crate::builtins_code::jq_filter_supported(filter)
                .err()
                .map(|e| format!("filter ({e})"))
        }
    }
}

fn check_nl(args: &[String]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--" => return None,
            "-ba" | "-bt" => {}
            "-w" | "-s" | "-v" => i += 1,
            s if s.starts_with('-') && s.len() > 1 => return Some(s.to_string()),
            _ => {}
        }
        i += 1;
    }
    None
}

fn check_du(args: &[String]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--" => return None,
            "-d" | "--max-depth" => i += 1,
            s if s.starts_with("--max-depth=") => {}
            s if s.starts_with("-d") && is_digits(&s[2..]) => {}
            s if s.starts_with('-') && s.len() > 1 && !s.starts_with("--") => {
                if let Some(c) = s[1..].chars().find(|c| !matches!(c, 's' | 'h')) {
                    return Some(format!("-{c}"));
                }
            }
            s if s.starts_with("--") => return Some(s.to_string()),
            _ => {}
        }
        i += 1;
    }
    None
}

/// Tier-1 decision for a built-in invocation (args already expanded). `None` means the
/// built-in implements every requested behavior faithfully; `Some(token)` names the first
/// flag or construct it does not.
pub(crate) fn delegate_reason(name_lower: &str, args: &[String]) -> Option<String> {
    if native_help_request(name_lower, args) {
        return None;
    }
    match name_lower {
        "rg" | "grep" => crate::shell::search_args_supported(name_lower == "rg", args).err(),
        "fd" => simple(
            &Spec {
                short: "HIisFgpa0",
                short_val: "etdE",
                long: &[
                    "--hidden",
                    "--no-ignore",
                    "--ignore-case",
                    "--case-sensitive",
                    "--fixed-strings",
                    "--glob",
                    "--full-path",
                    "--absolute-path",
                    "--print0",
                    "--color",
                ],
                long_val: &["--extension", "--type", "--max-depth", "--exclude"],
                long_eq: &["--color"],
                cluster: true,
            },
            args,
        )
        .or_else(|| {
            // only file / directory / symlink types are implemented
            let mut it = args.iter();
            while let Some(a) = it.next() {
                if a == "-t" || a == "--type" {
                    if let Some(v) = it.next() {
                        if !matches!(v.as_str(), "f" | "d" | "l") {
                            return Some(format!("{a} {v}"));
                        }
                    }
                } else if let Some(v) = a.strip_prefix("-t") {
                    if !v.is_empty() && !matches!(v, "f" | "d" | "l") {
                        return Some(a.clone());
                    }
                }
            }
            None
        }),
        "find" => check_find(args),
        "ls" => simple(&Spec { short: "aAlhRrStd1p", short_val: "", long: &[], long_val: &[], long_eq: &[], cluster: true }, args),
        "cat" => simple(&Spec { short: "nbs", short_val: "", long: &[], long_val: &[], long_eq: &[], cluster: true }, args),
        "head" => check_head_tail(true, args),
        "tail" => check_head_tail(false, args),
        "wc" => simple(&Spec { short: "lwcmL", short_val: "", long: &[], long_val: &[], long_eq: &[], cluster: true }, args),
        "sort" => check_sort(args),
        "uniq" => simple(&Spec { short: "cdui", short_val: "", long: &[], long_val: &[], long_eq: &[], cluster: true }, args),
        "sed" => check_sed(args),
        "diff" => check_diff(args),
        "cut" => {
            let spec = Spec {
                short: "s",
                short_val: "dfc",
                long: &["--only-delimited", "--complement"],
                long_val: &["--delimiter", "--fields", "--characters"],
                long_eq: &[],
                cluster: false,
            };
            simple(&spec, args)
        }
        "tr" => simple(&Spec { short: "dscC", short_val: "", long: &[], long_val: &[], long_eq: &[], cluster: true }, args),
        "tee" => simple(&Spec { short: "ai", short_val: "", long: &["--append"], long_val: &[], long_eq: &[], cluster: false }, args),
        "xargs" => check_xargs(args),
        "nl" => check_nl(args),
        "du" => check_du(args),
        "basename" | "dirname" | "realpath" | "which" => no_flags(args),
        "printf" => match args.first().map(String::as_str) {
            // Native printf takes `--`, `-h`/`--help` and leading-dash formats; `-v` is bash's.
            Some("-v") => Some("-v".to_string()),
            first => {
                let fmt_idx = usize::from(first == Some("--"));
                args.get(fmt_idx).and_then(|f| printf_unsupported_escape(f))
            }
        },
        "touch" => simple(&Spec { short: "c", short_val: "", long: &["--no-create"], long_val: &[], long_eq: &[], cluster: false }, args),
        "env" => check_env(args),
        "fold" => simple(
            &Spec { short: "sb", short_val: "w", long: &["--spaces", "--bytes"], long_val: &["--width"], long_eq: &["--width"], cluster: true },
            args,
        ),
        "awk" => check_awk(args),
        "jq" => check_jq(args),
        "iconv" => simple(
            &Spec {
                short: "cl",
                short_val: "fto",
                long: &["--list"],
                long_val: &["--from-code", "--to-code", "--output"],
                long_eq: &["--from-code", "--to-code", "--output"],
                cluster: false,
            },
            args,
        ),
        "mkdir" => simple(&Spec { short: "p", short_val: "", long: &["--parents"], long_val: &[], long_eq: &[], cluster: false }, args),
        "rm" => simple(&Spec { short: "rRfd", short_val: "", long: &[], long_val: &[], long_eq: &[], cluster: true }, args),
        "cp" => simple(&Spec { short: "rRf", short_val: "", long: &[], long_val: &[], long_eq: &[], cluster: true }, args),
        "mv" => simple(&Spec { short: "f", short_val: "", long: &[], long_val: &[], long_eq: &[], cluster: false }, args),
        _ => None,
    }
}

// ============================================================================
// POSIX regex (grep BRE/ERE) -> Rust regex
// ============================================================================

/// Translates a GNU grep pattern into Rust `regex` syntax. `basic` selects BRE, where
/// `\(`, `\|`, `\{`, `\+`, `\?` are operators and the bare characters are literals.
/// Back-references are not expressible and return `Err`.
pub(crate) fn posix_to_rust_regex(pat: &str, basic: bool) -> Result<String, String> {
    let chars: Vec<char> = pat.chars().collect();
    let mut out = String::with_capacity(pat.len() + 8);
    let mut i = 0;
    // true when the previous token opened a (sub)expression: `*` there is a literal.
    let mut at_expr_start = true;
    while i < chars.len() {
        let c = chars[i];
        if c == '[' {
            // Bracket expression: copy with Rust-safe escaping.
            out.push('[');
            i += 1;
            if chars.get(i) == Some(&'^') {
                out.push('^');
                i += 1;
            }
            let mut first = true;
            loop {
                let Some(&bc) = chars.get(i) else {
                    return Err("unterminated [".to_string());
                };
                if bc == ']' && !first {
                    out.push(']');
                    i += 1;
                    break;
                }
                if bc == '[' && matches!(chars.get(i + 1), Some(':' | '=' | '.')) {
                    let kind = chars[i + 1];
                    let close = (i + 2..chars.len().saturating_sub(1))
                        .find(|&k| chars[k] == kind && chars[k + 1] == ']')
                        .ok_or_else(|| "unterminated character class".to_string())?;
                    if kind != ':' {
                        return Err("collating element".to_string());
                    }
                    out.extend(&chars[i..close + 2]);
                    i = close + 2;
                } else {
                    if matches!(bc, '\\' | '[' | '&' | '~') || (bc == ']' && first) {
                        out.push('\\');
                    }
                    if bc == '-' && chars.get(i + 1) == Some(&'-') {
                        out.push('\\');
                    }
                    out.push(bc);
                    i += 1;
                }
                first = false;
            }
            at_expr_start = false;
            continue;
        }
        if c == '\\' {
            let Some(&n) = chars.get(i + 1) else {
                return Err("trailing backslash".to_string());
            };
            i += 2;
            match n {
                '1'..='9' => return Err("back-reference".to_string()),
                '<' | '>' => out.push_str("\\b"),
                '(' | ')' | '{' | '}' | '|' | '+' | '?' if basic => {
                    out.push(n);
                    at_expr_start = matches!(n, '(' | '|');
                    continue;
                }
                'w' | 'W' | 's' | 'S' | 'b' | 'B' => {
                    out.push('\\');
                    out.push(n);
                }
                '`' => out.push_str("\\A"),
                '\'' => out.push_str("\\z"),
                other if other.is_ascii_alphanumeric() => {
                    // GNU treats unknown escapes like `\d` as the literal letter.
                    out.push(other);
                }
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
            at_expr_start = false;
            continue;
        }
        if basic && matches!(c, '(' | ')' | '{' | '}' | '|' | '+' | '?') {
            out.push('\\');
            out.push(c);
            at_expr_start = false;
            i += 1;
            continue;
        }
        if c == '*' && at_expr_start {
            out.push_str("\\*");
            at_expr_start = false;
            i += 1;
            continue;
        }
        if basic && c == '^' && !at_expr_start {
            out.push_str("\\^");
            i += 1;
            continue;
        }
        if basic && c == '$' {
            // `$` is an anchor only at the end of the pattern or of a subexpression.
            let at_end = i + 1 == chars.len()
                || (chars.get(i + 1) == Some(&'\\') && matches!(chars.get(i + 2), Some(')' | '|')));
            if !at_end {
                out.push_str("\\$");
                i += 1;
                at_expr_start = false;
                continue;
            }
        }
        if !basic && c == '{' && !chars.get(i + 1).is_some_and(|d| d.is_ascii_digit()) {
            // GNU ERE takes `{` literally when it does not start an interval.
            out.push_str("\\{");
            i += 1;
            at_expr_start = false;
            continue;
        }
        out.push(c);
        at_expr_start = !basic && matches!(c, '(' | '|') || c == '^' && at_expr_start;
        i += 1;
    }
    Ok(out)
}

/// Escapes a literal string for Rust `regex` (used for `-F -x`).
pub(crate) fn regex_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        if matches!(
            c,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$' | '#' | '&' | '-' | '~'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Hint for a missing command that looks like a PowerShell cmdlet (`Get-ChildItem`).
pub(crate) fn powershell_hint(name: &str) -> Option<String> {
    let (verb, noun) = name.split_once('-')?;
    let verb_ok = verb.len() >= 2
        && verb.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        && verb.chars().all(|c| c.is_ascii_alphabetic());
    let noun_ok = noun.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        && noun.chars().all(|c| c.is_ascii_alphanumeric());
    (verb_ok && noun_ok).then(|| {
        format!(
            "hint: `{name}` is a PowerShell cmdlet; fastsh runs POSIX/bash syntax. Use POSIX tools (ls, find, rg, head) or run it via `pwsh -NoProfile -Command \"...\"`"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn bre_translation_matches_gnu_semantics() {
        assert_eq!(posix_to_rust_regex(r"a\|b", true).unwrap(), "a|b");
        assert_eq!(posix_to_rust_regex("a|b", true).unwrap(), r"a\|b");
        assert_eq!(posix_to_rust_regex(r"\(ab\)\{2\}", true).unwrap(), "(ab){2}");
        assert_eq!(posix_to_rust_regex("(x)+?", true).unwrap(), r"\(x\)\+\?");
        assert_eq!(posix_to_rust_regex("*a", true).unwrap(), r"\*a");
        assert_eq!(posix_to_rust_regex("a^b$", true).unwrap(), r"a\^b$");
        assert_eq!(posix_to_rust_regex("a$b", true).unwrap(), r"a\$b");
        assert_eq!(posix_to_rust_regex(r"\<word\>", true).unwrap(), r"\bword\b");
        assert_eq!(posix_to_rust_regex("[[:digit:]]+", false).unwrap(), "[[:digit:]]+");
        assert_eq!(posix_to_rust_regex(r"[\]", true).unwrap(), r"[\\]");
        assert_eq!(posix_to_rust_regex("[]a]", true).unwrap(), r"[\]a]");
        assert_eq!(posix_to_rust_regex("a{x", false).unwrap(), r"a\{x");
        assert_eq!(posix_to_rust_regex("(a|b)c", false).unwrap(), "(a|b)c");
        assert!(posix_to_rust_regex(r"\(a\)\1", true).is_err());
    }

    #[test]
    fn bash_only_syntax_detection_respects_quotes_and_comments() {
        assert!(bash_only_syntax("echo ${HOME}").is_some());
        assert!(bash_only_syntax("echo \"${X:-d}\"").is_some());
        // `$((...))` is evaluated natively by preprocess_arithmetic.
        assert!(bash_only_syntax("echo $((1+2))").is_none());
        assert!(bash_only_syntax("A=(1 2)").is_some());
        assert!(bash_only_syntax("echo \"$@\"").is_some());
        assert!(bash_only_syntax("cat <<EOF\nx\nEOF").is_some());
        assert!(bash_only_syntax("diff <(echo a) b").is_some());
        assert!(bash_only_syntax("echo $RANDOM").is_some());
        assert!(bash_only_syntax("awk '{print ${1}}' f").is_none());
        assert!(bash_only_syntax("rg '\\$\\{' src").is_none());
        assert!(bash_only_syntax("echo \\${HOME}").is_none());
        assert!(bash_only_syntax("git push # allow-shell ${x}").is_none());
        assert!(bash_only_syntax("echo $(ls) $HOME 2>&1 | head -n 1").is_none());
        assert!(bash_only_syntax("ls -la > out.txt").is_none());
    }

    #[test]
    fn bash_paths_keep_dev_null_and_fix_backslashes() {
        assert_eq!(command_for_bash(r"ls C:\a\b > /dev/null"), "ls C:/a/b > /dev/null");
        assert_eq!(command_for_bash(r#"cat "D:\x y\z.txt""#), r#"cat "D:/x y/z.txt""#);
        assert_eq!(command_for_bash(r"echo 'C:\keep'"), r"echo 'C:\keep'");
        assert_eq!(command_for_bash(r#"echo "a\"b" \$x"#), r#"echo "a\"b" \$x"#);
    }

    #[test]
    fn support_lists_accept_faithful_flags_and_reject_the_rest() {
        assert_eq!(delegate_reason("ls", &v(&["-la", "src"])), None);
        assert_eq!(delegate_reason("ls", &v(&["-F"])), Some("-F".into()));
        assert_eq!(delegate_reason("head", &v(&["-n", "5", "f"])), None);
        assert_eq!(delegate_reason("head", &v(&["-20"])), None);
        assert!(delegate_reason("head", &v(&["-n", "-5"])).is_some());
        assert_eq!(delegate_reason("tail", &v(&["-n", "+5"])), None);
        assert!(delegate_reason("tail", &v(&["-f", "log"])).is_some());
        assert_eq!(delegate_reason("sort", &v(&["-t:", "-k2", "-n"])), None);
        assert_eq!(delegate_reason("sort", &v(&["-rn"])), None);
        assert_eq!(delegate_reason("sort", &v(&["-k2"])), None);
        assert!(delegate_reason("sort", &v(&["-k1,1", "-k2n"])).is_some());
        assert!(delegate_reason("sort", &v(&["-k1.2"])).is_some());
        assert!(delegate_reason("sort", &v(&["-V"])).is_some());
        assert_eq!(delegate_reason("find", &v(&["src", "-name", "*.rs", "-type", "f"])), None);
        assert!(delegate_reason("find", &v(&["src", "-name", "*.rs", "-o", "-name", "*.toml"])).is_some());
        assert!(delegate_reason("find", &v(&["src", "-newer", "x"])).is_some());
        assert_eq!(delegate_reason("cp", &v(&["-r", "a", "b"])), None);
        assert!(delegate_reason("cp", &v(&["-p", "a", "b"])).is_some());
        assert!(delegate_reason("diff", &v(&["a", "b"])).is_some());
        assert_eq!(delegate_reason("diff", &v(&["-u", "a", "b"])), None);
        assert_eq!(delegate_reason("xargs", &v(&["-0", "wc", "-l"])), None);
        assert!(delegate_reason("xargs", &v(&["-t", "wc"])).is_some());
        assert!(delegate_reason("fd", &v(&["-t", "x"])).is_some());
        assert_eq!(delegate_reason("fd", &v(&["-H", "-t", "f", "-e", "rs"])), None);
        assert_eq!(delegate_reason("basename", &v(&["a/b.rs"])), None);
        assert!(delegate_reason("basename", &v(&["-s", ".rs", "a/b.rs"])).is_some());
        assert_eq!(delegate_reason("outline", &v(&["--weird"])), None);
    }

    #[test]
    fn set_options_and_bash_words() {
        assert!(set_args_supported(&v(&["-o", "pipefail"])));
        assert!(set_args_supported(&v(&["-e"])));
        assert!(!set_args_supported(&v(&["-euo", "pipefail"])));
        assert!(bash_only_command("[["));
        assert!(bash_only_command("source"));
        assert!(!bash_only_command("git"));
    }

    #[test]
    fn powershell_hint_only_for_cmdlet_names() {
        assert!(powershell_hint("Get-ChildItem").is_some());
        assert!(powershell_hint("Select-Object").is_some());
        assert!(powershell_hint("git-lfs").is_none());
        assert!(powershell_hint("x86_64-w64-mingw32-gcc").is_none());
    }
}
