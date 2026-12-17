//! Command-line encoding for MSYS2 programs (Git for Windows `bash`, `sed`, `printf`, ...).
//!
//! When a native process starts an MSYS program, `msys-2.0.dll` splits the command line itself
//! and runs every argument holding a quote or glob character through its `glob()`. That differs
//! from the MSVC rules in two ways, and neither reports an error:
//!
//! 1. Inside double quotes `\\` collapses to `\`, so `"a\\b"` arrives as `a\b`.
//! 2. The pattern buffer holds 8,186 characters and the rest is dropped. A longer
//!    `bash -c` script is cut short, usually exiting 0 with no output.
//!
//! Doubling backslashes inside quotes fixes the first. For the second, a long `bash -c` script is
//! passed in pieces and rejoined with `eval`; any other oversized argument is an error.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const MSYS_DLL: &str = "msys-2.0.dll";

/// Longest quoted argument (UTF-16 units), just under the real 8,186-character limit.
const MAX_QUOTED_UNITS: usize = 8_000;

/// Whether `program` parses its command line with the MSYS rules. Cached per path.
pub(crate) fn is_msys_program(program: &Path) -> bool {
    static CACHE: OnceLock<parking_lot::RwLock<HashMap<PathBuf, bool>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some(&hit) = cache.read().get(program) {
        return hit;
    }
    let detected = detect_msys_program(program);
    let mut guard = cache.write();
    if guard.len() >= 256 {
        guard.clear();
    }
    guard.insert(program.to_path_buf(), detected);
    detected
}

fn detect_msys_program(program: &Path) -> bool {
    let Some(dir) = program.parent() else {
        return false;
    };
    if dir.join(MSYS_DLL).is_file() {
        // Native programs can live next to the DLL, so check that this one imports it.
        return std::fs::read(program)
            .is_ok_and(|image| memchr::memmem::find(&image, MSYS_DLL.as_bytes()).is_some());
    }
    // `<Git>\bin\bash.exe` is a native launcher that forwards its raw command line to
    // `<Git>\usr\bin\bash.exe`.
    is_posix_shell(program)
        && dir
            .parent()
            .is_some_and(|root| root.join("usr").join("bin").join(MSYS_DLL).is_file())
}

fn is_posix_shell(program: &Path) -> bool {
    program
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("bash") || s.eq_ignore_ascii_case("sh"))
}

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Rewrites an oversized `bash -c` script so that no single argument exceeds the limit.
pub(crate) fn split_long_shell_script<'a>(
    program: &Path,
    args: &'a [OsString],
) -> Cow<'a, [OsString]> {
    if !is_posix_shell(program) {
        return Cow::Borrowed(args);
    }
    let Some(script_idx) = shell_script_index(args) else {
        return Cow::Borrowed(args);
    };
    let script = args[script_idx].to_string_lossy();
    if utf16_len(&script) <= MAX_QUOTED_UNITS {
        return Cow::Borrowed(args);
    }

    let chunks = split_by_utf16(&script, MAX_QUOTED_UNITS);
    // `"..."` expands before `eval` runs the `shift`, so the script sees its own `$0` and `$@`,
    // and no variable or temp file is left behind.
    let mut loader = format!("eval \"shift {};", chunks.len());
    for i in 1..=chunks.len() {
        loader.push_str(&format!("${{{i}}}"));
    }
    loader.push('"');

    let mut out = args[..script_idx].to_vec();
    out.push(loader.into());
    // `$0`: the caller's, or the shell's own name as when no operand follows the script.
    out.push(args.get(script_idx + 1).cloned().unwrap_or_else(|| {
        program.file_stem().map(OsString::from).unwrap_or_else(|| "bash".into())
    }));
    out.extend(chunks.into_iter().map(OsString::from));
    out.extend(args.iter().skip(script_idx + 2).cloned());
    Cow::Owned(out)
}

/// Index of the script operand when the options include `-c` (also `-lc`, `-c -o pipefail`, ...).
fn shell_script_index(args: &[OsString]) -> Option<usize> {
    let mut has_c = false;
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        let arg = arg.to_string_lossy();
        if arg == "--" || arg == "-" {
            i += 1;
            break;
        }
        if arg.starts_with("--") {
            i += if arg == "--rcfile" || arg == "--init-file" { 2 } else { 1 };
            continue;
        }
        let Some(flags) = arg.strip_prefix(['-', '+']).filter(|f| !f.is_empty()) else {
            break;
        };
        has_c |= arg.starts_with('-') && flags.contains('c');
        // Each `o` / `O` takes its value from the following arguments.
        i += 1 + flags.chars().filter(|c| matches!(c, 'o' | 'O')).count();
    }
    (has_c && i < args.len()).then_some(i)
}

fn split_by_utf16(s: &str, max_units: usize) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut start = 0;
    let mut units = 0;
    for (pos, ch) in s.char_indices() {
        if units + ch.len_utf16() > max_units {
            chunks.push(s[start..pos].to_string());
            start = pos;
            units = 0;
        }
        units += ch.len_utf16();
    }
    chunks.push(s[start..].to_string());
    chunks
}

/// Appends `arg` quoted so that an MSYS program receives it unchanged.
pub(crate) fn append_msys_arg(out: &mut String, arg: &str) -> Result<(), String> {
    // Unquoted, these split, glob, or expand (`~`, `@file`) the argument. Backslashes alone arrive
    // intact, and quoting `\\server\share` would make `glob()` stat the remote host.
    let needs_quotes = arg.is_empty()
        || arg.starts_with('@')
        || arg.contains(|c: char| {
            c.is_ascii_whitespace() || matches!(c, '"' | '\'' | '*' | '?' | '[' | '{' | '}' | '~')
        });
    if !needs_quotes {
        out.push_str(arg);
        return Ok(());
    }
    let units = utf16_len(arg);
    if units > MAX_QUOTED_UNITS {
        return Err(format!(
            "argument of {units} UTF-16 units is too long for an MSYS2/Git for Windows program, which would silently truncate it near 8,186; pass it via stdin or a file"
        ));
    }
    out.push('"');
    for ch in arg.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner_win::run_external;
    use std::sync::atomic::AtomicBool;

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    /// `(bin\bash.exe launcher, usr\bin directory)`, or `None` without Git for Windows.
    fn git_for_windows() -> Option<(PathBuf, PathBuf)> {
        let root = PathBuf::from(std::env::var_os("ProgramFiles")?).join("Git");
        let launcher = root.join("bin").join("bash.exe");
        let usr_bin = root.join("usr").join("bin");
        if launcher.is_file() && usr_bin.join(MSYS_DLL).is_file() {
            Some((launcher, usr_bin))
        } else {
            eprintln!("skipping live check: Git for Windows not installed");
            None
        }
    }

    fn run(program: &Path, args: &[OsString]) -> (String, String, i32) {
        let env = std::env::vars_os().collect();
        let res = run_external(
            program,
            args,
            &std::env::temp_dir(),
            &env,
            None::<std::io::Empty>,
            None,
            &AtomicBool::new(false),
            None,
        )
        .unwrap();
        (
            String::from_utf8(res.stdout).unwrap(),
            String::from_utf8_lossy(&res.stderr).into_owned(),
            res.exit_code,
        )
    }

    #[test]
    fn finds_script_operand_after_shell_options() {
        for (args, expected) in [
            (&["-c", "s"][..], Some(1)),
            (&["-lc", "s", "name"], Some(1)),
            (&["-c", "-o", "pipefail", "s"], Some(3)),
            (&["-euo", "pipefail", "-c", "s"], Some(3)),
            (&["--norc", "--rcfile", "f", "-c", "s"], Some(4)),
            (&["-c", "--", "-s"], Some(2)),
            (&["+e", "-c", "s"], Some(2)),
            (&["script.sh", "-c", "s"], None),
            (&["-x", "script.sh"], None),
            (&["+c", "s"], None),
            (&["-c"], None),
            (&[], None),
        ] {
            assert_eq!(shell_script_index(&os(args)), expected, "{args:?}");
        }
    }

    #[test]
    fn splits_only_long_shell_scripts() {
        let bash = Path::new(r"C:\Git\bin\bash.exe");
        let at_limit = "x".repeat(MAX_QUOTED_UNITS);
        let long = "x".repeat(MAX_QUOTED_UNITS + 1);
        for (program, args) in [
            (bash, os(&["-c", &at_limit])),
            (bash, os(&["script.sh", &long])),
            (Path::new(r"C:\Git\usr\bin\printf.exe"), os(&["-c", &long])),
        ] {
            assert!(matches!(split_long_shell_script(program, &args), Cow::Borrowed(_)));
        }

        let args = os(&["-c", &long]);
        assert_eq!(
            split_long_shell_script(bash, &args).as_ref(),
            os(&["-c", r#"eval "shift 2;${1}${2}""#, "bash", &at_limit, "x"]).as_slice()
        );
        let args = os(&["-c", &long, "name", "arg"]);
        assert_eq!(
            split_long_shell_script(bash, &args).as_ref(),
            os(&["-c", r#"eval "shift 2;${1}${2}""#, "name", &at_limit, "x", "arg"]).as_slice()
        );
    }

    #[test]
    fn chunks_respect_limit_and_surrogate_pairs() {
        let s = "a😀".repeat(10);
        let chunks = split_by_utf16(&s, 4);
        assert_eq!(chunks.concat(), s);
        assert!(chunks.iter().all(|c| utf16_len(c) <= 4));
    }

    #[test]
    fn quotes_for_msys_and_rejects_truncation() {
        for (arg, expected) in [
            ("plain-arg=1", "plain-arg=1"),
            ("", r#""""#),
            (r"a\\b c", r#""a\\\\b c""#),
            (r#"a\"b"#, r#""a\\\"b""#),
            (r"C:\a dir\", r#""C:\\a dir\\""#),
            (r"\\server\share", r"\\server\share"),
            ("user@host", "user@host"),
            ("@file", r#""@file""#),
            ("*.md", r#""*.md""#),
            ("a\nb", "\"a\nb\""),
        ] {
            let mut out = String::new();
            append_msys_arg(&mut out, arg).unwrap();
            assert_eq!(out, expected, "{arg:?}");
        }
        let mut out = String::new();
        assert!(append_msys_arg(&mut out, &"x ".repeat(MAX_QUOTED_UNITS)).is_err());
        assert!(append_msys_arg(&mut out, &"x*".repeat(MAX_QUOTED_UNITS)).is_err());
        // Arguments that need no quotes are not limited.
        assert!(append_msys_arg(&mut out, &"x".repeat(MAX_QUOTED_UNITS * 2)).is_ok());
    }

    #[test]
    fn detects_msys_programs() {
        assert!(!is_msys_program(Path::new(r"C:\Windows\System32\cmd.exe")));
        assert!(!is_msys_program(Path::new(r"C:\Windows\System32\bash.exe")));
        let Some((launcher, usr_bin)) = git_for_windows() else {
            return;
        };
        assert!(is_msys_program(&launcher));
        assert!(is_msys_program(&usr_bin.join("bash.exe")));
        assert!(is_msys_program(&usr_bin.join("printf.exe")));
        assert!(!is_msys_program(&launcher.with_file_name("git.exe")));
    }

    #[test]
    fn live_arguments_arrive_byte_exact() {
        let Some((launcher, usr_bin)) = git_for_windows() else {
            return;
        };
        let mut values: Vec<String> = [
            "", " ", "'", "*", "?", "~", "~ x", "*.md", "@/etc/passwd", "@/etc/passwd x", "{a,b}",
            "[a-z]", "$HOME `id`", "a\tb", "a\nb", "a\r\nb", "\"q\" 'z'", r"C:\Users\x y\", r"\\srv\share",
            "中文 é 😀",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // A leading `\\name` would look up a network host, so these start with a letter.
        for prefix in ["a", "a "] {
            for n in 1..=5 {
                for suffix in ["", "b", "\"", "'", " ", "*", "n x"] {
                    values.push(format!("{prefix}{}{suffix}", r"\".repeat(n)));
                }
            }
        }
        values.push("x ".repeat(MAX_QUOTED_UNITS / 2));
        values.push(r"\ ".repeat(MAX_QUOTED_UNITS / 2));
        let expected: String = values.iter().map(|v| format!("<{v}>")).collect();

        for bash in [&launcher, &usr_bin.join("bash.exe")] {
            let mut args = os(&["-c", r#"printf '<%s>' "$@""#, "name"]);
            args.extend(values[..values.len() - 2].iter().map(OsString::from));
            let short: String = values[..values.len() - 2].iter().map(|v| format!("<{v}>")).collect();
            assert_eq!(run(bash, &args).0, short, "{}", bash.display());
        }
        let mut args = os(&["<%s>"]);
        args.extend(values.iter().map(OsString::from));
        assert_eq!(run(&usr_bin.join("printf.exe"), &args).0, expected);
    }

    #[test]
    fn live_long_scripts_run_completely() {
        let Some((launcher, usr_bin)) = git_for_windows() else {
            return;
        };
        for bash in [&launcher, &usr_bin.join("bash.exe")] {
            for units in [8_001, 9_000, 24_000, 30_000] {
                let body = "é".repeat(units - 200);
                let script = format!(
                    "# comment\nLC_ALL=C.UTF-8; v='{body}'\nprintf '%s|' \"${{#v}}\" \"$0\" \"$#\" \"$@\" 'a\\\\b' \"$LINENO\"\nexit 7"
                );
                let (out, err, code) = run(bash, &os(&["-c", &script, "name", "one", "two words"]));
                assert_eq!(
                    out,
                    format!("{}|name|2|one|two words|a\\\\b|3|", units - 200),
                    "{err}"
                );
                assert_eq!(code, 7);
            }
        }
    }
}
