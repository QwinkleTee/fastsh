//! Differential compatibility test: every command in `tests/compat_corpus.txt` runs both
//! through `fastsh run --raw` and through Git Bash (GNU coreutils/grep/sed/find, plus real
//! `rg`/`jq`/`fd` when installed), and stdout + exit code must match.
//!
//! Corpus line format: `[tag,tag] command`. Tags:
//! - `sorted`   compare stdout as a sorted set of lines (tools with nondeterministic order)
//! - `needs:X`  skip unless the reference shell has command `X`
//! - `xfail:reason` known, documented difference: reported, never fails the test
//!
//! `<NL>` inside a command stands for a newline.
//!
//! The test is skipped (passes with a note) when Git Bash is not installed. Set
//! `FASTSH_COMPAT_REPORT=1` to print every case, `FASTSH_COMPAT_RG=<path>` to use a
//! specific ripgrep as the reference `rg`.

use std::collections::BTreeMap;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

const CORPUS: &str = include_str!("compat_corpus.txt");

/// Quotes one argument for an MSYS program (Git Bash), whose runtime would otherwise
/// glob-expand it and collapse backslashes: every backslash doubled, inside quotes.
fn msys_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn find_bash() -> Option<PathBuf> {
    if let Some(b) = std::env::var_os("FASTSH_BASH").map(PathBuf::from) {
        if b.is_file() {
            return Some(b);
        }
    }
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(v) = std::env::var_os("FASTSH_GIT_ROOT") {
        roots.push(PathBuf::from(v));
    }
    for var in ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"] {
        if let Some(v) = std::env::var_os(var) {
            roots.push(PathBuf::from(v).join("Git"));
        }
    }
    if let Some(v) = std::env::var_os("LOCALAPPDATA") {
        roots.push(PathBuf::from(v).join("Programs").join("Git"));
    }
    roots.into_iter().map(|r| r.join("bin").join("bash.exe")).find(|p| p.is_file())
}

struct Case {
    line: usize,
    cmd: String,
    sorted: bool,
    /// The reference prints Windows `\` separators (real rg); fastsh documents `/`.
    slashes: bool,
    needs: Vec<String>,
    xfail: Option<String>,
}

fn parse_corpus() -> Vec<Case> {
    let mut out = Vec::new();
    for (idx, raw) in CORPUS.lines().enumerate() {
        let line = raw.trim_end();
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let mut case =
            Case { line: idx + 1, cmd: line.to_string(), sorted: false, slashes: false, needs: Vec::new(), xfail: None };
        let is_tag =
            |t: &str| t == "sorted" || t == "slashes" || t.starts_with("needs:") || t.starts_with("xfail:");
        if let Some(rest) = line.strip_prefix('[') {
            if let Some((tags, cmd)) = rest.split_once("] ").filter(|(t, _)| t.split(',').all(|x| is_tag(x.trim()))) {
                for tag in tags.split(',') {
                    let tag = tag.trim();
                    if tag == "sorted" {
                        case.sorted = true;
                    } else if tag == "slashes" {
                        case.slashes = true;
                    } else if let Some(n) = tag.strip_prefix("needs:") {
                        case.needs.push(n.to_string());
                    } else if let Some(r) = tag.strip_prefix("xfail:") {
                        case.xfail = Some(r.to_string());
                    } else {
                        panic!("corpus line {}: unknown tag '{tag}'", idx + 1);
                    }
                }
                case.cmd = cmd.to_string();
            }
        }
        // `<NL>` inside a corpus command stands for a newline (heredocs, multi-line scripts).
        case.cmd = case.cmd.replace("<NL>", "\n");
        out.push(case);
    }
    out
}

fn write(root: &Path, rel: &str, content: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, content).unwrap();
}

fn make_fixture(bash: &Path) -> PathBuf {
    let root = std::env::temp_dir().join(format!("fastsh-compat-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    write(
        &root,
        "a.txt",
        b"foo\nFoo bar\nfoobar\nbar baz qux\na|b literal\nx(y) call\ntab\tseparated\n\nend of a.txt\n  indented foo\nfoo foo foo\n",
    );
    write(&root, "b.txt", b"foo\nFoo bar\nfoobaz\nbar baz qux\nnew line\n\nend of b.txt\n");
    write(&root, "nums.txt", b"10\n9\n100\n-1\n1.5\nabc\n 7\n9\n010\n");
    write(&root, "words.txt", b"pear\nApple\napple\nbanana\n_under\nZebra\napple\nBanana\n");
    write(&root, "data.csv", b"name,age,city\nalice,30,NY\nbob,25,LA\ncarol,35,NY\ndave,25,SF\n");
    write(&root, "kv.txt", b"b 2 x\na 10 y\nc 2 a\na 1 z\n");
    write(&root, "crlf.txt", b"one\r\ntwo\r\nthree\r\n");
    write(&root, "unicode.txt", "中文 行\nüber straße\nplain ascii\n".as_bytes());
    write(&root, "data.json", br#"{"name":"fastsh","tags":["a","b"],"n":3,"items":[{"id":1,"ok":true},{"id":2,"ok":false}]}"#);
    write(&root, "src/main.rs", b"fn main() {\n    let x = 1;\n    println!(\"{}\", helper(x));\n}\n\nfn helper(v: i32) -> i32 {\n    v + 1 // TODO: tune\n}\n");
    write(&root, "src/lib.rs", b"pub mod util;\n\npub fn api() -> &'static str {\n    \"api\" // TODO\n}\n");
    write(&root, "src/util/mod.rs", b"pub fn helper() {}\n// FIXME later\n");
    write(&root, "docs/readme.md", b"# Title\n\nSome docs with foo.\n\n## Section\n\nTODO: write\n");
    write(&root, ".hidden/secret.txt", b"hidden foo\n");
    write(&root, "ignored.txt", b"ignored foo\n");
    write(&root, ".gitignore", b"ignored.txt\n");
    write(&root, "empty.txt", b"");
    // a git repository, so rg honors .gitignore like it does in real projects
    let _ = Command::new(bash).arg("-c").arg("git init -q . 2>/dev/null").current_dir(&root).status();
    root
}

fn reference_prelude() -> String {
    match std::env::var("FASTSH_COMPAT_RG") {
        Ok(rg) if !rg.trim().is_empty() => format!("rg() {{ '{}' \"$@\"; }}\n", rg.replace('\'', "")),
        _ => String::new(),
    }
}

fn normalize(s: &[u8]) -> String {
    String::from_utf8_lossy(s).replace("\r\n", "\n")
}

#[test]
fn builtins_match_git_bash_reference() {
    let Some(bash) = find_bash() else {
        eprintln!("compat_diff: Git Bash not found; skipping differential test");
        return;
    };
    let fastsh = PathBuf::from(env!("CARGO_BIN_EXE_fastsh"));
    let fixture = make_fixture(&bash);
    let prelude = reference_prelude();
    let report = std::env::var("FASTSH_COMPAT_REPORT").is_ok_and(|v| v == "1");

    // which optional tools does the reference shell have?
    let mut have: BTreeMap<String, bool> = BTreeMap::new();
    for tool in ["rg", "jq", "fd"] {
        let ok = Command::new(&bash)
            .arg("-c")
            .arg(format!("{prelude}command -v {tool} >/dev/null 2>&1 || type {tool} >/dev/null 2>&1"))
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        have.insert(tool.to_string(), ok);
    }

    let cases = parse_corpus();
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<(usize, String)>> = Mutex::new(Vec::new());
    let counts: Mutex<BTreeMap<&'static str, usize>> = Mutex::new(BTreeMap::new());
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(8);

    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(case) = cases.get(i) else { break };
                let bump = |k: &'static str| *counts.lock().unwrap().entry(k).or_default() += 1;
                if case.needs.iter().any(|n| !have.get(n).copied().unwrap_or(false)) {
                    bump("skipped (tool missing)");
                    continue;
                }
                let reference = Command::new(&bash)
                    .arg("-c")
                    .raw_arg(msys_quote(&format!("{prelude}{}", case.cmd)))
                    .current_dir(&fixture)
                    .output()
                    .expect("run bash");
                let ours = Command::new(&fastsh)
                    .args(["run", "--raw", "--cwd"])
                    .arg(&fixture)
                    .arg(&case.cmd)
                    .output()
                    .expect("run fastsh");
                let footer = normalize(&ours.stderr).lines().last().unwrap_or("").to_string();
                if footer.contains("is not built in;") || footer.contains("Git Bash not found") {
                    bump("skipped (real tool unavailable to fastsh)");
                    continue;
                }
                let route = if footer.contains("via bash") {
                    "bash"
                } else if footer.contains("via ") {
                    "real tool"
                } else {
                    "native"
                };
                let (mut exp, mut got) = (normalize(&reference.stdout), normalize(&ours.stdout));
                if case.slashes {
                    exp = exp.replace('\\', "/");
                }
                if case.sorted {
                    let sort = |s: &str| {
                        let mut v: Vec<&str> = s.lines().collect();
                        v.sort_unstable();
                        v.join("\n")
                    };
                    exp = sort(&exp);
                    got = sort(&got);
                }
                let (ec, gc) = (reference.status.code().unwrap_or(-1), ours.status.code().unwrap_or(-1));
                let same = exp == got && ec == gc;
                let mut res = results.lock().unwrap();
                match (&case.xfail, same) {
                    (Some(_), true) => {
                        bump("xfail now passing");
                        res.push((case.line, format!("XPASS line {} ({route}): {}", case.line, case.cmd)));
                    }
                    (Some(why), false) => {
                        bump("xfail (documented difference)");
                        if report {
                            res.push((case.line, format!("xfail line {} [{why}]: {}", case.line, case.cmd)));
                        }
                    }
                    (None, true) => {
                        bump(match route {
                            "native" => "match: native",
                            "bash" => "match: via Git Bash",
                            _ => "match: via real tool",
                        });
                        if report {
                            res.push((case.line, format!("ok   line {} ({route}): {}", case.line, case.cmd)));
                        }
                    }
                    (None, false) => {
                        bump("MISMATCH");
                        res.push((
                            case.line,
                            format!(
                                "MISMATCH line {} ({route}): {}\n  exit: bash={ec} fastsh={gc}\n  --- bash stdout\n{}\n  --- fastsh stdout\n{}\n  --- fastsh stderr\n{}",
                                case.line,
                                case.cmd,
                                indent(&exp),
                                indent(&got),
                                indent(&normalize(&ours.stderr)),
                            ),
                        ));
                    }
                }
            });
        }
    });

    let _ = fs::remove_dir_all(&fixture);
    let mut res = results.into_inner().unwrap();
    res.sort_by_key(|(l, _)| *l);
    for (_, msg) in &res {
        eprintln!("{msg}");
    }
    let counts = counts.into_inner().unwrap();
    eprintln!("compat_diff summary ({} cases): {:?}", cases.len(), counts);
    let mismatches = counts.get("MISMATCH").copied().unwrap_or(0);
    assert_eq!(mismatches, 0, "{mismatches} command(s) differ from the Git Bash reference (see above)");
}

fn indent(s: &str) -> String {
    let body: String = s.lines().take(30).map(|l| format!("    |{l}\n")).collect();
    body.trim_end().to_string()
}
