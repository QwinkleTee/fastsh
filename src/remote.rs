use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use deno_task_shell::ShellPipeReader;
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_SZ};

use crate::encoding;
use crate::runner_win;
use crate::shell::{self, CancelHandle, ExecStats, RunOutput};

/// POSIX bootstrap executed on the remote/WSL side when delivering a script over stdin.
/// Reads the entire script preserving trailing newlines (`printf x` sentinel), rebinds fd 0
/// to `/dev/null` so commands inside the script (`rg`, `ssh`, `ffmpeg`) never consume the
/// script stream or misdetect stdin as a data pipe, and prefers `bash --noprofile --norc`.
const STDIN_SCRIPT_BOOTSTRAP: &str = "s=$(cat; printf x); s=${s%x}; exec </dev/null; if command -v bash >/dev/null 2>&1; then exec bash --noprofile --norc -c \"$s\"; else exec sh -c \"$s\"; fi";

/// Policy controlling whether WSL and OpenSSH execution are permitted when `--root` is active.
/// When `--root` is NOT active (`root == None`), both WSL and SSH are permitted by default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RemotePolicy {
    pub allow_wsl: bool,
    pub allow_ssh: bool,
}

impl RemotePolicy {
    pub fn check_target(&self, spec: &TargetSpec, root: Option<&Path>) -> Result<(), String> {
        if root.is_none() {
            return Ok(());
        }
        match spec {
            TargetSpec::Local => Ok(()),
            TargetSpec::Wsl { .. } if !self.allow_wsl => Err(
                "[blocked by --root: WSL execution is disabled under --root (configure fastsh mcp with --allow-wsl to enable)]"
                    .to_string(),
            ),
            TargetSpec::Ssh { .. } if !self.allow_ssh => Err(
                "[blocked by --root: SSH execution is disabled under --root (configure fastsh mcp with --allow-ssh to enable)]"
                    .to_string(),
            ),
            TargetSpec::Wsl { .. } | TargetSpec::Ssh { .. } => Ok(()),
        }
    }

    /// Blocks direct execution of `wsl.exe` / WSL `bash.exe` or `ssh.exe` / `scp.exe` / `sftp.exe`
    /// inside local commands when `--root` is active and the corresponding allow flag was not set.
    pub fn check_direct_program(
        &self,
        cmd_name: &str,
        exe: &Path,
        root: Option<&Path>,
    ) -> Option<String> {
        let _root = root?;
        if is_wsl_tool(cmd_name, exe) && !self.allow_wsl {
            return Some(
                "[blocked by --root: WSL execution is disabled under --root (configure fastsh mcp with --allow-wsl to enable)]"
                    .to_string(),
            );
        }
        if is_ssh_family_tool(cmd_name, exe) && !self.allow_ssh {
            return Some(
                "[blocked by --root: SSH execution is disabled under --root (configure fastsh mcp with --allow-ssh to enable)]"
                    .to_string(),
            );
        }
        None
    }
}

/// Parsed execution target from MCP/CLI `target` argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetSpec {
    Local,
    Wsl {
        distro: Option<String>,
        user: Option<String>,
    },
    Ssh {
        destination: String,
        port: Option<u16>,
    },
}

impl TargetSpec {
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(raw) = raw else {
            return Ok(Self::Local);
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("local") {
            return Ok(Self::Local);
        }
        if trimmed.eq_ignore_ascii_case("wsl") {
            return Ok(Self::Wsl {
                distro: None,
                user: None,
            });
        }
        if trimmed.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("wsl:")) {
            let rest = &trimmed[4..];
            if rest.is_empty() {
                return Err(
                    "invalid target 'wsl:': expected 'wsl', 'wsl:<distro>', or 'wsl:<user>@[<distro>]'"
                        .to_string(),
                );
            }
            if rest.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(format!(
                    "invalid WSL target '{trimmed}': whitespace and control characters are not allowed"
                ));
            }
            let (user_opt, distro_opt) = match rest.split_once('@') {
                Some((u, d)) => {
                    if u.is_empty() {
                        return Err(format!("invalid WSL target '{trimmed}': empty username before '@'"));
                    }
                    (Some(u), (!d.is_empty()).then_some(d))
                }
                None => (None, Some(rest)),
            };
            if let Some(u) = user_opt {
                validate_no_leading_dash(u, "WSL user", trimmed)?;
                if !u
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'$'))
                {
                    return Err(format!("invalid WSL username '{u}' in target '{trimmed}'"));
                }
            }
            if let Some(d) = distro_opt {
                validate_no_leading_dash(d, "WSL distribution", trimmed)?;
                if d.contains(['/', '\\', ':']) {
                    return Err(format!(
                        "invalid WSL distribution '{d}' in target '{trimmed}'"
                    ));
                }
            }
            return Ok(Self::Wsl {
                distro: distro_opt.map(str::to_string),
                user: user_opt.map(str::to_string),
            });
        }
        if trimmed.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("ssh:")) {
            let rest = &trimmed[4..];
            if rest.is_empty() {
                return Err(
                    "invalid target 'ssh:': expected 'ssh:[user@]<host>[:port]'".to_string(),
                );
            }
            if rest.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(format!(
                    "invalid SSH target '{trimmed}': whitespace and control characters are not allowed"
                ));
            }
            validate_no_leading_dash(rest, "SSH destination", trimmed)?;
            let (user_opt, host_port) = match rest.split_once('@') {
                Some((u, hp)) => {
                    if u.is_empty() {
                        return Err(format!(
                            "invalid SSH target '{trimmed}': empty username before '@'"
                        ));
                    }
                    validate_no_leading_dash(u, "SSH user", trimmed)?;
                    if u.contains(['/', '\\']) {
                        return Err(format!("invalid SSH username '{u}' in target '{trimmed}'"));
                    }
                    (Some(u), hp)
                }
                None => (None, rest),
            };
            if host_port.is_empty() {
                return Err(format!("invalid SSH target '{trimmed}': missing host"));
            }
            let (host_clean, port) = parse_ssh_host_port(host_port, trimmed)?;
            validate_no_leading_dash(&host_clean, "SSH host", trimmed)?;
            let destination = match user_opt {
                Some(u) => format!("{u}@{host_clean}"),
                None => host_clean,
            };
            return Ok(Self::Ssh { destination, port });
        }
        Err(format!(
            "invalid target '{trimmed}': expected 'local', 'wsl', 'wsl:[user@]<distro>', or 'ssh:[user@]<host>[:port]'"
        ))
    }

    pub fn is_local(&self) -> bool {
        matches!(self, Self::Local)
    }

    pub fn is_ssh(&self) -> bool {
        matches!(self, Self::Ssh { .. })
    }

    pub fn metric_verb(&self) -> Option<&'static str> {
        match self {
            Self::Local => None,
            Self::Wsl { .. } => Some("wsl"),
            Self::Ssh { .. } => Some("ssh"),
        }
    }

    pub fn via_hint(&self) -> Option<&'static str> {
        match self {
            Self::Local => None,
            Self::Wsl { .. } => Some("via WSL"),
            Self::Ssh { .. } => Some("via SSH"),
        }
    }
}

fn validate_no_leading_dash(part: &str, kind: &str, full: &str) -> Result<(), String> {
    if part.starts_with('-') {
        return Err(format!(
            "invalid {kind} '{part}' in target '{full}': must not start with '-'"
        ));
    }
    Ok(())
}

fn parse_ssh_host_port(host_port: &str, full: &str) -> Result<(String, Option<u16>), String> {
    if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((ipv6_host, tail)) = after_open.split_once(']') else {
            return Err(format!(
                "invalid SSH target '{full}': unclosed '[' in IPv6 host"
            ));
        };
        if ipv6_host.is_empty()
            || !ipv6_host
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.' | b'%') || b.is_ascii_alphanumeric())
        {
            return Err(format!("invalid IPv6 host '[{ipv6_host}]' in target '{full}'"));
        }
        let port = if tail.is_empty() {
            None
        } else if let Some(p_str) = tail.strip_prefix(':') {
            Some(parse_port(p_str, full)?)
        } else {
            return Err(format!(
                "invalid trailing characters '{tail}' after IPv6 host in target '{full}'"
            ));
        };
        return Ok((ipv6_host.to_string(), port));
    }

    let colon_count = host_port.bytes().filter(|&b| b == b':').count();
    if colon_count > 1 {
        return Err(format!(
            "ambiguous IPv6 address in target '{full}': wrap IPv6 literals in brackets (e.g. 'ssh:[{host_port}]' or 'ssh:[::1]:2222')"
        ));
    }
    let (host, port) = if let Some((h, p_str)) = host_port.split_once(':') {
        if h.is_empty() {
            return Err(format!("invalid SSH target '{full}': missing host before ':'"));
        }
        (h, Some(parse_port(p_str, full)?))
    } else {
        (host_port, None)
    };
    if host.contains(['/', '\\', '@']) {
        return Err(format!("invalid SSH host '{host}' in target '{full}'"));
    }
    Ok((host.to_string(), port))
}

fn parse_port(p_str: &str, full: &str) -> Result<u16, String> {
    let port: u16 = p_str
        .parse()
        .map_err(|_| format!("invalid SSH port '{p_str}' in target '{full}'"))?;
    if port == 0 {
        return Err(format!("invalid SSH port '0' in target '{full}': port must be 1..=65535"));
    }
    Ok(port)
}

fn stem_lower(raw: &str) -> String {
    let leaf = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let low = leaf.to_ascii_lowercase();
    low.strip_suffix(".exe").unwrap_or(&low).to_string()
}

fn is_wsl_bash_launcher(exe: &Path) -> bool {
    let is_bash = exe
        .file_stem()
        .and_then(OsStr::to_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("bash"));
    if !is_bash {
        return false;
    }
    exe.parent().and_then(Path::file_name).is_some_and(|dir| {
        dir.eq_ignore_ascii_case("System32") || dir.eq_ignore_ascii_case("WindowsApps")
    })
}

pub fn is_wsl_tool(cmd_name: &str, exe: &Path) -> bool {
    let cmd_stem = stem_lower(cmd_name);
    let exe_stem = exe
        .file_stem()
        .and_then(OsStr::to_str)
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    matches!(cmd_stem.as_str(), "wsl" | "wslconfig")
        || matches!(exe_stem.as_str(), "wsl" | "wslconfig")
        || is_wsl_bash_launcher(exe)
}

pub fn is_ssh_family_tool(cmd_name: &str, exe: &Path) -> bool {
    let cmd_stem = stem_lower(cmd_name);
    let exe_stem = exe
        .file_stem()
        .and_then(OsStr::to_str)
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    matches!(cmd_stem.as_str(), "ssh" | "scp" | "sftp")
        || matches!(exe_stem.as_str(), "ssh" | "scp" | "sftp")
}

/// Returns `true` when `exe` is a WSL launcher binary (`wsl.exe`, `wslconfig.exe`, or the
/// System32/WindowsApps `bash.exe` launcher) that emits UTF-16LE diagnostics unless `WSL_UTF8=1`.
pub fn is_wsl_executable(exe: &Path) -> bool {
    let exe_stem = exe
        .file_stem()
        .and_then(OsStr::to_str)
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    matches!(exe_stem.as_str(), "wsl" | "wslconfig") || is_wsl_bash_launcher(exe)
}

/// Which native OpenSSH command-line tool a command/executable refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenSshKind {
    Ssh,
    Scp,
    Sftp,
}

impl OpenSshKind {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "ssh" => Some(Self::Ssh),
            "scp" => Some(Self::Scp),
            "sftp" => Some(Self::Sftp),
            _ => None,
        }
    }

    pub fn from_cmd_or_exe(cmd_name: &str, exe: &Path) -> Option<Self> {
        for s in [cmd_name, exe.file_stem().and_then(OsStr::to_str).unwrap_or("")] {
            let base = s.rsplit(['/', '\\']).next().unwrap_or(s);
            let stem = base
                .strip_suffix(".exe")
                .or_else(|| base.strip_suffix(".EXE"))
                .unwrap_or(base)
                .to_ascii_lowercase();
            if let Some(kind) = Self::from_name(&stem) {
                return Some(kind);
            }
        }
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SshNextArg {
    None,
    LocalPath,
    Other,
}

/// Tracks which arguments of an OpenSSH (`ssh` / `scp` / `sftp`) invocation refer to local
/// Windows paths (so `/c/...` and `/dev/null` convert to `C:/...` / `NUL`) versus remote
/// commands or remote operands (which must stay POSIX verbatim).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenSshArgTracker {
    kind: OpenSshKind,
    next_arg: SshNextArg,
    end_of_opts: bool,
    seen_dest: bool,
}

impl OpenSshArgTracker {
    pub fn new(kind: OpenSshKind) -> Self {
        Self {
            kind,
            next_arg: SshNextArg::None,
            end_of_opts: false,
            seen_dest: false,
        }
    }

    /// Whether `arg` is a local path operand whose MSYS prefix should be converted.
    /// Does not advance the tracker.
    pub fn is_local_path_arg(&self, arg: &str) -> bool {
        match self.next_arg {
            SshNextArg::LocalPath => return true,
            SshNextArg::Other => return false,
            SshNextArg::None => {}
        }
        if !self.end_of_opts && arg == "--" {
            return false;
        }
        match self.kind {
            OpenSshKind::Ssh | OpenSshKind::Sftp => false,
            OpenSshKind::Scp => {
                if !self.end_of_opts && arg.starts_with('-') && arg.len() > 1 {
                    return false;
                }
                !is_scp_remote_operand(arg)
            }
        }
    }

    /// Advances past `arg` and returns whether `arg` is a local path operand.
    pub fn advance(&mut self, arg: &str) -> bool {
        let is_local = self.is_local_path_arg(arg);
        if self.next_arg != SshNextArg::None {
            self.next_arg = SshNextArg::None;
            return is_local;
        }
        if self.seen_dest && matches!(self.kind, OpenSshKind::Ssh | OpenSshKind::Sftp) {
            return false;
        }
        if !self.end_of_opts && arg == "--" {
            self.end_of_opts = true;
            return false;
        }
        if !self.end_of_opts && arg.starts_with('-') && arg.len() > 1 {
            let rest = &arg[1..];
            for (idx, ch) in rest.char_indices() {
                let kind = match (self.kind, ch) {
                    (OpenSshKind::Ssh, 'i' | 'F' | 'E')
                    | (OpenSshKind::Scp, 'i' | 'F' | 'S')
                    | (OpenSshKind::Sftp, 'b' | 'F' | 'i' | 'S') => SshNextArg::LocalPath,
                    (
                        OpenSshKind::Ssh,
                        'B' | 'b' | 'c' | 'D' | 'e' | 'I' | 'J' | 'L' | 'l' | 'm' | 'O' | 'o'
                        | 'P' | 'p' | 'Q' | 'R' | 'S' | 'W' | 'w',
                    )
                    | (OpenSshKind::Scp, 'c' | 'D' | 'J' | 'l' | 'o' | 'P' | 'X')
                    | (OpenSshKind::Sftp, 'B' | 'c' | 'D' | 'J' | 'l' | 'o' | 'P' | 'R' | 's' | 'X') => {
                        SshNextArg::Other
                    }
                    _ => continue,
                };
                if idx + ch.len_utf8() == rest.len() {
                    self.next_arg = kind;
                }
                return false;
            }
            return false;
        }
        if matches!(self.kind, OpenSshKind::Ssh | OpenSshKind::Sftp) {
            self.seen_dest = true;
        }
        is_local
    }
}

/// Returns `true` when `s` is a remote `scp` operand (`host:path`, `[::1]:path`, `scp://...`).
pub fn is_scp_remote_operand(s: &str) -> bool {
    if s.starts_with("scp://") || s.starts_with("sftp://") {
        return true;
    }
    if let Some(colon) = s.find(':') {
        // A single ASCII letter followed by `:` is a Windows drive path, not a remote host.
        if colon == 1 && s.as_bytes()[0].is_ascii_alphabetic() {
            return false;
        }
        // Any path separator before `:` means a local path containing a colon.
        if s[..colon].contains(['/', '\\']) {
            return false;
        }
        return true;
    }
    false
}

/// Returns `true` when arguments passed to `cmd_name`/`exe` target a WSL POSIX system
/// and must NOT have `/dev/null` or `/c/...` rewritten into Windows `NUL` / `C:/...`.
/// OpenSSH tools (`ssh`/`scp`/`sftp`) are handled per-argument via [`OpenSshArgTracker`]
/// so local file options and local `scp` operands still convert cleanly.
pub fn preserves_posix_args(cmd_name: &str, exe: &Path) -> bool {
    is_wsl_tool(cmd_name, exe)
}

pub fn posix_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn is_valid_posix_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn set_env_ci(env: &mut HashMap<OsString, OsString>, key: &str, val: OsString) {
    if let Some(existing) = env
        .keys()
        .find(|k| k.to_string_lossy().eq_ignore_ascii_case(key))
        .cloned()
    {
        env.remove(&existing);
    }
    env.insert(OsString::from(key), val);
}

fn get_env_ci(env: &HashMap<OsString, OsString>, key: &str) -> Option<OsString> {
    env.iter()
        .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case(key))
        .map(|(_, v)| v.clone())
}

/// Prepares child environment for `wsl.exe`: forces `WSL_UTF8=1` and bridges any `extra_env`
/// variables (such as Batch DAG `OUT_<id>` / `FILE_<id>`) across the Win32->Linux boundary via `WSLENV`.
pub fn build_wsl_env(
    base_env: &HashMap<OsString, OsString>,
    extra_env: Option<&HashMap<OsString, OsString>>,
) -> HashMap<OsString, OsString> {
    let mut env = base_env.clone();
    if get_env_ci(&env, "WSL_UTF8").is_none() {
        set_env_ci(&mut env, "WSL_UTF8", OsString::from("1"));
    }
    let Some(extra) = extra_env.filter(|m| !m.is_empty()) else {
        return env;
    };

    let mut wslenv_parts: Vec<String> = get_env_ci(&env, "WSLENV")
        .map(|v| {
            v.to_string_lossy()
                .split(':')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let mut sorted_keys: Vec<(&OsString, &OsString)> = extra.iter().collect();
    sorted_keys.sort_by(|a, b| a.0.cmp(b.0));

    for (k, v) in sorted_keys {
        let key_str = k.to_string_lossy();
        if !is_valid_posix_env_name(&key_str) {
            continue;
        }
        set_env_ci(&mut env, &key_str, v.clone());
        let flag = if key_str.to_ascii_uppercase().starts_with("FILE_") {
            "p"
        } else {
            "u"
        };
        let already = wslenv_parts.iter().any(|entry| {
            let entry_name = entry.split('/').next().unwrap_or(entry);
            entry_name.eq_ignore_ascii_case(&key_str)
        });
        if !already {
            wslenv_parts.push(format!("{key_str}/{flag}"));
        }
    }

    if !wslenv_parts.is_empty() {
        set_env_ci(&mut env, "WSLENV", OsString::from(wslenv_parts.join(":")));
    }
    env
}

fn resolve_system_or_path_exe(
    subpath_under_sysroot: &str,
    bare_name: &str,
    env: &HashMap<OsString, OsString>,
) -> Result<PathBuf, String> {
    let sysroot = get_env_ci(env, "SystemRoot")
        .or_else(|| std::env::var_os("SystemRoot"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let candidate = sysroot.join(subpath_under_sysroot);
    if candidate.is_file() {
        return Ok(candidate);
    }
    let cwd = std::env::temp_dir();
    runner_win::resolve_executable(OsStr::new(bare_name), &cwd, env)
}

pub fn resolve_wsl_exe(env: &HashMap<OsString, OsString>) -> Result<PathBuf, String> {
    resolve_system_or_path_exe(r"System32\wsl.exe", "wsl", env)
}

pub fn resolve_ssh_exe(env: &HashMap<OsString, OsString>) -> Result<PathBuf, String> {
    resolve_system_or_path_exe(r"System32\OpenSSH\ssh.exe", "ssh", env)
}

fn is_disk_drive_path(path: &Path) -> bool {
    matches!(
        path.components().next(),
        Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    )
}

/// Distinguishes a Linux-native absolute path (`/home/u`, `/mnt/e/proj`, `/tmp`, `/etc`) from an
/// MSYS Windows drive shorthand (`/e/Projects/fastsh`) whose corresponding Windows directory exists.
fn is_linux_native_path(raw: &str) -> bool {
    if !raw.starts_with('/') || raw.starts_with("//") {
        return false;
    }
    let bytes = raw.as_bytes();
    if bytes.len() == 2 && bytes[1].is_ascii_alphabetic() {
        let win = PathBuf::from(format!("{}:\\", (bytes[1] as char).to_ascii_uppercase()));
        return !win.is_dir();
    }
    if bytes.len() >= 3 && bytes[1].is_ascii_alphabetic() && bytes[2] == b'/' {
        let win = shell::normalize_windows_path(raw);
        return !win.is_dir();
    }
    true
}

/// Resolves `(host_cwd_for_create_process, wsl_cd_arg, optional_script_cd_prefix)` for WSL runs.
fn resolve_wsl_cwd(
    cwd: Option<&str>,
    root: Option<&Path>,
) -> Result<(PathBuf, Option<String>, Option<String>), String> {
    let temp = std::env::temp_dir();
    let trimmed = cwd.map(str::trim).filter(|s| !s.is_empty());
    let Some(raw) = trimmed else {
        if let Some(r) = root {
            let clean = shell::canonicalize_clean(r).unwrap_or_else(|_| r.to_path_buf());
            let cd_arg = is_disk_drive_path(&clean).then(|| clean.to_string_lossy().into_owned());
            return Ok((clean, cd_arg, None));
        }
        let cur = std::env::current_dir().unwrap_or_else(|_| temp.clone());
        let cd_arg = is_disk_drive_path(&cur).then(|| cur.to_string_lossy().into_owned());
        return Ok((cur, cd_arg, None));
    };

    if raw.contains(['\0', '\r', '\n']) {
        return Err("invalid WSL working directory: control characters are not allowed".to_string());
    }
    if raw == "~" {
        return Ok((temp, Some("~".to_string()), None));
    }
    if let Some(sub) = raw.strip_prefix("~/") {
        let prefix = if sub.is_empty() {
            None
        } else {
            Some(format!(
                "cd -- \"$HOME/\"{} || exit 1\n",
                posix_single_quote(sub)
            ))
        };
        return Ok((temp, Some("~".to_string()), prefix));
    }
    if is_linux_native_path(raw) {
        return Ok((temp, Some(raw.to_string()), None));
    }

    // Windows path (absolute or workspace-relative)
    let resolved_win = match root {
        Some(r) => {
            let p = shell::normalize_windows_path(raw);
            let candidate = if p.is_absolute() { p } else { r.join(p) };
            shell::check_path_within_root(r, &candidate)?
        }
        None => shell::resolve_cwd(Some(raw)).map_err(|e| e.to_string())?,
    };
    if !resolved_win.is_dir() {
        return Err(format!(
            "working directory is not an existing directory: {}",
            resolved_win.display()
        ));
    }
    let cd_arg = is_disk_drive_path(&resolved_win)
        .then(|| resolved_win.to_string_lossy().into_owned());
    Ok((resolved_win, cd_arg, None))
}

fn build_remote_script_preamble(
    cd_expr: Option<&str>,
    export_env: Option<&HashMap<OsString, OsString>>,
    cmd: &str,
) -> String {
    let mut script = String::with_capacity(cmd.len() + 128);
    if let Some(extra) = export_env {
        let mut pairs: Vec<(&OsString, &OsString)> = extra.iter().collect();
        pairs.sort_by(|a, b| a.0.cmp(b.0));
        for (k, v) in pairs {
            let key = k.to_string_lossy();
            // Do not export host-local Windows temp file paths (`FILE_<id>`) over SSH.
            if !is_valid_posix_env_name(&key) || key.to_ascii_uppercase().starts_with("FILE_") {
                continue;
            }
            let val = v.to_string_lossy();
            script.push_str("export ");
            script.push_str(&key);
            script.push('=');
            script.push_str(&posix_single_quote(&val));
            script.push('\n');
        }
    }
    if let Some(cd_line) = cd_expr {
        script.push_str(cd_line);
        if !cd_line.ends_with('\n') {
            script.push('\n');
        }
    }
    script.push_str(cmd);
    script
}

fn ssh_cd_clause(cwd: Option<&str>) -> Result<Option<String>, String> {
    let Some(raw) = cwd.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.contains(['\0', '\r', '\n']) {
        return Err("invalid SSH working directory: control characters are not allowed".to_string());
    }
    let line = if raw == "~" {
        "cd ~ || exit 1\n".to_string()
    } else if let Some(sub) = raw.strip_prefix("~/") {
        if sub.is_empty() {
            "cd ~ || exit 1\n".to_string()
        } else {
            format!("cd -- \"$HOME/\"{} || exit 1\n", posix_single_quote(sub))
        }
    } else {
        format!("cd -- {} || exit 1\n", posix_single_quote(raw))
    };
    Ok(Some(line))
}

fn inline_shell_invoke(script: &str) -> String {
    let quoted = posix_single_quote(script);
    format!(
        "if command -v bash >/dev/null 2>&1; then exec bash --noprofile --norc -c {quoted}; else exec sh -c {quoted}; fi"
    )
}

/// Prepared process launch parameters for `wsl.exe` or `ssh.exe`.
pub struct RemoteLaunchPlan {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub host_cwd: PathBuf,
    pub env: HashMap<OsString, OsString>,
    /// When `Some`, written into the child's stdin pipe to deliver the script without command-line limits.
    pub script_stdin: Option<Vec<u8>>,
}

/// Returns `true` only when a WSL command actually references a host-local `FILE_<id>` DAG
/// variable, which requires a one-shot `wsl.exe` invocation with `WSLENV=.../p` path conversion.
fn wsl_needs_file_env_bridge(
    cmd: &str,
    extra_env: Option<&HashMap<OsString, OsString>>,
) -> bool {
    let Some(extra) = extra_env.filter(|m| !m.is_empty()) else {
        return false;
    };
    let cmd_upper = cmd.to_ascii_uppercase();
    extra.keys().any(|k| {
        let key = k.to_string_lossy().to_ascii_uppercase();
        key.starts_with("FILE_") && cmd_upper.contains(&key)
    })
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_remote_launch(
    spec: &TargetSpec,
    cmd: &str,
    cwd: Option<&str>,
    root: Option<&Path>,
    policy: RemotePolicy,
    base_env: &HashMap<OsString, OsString>,
    extra_env: Option<&HashMap<OsString, OsString>>,
    keep_stdin_open: bool,
) -> Result<RemoteLaunchPlan, String> {
    policy.check_target(spec, root)?;
    match spec {
        TargetSpec::Local => Err("prepare_remote_launch called with TargetSpec::Local".to_string()),
        TargetSpec::Wsl { distro, user } => {
            let program = resolve_wsl_exe(base_env)?;
            let (host_cwd, cd_arg, cd_prefix) = resolve_wsl_cwd(cwd, root)?;
            // Only bridge via WSLENV when the command actually reads a host-local `$FILE_<id>`.
            // Otherwise export `$OUT_<id>` in the script preamble so WSL DAG chains reuse the pool.
            let bridge_env = wsl_needs_file_env_bridge(cmd, extra_env);
            let env = build_wsl_env(base_env, bridge_env.then_some(extra_env).flatten());
            let preamble_env = (!bridge_env).then_some(extra_env).flatten();
            let full_script = build_remote_script_preamble(cd_prefix.as_deref(), preamble_env, cmd);

            let mut args: Vec<OsString> = Vec::with_capacity(10);
            if let Some(d) = distro {
                args.push(OsString::from("--distribution"));
                args.push(OsString::from(d));
            }
            if let Some(u) = user {
                args.push(OsString::from("--user"));
                args.push(OsString::from(u));
            }
            if let Some(cd) = cd_arg {
                args.push(OsString::from("--cd"));
                args.push(OsString::from(cd));
            }
            args.push(OsString::from("--exec"));
            args.push(OsString::from("sh"));
            args.push(OsString::from("-c"));

            let script_stdin = if keep_stdin_open {
                let invoke = "if command -v bash >/dev/null 2>&1; then exec bash --noprofile --norc -c \"$1\"; else exec sh -c \"$1\"; fi";
                args.push(OsString::from(invoke));
                args.push(OsString::from("fastsh"));
                args.push(OsString::from(full_script));
                None
            } else {
                args.push(OsString::from(STDIN_SCRIPT_BOOTSTRAP));
                Some(full_script.into_bytes())
            };

            Ok(RemoteLaunchPlan {
                program,
                args,
                host_cwd,
                env,
                script_stdin,
            })
        }
        TargetSpec::Ssh { destination, port } => {
            let program = resolve_ssh_exe(base_env)?;
            let cd_clause = ssh_cd_clause(cwd)?;
            let full_script =
                build_remote_script_preamble(cd_clause.as_deref(), extra_env, cmd);

            let mut args: Vec<OsString> = vec![
                OsString::from("-T"),
                OsString::from("-o"),
                OsString::from("BatchMode=yes"),
                OsString::from("-o"),
                OsString::from("ConnectTimeout=10"),
            ];
            if keep_stdin_open {
                args.push(OsString::from("-o"));
                args.push(OsString::from("ServerAliveInterval=30"));
            }
            if let Some(p) = port {
                args.push(OsString::from("-p"));
                args.push(OsString::from(p.to_string()));
            }
            args.push(OsString::from("--"));
            args.push(OsString::from(destination));

            let script_stdin = if keep_stdin_open {
                let remote_cmd = format!("sh -c {}", posix_single_quote(&inline_shell_invoke(&full_script)));
                args.push(OsString::from(remote_cmd));
                None
            } else {
                let remote_cmd = format!("sh -c {}", posix_single_quote(STDIN_SCRIPT_BOOTSTRAP));
                args.push(OsString::from(remote_cmd));
                Some(full_script.into_bytes())
            };

            Ok(RemoteLaunchPlan {
                program,
                args,
                host_cwd: std::env::temp_dir(),
                env: base_env.clone(),
                script_stdin,
            })
        }
    }
}

pub fn ssh_diagnostic_hint(exit_code: i32, stderr: &str) -> Option<&'static str> {
    if exit_code != 255 {
        return None;
    }
    let low = stderr.to_ascii_lowercase();
    if low.contains("host key verification failed") {
        Some("SSH host key is untrusted — verify and add it to ~/.ssh/known_hosts before connecting")
    } else if low.contains("permission denied") {
        Some("SSH key auth rejected — check ~/.ssh/config, key permissions, or Windows ssh-agent service")
    } else if low.contains("timed out") || low.contains("connection refused") {
        Some("SSH connection unreachable — verify host, port, and network/VPN connectivity")
    } else if low.contains("could not resolve hostname") {
        Some("SSH host could not be resolved — check hostname or ~/.ssh/config Host alias")
    } else {
        None
    }
}

/// How long a forwarded CLI pipe that was still idle at launch gets to produce its first
/// byte before it is treated as empty — the same settle window the local evaluator uses
/// (`LATE_STDIN_WAIT` in `shell::plan`), so a delayed producer is not timing-dependent.
const LATE_STDIN_SETTLE: Duration = Duration::from_secs(10);

/// The CLI's forwarded stdin for a one-shot remote launch. When `settle` is set the pipe was
/// open but empty at launch: the first read waits for input or EOF instead of reporting the
/// stream as disconnected, then forwards normally. Only a pipe that stays idle for the whole
/// settle window reads as empty, and `settled_empty` records that for the caller's notice.
struct ForwardedStdin {
    reader: ShellPipeReader,
    settle: Option<Duration>,
    abort: Arc<AtomicBool>,
    settled_empty: Arc<AtomicBool>,
    eof: bool,
}

impl ForwardedStdin {
    fn new(
        reader: ShellPipeReader,
        late: bool,
        abort: Arc<AtomicBool>,
        settled_empty: Arc<AtomicBool>,
    ) -> Self {
        Self {
            reader,
            settle: late.then_some(LATE_STDIN_SETTLE),
            abort,
            settled_empty,
            eof: false,
        }
    }

    fn wait_for_first_byte(&self, limit: Duration) -> bool {
        let start = Instant::now();
        let mut pause = Duration::from_millis(1);
        loop {
            if shell::pipe_has_input_or_eof(&self.reader) {
                return true;
            }
            if start.elapsed() >= limit || self.abort.load(Ordering::Acquire) {
                return false;
            }
            std::thread::sleep(pause);
            pause = (pause * 2).min(Duration::from_millis(20));
        }
    }
}

impl Read for ForwardedStdin {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.eof {
            return Ok(0);
        }
        if let Some(limit) = self.settle.take() {
            if !self.wait_for_first_byte(limit) {
                if !self.abort.load(Ordering::Acquire) {
                    self.settled_empty.store(true, Ordering::Release);
                }
                self.eof = true;
                return Ok(0);
            }
        }
        self.reader.read(buf)
    }
}

enum RemoteStdin {
    Script(Cursor<Vec<u8>>),
    Forwarded(ForwardedStdin),
}

impl Read for RemoteStdin {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Script(c) => c.read(buf),
            Self::Forwarded(p) => p.read(buf),
        }
    }
}

/// `(exit_code, stdout, raw_binary_stdout, stderr)` of a finished remote child.
type RemoteTaskOutput = (i32, String, Option<Vec<u8>>, String);

// Dropping a JoinHandle detaches spawn_blocking. A cancelled MCP request
// must also wake a blocked writer and retire its in-flight channel.
struct AbortOnDrop<'a> {
    stats: &'a ExecStats,
    event: Option<&'a runner_win::OwnedHandle>,
}

impl Drop for AbortOnDrop<'_> {
    fn drop(&mut self) {
        self.stats.abort_flag.store(true, Ordering::Release);
        if let Some(event) = self.event {
            runner_win::signal_event(event);
        }
    }
}

fn blocked_or_error_output(start: Instant, msg: String, via: Option<&str>) -> RunOutput {
    let elapsed = start.elapsed();
    let stderr = if msg.ends_with('\n') {
        msg
    } else {
        format!("{msg}\n")
    };
    RunOutput {
        stdout: String::new(),
        raw_stdout_bytes: None,
        stderr,
        exit_code: 1,
        elapsed_ms: elapsed.as_millis(),
        elapsed_us: elapsed.as_micros(),
        used_builtin: true,
        used_external: false,
        reaped_helpers: 0,
        timed_out: false,
        web_tag: None,
        hint: via.map(str::to_string),
        source_ref: None,
        web_raw_bytes: 0,
        web_hits: 0,
        web_cached_hits: 0,
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_remote_command(
    spec: &TargetSpec,
    cmd: &str,
    cwd: Option<&str>,
    timeout_ms: Option<u64>,
    root: Option<&Path>,
    policy: RemotePolicy,
    extra_env: Option<&HashMap<OsString, OsString>>,
    cancel: Option<CancelHandle>,
    forwarded_stdin: Option<ShellPipeReader>,
    late_stdin: bool,
    preserve_binary_stdout: bool,
) -> anyhow::Result<RunOutput> {
    let start = Instant::now();
    let via = spec.via_hint();

    if let Err(msg) = policy.check_target(spec, root) {
        return Ok(blocked_or_error_output(start, msg, None));
    }

    let has_forwarded_stdin = forwarded_stdin.is_some();

    let stats = Arc::new(ExecStats::for_request(cancel.as_ref()));
    stats.used_external.store(true, Ordering::Relaxed);

    if cancel.as_ref().is_some_and(CancelHandle::is_cancelled) {
        let elapsed = start.elapsed();
        return Ok(RunOutput {
            stdout: String::new(),
            raw_stdout_bytes: None,
            stderr: String::new(),
            exit_code: 124,
            elapsed_ms: elapsed.as_millis(),
            elapsed_us: elapsed.as_micros(),
            used_builtin: false,
            used_external: true,
            reaped_helpers: 0,
            timed_out: false,
            web_tag: None,
            hint: via.map(str::to_string),
            source_ref: None,
            web_raw_bytes: 0,
            web_hits: 0,
            web_cached_hits: 0,
        });
    }
    if timeout_ms == Some(0) {
        let elapsed = start.elapsed();
        return Ok(RunOutput {
            stdout: String::new(),
            raw_stdout_bytes: None,
            stderr: String::new(),
            exit_code: 124,
            elapsed_ms: elapsed.as_millis(),
            elapsed_us: elapsed.as_micros(),
            used_builtin: false,
            used_external: true,
            reaped_helpers: 0,
            timed_out: true,
            web_tag: None,
            hint: via.map(str::to_string),
            source_ref: None,
            web_raw_bytes: 0,
            web_hits: 0,
            web_cached_hits: 0,
        });
    }

    let watch = cancel.is_some() || timeout_ms.is_some();
    let abort_event = if watch {
        runner_win::create_manual_reset_event().ok().map(Arc::new)
    } else {
        None
    };
    let deadline = timeout_ms.map(|ms| start + Duration::from_millis(ms));
    let stats_for_ext = stats.clone();
    let settled_empty = Arc::new(AtomicBool::new(false));
    let settled_empty_for_ext = settled_empty.clone();
    let abort_ev_for_ext = abort_event.clone();
    let ssh = spec.is_ssh();
    // Only WSL jobs that read a host-local `$FILE_<id>` need one-shot WSLENV path conversion.
    let poolable = !has_forwarded_stdin && (ssh || !wsl_needs_file_env_bridge(cmd, extra_env));
    let target = spec.clone();
    let cmd = cmd.to_owned();
    let cwd = cwd.map(str::to_owned);
    let root = root.map(Path::to_path_buf);
    let extra_env = extra_env.cloned();
    let _abort_on_drop = AbortOnDrop { stats: &stats, event: abort_event.as_deref() };

    let mut handle = tokio::task::spawn_blocking(move || -> (i32, String, Option<Vec<u8>>, String) {
        let plan = match prepare_remote_launch(
            &target,
            &cmd,
            cwd.as_deref(),
            root.as_deref(),
            policy,
            runner_win::cached_process_env_ref(),
            extra_env.as_ref(),
            has_forwarded_stdin,
        ) {
            Ok(plan) => plan,
            Err(msg) => return (1, String::new(), None, format!("{msg}\n")),
        };
        let pooled = if poolable {
            crate::remote_pool::try_run(&plan, crate::remote_pool::Request {
                ssh,
                deadline,
                abort: &stats_for_ext.abort_flag,
                event: abort_ev_for_ext.as_deref(),
                tap: stats_for_ext.tap.as_ref(),
            })
        } else {
            Ok(None)
        };
        let res = pooled.and_then(|result| {
            if let Some(result) = result {
                return Ok(result);
            }
            let stdin_reader = match (forwarded_stdin, plan.script_stdin) {
                (Some(pipe), _) => Some(RemoteStdin::Forwarded(ForwardedStdin::new(
                    pipe,
                    late_stdin,
                    stats_for_ext.abort_flag.clone(),
                    settled_empty_for_ext.clone(),
                ))),
                (None, Some(bytes)) => Some(RemoteStdin::Script(Cursor::new(bytes))),
                (None, None) => None,
            };
            runner_win::run_external_with_cap(
                &plan.program,
                &plan.args,
                &plan.host_cwd,
                &plan.env,
                stdin_reader,
                deadline,
                &stats_for_ext.abort_flag,
                abort_ev_for_ext.as_deref(),
                runner_win::MAX_PIPE_CAPTURE_BYTES,
                stats_for_ext.tap.as_ref(),
            )
        });
        if !ssh {
            crate::workspace_cache::global().invalidate_tree(root.as_deref().unwrap_or(&plan.host_cwd));
        }
        match res {
            Ok(ext) => {
                if ext.reaped_helpers > 0 {
                    stats_for_ext
                        .reaped_helpers
                        .fetch_add(ext.reaped_helpers, Ordering::Relaxed);
                }
                if ext.timed_out {
                    stats_for_ext.timed_out.store(true, Ordering::Relaxed);
                }
                let pref = encoding::fallback_preference_from_env_map(None);
                let (dec_out, raw_bin) = encoding::decode_vec_smart_preserving_binary(
                    ext.stdout,
                    pref,
                    true,
                    preserve_binary_stdout,
                );
                let dec_err = encoding::decode_vec_smart(ext.stderr, pref, true);
                let mut err_text = dec_err.text;
                if ext.truncated_stdout_bytes > 0 || ext.truncated_stderr_bytes > 0 {
                    if !err_text.is_empty() && !err_text.ends_with('\n') {
                        err_text.push('\n');
                    }
                    err_text.push_str(&format!(
                        "[output capture truncated: {} stdout B, {} stderr B dropped]\n",
                        ext.truncated_stdout_bytes, ext.truncated_stderr_bytes
                    ));
                }
                let lost = dec_out.invalid_sequences + dec_err.invalid_sequences;
                if lost > 0 {
                    encoding::append_lossy_encoding_warning(&mut err_text, lost);
                }
                (ext.exit_code, dec_out.text, raw_bin, err_text)
            }
            Err(msg) => (1, String::new(), None, format!("{msg}\n")),
        }
    });

    let (raw_exit, stdout, raw_stdout_bytes, stderr) = if !watch {
        handle
            .await
            .map_err(|e| anyhow::anyhow!("remote execution task failed: {e}"))?
    } else {
        enum Race {
            Done(Result<RemoteTaskOutput, tokio::task::JoinError>),
            Cancelled,
            TimedOut,
        }
        let cancel_fut = async {
            match cancel.as_ref() {
                Some(c) => c.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        };
        let timeout_fut = async {
            match timeout_ms {
                Some(ms) => tokio::time::sleep(Duration::from_millis(ms)).await,
                None => std::future::pending::<()>().await,
            }
        };
        let outcome = tokio::select! {
            res = &mut handle => Race::Done(res),
            _ = cancel_fut => Race::Cancelled,
            _ = timeout_fut => Race::TimedOut,
        };
        match outcome {
            Race::Done(res) => res
                .map_err(|e| anyhow::anyhow!("remote execution task failed: {e}"))?,
            aborted @ (Race::Cancelled | Race::TimedOut) => {
                if matches!(aborted, Race::TimedOut) {
                    stats.timed_out.store(true, Ordering::Release);
                }
                stats.abort_flag.store(true, Ordering::Release);
                if let Some(ref ev) = abort_event {
                    runner_win::signal_event(ev);
                }
                match tokio::time::timeout(Duration::from_millis(120), &mut handle).await {
                    Ok(Ok((_, out, raw_b, err))) => (124, out, raw_b, err),
                    Ok(Err(join_err)) => return Err(join_err.into()),
                    Err(_elapsed) => (124, String::new(), None, String::new()),
                }
            }
        }
    };

    let mut stderr = stderr;
    if settled_empty.load(Ordering::Acquire) {
        if !stderr.is_empty() && !stderr.ends_with('\n') {
            stderr.push('\n');
        }
        stderr.push_str(&format!(
            "[fastsh: no input arrived on stdin within {} s, so it was treated as empty; use --stdin to wait for as long as it takes or --no-stdin to skip waiting]\n",
            LATE_STDIN_SETTLE.as_secs()
        ));
    }
    let timed_out = stats.timed_out.load(Ordering::Relaxed);
    let exit_code = if timed_out || stats.abort_flag.load(Ordering::Relaxed) {
        124
    } else {
        raw_exit
    };

    let mut hint_parts: Vec<&str> = Vec::new();
    if let Some(v) = via {
        hint_parts.push(v);
    }
    if spec.is_ssh() {
        if let Some(diag) = ssh_diagnostic_hint(exit_code, &stderr) {
            hint_parts.push(diag);
        }
    }
    let hint = (!hint_parts.is_empty()).then(|| hint_parts.join(" · "));
    let elapsed = start.elapsed();

    Ok(RunOutput {
        stdout,
        raw_stdout_bytes,
        stderr,
        exit_code,
        elapsed_ms: elapsed.as_millis(),
        elapsed_us: elapsed.as_micros(),
        used_builtin: false,
        used_external: true,
        reaped_helpers: stats.reaped_helpers.load(Ordering::Relaxed),
        timed_out,
        web_tag: None,
        hint,
        source_ref: None,
        web_raw_bytes: 0,
        web_hits: 0,
        web_cached_hits: 0,
    })
}

fn has_default_wsl_distro() -> bool {
    let subkey: Vec<u16> = r"Software\Microsoft\Windows\CurrentVersion\Lxss"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let val_name: Vec<u16> = "DefaultDistribution"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut buf = [0u16; 128];
    let mut bytes = (buf.len() * 2) as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            val_name.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    status == 0 && bytes > 2
}

/// Non-blocking, zero-PII transport availability snapshot for `fastsh doctor`.
pub fn doctor_transport_status() -> (bool, bool, bool) {
    let env = runner_win::cached_process_env_ref();
    let wsl_binary = resolve_wsl_exe(env).is_ok();
    let wsl_distro = has_default_wsl_distro();
    let ssh_binary = resolve_ssh_exe(env).is_ok();
    (wsl_binary, wsl_distro, ssh_binary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_spec_parses_valid_local_wsl_and_ssh_forms() {
        assert_eq!(TargetSpec::parse(None).unwrap(), TargetSpec::Local);
        assert_eq!(TargetSpec::parse(Some("")).unwrap(), TargetSpec::Local);
        assert_eq!(TargetSpec::parse(Some("  local ")).unwrap(), TargetSpec::Local);
        assert_eq!(
            TargetSpec::parse(Some("wsl")).unwrap(),
            TargetSpec::Wsl {
                distro: None,
                user: None
            }
        );
        assert_eq!(
            TargetSpec::parse(Some("WSL:Ubuntu-24.04")).unwrap(),
            TargetSpec::Wsl {
                distro: Some("Ubuntu-24.04".into()),
                user: None
            }
        );
        assert_eq!(
            TargetSpec::parse(Some("wsl:root@Ubuntu")).unwrap(),
            TargetSpec::Wsl {
                distro: Some("Ubuntu".into()),
                user: Some("root".into())
            }
        );
        assert_eq!(
            TargetSpec::parse(Some("wsl:root@")).unwrap(),
            TargetSpec::Wsl {
                distro: None,
                user: Some("root".into())
            }
        );
        assert_eq!(
            TargetSpec::parse(Some("ssh:staging")).unwrap(),
            TargetSpec::Ssh {
                destination: "staging".into(),
                port: None
            }
        );
        assert_eq!(
            TargetSpec::parse(Some("ssh:deploy@10.0.0.12:2222")).unwrap(),
            TargetSpec::Ssh {
                destination: "deploy@10.0.0.12".into(),
                port: Some(2222)
            }
        );
        assert_eq!(
            TargetSpec::parse(Some("ssh:admin@[::1]:2200")).unwrap(),
            TargetSpec::Ssh {
                destination: "admin@::1".into(),
                port: Some(2200)
            }
        );
    }

    #[test]
    fn target_spec_rejects_option_injection_and_malformed_inputs() {
        for bad in [
            "wsl:",
            "wsl:--exec",
            "wsl:-u@Ubuntu",
            "wsl:root@-d",
            "wsl:@Ubuntu",
            "wsl:Ubuntu 24",
            "ssh:",
            "ssh:-oProxyCommand=calc.exe",
            "ssh:-V",
            "ssh:user@-oProxyCommand=calc",
            "ssh:-user@host",
            "ssh:user@",
            "ssh:host:0",
            "ssh:host:99999",
            "ssh:host:abc",
            "ssh:user@host with space",
            "ssh:::1:2222",
            "docker:alpine",
            // Non-ASCII input must return the invalid-target error, never panic on a
            // byte-index slice through a multi-byte character.
            "日本",
            "a💻",
            "wsl💻",
            "ssh💻",
        ] {
            assert!(
                TargetSpec::parse(Some(bad)).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn late_forwarded_stdin_waits_for_a_delayed_producer() {
        use std::io::Write;
        let (reader, mut writer) = std::io::pipe().unwrap();
        let settled_empty = Arc::new(AtomicBool::new(false));
        let mut forwarded = ForwardedStdin {
            reader: ShellPipeReader::from_raw(reader),
            settle: Some(Duration::from_secs(5)),
            abort: Arc::new(AtomicBool::new(false)),
            settled_empty: settled_empty.clone(),
            eof: false,
        };
        // The pipe is open but empty at launch; the producer writes only later.
        let producer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            writer.write_all(b"delayed\n").unwrap();
        });
        let mut out = String::new();
        forwarded.read_to_string(&mut out).unwrap();
        producer.join().unwrap();
        assert_eq!(out, "delayed\n");
        assert!(!settled_empty.load(Ordering::Acquire));
    }

    #[test]
    fn late_forwarded_stdin_settles_empty_after_the_window() {
        let (reader, writer) = std::io::pipe().unwrap();
        let settled_empty = Arc::new(AtomicBool::new(false));
        let mut forwarded = ForwardedStdin {
            reader: ShellPipeReader::from_raw(reader),
            settle: Some(Duration::from_millis(50)),
            abort: Arc::new(AtomicBool::new(false)),
            settled_empty: settled_empty.clone(),
            eof: false,
        };
        let mut buf = [0u8; 16];
        assert_eq!(forwarded.read(&mut buf).unwrap(), 0);
        assert!(settled_empty.load(Ordering::Acquire));
        drop(writer);
    }

    #[test]
    fn openssh_arg_tracker_distinguishes_local_paths_from_remote_args() {
        let trace = |kind: OpenSshKind, args: &[&str]| -> Vec<bool> {
            let mut tracker = OpenSshArgTracker::new(kind);
            args.iter().map(|a| tracker.advance(a)).collect()
        };

        assert_eq!(
            trace(
                OpenSshKind::Ssh,
                &["-i", "/c/keys/id_ed25519", "-F", "/c/ssh/config", "-l", "user", "host", "ls", "/c/data"]
            ),
            vec![false, true, false, true, false, false, false, false, false]
        );
        assert_eq!(
            trace(
                OpenSshKind::Ssh,
                &["-E", "/c/tmp/ssh.log", "--", "host", "-i", "/c/remote/key"]
            ),
            vec![false, true, false, false, false, false]
        );
        assert_eq!(
            trace(
                OpenSshKind::Scp,
                &["-r", "-P", "2222", "-i", "/c/keys/id", "/c/work/file.txt", "host:/c/remote/"]
            ),
            vec![false, false, false, false, true, true, false]
        );
        assert_eq!(
            trace(
                OpenSshKind::Scp,
                &["host:/c/remote/a", "/c/local/b", "scp://host/c/x"]
            ),
            vec![false, true, false]
        );
        assert_eq!(
            trace(
                OpenSshKind::Sftp,
                &["-b", "/c/work/batch.txt", "-i", "/c/keys/id", "user@host:/c/data"]
            ),
            vec![false, true, false, true, false]
        );

        assert!(is_scp_remote_operand("host:/tmp/a"));
        assert!(is_scp_remote_operand("user@host:file.txt"));
        assert!(is_scp_remote_operand("scp://host/tmp/a"));
        assert!(!is_scp_remote_operand("/c/work/file.txt"));
        assert!(!is_scp_remote_operand("C:/work/file.txt"));
        assert!(!is_scp_remote_operand("/c/dir:withcolon/file.txt"));
        assert!(preserves_posix_args("wsl", Path::new("wsl.exe")));
        assert!(!preserves_posix_args("ssh", Path::new("ssh.exe")));
        assert!(!preserves_posix_args("scp", Path::new("scp.exe")));
        assert!(!preserves_posix_args("sftp", Path::new("sftp.exe")));
    }

    #[test]
    fn remote_policy_follows_option_a_root_semantics() {
        let default_pol = RemotePolicy::default();
        let wsl_spec = TargetSpec::parse(Some("wsl")).unwrap();
        let ssh_spec = TargetSpec::parse(Some("ssh:prod")).unwrap();
        let fake_root = Path::new(r"C:\workspace");

        // Without --root: both WSL and SSH are allowed by default
        assert!(default_pol.check_target(&wsl_spec, None).is_ok());
        assert!(default_pol.check_target(&ssh_spec, None).is_ok());
        assert!(default_pol
            .check_direct_program("wsl", Path::new(r"C:\Windows\System32\wsl.exe"), None)
            .is_none());
        assert!(default_pol
            .check_direct_program("ssh", Path::new(r"C:\Windows\System32\OpenSSH\ssh.exe"), None)
            .is_none());

        // With --root and no flags: both target and direct binaries are blocked
        assert!(default_pol
            .check_target(&wsl_spec, Some(fake_root))
            .unwrap_err()
            .contains("blocked by --root"));
        assert!(default_pol
            .check_target(&ssh_spec, Some(fake_root))
            .unwrap_err()
            .contains("blocked by --root"));
        assert!(default_pol
            .check_direct_program("wsl", Path::new(r"C:\Windows\System32\wsl.exe"), Some(fake_root))
            .is_some());
        assert!(default_pol
            .check_direct_program("bash", Path::new(r"C:\Windows\System32\bash.exe"), Some(fake_root))
            .is_some());
        assert!(default_pol
            .check_direct_program("ssh", Path::new(r"C:\Windows\System32\OpenSSH\ssh.exe"), Some(fake_root))
            .is_some());
        assert!(default_pol
            .check_direct_program("scp", Path::new(r"C:\Windows\System32\OpenSSH\scp.exe"), Some(fake_root))
            .is_some());
        // Git Bash is NOT treated as WSL launcher
        assert!(default_pol
            .check_direct_program("bash", Path::new(r"C:\Program Files\Git\bin\bash.exe"), Some(fake_root))
            .is_none());

        // Selective allow flags unlock only their respective channel
        let wsl_only = RemotePolicy {
            allow_wsl: true,
            allow_ssh: false,
        };
        assert!(wsl_only.check_target(&wsl_spec, Some(fake_root)).is_ok());
        assert!(wsl_only.check_target(&ssh_spec, Some(fake_root)).is_err());
        assert!(wsl_only
            .check_direct_program("wsl", Path::new(r"C:\Windows\System32\wsl.exe"), Some(fake_root))
            .is_none());
        assert!(wsl_only
            .check_direct_program("sftp", Path::new(r"C:\Windows\System32\OpenSSH\sftp.exe"), Some(fake_root))
            .is_some());
    }

    #[test]
    fn build_wsl_env_injects_utf8_and_bridges_dag_variables() {
        let mut base = HashMap::new();
        base.insert(OsString::from("WSLENV"), OsString::from("EXISTING/u"));
        let mut extra = HashMap::new();
        extra.insert(OsString::from("OUT_step1"), OsString::from("hello"));
        extra.insert(
            OsString::from("FILE_step1"),
            OsString::from(r"C:\Temp\out.txt"),
        );

        let merged = build_wsl_env(&base, Some(&extra));
        assert_eq!(get_env_ci(&merged, "WSL_UTF8"), Some(OsString::from("1")));
        assert_eq!(
            get_env_ci(&merged, "WSLENV"),
            Some(OsString::from("EXISTING/u:FILE_step1/p:OUT_step1/u"))
        );
    }

    #[test]
    fn posix_single_quote_and_ssh_preamble_escape_safely() {
        assert_eq!(posix_single_quote("a'b$c`d"), "'a'\\''b$c`d'");
        let cd = ssh_cd_clause(Some("~/my 'dir'/$x")).unwrap().unwrap();
        assert_eq!(cd, "cd -- \"$HOME/\"'my '\\''dir'\\''/$x' || exit 1\n");

        let mut extra = HashMap::new();
        extra.insert(OsString::from("OUT_a"), OsString::from("val'1"));
        extra.insert(OsString::from("FILE_a"), OsString::from(r"C:\local\tmp"));
        let script = build_remote_script_preamble(Some(&cd), Some(&extra), "echo \"$OUT_a\"");
        assert!(script.contains("export OUT_a='val'\\''1'\n"));
        assert!(!script.contains("FILE_a"), "host temp path must not export over SSH");
        assert!(script.ends_with("echo \"$OUT_a\""));
    }

    #[test]
    fn wsl_only_bridges_wslenv_when_command_references_file_var() {
        let mut extra = HashMap::new();
        extra.insert(OsString::from("OUT_prev"), OsString::from("ok"));
        extra.insert(OsString::from("FILE_prev"), OsString::from(r"C:\Temp\a.txt"));

        assert!(!wsl_needs_file_env_bridge("echo ok", Some(&extra)));
        assert!(!wsl_needs_file_env_bridge("echo \"$OUT_prev\"", Some(&extra)));
        assert!(wsl_needs_file_env_bridge("cat \"$FILE_prev\"", Some(&extra)));
        assert!(wsl_needs_file_env_bridge("cat \"$file_prev\"", Some(&extra)));

        let base = HashMap::new();
        let spec = TargetSpec::Wsl {
            distro: None,
            user: None,
        };
        if resolve_wsl_exe(&base).is_ok() {
            let pooled_plan = prepare_remote_launch(
                &spec,
                "echo \"$OUT_prev\"",
                Some("/tmp"),
                None,
                RemotePolicy::default(),
                &base,
                Some(&extra),
                false,
            )
            .unwrap();
            assert!(get_env_ci(&pooled_plan.env, "WSLENV").is_none());
            let body = String::from_utf8(pooled_plan.script_stdin.unwrap()).unwrap();
            assert!(body.contains("export OUT_prev='ok'\n"));
            assert!(!body.contains("FILE_prev"));

            let bridged_plan = prepare_remote_launch(
                &spec,
                "cat \"$FILE_prev\"",
                Some("/tmp"),
                None,
                RemotePolicy::default(),
                &base,
                Some(&extra),
                false,
            )
            .unwrap();
            let wslenv = get_env_ci(&bridged_plan.env, "WSLENV")
                .unwrap()
                .to_string_lossy()
                .into_owned();
            assert!(wslenv.contains("FILE_prev/p"), "got WSLENV={wslenv}");
        }
    }
}
