use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use serde_json::{json, Map, Value};

static INSTALL_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
    }
    Ok(())
}

fn atomic_write_text(path: &Path, content: &str) -> Result<(), String> {
    ensure_parent_dir(path)?;
    let seq = INSTALL_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        "{}.tmp.{}.{seq}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("config"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    let write_res = File::create(&tmp_path).and_then(|mut f| {
        f.write_all(content.as_bytes())?;
        f.flush()
    });
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write error: {e}"));
    }
    if fs::rename(&tmp_path, path).is_err() {
        let _ = fs::remove_file(path);
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("write error: {e}"));
        }
    }
    Ok(())
}

fn strip_bom(s: &str) -> &str {
    s.strip_prefix('\u{FEFF}').unwrap_or(s)
}

#[derive(Debug, Clone)]
pub struct HomePaths {
    pub user_profile: PathBuf,
    pub appdata: PathBuf,
    pub local_appdata: PathBuf,
}

impl HomePaths {
    pub fn from_env() -> Result<Self, String> {
        let user_profile = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .ok_or_else(|| "cannot determine USERPROFILE".to_string())?;
        let appdata = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| user_profile.join("AppData").join("Roaming"));
        let local_appdata = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| user_profile.join("AppData").join("Local"));
        Ok(Self {
            user_profile,
            appdata,
            local_appdata,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigKind {
    JsonMcpServers,
    CodexToml,
    ZcodeJson,
    DshCordisYaml,
}

#[derive(Debug, Clone)]
struct AgentTarget {
    name: &'static str,
    config_path: PathBuf,
    detected: bool,
    kind: ConfigKind,
}

fn detect_targets(homes: &HomePaths) -> Vec<AgentTarget> {
    let mut targets = Vec::new();

    // 1. Antigravity (supports both App ~/.gemini/config/mcp_config.json and IDE ~/.gemini/antigravity/mcp_config.json)
    let agy_cfg_dir = homes.user_profile.join(".gemini").join("config");
    let agy_cfg_file = agy_cfg_dir.join("mcp_config.json");
    let agy_ide_dir = homes.user_profile.join(".gemini").join("antigravity");
    let agy_ide_file = agy_ide_dir.join("mcp_config.json");

    if agy_cfg_file.is_file() || (agy_cfg_dir.is_dir() && !agy_ide_dir.is_dir()) {
        targets.push(AgentTarget {
            name: "Antigravity",
            config_path: agy_cfg_file,
            detected: true,
            kind: ConfigKind::JsonMcpServers,
        });
        if agy_ide_file.is_file() {
            targets.push(AgentTarget {
                name: "Antigravity IDE",
                config_path: agy_ide_file,
                detected: true,
                kind: ConfigKind::JsonMcpServers,
            });
        }
    } else {
        targets.push(AgentTarget {
            name: "Antigravity",
            config_path: agy_ide_file.clone(),
            detected: agy_ide_file.is_file() || agy_ide_dir.is_dir(),
            kind: ConfigKind::JsonMcpServers,
        });
    }

    // 2. Claude Code (%USERPROFILE%\.claude.json — file-only detection)
    let claude_code = homes.user_profile.join(".claude.json");
    targets.push(AgentTarget {
        name: "Claude Code",
        detected: claude_code.is_file(),
        config_path: claude_code,
        kind: ConfigKind::JsonMcpServers,
    });

    // 3. Claude Desktop (%APPDATA%\Claude\claude_desktop_config.json)
    let claude_desktop_dir = homes.appdata.join("Claude");
    let claude_desktop = claude_desktop_dir.join("claude_desktop_config.json");
    targets.push(AgentTarget {
        name: "Claude Desktop",
        detected: claude_desktop.is_file() || claude_desktop_dir.is_dir(),
        config_path: claude_desktop,
        kind: ConfigKind::JsonMcpServers,
    });

    // 4. Cursor (%USERPROFILE%\.cursor\mcp.json)
    let cursor_dir = homes.user_profile.join(".cursor");
    let cursor_cfg = cursor_dir.join("mcp.json");
    targets.push(AgentTarget {
        name: "Cursor",
        detected: cursor_cfg.is_file() || cursor_dir.is_dir(),
        config_path: cursor_cfg,
        kind: ConfigKind::JsonMcpServers,
    });

    // 5. Windsurf (%USERPROFILE%\.codeium\windsurf\mcp_config.json)
    let windsurf_dir = homes.user_profile.join(".codeium").join("windsurf");
    let windsurf_cfg = windsurf_dir.join("mcp_config.json");
    targets.push(AgentTarget {
        name: "Windsurf",
        detected: windsurf_cfg.is_file() || windsurf_dir.is_dir(),
        config_path: windsurf_cfg,
        kind: ConfigKind::JsonMcpServers,
    });

    // 6. Codex CLI (%USERPROFILE%\.codex\config.toml)
    let codex_dir = homes.user_profile.join(".codex");
    let codex_cfg = codex_dir.join("config.toml");
    targets.push(AgentTarget {
        name: "Codex CLI",
        detected: codex_cfg.is_file() || codex_dir.is_dir(),
        config_path: codex_cfg,
        kind: ConfigKind::CodexToml,
    });

    // 7. ZCode (%USERPROFILE%\.zcode\cli\config.json)
    let zcode_dir = homes.user_profile.join(".zcode");
    let zcode_cfg = zcode_dir.join("cli").join("config.json");
    targets.push(AgentTarget {
        name: "ZCode",
        detected: zcode_cfg.is_file() || zcode_dir.is_dir(),
        config_path: zcode_cfg,
        kind: ConfigKind::ZcodeJson,
    });

    // 8. DSH (%USERPROFILE%\.dsh\profiles\web\cordis.patch.yml + optional tui/headless profiles)
    let dsh_dir = homes.user_profile.join(".dsh");
    let dsh_profiles_dir = dsh_dir.join("profiles");
    let dsh_web_cfg = dsh_profiles_dir.join("web").join("cordis.patch.yml");
    let dsh_tui_cfg = dsh_profiles_dir.join("tui").join("cordis.patch.yml");
    let dsh_headless_cfg = dsh_profiles_dir.join("headless").join("cordis.patch.yml");
    let has_dsh_other_profiles = dsh_tui_cfg.is_file() || dsh_headless_cfg.is_file();

    if dsh_web_cfg.is_file() || (dsh_dir.is_dir() && !has_dsh_other_profiles) {
        targets.push(AgentTarget {
            name: "DSH",
            detected: true,
            config_path: dsh_web_cfg,
            kind: ConfigKind::DshCordisYaml,
        });
        if dsh_tui_cfg.is_file() {
            targets.push(AgentTarget {
                name: "DSH TUI",
                detected: true,
                config_path: dsh_tui_cfg,
                kind: ConfigKind::DshCordisYaml,
            });
        }
        if dsh_headless_cfg.is_file() {
            targets.push(AgentTarget {
                name: "DSH Headless",
                detected: true,
                config_path: dsh_headless_cfg,
                kind: ConfigKind::DshCordisYaml,
            });
        }
    } else if has_dsh_other_profiles {
        if dsh_tui_cfg.is_file() {
            targets.push(AgentTarget {
                name: "DSH TUI",
                detected: true,
                config_path: dsh_tui_cfg,
                kind: ConfigKind::DshCordisYaml,
            });
        }
        if dsh_headless_cfg.is_file() {
            targets.push(AgentTarget {
                name: "DSH Headless",
                detected: true,
                config_path: dsh_headless_cfg,
                kind: ConfigKind::DshCordisYaml,
            });
        }
    } else {
        targets.push(AgentTarget {
            name: "DSH",
            detected: false,
            config_path: dsh_web_cfg,
            kind: ConfigKind::DshCordisYaml,
        });
    }

    targets
}

const AGENT_RULE_CONTENT: &str = r#"# fastsh Usage (Windows)
- Route everyday short/fast local tasks (searches, file listing/counts, git, builds, quick tests, log/JSON inspection, and web docs) through `fastsh` MCP (`run`, `run_batch`, `session`) instead of PowerShell or Bash.
- Batch independent lookups in 1 call with `fastsh/run_batch` (`cwd` + `cmds: [...]`), or chain dependent steps via `jobs: [{id, cmd, after: ["prev"]}]` (`$OUT_prev` / `$FILE_prev`).
- Built-ins (0ms spawn, 64 MB cached): `rg --counts -F -e pat1 -e pat2`, `fd -e py . | xargs wc -l | grep -v ' total$' | sort -rn | head -n 5`, `awk`, `jq`, `cut`, `tr`, `outline`, `slice file:a-b`, `diff`.
- Web docs: `fetch <url>` then drill from 1h cache via `--query`, `--find`, `--section`, or `--lines A-B`.
- Background dev servers/REPLs: `session(action="start", wait_for="READY"|"port:3000")`, then `read`, `write`, `kill`.
- **Large-file I/O & long-running tasks (>30s)** — such as multi-GB hashing/dedup, large file copies/archives, large downloads, or long training/benchmarks: use the host's default built-in shell (with `# allow-shell` in the command or background mode `run_in_background: true`) instead of `fastsh`. Also include `# allow-shell` for interactive TTY or host-only shell env.
"#;

const AGY_ALWAYS_ON_RULE_CONTENT: &str = r#"---
trigger: always_on
description: "Route everyday short/fast local commands, searches, git, builds, and web fetches through fastsh MCP; use native shell for large-file/long (>30s) tasks."
---

# fastsh Usage (Windows)
- Route everyday short/fast local tasks (searches, file listing/counts, git, builds, quick tests, log/JSON inspection, and web docs) through `fastsh` MCP (`run`, `run_batch`, `session`) instead of PowerShell or Bash.
- Batch independent lookups in 1 call with `fastsh/run_batch` (`cwd` + `cmds: [...]`), or chain dependent steps via `jobs: [{id, cmd, after: ["prev"]}]` (`$OUT_prev` / `$FILE_prev`).
- Built-ins (0ms spawn, 64 MB cached): `rg --counts -F -e pat1 -e pat2`, `fd -e py . | xargs wc -l | grep -v ' total$' | sort -rn | head -n 5`, `awk`, `jq`, `cut`, `tr`, `outline`, `slice file:a-b`, `diff`.
- Web docs: `fetch <url>` then drill from 1h cache via `--query`, `--find`, `--section`, or `--lines A-B`.
- Background dev servers/REPLs: `session(action="start", wait_for="READY"|"port:3000")`, then `read`, `write`, `kill`.
- **Large-file I/O & long-running tasks (>30s)** — such as multi-GB hashing/dedup, large file copies/archives, large downloads, or long training/benchmarks: use the default built-in `run_command` (with `# allow-shell` in the command or `IsDaemon: true`) instead of `fastsh`. Also include `# allow-shell` for interactive TTY or host-only shell env.
"#;

const RULE_BLOCK_START: &str = "<!-- fastsh:start -->";
const RULE_BLOCK_END: &str = "<!-- fastsh:end -->";
const DSH_MCP_START: &str = "# fastsh:start";
const DSH_MCP_END: &str = "# fastsh:end";
const DSH_HOOK_START: &str = "# fastsh-hook:start";
const DSH_HOOK_END: &str = "# fastsh-hook:end";

const DSH_RULE_CONTENT: &str = r#"# fastsh Usage (Windows)
- Route everyday short/fast local tasks (searches, file listing/counts, git, builds, quick tests, log/JSON inspection, and web docs) through `fastsh` MCP (`mcp__fastsh__run`, `mcp__fastsh__run_batch`, `mcp__fastsh__session`) instead of built-in `bash` or `pwsh`.
- Batch independent lookups in 1 call with `mcp__fastsh__run_batch` (`cwd` + `cmds: [...]`), or chain dependent steps via `jobs: [{id, cmd, after: ["prev"]}]` (`$OUT_prev` / `$FILE_prev`).
- Built-ins (0ms spawn, 64 MB cached): `rg --counts -F -e pat1 -e pat2`, `fd -e py . | xargs wc -l | grep -v ' total$' | sort -rn | head -n 5`, `awk`, `jq`, `cut`, `tr`, `outline`, `slice file:a-b`, `diff`.
- Web docs: `fetch <url>` then drill from 1h cache via `--query`, `--find`, `--section`, or `--lines A-B`.
- Background dev servers/REPLs: `mcp__fastsh__session(action="start", wait_for="READY"|"port:3000")`, then `read`, `write`, `kill`.
- **Large-file I/O & long-running tasks (>30s)** — such as multi-GB hashing/dedup, large file copies/archives, large downloads, or long training/benchmarks: use DSH's default built-in `pwsh`/`bash` (with `# allow-shell` in the command or `run_in_background: true`) instead of `fastsh`, so native job management handles it without MCP timeouts or polling. Also include `# allow-shell` for interactive TTY or host-only shell env.
"#;

const DSH_GUARD_JS: &str = r#"// Managed by fastsh (`fastsh install --with-rules`). Remove with `fastsh uninstall`.
export const name = 'fastsh-guard';
export const inject = ['tools'];

export function apply(ctx) {
  ctx.tools.guard((exec) => {
    if (process.env.FASTSH_DISABLE_HOOK) return undefined;
    const toolName = exec?.name;
    if (toolName !== 'bash' && toolName !== 'pwsh') return undefined;
    if (!ctx.tools.get('mcp__fastsh__run', exec?.agent)) return undefined;
    const args = exec?.arguments && typeof exec.arguments === 'object' ? exec.arguments : {};
    if (args.run_in_background) return undefined;
    const cmd = String(args.command ?? args.cmd ?? '').trim();
    if (!cmd) return undefined;
    const low = cmd.toLowerCase();
    if (
      low.includes('# allow-shell') ||
      low.includes('fastsh_allow_shell') ||
      low.includes('fastsh.exe') ||
      low.includes('fastsh-windows') ||
      low.includes('fastsh install') ||
      low.includes('fastsh uninstall')
    ) {
      return undefined;
    }
    return 'Blocked by fastsh guard: use fastsh MCP (`mcp__fastsh__run`, `mcp__fastsh__run_batch`, or `mcp__fastsh__session`) for short/fast tasks instead of built-in `bash`/`pwsh`. Include `# allow-shell` (or set `run_in_background: true`) for large-file/long-running (>30s) tasks, interactive TTY, or host-only shell env.';
  });
}
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookHost {
    Antigravity,
    ClaudeCode,
    Zcode,
}

impl HookHost {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "antigravity" | "agy" => Ok(Self::Antigravity),
            "claude-code" | "claude" => Ok(Self::ClaudeCode),
            "zcode" | "zcode-cli" => Ok(Self::Zcode),
            other => Err(format!(
                "unsupported hook host '{other}' (expected antigravity, claude-code, or zcode)"
            )),
        }
    }
}

fn allow_json(host: HookHost) -> String {
    match host {
        HookHost::Antigravity => r#"{"decision":"ask"}"#.to_string(),
        HookHost::ClaudeCode | HookHost::Zcode => "{}".to_string(),
    }
}

fn deny_json(host: HookHost) -> String {
    match host {
        HookHost::Antigravity => serde_json::to_string(&json!({
            "decision": "deny",
            "reason": "Blocked by fastsh hook: use fastsh MCP (run, run_batch, or session) for short/fast tasks instead of built-in run_command. Include `# allow-shell` (or `IsDaemon: true`) for large-file/long-running (>30s) tasks, interactive TTY, or host-only shell env."
        }))
        .unwrap_or_else(|_| r#"{"decision":"deny","reason":"Use fastsh MCP instead of run_command."}"#.to_string()),
        HookHost::ClaudeCode | HookHost::Zcode => serde_json::to_string(&json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": "Blocked by fastsh hook: use fastsh MCP (run, run_batch, or session) for short/fast tasks instead of built-in Bash. Include `# allow-shell` (or `run_in_background: true`) for large-file/long-running (>30s) tasks, interactive TTY, or host-only shell env."
            }
        }))
        .unwrap_or_else(|_| "{}".to_string()),
    }
}

fn should_allow_native_shell(cmd: &str, is_daemon: bool) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() || is_daemon {
        return true;
    }
    let low = trimmed.to_ascii_lowercase();
    low.contains("# allow-shell")
        || low.contains("fastsh_allow_shell")
        || low.contains("antigravity_")
        || low.contains("fastsh.exe")
        || low.contains("fastsh-windows")
        || low.contains("fastsh install")
        || low.contains("fastsh uninstall")
}

pub fn evaluate_pre_tool_use_hook(host: HookHost, stdin_json: &str) -> String {
    if std::env::var_os("FASTSH_DISABLE_HOOK").is_some() {
        return allow_json(host);
    }
    let trimmed = stdin_json.trim();
    if trimmed.is_empty() {
        return allow_json(host);
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return allow_json(host);
    };

    let (tool_name, cmd, is_daemon) = match host {
        HookHost::Antigravity => {
            let name = val
                .get("toolCall")
                .and_then(|t| t.get("name"))
                .and_then(|v| v.as_str());
            if let Some(n) = name {
                if n != "run_command" {
                    return allow_json(host);
                }
            }
            let args = val.get("toolCall").and_then(|t| t.get("args"));
            let cmd = args
                .and_then(|a| a.get("CommandLine").or_else(|| a.get("command")))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let daemon = args
                .and_then(|a| a.get("IsDaemon"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (name, cmd, daemon)
        }
        HookHost::ClaudeCode => {
            let name = val.get("tool_name").and_then(|v| v.as_str());
            if let Some(n) = name {
                if n != "Bash" {
                    return allow_json(host);
                }
            }
            let args = val.get("tool_input");
            let cmd = args
                .and_then(|a| a.get("command"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let daemon = args
                .and_then(|a| a.get("run_in_background"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (name, cmd, daemon)
        }
        HookHost::Zcode => {
            let name = val
                .get("tool_name")
                .or_else(|| val.get("toolName"))
                .and_then(|v| v.as_str());
            if let Some(n) = name {
                if n != "Bash" {
                    return allow_json(host);
                }
            }
            let args = val.get("tool_input").or_else(|| val.get("toolInput"));
            let cmd = args
                .and_then(|a| a.get("command"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let daemon = args
                .and_then(|a| {
                    a.get("run_in_background")
                        .or_else(|| a.get("runInBackground"))
                })
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (name, cmd, daemon)
        }
    };

    if tool_name.is_none() && cmd.is_empty() {
        return allow_json(host);
    }
    if should_allow_native_shell(cmd, is_daemon) {
        return allow_json(host);
    }
    deny_json(host)
}

pub fn run_hook(host_raw: &str) -> Result<String, String> {
    let host = HookHost::parse(host_raw)?;
    let mut input = String::new();
    let _ = std::io::stdin().read_to_string(&mut input);
    Ok(evaluate_pre_tool_use_hook(host, &input))
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AgentStatus {
    pub id: &'static str,
    pub name: &'static str,
    pub detected: bool,
    pub configured: bool,
}

fn canonical_agent_meta(target_name: &str) -> (&'static str, &'static str) {
    match target_name {
        "Antigravity" | "Antigravity IDE" => ("antigravity", "Antigravity"),
        "Claude Code" => ("claude-code", "Claude Code"),
        "Claude Desktop" => ("claude-desktop", "Claude Desktop"),
        "Cursor" => ("cursor", "Cursor"),
        "Windsurf" => ("windsurf", "Windsurf"),
        "Codex CLI" => ("codex", "Codex CLI"),
        "ZCode" => ("zcode", "ZCode"),
        "DSH" | "DSH TUI" | "DSH Headless" => ("dsh", "DSH"),
        _ => ("other", "Other"),
    }
}

fn is_target_configured(t: &AgentTarget) -> bool {
    if !t.config_path.is_file() {
        return false;
    }
    let Ok(raw) = fs::read_to_string(&t.config_path) else {
        return false;
    };
    match t.kind {
        ConfigKind::JsonMcpServers => serde_json::from_str::<Value>(strip_bom(&raw))
            .ok()
            .and_then(|v| v.get("mcpServers").and_then(|m| m.get("fastsh")).cloned())
            .is_some(),
        ConfigKind::CodexToml => has_codex_fastsh_section(&raw),
        ConfigKind::ZcodeJson => zcode_json_has_fastsh(&raw),
        ConfigKind::DshCordisYaml => dsh_cordis_has_fastsh(&raw),
    }
}

/// Inspects detected AI hosts and whether `fastsh` is configured in their MCP config (zero PII paths).
pub fn inspect_agent_status() -> Vec<AgentStatus> {
    let Ok(homes) = HomePaths::from_env() else {
        return Vec::new();
    };
    let mut out: Vec<AgentStatus> = Vec::new();
    for t in detect_targets(&homes) {
        let (id, canon_name) = canonical_agent_meta(t.name);
        let configured = is_target_configured(&t);
        if let Some(existing) = out.iter_mut().find(|a| a.id == id) {
            existing.detected |= t.detected;
            existing.configured |= configured;
        } else {
            out.push(AgentStatus {
                id,
                name: canon_name,
                detected: t.detected,
                configured,
            });
        }
    }
    out
}

#[allow(dead_code)]
pub fn run_install(dry_run: bool, root: Option<&str>) -> Result<String, String> {
    run_install_opts(dry_run, root, false, false)
}

pub fn run_install_opts(
    dry_run: bool,
    root: Option<&str>,
    with_rules: bool,
    no_hooks: bool,
) -> Result<String, String> {
    let homes = HomePaths::from_env()?;
    let current_exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let resolved_root = match root {
        Some(r) => Some(
            crate::shell::resolve_root_dir(r)
                .map_err(|e| format!("invalid --root '{r}': {e}"))?
                .to_string_lossy()
                .into_owned(),
        ),
        None => None,
    };
    run_install_with_opts(
        &homes,
        &current_exe,
        dry_run,
        resolved_root.as_deref(),
        with_rules,
        no_hooks,
    )
}

pub fn run_uninstall(dry_run: bool) -> Result<String, String> {
    let homes = HomePaths::from_env()?;
    run_uninstall_with_paths(&homes, dry_run)
}

#[allow(dead_code)]
pub fn run_install_with_paths(
    homes: &HomePaths,
    source_exe: &Path,
    dry_run: bool,
    root: Option<&str>,
) -> Result<String, String> {
    run_install_with_opts(homes, source_exe, dry_run, root, false, false)
}

pub fn run_install_with_opts(
    homes: &HomePaths,
    source_exe: &Path,
    dry_run: bool,
    root: Option<&str>,
    with_rules: bool,
    no_hooks: bool,
) -> Result<String, String> {
    let start = Instant::now();
    let target_exe = homes.local_appdata.join("fastsh").join("fastsh.exe");

    let same_exe = match (
        crate::shell::canonicalize_clean(source_exe),
        crate::shell::canonicalize_clean(&target_exe),
    ) {
        (Ok(a), Ok(b)) => a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy()),
        _ => false,
    };

    let mut out = String::new();
    if dry_run {
        out.push_str("fastsh install (dry-run — no files modified)\n");
    } else {
        out.push_str("fastsh install\n");
    }
    out.push_str("==============\n");

    if same_exe {
        out.push_str(&format!("Binary: {} (already installed here)\n", target_exe.display()));
    } else if dry_run {
        out.push_str(&format!(
            "Binary: would copy {} -> {}\n",
            source_exe.display(),
            target_exe.display()
        ));
    } else {
        install_binary(source_exe, &target_exe)?;
        out.push_str(&format!("Binary: installed -> {}\n", target_exe.display()));
    }

    let shortcut_path = start_menu_shortcut_path(homes);
    if dry_run {
        out.push_str(&format!(
            "Start Menu: would create {}\n\n",
            shortcut_path.display()
        ));
    } else {
        match create_start_menu_shortcut(&shortcut_path, &target_exe) {
            Ok(()) => out.push_str(&format!(
                "Start Menu: created -> {} (searchable in Windows Start)\n\n",
                shortcut_path.display()
            )),
            Err(e) => out.push_str(&format!(
                "Start Menu: warning ({}): {e}\n\n",
                shortcut_path.display()
            )),
        }
    }

    let mut args = vec!["mcp".to_string()];
    if let Some(r) = root {
        args.push("--root".to_string());
        args.push(r.to_string());
    }

    let targets = detect_targets(homes);
    let mut updated_count = 0usize;
    out.push_str("Agents:\n");

    for t in &targets {
        if !t.detected {
            out.push_str(&format!("  - {:<15} not detected ({})\n", t.name, t.config_path.display()));
            continue;
        }
        updated_count += 1;
        if dry_run {
            out.push_str(&format!(
                "  ✔ {:<15} would update {}\n",
                t.name,
                t.config_path.display()
            ));
            continue;
        }

        let res = match t.kind {
            ConfigKind::JsonMcpServers => upsert_json_config(&t.config_path, &target_exe, &args),
            ConfigKind::CodexToml => upsert_codex_toml_config(&t.config_path, &target_exe, &args),
            ConfigKind::ZcodeJson => upsert_zcode_json_config(&t.config_path, &target_exe, &args),
            ConfigKind::DshCordisYaml => upsert_dsh_cordis_yaml(&t.config_path, &target_exe, &args),
        };
        match res {
            Ok(backed_up) => {
                let bak_note = if backed_up { " (backup saved)" } else { "" };
                out.push_str(&format!(
                    "  ✔ {:<15} updated {}{}\n",
                    t.name,
                    t.config_path.display(),
                    bak_note
                ));
            }
            Err(e) => {
                out.push_str(&format!(
                    "  ✗ {:<15} failed {}: {}\n",
                    t.name,
                    t.config_path.display(),
                    e
                ));
            }
        }
    }

    if updated_count > 0 {
        out.push_str("\nRestart your AI agent (or reload MCP servers) to activate `fastsh`.\n");
    } else {
        out.push_str("\nNo supported AI agent config directories detected.\n");
    }
    if with_rules {
        let claude_detected = homes.user_profile.join(".claude.json").is_file()
            || homes.user_profile.join(".claude").is_dir();
        let gemini_dir = homes.user_profile.join(".gemini");
        let gemini_detected = gemini_dir.is_dir();
        let agy_ide_dir = gemini_dir.join("antigravity");
        let zcode_dir = homes.user_profile.join(".zcode");
        let zcode_cfg = zcode_dir.join("cli").join("config.json");
        let zcode_detected = zcode_cfg.is_file() || zcode_dir.is_dir();
        let dsh_dir = homes.user_profile.join(".dsh");
        let dsh_targets: Vec<&AgentTarget> = targets
            .iter()
            .filter(|t| t.detected && t.kind == ConfigKind::DshCordisYaml)
            .collect();
        let dsh_detected = !dsh_targets.is_empty() || dsh_dir.is_dir();

        out.push_str("\nAgent Rules:\n");
        let claude_rules_dir = homes.user_profile.join(".claude").join("rules");
        let claude_rule = claude_rules_dir.join("fastsh.md");
        if claude_detected {
            if dry_run {
                out.push_str(&format!("  ✔ would write {}\n", claude_rule.display()));
            } else {
                match atomic_write_text(&claude_rule, AGENT_RULE_CONTENT) {
                    Ok(()) => out.push_str(&format!("  ✔ wrote {}\n", claude_rule.display())),
                    Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", claude_rule.display())),
                }
            }
        }
        let gemini_rules_dir = gemini_dir.join("config").join("rules");
        let gemini_rule = gemini_rules_dir.join("fastsh.md");
        if gemini_detected {
            if dry_run {
                out.push_str(&format!("  ✔ would write {}\n", gemini_rule.display()));
            } else {
                match atomic_write_text(&gemini_rule, AGY_ALWAYS_ON_RULE_CONTENT) {
                    Ok(()) => out.push_str(&format!("  ✔ wrote {}\n", gemini_rule.display())),
                    Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", gemini_rule.display())),
                }
            }
        }
        let agy_legacy_rules_dir = agy_ide_dir.join("global_workflows");
        let agy_legacy_rule = agy_legacy_rules_dir.join("fastsh.md");
        if agy_ide_dir.is_dir() {
            if dry_run {
                out.push_str(&format!("  ✔ would write {}\n", agy_legacy_rule.display()));
            } else {
                match atomic_write_text(&agy_legacy_rule, AGENT_RULE_CONTENT) {
                    Ok(()) => out.push_str(&format!("  ✔ wrote {}\n", agy_legacy_rule.display())),
                    Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", agy_legacy_rule.display())),
                }
            }
        }
        let zcode_rule = zcode_dir.join("AGENTS.md");
        if zcode_detected {
            if dry_run {
                out.push_str(&format!("  ✔ would update {}\n", zcode_rule.display()));
            } else {
                match upsert_marked_rule_file(&zcode_rule, AGENT_RULE_CONTENT) {
                    Ok(bak) => {
                        let note = if bak { " (backup saved)" } else { "" };
                        out.push_str(&format!("  ✔ updated {}{}\n", zcode_rule.display(), note));
                    }
                    Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", zcode_rule.display())),
                }
            }
        }
        let dsh_rule = dsh_dir.join("AGENTS.md");
        if dsh_detected {
            if dry_run {
                out.push_str(&format!("  ✔ would update {}\n", dsh_rule.display()));
            } else {
                match upsert_marked_rule_file(&dsh_rule, DSH_RULE_CONTENT) {
                    Ok(bak) => {
                        let note = if bak { " (backup saved)" } else { "" };
                        out.push_str(&format!("  ✔ updated {}{}\n", dsh_rule.display(), note));
                    }
                    Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", dsh_rule.display())),
                }
            }
        }

        if !no_hooks && (gemini_detected || claude_detected || zcode_detected || !dsh_targets.is_empty()) {
            out.push_str("\nEnforcement Hooks:\n");
            let agy_hooks = gemini_dir.join("config").join("hooks.json");
            if gemini_detected {
                if dry_run {
                    out.push_str(&format!("  ✔ would update {}\n", agy_hooks.display()));
                } else {
                    match upsert_antigravity_hook(&agy_hooks, &target_exe) {
                        Ok(bak) => {
                            let note = if bak { " (backup saved)" } else { "" };
                            out.push_str(&format!("  ✔ updated {}{}\n", agy_hooks.display(), note));
                        }
                        Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", agy_hooks.display())),
                    }
                }
            }
            let claude_settings = homes.user_profile.join(".claude").join("settings.json");
            if claude_detected {
                if dry_run {
                    out.push_str(&format!("  ✔ would update {}\n", claude_settings.display()));
                } else {
                    match upsert_claude_code_hook(&claude_settings, &target_exe) {
                        Ok(bak) => {
                            let note = if bak { " (backup saved)" } else { "" };
                            out.push_str(&format!(
                                "  ✔ updated {}{}\n",
                                claude_settings.display(),
                                note
                            ));
                        }
                        Err(e) => {
                            out.push_str(&format!("  ✗ failed {}: {e}\n", claude_settings.display()))
                        }
                    }
                }
            }
            if zcode_detected {
                if dry_run {
                    out.push_str(&format!("  ✔ would update {}\n", zcode_cfg.display()));
                } else {
                    match upsert_zcode_hook(&zcode_cfg, &target_exe) {
                        Ok(bak) => {
                            let note = if bak { " (backup saved)" } else { "" };
                            out.push_str(&format!("  ✔ updated {}{}\n", zcode_cfg.display(), note));
                        }
                        Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", zcode_cfg.display())),
                    }
                }
            }
            for t in &dsh_targets {
                let guard_file = dsh_guard_path(&t.config_path);
                if dry_run {
                    out.push_str(&format!(
                        "  ✔ would write {} and update {}\n",
                        guard_file.display(),
                        t.config_path.display()
                    ));
                } else {
                    match upsert_dsh_guard(&t.config_path) {
                        Ok(bak) => {
                            let note = if bak { " (backup saved)" } else { "" };
                            out.push_str(&format!(
                                "  ✔ wrote {} and updated {}{}\n",
                                guard_file.display(),
                                t.config_path.display(),
                                note
                            ));
                        }
                        Err(e) => out.push_str(&format!(
                            "  ✗ failed {}: {e}\n",
                            t.config_path.display()
                        )),
                    }
                }
            }
        }
    }
    let ms = start.elapsed().as_millis();
    out.push_str(&format!("[{ms}ms · install]"));
    Ok(out)
}

pub fn run_uninstall_with_paths(homes: &HomePaths, dry_run: bool) -> Result<String, String> {
    let start = Instant::now();
    let mut out = String::new();
    if dry_run {
        out.push_str("fastsh uninstall (dry-run — no files modified)\n");
    } else {
        out.push_str("fastsh uninstall\n");
    }
    out.push_str("================\n\nAgents:\n");

    let targets = detect_targets(homes);
    for t in &targets {
        if !t.config_path.is_file() {
            out.push_str(&format!("  - {:<15} not found ({})\n", t.name, t.config_path.display()));
            continue;
        }
        if dry_run {
            let has_entry = match t.kind {
                ConfigKind::JsonMcpServers => fs::read_to_string(&t.config_path)
                    .ok()
                    .and_then(|s| serde_json::from_str::<Value>(strip_bom(&s)).ok())
                    .and_then(|v| v.get("mcpServers").and_then(|m| m.get("fastsh")).cloned())
                    .is_some(),
                ConfigKind::CodexToml => fs::read_to_string(&t.config_path)
                    .map(|s| has_codex_fastsh_section(&s))
                    .unwrap_or(false),
                ConfigKind::ZcodeJson => fs::read_to_string(&t.config_path)
                    .map(|s| zcode_json_has_fastsh(&s))
                    .unwrap_or(false),
                ConfigKind::DshCordisYaml => fs::read_to_string(&t.config_path)
                    .map(|s| dsh_cordis_has_fastsh(&s))
                    .unwrap_or(false),
            };
            if has_entry {
                out.push_str(&format!(
                    "  ✔ {:<15} would remove fastsh from {}\n",
                    t.name,
                    t.config_path.display()
                ));
            } else {
                out.push_str(&format!(
                    "  - {:<15} fastsh not present ({})\n",
                    t.name,
                    t.config_path.display()
                ));
            }
            continue;
        }

        let res = match t.kind {
            ConfigKind::JsonMcpServers => remove_json_config(&t.config_path),
            ConfigKind::CodexToml => remove_codex_toml_config(&t.config_path),
            ConfigKind::ZcodeJson => remove_zcode_json_config(&t.config_path),
            ConfigKind::DshCordisYaml => remove_dsh_cordis_yaml(&t.config_path),
        };
        match res {
            Ok(true) => out.push_str(&format!(
                "  ✔ {:<15} removed fastsh from {}\n",
                t.name,
                t.config_path.display()
            )),
            Ok(false) => out.push_str(&format!(
                "  - {:<15} fastsh not present ({})\n",
                t.name,
                t.config_path.display()
            )),
            Err(e) => out.push_str(&format!(
                "  ✗ {:<15} failed {}: {}\n",
                t.name,
                t.config_path.display(),
                e
            )),
        }
    }

    let rule_files = [
        homes.user_profile.join(".claude").join("rules").join("fastsh.md"),
        homes
            .user_profile
            .join(".gemini")
            .join("config")
            .join("rules")
            .join("fastsh.md"),
        homes
            .user_profile
            .join(".gemini")
            .join("antigravity")
            .join("global_workflows")
            .join("fastsh.md"),
    ];
    let existing_rules: Vec<&PathBuf> = rule_files.iter().filter(|p| p.is_file()).collect();
    let marked_rule_files = [
        homes.user_profile.join(".zcode").join("AGENTS.md"),
        homes.user_profile.join(".dsh").join("AGENTS.md"),
    ];
    let existing_marked_rules: Vec<&PathBuf> = marked_rule_files
        .iter()
        .filter(|p| marked_rule_has_fastsh(p))
        .collect();
    if !existing_rules.is_empty() || !existing_marked_rules.is_empty() {
        out.push_str("\nAgent Rules:\n");
        for rule in existing_rules {
            if dry_run {
                out.push_str(&format!("  ✔ would remove {}\n", rule.display()));
            } else {
                match fs::remove_file(rule) {
                    Ok(()) => out.push_str(&format!("  ✔ removed {}\n", rule.display())),
                    Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", rule.display())),
                }
            }
        }
        for rule in existing_marked_rules {
            if dry_run {
                out.push_str(&format!("  ✔ would remove fastsh rules from {}\n", rule.display()));
            } else {
                match remove_marked_rule_file(rule) {
                    Ok(true) => out.push_str(&format!(
                        "  ✔ removed fastsh rules from {}\n",
                        rule.display()
                    )),
                    Ok(false) => {}
                    Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", rule.display())),
                }
            }
        }
    }

    let agy_hooks = homes.user_profile.join(".gemini").join("config").join("hooks.json");
    let claude_settings = homes.user_profile.join(".claude").join("settings.json");
    let zcode_cfg = homes.user_profile.join(".zcode").join("cli").join("config.json");
    let dsh_hook_targets: Vec<&AgentTarget> = targets
        .iter()
        .filter(|t| {
            t.kind == ConfigKind::DshCordisYaml
                && (dsh_cordis_has_fastsh_hook_file(&t.config_path)
                    || dsh_guard_path(&t.config_path).is_file())
        })
        .collect();
    let has_agy_hook = antigravity_hooks_has_fastsh(&agy_hooks);
    let has_claude_hook = claude_settings_has_fastsh(&claude_settings);
    let has_zcode_hook = zcode_config_has_fastsh_hook(&zcode_cfg);
    if has_agy_hook || has_claude_hook || has_zcode_hook || !dsh_hook_targets.is_empty() {
        out.push_str("\nEnforcement Hooks:\n");
        if has_agy_hook {
            if dry_run {
                out.push_str(&format!("  ✔ would remove fastsh hook from {}\n", agy_hooks.display()));
            } else {
                match remove_antigravity_hook(&agy_hooks) {
                    Ok(true) => out.push_str(&format!("  ✔ removed fastsh hook from {}\n", agy_hooks.display())),
                    Ok(false) => {}
                    Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", agy_hooks.display())),
                }
            }
        }
        if has_claude_hook {
            if dry_run {
                out.push_str(&format!("  ✔ would remove fastsh hook from {}\n", claude_settings.display()));
            } else {
                match remove_claude_code_hook(&claude_settings) {
                    Ok(true) => out.push_str(&format!(
                        "  ✔ removed fastsh hook from {}\n",
                        claude_settings.display()
                    )),
                    Ok(false) => {}
                    Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", claude_settings.display())),
                }
            }
        }
        if has_zcode_hook {
            if dry_run {
                out.push_str(&format!("  ✔ would remove fastsh hook from {}\n", zcode_cfg.display()));
            } else {
                match remove_zcode_hook(&zcode_cfg) {
                    Ok(true) => out.push_str(&format!(
                        "  ✔ removed fastsh hook from {}\n",
                        zcode_cfg.display()
                    )),
                    Ok(false) => {}
                    Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", zcode_cfg.display())),
                }
            }
        }
        for t in dsh_hook_targets {
            let guard_file = dsh_guard_path(&t.config_path);
            if dry_run {
                out.push_str(&format!(
                    "  ✔ would remove fastsh guard from {} and {}\n",
                    t.config_path.display(),
                    guard_file.display()
                ));
            } else {
                match remove_dsh_guard(&t.config_path) {
                    Ok(true) => out.push_str(&format!(
                        "  ✔ removed fastsh guard from {} and {}\n",
                        t.config_path.display(),
                        guard_file.display()
                    )),
                    Ok(false) => {}
                    Err(e) => out.push_str(&format!(
                        "  ✗ failed {}: {e}\n",
                        t.config_path.display()
                    )),
                }
            }
        }
    }

    let shortcut_path = start_menu_shortcut_path(homes);
    if shortcut_path.is_file() {
        out.push_str("\nStart Menu:\n");
        if dry_run {
            out.push_str(&format!("  ✔ would remove {}\n", shortcut_path.display()));
        } else {
            match remove_start_menu_shortcut(&shortcut_path) {
                Ok(true) => out.push_str(&format!("  ✔ removed {}\n", shortcut_path.display())),
                Ok(false) => {}
                Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", shortcut_path.display())),
            }
        }
    }

    let ms = start.elapsed().as_millis();
    out.push_str(&format!("\n[{ms}ms · uninstall]"));
    Ok(out)
}

fn install_binary(source_exe: &Path, target_exe: &Path) -> Result<(), String> {
    if let Some(parent) = target_exe.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let pid = std::process::id();
    let tmp_exe = target_exe.with_extension(format!("exe.tmp.{pid}"));
    let old_exe = target_exe.with_extension(format!("exe.old.{pid}"));
    let _ = fs::remove_file(&tmp_exe);
    let _ = fs::remove_file(&old_exe);

    fs::copy(source_exe, &tmp_exe)
        .map_err(|e| format!("failed to copy to {}: {e}", tmp_exe.display()))?;

    let moved_old = if target_exe.exists() {
        if let Err(e) = fs::rename(target_exe, &old_exe) {
            let _ = fs::remove_file(&tmp_exe);
            return Err(format!("failed to rotate existing binary {}: {e}", target_exe.display()));
        }
        true
    } else {
        false
    };

    if let Err(e) = fs::rename(&tmp_exe, target_exe) {
        if moved_old {
            let _ = fs::rename(&old_exe, target_exe);
        }
        let _ = fs::remove_file(&tmp_exe);
        return Err(format!("failed to install {}: {e}", target_exe.display()));
    }

    if moved_old {
        let _ = fs::remove_file(&old_exe);
    }
    Ok(())
}

fn start_menu_shortcut_path(homes: &HomePaths) -> PathBuf {
    homes
        .appdata
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("fastsh.lnk")
}

#[cfg(windows)]
fn to_wide_z(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn create_start_menu_shortcut(shortcut_path: &Path, target_exe: &Path) -> Result<(), String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> i32;
        fn CoUninitialize();
        fn CoCreateInstance(
            rclsid: *const Guid,
            p_unk_outer: *mut c_void,
            dw_cls_context: u32,
            riid: *const Guid,
            ppv: *mut *mut c_void,
        ) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn SHChangeNotify(
            w_event_id: i32,
            u_flags: u32,
            dw_item1: *const c_void,
            dw_item2: *const c_void,
        );
    }

    const CLSID_SHELL_LINK: Guid = Guid {
        data1: 0x0002_1401,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };
    const IID_ISHELL_LINK_W: Guid = Guid {
        data1: 0x0002_14F9,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };
    const IID_IPERSIST_FILE: Guid = Guid {
        data1: 0x0000_010b,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };

    struct ComInitGuard(bool);
    impl Drop for ComInitGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }

    struct ComPtr(*mut c_void);
    impl Drop for ComPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let vtbl = *(self.0 as *const *const *const c_void);
                    let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                        std::mem::transmute(*vtbl.add(2));
                    release(self.0);
                }
            }
        }
    }

    fn check_hr(step: &str, hr: i32) -> Result<(), String> {
        if hr < 0 {
            Err(format!("{step} failed (HRESULT 0x{:08X})", hr as u32))
        } else {
            Ok(())
        }
    }

    fn path_wide_z(p: &Path) -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    if let Some(parent) = shortcut_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }

    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;
    const CLSCTX_INPROC_SERVER: u32 = 0x1;
    const SW_SHOWMINNOACTIVE: i32 = 7;

    let co_hr = unsafe { CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED) };
    let need_uninit = if co_hr == 0 || co_hr == 1 {
        true
    } else if co_hr == RPC_E_CHANGED_MODE {
        false
    } else {
        return Err(format!("CoInitializeEx failed (HRESULT 0x{:08X})", co_hr as u32));
    };
    let _com_guard = ComInitGuard(need_uninit);

    let mut raw_link: *mut c_void = null_mut();
    check_hr(
        "CoCreateInstance(ShellLink)",
        unsafe {
            CoCreateInstance(
                &CLSID_SHELL_LINK,
                null_mut(),
                CLSCTX_INPROC_SERVER,
                &IID_ISHELL_LINK_W,
                &mut raw_link,
            )
        },
    )?;
    let shell_link = ComPtr(raw_link);
    let sl_vtbl = unsafe { *(shell_link.0 as *const *const *const c_void) };

    let set_str_slot = |slot: usize, label: &str, w: &[u16]| -> Result<(), String> {
        let f: unsafe extern "system" fn(*mut c_void, *const u16) -> i32 =
            unsafe { std::mem::transmute(*sl_vtbl.add(slot)) };
        check_hr(label, unsafe { f(shell_link.0, w.as_ptr()) })
    };

    let target_w = path_wide_z(target_exe);
    set_str_slot(20, "IShellLinkW::SetPath", &target_w)?;

    if let Some(work_dir) = target_exe.parent() {
        let dir_w = path_wide_z(work_dir);
        set_str_slot(9, "IShellLinkW::SetWorkingDirectory", &dir_w)?;
    }

    let empty_w = to_wide_z("");
    set_str_slot(11, "IShellLinkW::SetArguments", &empty_w)?;

    let desc_w = to_wide_z("fastsh — Local AI agent savings dashboard");
    set_str_slot(7, "IShellLinkW::SetDescription", &desc_w)?;

    let set_icon: unsafe extern "system" fn(*mut c_void, *const u16, i32) -> i32 =
        unsafe { std::mem::transmute(*sl_vtbl.add(17)) };
    check_hr("IShellLinkW::SetIconLocation", unsafe {
        set_icon(shell_link.0, target_w.as_ptr(), 0)
    })?;

    let set_show: unsafe extern "system" fn(*mut c_void, i32) -> i32 =
        unsafe { std::mem::transmute(*sl_vtbl.add(15)) };
    check_hr("IShellLinkW::SetShowCmd", unsafe {
        set_show(shell_link.0, SW_SHOWMINNOACTIVE)
    })?;

    let query_iface: unsafe extern "system" fn(
        *mut c_void,
        *const Guid,
        *mut *mut c_void,
    ) -> i32 = unsafe { std::mem::transmute(*sl_vtbl) };
    let mut raw_pf: *mut c_void = null_mut();
    check_hr("QueryInterface(IPersistFile)", unsafe {
        query_iface(shell_link.0, &IID_IPERSIST_FILE, &mut raw_pf)
    })?;
    let persist_file = ComPtr(raw_pf);
    let pf_vtbl = unsafe { *(persist_file.0 as *const *const *const c_void) };

    let save_fn: unsafe extern "system" fn(*mut c_void, *const u16, i32) -> i32 =
        unsafe { std::mem::transmute(*pf_vtbl.add(6)) };
    let lnk_w = path_wide_z(shortcut_path);
    check_hr("IPersistFile::Save", unsafe {
        save_fn(persist_file.0, lnk_w.as_ptr(), 1)
    })?;

    if let Some(parent) = shortcut_path.parent() {
        const SHCNE_UPDATEDIR: i32 = 0x0000_1000;
        const SHCNF_PATHW: u32 = 0x0005;
        let parent_w = path_wide_z(parent);
        unsafe {
            SHChangeNotify(
                SHCNE_UPDATEDIR,
                SHCNF_PATHW,
                parent_w.as_ptr() as *const c_void,
                null(),
            );
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn create_start_menu_shortcut(_shortcut_path: &Path, _target_exe: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
fn remove_start_menu_shortcut(shortcut_path: &Path) -> Result<bool, String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null;

    #[link(name = "shell32")]
    extern "system" {
        fn SHChangeNotify(
            w_event_id: i32,
            u_flags: u32,
            dw_item1: *const c_void,
            dw_item2: *const c_void,
        );
    }

    if !shortcut_path.is_file() {
        return Ok(false);
    }
    fs::remove_file(shortcut_path)
        .map_err(|e| format!("failed to remove {}: {e}", shortcut_path.display()))?;
    if let Some(parent) = shortcut_path.parent() {
        const SHCNE_UPDATEDIR: i32 = 0x0000_1000;
        const SHCNF_PATHW: u32 = 0x0005;
        let parent_w: Vec<u16> = parent
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            SHChangeNotify(
                SHCNE_UPDATEDIR,
                SHCNF_PATHW,
                parent_w.as_ptr() as *const c_void,
                null(),
            );
        }
    }
    Ok(true)
}

#[cfg(not(windows))]
fn remove_start_menu_shortcut(_shortcut_path: &Path) -> Result<bool, String> {
    Ok(false)
}

fn ensure_backup(path: &Path) -> Result<bool, String> {
    if !path.is_file() {
        return Ok(false);
    }
    let mut bak = path.as_os_str().to_os_string();
    bak.push(".fastsh.bak");
    let bak_path = PathBuf::from(bak);
    if bak_path.exists() {
        return Ok(false);
    }
    fs::copy(path, &bak_path)
        .map_err(|e| format!("backup failed ({}): {e}", bak_path.display()))?;
    Ok(true)
}

fn upsert_json_config(path: &Path, command: &Path, args: &[String]) -> Result<bool, String> {
    let mut root_val = if path.is_file() {
        let raw = fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?;
        let trimmed = strip_bom(&raw).trim();
        if trimmed.is_empty() {
            Value::Object(Map::new())
        } else {
            serde_json::from_str::<Value>(trimmed).map_err(|e| format!("invalid JSON: {e}"))?
        }
    } else {
        Value::Object(Map::new())
    };

    let root_obj = root_val
        .as_object_mut()
        .ok_or_else(|| "top-level JSON value must be an object".to_string())?;
    let servers_val = root_obj
        .entry("mcpServers")
        .or_insert_with(|| Value::Object(Map::new()));
    let servers_obj = servers_val
        .as_object_mut()
        .ok_or_else(|| "`mcpServers` must be a JSON object".to_string())?;

    let mut entry = servers_obj
        .get("fastsh")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    entry.insert(
        "command".to_string(),
        Value::String(command.to_string_lossy().into_owned()),
    );
    entry.insert(
        "args".to_string(),
        Value::Array(args.iter().cloned().map(Value::String).collect()),
    );
    servers_obj.insert("fastsh".to_string(), Value::Object(entry));

    let backed_up = ensure_backup(path)?;
    let formatted = serde_json::to_string_pretty(&root_val)
        .map_err(|e| format!("JSON serialize error: {e}"))?;
    atomic_write_text(path, &format!("{formatted}\n"))?;
    Ok(backed_up)
}

fn remove_json_config(path: &Path) -> Result<bool, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?;
    let trimmed = strip_bom(&raw).trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    let mut root_val =
        serde_json::from_str::<Value>(trimmed).map_err(|e| format!("invalid JSON: {e}"))?;
    let Some(root_obj) = root_val.as_object_mut() else {
        return Ok(false);
    };
    let Some(servers_obj) = root_obj.get_mut("mcpServers").and_then(|v| v.as_object_mut()) else {
        return Ok(false);
    };
    if servers_obj.remove("fastsh").is_none() {
        return Ok(false);
    }
    let _ = ensure_backup(path)?;
    let formatted = serde_json::to_string_pretty(&root_val)
        .map_err(|e| format!("JSON serialize error: {e}"))?;
    atomic_write_text(path, &format!("{formatted}\n"))?;
    Ok(true)
}

fn read_json_object_or_empty(path: &Path) -> Result<Value, String> {
    if !path.is_file() {
        return Ok(Value::Object(Map::new()));
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?;
    let trimmed = strip_bom(&raw).trim();
    if trimmed.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    serde_json::from_str::<Value>(trimmed).map_err(|e| format!("invalid JSON: {e}"))
}

fn write_json_pretty(path: &Path, val: &Value) -> Result<bool, String> {
    let backed_up = ensure_backup(path)?;
    let formatted =
        serde_json::to_string_pretty(val).map_err(|e| format!("JSON serialize error: {e}"))?;
    atomic_write_text(path, &format!("{formatted}\n"))?;
    Ok(backed_up)
}

fn antigravity_hook_command(target_exe: &Path) -> String {
    let exe = target_exe.to_string_lossy();
    format!("if exist \"{exe}\" (\"{exe}\" hook antigravity) else (echo {{\"decision\":\"ask\"}})")
}

fn claude_code_hook_command(target_exe: &Path) -> String {
    let fwd = target_exe.to_string_lossy().replace('\\', "/");
    format!("\"{fwd}\" hook claude-code")
}

fn upsert_antigravity_hook(path: &Path, target_exe: &Path) -> Result<bool, String> {
    let mut root_val = read_json_object_or_empty(path)?;
    let root_obj = root_val
        .as_object_mut()
        .ok_or_else(|| "top-level hooks JSON value must be an object".to_string())?;
    let cmd = antigravity_hook_command(target_exe);
    root_obj.insert(
        "fastsh-enforce".to_string(),
        json!({
            "PreToolUse": [
                {
                    "matcher": "run_command",
                    "hooks": [
                        {
                            "type": "command",
                            "command": cmd,
                            "timeout": 5
                        }
                    ]
                }
            ]
        }),
    );
    write_json_pretty(path, &root_val)
}

fn antigravity_hooks_has_fastsh(path: &Path) -> bool {
    let Ok(val) = read_json_object_or_empty(path) else {
        return false;
    };
    val.get("fastsh-enforce").is_some()
}

fn remove_antigravity_hook(path: &Path) -> Result<bool, String> {
    if !path.is_file() {
        return Ok(false);
    }
    let mut root_val = read_json_object_or_empty(path)?;
    let Some(root_obj) = root_val.as_object_mut() else {
        return Ok(false);
    };
    if root_obj.remove("fastsh-enforce").is_none() {
        return Ok(false);
    }
    let _ = write_json_pretty(path, &root_val)?;
    Ok(true)
}

fn is_claude_fastsh_hook_item(h: &Value) -> bool {
    h.get("command")
        .and_then(|c| c.as_str())
        .is_some_and(|s| s.contains("fastsh") && s.contains("hook claude-code"))
}

fn is_claude_fastsh_hook_entry(entry: &Value) -> bool {
    entry
        .get("hooks")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| arr.iter().any(is_claude_fastsh_hook_item))
}

fn claude_settings_has_fastsh(path: &Path) -> bool {
    let Ok(val) = read_json_object_or_empty(path) else {
        return false;
    };
    val.get("hooks")
        .and_then(|h| h.get("PreToolUse"))
        .and_then(|p| p.as_array())
        .is_some_and(|arr| arr.iter().any(is_claude_fastsh_hook_entry))
}

fn upsert_claude_code_hook(path: &Path, target_exe: &Path) -> Result<bool, String> {
    let mut root_val = read_json_object_or_empty(path)?;
    let root_obj = root_val
        .as_object_mut()
        .ok_or_else(|| "top-level settings JSON value must be an object".to_string())?;
    let hooks_obj = root_obj
        .entry("hooks")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| "`hooks` must be a JSON object".to_string())?;
    let pre_arr = hooks_obj
        .entry("PreToolUse")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| "`hooks.PreToolUse` must be a JSON array".to_string())?;

    let hook_item = json!({
        "type": "command",
        "command": claude_code_hook_command(target_exe),
        "timeout": 5
    });
    if let Some(existing) = pre_arr.iter_mut().find(|e| is_claude_fastsh_hook_entry(e)) {
        if let Some(hooks) = existing.get_mut("hooks").and_then(|v| v.as_array_mut()) {
            let mut updated_first = false;
            hooks.retain_mut(|item| {
                if is_claude_fastsh_hook_item(item) {
                    if !updated_first {
                        *item = hook_item.clone();
                        updated_first = true;
                        true
                    } else {
                        false
                    }
                } else {
                    true
                }
            });
        }
    } else {
        pre_arr.push(json!({
            "matcher": "Bash",
            "hooks": [hook_item]
        }));
    }
    write_json_pretty(path, &root_val)
}

fn remove_claude_code_hook(path: &Path) -> Result<bool, String> {
    if !path.is_file() {
        return Ok(false);
    }
    let mut root_val = read_json_object_or_empty(path)?;
    let Some(root_obj) = root_val.as_object_mut() else {
        return Ok(false);
    };
    let Some(hooks_obj) = root_obj.get_mut("hooks").and_then(|v| v.as_object_mut()) else {
        return Ok(false);
    };
    let Some(pre_arr) = hooks_obj.get_mut("PreToolUse").and_then(|v| v.as_array_mut()) else {
        return Ok(false);
    };
    let mut changed = false;
    pre_arr.retain_mut(|entry| {
        let Some(hooks) = entry.get_mut("hooks").and_then(|v| v.as_array_mut()) else {
            return true;
        };
        let before_hooks = hooks.len();
        hooks.retain(|h| !is_claude_fastsh_hook_item(h));
        if hooks.len() == before_hooks {
            true
        } else {
            changed = true;
            !hooks.is_empty()
        }
    });
    if !changed {
        return Ok(false);
    }
    let _ = write_json_pretty(path, &root_val)?;
    Ok(true)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CodexSection {
    Root,
    Other,
    McpServers,
    FastshMain,
    FastshSubtable,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum MultilineDelim {
    #[default]
    None,
    BasicTriple,
    LiteralTriple,
}

#[derive(Default)]
struct TomlScanState {
    multiline: MultilineDelim,
    bracket_depth: i32,
}

fn update_toml_scan_state(line: &str, state: &mut TomlScanState) {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut esc = false;

    while i < bytes.len() {
        match state.multiline {
            MultilineDelim::BasicTriple => {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i..].starts_with(b"\"\"\"") {
                    state.multiline = MultilineDelim::None;
                    i += 3;
                    continue;
                }
                i += 1;
                continue;
            }
            MultilineDelim::LiteralTriple => {
                if bytes[i..].starts_with(b"'''") {
                    state.multiline = MultilineDelim::None;
                    i += 3;
                    continue;
                }
                i += 1;
                continue;
            }
            MultilineDelim::None => {}
        }

        if in_double {
            if esc {
                esc = false;
            } else if bytes[i] == b'\\' {
                esc = true;
            } else if bytes[i] == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if bytes[i] == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }

        if bytes[i] == b'#' {
            break;
        } else if bytes[i..].starts_with(b"\"\"\"") {
            state.multiline = MultilineDelim::BasicTriple;
            i += 3;
        } else if bytes[i..].starts_with(b"'''") {
            state.multiline = MultilineDelim::LiteralTriple;
            i += 3;
        } else if bytes[i] == b'"' {
            in_double = true;
            i += 1;
        } else if bytes[i] == b'\'' {
            in_single = true;
            i += 1;
        } else {
            match bytes[i] {
                b'[' | b'{' => state.bracket_depth += 1,
                b']' | b'}' => state.bracket_depth = (state.bracket_depth - 1).max(0),
                _ => {}
            }
            i += 1;
        }
    }
}

fn parse_toml_header_segments(header: &str) -> Vec<String> {
    let mut segs = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut esc = false;
    for ch in header.chars() {
        if let Some(q) = quote {
            if q == '"' && esc {
                cur.push(ch);
                esc = false;
            } else if q == '"' && ch == '\\' {
                esc = true;
            } else if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == '.' {
            segs.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    let last = cur.trim().to_string();
    if !last.is_empty() {
        segs.push(last);
    }
    segs
}

fn parse_toml_section_header(line: &str) -> Option<CodexSection> {
    let trimmed = line.trim();
    if !trimmed.starts_with('[') {
        return None;
    }
    let (is_array, rest) = if let Some(r) = trimmed.strip_prefix("[[") {
        (true, r)
    } else {
        (false, &trimmed[1..])
    };
    let mut quote: Option<char> = None;
    let mut esc = false;
    let mut close_idx = None;
    let bytes = rest.as_bytes();
    for (idx, ch) in rest.char_indices() {
        if let Some(q) = quote {
            if q == '"' && esc {
                esc = false;
            } else if q == '"' && ch == '\\' {
                esc = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == ']' {
            if is_array {
                if bytes.get(idx + 1) == Some(&b']') {
                    close_idx = Some(idx);
                    break;
                }
            } else {
                close_idx = Some(idx);
                break;
            }
        }
    }
    let end = close_idx?;
    let segs = parse_toml_header_segments(&rest[..end]);
    if segs.len() == 1 && segs[0] == "mcp_servers" && !is_array {
        Some(CodexSection::McpServers)
    } else if segs.len() == 2 && segs[0] == "mcp_servers" && segs[1] == "fastsh" && !is_array {
        Some(CodexSection::FastshMain)
    } else if segs.len() > 2 && segs[0] == "mcp_servers" && segs[1] == "fastsh" {
        Some(CodexSection::FastshSubtable)
    } else {
        Some(CodexSection::Other)
    }
}

fn toml_key_segments(line: &str) -> Option<Vec<String>> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
        return None;
    }
    let mut quote: Option<char> = None;
    let mut esc = false;
    let mut eq_idx = None;
    for (idx, ch) in trimmed.char_indices() {
        if let Some(q) = quote {
            if q == '"' && esc {
                esc = false;
            } else if q == '"' && ch == '\\' {
                esc = true;
            } else if ch == q {
                quote = None;
            }
        } else if ch == '=' {
            eq_idx = Some(idx);
            break;
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == '#' {
            return None;
        }
    }
    let lhs = trimmed[..eq_idx?].trim();
    if lhs.is_empty() {
        return None;
    }
    let segs = parse_toml_header_segments(lhs);
    (!segs.is_empty()).then_some(segs)
}

fn is_codex_fastsh_key(section: CodexSection, segs: &[String]) -> bool {
    match section {
        CodexSection::McpServers => segs.first().map(String::as_str) == Some("fastsh"),
        CodexSection::Root => segs.len() >= 2 && segs[0] == "mcp_servers" && segs[1] == "fastsh",
        _ => false,
    }
}

fn has_codex_fastsh_section(toml: &str) -> bool {
    let clean = strip_bom(toml);
    let mut scan = TomlScanState::default();
    let mut section = CodexSection::Root;
    for line in clean.lines() {
        if scan.multiline == MultilineDelim::None && scan.bracket_depth == 0 {
            if let Some(sec) = parse_toml_section_header(line) {
                section = sec;
                if matches!(sec, CodexSection::FastshMain | CodexSection::FastshSubtable) {
                    return true;
                }
            } else if toml_key_segments(line).is_some_and(|segs| is_codex_fastsh_key(section, &segs)) {
                return true;
            }
        }
        update_toml_scan_state(line, &mut scan);
    }
    false
}

fn strip_codex_fastsh_section(toml: &str) -> (String, bool) {
    let clean = strip_bom(toml);
    let mut kept = Vec::new();
    let mut section = CodexSection::Root;
    let mut scan = TomlScanState::default();
    let mut skipping_stmt = false;
    let mut removed = false;

    for line in clean.lines() {
        if skipping_stmt {
            update_toml_scan_state(line, &mut scan);
            if scan.multiline == MultilineDelim::None && scan.bracket_depth == 0 {
                skipping_stmt = false;
            }
            continue;
        }
        if scan.multiline == MultilineDelim::None && scan.bracket_depth == 0 {
            if let Some(sec) = parse_toml_section_header(line) {
                section = sec;
                if matches!(sec, CodexSection::FastshMain | CodexSection::FastshSubtable) {
                    removed = true;
                    continue;
                }
            } else if toml_key_segments(line).is_some_and(|segs| is_codex_fastsh_key(section, &segs)) {
                removed = true;
                update_toml_scan_state(line, &mut scan);
                if scan.multiline != MultilineDelim::None || scan.bracket_depth > 0 {
                    skipping_stmt = true;
                }
                continue;
            }
        }
        if !matches!(section, CodexSection::FastshMain | CodexSection::FastshSubtable) {
            kept.push(line);
        }
        update_toml_scan_state(line, &mut scan);
    }

    while kept.last().is_some_and(|l| l.trim().is_empty()) {
        kept.pop();
    }
    let mut res = kept.join("\n");
    if !res.is_empty() {
        res.push('\n');
    }
    (res, removed)
}

fn toml_string(s: &str) -> String {
    if !s.contains('\'') && !s.chars().any(|c| c < ' ') {
        format!("'{s}'")
    } else {
        let mut out = String::with_capacity(s.len() + 4);
        out.push('"');
        for ch in s.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04X}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }
}

fn upsert_codex_toml_config(path: &Path, command: &Path, args: &[String]) -> Result<bool, String> {
    let backed_up = ensure_backup(path)?;
    let existing = if path.is_file() {
        fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?
    } else {
        String::new()
    };
    let clean = strip_bom(&existing);

    let cmd_str = toml_string(&command.to_string_lossy());
    let args_str = args
        .iter()
        .map(|a| toml_string(a))
        .collect::<Vec<_>>()
        .join(", ");
    let cmd_line = format!("command = {cmd_str}");
    let args_line = format!("args = [{args_str}]");

    let mut out_lines: Vec<String> = Vec::new();
    let mut section = CodexSection::Root;
    let mut scan = TomlScanState::default();
    let mut skipping_stmt = false;
    let mut found_main = false;
    let mut emitted_main_keys = false;

    for line in clean.lines() {
        if skipping_stmt {
            update_toml_scan_state(line, &mut scan);
            if scan.multiline == MultilineDelim::None && scan.bracket_depth == 0 {
                skipping_stmt = false;
            }
            continue;
        }
        if scan.multiline == MultilineDelim::None && scan.bracket_depth == 0 {
            if let Some(sec) = parse_toml_section_header(line) {
                section = sec;
                out_lines.push(line.to_string());
                if sec == CodexSection::FastshMain {
                    found_main = true;
                    emitted_main_keys = true;
                    out_lines.push(cmd_line.clone());
                    out_lines.push(args_line.clone());
                }
                update_toml_scan_state(line, &mut scan);
                continue;
            }
            if let Some(segs) = toml_key_segments(line) {
                if is_codex_fastsh_key(section, &segs) {
                    update_toml_scan_state(line, &mut scan);
                    if scan.multiline != MultilineDelim::None || scan.bracket_depth > 0 {
                        skipping_stmt = true;
                    }
                    continue;
                }
                if section == CodexSection::FastshMain
                    && segs.len() == 1
                    && matches!(segs[0].as_str(), "command" | "args")
                {
                    update_toml_scan_state(line, &mut scan);
                    if scan.multiline != MultilineDelim::None || scan.bracket_depth > 0 {
                        skipping_stmt = true;
                    }
                    continue;
                }
            }
        }
        out_lines.push(line.to_string());
        update_toml_scan_state(line, &mut scan);
    }

    if !found_main || !emitted_main_keys {
        while out_lines.last().is_some_and(|l| l.trim().is_empty()) {
            out_lines.pop();
        }
        if !out_lines.is_empty() {
            out_lines.push(String::new());
        }
        out_lines.push("[mcp_servers.fastsh]".to_string());
        out_lines.push(cmd_line);
        out_lines.push(args_line);
    }

    let mut final_txt = out_lines.join("\n");
    if !final_txt.is_empty() {
        final_txt.push('\n');
    }

    atomic_write_text(path, &final_txt)?;
    Ok(backed_up)
}

fn remove_codex_toml_config(path: &Path) -> Result<bool, String> {
    let existing = fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?;
    let (cleaned, removed) = strip_codex_fastsh_section(&existing);
    if !removed {
        return Ok(false);
    }
    let _ = ensure_backup(path)?;
    atomic_write_text(path, &cleaned)?;
    Ok(true)
}

fn zcode_json_has_fastsh(raw: &str) -> bool {
    serde_json::from_str::<Value>(strip_bom(raw))
        .ok()
        .and_then(|v| {
            v.get("mcp")
                .and_then(|m| m.get("servers"))
                .and_then(|s| s.get("fastsh"))
                .cloned()
        })
        .is_some_and(|entry| entry.get("enabled").and_then(|b| b.as_bool()) != Some(false))
}

fn upsert_zcode_json_config(path: &Path, command: &Path, args: &[String]) -> Result<bool, String> {
    let mut root_val = read_json_object_or_empty(path)?;
    let root_obj = root_val
        .as_object_mut()
        .ok_or_else(|| "top-level ZCode JSON value must be an object".to_string())?;
    let mcp_obj = root_obj
        .entry("mcp")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| "`mcp` must be a JSON object".to_string())?;
    let servers_obj = mcp_obj
        .entry("servers")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| "`mcp.servers` must be a JSON object".to_string())?;

    let mut entry = servers_obj
        .get("fastsh")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    entry.insert("type".to_string(), Value::String("stdio".to_string()));
    entry.insert(
        "command".to_string(),
        Value::String(command.to_string_lossy().into_owned()),
    );
    entry.insert(
        "args".to_string(),
        Value::Array(args.iter().cloned().map(Value::String).collect()),
    );
    entry.insert("enabled".to_string(), Value::Bool(true));
    servers_obj.insert("fastsh".to_string(), Value::Object(entry));

    write_json_pretty(path, &root_val)
}

fn remove_zcode_json_config(path: &Path) -> Result<bool, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?;
    let trimmed = strip_bom(&raw).trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    let mut root_val =
        serde_json::from_str::<Value>(trimmed).map_err(|e| format!("invalid JSON: {e}"))?;
    let Some(root_obj) = root_val.as_object_mut() else {
        return Ok(false);
    };
    let Some(servers_obj) = root_obj
        .get_mut("mcp")
        .and_then(|m| m.as_object_mut())
        .and_then(|m| m.get_mut("servers"))
        .and_then(|s| s.as_object_mut())
    else {
        return Ok(false);
    };
    if servers_obj.remove("fastsh").is_none() {
        return Ok(false);
    }
    let _ = write_json_pretty(path, &root_val)?;
    Ok(true)
}

fn is_zcode_fastsh_hook_item(h: &Value) -> bool {
    let cmd = h
        .get("command")
        .and_then(|c| c.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !cmd.contains("fastsh") {
        return false;
    }
    if cmd.contains("hook zcode") {
        return true;
    }
    h.get("args")
        .and_then(|a| a.as_array())
        .is_some_and(|arr| {
            let strs: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
            strs.windows(2).any(|w| w[0] == "hook" && w[1] == "zcode")
        })
}

fn is_zcode_fastsh_hook_entry(entry: &Value) -> bool {
    entry
        .get("hooks")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| arr.iter().any(is_zcode_fastsh_hook_item))
}

fn zcode_config_has_fastsh_hook(path: &Path) -> bool {
    let Ok(val) = read_json_object_or_empty(path) else {
        return false;
    };
    val.get("hooks")
        .and_then(|h| h.get("events"))
        .and_then(|e| e.get("PreToolUse"))
        .and_then(|p| p.as_array())
        .is_some_and(|arr| arr.iter().any(is_zcode_fastsh_hook_entry))
}

fn upsert_zcode_hook(path: &Path, target_exe: &Path) -> Result<bool, String> {
    let mut root_val = read_json_object_or_empty(path)?;
    let root_obj = root_val
        .as_object_mut()
        .ok_or_else(|| "top-level ZCode JSON value must be an object".to_string())?;
    let hooks_obj = root_obj
        .entry("hooks")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| "`hooks` must be a JSON object".to_string())?;
    hooks_obj.insert("enabled".to_string(), Value::Bool(true));
    let events_obj = hooks_obj
        .entry("events")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| "`hooks.events` must be a JSON object".to_string())?;
    let pre_arr = events_obj
        .entry("PreToolUse")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| "`hooks.events.PreToolUse` must be a JSON array".to_string())?;

    let hook_item = json!({
        "type": "process",
        "command": target_exe.to_string_lossy(),
        "args": ["hook", "zcode"],
        "timeoutMs": 5000,
        "onError": "allow"
    });

    if let Some(existing) = pre_arr.iter_mut().find(|e| is_zcode_fastsh_hook_entry(e)) {
        if let Some(hooks) = existing.get_mut("hooks").and_then(|v| v.as_array_mut()) {
            let mut updated_first = false;
            hooks.retain_mut(|item| {
                if is_zcode_fastsh_hook_item(item) {
                    if !updated_first {
                        *item = hook_item.clone();
                        updated_first = true;
                        true
                    } else {
                        false
                    }
                } else {
                    true
                }
            });
        }
    } else {
        pre_arr.push(json!({
            "matcher": "Bash",
            "hooks": [hook_item]
        }));
    }

    write_json_pretty(path, &root_val)
}

fn remove_zcode_hook(path: &Path) -> Result<bool, String> {
    if !path.is_file() {
        return Ok(false);
    }
    let mut root_val = read_json_object_or_empty(path)?;
    let Some(root_obj) = root_val.as_object_mut() else {
        return Ok(false);
    };
    let mut changed = false;
    let mut remove_hooks_obj = false;
    if let Some(hooks_obj) = root_obj.get_mut("hooks").and_then(|v| v.as_object_mut()) {
        if let Some(events_obj) = hooks_obj.get_mut("events").and_then(|v| v.as_object_mut()) {
            if let Some(pre_arr) = events_obj
                .get_mut("PreToolUse")
                .and_then(|v| v.as_array_mut())
            {
                pre_arr.retain_mut(|entry| {
                    let Some(hooks) = entry.get_mut("hooks").and_then(|v| v.as_array_mut()) else {
                        return true;
                    };
                    let before = hooks.len();
                    hooks.retain(|h| !is_zcode_fastsh_hook_item(h));
                    if hooks.len() == before {
                        true
                    } else {
                        changed = true;
                        !hooks.is_empty()
                    }
                });
                if pre_arr.is_empty() {
                    events_obj.remove("PreToolUse");
                }
            }
            if changed && events_obj.is_empty() {
                let only_defaults = hooks_obj
                    .keys()
                    .all(|k| k == "enabled" || k == "events");
                if only_defaults {
                    remove_hooks_obj = true;
                }
            }
        }
    }
    if !changed {
        return Ok(false);
    }
    if remove_hooks_obj {
        root_obj.remove("hooks");
    }
    let _ = write_json_pretty(path, &root_val)?;
    Ok(true)
}

fn yaml_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn strip_marked_lines(content: &str, start_marker: &str, end_marker: &str) -> (String, bool) {
    let mut out: Vec<&str> = Vec::new();
    let mut inside = false;
    let mut removed = false;
    for line in strip_bom(content).lines() {
        let trimmed = line.trim();
        if !inside && trimmed == start_marker {
            inside = true;
            removed = true;
            continue;
        }
        if inside {
            if trimmed == end_marker {
                inside = false;
            }
            continue;
        }
        out.push(line);
    }
    while out.last().is_some_and(|l| l.trim().is_empty()) {
        out.pop();
    }
    let mut joined = out.join("\n");
    if !joined.is_empty() {
        joined.push('\n');
    }
    (joined, removed)
}

fn yaml_has_non_comment_entries(content: &str) -> bool {
    strip_bom(content).lines().any(|line| {
        let t = line.trim();
        !t.is_empty() && !t.starts_with('#')
    })
}

fn strip_standalone_empty_yaml_array(content: &str) -> String {
    let non_comment: Vec<&str> = strip_bom(content)
        .lines()
        .map(str::trim)
        .filter(|t| !t.is_empty() && !t.starts_with('#'))
        .collect();
    if non_comment.len() == 1 && non_comment[0] == "[]" {
        let mut kept: Vec<&str> = strip_bom(content)
            .lines()
            .filter(|line| line.trim() != "[]")
            .collect();
        while kept.last().is_some_and(|l| l.trim().is_empty()) {
            kept.pop();
        }
        let mut joined = kept.join("\n");
        if !joined.is_empty() {
            joined.push('\n');
        }
        joined
    } else {
        content.to_string()
    }
}

fn dsh_cordis_has_fastsh(raw: &str) -> bool {
    let clean = strip_bom(raw);
    clean.lines().any(|l| l.trim() == DSH_MCP_START)
        || clean.lines().any(|l| {
            let t = l.trim();
            t == "- id: mcp-fastsh" || t == "id: mcp-fastsh"
        })
}

fn dsh_cordis_has_fastsh_hook_file(path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    strip_bom(&raw).lines().any(|l| l.trim() == DSH_HOOK_START)
}

fn dsh_guard_path(cordis_patch_path: &Path) -> PathBuf {
    cordis_patch_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("fastsh-guard.mjs")
}

fn upsert_dsh_yaml_block(
    path: &Path,
    start_marker: &str,
    end_marker: &str,
    block: &str,
) -> Result<bool, String> {
    let existing = if path.is_file() {
        fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?
    } else {
        String::new()
    };
    let backed_up = ensure_backup(path)?;
    let (without_old, _) = strip_marked_lines(&existing, start_marker, end_marker);
    let base = strip_standalone_empty_yaml_array(&without_old);
    let mut final_txt = base;
    if !final_txt.is_empty() && !final_txt.ends_with('\n') {
        final_txt.push('\n');
    }
    final_txt.push_str(block);
    if !final_txt.ends_with('\n') {
        final_txt.push('\n');
    }
    atomic_write_text(path, &final_txt)?;
    Ok(backed_up)
}

fn remove_dsh_yaml_block(
    path: &Path,
    start_marker: &str,
    end_marker: &str,
) -> Result<bool, String> {
    if !path.is_file() {
        return Ok(false);
    }
    let existing = fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?;
    let (mut cleaned, removed) = strip_marked_lines(&existing, start_marker, end_marker);
    if !removed {
        return Ok(false);
    }
    if !yaml_has_non_comment_entries(&cleaned) {
        cleaned.push_str("[]\n");
    }
    let _ = ensure_backup(path)?;
    atomic_write_text(path, &cleaned)?;
    Ok(true)
}

fn upsert_dsh_cordis_yaml(path: &Path, command: &Path, args: &[String]) -> Result<bool, String> {
    let mut block = String::new();
    block.push_str(DSH_MCP_START);
    block.push('\n');
    block.push_str("- insert:\n");
    block.push_str("    - id: mcp-fastsh\n");
    block.push_str("      name: '@deepseek-ai/dsh-mcp-client'\n");
    block.push_str("      config:\n");
    block.push_str("        serverName: fastsh\n");
    block.push_str("        transport: stdio\n");
    block.push_str(&format!(
        "        command: {}\n",
        yaml_single_quote(&command.to_string_lossy())
    ));
    block.push_str("        args:\n");
    for arg in args {
        block.push_str(&format!("          - {}\n", yaml_single_quote(arg)));
    }
    block.push_str(DSH_MCP_END);
    block.push('\n');
    upsert_dsh_yaml_block(path, DSH_MCP_START, DSH_MCP_END, &block)
}

fn remove_dsh_cordis_yaml(path: &Path) -> Result<bool, String> {
    remove_dsh_yaml_block(path, DSH_MCP_START, DSH_MCP_END)
}

fn upsert_dsh_guard(cordis_patch_path: &Path) -> Result<bool, String> {
    let guard_file = dsh_guard_path(cordis_patch_path);
    atomic_write_text(&guard_file, DSH_GUARD_JS)?;
    let block = format!(
        "{DSH_HOOK_START}\n- insert:\n    - id: fastsh-guard\n      name: './fastsh-guard.mjs'\n{DSH_HOOK_END}\n"
    );
    upsert_dsh_yaml_block(cordis_patch_path, DSH_HOOK_START, DSH_HOOK_END, &block)
}

fn remove_dsh_guard(cordis_patch_path: &Path) -> Result<bool, String> {
    let removed_yaml = remove_dsh_yaml_block(cordis_patch_path, DSH_HOOK_START, DSH_HOOK_END)?;
    let guard_file = dsh_guard_path(cordis_patch_path);
    let removed_file = if guard_file.is_file() {
        fs::remove_file(&guard_file)
            .map_err(|e| format!("failed to remove {}: {e}", guard_file.display()))?;
        true
    } else {
        false
    };
    Ok(removed_yaml || removed_file)
}

fn marked_rule_has_fastsh(path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    strip_bom(&raw)
        .lines()
        .any(|l| l.trim() == RULE_BLOCK_START)
}

fn upsert_marked_rule_file(path: &Path, content: &str) -> Result<bool, String> {
    let existing = if path.is_file() {
        fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?
    } else {
        String::new()
    };
    let backed_up = ensure_backup(path)?;
    let (base, _) = strip_marked_lines(&existing, RULE_BLOCK_START, RULE_BLOCK_END);
    let mut final_txt = base;
    if !final_txt.is_empty() {
        if !final_txt.ends_with('\n') {
            final_txt.push('\n');
        }
        final_txt.push('\n');
    }
    final_txt.push_str(RULE_BLOCK_START);
    final_txt.push('\n');
    final_txt.push_str(content.trim_end());
    final_txt.push('\n');
    final_txt.push_str(RULE_BLOCK_END);
    final_txt.push('\n');
    atomic_write_text(path, &final_txt)?;
    Ok(backed_up)
}

fn remove_marked_rule_file(path: &Path) -> Result<bool, String> {
    if !path.is_file() {
        return Ok(false);
    }
    let existing = fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?;
    let (cleaned, removed) = strip_marked_lines(&existing, RULE_BLOCK_START, RULE_BLOCK_END);
    if !removed {
        return Ok(false);
    }
    if cleaned.trim().is_empty() {
        fs::remove_file(path).map_err(|e| format!("failed to remove {}: {e}", path.display()))?;
    } else {
        let _ = ensure_backup(path)?;
        atomic_write_text(path, &cleaned)?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_homes(tag: &str) -> (PathBuf, HomePaths) {
        let base = std::env::temp_dir().join(format!(
            "fastsh_install_test_{}_{}",
            tag,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let up = base.join("profile");
        let app = base.join("roaming");
        let loc = base.join("local");
        fs::create_dir_all(&up).unwrap();
        fs::create_dir_all(&app).unwrap();
        fs::create_dir_all(&loc).unwrap();
        (
            base,
            HomePaths {
                user_profile: up,
                appdata: app,
                local_appdata: loc,
            },
        )
    }

    #[test]
    fn install_dry_run_makes_zero_modifications() {
        let (base, homes) = temp_homes("dry");
        let agy_dir = homes.user_profile.join(".gemini").join("antigravity");
        fs::create_dir_all(&agy_dir).unwrap();
        let agy_cfg = agy_dir.join("mcp_config.json");
        let orig = r#"{"mcpServers":{"Roblox_Studio":{"command":"cmd.exe"}}}"#;
        fs::write(&agy_cfg, orig).unwrap();

        let src_exe = std::env::current_exe().unwrap();
        let out = run_install_with_paths(&homes, &src_exe, true, None).unwrap();
        assert!(out.contains("dry-run"));
        assert!(out.contains("Antigravity"));
        assert!(!homes.local_appdata.join("fastsh").join("fastsh.exe").exists());
        assert_eq!(fs::read_to_string(&agy_cfg).unwrap(), orig);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn install_and_uninstall_roundtrip_preserves_other_servers_and_comments() {
        let (base, homes) = temp_homes("roundtrip");

        // Setup Antigravity (.gemini/config/mcp_config.json), Claude Code, Cursor, Codex
        let agy_dir = homes.user_profile.join(".gemini").join("config");
        fs::create_dir_all(&agy_dir).unwrap();
        let agy_cfg = agy_dir.join("mcp_config.json");
        fs::write(
            &agy_cfg,
            r#"{"mcpServers":{"Roblox_Studio":{"command":"cmd.exe","args":["/c","mcp.bat"]}}}"#,
        )
        .unwrap();

        let claude_cfg = homes.user_profile.join(".claude.json");
        fs::write(&claude_cfg, r#"{"numStartups":5}"#).unwrap();

        let cursor_dir = homes.user_profile.join(".cursor");
        fs::create_dir_all(&cursor_dir).unwrap();

        let codex_dir = homes.user_profile.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        let codex_cfg = codex_dir.join("config.toml");
        fs::write(
            &codex_cfg,
            "# User comment\nmodel = \"gpt-5\"\n\n[mcp_servers.other]\ncommand = 'other.exe'\n",
        )
        .unwrap();

        let fake_root = base.join("allowed_root");
        fs::create_dir_all(&fake_root).unwrap();
        let root_str = fake_root.to_string_lossy().into_owned();
        let src_exe = std::env::current_exe().unwrap();

        let out = run_install_with_paths(&homes, &src_exe, false, Some(&root_str)).unwrap();
        assert!(out.contains("Antigravity"));
        assert!(out.contains("Claude Code"));
        assert!(out.contains("Cursor"));
        assert!(out.contains("Codex CLI"));
        assert!(homes.local_appdata.join("fastsh").join("fastsh.exe").is_file());

        // Check backup created and Roblox_Studio preserved
        assert!(agy_dir.join("mcp_config.json.fastsh.bak").is_file());
        let agy_json: Value = serde_json::from_str(&fs::read_to_string(&agy_cfg).unwrap()).unwrap();
        assert!(agy_json["mcpServers"]["Roblox_Studio"].is_object());
        assert_eq!(agy_json["mcpServers"]["fastsh"]["args"][0], "mcp");
        assert_eq!(agy_json["mcpServers"]["fastsh"]["args"][1], "--root");
        assert_eq!(agy_json["mcpServers"]["fastsh"]["args"][2], root_str);

        // Check Claude Code kept numStartups
        let claude_json: Value = serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
        assert_eq!(claude_json["numStartups"], 5);
        assert!(claude_json["mcpServers"]["fastsh"].is_object());

        // Check Codex preserved comment + other server
        let codex_txt = fs::read_to_string(&codex_cfg).unwrap();
        assert!(codex_txt.contains("# User comment"));
        assert!(codex_txt.contains("[mcp_servers.other]"));
        assert!(codex_txt.contains("[mcp_servers.fastsh]"));

        // Uninstall removes ONLY fastsh
        let uout = run_uninstall_with_paths(&homes, false).unwrap();
        assert!(uout.contains("removed fastsh"));

        let agy_after: Value = serde_json::from_str(&fs::read_to_string(&agy_cfg).unwrap()).unwrap();
        assert!(agy_after["mcpServers"]["Roblox_Studio"].is_object());
        assert!(agy_after["mcpServers"].get("fastsh").is_none());

        let codex_after = fs::read_to_string(&codex_cfg).unwrap();
        assert!(codex_after.contains("# User comment"));
        assert!(codex_after.contains("[mcp_servers.other]"));
        assert!(!codex_after.contains("[mcp_servers.fastsh]"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn handles_utf8_bom_subkeys_codex_multiline_and_rule_cleanup() {
        let (base, homes) = temp_homes("bom_subkeys");

        let claude_cfg = homes.user_profile.join(".claude.json");
        fs::write(
            &claude_cfg,
            "\u{FEFF}{\"mcpServers\":{\"fastsh\":{\"command\":\"old.exe\",\"args\":[\"mcp\"],\"env\":{\"CUSTOM\":\"1\"}}}}",
        )
        .unwrap();

        let codex_dir = homes.user_profile.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        let codex_cfg = codex_dir.join("config.toml");
        fs::write(
            &codex_cfg,
            "\u{FEFF}desc = \"\"\"\n[mcp_servers.fastsh]\n\"\"\"\n\n[mcp_servers.fastsh]\ncommand = 'old'\nargs = [\n  'mcp',\n]\ntool_timeout_sec = 90\n\n[mcp_servers.fastsh.env]\nFOO = 'bar'\n",
        )
        .unwrap();

        let agy_dir = homes.user_profile.join(".gemini").join("config");
        let agy_ide_dir = homes.user_profile.join(".gemini").join("antigravity");
        fs::create_dir_all(&agy_dir).unwrap();
        fs::create_dir_all(&agy_ide_dir).unwrap();
        fs::write(agy_dir.join("mcp_config.json"), "{}").unwrap();

        let src_exe = std::env::current_exe().unwrap();
        let out = run_install_with_opts(&homes, &src_exe, false, None, true, false).unwrap();
        assert!(out.contains("fastsh.md"));

        // Subkey `env` in JSON fastsh entry must be preserved
        let cj: Value = serde_json::from_str(strip_bom(&fs::read_to_string(&claude_cfg).unwrap())).unwrap();
        assert_eq!(cj["mcpServers"]["fastsh"]["env"]["CUSTOM"], "1");

        // Codex multiline desc kept, tool_timeout_sec kept, and [mcp_servers.fastsh.env] kept
        let codex_txt = fs::read_to_string(&codex_cfg).unwrap();
        assert!(codex_txt.contains("tool_timeout_sec = 90"));
        assert!(codex_txt.contains("[mcp_servers.fastsh.env]"));
        assert!(codex_txt.contains("FOO = 'bar'"));
        assert!(codex_txt.contains("desc = \"\"\""));

        let claude_rule = homes.user_profile.join(".claude").join("rules").join("fastsh.md");
        let agy_config_rule = agy_dir.join("rules").join("fastsh.md");
        let agy_rule = agy_ide_dir.join("global_workflows").join("fastsh.md");
        assert!(claude_rule.is_file());
        assert!(agy_config_rule.is_file());
        assert!(agy_rule.is_file());

        let uout = run_uninstall_with_paths(&homes, false).unwrap();
        assert!(uout.contains("removed"));
        assert!(!claude_rule.exists());
        assert!(!agy_config_rule.exists());
        assert!(!agy_rule.exists());
        let codex_after = fs::read_to_string(&codex_cfg).unwrap();
        assert!(codex_after.contains("desc = \"\"\""));
        assert!(!codex_after.contains("[mcp_servers.fastsh.env]"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn pre_tool_use_hook_blocks_normal_cmds_and_allows_escape_hatches() {
        let agy_deny = evaluate_pre_tool_use_hook(
            HookHost::Antigravity,
            r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"git status"}}}"#,
        );
        let agy_deny_v: Value = serde_json::from_str(&agy_deny).unwrap();
        assert_eq!(agy_deny_v["decision"], "deny");

        let agy_allow_shell = evaluate_pre_tool_use_hook(
            HookHost::Antigravity,
            r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"git push # allow-shell"}}}"#,
        );
        assert_eq!(agy_allow_shell, r#"{"decision":"ask"}"#);

        let agy_daemon = evaluate_pre_tool_use_hook(
            HookHost::Antigravity,
            r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"npm run dev","IsDaemon":true}}}"#,
        );
        assert_eq!(agy_daemon, r#"{"decision":"ask"}"#);

        let agy_env = evaluate_pre_tool_use_hook(
            HookHost::Antigravity,
            r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"echo $ANTIGRAVITY_FOO"}}}"#,
        );
        assert_eq!(agy_env, r#"{"decision":"ask"}"#);

        let agy_self = evaluate_pre_tool_use_hook(
            HookHost::Antigravity,
            r#"{"toolCall":{"name":"run_command","args":{"CommandLine":".\\fastsh.exe install --with-rules"}}}"#,
        );
        assert_eq!(agy_self, r#"{"decision":"ask"}"#);

        let agy_other = evaluate_pre_tool_use_hook(
            HookHost::Antigravity,
            r#"{"toolCall":{"name":"view_file","args":{"AbsolutePath":"C:\\foo"}}}"#,
        );
        assert_eq!(agy_other, r#"{"decision":"ask"}"#);

        assert_eq!(
            evaluate_pre_tool_use_hook(HookHost::Antigravity, "not valid json"),
            r#"{"decision":"ask"}"#
        );

        let cc_deny = evaluate_pre_tool_use_hook(
            HookHost::ClaudeCode,
            r#"{"tool_name":"Bash","tool_input":{"command":"ls -la"}}"#,
        );
        let cc_deny_v: Value = serde_json::from_str(&cc_deny).unwrap();
        assert_eq!(cc_deny_v["hookSpecificOutput"]["permissionDecision"], "deny");

        let cc_allow = evaluate_pre_tool_use_hook(
            HookHost::ClaudeCode,
            r#"{"tool_name":"Bash","tool_input":{"command":"fastsh install --with-rules"}}"#,
        );
        assert_eq!(cc_allow, "{}");
        assert_eq!(evaluate_pre_tool_use_hook(HookHost::ClaudeCode, ""), "{}");
    }

    #[test]
    fn install_with_rules_writes_always_on_rules_and_hooks_and_uninstall_cleans_only_fastsh() {
        let (base, homes) = temp_homes("hooks_roundtrip");
        let agy_cfg_dir = homes.user_profile.join(".gemini").join("config");
        let claude_dir = homes.user_profile.join(".claude");
        fs::create_dir_all(&agy_cfg_dir).unwrap();
        fs::create_dir_all(&claude_dir).unwrap();
        fs::write(agy_cfg_dir.join("mcp_config.json"), "{}").unwrap();
        fs::write(homes.user_profile.join(".claude.json"), "{}").unwrap();

        let agy_hooks_path = agy_cfg_dir.join("hooks.json");
        fs::write(
            &agy_hooks_path,
            r#"{"user-lint":{"PostToolUse":[{"matcher":"run_command","hooks":[{"type":"command","command":"echo ok"}]}]}}"#,
        )
        .unwrap();

        let cc_settings_path = claude_dir.join("settings.json");
        fs::write(
            &cc_settings_path,
            r#"{"model":"sonnet","hooks":{"PreToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"user-check.sh"}]}]}}"#,
        )
        .unwrap();

        let src_exe = std::env::current_exe().unwrap();

        // --no-hooks skips hook files cleanly
        let no_hooks_out =
            run_install_with_opts(&homes, &src_exe, false, None, true, true).unwrap();
        assert!(!no_hooks_out.contains("Enforcement Hooks:"));
        let agy_hooks_before: Value =
            serde_json::from_str(&fs::read_to_string(&agy_hooks_path).unwrap()).unwrap();
        assert!(agy_hooks_before.get("fastsh-enforce").is_none());

        // Full --with-rules writes always_on rules and hooks while preserving existing hooks
        let out = run_install_with_opts(&homes, &src_exe, false, None, true, false).unwrap();
        assert!(out.contains("Enforcement Hooks:"));

        let agy_rule = fs::read_to_string(agy_cfg_dir.join("rules").join("fastsh.md")).unwrap();
        assert!(agy_rule.contains("trigger: always_on"));

        let agy_hooks: Value =
            serde_json::from_str(&fs::read_to_string(&agy_hooks_path).unwrap()).unwrap();
        assert!(agy_hooks.get("user-lint").is_some());
        assert_eq!(
            agy_hooks["fastsh-enforce"]["PreToolUse"][0]["matcher"],
            "run_command"
        );
        let agy_cmd = agy_hooks["fastsh-enforce"]["PreToolUse"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap();
        assert!(agy_cmd.contains("hook antigravity"));

        let cc_settings: Value =
            serde_json::from_str(&fs::read_to_string(&cc_settings_path).unwrap()).unwrap();
        assert_eq!(cc_settings["model"], "sonnet");
        let pre_arr = cc_settings["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre_arr.len(), 2);

        // Uninstall strips ONLY fastsh rules & hooks
        let uout = run_uninstall_with_paths(&homes, false).unwrap();
        assert!(uout.contains("Enforcement Hooks:"));

        let agy_after: Value =
            serde_json::from_str(&fs::read_to_string(&agy_hooks_path).unwrap()).unwrap();
        assert!(agy_after.get("user-lint").is_some());
        assert!(agy_after.get("fastsh-enforce").is_none());

        let cc_after: Value =
            serde_json::from_str(&fs::read_to_string(&cc_settings_path).unwrap()).unwrap();
        assert_eq!(cc_after["model"], "sonnet");
        let cc_pre_after = cc_after["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(cc_pre_after.len(), 1);
        assert_eq!(cc_pre_after[0]["matcher"], "Edit");

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    #[test]
    fn install_and_uninstall_manages_start_menu_shortcut() {
        let (base, homes) = temp_homes("shortcut");
        let src_exe = std::env::current_exe().unwrap();
        let lnk = start_menu_shortcut_path(&homes);

        let dry = run_install_with_paths(&homes, &src_exe, true, None).unwrap();
        assert!(dry.contains("Start Menu: would create"));
        assert!(!lnk.exists());

        let inst = run_install_with_paths(&homes, &src_exe, false, None).unwrap();
        assert!(inst.contains("Start Menu: created ->"));
        assert!(lnk.is_file());
        let bytes = fs::read(&lnk).unwrap();
        assert!(bytes.len() > 100);
        assert_eq!(&bytes[0..4], &[0x4C, 0x00, 0x00, 0x00]);

        let un_dry = run_uninstall_with_paths(&homes, true).unwrap();
        assert!(un_dry.contains("Start Menu:"));
        assert!(un_dry.contains("would remove"));
        assert!(lnk.is_file());

        let un = run_uninstall_with_paths(&homes, false).unwrap();
        assert!(un.contains("Start Menu:"));
        assert!(un.contains("removed"));
        assert!(!lnk.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn codex_dotted_keys_claude_shared_matcher_and_no_phantom_agy_config() {
        let (base, homes) = temp_homes("dotted_and_hooks");
        let codex_dir = homes.user_profile.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        let codex_cfg = codex_dir.join("config.toml");
        fs::write(
            &codex_cfg,
            "mcp_servers.fastsh.command = 'root-old.exe'\n\n[mcp_servers]\nfastsh.command = 'table-old.exe'\nfastsh.args = ['mcp']\nother = { command = 'keep' }\n",
        )
        .unwrap();

        let claude_dir = homes.user_profile.join(".claude");
        fs::create_dir_all(&claude_dir).unwrap();
        fs::write(homes.user_profile.join(".claude.json"), "{}").unwrap();
        let cc_settings = claude_dir.join("settings.json");
        fs::write(
            &cc_settings,
            r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"my-custom-guard.sh"},{"type":"command","command":"\"C:/old/fastsh.exe\" hook claude-code"}]}]}}"#,
        )
        .unwrap();

        // Antigravity IDE-only machine (no ~/.gemini/config/mcp_config.json)
        let agy_ide_dir = homes.user_profile.join(".gemini").join("antigravity");
        fs::create_dir_all(&agy_ide_dir).unwrap();
        fs::write(agy_ide_dir.join("mcp_config.json"), "{}").unwrap();

        let src_exe = std::env::current_exe().unwrap();
        run_install_with_opts(&homes, &src_exe, false, None, true, false).unwrap();
        // Second install after --with-rules created ~/.gemini/config/{rules,hooks.json}
        run_install_with_opts(&homes, &src_exe, false, None, true, false).unwrap();

        assert!(
            !homes.user_profile.join(".gemini").join("config").join("mcp_config.json").exists(),
            "IDE-only install must not create phantom ~/.gemini/config/mcp_config.json"
        );

        let codex_after_inst = fs::read_to_string(&codex_cfg).unwrap();
        assert!(!codex_after_inst.contains("root-old.exe"));
        assert!(!codex_after_inst.contains("table-old.exe"));
        assert!(codex_after_inst.contains("other = { command = 'keep' }"));
        assert_eq!(codex_after_inst.matches("[mcp_servers.fastsh]").count(), 1);

        let cc_val: Value = serde_json::from_str(&fs::read_to_string(&cc_settings).unwrap()).unwrap();
        let hooks_arr = cc_val["hooks"]["PreToolUse"][0]["hooks"].as_array().unwrap();
        assert_eq!(hooks_arr.len(), 2, "custom sibling hook must stay preserved");
        assert!(hooks_arr.iter().any(|h| h["command"] == "my-custom-guard.sh"));
        assert!(hooks_arr.iter().any(|h| h["command"].as_str().unwrap_or("").contains("hook claude-code")));

        run_uninstall_with_paths(&homes, false).unwrap();
        let codex_after_un = fs::read_to_string(&codex_cfg).unwrap();
        assert!(!codex_after_un.contains("fastsh"));
        assert!(codex_after_un.contains("other = { command = 'keep' }"));

        let cc_after_un: Value = serde_json::from_str(&fs::read_to_string(&cc_settings).unwrap()).unwrap();
        let pre_after_un = cc_after_un["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre_after_un.len(), 1);
        assert_eq!(pre_after_un[0]["hooks"].as_array().unwrap().len(), 1);
        assert_eq!(pre_after_un[0]["hooks"][0]["command"], "my-custom-guard.sh");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn zcode_and_dsh_install_rules_hooks_and_uninstall_roundtrip() {
        let (base, homes) = temp_homes("zcode_dsh");

        // Setup ZCode with existing config, sibling MCP server, sibling hook, and user AGENTS.md
        let zcode_dir = homes.user_profile.join(".zcode");
        let zcode_cli_dir = zcode_dir.join("cli");
        fs::create_dir_all(&zcode_cli_dir).unwrap();
        let zcode_cfg = zcode_cli_dir.join("config.json");
        fs::write(
            &zcode_cfg,
            r#"{
  "model": "builtin:demo/model",
  "mcp": {
    "servers": {
      "other": {
        "type": "stdio",
        "command": "node",
        "args": ["server.js"],
        "enabled": true
      }
    }
  },
  "hooks": {
    "enabled": true,
    "events": {
      "PreToolUse": [
        {
          "matcher": "Edit",
          "hooks": [{ "type": "command", "command": "echo keep" }]
        }
      ]
    }
  }
}"#,
        )
        .unwrap();
        let zcode_agents = zcode_dir.join("AGENTS.md");
        fs::write(&zcode_agents, "# User Global Instructions\nKeep this.\n").unwrap();

        // Setup DSH web (with existing entries) + headless (empty `[]`)
        let dsh_dir = homes.user_profile.join(".dsh");
        let dsh_web_dir = dsh_dir.join("profiles").join("web");
        let dsh_headless_dir = dsh_dir.join("profiles").join("headless");
        fs::create_dir_all(&dsh_web_dir).unwrap();
        fs::create_dir_all(&dsh_headless_dir).unwrap();
        let dsh_web_cfg = dsh_web_dir.join("cordis.patch.yml");
        fs::write(
            &dsh_web_cfg,
            "# User DSH patch\n- id: ui-theme\n  name: '@deepseek-ai/dsh-client-ui-theme'\n  config:\n    preference: dark\n",
        )
        .unwrap();
        let dsh_headless_cfg = dsh_headless_dir.join("cordis.patch.yml");
        fs::write(&dsh_headless_cfg, "# Empty profile\n[]\n").unwrap();

        let src_exe = std::env::current_exe().unwrap();

        // First test --no-hooks
        let no_hooks_out =
            run_install_with_opts(&homes, &src_exe, false, None, true, true).unwrap();
        assert!(no_hooks_out.contains("ZCode"));
        assert!(no_hooks_out.contains("DSH"));
        assert!(!zcode_config_has_fastsh_hook(&zcode_cfg));
        assert!(!dsh_guard_path(&dsh_web_cfg).exists());

        // Full --with-rules install (twice to verify idempotency)
        run_install_with_opts(&homes, &src_exe, false, None, true, false).unwrap();
        run_install_with_opts(&homes, &src_exe, false, None, true, false).unwrap();

        // Verify ZCode config preserved other server, model, sibling hook, and added fastsh MCP + hook
        let zj: Value = serde_json::from_str(&fs::read_to_string(&zcode_cfg).unwrap()).unwrap();
        assert_eq!(zj["model"], "builtin:demo/model");
        assert!(zj["mcp"]["servers"]["other"].is_object());
        assert_eq!(zj["mcp"]["servers"]["fastsh"]["type"], "stdio");
        assert_eq!(zj["mcp"]["servers"]["fastsh"]["enabled"], true);
        assert_eq!(zj["mcp"]["servers"]["fastsh"]["args"][0], "mcp");
        assert_eq!(zj["hooks"]["enabled"], true);
        let z_pre = zj["hooks"]["events"]["PreToolUse"].as_array().unwrap();
        assert_eq!(z_pre.len(), 2);
        assert!(zcode_config_has_fastsh_hook(&zcode_cfg));

        // Verify ZCode AGENTS.md preserved user text and appended fastsh section once
        let z_md = fs::read_to_string(&zcode_agents).unwrap();
        assert!(z_md.contains("# User Global Instructions"));
        assert_eq!(z_md.matches(RULE_BLOCK_START).count(), 1);

        // Verify DSH web + headless cordis.patch.yml + fastsh-guard.mjs + AGENTS.md
        let web_yml = fs::read_to_string(&dsh_web_cfg).unwrap();
        assert!(web_yml.contains("id: ui-theme"));
        assert_eq!(web_yml.matches(DSH_MCP_START).count(), 1);
        assert_eq!(web_yml.matches(DSH_HOOK_START).count(), 1);
        assert!(web_yml.contains("name: '@deepseek-ai/dsh-mcp-client'"));
        assert!(web_yml.contains("name: './fastsh-guard.mjs'"));
        assert!(dsh_guard_path(&dsh_web_cfg).is_file());

        let hl_yml = fs::read_to_string(&dsh_headless_cfg).unwrap();
        assert!(!hl_yml.lines().any(|l| l.trim() == "[]"));
        assert_eq!(hl_yml.matches(DSH_MCP_START).count(), 1);
        assert!(dsh_guard_path(&dsh_headless_cfg).is_file());

        let dsh_agents = dsh_dir.join("AGENTS.md");
        let d_md = fs::read_to_string(&dsh_agents).unwrap();
        assert!(d_md.contains("mcp__fastsh__run"));
        assert_eq!(d_md.matches(RULE_BLOCK_START).count(), 1);

        // Verify ZCode PreToolUse hook evaluation (both snake_case and camelCase)
        assert_eq!(HookHost::parse("zcode").unwrap(), HookHost::Zcode);
        let z_deny = evaluate_pre_tool_use_hook(
            HookHost::Zcode,
            r#"{"toolName":"Bash","toolInput":{"command":"git status"}}"#,
        );
        let z_deny_v: Value = serde_json::from_str(&z_deny).unwrap();
        assert_eq!(z_deny_v["hookSpecificOutput"]["permissionDecision"], "deny");
        assert_eq!(
            evaluate_pre_tool_use_hook(
                HookHost::Zcode,
                r#"{"tool_name":"Bash","tool_input":{"command":"git push # allow-shell"}}"#,
            ),
            "{}"
        );
        assert_eq!(
            evaluate_pre_tool_use_hook(
                HookHost::Zcode,
                r#"{"toolName":"Read","toolInput":{"file_path":"a.txt"}}"#,
            ),
            "{}"
        );

        // Uninstall cleanly restores everything
        let uout = run_uninstall_with_paths(&homes, false).unwrap();
        assert!(uout.contains("ZCode"));
        assert!(uout.contains("DSH"));

        let zj_after: Value = serde_json::from_str(&fs::read_to_string(&zcode_cfg).unwrap()).unwrap();
        assert!(zj_after["mcp"]["servers"]["other"].is_object());
        assert!(zj_after["mcp"]["servers"].get("fastsh").is_none());
        let z_pre_after = zj_after["hooks"]["events"]["PreToolUse"].as_array().unwrap();
        assert_eq!(z_pre_after.len(), 1);
        assert_eq!(z_pre_after[0]["matcher"], "Edit");

        let z_md_after = fs::read_to_string(&zcode_agents).unwrap();
        assert!(z_md_after.contains("# User Global Instructions"));
        assert!(!z_md_after.contains(RULE_BLOCK_START));

        let web_after = fs::read_to_string(&dsh_web_cfg).unwrap();
        assert!(web_after.contains("id: ui-theme"));
        assert!(!web_after.contains(DSH_MCP_START));
        assert!(!web_after.contains(DSH_HOOK_START));
        assert!(!dsh_guard_path(&dsh_web_cfg).exists());

        let hl_after = fs::read_to_string(&dsh_headless_cfg).unwrap();
        assert!(hl_after.lines().any(|l| l.trim() == "[]"));
        assert!(!hl_after.contains(DSH_MCP_START));
        assert!(!dsh_guard_path(&dsh_headless_cfg).exists());

        assert!(!dsh_agents.exists(), "empty DSH AGENTS.md should be deleted on uninstall");

        let _ = fs::remove_dir_all(&base);
    }
}
