#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonServerShape {
    /// `{ "command": "<exe>", "args": [...] }`
    Standard,
    /// `{ "command": "<exe>", "args": [...] }` where hosts honor `"enabled": false` (e.g., OpenClaw).
    /// Install clears `"enabled": false`; detection treats it as not configured.
    StandardEnabled,
    /// `{ "type": "stdio", "command": "<exe>", "args": [...], "enabled": true }`
    TypedStdio,
    /// `{ "type": "local", "command": ["<exe>", ...args] }`
    LocalArgv,
    /// `{ "type": "local", "command": "<exe>", "args": [...], "tools": ["*"] }`.
    /// An existing user-customized `tools` array is preserved on re-install.
    CopilotLocal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HomeBase {
    UserProfile,
    AppData,
    XdgConfig,
    HermesHome,
    CodexHome,
    /// Directory holding Claude Code's `.claude.json`: `CLAUDE_CONFIG_DIR` if set, else the user profile.
    ClaudeJsonDir,
    /// Claude Code config directory (`rules/`, `settings.json`): `CLAUDE_CONFIG_DIR` if set, else `~/.claude`.
    ClaudeConfigDir,
    PiAgentHome,
    OmpAgentHome,
    OpenClawHome,
    OpenClawWorkspace,
    MinimaxHome,
    KimiCodeHome,
    CopilotHome,
    CodeBuddyHome,
    QoderHome,
    /// Strata home directory: `STRATA_HOME` if set, else `%USERPROFILE%\.strata`.
    /// Its embedded DSH harness home lives at `<strata_home>\data\agent\home`.
    StrataHome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectMode {
    FileOrDir,
    FileOnly,
    /// Antigravity App (`~/.gemini/config`) vs IDE (`~/.gemini/antigravity`) precedence.
    AntigravityDual,
    /// DSH profiles (`web`, `tui`, `headless`).
    DshProfiles,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigKindSpec {
    JsonServers {
        path: &'static [&'static str],
        shape: JsonServerShape,
        ensure_schema_version: Option<u64>,
    },
    TomlServers,
    DshCordisYaml,
    YamlMapServers {
        section: &'static str,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentConfigSpec {
    pub label: &'static str,
    pub base: HomeBase,
    pub rel_dir: &'static [&'static str],
    /// Optional separate directory to check for directory existence when `FileOrDir` detection
    /// targets a parent dir (e.g., `Some(&[".zcode"])` for `zcode` whose config is in `.zcode/cli/config.json`).
    /// `None` checks `rel_dir`.
    pub detect_rel_dir: Option<&'static [&'static str]>,
    pub file_name: &'static str,
    /// Optional preferred alternate filename checked FIRST via `.is_file()` before falling back to `file_name`
    /// (e.g., `Some("opencode.jsonc")` checked before `"opencode.json"`).
    pub preferred_alt_file_name: Option<&'static str>,
    /// Optional legacy filename used ONLY when it exists and neither `preferred_alt_file_name` nor
    /// `file_name` exists (e.g., CodeBuddy's deprecated `mcp.json` behind the recommended `.mcp.json`).
    /// New configs are always created as `file_name`.
    pub legacy_file_name: Option<&'static str>,
    pub detect_mode: DetectMode,
    pub kind: ConfigKindSpec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientMatcher {
    Exact(&'static str),
    Prefix(&'static str),
    Contains(&'static str),
}

impl ClientMatcher {
    pub fn matches(&self, low: &str) -> bool {
        match *self {
            Self::Exact(s) => low == s,
            Self::Prefix(p) => low.starts_with(p),
            Self::Contains(sub) => low.contains(sub),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeEnvRule {
    /// Prefix match on uppercased env var key; MUST NOT end with static suffixes (`_HOME`, `_DIR`, `_CONFIG`, `_PROFILE`, `_API_KEY`, etc.),
    /// and suffix must match known runtime suffixes (`REQUIRE_AUTHENTICATED_UI_BOOTSTRAP`, `WORKSPACE_ROOT`, `ENTRYPOINT`, `SSE_PORT`, `CALLER`, `PID`, `CI`, `RUN_ID`, `TRACE_ID`, `THREAD_ID`, `SESSION*`, `AGENT*`, `SANDBOX*`, `CLI_SESSION*`).
    RuntimePrefix(&'static str),
    /// Exact key with exact trimmed value (e.g., `CLAUDECODE == "1"`).
    ExactVal { key: &'static str, val: &'static str },
    /// Exact key with non-empty value other than `"0"` (e.g., `PI_CODING_AGENT`).
    TruthyKey(&'static str),
    /// Exact key with any non-empty value (e.g., `PI_SESSION_ID`).
    NonEmptyKey(&'static str),
    /// Exact key whose lowercased value contains substring (e.g., `CHROME_DEVTOOLS_MCP_JS` contains `"antigravity"`).
    KeyValueContains { key: &'static str, substr: &'static str },
}

/// Tool-name style used when rendering fastsh usage rules for a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleNaming {
    /// Antigravity's `call_mcp_tool` invocation convention.
    AntigravityCallMcp,
    /// Host surfaces fastsh tools as `mcp__fastsh__run` (Claude Code, DSH, Pi).
    DoubleUnderscore,
    /// Oh-My-Pi's MCP bridge mints `mcp__<server>_<tool>` names (`mcp__fastsh_run`).
    Omp,
    /// Unprefixed names (`run`, `run_batch`, `session`).
    Plain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleFormat {
    OwnedFile {
        always_on_frontmatter: bool,
        naming: RuleNaming,
    },
    MarkedBlock {
        naming: RuleNaming,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentRuleSpec {
    pub base: HomeBase,
    pub rel_path: &'static [&'static str],
    pub format: RuleFormat,
    /// Optional extra guard (e.g., Antigravity IDE workflow requires `.gemini/antigravity` dir to exist).
    pub requires_dir: Option<(HomeBase, &'static [&'static str])>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentHookKind {
    JsonAntigravity,
    JsonClaudeCode,
    JsonZcode,
    DshGuard,
    PiGuardTs,
    OmpGuardTs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentHookSpec {
    pub kind: AgentHookKind,
    pub base: HomeBase,
    pub rel_path: &'static [&'static str],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentSpec {
    pub id: &'static str,
    pub display_name: &'static str,
    /// Default UI estimator preset (`Some("gemini")`, `Some("claude")`, `Some("chatgpt")`, or `None`).
    pub default_preset: Option<&'static str>,
    pub client_matchers: &'static [ClientMatcher],
    pub runtime_env_rules: &'static [RuntimeEnvRule],
    pub config: AgentConfigSpec,
    pub rules: &'static [AgentRuleSpec],
    pub hook: Option<AgentHookSpec>,
}

const MCP_SERVERS_PATH: &[&str] = &["mcpServers"];
const MCP_NESTED_SERVERS_PATH: &[&str] = &["mcp", "servers"];

/// Devin's user-level MCP file: `%APPDATA%\devin\mcp_config.json` on Windows,
/// `~/.config/devin/mcp_config.json` elsewhere.
const DEVIN_BASE: HomeBase = if cfg!(windows) {
    HomeBase::AppData
} else {
    HomeBase::XdgConfig
};

/// Canonical registry of all 22 supported coding agents.
/// Ordering matters: `claude-code` MUST precede `claude-desktop`, `devin` MUST precede `windsurf`,
/// and `oh-my-pi` MUST precede `pi`.
pub const AGENTS: &[AgentSpec] = &[
    // 1. Antigravity
    AgentSpec {
        id: "antigravity",
        display_name: "Antigravity",
        default_preset: Some("gemini"),
        client_matchers: &[
            ClientMatcher::Contains("antigravity"),
            ClientMatcher::Exact("agy"),
            ClientMatcher::Prefix("agy-"),
            ClientMatcher::Prefix("agy_"),
        ],
        runtime_env_rules: &[
            RuntimeEnvRule::RuntimePrefix("AGY_"),
            RuntimeEnvRule::RuntimePrefix("ANTIGRAVITY_"),
            RuntimeEnvRule::KeyValueContains {
                key: "CHROME_DEVTOOLS_MCP_JS",
                substr: "antigravity",
            },
        ],
        config: AgentConfigSpec {
            label: "Antigravity",
            base: HomeBase::UserProfile,
            rel_dir: &[".gemini", "config"],
            detect_rel_dir: None,
            file_name: "mcp_config.json",
            preferred_alt_file_name: None,
            legacy_file_name: None,
            detect_mode: DetectMode::AntigravityDual,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::Standard,
                ensure_schema_version: None,
            },
        },
        rules: &[
            AgentRuleSpec {
                base: HomeBase::UserProfile,
                rel_path: &[".gemini", "config", "rules", "fastsh.md"],
                format: RuleFormat::OwnedFile {
                    always_on_frontmatter: true,
                    naming: RuleNaming::AntigravityCallMcp,
                },
                requires_dir: None,
            },
            AgentRuleSpec {
                base: HomeBase::UserProfile,
                rel_path: &[".gemini", "antigravity", "global_workflows", "fastsh.md"],
                format: RuleFormat::OwnedFile {
                    always_on_frontmatter: false,
                    naming: RuleNaming::AntigravityCallMcp,
                },
                requires_dir: Some((HomeBase::UserProfile, &[".gemini", "antigravity"])),
            },
        ],
        hook: Some(AgentHookSpec {
            kind: AgentHookKind::JsonAntigravity,
            base: HomeBase::UserProfile,
            rel_path: &[".gemini", "config", "hooks.json"],
        }),
    },
    // 2. Claude Code (ordered before claude-desktop)
    AgentSpec {
        id: "claude-code",
        display_name: "Claude Code",
        default_preset: Some("claude"),
        client_matchers: &[
            ClientMatcher::Contains("claude-code"),
            ClientMatcher::Contains("claude_code"),
            ClientMatcher::Contains("claude code"),
        ],
        runtime_env_rules: &[
            RuntimeEnvRule::RuntimePrefix("CLAUDE_CODE_"),
            RuntimeEnvRule::ExactVal {
                key: "CLAUDECODE",
                val: "1",
            },
        ],
        config: AgentConfigSpec {
            label: "Claude Code",
            base: HomeBase::ClaudeJsonDir,
            rel_dir: &[],
            detect_rel_dir: None,
            file_name: ".claude.json",
            preferred_alt_file_name: None,
            legacy_file_name: None,
            detect_mode: DetectMode::FileOnly,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::Standard,
                ensure_schema_version: None,
            },
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::ClaudeConfigDir,
            rel_path: &["rules", "fastsh.md"],
            format: RuleFormat::OwnedFile {
                always_on_frontmatter: false,
                naming: RuleNaming::DoubleUnderscore,
            },
            requires_dir: None,
        }],
        hook: Some(AgentHookSpec {
            kind: AgentHookKind::JsonClaudeCode,
            base: HomeBase::ClaudeConfigDir,
            rel_path: &["settings.json"],
        }),
    },
    // 3. Claude Desktop
    AgentSpec {
        id: "claude-desktop",
        display_name: "Claude Desktop",
        default_preset: Some("claude"),
        client_matchers: &[ClientMatcher::Contains("claude")],
        runtime_env_rules: &[],
        config: AgentConfigSpec {
            label: "Claude Desktop",
            base: HomeBase::AppData,
            rel_dir: &["Claude"],
            detect_rel_dir: None,
            file_name: "claude_desktop_config.json",
            preferred_alt_file_name: None,
            legacy_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::Standard,
                ensure_schema_version: None,
            },
        },
        rules: &[],
        hook: None,
    },
    // 4. Cursor
    AgentSpec {
        id: "cursor",
        display_name: "Cursor",
        default_preset: None,
        client_matchers: &[ClientMatcher::Contains("cursor")],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("CURSOR_")],
        config: AgentConfigSpec {
            label: "Cursor",
            base: HomeBase::UserProfile,
            rel_dir: &[".cursor"],
            detect_rel_dir: None,
            file_name: "mcp.json",
            preferred_alt_file_name: None,
            legacy_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::Standard,
                ensure_schema_version: None,
            },
        },
        rules: &[],
        hook: None,
    },
    // 5. Devin (Devin Desktop and Devin - Next share the Devin CLI user-level MCP file).
    //    Ordered before Windsurf so Devin Desktop runtime markers win over Windsurf/Codeium.
    AgentSpec {
        id: "devin",
        display_name: "Devin",
        default_preset: None,
        client_matchers: &[ClientMatcher::Contains("devin")],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("DEVIN_")],
        config: AgentConfigSpec {
            label: "Devin",
            base: DEVIN_BASE,
            rel_dir: &["devin"],
            detect_rel_dir: None,
            file_name: "mcp_config.json",
            preferred_alt_file_name: None,
            legacy_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::Standard,
                ensure_schema_version: None,
            },
        },
        rules: &[],
        hook: None,
    },
    // 6. Windsurf
    AgentSpec {
        id: "windsurf",
        display_name: "Windsurf",
        default_preset: None,
        client_matchers: &[
            ClientMatcher::Contains("windsurf"),
            ClientMatcher::Contains("codeium"),
        ],
        runtime_env_rules: &[
            RuntimeEnvRule::RuntimePrefix("WINDSURF_"),
            RuntimeEnvRule::RuntimePrefix("CODEIUM_"),
        ],
        config: AgentConfigSpec {
            label: "Windsurf",
            base: HomeBase::UserProfile,
            rel_dir: &[".codeium", "windsurf"],
            detect_rel_dir: None,
            file_name: "mcp_config.json",
            preferred_alt_file_name: None,
            legacy_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::Standard,
                ensure_schema_version: None,
            },
        },
        rules: &[],
        hook: None,
    },
    // 7. Codex CLI
    AgentSpec {
        id: "codex",
        display_name: "Codex CLI",
        default_preset: Some("chatgpt"),
        client_matchers: &[ClientMatcher::Contains("codex")],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("CODEX_")],
        config: AgentConfigSpec {
            label: "Codex CLI",
            base: HomeBase::CodexHome,
            rel_dir: &[],
            detect_rel_dir: None,
            file_name: "config.toml",
            preferred_alt_file_name: None,
            legacy_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::TomlServers,
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::CodexHome,
            rel_path: &["AGENTS.md"],
            format: RuleFormat::MarkedBlock {
                naming: RuleNaming::Plain,
            },
            requires_dir: None,
        }],
        hook: None,
    },
    // 8. ZCode
    AgentSpec {
        id: "zcode",
        display_name: "ZCode",
        default_preset: None,
        client_matchers: &[ClientMatcher::Contains("zcode")],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("ZCODE_")],
        config: AgentConfigSpec {
            label: "ZCode",
            base: HomeBase::UserProfile,
            rel_dir: &[".zcode", "cli"],
            detect_rel_dir: Some(&[".zcode"]),
            file_name: "config.json",
            preferred_alt_file_name: None,
            legacy_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_NESTED_SERVERS_PATH,
                shape: JsonServerShape::TypedStdio,
                ensure_schema_version: None,
            },
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::UserProfile,
            rel_path: &[".zcode", "AGENTS.md"],
            format: RuleFormat::MarkedBlock {
                naming: RuleNaming::Plain,
            },
            requires_dir: None,
        }],
        hook: Some(AgentHookSpec {
            kind: AgentHookKind::JsonZcode,
            base: HomeBase::UserProfile,
            rel_path: &[".zcode", "cli", "config.json"],
        }),
    },
    // 9. DSH
    AgentSpec {
        id: "dsh",
        display_name: "DSH",
        default_preset: None,
        client_matchers: &[
            ClientMatcher::Exact("dsh"),
            ClientMatcher::Prefix("dsh-"),
            ClientMatcher::Prefix("dsh_"),
            ClientMatcher::Contains("deepseek harness"),
            ClientMatcher::Contains("deepseek-harness"),
        ],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("DSH_")],
        config: AgentConfigSpec {
            label: "DSH",
            base: HomeBase::UserProfile,
            rel_dir: &[".dsh", "profiles"],
            detect_rel_dir: None,
            file_name: "cordis.patch.yml",
            preferred_alt_file_name: None,
            legacy_file_name: None,
            detect_mode: DetectMode::DshProfiles,
            kind: ConfigKindSpec::DshCordisYaml,
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::UserProfile,
            rel_path: &[".dsh", "AGENTS.md"],
            format: RuleFormat::MarkedBlock {
                naming: RuleNaming::DoubleUnderscore,
            },
            requires_dir: None,
        }],
        hook: Some(AgentHookSpec {
            kind: AgentHookKind::DshGuard,
            base: HomeBase::UserProfile,
            rel_path: &[".dsh", "profiles"],
        }),
    },
    // 10. Grok
    AgentSpec {
        id: "grok",
        display_name: "Grok",
        default_preset: None,
        client_matchers: &[ClientMatcher::Contains("grok")],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("GROK_")],
        config: AgentConfigSpec {
            label: "Grok",
            base: HomeBase::UserProfile,
            rel_dir: &[".grok"],
            detect_rel_dir: None,
            file_name: "config.toml",
            preferred_alt_file_name: None,
            legacy_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::TomlServers,
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::UserProfile,
            rel_path: &[".grok", "AGENTS.md"],
            format: RuleFormat::MarkedBlock {
                naming: RuleNaming::Plain,
            },
            requires_dir: None,
        }],
        hook: None,
    },
    // 11. Hermes
    AgentSpec {
        id: "hermes",
        display_name: "Hermes",
        default_preset: None,
        client_matchers: &[ClientMatcher::Contains("hermes")],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("HERMES_")],
        config: AgentConfigSpec {
            label: "Hermes",
            base: HomeBase::HermesHome,
            rel_dir: &[],
            detect_rel_dir: None,
            file_name: "config.yaml",
            preferred_alt_file_name: None,
            legacy_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::YamlMapServers {
                section: "mcp_servers",
            },
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::HermesHome,
            rel_path: &["SOUL.md"],
            format: RuleFormat::MarkedBlock {
                naming: RuleNaming::Plain,
            },
            requires_dir: None,
        }],
        hook: None,
    },
    // 12. OpenCode
    AgentSpec {
        id: "opencode",
        display_name: "OpenCode",
        default_preset: None,
        client_matchers: &[ClientMatcher::Contains("opencode")],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("OPENCODE_")],
        config: AgentConfigSpec {
            label: "OpenCode",
            base: HomeBase::XdgConfig,
            rel_dir: &["opencode"],
            detect_rel_dir: None,
            file_name: "opencode.json",
            preferred_alt_file_name: Some("opencode.jsonc"),
            legacy_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_NESTED_SERVERS_PATH,
                shape: JsonServerShape::LocalArgv,
                ensure_schema_version: None,
            },
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::XdgConfig,
            rel_path: &["opencode", "AGENTS.md"],
            format: RuleFormat::MarkedBlock {
                naming: RuleNaming::Plain,
            },
            requires_dir: None,
        }],
        hook: None,
    },
    // 13. Muse
    AgentSpec {
        id: "muse",
        display_name: "Muse",
        default_preset: None,
        client_matchers: &[
            ClientMatcher::Exact("muse"),
            ClientMatcher::Prefix("muse-"),
            ClientMatcher::Prefix("muse_"),
            ClientMatcher::Contains("muse code"),
        ],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("MUSE_")],
        config: AgentConfigSpec {
            label: "Muse",
            base: HomeBase::XdgConfig,
            rel_dir: &["muse"],
            detect_rel_dir: None,
            file_name: "settings.json",
            preferred_alt_file_name: None,
            legacy_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::TypedStdio,
                ensure_schema_version: Some(1),
            },
        },
        rules: &[],
        hook: None,
    },
    // 14. Oh-My-Pi (ordered before pi)
    AgentSpec {
        id: "oh-my-pi",
        display_name: "Oh-My-Pi",
        default_preset: None,
        client_matchers: &[
            ClientMatcher::Exact("omp"),
            ClientMatcher::Prefix("omp-"),
            ClientMatcher::Prefix("omp_"),
            ClientMatcher::Contains("oh-my-pi"),
            ClientMatcher::Contains("oh my pi"),
        ],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("OMP_")],
        config: AgentConfigSpec {
            label: "Oh-My-Pi",
            base: HomeBase::OmpAgentHome,
            rel_dir: &[],
            detect_rel_dir: None,
            file_name: "mcp.json",
            preferred_alt_file_name: None,
            legacy_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                // OMP's native mcp.json schema requires `type: "stdio"` per server entry.
                shape: JsonServerShape::TypedStdio,
                ensure_schema_version: None,
            },
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::OmpAgentHome,
            rel_path: &["AGENTS.md"],
            format: RuleFormat::MarkedBlock {
                naming: RuleNaming::Omp,
            },
            requires_dir: None,
        }],
        hook: Some(AgentHookSpec {
            kind: AgentHookKind::OmpGuardTs,
            base: HomeBase::OmpAgentHome,
            rel_path: &["extensions", "fastsh-guard.ts"],
        }),
    },
    // 15. Pi
    AgentSpec {
        id: "pi",
        display_name: "Pi",
        default_preset: None,
        client_matchers: &[
            ClientMatcher::Exact("pi"),
            ClientMatcher::Prefix("pi-"),
            ClientMatcher::Prefix("pi_"),
            ClientMatcher::Contains("pi coding agent"),
        ],
        runtime_env_rules: &[
            RuntimeEnvRule::TruthyKey("PI_CODING_AGENT"),
            RuntimeEnvRule::RuntimePrefix("PI_SESSION_"),
            RuntimeEnvRule::NonEmptyKey("PI_SESSION_ID"),
        ],
        config: AgentConfigSpec {
            label: "Pi",
            base: HomeBase::PiAgentHome,
            rel_dir: &[],
            detect_rel_dir: None,
            file_name: "mcp.json",
            preferred_alt_file_name: None,
            legacy_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::Standard,
                ensure_schema_version: None,
            },
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::PiAgentHome,
            rel_path: &["AGENTS.md"],
            format: RuleFormat::MarkedBlock {
                naming: RuleNaming::DoubleUnderscore,
            },
            requires_dir: None,
        }],
        hook: Some(AgentHookSpec {
            kind: AgentHookKind::PiGuardTs,
            base: HomeBase::PiAgentHome,
            rel_path: &["extensions", "fastsh-guard.ts"],
        }),
    },
    // 16. OpenClaw
    AgentSpec {
        id: "openclaw",
        display_name: "OpenClaw",
        default_preset: None,
        client_matchers: &[ClientMatcher::Contains("openclaw")],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("OPENCLAW_")],
        config: AgentConfigSpec {
            label: "OpenClaw",
            base: HomeBase::OpenClawHome,
            rel_dir: &[],
            detect_rel_dir: None,
            file_name: "openclaw.json",
            preferred_alt_file_name: None,
            legacy_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_NESTED_SERVERS_PATH,
                shape: JsonServerShape::StandardEnabled,
                ensure_schema_version: None,
            },
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::OpenClawWorkspace,
            rel_path: &["AGENTS.md"],
            format: RuleFormat::MarkedBlock {
                naming: RuleNaming::Plain,
            },
            requires_dir: Some((HomeBase::OpenClawWorkspace, &[])),
        }],
        hook: None,
    },
    // 17. MiniMax Code
    AgentSpec {
        id: "minimax-code",
        display_name: "MiniMax Code",
        default_preset: None,
        client_matchers: &[
            ClientMatcher::Contains("minimax-code"),
            ClientMatcher::Contains("minimax_code"),
            ClientMatcher::Contains("minimax code"),
            ClientMatcher::Exact("mcode"),
            ClientMatcher::Prefix("mcode-"),
            ClientMatcher::Prefix("mcode_"),
        ],
        runtime_env_rules: &[
            RuntimeEnvRule::RuntimePrefix("MINIMAX_"),
            RuntimeEnvRule::RuntimePrefix("MCODE_"),
        ],
        config: AgentConfigSpec {
            label: "MiniMax Code",
            base: HomeBase::MinimaxHome,
            rel_dir: &[],
            detect_rel_dir: None,
            file_name: "mcp.json",
            preferred_alt_file_name: None,
            legacy_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::Standard,
                ensure_schema_version: None,
            },
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::MinimaxHome,
            rel_path: &["AGENTS.md"],
            format: RuleFormat::MarkedBlock {
                naming: RuleNaming::Plain,
            },
            requires_dir: None,
        }],
        hook: None,
    },
    // 18. Kimi Code
    AgentSpec {
        id: "kimi-code",
        display_name: "Kimi Code",
        default_preset: None,
        client_matchers: &[
            ClientMatcher::Contains("kimi-code"),
            ClientMatcher::Contains("kimi_code"),
            ClientMatcher::Contains("kimi code"),
            ClientMatcher::Exact("kimi"),
            ClientMatcher::Prefix("kimi-"),
            ClientMatcher::Prefix("kimi_"),
        ],
        // `KIMI_CODE_` is required: `KIMI_CODE_SESSION_ID` leaves `CODE_SESSION_ID` after `KIMI_`.
        runtime_env_rules: &[
            RuntimeEnvRule::RuntimePrefix("KIMI_CODE_"),
            RuntimeEnvRule::RuntimePrefix("KIMI_"),
        ],
        config: AgentConfigSpec {
            label: "Kimi Code",
            base: HomeBase::KimiCodeHome,
            rel_dir: &[],
            detect_rel_dir: None,
            file_name: "mcp.json",
            preferred_alt_file_name: None,
            legacy_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::Standard,
                ensure_schema_version: None,
            },
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::KimiCodeHome,
            rel_path: &["AGENTS.md"],
            format: RuleFormat::MarkedBlock {
                naming: RuleNaming::Plain,
            },
            requires_dir: None,
        }],
        hook: None,
    },
    // 19. Copilot CLI
    AgentSpec {
        id: "copilot-cli",
        display_name: "Copilot CLI",
        default_preset: None,
        client_matchers: &[
            ClientMatcher::Contains("copilot-cli"),
            ClientMatcher::Contains("copilot_cli"),
            ClientMatcher::Contains("copilot cli"),
            ClientMatcher::Exact("copilot"),
        ],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("COPILOT_")],
        config: AgentConfigSpec {
            label: "Copilot CLI",
            base: HomeBase::CopilotHome,
            rel_dir: &[],
            detect_rel_dir: None,
            file_name: "mcp-config.json",
            preferred_alt_file_name: None,
            legacy_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::CopilotLocal,
                ensure_schema_version: None,
            },
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::CopilotHome,
            rel_path: &["copilot-instructions.md"],
            format: RuleFormat::MarkedBlock {
                naming: RuleNaming::Plain,
            },
            requires_dir: None,
        }],
        hook: None,
    },
    // 20. CodeBuddy (also distributed as WorkBuddy Code; same `codebuddy` CLI and `~/.codebuddy`)
    AgentSpec {
        id: "codebuddy",
        display_name: "CodeBuddy",
        default_preset: None,
        client_matchers: &[
            ClientMatcher::Contains("codebuddy"),
            ClientMatcher::Contains("workbuddy"),
        ],
        runtime_env_rules: &[
            RuntimeEnvRule::RuntimePrefix("CODEBUDDY_"),
            RuntimeEnvRule::RuntimePrefix("WORKBUDDY_"),
        ],
        config: AgentConfigSpec {
            label: "CodeBuddy",
            base: HomeBase::CodeBuddyHome,
            rel_dir: &[],
            detect_rel_dir: None,
            file_name: ".mcp.json",
            preferred_alt_file_name: None,
            legacy_file_name: Some("mcp.json"),
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::Standard,
                ensure_schema_version: None,
            },
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::CodeBuddyHome,
            rel_path: &["CODEBUDDY.md"],
            format: RuleFormat::MarkedBlock {
                naming: RuleNaming::Plain,
            },
            requires_dir: None,
        }],
        hook: None,
    },
    // 21. Qoder CLI
    AgentSpec {
        id: "qoder-cli",
        display_name: "Qoder CLI",
        default_preset: None,
        client_matchers: &[
            ClientMatcher::Contains("qoder-cli"),
            ClientMatcher::Contains("qoder_cli"),
            ClientMatcher::Contains("qoder cli"),
            ClientMatcher::Exact("qodercli"),
            ClientMatcher::Contains("qoder"),
        ],
        runtime_env_rules: &[RuntimeEnvRule::RuntimePrefix("QODER_")],
        config: AgentConfigSpec {
            label: "Qoder CLI",
            base: HomeBase::QoderHome,
            rel_dir: &[],
            detect_rel_dir: None,
            file_name: "settings.json",
            preferred_alt_file_name: None,
            legacy_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::JsonServers {
                path: MCP_SERVERS_PATH,
                shape: JsonServerShape::Standard,
                ensure_schema_version: None,
            },
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::QoderHome,
            rel_path: &["AGENTS.md"],
            format: RuleFormat::MarkedBlock {
                naming: RuleNaming::Plain,
            },
            requires_dir: None,
        }],
        hook: None,
    },
    // 22. Strata (embeds DeepSeek Harness under `<STRATA_HOME|%USERPROFILE%\.strata>\data\agent\home`,
    //     always launching the `web` profile with `@deepseek-ai/dsh-agent-instructions` enabled).
    AgentSpec {
        id: "strata",
        display_name: "Strata",
        default_preset: None,
        client_matchers: &[ClientMatcher::Contains("strata")],
        runtime_env_rules: &[
            RuntimeEnvRule::RuntimePrefix("STRATA_"),
            RuntimeEnvRule::NonEmptyKey("STRATA_MEMORY_API"),
            RuntimeEnvRule::NonEmptyKey("STRATA_VISUAL_BROWSER_API"),
        ],
        config: AgentConfigSpec {
            label: "Strata",
            base: HomeBase::StrataHome,
            rel_dir: &["data", "agent", "home", "profiles", "web"],
            detect_rel_dir: Some(&["data", "agent"]),
            file_name: "cordis.patch.yml",
            preferred_alt_file_name: None,
            legacy_file_name: None,
            detect_mode: DetectMode::FileOrDir,
            kind: ConfigKindSpec::DshCordisYaml,
        },
        rules: &[AgentRuleSpec {
            base: HomeBase::StrataHome,
            rel_path: &["data", "agent", "home", "AGENTS.md"],
            format: RuleFormat::MarkedBlock {
                naming: RuleNaming::DoubleUnderscore,
            },
            requires_dir: None,
        }],
        hook: Some(AgentHookSpec {
            kind: AgentHookKind::DshGuard,
            base: HomeBase::StrataHome,
            rel_path: &["data", "agent", "home", "profiles", "web"],
        }),
    },
];

pub fn find_agent(id: &str) -> Option<&'static AgentSpec> {
    AGENTS.iter().find(|a| a.id == id)
}

pub fn display_name(id: &str) -> &'static str {
    if id == "cli" {
        return "CLI";
    }
    find_agent(id).map(|a| a.display_name).unwrap_or("Other")
}

pub fn default_preset(id: &str) -> Option<&'static str> {
    find_agent(id).and_then(|a| a.default_preset)
}

/// Stable privacy-safe id for unrecognized clients: slugified raw name (<=48 chars),
/// rejecting path/email delimiters (`\`, `/`, `:`, `@`) so distinct unknown hosts stay
/// separate rows without risking PII/path persistence in `metrics.jsonl`.
fn client_slug(low: &str) -> String {
    if low.contains('\\') || low.contains('/') || low.contains(':') || low.contains('@') {
        return "other".to_string();
    }
    let mut slug = String::new();
    for ch in low.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch);
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
        if slug.len() >= 48 {
            break;
        }
    }
    let trimmed = slug.trim_end_matches('-');
    if trimmed.is_empty() {
        "other".to_string()
    } else {
        trimmed.to_string()
    }
}

/// True when an id came from the canonical registry (or the `cli` pseudo-client).
pub fn client_is_known(id: &str) -> bool {
    id == "cli" || find_agent(id).is_some()
}

pub fn normalize_client(raw: &str) -> String {
    let low = raw.trim().to_ascii_lowercase();
    if low.is_empty() {
        return "other".to_string();
    }
    if low == "cli" || low == "fastsh-cli" {
        return "cli".to_string();
    }
    for agent in AGENTS {
        if agent.client_matchers.iter().any(|m| m.matches(&low)) {
            return agent.id.to_string();
        }
    }
    client_slug(&low)
}

pub fn is_static_env_key(key_upper: &str) -> bool {
    const STATIC_SUFFIXES: &[&str] = &[
        "_HOME",
        "_DIR",
        "_CONFIG",
        "_CONFIG_DIR",
        "_CONFIG_PATH",
        "_PROFILE",
        "_PATH",
        "_FILE",
        "_API_KEY",
        "_KEY",
        "_TOKEN",
        "_SECRET",
        "_URL",
        "_BASE_URL",
        "_ENDPOINT",
        "_MODEL",
        "_BIN",
        "_EXE",
    ];
    STATIC_SUFFIXES.iter().any(|s| key_upper.ends_with(s))
}

fn has_runtime_marker(vars: &[(String, String)], prefix: &str) -> bool {
    vars.iter().any(|(k, v)| {
        if v.trim().is_empty() {
            return false;
        }
        let up = k.to_ascii_uppercase();
        if !up.starts_with(prefix) || is_static_env_key(&up) {
            return false;
        }
        let rest = &up[prefix.len()..];
        rest == "REQUIRE_AUTHENTICATED_UI_BOOTSTRAP"
            || rest == "WORKSPACE_ROOT"
            || rest == "ENTRYPOINT"
            || rest == "SSE_PORT"
            || rest == "CALLER"
            || rest == "PID"
            || rest == "CI"
            || rest == "RUN_ID"
            || rest == "TRACE_ID"
            || rest == "THREAD_ID"
            || rest.starts_with("SESSION")
            || rest.starts_with("AGENT")
            || rest.starts_with("SANDBOX")
            || rest.starts_with("CLI_SESSION")
    })
}

fn matches_runtime_env_rule(vars: &[(String, String)], rule: RuntimeEnvRule) -> bool {
    match rule {
        RuntimeEnvRule::RuntimePrefix(prefix) => has_runtime_marker(vars, prefix),
        RuntimeEnvRule::ExactVal { key, val } => vars
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case(key) && v.trim() == val),
        RuntimeEnvRule::TruthyKey(key) => vars.iter().any(|(k, v)| {
            let trimmed = v.trim();
            k.eq_ignore_ascii_case(key) && !trimmed.is_empty() && trimmed != "0"
        }),
        RuntimeEnvRule::NonEmptyKey(key) => vars
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case(key) && !v.trim().is_empty()),
        RuntimeEnvRule::KeyValueContains { key, substr } => vars.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case(key) && v.to_ascii_lowercase().contains(substr)
        }),
    }
}

pub fn resolve_mcp_client_with_env(
    raw: &str,
    envs: impl IntoIterator<Item = (String, String)>,
) -> String {
    resolve_mcp_client_inner(raw, envs, None)
}

/// Like [`resolve_mcp_client_with_env`], plus an optional parent-executable fallback
/// (Issue #97) consulted only after known-name and runtime-env attribution fail:
/// precedence is known-name > runtime-env > parent-exe > slug (`other`).
/// `parent_exe_basename` is a bare executable name (e.g. `"agy.exe"`), never a path.
pub fn resolve_mcp_client_with_parent_fallback(
    raw: &str,
    envs: impl IntoIterator<Item = (String, String)>,
    parent_exe_basename: Option<&str>,
) -> String {
    resolve_mcp_client_inner(raw, envs, parent_exe_basename)
}

fn resolve_mcp_client_inner(
    raw: &str,
    envs: impl IntoIterator<Item = (String, String)>,
    parent_exe_basename: Option<&str>,
) -> String {
    let norm = normalize_client(raw);
    if client_is_known(&norm) && norm != "dsh" {
        return norm;
    }
    let vars: Vec<(String, String)> = envs.into_iter().collect();
    if norm == "dsh" {
        // Strata embeds DSH (`dsh-mcp-client`); refine to `strata` only when Strata's
        // ephemeral runtime env markers are present (never from static path vars).
        // A known clientInfo is never overridden by the parent-exe fallback.
        if let Some(strata) = find_agent("strata") {
            if strata
                .runtime_env_rules
                .iter()
                .any(|rule| matches_runtime_env_rule(&vars, *rule))
            {
                return strata.id.to_string();
            }
        }
        return norm;
    }
    for agent in AGENTS {
        if agent
            .runtime_env_rules
            .iter()
            .any(|rule| matches_runtime_env_rule(&vars, *rule))
        {
            return agent.id.to_string();
        }
    }
    if let Some(id) = parent_exe_basename.and_then(attribute_by_parent_exe) {
        return id.to_string();
    }
    norm
}

/// Maps a parent-process executable basename to an agent id (Issue #97).
/// Antigravity CLI (`agy.exe acp`) sends an MCP `clientInfo.name` matching no
/// `antigravity` matcher and only static `AGY_CLI_*` config env (deliberately not
/// runtime markers), so the immediate parent exe is the remaining signal.
/// Minimal map by design: extend only with verified parent-exe evidence.
/// Accepts a bare basename (`"agy.exe"` / `"agy"`, any case); directory
/// components, if ever passed, are stripped defensively and never retained.
pub fn attribute_by_parent_exe(exe_basename: &str) -> Option<&'static str> {
    let base = exe_basename.rsplit(['\\', '/']).next().unwrap_or("");
    let low = base.trim().to_ascii_lowercase();
    let stem = low.strip_suffix(".exe").unwrap_or(&low);
    match stem {
        "agy" => Some("antigravity"),
        _ => None,
    }
}

/// Bare basename (lowercased) of the immediate parent process executable, or
/// `None` on any lookup failure. Only the basename leaves this fn; the full
/// image path (which may contain a user profile dir) is used locally and
/// dropped, keeping metrics output privacy-safe.
#[cfg(windows)]
pub fn parent_exe_basename() -> Option<String> {
    parent_exe_os::parent_exe_basename()
}

#[cfg(not(windows))]
pub fn parent_exe_basename() -> Option<String> {
    None
}

#[cfg(windows)]
mod parent_exe_os {
    use std::ffi::{c_void, OsString};
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, QueryFullProcessImageNameW,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    /// `PROCESS_BASIC_INFORMATION` (ntdll) subset; field order/offsets per SDK.
    #[repr(C)]
    #[allow(dead_code)]
    struct ProcessBasicInformation {
        exit_status: i32,
        peb_base_address: *mut c_void,
        affinity_mask: usize,
        base_priority: i32,
        unique_process_id: usize,
        inherited_from_unique_process_id: usize,
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(
            process_handle: HANDLE,
            process_information_class: u32,
            process_information: *mut ProcessBasicInformation,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    fn parent_process_id() -> Option<u32> {
        let mut info = ProcessBasicInformation {
            exit_status: 0,
            peb_base_address: std::ptr::null_mut(),
            affinity_mask: 0,
            base_priority: 0,
            unique_process_id: 0,
            inherited_from_unique_process_id: 0,
        };
        let len = u32::try_from(std::mem::size_of::<ProcessBasicInformation>()).ok()?;
        let status = unsafe {
            NtQueryInformationProcess(
                GetCurrentProcess(),
                0, // ProcessBasicInformation
                &mut info,
                len,
                std::ptr::null_mut(),
            )
        };
        if status != 0 {
            return None;
        }
        let pid = info.inherited_from_unique_process_id;
        if pid == 0 || pid == info.unique_process_id {
            return None;
        }
        u32::try_from(pid).ok()
    }

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    pub(super) fn parent_exe_basename() -> Option<String> {
        let pid = parent_process_id()?;
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if raw.is_null() {
            return None;
        }
        let handle = OwnedHandle(raw);
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        if unsafe { QueryFullProcessImageNameW(handle.0, 0, buf.as_mut_ptr(), &mut len) } == 0 {
            buf = vec![0u16; 4096];
            len = buf.len() as u32;
            if unsafe { QueryFullProcessImageNameW(handle.0, 0, buf.as_mut_ptr(), &mut len) } == 0
            {
                return None;
            }
        }
        let full = OsString::from_wide(&buf[..len as usize]);
        let base = std::path::Path::new(&full)
            .file_name()?
            .to_str()?
            .to_ascii_lowercase();
        if base.is_empty() {
            None
        } else {
            Some(base)
        }
    }
}

static PARENT_BASENAME_CACHE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

/// One-time (cached) parent-exe basename lookup for MCP `initialize`; `None`
/// (lookup failure) keeps today's slug/`other` behavior. Feed the result to
/// [`resolve_mcp_client_with_parent_fallback`] or [`attribute_by_parent_exe`].
pub fn cached_parent_exe_basename() -> Option<String> {
    PARENT_BASENAME_CACHE
        .get_or_init(parent_exe_basename)
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn registry_has_22_unique_agents_in_canonical_order() {
        assert_eq!(AGENTS.len(), 22);
        let ids: Vec<&str> = AGENTS.iter().map(|a| a.id).collect();
        assert_eq!(
            ids,
            vec![
                "antigravity",
                "claude-code",
                "claude-desktop",
                "cursor",
                "devin",
                "windsurf",
                "codex",
                "zcode",
                "dsh",
                "grok",
                "hermes",
                "opencode",
                "muse",
                "oh-my-pi",
                "pi",
                "openclaw",
                "minimax-code",
                "kimi-code",
                "copilot-cli",
                "codebuddy",
                "qoder-cli",
                "strata",
            ]
        );

        let unique_ids: HashSet<&str> = ids.iter().copied().collect();
        assert_eq!(unique_ids.len(), 22);

        let unique_names: HashSet<&str> = AGENTS.iter().map(|a| a.display_name).collect();
        assert_eq!(unique_names.len(), 22);
    }

    #[test]
    fn no_runtime_env_rule_uses_static_env_suffix() {
        for agent in AGENTS {
            for rule in agent.runtime_env_rules {
                match *rule {
                    RuntimeEnvRule::RuntimePrefix(prefix) => {
                        let trimmed = prefix.trim_end_matches('_');
                        assert!(
                            !is_static_env_key(&prefix.to_ascii_uppercase())
                                && !is_static_env_key(&trimmed.to_ascii_uppercase()),
                            "agent {} has static-looking RuntimePrefix {prefix}",
                            agent.id
                        );
                    }
                    RuntimeEnvRule::ExactVal { key, .. }
                    | RuntimeEnvRule::TruthyKey(key)
                    | RuntimeEnvRule::NonEmptyKey(key)
                    | RuntimeEnvRule::KeyValueContains { key, .. } => {
                        assert!(
                            !is_static_env_key(&key.to_ascii_uppercase()),
                            "agent {} has static env rule key {key}",
                            agent.id
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn resolve_mcp_client_ignores_static_vars_and_detects_runtime_vars() {
        let static_only = vec![
            ("CODEX_HOME".to_string(), "C:\\codex".to_string()),
            ("CLAUDE_CONFIG_DIR".to_string(), "C:\\claude-cfg".to_string()),
            ("HERMES_HOME".to_string(), "C:\\hermes".to_string()),
            ("GROK_API_KEY".to_string(), "sk-test".to_string()),
            ("OPENCODE_CONFIG".to_string(), "opencode.json".to_string()),
            ("PI_CODING_AGENT_DIR".to_string(), "C:\\pi".to_string()),
            ("PI_CODING_AGENT".to_string(), "0".to_string()),
            ("CLAUDECODE".to_string(), "0".to_string()),
            ("CURSOR_CONFIG_PATH".to_string(), "mcp.json".to_string()),
            ("OPENCLAW_STATE_DIR".to_string(), "C:\\openclaw".to_string()),
            ("MINIMAX_DATA_DIR".to_string(), "C:\\minimax".to_string()),
            ("KIMI_CODE_HOME".to_string(), "C:\\kimi".to_string()),
            ("COPILOT_HOME".to_string(), "C:\\copilot".to_string()),
            ("WORKBUDDY_CONFIG_DIR".to_string(), "C:\\workbuddy".to_string()),
            ("CODEBUDDY_CONFIG_DIR".to_string(), "C:\\codebuddy".to_string()),
            ("QODER_CONFIG_DIR".to_string(), "C:\\qoder".to_string()),
            ("STRATA_HOME".to_string(), "C:\\strata".to_string()),
            ("STRATA_HARNESS_DIR".to_string(), "C:\\strata\\harness".to_string()),
            ("STRATA_UPDATE_PAUSE_FILE".to_string(), "C:\\strata\\pause".to_string()),
            ("MAVIS_DATA_DIR".to_string(), "C:\\mavis".to_string()),
            ("OPENCLAW_CONFIG_PATH".to_string(), "C:\\oc.json".to_string()),
            ("OPENCLAW_WORKSPACE_DIR".to_string(), "C:\\oc-ws".to_string()),
            // User-set profile selectors are static across all agents, never runtime markers.
            ("DSH_PROFILE".to_string(), "desktop".to_string()),
            ("OMP_PROFILE".to_string(), "work".to_string()),
            ("MINIMAX_PROFILE".to_string(), "work".to_string()),
            ("OPENCLAW_PROFILE".to_string(), "work".to_string()),
        ];
        assert_eq!(resolve_mcp_client_with_env("", static_only), "other");

        for (key, expected) in [
            ("OPENCLAW_SESSION_ID", "openclaw"),
            ("MINIMAX_SESSION_ID", "minimax-code"),
            ("KIMI_CODE_SESSION_ID", "kimi-code"),
            ("COPILOT_SESSION_ID", "copilot-cli"),
            ("WORKBUDDY_SESSION_ID", "codebuddy"),
            ("CODEBUDDY_SESSION_ID", "codebuddy"),
            ("QODER_SESSION_ID", "qoder-cli"),
            ("STRATA_SESSION_ID", "strata"),
            ("STRATA_MEMORY_API", "strata"),
            ("STRATA_VISUAL_BROWSER_API", "strata"),
        ] {
            assert_eq!(
                resolve_mcp_client_with_env("", vec![(key.to_string(), "s1".to_string())]),
                expected
            );
        }

        // Strata embeds DSH (`dsh-mcp-client`): refine `"dsh"` to `"strata"` only on ephemeral
        // runtime markers, never from static path vars like `STRATA_HOME`.
        assert_eq!(
            resolve_mcp_client_with_env(
                "dsh-mcp-client",
                vec![("STRATA_MEMORY_API".to_string(), "http://127.0.0.1:41234".to_string())],
            ),
            "strata"
        );
        assert_eq!(
            resolve_mcp_client_with_env(
                "dsh-mcp-client",
                vec![("STRATA_HOME".to_string(), "C:\\Users\\demo\\.strata".to_string())],
            ),
            "dsh"
        );

        assert_eq!(
            resolve_mcp_client_with_env(
                "",
                vec![("CLAUDE_CODE_ENTRYPOINT".to_string(), "cli".to_string())],
            ),
            "claude-code"
        );
        assert_eq!(
            resolve_mcp_client_with_env(
                "",
                vec![("CODEX_THREAD_ID".to_string(), "t1".to_string())],
            ),
            "codex"
        );
        assert_eq!(
            resolve_mcp_client_with_env(
                "",
                vec![("PI_CODING_AGENT".to_string(), "1".to_string())],
            ),
            "pi"
        );
        // OpenMP runtime vars (`OMP_NUM_THREADS`) must NOT trigger Oh-My-Pi attribution; runtime session vars DO.
        assert_eq!(
            resolve_mcp_client_with_env(
                "",
                vec![
                    ("OMP_NUM_THREADS".to_string(), "8".to_string()),
                    ("OMP_PROC_BIND".to_string(), "true".to_string()),
                ],
            ),
            "other"
        );
        assert_eq!(
            resolve_mcp_client_with_env(
                "",
                vec![("OMP_SESSION_ID".to_string(), "abc".to_string())],
            ),
            "oh-my-pi"
        );
        assert_eq!(
            resolve_mcp_client_with_env(
                "",
                vec![(
                    "CHROME_DEVTOOLS_MCP_JS".to_string(),
                    "C:\\tools\\Antigravity\\mcp.js".to_string()
                )],
            ),
            "antigravity"
        );
    }

    #[test]
    fn client_normalization_precedence_and_helpers() {
        assert_eq!(normalize_client("Claude Code"), "claude-code");
        assert_eq!(normalize_client("claude_code_cli"), "claude-code");
        assert_eq!(normalize_client("Claude Desktop"), "claude-desktop");
        assert_eq!(normalize_client("agy"), "antigravity");
        assert_eq!(normalize_client("agy-cli"), "antigravity");
        assert_eq!(normalize_client("fastsh-cli"), "cli");
        assert_eq!(normalize_client("omp"), "oh-my-pi");
        assert_eq!(normalize_client("oh-my-pi"), "oh-my-pi");
        assert_eq!(normalize_client("omp-cli"), "oh-my-pi");
        assert_eq!(normalize_client("OpenClaw"), "openclaw");
        assert_eq!(normalize_client("mcode"), "minimax-code");
        assert_eq!(normalize_client("MiniMax Code"), "minimax-code");
        assert_eq!(normalize_client("kimi"), "kimi-code");
        assert_eq!(normalize_client("Kimi Code"), "kimi-code");
        assert_eq!(normalize_client("copilot"), "copilot-cli");
        assert_eq!(normalize_client("GitHub Copilot CLI"), "copilot-cli");
        // Copilot in IDEs (VS Code / JetBrains) must not be attributed to Copilot CLI.
        assert_eq!(normalize_client("GitHub Copilot"), "github-copilot");
        assert_eq!(normalize_client("github-copilot-chat"), "github-copilot-chat");
        // Other MiniMax products are not MiniMax Code.
        assert_eq!(normalize_client("MiniMax Agent"), "minimax-agent");
        assert_eq!(normalize_client("WorkBuddy"), "codebuddy");
        assert_eq!(normalize_client("CodeBuddy"), "codebuddy");
        assert_eq!(normalize_client("qodercli"), "qoder-cli");
        assert_eq!(normalize_client("Qoder CLI"), "qoder-cli");
        assert_eq!(normalize_client("Strata"), "strata");
        assert_eq!(normalize_client("strata-desktop"), "strata");
        assert_eq!(normalize_client("unknown-host"), "unknown-host");
        // Privacy guard: path/email-like clientInfo strings must collapse to "other".
        assert_eq!(normalize_client(r"C:\Users\Demo\agent"), "other");
        assert_eq!(normalize_client("/home/demo/bot"), "other");
        assert_eq!(normalize_client("dev@example.com"), "other");

        assert_eq!(display_name("cli"), "CLI");
        assert_eq!(display_name("codex"), "Codex CLI");
        assert_eq!(display_name("openclaw"), "OpenClaw");
        assert_eq!(display_name("minimax-code"), "MiniMax Code");
        assert_eq!(display_name("kimi-code"), "Kimi Code");
        assert_eq!(display_name("copilot-cli"), "Copilot CLI");
        assert_eq!(display_name("codebuddy"), "CodeBuddy");
        assert_eq!(display_name("qoder-cli"), "Qoder CLI");
        assert_eq!(display_name("strata"), "Strata");
        assert_eq!(display_name("missing"), "Other");

        assert_eq!(default_preset("antigravity"), Some("gemini"));
        assert_eq!(default_preset("claude-code"), Some("claude"));
        assert_eq!(default_preset("claude-desktop"), Some("claude"));
        assert_eq!(default_preset("codex"), Some("chatgpt"));
        assert_eq!(default_preset("cursor"), None);

        assert_eq!(
            find_agent("zcode").unwrap().config.detect_rel_dir,
            Some(&[".zcode"][..])
        );
        assert_eq!(
            find_agent("opencode").unwrap().config.preferred_alt_file_name,
            Some("opencode.jsonc")
        );
    }

    #[test]
    fn parent_exe_fallback_attributes_agy_only_after_name_and_env() {
        // Issue #97: `agy.exe acp` clientInfo matches no antigravity matcher and its
        // env carries only static AGY_CLI_* config vars (not runtime markers).
        let agy_config_env = vec![
            (
                "AGY_CLI_AUTO_COMPACT_OVERRIDE".to_string(),
                "1".to_string(),
            ),
            ("AGY_CLI_DISABLE_AUTO_UPDATE".to_string(), "1".to_string()),
        ];
        // Invariant 1: unknown clientInfo + AGY_CLI_*-only env + parent agy.exe.
        assert_eq!(
            resolve_mcp_client_with_parent_fallback(
                "acp",
                agy_config_env.clone(),
                Some("agy.exe")
            ),
            "antigravity"
        );
        assert_eq!(
            resolve_mcp_client_with_parent_fallback("", agy_config_env.clone(), Some("agy")),
            "antigravity"
        );
        // Static AGY_CLI_* config vars alone still do NOT attribute (no weakening
        // of has_runtime_marker); without a parent this keeps today's behavior.
        assert_eq!(resolve_mcp_client_with_env("acp", agy_config_env.clone()), "acp");
        assert_eq!(resolve_mcp_client_with_env("", agy_config_env.clone()), "other");
        assert_eq!(
            resolve_mcp_client_with_parent_fallback("acp", agy_config_env.clone(), None),
            "acp"
        );
        // Invariant 2: recognized clientInfo wins over parent fallback.
        assert_eq!(
            resolve_mcp_client_with_parent_fallback(
                "claude-code",
                agy_config_env.clone(),
                Some("agy.exe")
            ),
            "claude-code"
        );
        assert_eq!(
            resolve_mcp_client_with_parent_fallback(
                "dsh-mcp-client",
                agy_config_env.clone(),
                Some("agy.exe")
            ),
            "dsh"
        );
        // Invariant 2: runtime env wins over parent fallback.
        assert_eq!(
            resolve_mcp_client_with_parent_fallback(
                "acp",
                vec![("CODEX_THREAD_ID".to_string(), "t1".to_string())],
                Some("agy.exe"),
            ),
            "codex"
        );
        // Invariant 3: non-matching parent / lookup failure keeps slug/other.
        assert_eq!(
            resolve_mcp_client_with_parent_fallback(
                "acp",
                agy_config_env,
                Some("cargo.exe")
            ),
            "acp"
        );
        assert_eq!(
            resolve_mcp_client_with_parent_fallback("", Vec::new(), Some("cargo.exe")),
            "other"
        );
        assert_eq!(
            resolve_mcp_client_with_parent_fallback("", Vec::new(), None),
            "other"
        );
    }

    #[test]
    fn attribute_by_parent_exe_map_is_minimal() {
        assert_eq!(attribute_by_parent_exe("agy.exe"), Some("antigravity"));
        assert_eq!(attribute_by_parent_exe("agy"), Some("antigravity"));
        assert_eq!(attribute_by_parent_exe("AGY.EXE"), Some("antigravity"));
        assert_eq!(attribute_by_parent_exe("Agy"), Some("antigravity"));
        assert_eq!(
            attribute_by_parent_exe(r"C:\Users\demo\agy.exe"),
            Some("antigravity")
        );
        assert_eq!(attribute_by_parent_exe("agyfoo.exe"), None);
        assert_eq!(attribute_by_parent_exe("notagy.exe"), None);
        assert_eq!(attribute_by_parent_exe("cargo.exe"), None);
        assert_eq!(attribute_by_parent_exe(""), None);
        assert_eq!(attribute_by_parent_exe(".exe"), None);
    }

    #[test]
    fn parent_exe_basename_lookup_does_not_panic() {
        // Smoke: on the test host the parent is the cargo harness; any result
        // (Some basename or None on failure) is acceptable — must never panic
        // and must never surface a full path.
        if let Some(base) = parent_exe_basename() {
            assert!(!base.contains('\\') && !base.contains('/'));
        }
    }
}
