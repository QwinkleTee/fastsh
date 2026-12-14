//! Oh My Pi 19.x: keep a typed MCP entry as the launch contract, but use one
//! user extension rather than OMP's discoverable (bash-command) MCP transport.
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{atomic_write_text, ensure_backup};

pub(super) const ID: &str = "oh-my-pi";
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Installation {
    #[serde(rename = "fastsh-omp-v1")]
    server: Value,
    created_server: bool,
    created_map: bool,
    created_list: bool,
    module_sha256: Option<String>,
}

pub(super) enum Change {
    Applied,
    Preserved(&'static str),
}

pub(super) fn extension(config: &Path) -> PathBuf {
    config.with_file_name("extensions").join("fastsh-tools.ts")
}

fn read(path: &Path) -> Result<Option<String>, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Ok(m) if m.is_file() => fs::read_to_string(path)
            .map(Some)
            .map_err(|e| format!("reading {}: {e}", path.display())),
        Ok(_) => Err(format!("not a regular file: {}", path.display())),
        Err(e) => Err(format!("checking {}: {e}", path.display())),
    }
}

fn receipt(config: &Path) -> PathBuf {
    config.with_file_name(".fastsh-omp.json")
}

fn digest(body: &str) -> Result<String, String> {
    crate::hash_ops::sha256_bytes(body.as_bytes()).map_err(|e| e.to_string())
}

// Detect edited, missing and unowned files. A managed heading on a user
// extension is not enough to claim ownership of it or a disabledServers entry.
fn managed(receipt: &str, module: Option<&str>) -> Option<Installation> {
    let state: Installation = serde_json::from_str(receipt).ok()?;
    let checksum = module.map(digest).transpose().ok()?;
    (state.module_sha256 == checksum && state.server.is_object()).then_some(state)
}

fn module(server: &Value) -> Result<String, String> {
    // The router supplies the actual schemas; no child starts on discovery.
    let tools = crate::FastshMcp::tool_router().list_all();
    let tools = serde_json::to_string(&tools).map_err(|e| e.to_string())?;
    let saved = json!({ "server": server });
    Ok(format!(
        "// Managed by fastsh: Oh My Pi tools v1\nconst installation = {saved};\nconst tools = {tools};\n{}",
        include_str!("omp_tools.ts")
    ))
}

fn config_object(raw: Option<&str>) -> Result<Value, String> {
    // OMP reads the override lists with JSON.parse, not a JSONC parser. Never
    // silently discard comments or install only half of the integration.
    let value: Value = match raw {
        Some(s) if !s.trim().is_empty() => serde_json::from_str(s)
            .map_err(|e| format!("OMP needs a valid JSON mcp.json: {e}"))?,
        _ => json!({}),
    };
    if !value.is_object() || value.get("mcpServers").is_some_and(|v| !v.is_object()) {
        return Err("expected an OMP object with an optional mcpServers object".into());
    }
    for key in ["disabledServers", "enabledServers"] {
        if let Some(list) = value.get(key) {
            if !list.as_array().is_some_and(|xs| xs.iter().all(Value::is_string)) {
                return Err(format!("expected an array of strings in {key}"));
            }
        }
    }
    Ok(value)
}

fn listed(config: &Value, key: &str) -> bool {
    config[key].as_array().is_some_and(|xs| xs.iter().any(|v| v == "fastsh"))
}

impl Installation {
    fn matches(&self, config: &Value) -> bool {
        config["mcpServers"]["fastsh"] == self.server
            && listed(config, "disabledServers") == self.module_sha256.is_some()
            && !listed(config, "enabledServers")
    }
}

pub(super) fn configured(path: &Path, raw: &str) -> bool {
    let Ok(config) = config_object(Some(raw)) else {
        return false;
    };
    if !listed(&config, "disabledServers") {
        return config["mcpServers"]["fastsh"].is_object()
            && config["mcpServers"]["fastsh"]["enabled"] != false;
    }
    let Ok(Some(module)) = read(&extension(path)) else {
        return false;
    };
    read(&receipt(path))
        .ok()
        .flatten()
        .and_then(|s| managed(&s, Some(&module)))
        .is_some_and(|state| state.matches(&config))
}

// The default PI_CODING_AGENT_DIR override can belong to either CLI. Do not
// let a plain Pi upsert/uninstall strip a typed, disabled or custom OMP entry.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Profile {
    Omp,
    Pi,
    Empty,
    Unknown,
}

pub(super) fn profile(homes: &super::HomePaths) -> Profile {
    let path = homes.omp_agent_home.join("mcp.json");
    if receipt(&path).exists() || extension(&path).exists() {
        return Profile::Omp;
    }
    let Ok(text) = read(&path) else { return Profile::Unknown };
    let Ok(config) = config_object(text.as_deref()) else { return Profile::Unknown };
    if listed(&config, "disabledServers") || listed(&config, "enabledServers") {
        return Profile::Omp;
    }
    let Some(entry) = config["mcpServers"].get("fastsh") else {
        let Ok(raw) = read(&path.with_file_name(".mcp.json")) else { return Profile::Unknown };
        return match config_object(raw.as_deref()) {
            Ok(v) if !compat_conflict(&v) => Profile::Empty,
            _ => Profile::Unknown,
        };
    };
    if entry["type"] == "stdio" {
        return Profile::Omp;
    }
    let command = homes.installed_binary();
    #[cfg(windows)]
    let command = super::msix_physical_path(homes, &command).unwrap_or(command);
    let args = entry["args"].as_array().map(Vec::as_slice);
    let standard = matches!(args, Some([mcp]) if mcp == "mcp")
        || matches!(args, Some([mcp, flag, root]) if mcp == "mcp" && flag == "--root"
            && root.as_str().is_some_and(|v| Path::new(v).is_absolute()));
    if standard && entry.as_object().is_some_and(|m| m.len() == 2)
        && entry["command"] == json!(command)
    {
        Profile::Pi
    } else {
        Profile::Unknown
    }
}

fn compat_conflict(config: &Value) -> bool {
    config["mcpServers"].get("fastsh").is_some()
        || config["servers"].get("fastsh").is_some()
        || listed(config, "enabledServers")
        || listed(config, "disabledServers")
}

// Each write is atomic. If a later step fails, restore our own unchanged
// writes in reverse order, never an unrelated concurrent edit.
type Edit<'a> = (&'a Path, Option<&'a str>, Option<&'a str>);

fn replace((path, before, after): Edit<'_>) -> Result<(), String> {
    if read(path)?.as_deref() != before {
        return Err(format!("{} changed during installation; retry", path.display()));
    }
    if before == after {
        return Ok(());
    }
    match after {
        Some(text) => atomic_write_text(path, text),
        None => fs::remove_file(path).map_err(|e| e.to_string()),
    }
}

fn commit(edits: &[Edit<'_>]) -> Result<(), String> {
    for (i, edit) in edits.iter().enumerate() {
        if let Err(e) = replace(*edit) {
            for &(path, before, after) in edits[..i].iter().rev() {
                if before != after {
                    replace((path, after, before)).map_err(|err| format!("{e}; rollback: {err}"))?;
                }
            }
            return Err(e);
        }
    }
    Ok(())
}

fn formatted(value: &Value) -> Result<String, String> {
    let json = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    Ok(format!("{json}\n"))
}

pub(super) fn install(
    path: &Path,
    command: &Path,
    args: &[String],
    essential: bool,
    dry_run: bool,
) -> Result<Change, String> {
    let file = extension(path);
    for other in ["js", "mjs", "mts", "cjs", "cts", ""] {
        if file.with_extension(other).try_exists().map_err(|e| e.to_string())? {
            return Ok(Change::Preserved("another fastsh-tools extension exists"));
        }
    }
    let record = receipt(path);
    let old_record = read(&record)?;
    let old_module = read(&file)?;
    let old_config = read(path)?;
    let mut config = config_object(old_config.as_deref())?;
    let current = config["mcpServers"].get("fastsh");
    if current.is_none() {
        let compat = read(&path.with_file_name(".mcp.json"))?;
        let compat = config_object(compat.as_deref())?;
        if compat_conflict(&compat) {
            return Ok(Change::Preserved("user fastsh entry in .mcp.json"));
        }
    }
    if !command.is_absolute() {
        return Err("OMP requires an absolute fastsh executable path".into());
    }
    let command = command.to_str().ok_or("OMP requires a Unicode fastsh path")?;
    let mut server = json!({"type": "stdio", "command": command, "args": args, "enabled": true});
    // A plain reinstall must never silently lift a previously installed --root.
    if args.len() == 1 {
        if let Some([sub, flag, root]) = current.and_then(|v| v["args"].as_array()).map(Vec::as_slice) {
            if sub == "mcp" && flag == "--root" && root.as_str().is_some_and(|s| Path::new(s).is_absolute()) {
                server["args"] = json!([sub, flag, root]);
            }
        }
    }
    let mut state = if let Some(text) = &old_record {
        let Some(mut saved) = managed(text, old_module.as_deref()) else {
            return Ok(Change::Preserved("edited OMP receipt or fastsh-tools.ts"));
        };
        if !saved.matches(&config) || (!saved.created_server && saved.server != server) {
            return Ok(Change::Preserved("fastsh MCP entry or enable/disable policy changed"));
        }
        if saved.module_sha256.is_some() && !essential {
            return Ok(Change::Preserved("existing essential tools; confirm 19.x with --omp-essential"));
        }
        if saved.module_sha256.is_none() {
            saved.created_list = config.get("disabledServers").is_none();
        }
        saved.server = server;
        saved
    } else {
        if old_module.is_some() {
            return Ok(Change::Preserved("user-owned fastsh-tools.ts"));
        }
        if listed(&config, "disabledServers") || listed(&config, "enabledServers") {
            return Ok(Change::Preserved("existing fastsh enable/disable override"));
        }
        // Reuse the old installer's exact stdio shape without claiming it.
        if current.is_some_and(|v| *v != server) {
            return Ok(Change::Preserved("custom or disabled fastsh MCP entry"));
        }
        if current.is_some() && !essential {
            return Ok(Change::Applied);
        }
        Installation {
            server,
            created_server: current.is_none(),
            created_map: config.get("mcpServers").is_none(),
            created_list: config.get("disabledServers").is_none(),
            module_sha256: None,
        }
    };
    if dry_run {
        return Ok(Change::Applied);
    }
    let new_module = essential.then(|| module(&state.server)).transpose()?;
    state.module_sha256 = new_module.as_deref().map(digest).transpose()?;
    let new_record = serde_json::to_string(&state).map_err(|e| e.to_string())?;
    let replacement = if state.matches(&config) {
        None
    } else {
        config["mcpServers"]["fastsh"] = state.server;
        if essential && !listed(&config, "disabledServers") {
            let list = config.as_object_mut().unwrap().entry("disabledServers").or_insert_with(|| json!([]));
            list.as_array_mut().unwrap().push(json!("fastsh"));
        }
        ensure_backup(path)?;
        Some(formatted(&config)?)
    };
    // The extension remains inert until mcp.json agrees with the launch data.
    commit(&[
        (&file, old_module.as_deref(), new_module.as_deref()),
        (&record, old_record.as_deref(), Some(&new_record)),
        (path, old_config.as_deref(), replacement.as_deref().or(old_config.as_deref())),
    ])?;
    Ok(Change::Applied)
}

pub(super) fn uninstall(path: &Path, dry_run: bool) -> Result<Change, String> {
    let file = extension(path);
    let record = receipt(path);
    let Some(text) = read(&record)? else {
        return Ok(Change::Preserved("no managed OMP installation"));
    };
    let module = read(&file)?;
    let Some(state) = managed(&text, module.as_deref()) else {
        return Ok(Change::Preserved("edited OMP receipt or fastsh-tools.ts"));
    };
    let raw = read(path)?;
    let mut config = config_object(raw.as_deref())?;
    let matches = state.matches(&config);
    // A changed entry may reflect a new root or an intentional disable. Do
    // not lift that policy or discard the bridge and its proof of ownership.
    if !matches && module.is_some() && listed(&config, "disabledServers") {
        return Ok(Change::Preserved(
            "fastsh server or policy changed; review mcp.json, fastsh-tools.ts and .fastsh-omp.json together",
        ));
    }
    if dry_run {
        return Ok(Change::Applied);
    }
    let replacement = if matches {
        if state.created_server {
            let servers = config["mcpServers"].as_object_mut().unwrap();
            servers.remove("fastsh");
            if state.created_map && servers.is_empty() {
                config.as_object_mut().unwrap().remove("mcpServers");
            }
        }
        if module.is_some() {
            let disabled = config["disabledServers"].as_array_mut().unwrap();
            // Remove one entry, not the list or a second user-added disable.
            if let Some(i) = disabled.iter().rposition(|v| v == "fastsh") {
                disabled.remove(i);
            }
            if state.created_list && disabled.is_empty() {
                config.as_object_mut().unwrap().remove("disabledServers");
            }
        }
        ensure_backup(path)?;
        Some(formatted(&config)?)
    } else {
        // Keep user-modified settings and policy.
        None
    };
    commit(&[
        (path, raw.as_deref(), replacement.as_deref().or(raw.as_deref())),
        (&file, module.as_deref(), None),
        (&record, Some(&text), None),
    ])?;
    Ok(Change::Applied)
}

// Only a known standalone OMP installation is eligible for automatic activation.
// Do not execute a PATH result, evaluate a shim or infer a version from stale
// profile files. All other layouts keep native MCP unless explicitly requested.
#[cfg(windows)]
pub(super) fn standalone_v19(local: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FFI_SIGNATURE,
        VS_FIXEDFILEINFO,
    };

    let expected = local.join("omp").join("omp.exe");
    if !expected.is_absolute() || !expected.is_file() || expected.is_symlink() {
        return false;
    }
    let Some(search) = std::env::var_os("PATH") else { return false };
    let mut found = false;
    for dir in std::env::split_paths(&search) {
        if !dir.is_absolute() {
            return false;
        }
        if ["omp.cmd", "omp.com", "omp.bat", "omp.ps1"].iter().any(|s| dir.join(s).is_file()) {
            return false;
        }
        let exe = dir.join("omp.exe");
        if exe.is_file() {
            found = crate::shell::paths_equal_ci(&exe, &expected);
            break;
        }
    }
    if !found {
        return false;
    }
    let path: Vec<_> = expected.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: the UTF-16 path and query are terminated. The resource buffer
    // remains alive until the root block has been checked and copied.
    unsafe {
        let size = GetFileVersionInfoSizeW(path.as_ptr(), std::ptr::null_mut());
        if !(1..=1024 * 1024).contains(&size) {
            return false;
        }
        let mut data = vec![0u8; size as usize];
        if GetFileVersionInfoW(path.as_ptr(), 0, size, data.as_mut_ptr().cast()) == 0 {
            return false;
        }
        let mut root = std::ptr::null_mut();
        let mut len = 0;
        if VerQueryValueW(data.as_ptr().cast(), [92u16, 0].as_ptr(), &mut root, &mut len) == 0
            || root.is_null()
            || (len as usize) < size_of::<VS_FIXEDFILEINFO>()
        {
            return false;
        }
        let info = root.cast::<VS_FIXEDFILEINFO>().read_unaligned();
        info.dwSignature == VS_FFI_SIGNATURE as u32
            && info.dwFileVersionMS >> 16 == 19
            && info.dwProductVersionMS >> 16 == 19
    }
}
