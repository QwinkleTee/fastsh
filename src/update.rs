//! Explicit opt-in self-updater (`fastsh update [--check]`).
//!
//! Security & reliability invariants:
//! - Strictly opt-in via `fastsh update [--check]` (zero background network calls).
//! - Enforces `SsrfPolicy::Strict` + live env/WinINET proxy support via `web::client_for_strict_url`.
//! - Pins HTTPS downloads strictly to official GitHub release hosts on every hop/redirect.
//! - Verifies downloaded binary SHA-256 against `SHA256SUMS.txt` via Windows CNG (`hash_ops`)
//!   BEFORE swapping the live executable.
//! - Refuses to overwrite dev build trees (`target\debug`, `target\release`) or package-manager
//!   managed paths (`scoop`, `winget`, `WindowsApps`).
//! - Performs Windows rename-while-running atomic swap (`exe -> exe.old.<pid>`, `tmp -> exe`)
//!   with automatic rollback on failure, and sweeps leftover `.old.*`/`.tmp.*` files.

use std::fs::{self, File};
use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use reqwest::header::{ACCEPT, AUTHORIZATION, LOCATION};
use reqwest::{StatusCode, Url};
use serde::Deserialize;

use crate::{hash_ops, web};

const RELEASES_LATEST_URL: &str = "https://api.github.com/repos/QwinkleTee/fastsh/releases/latest";
const MAX_METADATA_BYTES: usize = 512 * 1024;
const MAX_BINARY_BYTES: usize = 64 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const UPDATE_TIMEOUT_SECS: u64 = 60;

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

fn current_asset_name() -> Result<&'static str, String> {
    if cfg!(target_arch = "x86_64") {
        Ok("fastsh-windows-x86_64.exe")
    } else if cfg!(target_arch = "aarch64") {
        Ok("fastsh-windows-arm64.exe")
    } else {
        Err(format!(
            "unsupported CPU architecture '{}' for prebuilt Windows release assets",
            std::env::consts::ARCH
        ))
    }
}

fn is_pinned_github_url(url: &Url) -> bool {
    if url.scheme() != "https" {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let low = host.trim_end_matches('.').to_ascii_lowercase();
    matches!(
        low.as_str(),
        "api.github.com"
            | "github.com"
            | "release-assets.githubusercontent.com"
            | "objects.githubusercontent.com"
    )
}

fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    // Strip pre-release / build metadata only for checking strict stable releases:
    // reject pre-releases (`-rc.1`, `-beta`) from auto-updating stable builds.
    if trimmed.contains('-') {
        return None;
    }
    let core = trimmed.split('+').next().unwrap_or(trimmed);
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn parse_sha256_for_asset(sums_text: &str, asset_name: &str) -> Result<String, String> {
    for raw_line in sums_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hex) = parts.next() else { continue };
        let Some(name_raw) = parts.next() else { continue };
        let name = name_raw.trim_start_matches('*');
        if name.eq_ignore_ascii_case(asset_name) {
            if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "invalid SHA-256 entry for '{asset_name}' in SHA256SUMS.txt"
                ));
            }
            return Ok(hex.to_ascii_lowercase());
        }
    }
    Err(format!(
        "SHA256SUMS.txt does not contain a checksum entry for '{asset_name}'"
    ))
}

fn check_updatable_exe_path(exe_path: &Path) -> Result<(), String> {
    let lower = exe_path
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('/', "\\");
    if lower.contains("\\target\\debug\\") || lower.contains("\\target\\release\\") {
        return Err(format!(
            "refusing to self-update a Cargo build artifact ({}). Install via `fastsh install` or rebuild with `cargo build --release --locked`.",
            exe_path.display()
        ));
    }
    if lower.contains("\\scoop\\") {
        return Err(format!(
            "fastsh appears to be managed by Scoop ({}). Run `scoop update fastsh` instead.",
            exe_path.display()
        ));
    }
    if lower.contains("\\windowsapps\\") || lower.contains("\\winget\\") {
        return Err(format!(
            "fastsh appears to be managed by winget/MSIX ({}). Run `winget upgrade fastsh` instead.",
            exe_path.display()
        ));
    }
    Ok(())
}

fn regular_binary(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| {
        m.is_file() && !crate::shell::fence::is_reparse_or_symlink(&m)
    })
}

// The legacy .exe.tmp.<pid> / .exe.old.<pid> naming convention belongs
// only to an .exe destination; a differently named sibling must not claim it.
fn owns_pid_names(exe_path: &Path) -> bool {
    exe_path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case(std::ffi::OsStr::new("exe")))
        && regular_binary(exe_path)
}

fn remove_unlocked_artifact(path: &Path) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FileDispositionInfo, SetFileInformationByHandle, DELETE, FILE_DISPOSITION_INFO,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    };

    // Do not remove a running image, active staging file, or link. Even an
    // existing reader that permits shared deletion should block this sweep.
    let Ok(file) = File::options().access_mode(DELETE | FILE_READ_ATTRIBUTES).share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path) else { return };
    if !file.metadata().is_ok_and(|m| m.is_file() && !crate::shell::fence::is_reparse_or_symlink(&m)) {
        return;
    }
    // Retire exactly the checked file. Do not reopen the name or override
    // read-only/image protection; any failure leaves replacement fail-closed.
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(), FileDispositionInfo, std::ptr::from_ref(&info).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        );
    }
}

/// Only retire the colliding backup from a previous use of our PID. The new
/// temporary file is already staged and must not be included in this sweep.
pub(crate) fn prepare_install_swap(exe_path: &Path) {
    if owns_pid_names(exe_path) {
        remove_unlocked_artifact(&exe_path.with_extension(format!("exe.old.{}", std::process::id())));
    }
}

/// Best-effort sweep of leftover `fastsh.exe.old.<pid>` and `fastsh.exe.tmp.<pid>` artifacts.
pub(crate) fn cleanup_stale_exe_artifacts(exe_path: &Path) {
    // A failed rollback can leave the backup as the only recoverable binary.
    if !regular_binary(exe_path) {
        return;
    }
    let Some(dir) = exe_path.parent() else {
        return;
    };
    let Some(stem_file) = exe_path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let prefix_old = format!("{}.old.", stem_file.to_ascii_lowercase());
    let prefix_tmp = format!("{}.tmp.", stem_file.to_ascii_lowercase());
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let Some(suffix) = name.strip_prefix(&prefix_old).or_else(|| name.strip_prefix(&prefix_tmp)) else {
            continue;
        };
        if suffix.starts_with('0') || !suffix.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = suffix.parse::<u32>() else { continue };
        if pid == std::process::id() || owner_exited(pid) {
            remove_unlocked_artifact(&entry.path());
        }
    }
}

fn owner_exited(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_INVALID_PARAMETER};
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    // An active peer can briefly close a staged file during verification.
    // Skip it on access denied or any other inconclusive result.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return unsafe { GetLastError() } == ERROR_INVALID_PARAMETER;
    }
    drop(crate::runner_win::OwnedHandle(handle));
    false
}

async fn pinned_get(url_str: &str, accept: &str, send_auth: bool) -> Result<reqwest::Response, String> {
    let token = if send_auth {
        std::env::var("GITHUB_TOKEN")
            .ok()
            .or_else(|| std::env::var("GH_TOKEN").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    let mut cur_url = Url::parse(url_str).map_err(|e| format!("invalid URL '{url_str}': {e}"))?;
    let timeout = Duration::from_secs(UPDATE_TIMEOUT_SECS);
    for hops in 0..=MAX_REDIRECTS {
        if !is_pinned_github_url(&cur_url) {
            return Err(format!(
                "refusing non-GitHub update URL '{}'",
                cur_url.as_str()
            ));
        }
        let (_, client) = web::client_for_strict_url(cur_url.as_str(), None).await?;
        let mut req = client
            .get(cur_url.clone())
            .header(ACCEPT, accept)
            .timeout(timeout);
        // Only send GitHub auth token to api.github.com / github.com, never to redirected blob storage.
        if let Some(ref tok) = token {
            if matches!(
                cur_url.host_str().map(|h| h.to_ascii_lowercase()).as_deref(),
                Some("api.github.com" | "github.com")
            ) {
                req = req.header(AUTHORIZATION, format!("Bearer {tok}"));
            }
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("request to {} failed: {e}", cur_url.as_str()))?;
        if resp.status().is_redirection() && resp.status() != StatusCode::NOT_MODIFIED {
            if hops >= MAX_REDIRECTS {
                return Err("too many redirects while fetching update".to_string());
            }
            let Some(loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()) else {
                return Err("redirect missing Location header".to_string());
            };
            cur_url = cur_url
                .join(loc)
                .map_err(|e| format!("invalid redirect '{loc}': {e}"))?;
            continue;
        }
        if !resp.status().is_success() {
            return Err(format!(
                "GitHub returned HTTP {} for {}",
                resp.status().as_u16(),
                cur_url.as_str()
            ));
        }
        return Ok(resp);
    }
    Err("too many redirects while fetching update".to_string())
}

async fn read_bounded_bytes(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("download read error: {e}"))?
    {
        if buf.len() + chunk.len() > max_bytes {
            return Err(format!("download exceeded safety cap ({max_bytes} bytes)"));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn stream_download_to_file(
    mut resp: reqwest::Response,
    dst: &Path,
    max_bytes: usize,
) -> Result<usize, String> {
    let mut file = File::create(dst)
        .map_err(|e| format!("failed to create temp file '{}': {e}", dst.display()))?;
    let mut total = 0usize;
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("download read error: {e}"))?
    {
        total += chunk.len();
        if total > max_bytes {
            drop(file);
            let _ = fs::remove_file(dst);
            return Err(format!("download exceeded safety cap ({max_bytes} bytes)"));
        }
        if let Err(e) = file.write_all(&chunk) {
            drop(file);
            let _ = fs::remove_file(dst);
            return Err(format!("failed writing temp file '{}': {e}", dst.display()));
        }
    }
    if let Err(e) = file.sync_all() {
        drop(file);
        let _ = fs::remove_file(dst);
        return Err(format!("failed flushing temp file '{}': {e}", dst.display()));
    }
    Ok(total)
}

/// The running Windows executable may be renamed but not overwritten in place.
/// Both install and update stage a complete sibling before calling this helper.
pub(crate) fn replace_exe_atomic(tmp_exe: &Path, target_exe: &Path) -> Result<(), String> {
    let backup = target_exe.with_extension(format!("exe.old.{}", std::process::id()));
    let moved_old = match fs::symlink_metadata(target_exe) {
        Ok(meta) if meta.is_file() && !crate::shell::fence::is_reparse_or_symlink(&meta) => {
            match fs::symlink_metadata(&backup) {
                Ok(_) => return Err(format!("refusing to overwrite an existing backup '{}'", backup.display())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("cannot check '{}': {e}", backup.display())),
            }
            fs::rename(target_exe, &backup).map_err(|e| {
                format!("failed to rotate existing binary '{}': {e}", target_exe.display())
            })?;
            Some(backup.as_path())
        }
        Ok(_) => return Err(format!("not a regular binary: '{}'", target_exe.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("cannot inspect binary '{}': {e}", target_exe.display())),
    };
    finish_exe_swap(tmp_exe, target_exe, moved_old)
}

fn finish_exe_swap(tmp_exe: &Path, target_exe: &Path, backup: Option<&Path>) -> Result<(), String> {
    if let Err(e) = fs::rename(tmp_exe, target_exe) {
        let failure = format!("failed to install new binary '{}': {e}", target_exe.display());
        if let Some(old) = backup {
            if let Err(restore) = fs::rename(old, target_exe) {
                return Err(format!(
                    "{failure}; rollback failed: {restore}. Restore the previous binary from '{}'.",
                    old.display()
                ));
            }
        }
        return Err(failure);
    }
    if let Some(old) = backup {
        // An older process may still hold its image open. A later sweep retries cleanup.
        let _ = fs::remove_file(old);
    }
    Ok(())
}

pub async fn run_update(check_only: bool) -> Result<String, String> {
    let current_str = env!("CARGO_PKG_VERSION");
    let current_ver = parse_semver(current_str)
        .ok_or_else(|| format!("invalid current package version '{current_str}'"))?;
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("failed to locate current fastsh executable: {e}"))?;
    cleanup_stale_exe_artifacts(&exe_path);

    let asset_name = current_asset_name()?;

    let rel_resp = pinned_get(
        RELEASES_LATEST_URL,
        "application/vnd.github+json",
        true,
    )
    .await?;
    let rel_bytes = read_bounded_bytes(rel_resp, MAX_METADATA_BYTES).await?;
    let release: GithubRelease = serde_json::from_slice(&rel_bytes)
        .map_err(|e| format!("failed to parse GitHub release metadata: {e}"))?;

    let latest_ver = parse_semver(&release.tag_name).ok_or_else(|| {
        format!(
            "latest release tag '{}' is not a stable semver version",
            release.tag_name
        )
    })?;
    let latest_clean = release.tag_name.trim().trim_start_matches('v');

    if latest_ver <= current_ver {
        return Ok(format!(
            "fastsh v{current_str} is already up to date (latest: v{latest_clean}).\n"
        ));
    }

    if check_only {
        let link = if release.html_url.is_empty() {
            format!("https://github.com/QwinkleTee/fastsh/releases/tag/{}", release.tag_name)
        } else {
            release.html_url
        };
        return Ok(format!(
            "Update available: fastsh v{current_str} -> v{latest_clean}\nRelease: {link}\nRun `fastsh update` to download, verify SHA-256, and replace the binary.\n"
        ));
    }

    check_updatable_exe_path(&exe_path)?;

    let sums_asset = release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
        .ok_or_else(|| {
            format!(
                "release {} is missing required SHA256SUMS.txt — refusing unverified update",
                release.tag_name
            )
        })?;
    let bin_asset = release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(asset_name))
        .ok_or_else(|| {
            format!(
                "release {} does not include asset '{asset_name}'",
                release.tag_name
            )
        })?;

    let sums_resp = pinned_get(&sums_asset.browser_download_url, "text/plain", false).await?;
    let sums_bytes = read_bounded_bytes(sums_resp, MAX_METADATA_BYTES).await?;
    let sums_text = String::from_utf8(sums_bytes)
        .map_err(|_| "SHA256SUMS.txt is not valid UTF-8".to_string())?;
    let expected_sha = parse_sha256_for_asset(&sums_text, asset_name)?;

    let tmp_exe: PathBuf = exe_path.with_extension(format!("exe.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp_exe);

    let bin_resp = pinned_get(
        &bin_asset.browser_download_url,
        "application/octet-stream",
        false,
    )
    .await?;
    let dl_bytes = stream_download_to_file(bin_resp, &tmp_exe, MAX_BINARY_BYTES).await?;

    let actual_sha = match File::open(&tmp_exe).and_then(hash_ops::sha256_reader) {
        Ok(h) => h,
        Err(e) => {
            let _ = fs::remove_file(&tmp_exe);
            return Err(format!("failed to hash downloaded binary: {e}"));
        }
    };
    if !actual_sha.eq_ignore_ascii_case(&expected_sha) {
        let _ = fs::remove_file(&tmp_exe);
        return Err(format!(
            "SHA-256 verification failed for {asset_name} (expected {expected_sha}, got {actual_sha}) — aborted without modifying {}",
            exe_path.display()
        ));
    }

    prepare_install_swap(&exe_path);
    if let Err(e) = replace_exe_atomic(&tmp_exe, &exe_path) {
        let _ = fs::remove_file(&tmp_exe);
        return Err(e);
    }
    cleanup_stale_exe_artifacts(&exe_path);

    Ok(format!(
        "Updated fastsh v{current_str} -> v{latest_clean} ({dl_bytes} bytes, SHA-256 verified: {actual_sha})\nBinary: {}\nNote: restart any running MCP clients/sessions to load the updated binary.\n",
        exe_path.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_pinned_hosts_sha256sums_and_managed_paths() {
        assert_eq!(parse_semver("v1.4.2"), Some((1, 4, 2)));
        assert_eq!(parse_semver("1.5.0"), Some((1, 5, 0)));
        assert!(parse_semver("v1.5.0") > parse_semver("v1.4.2"));
        assert_eq!(parse_semver("v1.5.0-rc.1"), None);

        assert!(is_pinned_github_url(&Url::parse(RELEASES_LATEST_URL).unwrap()));
        assert!(is_pinned_github_url(
            &Url::parse("https://release-assets.githubusercontent.com/fastsh.exe").unwrap()
        ));
        assert!(!is_pinned_github_url(
            &Url::parse("http://api.github.com/repos/QwinkleTee/fastsh/releases/latest").unwrap()
        ));
        assert!(!is_pinned_github_url(
            &Url::parse("https://evil.example.com/fastsh.exe").unwrap()
        ));

        let sha_good = "a".repeat(64);
        let sums = format!(
            "{sha_good}  fastsh-windows-x86_64.exe\n{}  fastsh-windows-arm64.exe\n",
            "b".repeat(64)
        );
        assert_eq!(
            parse_sha256_for_asset(&sums, "fastsh-windows-x86_64.exe").unwrap(),
            sha_good
        );
        assert!(parse_sha256_for_asset(&sums, "missing.exe").is_err());

        assert!(check_updatable_exe_path(Path::new(r"C:\repo\target\release\fastsh.exe")).is_err());
        assert!(check_updatable_exe_path(Path::new(r"C:\Users\u\scoop\apps\fastsh\fastsh.exe")).is_err());
        assert!(check_updatable_exe_path(Path::new(r"C:\Users\u\AppData\Local\Microsoft\WindowsApps\fastsh.exe")).is_err());
        assert!(check_updatable_exe_path(Path::new(r"C:\Users\u\AppData\Local\fastsh\fastsh.exe")).is_ok());
    }

    #[test]
    fn replace_exe_atomic_swaps_and_cleans_stale_artifacts() {
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("fastsh_pr132_swap_{pid}"));
        fs::create_dir(&dir).unwrap();

        let target = dir.join("fastsh.exe");
        let tmp = dir.join(format!("fastsh.exe.tmp.{pid}"));
        let backup = dir.join(format!("fastsh.exe.old.{pid}"));
        let keep_backup = dir.join("fastsh.exe.old.personal");
        fs::write(&target, b"old_bin").unwrap();
        fs::write(&tmp, b"new_bin").unwrap();
        fs::write(&backup, b"previous").unwrap();
        fs::write(&keep_backup, b"not installer-owned").unwrap();

        let held = File::open(&backup).unwrap();
        prepare_install_swap(&target);
        assert!(replace_exe_atomic(&tmp, &target).is_err());
        drop(held);
        assert_eq!(fs::read(&target).unwrap(), b"old_bin");
        assert_eq!(fs::read(&backup).unwrap(), b"previous");

        prepare_install_swap(&target);
        assert!(!backup.exists());
        assert_eq!(fs::read(&tmp).unwrap(), b"new_bin");
        let hash = File::open(&tmp).and_then(hash_ops::sha256_reader).unwrap();
        assert_eq!(hash, hash_ops::sha256_bytes(b"new_bin").unwrap());
        replace_exe_atomic(&tmp, &target).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new_bin");
        assert!(!tmp.exists());

        fs::write(&tmp, b"stale").unwrap();
        cleanup_stale_exe_artifacts(&target);
        assert!(!tmp.exists());
        assert_eq!(fs::read(&keep_backup).unwrap(), b"not installer-owned");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_swap_keeps_a_recoverable_binary() {
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("fastsh_pr132_rollback_{pid}"));
        fs::create_dir(&dir).unwrap();
        let target = dir.join("fastsh.exe");
        let backup = dir.join(format!("fastsh.exe.old.{pid}"));
        let missing = dir.join("absent.exe.tmp");
        fs::write(&backup, b"old_bin").unwrap();

        prepare_install_swap(&target);
        cleanup_stale_exe_artifacts(&target);
        assert_eq!(fs::read(&backup).unwrap(), b"old_bin");
        fs::rename(&backup, &target).unwrap();
        let error = replace_exe_atomic(&missing, &target).unwrap_err();
        assert!(error.contains("failed to install new binary"));
        assert!(!error.contains("rollback failed"));
        assert_eq!(fs::read(&target).unwrap(), b"old_bin");

        fs::remove_dir_all(dir).unwrap();
    }
}
