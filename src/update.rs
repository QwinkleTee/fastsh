//! Explicit opt-in self-updater (`fastsh update [--check]`).
//!
//! Security & reliability invariants:
//! - Strictly opt-in via `fastsh update [--check]` (zero background network calls).
//! - Pins HTTPS downloads to official GitHub hosts on every hop via the strict web client.
//! - Requires a release asset for the running OS/architecture and its SHA-256 manifest.
//! - Refuses to replace Cargo development builds and package-managed installations.
//! - macOS verifies the thin Mach-O executable, then commits with a single sibling rename.
//! - Windows rotates the running executable with rollback on installation failure.

use std::fs::{self, File};
use std::io::Write;
#[cfg(target_os = "macos")]
use std::os::unix::{
    fs::{MetadataExt, OpenOptionsExt},
    io::AsRawFd,
};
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

fn release_asset_name(os: &str, arch: &str) -> Result<&'static str, String> {
    match (os, arch) {
        ("macos", "aarch64") => Ok("fastsh-macos-arm64"),
        ("macos", "x86_64") => Ok("fastsh-macos-x86_64"),
        ("windows", "x86_64") => Ok("fastsh-windows-x86_64.exe"),
        ("windows", "aarch64") => Ok("fastsh-windows-arm64.exe"),
        _ => Err(format!(
            "self-update is unavailable for {os}/{arch}. Update fastsh using your original installation method."
        )),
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
    let mut found = None;
    for raw_line in sums_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hex) = parts.next() else { continue };
        let Some(name_raw) = parts.next() else {
            continue;
        };
        let name = name_raw.strip_prefix('*').unwrap_or(name_raw);
        if name == asset_name {
            if found.is_some() || parts.next().is_some() {
                return Err(format!("ambiguous SHA-256 entry for '{asset_name}'"));
            }
            if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "invalid SHA-256 entry for '{asset_name}' in SHA256SUMS.txt"
                ));
            }
            found = Some(hex.to_ascii_lowercase());
        }
    }
    found.ok_or_else(|| {
        format!("SHA256SUMS.txt does not contain a checksum entry for '{asset_name}'")
    })
}

fn check_updatable_exe_path(exe_path: &Path) -> Result<(), String> {
    let path = exe_path
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('\\', "/");
    if path.split("/target/").skip(1).any(|rest| {
        // Cargo builds may have a target triple before the profile.
        rest.split('/')
            .take(2)
            .any(|part| matches!(part, "debug" | "release"))
    }) {
        return Err(format!(
            "refusing to self-update a Cargo build artifact ({}). Rebuild it with Cargo.",
            exe_path.display()
        ));
    }
    if path.contains("/scoop/") {
        return Err("Scoop installation: use `scoop update fastsh`.".into());
    }
    if path.contains("/windowsapps/") || path.contains("/winget/") {
        return Err("winget/MSIX installation: use `winget upgrade fastsh`.".into());
    }
    #[cfg(target_os = "macos")]
    {
        if path.starts_with("/opt/homebrew/")
            || path.starts_with("/usr/local/homebrew/")
            || path.contains("/cellar/")
            || path.contains("/caskroom/")
        {
            return Err("Homebrew installation: use `brew upgrade fastsh`.".into());
        }
        if path.starts_with("/opt/local/") {
            return Err("MacPorts installation: use `port upgrade fastsh`.".into());
        }
        if path.starts_with("/nix/store/") || path.contains("/.nix-profile/") {
            return Err("Nix installation: update fastsh with Nix.".into());
        }
        if path.contains("/.cargo/bin/")
            || std::env::var_os("CARGO_HOME")
                .is_some_and(|home| exe_path.starts_with(PathBuf::from(home).join("bin")))
        {
            return Err("Cargo installation: update fastsh with Cargo.".into());
        }
        if path.contains(".app/contents/") {
            return Err("application bundle: update the containing app.".into());
        }
    }
    Ok(())
}

/// Best-effort sweep of leftover `fastsh.exe.old.<pid>` and `fastsh.exe.tmp.<pid>` artifacts
/// next to `exe_path` (locked files still held by an older running MCP server are skipped safely).
#[cfg(windows)]
pub(crate) fn cleanup_stale_exe_artifacts(exe_path: &Path) {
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
        if name.starts_with(&prefix_old) || name.starts_with(&prefix_tmp) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

async fn pinned_get(
    url_str: &str,
    accept: &str,
    send_auth: bool,
) -> Result<reqwest::Response, String> {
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
                cur_url
                    .host_str()
                    .map(|h| h.to_ascii_lowercase())
                    .as_deref(),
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

async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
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

#[cfg(windows)]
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
        return Err(format!(
            "failed flushing temp file '{}': {e}",
            dst.display()
        ));
    }
    Ok(total)
}

#[cfg(windows)]
fn replace_exe_atomic(tmp_exe: &Path, target_exe: &Path) -> Result<(), String> {
    let pid = std::process::id();
    let old_exe = target_exe.with_extension(format!("exe.old.{pid}"));
    let _ = fs::remove_file(&old_exe);

    let moved_old = if target_exe.exists() {
        if let Err(e) = fs::rename(target_exe, &old_exe) {
            return Err(format!(
                "failed to rotate existing binary '{}': {e}",
                target_exe.display()
            ));
        }
        true
    } else {
        false
    };

    if let Err(e) = fs::rename(tmp_exe, target_exe) {
        if moved_old {
            let _ = fs::rename(&old_exe, target_exe);
        }
        return Err(format!(
            "failed to install new binary '{}': {e}",
            target_exe.display()
        ));
    }

    if moved_old {
        let _ = fs::remove_file(&old_exe);
    }
    Ok(())
}

pub async fn run_update(check_only: bool) -> Result<String, String> {
    let asset_name = release_asset_name(std::env::consts::OS, std::env::consts::ARCH)?;
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("failed to locate current fastsh executable: {e}"))?;

    let rel_resp = pinned_get(RELEASES_LATEST_URL, "application/vnd.github+json", true).await?;
    let rel_bytes = read_bounded_bytes(rel_resp, MAX_METADATA_BYTES).await?;
    let release: GithubRelease = serde_json::from_slice(&rel_bytes)
        .map_err(|e| format!("failed to parse GitHub release metadata: {e}"))?;

    update_from_release(release, check_only, &exe_path, asset_name).await
}

async fn update_from_release(
    release: GithubRelease,
    check_only: bool,
    exe_path: &Path,
    asset_name: &str,
) -> Result<String, String> {
    let current_str = env!("CARGO_PKG_VERSION");
    let current_ver = parse_semver(current_str)
        .ok_or_else(|| format!("invalid current package version '{current_str}'"))?;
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

    let sums_asset = release
        .assets
        .iter()
        .find(|a| a.name == "SHA256SUMS.txt")
        .ok_or_else(|| {
            format!(
                "release {} is missing required SHA256SUMS.txt — refusing unverified update",
                release.tag_name
            )
        })?;
    let bin_asset = release
        .assets
        .iter()
        .find(|a| a.name == asset_name)
        .ok_or_else(|| {
            format!(
                "release {} does not include asset '{asset_name}'",
                release.tag_name
            )
        })?;

    let install_path = checked_install_path(exe_path);
    if check_only {
        let link = if release.html_url.is_empty() {
            format!(
                "https://github.com/QwinkleTee/fastsh/releases/tag/{}",
                release.tag_name
            )
        } else {
            release.html_url
        };
        let advice = install_path.as_ref().map_or_else(
            |reason| reason.as_str(),
            |_| "Run `fastsh update` to download, verify SHA-256, and replace the binary.",
        );
        return Ok(format!(
            "Update available: fastsh v{current_str} -> v{latest_clean}\nRelease: {link}\n{advice}\n"
        ));
    }

    let exe_path = install_path?;

    let sums_resp = pinned_get(&sums_asset.browser_download_url, "text/plain", false).await?;
    let sums_bytes = read_bounded_bytes(sums_resp, MAX_METADATA_BYTES).await?;
    let sums_text = String::from_utf8(sums_bytes)
        .map_err(|_| "SHA256SUMS.txt is not valid UTF-8".to_string())?;
    let expected_sha = parse_sha256_for_asset(&sums_text, asset_name)?;

    let bin_resp = pinned_get(
        &bin_asset.browser_download_url,
        "application/octet-stream",
        false,
    )
    .await?;
    #[cfg(windows)]
    let (dl_bytes, actual_sha) =
        install_windows_binary(bin_resp, &exe_path, &expected_sha, asset_name).await?;
    #[cfg(target_os = "macos")]
    let (dl_bytes, actual_sha) = {
        let bytes = read_bounded_bytes(bin_resp, MAX_BINARY_BYTES).await?;
        let sha = install_macos_binary(&exe_path, &bytes, &expected_sha, std::env::consts::ARCH)?;
        (bytes.len(), sha)
    };

    Ok(format!(
        "Updated fastsh v{current_str} -> v{latest_clean} ({dl_bytes} bytes, SHA-256 verified: {actual_sha})\nBinary: {}\nNote: restart any running MCP clients/sessions to load the updated binary.\n",
        exe_path.display()
    ))
}

fn checked_install_path(path: &Path) -> Result<PathBuf, String> {
    check_updatable_exe_path(path)?;
    #[cfg(target_os = "macos")]
    {
        let resolved = fs::canonicalize(path)
            .map_err(|e| format!("cannot resolve executable '{}': {e}", path.display()))?;
        check_updatable_exe_path(&resolved)?;
        Ok(resolved)
    }
    #[cfg(windows)]
    {
        Ok(path.to_owned())
    }
}

#[cfg(windows)]
async fn install_windows_binary(
    bin_resp: reqwest::Response,
    exe_path: &Path,
    expected_sha: &str,
    asset_name: &str,
) -> Result<(usize, String), String> {
    let tmp_exe: PathBuf = exe_path.with_extension(format!("exe.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp_exe);

    let dl_bytes = stream_download_to_file(bin_resp, &tmp_exe, MAX_BINARY_BYTES).await?;

    let actual_sha = match hash_ops::sha256_file(&tmp_exe) {
        Ok(h) => h,
        Err(e) => {
            let _ = fs::remove_file(&tmp_exe);
            return Err(format!("failed to hash downloaded binary: {e}"));
        }
    };
    if !actual_sha.eq_ignore_ascii_case(expected_sha) {
        let _ = fs::remove_file(&tmp_exe);
        return Err(format!(
            "SHA-256 verification failed for {asset_name} (expected {expected_sha}, got {actual_sha}) — aborted without modifying {}",
            exe_path.display()
        ));
    }

    if let Err(e) = replace_exe_atomic(&tmp_exe, exe_path) {
        let _ = fs::remove_file(&tmp_exe);
        return Err(e);
    }
    cleanup_stale_exe_artifacts(exe_path);

    Ok((dl_bytes, actual_sha))
}

#[cfg(target_os = "macos")]
fn check_macho(bytes: &[u8], arch: &str) -> Result<(), String> {
    // The release workflow publishes thin little-endian mach_header_64 executables.
    let cpu: u32 = match arch {
        "aarch64" => 0x0100_000c,
        "x86_64" => 0x0100_0007,
        _ => return Err(format!("unsupported Mach-O CPU architecture '{arch}'")),
    };
    if bytes.len() < 32
        || bytes[..4] != libc::MH_MAGIC_64.to_le_bytes()
        || bytes[4..8] != cpu.to_le_bytes()
        || bytes[12..16] != 2u32.to_le_bytes()
    // MH_EXECUTE
    {
        return Err(format!(
            "expected a thin 64-bit Mach-O executable for {arch}"
        ));
    }
    let ncmds = u32::from_le_bytes(bytes[16..20].try_into().unwrap()) as usize;
    let sizeofcmds = u32::from_le_bytes(bytes[20..24].try_into().unwrap()) as usize;
    if ncmds == 0 || ncmds > sizeofcmds / 8 || sizeofcmds > bytes.len() - 32 {
        return Err("invalid Mach-O load command table".into());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn install_macos_binary(
    path: &Path,
    bytes: &[u8],
    expected_sha: &str,
    arch: &str,
) -> Result<String, String> {
    let sha = hash_ops::sha256_bytes(bytes).map_err(|e| format!("cannot hash download: {e}"))?;
    if !sha.eq_ignore_ascii_case(expected_sha) {
        return Err(format!(
            "SHA-256 verification failed (expected {expected_sha}, got {sha})"
        ));
    }
    check_macho(bytes, arch)?;

    let install = || -> std::io::Result<()> {
        use std::io::{Error, ErrorKind};
        let original = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let meta = original.metadata()?;
        if !meta.is_file() || meta.mode() & 0o111 == 0 || meta.mode() & 0o7000 != 0 {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "target must be a regular executable without special mode bits",
            ));
        }
        // create_new never follows or removes an existing sibling, including a symlink.
        let tmp = path.with_file_name(format!(".fastsh-update-{}", std::process::id()));
        let mut staged = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        let mut commit = || -> std::io::Result<()> {
            staged.write_all(bytes)?;
            // Copy ownership, mode and ACLs from the installed inode, never from the download.
            if unsafe {
                libc::fcopyfile(
                    original.as_raw_fd(),
                    staged.as_raw_fd(),
                    std::ptr::null_mut(),
                    libc::COPYFILE_SECURITY,
                )
            } != 0
            {
                return Err(Error::last_os_error());
            }
            let permissions = staged.metadata()?;
            if (permissions.uid(), permissions.gid(), permissions.mode())
                != (meta.uid(), meta.gid(), meta.mode())
            {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    "cannot preserve executable ownership or mode",
                ));
            }
            staged.sync_all()?;
            let installed = fs::symlink_metadata(path)?;
            if (installed.dev(), installed.ino()) != (meta.dev(), meta.ino()) {
                return Err(Error::other("installation changed during update"));
            }
            fs::rename(&tmp, path)
        };
        if let Err(e) = commit() {
            let _ = fs::remove_file(tmp);
            return Err(e);
        }
        Ok(())
    };
    install().map_err(|e| format!("cannot atomically update '{}': {e}", path.display()))?;
    Ok(sha)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_assets_require_a_supported_os_and_arch() {
        for (arch, windows, macos) in [
            ("x86_64", "fastsh-windows-x86_64.exe", "fastsh-macos-x86_64"),
            ("aarch64", "fastsh-windows-arm64.exe", "fastsh-macos-arm64"),
        ] {
            assert_eq!(release_asset_name("windows", arch).unwrap(), windows);
            assert_eq!(release_asset_name("macos", arch).unwrap(), macos);
            assert!(release_asset_name("linux", arch).is_err());
        }
        assert!(release_asset_name("windows", "x86").is_err());
        assert!(release_asset_name("macos", "x86").is_err());
    }

    fn release_with(names: &[&str]) -> GithubRelease {
        GithubRelease {
            tag_name: "v999.0.0".into(),
            html_url: String::new(),
            assets: names
                .iter()
                .map(|name| GithubAsset {
                    name: name.to_string(),
                    browser_download_url: "invalid-fixture-url".into(),
                })
                .collect(),
        }
    }

    #[tokio::test]
    async fn checks_and_missing_assets_leave_installation_untouched() {
        let asset = release_asset_name(std::env::consts::OS, std::env::consts::ARCH).unwrap();
        let dir = std::env::temp_dir().join(format!("fastsh_check_assets_{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let exe = dir.join("fastsh");
        let keep = dir.join("fastsh.old.123");
        fs::write(&exe, b"old").unwrap();
        fs::write(&keep, b"keep").unwrap();
        for check in [true, false] {
            for (assets, missing) in [
                (&[asset][..], "SHA256SUMS.txt"),
                (&["fastsh-windows-other.exe", "SHA256SUMS.txt"][..], asset),
            ] {
                let err = update_from_release(release_with(assets), check, &exe, asset)
                    .await
                    .unwrap_err();
                assert!(err.contains(missing), "{err}");
            }
        }
        let release = || release_with(&[asset, "SHA256SUMS.txt"]);
        assert!(update_from_release(release(), true, &exe, asset)
            .await
            .unwrap()
            .contains("Update available"));
        let mut current = release_with(&[]);
        current.tag_name = env!("CARGO_PKG_VERSION").into();
        assert!(update_from_release(current, false, &exe, asset)
            .await
            .unwrap()
            .contains("up to date"));
        #[cfg(target_os = "macos")]
        {
            let managed = Path::new("/opt/homebrew/bin/fastsh");
            assert!(update_from_release(release(), true, managed, asset)
                .await
                .unwrap()
                .contains("brew upgrade"));
            assert!(update_from_release(release(), false, managed, asset)
                .await
                .unwrap_err()
                .contains("Homebrew"));
        }
        assert_eq!(fs::read(&exe).unwrap(), b"old");
        assert_eq!(fs::read(&keep).unwrap(), b"keep");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn semver_pinned_hosts_sha256sums_and_managed_paths() {
        assert_eq!(parse_semver("v1.4.2"), Some((1, 4, 2)));
        assert_eq!(parse_semver("1.5.0"), Some((1, 5, 0)));
        assert!(parse_semver("v1.5.0") > parse_semver("v1.4.2"));
        assert_eq!(parse_semver("v1.5.0-rc.1"), None);

        assert!(is_pinned_github_url(
            &Url::parse(RELEASES_LATEST_URL).unwrap()
        ));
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
        assert!(parse_sha256_for_asset(&sums.repeat(2), "fastsh-windows-x86_64.exe").is_err());

        assert!(check_updatable_exe_path(Path::new(r"C:\repo\target\release\fastsh.exe")).is_err());
        assert!(
            check_updatable_exe_path(Path::new(r"C:\Users\u\scoop\apps\fastsh\fastsh.exe"))
                .is_err()
        );
        assert!(check_updatable_exe_path(Path::new(
            r"C:\Users\u\AppData\Local\Microsoft\WindowsApps\fastsh.exe"
        ))
        .is_err());
        assert!(
            check_updatable_exe_path(Path::new(r"C:\Users\u\AppData\Local\fastsh\fastsh.exe"))
                .is_ok()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_guards_managed_paths_and_resolves_links() {
        for path in [
            "/opt/homebrew/bin/fastsh",
            "/usr/local/Cellar/fastsh/1/bin/fastsh",
            "/custom/Caskroom/fastsh/1/fastsh",
            "/opt/local/bin/fastsh",
            "/nix/store/pkg/bin/fastsh",
            "/home/example/.cargo/bin/fastsh",
            "/project/target/aarch64-apple-darwin/release/fastsh",
        ] {
            assert!(check_updatable_exe_path(Path::new(path)).is_err(), "{path}");
        }
        assert!(check_updatable_exe_path(Path::new("/usr/local/bin/fastsh")).is_ok());
        let dir = std::env::temp_dir().join(format!("fastsh_update_link_{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let cellar = dir.join("Cellar");
        fs::create_dir(&cellar).unwrap();
        fs::write(cellar.join("fastsh"), b"managed").unwrap();
        let link = dir.join("fastsh");
        std::os::unix::fs::symlink(cellar.join("fastsh"), &link).unwrap();
        assert!(checked_install_path(&link)
            .unwrap_err()
            .contains("Homebrew"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_verifies_before_atomic_replacement_and_preserves_mode() {
        use std::{io::Read, os::unix::fs::PermissionsExt};
        let dir = std::env::temp_dir().join(format!("fastsh_update_macho_{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let target = dir.join("fastsh");
        fs::write(&target, b"old").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o751)).unwrap();
        let mut running = File::open(&target).unwrap();

        // A thin arm64 header and one LC_UUID command.
        let mut bytes: Vec<u8> = [0xfeedfacfu32, 0x0100000c, 0, 2, 1, 24, 0, 0, 0x1b, 24]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        bytes.extend([0; 16]);
        let sha = hash_ops::sha256_bytes(&bytes).unwrap();
        assert!(
            install_macos_binary(&target, &bytes, &"0".repeat(64), "aarch64")
                .unwrap_err()
                .contains("SHA-256")
        );
        assert!(install_macos_binary(&target, &bytes, &sha, "x86_64")
            .unwrap_err()
            .contains("Mach-O"));
        for (offset, value) in [(0, 0xcafebabe), (0, 0x00905a4d), (12, 6), (20, 1000)] {
            let mut bad = bytes.clone();
            bad[offset..offset + 4].copy_from_slice(&u32::to_le_bytes(value));
            let sha = hash_ops::sha256_bytes(&bad).unwrap();
            assert!(install_macos_binary(&target, &bad, &sha, "aarch64").is_err());
        }
        assert!(check_macho(&bytes[..31], "aarch64").is_err());
        let mut intel = bytes.clone();
        intel[4..8].copy_from_slice(&0x01000007u32.to_le_bytes());
        check_macho(&intel, "x86_64").unwrap();
        assert!(check_macho(&intel, "aarch64").is_err());
        assert_eq!(fs::read(&target).unwrap(), b"old");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::set_permissions(&target, fs::Permissions::from_mode(0o1751)).unwrap();
        assert!(install_macos_binary(&target, &bytes, &sha, "aarch64").is_err());
        fs::set_permissions(&target, fs::Permissions::from_mode(0o751)).unwrap();

        let collision = dir.join(format!(".fastsh-update-{}", std::process::id()));
        std::os::unix::fs::symlink(&target, &collision).unwrap();
        assert!(install_macos_binary(&target, &bytes, &sha, "aarch64").is_err());
        assert!(collision.is_symlink());
        assert_eq!(fs::read(&target).unwrap(), b"old");
        fs::remove_file(collision).unwrap();

        install_macos_binary(&target, &bytes, &sha, "aarch64").unwrap();
        let mut old = String::new();
        running.read_to_string(&mut old).unwrap();
        assert_eq!(old, "old");
        assert_eq!(fs::read(&target).unwrap(), bytes);
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o7777, 0o751);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn replace_exe_atomic_swaps_and_cleans_stale_artifacts() {
        let dir = std::env::temp_dir().join(format!("fastsh_update_swap_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let target = dir.join("fastsh.exe");
        let tmp = dir.join("fastsh.exe.tmp.999");
        let stale_old = dir.join("fastsh.exe.old.123");
        let keep_other = dir.join("other.txt");
        fs::write(&target, b"old_bin").unwrap();
        fs::write(&tmp, b"new_bin").unwrap();
        fs::write(&stale_old, b"stale").unwrap();
        fs::write(&keep_other, b"keep").unwrap();

        replace_exe_atomic(&tmp, &target).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new_bin");
        assert!(!tmp.exists());

        cleanup_stale_exe_artifacts(&target);
        assert!(!stale_old.exists(), "stale .old.* artifact must be swept");
        assert!(keep_other.exists(), "unrelated files must remain untouched");

        let _ = fs::remove_dir_all(&dir);
    }
}
