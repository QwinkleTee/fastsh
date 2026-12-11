use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};
use std::time::{Instant, UNIX_EPOCH};

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub(crate) use macos::*;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::*;

const MAX_CACHE_CONTENT_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_SINGLE_CACHED_FILE_BYTES: usize = 512 * 1024;

/// Checks whether a leading byte sample looks binary (zero-byte NUL check with UTF-16 BOM guard).
#[inline]
pub(crate) fn is_binary_sample(sample: &[u8]) -> bool {
    if sample.starts_with(b"\xFF\xFE") || sample.starts_with(b"\xFE\xFF") {
        return false;
    }
    memchr::memchr(0, sample).is_some()
}

pub(crate) enum SearchReadResult {
    Bytes(Arc<Vec<u8>>),
    SkipBinary,
    StreamFromDisk,
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
pub enum TreeLookup {
    Hit(Arc<TreeRecord>),
    Lead(TreeBuildGuard),
    Bypass,
}

#[derive(Clone, Debug)]
pub struct CachedFileEntry {
    pub abs_path: PathBuf,
    pub rel_path: String,
    pub file_name: String,
    pub ext_lower: String,
    pub is_dir: bool,
    pub is_file: bool,
    pub is_symlink: bool,
}

#[allow(dead_code)]
pub struct TreeRecord {
    pub root: PathBuf,
    pub hidden: bool,
    pub no_ignore: bool,
    pub max_depth: Option<usize>,
    pub entries: Arc<Vec<CachedFileEntry>>,
    pub skipped_ignored: usize,
    pub dirty: Arc<AtomicBool>,
    pub watcher_epoch: u64,
    pub built_at: Instant,
}

static WORKSPACE_CACHE: OnceLock<WorkspaceCache> = OnceLock::new();

pub fn global() -> &'static WorkspaceCache {
    WORKSPACE_CACHE.get_or_init(|| {
        let disabled = std::env::var("FASTSH_NO_CACHE")
            .ok()
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
            .unwrap_or(false);
        WorkspaceCache::with_capacity(!disabled, MAX_CACHE_CONTENT_BYTES)
    })
}

pub(crate) fn metadata_sig(meta: &fs::Metadata) -> (u64, u128) {
    let size = meta.len();
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|st| st.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    (size, mtime_ns)
}

#[cfg(all(test, target_os = "macos"))]
mod macos_tests;
