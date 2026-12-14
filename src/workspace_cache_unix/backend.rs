//! Filesystem notifications and timestamps can both miss stores through a
//! shared writable mapping. Validate file hits against the opened descriptor.
//! Without a recursive watcher, never publish tree snapshots or walk batches.
use super::{
    is_binary_sample, CachedFileEntry, SearchReadResult, TreeLookup, TreeRecord,
    MAX_SINGLE_CACHED_FILE_BYTES,
};
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

// Bound key and allocation overhead independently of the payload budget.
const MAX_ENTRIES: usize = 4096;
const PROBE_BYTES: usize = 8192;

pub(crate) fn paths_equal_raw(a: &Path, b: &Path) -> bool {
    a == b
}

// Resolve symlinked parents while they still exist, also after unlink/rename.
fn invalidation_key(path: &Path) -> Option<PathBuf> {
    let path = std::path::absolute(path).ok()?;
    for ancestor in path.ancestors() {
        if let Ok(mut key) = fs::canonicalize(ancestor) {
            let tail = path.strip_prefix(ancestor).ok()?;
            // A missing component before ".." might have been a symlink.
            // Its old destination is unknowable, so invalidate the entire cache.
            if tail
                .components()
                .any(|c| c == std::path::Component::ParentDir)
            {
                return None;
            }
            key.push(tail);
            return Some(key);
        }
    }
    None
}

#[derive(PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl From<&Metadata> for FileStamp {
    fn from(m: &Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            size: m.len(),
            modified: (m.mtime(), m.mtime_nsec()),
            changed: (m.ctime(), m.ctime_nsec()),
        }
    }
}

enum Content {
    Text(Arc<Vec<u8>>),
    Binary,
}

impl Content {
    fn cost(&self) -> usize {
        match self {
            Self::Text(bytes) => bytes.len(),
            Self::Binary => 256,
        }
    }

    // Positioned reads preserve the descriptor offset for the miss path.
    fn validate(&self, file: &File, size: u64, skip_binary: bool) -> Option<SearchReadResult> {
        let mut buf = [0; PROBE_BYTES];
        match self {
            Self::Text(bytes) => {
                for (i, chunk) in bytes.chunks(buf.len()).enumerate() {
                    let actual = &mut buf[..chunk.len()];
                    file.read_exact_at(actual, (i * PROBE_BYTES) as u64).ok()?;
                    if actual != chunk {
                        return None;
                    }
                }
                (file.read_at(&mut buf[..1], size).ok()? == 0)
                    .then(|| SearchReadResult::Bytes(bytes.clone()))
            }
            Self::Binary if skip_binary => {
                let probe = &mut buf[..size.min(PROBE_BYTES as u64) as usize];
                file.read_exact_at(probe, 0).ok()?;
                is_binary_sample(probe).then_some(SearchReadResult::SkipBinary)
            }
            Self::Binary => None,
        }
    }
}

struct Entry {
    stamp: FileStamp,
    content: Content,
}

#[derive(Default)]
struct State {
    entries: HashMap<PathBuf, (Arc<Entry>, u64)>,
    // Keep eviction off the O(MAX_ENTRIES) path inside the shared mutex.
    // A parallel miss may complete long after other lookups, so number
    // actual publications and touches rather than using the hit counters.
    recency: BTreeMap<u64, PathBuf>,
    tick: u64,
    bytes: usize,
    generation: u64,
    hits: u64,
    misses: u64,
}

impl State {
    fn remove(&mut self, key: &Path) {
        if let Some((old, tick)) = self.entries.remove(key) {
            self.recency.remove(&tick);
            self.bytes -= old.content.cost();
        }
    }

    fn touch(&mut self, key: &Path) {
        let (_, previous) = self.entries.get_mut(key).expect("verified cache hit");
        let path = self.recency.remove(previous).expect("missing cache index");
        self.tick += 1;
        *previous = self.tick;
        self.recency.insert(self.tick, path);
    }

    fn insert(&mut self, key: PathBuf, entry: Entry, budget: usize) {
        let cost = entry.content.cost();
        self.remove(&key);
        if cost > budget {
            return;
        }
        while self.entries.len() >= MAX_ENTRIES || self.bytes + cost > budget {
            let (_, oldest) = self.recency.pop_first().expect("cache exceeds budget");
            let (old, _) = self.entries.remove(&oldest).expect("missing cache entry");
            self.bytes -= old.content.cost();
        }
        self.bytes += cost;
        self.tick += 1;
        self.recency.insert(self.tick, key.clone());
        self.entries.insert(key, (Arc::new(entry), self.tick));
    }
}

pub struct WorkspaceCache {
    enabled: AtomicBool,
    budget: usize,
    state: Mutex<State>,
}

// No directory-watch ticket or singleflight leader can be issued on this backend.
pub enum DirWatcher {}
pub enum TreeBuildGuard {}

impl DirWatcher {
    pub(crate) fn snapshot_epochs(&self) -> (u64, u64) {
        match *self {}
    }
    pub(crate) fn is_unchanged(&self, _: u64, _: u64) -> bool {
        match *self {}
    }
}

impl WorkspaceCache {
    pub(super) fn with_capacity(enabled: bool, budget: usize) -> Self {
        Self {
            enabled: AtomicBool::new(enabled),
            budget,
            state: Mutex::default(),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(super) fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
        if !enabled {
            self.clear_all();
        }
    }

    #[cfg(test)]
    fn clear_all(&self) {
        let mut state = self.state.lock();
        state.generation = state.generation.wrapping_add(1);
        state.entries.clear();
        state.recency.clear();
        state.bytes = 0;
    }

    pub fn unwatch_root(&self, root: &Path) {
        self.invalidate_tree(root);
    }

    pub fn invalidate_file_mutation(&self, path: &Path, _created_or_deleted: bool) {
        self.invalidate_tree(path);
    }

    // No event queue to drain on Unix: evict the affected subtree immediately
    // and advance the generation before an in-flight read can publish.
    pub fn invalidate_tree_external(&self, path: &Path) {
        self.invalidate_tree(path);
    }

    pub fn invalidate_tree(&self, path: &Path) {
        let key = invalidation_key(path);
        let mut state = self.state.lock();
        state.generation = state.generation.wrapping_add(1);
        // Path::starts_with compares components, including their original bytes.
        let State { entries, recency, bytes, .. } = &mut *state;
        entries.retain(|p, (entry, tick)| {
            let keep = key.as_ref().is_some_and(|k| !p.starts_with(k));
            if !keep {
                recency.remove(tick);
                *bytes -= entry.content.cost();
            }
            keep
        });
    }

    pub fn begin_watched_walk(&self, _: &Path) -> Option<(Arc<DirWatcher>, u64)> {
        None
    }
    pub fn get_tree(
        &self,
        _: &Path,
        _: bool,
        _: bool,
        _: Option<usize>,
    ) -> Option<Arc<TreeRecord>> {
        None
    }
    pub fn get_or_lead_tree(
        &self,
        _: &Path,
        _: bool,
        _: bool,
        _: Option<usize>,
        _: Option<&AtomicBool>,
    ) -> TreeLookup {
        TreeLookup::Bypass
    }
    #[allow(clippy::too_many_arguments)]
    pub fn put_tree(
        &self,
        _: &Path,
        _: bool,
        _: bool,
        _: Option<usize>,
        _: Vec<CachedFileEntry>,
        _: usize,
        _: bool,
        _: Option<(Arc<DirWatcher>, u64)>,
    ) {
    }
    pub fn put_file_bytes_batch(&self, _: Vec<(PathBuf, u64, u128, Arc<Vec<u8>>)>) {}
    pub fn put_binary_batch(&self, _: Vec<(PathBuf, u64, u128)>) {}
    pub(crate) fn put_watched_walk_bytes_batch(
        &self,
        dw: &Arc<DirWatcher>,
        _: u64,
        _: u64,
        _: Vec<(PathBuf, u64, u128, Arc<Vec<u8>>)>,
    ) {
        match **dw {}
    }
    pub(crate) fn put_watched_walk_binary_batch(
        &self,
        dw: &Arc<DirWatcher>,
        _: u64,
        _: u64,
        _: Vec<(PathBuf, u64, u128)>,
    ) {
        match **dw {}
    }
    pub(crate) fn probe_raw_watched_bytes(&self, _: &Path) -> Option<Arc<Vec<u8>>> {
        None
    }

    fn open_regular(path: &Path) -> io::Result<Option<(File, FileStamp, PathBuf)>> {
        // Reopening checks access and identity for *this* spelling. Never block
        // a cache probe on a FIFO, or reuse a direct symbolic link as a file.
        let file = match File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Ok(None),
            other => other?,
        };
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Ok(None);
        }
        let key = fs::canonicalize(path)?;
        Ok(Some((file, FileStamp::from(&meta), key)))
    }

    fn lookup(
        &self,
        key: &Path,
        stamp: &FileStamp,
        file: &File,
        skip_binary: bool,
    ) -> (Option<SearchReadResult>, u64) {
        let (candidate, generation) = {
            let mut s = self.state.lock();
            let Some((entry, _)) = s.entries.get(key) else {
                s.misses += 1;
                return (None, s.generation);
            };
            if entry.stamp != *stamp {
                s.remove(key);
                s.misses += 1;
                return (None, s.generation);
            }
            (entry.clone(), s.generation)
        };
        // Disk I/O outside the lock. Only touch or evict the version we inspected.
        let result = candidate.content.validate(file, stamp.size, skip_binary);
        let mut s = self.state.lock();
        if let Some((current, _)) = s.entries.get(key) {
            if Arc::ptr_eq(current, &candidate) {
                if result.is_some() {
                    s.touch(key);
                    s.hits += 1;
                    return (result, generation);
                }
                if skip_binary || !matches!(candidate.content, Content::Binary) {
                    s.remove(key);
                }
            }
        }
        s.misses += 1;
        (None, generation)
    }

    pub fn get_cached_bytes(&self, path: &Path) -> Option<Arc<Vec<u8>>> {
        if !self.is_enabled() {
            return None;
        }
        let (file, stamp, key) = Self::open_regular(path).ok()??;
        match self.lookup(&key, &stamp, &file, false).0? {
            SearchReadResult::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    pub fn read_file_verified(&self, path: &Path) -> io::Result<Arc<Vec<u8>>> {
        match self.read_or_probe_for_search(path, true)? {
            SearchReadResult::Bytes(bytes) => Ok(bytes),
            _ => fs::read(path).map(Arc::new),
        }
    }

    pub fn read_file_for_watched_walk(&self, path: &Path) -> io::Result<Arc<Vec<u8>>> {
        self.read_file_verified(path)
    }

    pub(crate) fn read_or_probe_for_search(
        &self,
        path: &Path,
        text_mode: bool,
    ) -> io::Result<SearchReadResult> {
        if !self.is_enabled() {
            return Ok(SearchReadResult::StreamFromDisk);
        }
        let Some((mut file, stamp, key)) = Self::open_regular(path)? else {
            return Ok(SearchReadResult::StreamFromDisk);
        };
        let (hit, generation) = self.lookup(&key, &stamp, &file, !text_mode);
        if let Some(hit) = hit {
            return Ok(hit);
        }
        let large = stamp.size > MAX_SINGLE_CACHED_FILE_BYTES as u64;
        if large && text_mode {
            return Ok(SearchReadResult::StreamFromDisk);
        }

        let limit = if large {
            PROBE_BYTES
        } else {
            MAX_SINGLE_CACHED_FILE_BYTES + 1
        };
        let mut bytes = Vec::with_capacity(stamp.size.min(limit as u64) as usize);
        Read::by_ref(&mut file)
            .take(limit as u64)
            .read_to_end(&mut bytes)?;
        let binary = is_binary_sample(&bytes[..bytes.len().min(PROBE_BYTES)]);
        if (large || bytes.len() > MAX_SINGLE_CACHED_FILE_BYTES) && !binary {
            return Ok(SearchReadResult::StreamFromDisk);
        }
        let complete = bytes.len() as u64 == stamp.size;
        let bytes = Arc::new(bytes);
        if (complete || (large && binary)) && FileStamp::from(&file.metadata()?) == stamp {
            let mut s = self.state.lock();
            if s.generation == generation && self.is_enabled() {
                let content = if binary {
                    Content::Binary
                } else {
                    Content::Text(bytes.clone())
                };
                s.insert(key, Entry { stamp, content }, self.budget);
            }
        }
        Ok(if binary && !text_mode {
            SearchReadResult::SkipBinary
        } else if !large && bytes.len() <= MAX_SINGLE_CACHED_FILE_BYTES {
            SearchReadResult::Bytes(bytes)
        } else {
            SearchReadResult::StreamFromDisk
        })
    }

    pub fn stats_summary(&self) -> (usize, usize, usize, u64, u64) {
        let s = self.state.lock();
        (0, 0, s.bytes, s.hits, s.misses)
    }
}
