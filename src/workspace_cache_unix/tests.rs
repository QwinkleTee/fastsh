use super::*;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

#[test]
fn raw_keys_preserve_case_backslashes_and_filename_bytes() {
    for (a, b) in [
        (&b"/repo/File"[..], &b"/repo/file"[..]),
        (b"/repo/a\\b", b"/repo/a/b"),
        (b"/repo/\xff", b"/repo/\xfe"),
    ] {
        assert!(!paths_equal_raw(
            Path::new(OsStr::from_bytes(a)),
            Path::new(OsStr::from_bytes(b)),
        ));
    }
    assert!(paths_equal_raw(
        Path::new("/repo/./a"),
        Path::new("/repo/a")
    ));
}

use std::fs::File;
use std::os::unix::fs::symlink;
use std::sync::atomic::{AtomicU64, Ordering};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fastsh-cache-unix-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn cache() -> WorkspaceCache {
    WorkspaceCache::with_capacity(true, 64 * 1024 * 1024)
}

#[test]
fn same_size_rewrite_with_restored_mtime_and_atomic_replacement() {
    let dir = Temp::new();
    let cache = cache();
    let p = dir.0.join("file");
    fs::write(&p, b"aaaa").unwrap();
    let original_time = fs::metadata(&p).unwrap().modified().unwrap();
    let bytes = cache.read_file_verified(&p).unwrap();
    assert!(Arc::ptr_eq(&bytes, &cache.get_cached_bytes(&p).unwrap()));
    for (name, data) in [("file", b"bbbb"), ("replacement", b"cccc")] {
        let changed = dir.0.join(name);
        fs::write(&changed, data).unwrap();
        File::options()
            .write(true)
            .open(&changed)
            .unwrap()
            .set_modified(original_time)
            .unwrap();
        if changed != p {
            fs::rename(&changed, &p).unwrap();
        }
        assert!(cache.get_cached_bytes(&p).is_none());
        assert_eq!(&**cache.read_file_for_watched_walk(&p).unwrap(), data);
    }
    fs::remove_file(&p).unwrap();
    assert!(cache.get_cached_bytes(&p).is_none());
    assert_eq!(
        cache.read_file_verified(&p).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
}

#[test]
fn symlink_retarget_and_post_unlink_subtree_invalidation() {
    let dir = Temp::new();
    let cache = cache();
    let alias = dir.0.join("alias");
    for name in ["dir", "dir2"] {
        fs::create_dir(dir.0.join(name)).unwrap();
        fs::write(dir.0.join(name).join("item"), name).unwrap();
    }
    symlink("dir", &alias).unwrap();
    let item = alias.join("item");
    assert_eq!(&**cache.read_file_verified(&item).unwrap(), b"dir");
    fs::remove_file(&alias).unwrap();
    symlink("dir2", &alias).unwrap();
    assert_eq!(&**cache.read_file_verified(&item).unwrap(), b"dir2");
    let direct = dir.0.join("link");
    symlink("dir/item", &direct).unwrap();
    assert!(cache.get_cached_bytes(&direct).is_none());
    assert_eq!(&**cache.read_file_verified(&direct).unwrap(), b"dir");
    fs::remove_dir_all(dir.0.join("dir")).unwrap();
    cache.invalidate_tree(&dir.0.join("dir2/../dir"));
    assert_eq!(cache.stats_summary().2, 4);
    assert!(cache.get_cached_bytes(&item).is_some());
    cache.invalidate_file_mutation(&item, false);
    assert!(cache.get_cached_bytes(&item).is_none());
}

#[test]
fn search_revalidates_binary_sentinels_and_streams_oversize_text() {
    let dir = Temp::new();
    let cache = cache();
    let p = dir.0.join("data");
    for size in [4, MAX_SINGLE_CACHED_FILE_BYTES + 1] {
        let bin = vec![0; size];
        fs::write(&p, &bin).unwrap();
        assert!(matches!(
            cache.read_or_probe_for_search(&p, false).unwrap(),
            SearchReadResult::SkipBinary
        ));
        assert!(cache.get_cached_bytes(&p).is_none());
        let hits = cache.stats_summary().3;
        assert!(matches!(
            cache.read_or_probe_for_search(&p, false).unwrap(),
            SearchReadResult::SkipBinary
        ));
        assert!(cache.stats_summary().3 > hits);
        assert_eq!(&**cache.read_file_verified(&p).unwrap(), &bin);
        fs::write(&p, vec![b'x'; size]).unwrap();
        let res = cache.read_or_probe_for_search(&p, false).unwrap();
        if size > MAX_SINGLE_CACHED_FILE_BYTES {
            assert!(matches!(res, SearchReadResult::StreamFromDisk));
            assert_eq!(cache.read_file_verified(&p).unwrap().len(), size);
            assert!(cache.get_cached_bytes(&p).is_none());
        } else {
            assert!(matches!(res, SearchReadResult::Bytes(b) if b.as_slice() == b"xxxx"));
        }
    }
    fs::write(&p, b"\xff\xfeh\0").unwrap();
    assert!(
        matches!(cache.read_or_probe_for_search(&p, false).unwrap(), SearchReadResult::Bytes(b) if b.as_slice() == b"\xff\xfeh\0")
    );
}

#[test]
fn recursive_walks_and_unverified_batches_bypass_cache() {
    let dir = Temp::new();
    let cache = cache();
    let root = &dir.0;
    assert!(cache.begin_watched_walk(root).is_none());
    assert!(matches!(
        cache.get_or_lead_tree(root, false, false, None, None),
        TreeLookup::Bypass
    ));
    cache.put_tree(root, false, false, None, vec![], 0, false, None);
    assert!(cache.get_tree(root, false, false, None).is_none());
    let p = root.join("file");
    fs::write(&p, "real").unwrap();
    let (sz, mt) = metadata_sig(&fs::metadata(&p).unwrap());
    cache.put_file_bytes_batch(vec![(p.clone(), sz, mt, Arc::new(b"fake".to_vec()))]);
    cache.put_binary_batch(vec![(p.clone(), sz, mt)]);
    assert!(cache.probe_raw_watched_bytes(&p).is_none());
    assert!(cache.get_cached_bytes(&p).is_none());
    assert_eq!(&**cache.read_file_verified(&p).unwrap(), b"real");
}

#[test]
fn edits_through_hard_links_are_visible_without_sleeping() {
    let dir = Temp::new();
    let path = dir.0.join("original");
    let other = dir.0.join("alias");
    fs::write(&path, "1234").unwrap();
    fs::hard_link(&path, &other).unwrap();
    let cache = cache();
    assert_eq!(&**cache.read_file_verified(&path).unwrap(), b"1234");
    fs::write(&other, "4321").unwrap();
    assert!(cache.get_cached_bytes(&path).is_none());
    assert_eq!(&**cache.read_file_verified(&path).unwrap(), b"4321");
}

#[test]
fn shared_mapping_cannot_leave_stale_bytes_or_a_binary_sentinel() {
    use std::os::fd::AsRawFd;
    let dir = Temp::new();
    let path = dir.0.join("mapped");
    fs::write(&path, b"text").unwrap();
    let file = File::options().read(true).write(true).open(&path).unwrap();
    // SAFETY: map the four existing bytes and only write within that region.
    let map = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    assert_ne!(map, libc::MAP_FAILED);
    let cache = cache();
    assert_eq!(&**cache.read_file_verified(&path).unwrap(), b"text");
    unsafe { map.cast::<u8>().write(0) };
    assert!(cache.get_cached_bytes(&path).is_none());
    assert!(matches!(
        cache.read_or_probe_for_search(&path, false).unwrap(),
        SearchReadResult::SkipBinary
    ));
    unsafe { map.cast::<u8>().write(b'n') };
    assert!(
        matches!(cache.read_or_probe_for_search(&path, false).unwrap(), SearchReadResult::Bytes(bytes) if bytes.as_slice() == b"next")
    );
    assert_eq!(unsafe { libc::munmap(map, 4) }, 0);
}

#[test]
fn budget_evicts_the_oldest_unused_entry_and_disable_clears_the_cache() {
    let dir = Temp::new();
    let cache = WorkspaceCache::with_capacity(true, 8);
    let paths = ["first", "second", "third"].map(|name| dir.0.join(name));
    for path in &paths {
        fs::write(path, "1234").unwrap();
    }
    for path in &paths[..2] {
        cache.read_file_verified(path).unwrap();
    }
    assert!(cache.get_cached_bytes(&paths[0]).is_some());
    cache.read_file_verified(&paths[2]).unwrap();
    assert!(cache.get_cached_bytes(&paths[1]).is_none());
    assert!(cache.get_cached_bytes(&paths[0]).is_some());
    assert_eq!(cache.stats_summary().2, 8);
    cache.set_enabled(false);
    assert_eq!(cache.stats_summary().2, 0);
    assert_eq!(&**cache.read_file_verified(&paths[0]).unwrap(), b"1234");
    assert!(cache.get_cached_bytes(&paths[0]).is_none());
}

#[test]
fn backslash_filename_and_nested_path_have_independent_entries() {
    let dir = Temp::new();
    let cache = cache();
    let flat = dir.0.join("src\\code");
    let nested = dir.0.join("src/code");
    fs::create_dir(dir.0.join("src")).unwrap();
    for (p, bytes) in [(&flat, b"flat"), (&nested, b"deep")] {
        fs::write(p, bytes).unwrap();
        assert_eq!(&**cache.read_file_verified(p).unwrap(), bytes);
    }
    cache.invalidate_tree(&dir.0.join("src"));
    assert!(cache.get_cached_bytes(&nested).is_none());
    assert_eq!(&**cache.get_cached_bytes(&flat).unwrap(), b"flat");
}

#[test]
fn invalidation_after_an_intermediate_directory_disappears() {
    let dir = Temp::new();
    let cache = cache();
    let sub = dir.0.join("sub");
    fs::create_dir(&sub).unwrap();
    let alias = sub.join("../sub/file");
    fs::write(&alias, "old").unwrap();
    cache.read_file_verified(&alias).unwrap();
    fs::remove_dir_all(&sub).unwrap();
    cache.invalidate_file_mutation(&alias, true);
    assert_eq!(cache.stats_summary().2, 0);
}

#[test]
fn concurrent_reads_observe_external_edits_between_rounds() {
    use std::sync::Barrier;
    let dir = Temp::new();
    let path = dir.0.join("file");
    let cache = cache();
    for round in 0..16u8 {
        fs::write(&path, [b'A' + round]).unwrap();
        let phase = Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    phase.wait();
                    assert_eq!(&**cache.read_file_verified(&path).unwrap(), &[b'A' + round]);
                });
            }
        });
    }
}

#[test]
fn external_invalidation_and_recency_survive_repeated_evictions() {
    let dir = Temp::new();
    let cache = WorkspaceCache::with_capacity(true, 8);
    let sub = dir.0.join("sub");
    fs::create_dir(&sub).unwrap();
    let kept = dir.0.join("kept");
    let changed = sub.join("changed");
    let other = sub.join("other");
    for p in [&kept, &changed, &other] {
        fs::write(p, b"data").unwrap();
    }
    cache.read_file_verified(&kept).unwrap();
    for _ in 0..8 {
        cache.read_file_verified(&changed).unwrap();
        assert!(cache.get_cached_bytes(&kept).is_some());
        cache.read_file_verified(&other).unwrap();
        assert!(cache.get_cached_bytes(&changed).is_none());
        cache.invalidate_tree_external(&sub);
        assert!(cache.get_cached_bytes(&other).is_none());
        assert_eq!(cache.stats_summary().2, 4);
    }
    assert!(cache.get_cached_bytes(&kept).is_some());
}
