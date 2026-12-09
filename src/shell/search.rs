use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use aho_corasick::AhoCorasick;
use deno_task_shell::{ExecuteResult, ShellCommand, ShellCommandContext, ShellPipeReader};
use futures::future::LocalBoxFuture;
use futures::FutureExt;
use grep_matcher::{Matcher, NoError};
use grep_regex::RegexMatcherBuilder;
use grep_searcher::{
    BinaryDetection, SearcherBuilder, Sink, SinkContext, SinkContextKind, SinkFinish, SinkMatch,
};
use ignore::overrides::{Override, OverrideBuilder};
use ignore::{WalkBuilder, WalkState};

use crate::args::{FlagSpec, ParseOptions, PosixArgParser};
use crate::encoding::{
    fallback_encoding_from_env_map, file_needs_fallback, for_each_decoded_line,
    for_each_decoded_slice_line, probe_needs_fallback, resolve_encoding_mode, to_grep_encoding,
    EncodingMode, PipeReaderAdapter, FALLBACK_PROBE_BYTES,
};
use crate::workspace_cache::{
    self, CachedFileEntry, DirWatcher, SearchReadResult, TreeBuildGuard, TreeLookup,
};

use super::exec::dispatch_subcommand;
use super::fence::{canonicalize_clean, ExecCtx, PathAccess};
use super::fs_ops::{arg_strings, format_path_display, stdin_is_connected};
use super::ExecStats;

static ACTIVE_WALKS: AtomicUsize = AtomicUsize::new(0);

type CachedByteRecord = (PathBuf, u64, u128, Arc<Vec<u8>>);
type SharedCachedByteRecords = Arc<Mutex<Vec<CachedByteRecord>>>;
type BinaryProbeRecord = (PathBuf, u64, u128);
type SharedBinaryProbeRecords = Arc<Mutex<Vec<BinaryProbeRecord>>>;

struct WalkPermit;
impl WalkPermit {
    fn acquire() -> Self {
        ACTIVE_WALKS.fetch_add(1, Ordering::Relaxed);
        Self
    }
    fn threads(&self) -> usize {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let active = ACTIVE_WALKS.load(Ordering::Relaxed).max(1);
        (cpus / active).clamp(1, 8)
    }
}
impl Drop for WalkPermit {
    fn drop(&mut self) {
        ACTIVE_WALKS.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(super) fn is_default_noise_dir(name: &str) -> bool {
    matches!(
        name,
        "target" | "node_modules" | "__pycache__" | ".venv" | ".mypy_cache" | ".pytest_cache"
    )
}

/// Checks whether any root or its ancestor directories contain `.git`, `.gitignore`, or `.ignore`.
pub(super) fn root_has_gitignore(roots: &[PathBuf]) -> bool {
    roots.iter().any(|r| {
        r.ancestors().any(|anc| {
            anc.join(".gitignore").is_file() || anc.join(".git").exists() || anc.join(".ignore").is_file()
        })
    })
}

fn emit_skipped_hint(stats: &ExecStats, skipped: usize, flag_hint: &str) {
    if skipped > 0 {
        if let Ok(mut h) = stats.hint.lock() {
            *h = Some(format!(
                "{skipped} hidden/ignored skipped (pass {flag_hint} for all)"
            ));
        }
    }
}

fn build_walk(
    roots: &[PathBuf],
    standard_filters: bool,
    hidden: bool,
    no_ignore: bool,
    max_depth: Option<usize>,
    apply_default_noise: bool,
    threads: usize,
) -> WalkBuilder {
    let mut wb = WalkBuilder::new(&roots[0]);
    for r in roots.iter().skip(1) {
        wb.add(r);
    }
    wb.standard_filters(standard_filters)
        .require_git(false)
        .hidden(!hidden)
        .git_ignore(!no_ignore)
        .git_global(!no_ignore)
        .git_exclude(!no_ignore)
        .ignore(!no_ignore)
        .max_depth(max_depth)
        .threads(threads);
    if apply_default_noise {
        let root_set: Vec<PathBuf> = roots.to_vec();
        wb.filter_entry(move |e| {
            if e.depth() > 0 && e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                let name = e.file_name().to_string_lossy();
                if is_default_noise_dir(&name) && !root_set.iter().any(|r| r == e.path()) {
                    return false;
                }
            }
            true
        });
    }
    wb
}

fn type_extensions(ty: &str) -> &'static [&'static str] {
    match ty {
        "rs" | "rust" => &["rs"],
        "py" | "python" => &["py", "pyi"],
        "js" => &["js", "mjs", "cjs", "jsx"],
        "ts" => &["ts", "mts", "cts", "tsx"],
        "luau" | "lua" => &["luau", "lua"],
        "c" => &["c", "h"],
        "cpp" => &["cpp", "cc", "cxx", "hpp", "hh", "h"],
        "json" => &["json", "jsonc"],
        "toml" => &["toml"],
        "md" | "markdown" => &["md", "mdx"],
        "sh" => &["sh", "bash", "zsh"],
        "yaml" | "yml" => &["yaml", "yml"],
        "html" => &["html", "htm"],
        "css" => &["css", "scss"],
        _ => &[],
    }
}

fn matches_types(ext_lower: &str, types: &[String]) -> bool {
    if types.is_empty() {
        return true;
    }
    types.iter().any(|t| {
        let exts = type_extensions(t);
        if exts.is_empty() {
            ext_lower == *t
        } else {
            exts.contains(&ext_lower)
        }
    })
}

// ============================================================================
// Unified `WorkspaceWalk`
// ============================================================================

pub(crate) struct WalkConfig<'a> {
    pub roots: &'a [PathBuf],
    pub cwd: &'a Path,
    pub standard_filters: bool,
    pub hidden: bool,
    pub no_ignore: bool,
    pub max_depth: Option<usize>,
    pub globs: &'a [String],
    pub types: &'a [String],
}

#[derive(Clone, Debug)]
pub(crate) struct WalkedFile {
    pub abs_path: PathBuf,
    pub rel_path: String,
    pub file_name: String,
    pub ext_lower: String,
    pub is_dir: bool,
    pub is_file: bool,
    pub is_symlink: bool,
    pub watched: bool,
}

pub(crate) struct WalkOutcome {
    pub files: Vec<WalkedFile>,
    pub skipped_ignored: usize,
    pub errors: Vec<String>,
    pub aborted: bool,
}

struct VisitOutcome {
    errors: Vec<String>,
    skipped_ignored: usize,
    aborted: bool,
}

pub(crate) struct WorkspaceWalk;

impl WorkspaceWalk {
    pub(crate) fn compile_overrides(base: &Path, globs: &[String]) -> Result<Option<Override>, String> {
        if globs.is_empty() {
            return Ok(None);
        }
        let mut ob = OverrideBuilder::new(base);
        for raw in globs {
            let norm = raw.replace('\\', "/");
            ob.add(&norm)
                .map_err(|e| format!("invalid glob '{raw}': {e}"))?;
        }
        ob.build().map(Some).map_err(|e| format!("invalid glob: {e}"))
    }

    fn override_allows(ov: &Override, abs_path: &Path, is_dir: bool) -> bool {
        if ov.is_empty() {
            return true;
        }
        if ov.matched(abs_path, is_dir).is_ignore() {
            return false;
        }
        if ov.num_ignores() > 0 {
            let base = ov.path();
            let mut cur = abs_path.parent();
            while let Some(p) = cur {
                if !p.starts_with(base) || p == base {
                    break;
                }
                if ov.matched(p, true).is_ignore() {
                    return false;
                }
                cur = p.parent();
            }
        }
        true
    }

    fn count_skipped_root(roots: &[PathBuf], hidden: bool, no_ignore: bool, apply_default_noise: bool) -> usize {
        if hidden || no_ignore || roots.len() != 1 || !roots[0].is_dir() {
            return 0;
        }
        let mut count = 0usize;
        if let Ok(rd) = fs::read_dir(&roots[0]) {
            for ent in rd.flatten() {
                let n = ent.file_name().to_string_lossy().into_owned();
                if n.starts_with('.') || (apply_default_noise && is_default_noise_dir(&n)) {
                    count += 1;
                }
            }
        }
        count
    }

    fn override_base<'a>(roots: &'a [PathBuf], cwd: &'a Path) -> &'a Path {
        if roots.len() == 1 && roots[0].is_dir() {
            &roots[0]
        } else {
            cwd
        }
    }

    /// Unified file/entry collector used by `rg --files`, `fd`, and Phase 2C `outline`.
    pub(crate) fn collect_files(
        cfg: &WalkConfig<'_>,
        ctx: &ExecCtx,
        files_only: bool,
        include_root_dir: bool,
    ) -> Result<WalkOutcome, String> {
        let ov_base = Self::override_base(cfg.roots, cfg.cwd);
        let ov = Self::compile_overrides(ov_base, cfg.globs)?;
        let out_entries: Mutex<Vec<WalkedFile>> = Mutex::new(Vec::new());

        let outcome = Self::visit_entries_parallel(
            cfg,
            ctx,
            ov.as_ref(),
            false,
            files_only,
            include_root_dir,
            Vec::<WalkedFile>::new,
            |local, entry, _bytes| {
                local.push(entry.clone());
            },
            |mut local| {
                if !local.is_empty() {
                    if let Ok(mut g) = out_entries.lock() {
                        g.append(&mut local);
                    }
                }
            },
        )?;

        let files = out_entries.into_inner().unwrap_or_default();
        Ok(WalkOutcome {
            files,
            skipped_ignored: outcome.skipped_ignored,
            errors: outcome.errors,
            aborted: outcome.aborted,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_entries_parallel<S, Init, Visit, Flush>(
        cfg: &WalkConfig<'_>,
        ctx: &ExecCtx,
        ov: Option<&Override>,
        cache_small_bytes: bool,
        files_only: bool,
        include_root_dir: bool,
        init_worker: Init,
        visit: Visit,
        flush_worker: Flush,
    ) -> Result<VisitOutcome, String>
    where
        S: Send,
        Init: Fn() -> S + Sync,
        Visit: Fn(&mut S, &WalkedFile, Option<Arc<Vec<u8>>>) + Sync,
        Flush: Fn(S) + Sync,
    {
        if cfg.roots.is_empty() {
            return Ok(VisitOutcome {
                errors: Vec::new(),
                skipped_ignored: 0,
                aborted: false,
            });
        }
        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
            return Ok(VisitOutcome {
                errors: Vec::new(),
                skipped_ignored: 0,
                aborted: true,
            });
        }

        let cache = workspace_cache::global();
        let mut lead_guard: Option<TreeBuildGuard> = None;
        if cfg.standard_filters && cfg.roots.len() == 1 && cfg.roots[0].is_dir() {
            let hot_tree = if ov.is_none() {
                match cache.get_or_lead_tree(
                    &cfg.roots[0],
                    cfg.hidden,
                    cfg.no_ignore,
                    cfg.max_depth,
                    Some(&ctx.stats.abort_flag),
                ) {
                    TreeLookup::Hit(tree) => Some(tree),
                    TreeLookup::Lead(guard) => {
                        lead_guard = Some(guard);
                        None
                    }
                    TreeLookup::Bypass => None,
                }
            } else {
                cache.get_tree(&cfg.roots[0], cfg.hidden, cfg.no_ignore, cfg.max_depth)
            };
            if let Some(tree) = hot_tree {
                let entries = &tree.entries;
                if !entries.is_empty() {
                    const STEAL_CHUNK: usize = 16;
                    let _permit = WalkPermit::acquire();
                    let workers = _permit.threads().min(entries.len()).max(1);
                    let next_idx = AtomicUsize::new(0);
                    let cwd_is_root = workspace_cache::paths_equal_ci(cfg.cwd, &tree.root);
                    std::thread::scope(|s| {
                        for _ in 0..workers {
                            let init_ref = &init_worker;
                            let visit_ref = &visit;
                            let flush_ref = &flush_worker;
                            let next_ref = &next_idx;
                            s.spawn(move || {
                                let mut state = init_ref();
                                loop {
                                    let start = next_ref.fetch_add(STEAL_CHUNK, Ordering::Relaxed);
                                    if start >= entries.len() {
                                        break;
                                    }
                                    let end = (start + STEAL_CHUNK).min(entries.len());
                                    for e in &entries[start..end] {
                                        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                                            break;
                                        }
                                        if files_only && !e.is_file {
                                            continue;
                                        }
                                        if ctx.root.is_some()
                                            && e.is_symlink
                                            && ctx
                                                .resolve_path(
                                                    cfg.cwd,
                                                    &e.abs_path.to_string_lossy(),
                                                    PathAccess::Read,
                                                )
                                                .is_err()
                                        {
                                            continue;
                                        }
                                        if !matches_types(&e.ext_lower, cfg.types) {
                                            continue;
                                        }
                                        if let Some(ov_ref) = ov {
                                            if !Self::override_allows(ov_ref, &e.abs_path, e.is_dir)
                                            {
                                                continue;
                                            }
                                        }
                                        let rel = if cwd_is_root && !e.rel_path.is_empty() {
                                            e.rel_path.clone()
                                        } else {
                                            format_path_display(cfg.cwd, &e.abs_path)
                                        };
                                        let walked = WalkedFile {
                                            abs_path: e.abs_path.clone(),
                                            rel_path: rel,
                                            file_name: e.file_name.clone(),
                                            ext_lower: e.ext_lower.clone(),
                                            is_dir: e.is_dir,
                                            is_file: e.is_file,
                                            is_symlink: e.is_symlink,
                                            watched: true,
                                        };
                                        visit_ref(&mut state, &walked, None);
                                    }
                                    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                                        break;
                                    }
                                }
                                flush_ref(state);
                            });
                        }
                    });
                }
                return Ok(VisitOutcome {
                    errors: Vec::new(),
                    skipped_ignored: tree.skipped_ignored,
                    aborted: ctx.stats.abort_flag.load(Ordering::Relaxed),
                });
            }
        }

        let permit = WalkPermit::acquire();
        let apply_default_noise = cfg.standard_filters && !cfg.no_ignore && !root_has_gitignore(cfg.roots);
        let walk_ticket: Option<(Arc<DirWatcher>, u64)> =
            if cfg.standard_filters && cfg.roots.len() == 1 && cfg.roots[0].is_dir() && cache.is_enabled() {
                cache.begin_watched_walk(&cfg.roots[0])
            } else {
                None
            };
        // Only populate the unfiltered `(root, hidden, no_ignore, max_depth)` cache when no glob overrides filter the walk.
        let record_tree = walk_ticket.is_some() && ov.is_none();
        let mut wb = build_walk(
            cfg.roots,
            cfg.standard_filters,
            cfg.hidden,
            cfg.no_ignore,
            cfg.max_depth,
            apply_default_noise,
            permit.threads(),
        );
        if let Some(ov_ref) = ov {
            wb.overrides(ov_ref.clone());
        }

        let collected_tree: Arc<Mutex<Vec<CachedFileEntry>>> = Arc::new(Mutex::new(Vec::new()));
        let collected_bytes: SharedCachedByteRecords = Arc::new(Mutex::new(Vec::new()));
        let collected_binaries: SharedBinaryProbeRecords = Arc::new(Mutex::new(Vec::new()));
        let errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let base_root = cfg.roots[0].clone();

        struct WorkerFlush<'a, S, Flush: Fn(S) + Sync> {
            state: Option<S>,
            flush_fn: &'a Flush,
            local_tree: Vec<CachedFileEntry>,
            local_bytes: Vec<CachedByteRecord>,
            local_bytes_total: usize,
            local_binaries: Vec<BinaryProbeRecord>,
            local_errs: Vec<String>,
            shared_tree: Arc<Mutex<Vec<CachedFileEntry>>>,
            shared_bytes: SharedCachedByteRecords,
            shared_binaries: SharedBinaryProbeRecords,
            shared_errs: Arc<Mutex<Vec<String>>>,
        }
        impl<S, Flush: Fn(S) + Sync> Drop for WorkerFlush<'_, S, Flush> {
            fn drop(&mut self) {
                if let Some(s) = self.state.take() {
                    (self.flush_fn)(s);
                }
                if !self.local_tree.is_empty() {
                    if let Ok(mut g) = self.shared_tree.lock() {
                        g.append(&mut self.local_tree);
                    }
                }
                if !self.local_bytes.is_empty() {
                    if let Ok(mut g) = self.shared_bytes.lock() {
                        g.append(&mut self.local_bytes);
                    }
                }
                if !self.local_binaries.is_empty() {
                    if let Ok(mut g) = self.shared_binaries.lock() {
                        g.append(&mut self.local_binaries);
                    }
                }
                if !self.local_errs.is_empty() {
                    if let Ok(mut g) = self.shared_errs.lock() {
                        g.append(&mut self.local_errs);
                    }
                }
            }
        }

        std::thread::scope(|_scope| {
            wb.build_parallel().run(|| {
                let mut wf = WorkerFlush {
                    state: Some(init_worker()),
                    flush_fn: &flush_worker,
                    local_tree: Vec::new(),
                    local_bytes: Vec::new(),
                    local_bytes_total: 0,
                    local_binaries: Vec::new(),
                    local_errs: Vec::new(),
                    shared_tree: collected_tree.clone(),
                    shared_bytes: collected_bytes.clone(),
                    shared_binaries: collected_binaries.clone(),
                    shared_errs: errors.clone(),
                };
                let visit_ref = &visit;
                let base_root_w = base_root.clone();

                Box::new(move |entry| {
                    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                        return WalkState::Quit;
                    }
                    let e = match entry {
                        Ok(e) => e,
                        Err(err) => {
                            wf.local_errs.push(err.to_string());
                            return WalkState::Continue;
                        }
                    };
                    if !include_root_dir && e.depth() == 0 && e.file_type().is_some_and(|t| t.is_dir()) {
                        return WalkState::Continue;
                    }
                    if ctx.root.is_some()
                        && e.path_is_symlink()
                        && ctx
                            .resolve_path(cfg.cwd, &e.path().to_string_lossy(), PathAccess::Read)
                            .is_err()
                    {
                        return WalkState::Continue;
                    }
                    let path = e.path();
                    let ft = e.file_type();
                    let is_f = ft.map(|t| t.is_file()).unwrap_or(false);
                    let is_d = ft.map(|t| t.is_dir()).unwrap_or(false);
                    let is_l = ft.map(|t| t.is_symlink()).unwrap_or(false);
                    let file_name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .to_string();
                    let ext_lower = if is_f {
                        path.extension()
                            .and_then(|x| x.to_str())
                            .map(|x| x.to_ascii_lowercase())
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };

                    // Preserve files, symlinks, and non-root directories in the cached snapshot.
                    if record_tree && (is_f || is_l || (is_d && e.depth() > 0)) {
                        wf.local_tree.push(CachedFileEntry {
                            abs_path: path.to_path_buf(),
                            rel_path: format_path_display(&base_root_w, path),
                            file_name: file_name.clone(),
                            ext_lower: ext_lower.clone(),
                            is_dir: is_d,
                            is_file: is_f,
                            is_symlink: is_l,
                        });
                    }
                    if files_only && !is_f {
                        return WalkState::Continue;
                    }
                    if !matches_types(&ext_lower, cfg.types) {
                        return WalkState::Continue;
                    }
                    if let Some(ov_ref) = ov {
                        if !Self::override_allows(ov_ref, path, is_d) {
                            return WalkState::Continue;
                        }
                    }

                    let preloaded = if cache_small_bytes && is_f && record_tree {
                        fs::File::open(path).ok().and_then(|mut f| {
                            let m = f.metadata().ok()?;
                            let (sz, mt) = workspace_cache::metadata_sig(&m);
                            if sz <= workspace_cache::MAX_SINGLE_CACHED_FILE_BYTES as u64 {
                                let mut bytes = Vec::with_capacity(sz as usize);
                                f.read_to_end(&mut bytes).ok()?;
                                let arc_bytes = Arc::new(bytes);
                                let sample = &arc_bytes[..arc_bytes.len().min(8192)];
                                if workspace_cache::is_binary_sample(sample) {
                                    wf.local_binaries.push((path.to_path_buf(), sz, mt));
                                } else if wf.local_bytes_total < 8 * 1024 * 1024 {
                                    wf.local_bytes_total += arc_bytes.len();
                                    wf.local_bytes.push((
                                        path.to_path_buf(),
                                        sz,
                                        mt,
                                        arc_bytes.clone(),
                                    ));
                                }
                                Some(arc_bytes)
                            } else {
                                let mut probe = [0u8; 8192];
                                if let Ok(n) = f.read(&mut probe) {
                                    if workspace_cache::is_binary_sample(&probe[..n]) {
                                        wf.local_binaries.push((path.to_path_buf(), sz, mt));
                                    }
                                }
                                None
                            }
                        })
                    } else {
                        None
                    };

                    let walked = WalkedFile {
                        abs_path: path.to_path_buf(),
                        rel_path: format_path_display(cfg.cwd, path),
                        file_name,
                        ext_lower,
                        is_dir: is_d,
                        is_file: is_f,
                        is_symlink: is_l,
                        watched: record_tree,
                    };
                    if let Some(ref mut s) = wf.state {
                        visit_ref(s, &walked, preloaded);
                    }
                    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                        WalkState::Quit
                    } else {
                        WalkState::Continue
                    }
                })
            });
        });

        let aborted = ctx.stats.abort_flag.load(Ordering::Relaxed);
        let errs = errors
            .lock()
            .map_err(|_| "lock poisoned".to_string())?
            .clone();
        let skipped_ignored =
            Self::count_skipped_root(cfg.roots, cfg.hidden, cfg.no_ignore, apply_default_noise);

        if let Some(ticket) = walk_ticket.filter(|_| record_tree && errs.is_empty() && !aborted) {
            let tree_vec =
                std::mem::take(&mut *collected_tree.lock().unwrap_or_else(|e| e.into_inner()));
            cache.put_tree(
                &cfg.roots[0],
                cfg.hidden,
                cfg.no_ignore,
                cfg.max_depth,
                tree_vec,
                skipped_ignored,
                Some(ticket),
            );
            if cache_small_bytes {
                let batch_bytes =
                    std::mem::take(&mut *collected_bytes.lock().unwrap_or_else(|e| e.into_inner()));
                cache.put_file_bytes_batch(batch_bytes);
                let batch_bins = std::mem::take(
                    &mut *collected_binaries.lock().unwrap_or_else(|e| e.into_inner()),
                );
                cache.put_binary_batch(batch_bins);
            }
        }
        drop(lead_guard);

        Ok(VisitOutcome {
            errors: errs,
            skipped_ignored,
            aborted,
        })
    }
}

// ============================================================================
// Built-in: `rg` / `grep` (parallel `WorkspaceWalk` + `grep-searcher` + `grep-regex`)
// ============================================================================

pub(super) struct SearchCommand {
    pub is_rg: bool,
    pub ctx: ExecCtx,
}

impl ShellCommand for SearchCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let is_rg = self.is_rg;
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let env = context.state.env_vars().clone();
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let has_stdin = stdin_is_connected(&context.stdin);
            let mut stdin = context.stdin;

            let code = tokio::task::spawn_blocking(move || {
                match run_search_sync(is_rg, &args, &cwd, has_stdin, &mut stdin, Some(&env), &ctx) {
                    Ok((code, out, err)) => {
                        if !out.is_empty() {
                            let _ = stdout.write_all(out.as_bytes());
                        }
                        if !err.is_empty() {
                            let _ = stderr.write_all(err.as_bytes());
                        }
                        code
                    }
                    Err((code, err)) => {
                        let _ = stderr.write_line(&err);
                        code
                    }
                }
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

struct SearchSink<'a> {
    matcher: &'a grep_regex::RegexMatcher,
    prefix_name: Option<&'a str>,
    invert_match: bool,
    only_matching: bool,
    quiet: bool,
    count_only: bool,
    files_with_matches: bool,
    line_nums: bool,
    out: &'a mut String,
    count: u64,
    found_any: Option<&'a AtomicBool>,
    abort_flag: Option<&'a AtomicBool>,
    binary_offset: Option<u64>,
}

fn trim_crlf_bytes(mut s: &[u8]) -> &[u8] {
    while s.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
        s = &s[..s.len() - 1];
    }
    s
}

impl Sink for SearchSink<'_> {
    type Error = io::Error;

    fn matched(
        &mut self,
        _searcher: &grep_searcher::Searcher,
        mat: &SinkMatch<'_>,
    ) -> Result<bool, Self::Error> {
        if self.abort_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return Ok(false);
        }
        self.count += 1;
        if let Some(flag) = self.found_any {
            flag.store(true, Ordering::Relaxed);
        }
        if self.quiet || self.files_with_matches {
            return Ok(false);
        }
        if self.count_only {
            return Ok(true);
        }
        let line_bytes = trim_crlf_bytes(mat.bytes());
        let lnum = mat.line_number().unwrap_or(0);
        if self.only_matching && !self.invert_match {
            let _ = self.matcher.find_iter(line_bytes, |m| {
                let snip = String::from_utf8_lossy(&line_bytes[m.start()..m.end()]);
                match (self.prefix_name, self.line_nums) {
                    (Some(p), true) => self.out.push_str(&format!("{p}:{lnum}:{snip}\n")),
                    (Some(p), false) => self.out.push_str(&format!("{p}:{snip}\n")),
                    (None, true) => self.out.push_str(&format!("{lnum}:{snip}\n")),
                    (None, false) => self.out.push_str(&format!("{snip}\n")),
                }
                true
            });
        } else {
            let text = String::from_utf8_lossy(line_bytes);
            match (self.prefix_name, self.line_nums) {
                (Some(p), true) => self.out.push_str(&format!("{p}:{lnum}:{text}\n")),
                (Some(p), false) => self.out.push_str(&format!("{p}:{text}\n")),
                (None, true) => self.out.push_str(&format!("{lnum}:{text}\n")),
                (None, false) => self.out.push_str(&format!("{text}\n")),
            }
        }
        Ok(true)
    }

    fn context(
        &mut self,
        _searcher: &grep_searcher::Searcher,
        ctx: &SinkContext<'_>,
    ) -> Result<bool, Self::Error> {
        if self.quiet || self.count_only || self.files_with_matches || self.only_matching {
            return Ok(true);
        }
        if !matches!(ctx.kind(), SinkContextKind::Before | SinkContextKind::After) {
            return Ok(true);
        }
        let line_bytes = trim_crlf_bytes(ctx.bytes());
        let text = String::from_utf8_lossy(line_bytes);
        let lnum = ctx.line_number().unwrap_or(0);
        match (self.prefix_name, self.line_nums) {
            (Some(p), true) => self.out.push_str(&format!("{p}-{lnum}-{text}\n")),
            (Some(p), false) => self.out.push_str(&format!("{p}-{text}\n")),
            (None, true) => self.out.push_str(&format!("{lnum}-{text}\n")),
            (None, false) => self.out.push_str(&format!("{text}\n")),
        }
        Ok(true)
    }

    fn context_break(&mut self, _searcher: &grep_searcher::Searcher) -> Result<bool, Self::Error> {
        if !self.quiet && !self.count_only && !self.files_with_matches && !self.only_matching {
            self.out.push_str("--\n");
        }
        Ok(true)
    }

    fn finish(
        &mut self,
        _searcher: &grep_searcher::Searcher,
        finish: &SinkFinish,
    ) -> Result<(), Self::Error> {
        self.binary_offset = finish.binary_byte_offset();
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn search_slice_matches(
    searcher: &mut grep_searcher::Searcher,
    matcher: &grep_regex::RegexMatcher,
    buf: &[u8],
    invert_match: bool,
    only_matching: bool,
    quiet: bool,
    count_only: bool,
    files_with_matches: bool,
    line_nums: bool,
    prefix_name: Option<&str>,
) -> Result<(u64, String, Option<u64>), String> {
    let mut out = String::new();
    let mut sink = SearchSink {
        matcher,
        prefix_name,
        invert_match,
        only_matching,
        quiet,
        count_only,
        files_with_matches,
        line_nums,
        out: &mut out,
        count: 0,
        found_any: None,
        abort_flag: None,
        binary_offset: None,
    };
    searcher
        .search_slice(matcher, buf, &mut sink)
        .map_err(|e| format!("search error: {e}"))?;
    let count = sink.count;
    let binary_offset = sink.binary_offset;
    Ok((count, out, binary_offset))
}

#[allow(clippy::too_many_arguments)]
fn build_searcher(
    bin_det: BinaryDetection,
    invert_match: bool,
    before_ctx: usize,
    after_ctx: usize,
    max_count: Option<u64>,
    grep_encoding: Option<grep_searcher::Encoding>,
    bom_sniffing: bool,
    crlf: bool,
) -> grep_searcher::Searcher {
    let mut b = SearcherBuilder::new();
    let line_term = if crlf {
        grep_matcher::LineTerminator::crlf()
    } else {
        grep_matcher::LineTerminator::byte(b'\n')
    };
    b.binary_detection(bin_det)
        .line_terminator(line_term)
        .line_number(true)
        .invert_match(invert_match)
        .before_context(before_ctx)
        .after_context(after_ctx)
        .max_matches(max_count)
        .bom_sniffing(bom_sniffing);
    if grep_encoding.is_some() {
        b.encoding(grep_encoding);
    }
    b.build()
}

fn search_exit_code(found: bool, quiet: bool, had_error: bool) -> i32 {
    if had_error && !(quiet && found) {
        2
    } else {
        i32::from(!found)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CaseMode {
    Sensitive,
    Insensitive,
    Smart,
}

impl CaseMode {
    fn apply(self, builder: &mut RegexMatcherBuilder) {
        match self {
            Self::Sensitive => {}
            Self::Insensitive => {
                builder.case_insensitive(true);
            }
            Self::Smart => {
                builder.case_smart(true);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn search_one_file(
    path: &Path,
    display: &str,
    preloaded_bytes: Option<Arc<Vec<u8>>>,
    is_explicit: bool,
    watched: bool,
    matcher: &grep_regex::RegexMatcher,
    active_searcher: &mut grep_searcher::Searcher,
    fallback_searcher: Option<&mut grep_searcher::Searcher>,
    invert_match: bool,
    only_matching: bool,
    quiet: bool,
    count_only: bool,
    files_with_matches: bool,
    show_prefix: bool,
    line_nums: bool,
    text_mode: bool,
    encoding_mode: EncodingMode,
    fallback_enc: Option<&'static encoding_rs::Encoding>,
    found_any: &AtomicBool,
    abort_flag: &AtomicBool,
) -> Result<Option<String>, io::Error> {
    let mut file_out = String::new();
    let prefix_opt = if show_prefix { Some(display) } else { None };
    let mut sink = SearchSink {
        matcher,
        prefix_name: prefix_opt,
        invert_match,
        only_matching,
        quiet,
        count_only,
        files_with_matches,
        line_nums,
        out: &mut file_out,
        count: 0,
        found_any: Some(found_any),
        abort_flag: Some(abort_flag),
        binary_offset: None,
    };

    let bytes_opt = if let Some(b) = preloaded_bytes {
        Some(b)
    } else if watched {
        match workspace_cache::global().read_or_probe_for_search(path, text_mode)? {
            SearchReadResult::SkipBinary => return Ok(None),
            SearchReadResult::Bytes(b) => Some(b),
            SearchReadResult::StreamFromDisk => None,
        }
    } else {
        None
    };

    if let Some(bytes) = bytes_opt {
        let use_fb = encoding_mode == EncodingMode::Auto
            && fallback_enc.is_some_and(|fb| {
                probe_needs_fallback(
                    &bytes[..bytes.len().min(FALLBACK_PROBE_BYTES)],
                    bytes.len() <= FALLBACK_PROBE_BYTES,
                    fb,
                    text_mode,
                )
            });
        let can_fast_reject = !is_explicit
            && !invert_match
            && !use_fb
            && !matches!(encoding_mode, EncodingMode::Explicit(_))
            && !bytes.starts_with(b"\xEF\xBB\xBF")
            && !(encoding_mode.bom_sniffing()
                && (bytes.starts_with(b"\xFF\xFE") || bytes.starts_with(b"\xFE\xFF")));
        if can_fast_reject && !matcher.is_match(&bytes).unwrap_or(true) {
            return Ok(None);
        }
        let s = if use_fb {
            fallback_searcher.unwrap_or(active_searcher)
        } else {
            active_searcher
        };
        s.search_slice(matcher, &bytes, &mut sink)?;
    } else {
        let use_fb = encoding_mode == EncodingMode::Auto
            && fallback_enc.is_some_and(|fb| file_needs_fallback(path, fb, text_mode));
        let s = if use_fb {
            fallback_searcher.unwrap_or(active_searcher)
        } else {
            active_searcher
        };
        s.search_path(matcher, path, &mut sink)?;
    }

    let count = sink.count;
    let binary_offset = sink.binary_offset;
    if count > 0 {
        if files_with_matches {
            file_out = format!("{display}\n");
        } else if count_only {
            file_out = if show_prefix {
                format!("{display}:{count}\n")
            } else {
                format!("{count}\n")
            };
        } else if !text_mode && is_explicit {
            if let Some(off) = binary_offset {
                file_out = if show_prefix {
                    format!("{display}: binary file matches (found \"\\0\" byte around offset {off})\n")
                } else {
                    format!("binary file matches (found \"\\0\" byte around offset {off})\n")
                };
            }
        }
        if !file_out.is_empty() {
            return Ok(Some(file_out));
        }
    }
    Ok(None)
}

/// Parsed `rg` / `grep` invocation. Every field corresponds to behavior the built-in
/// implements faithfully; anything else is reported as `SearchArgError::Unsupported`
/// (and the compat layer delegates the command to the real tool).
pub(crate) struct SearchArgs {
    case_mode: CaseMode,
    fixed_strings: bool,
    word_regexp: bool,
    line_regexp: bool,
    invert_match: bool,
    show_line_numbers: Option<bool>,
    files_with_matches: bool,
    count_only: bool,
    per_pattern_counts: bool,
    files_mode: bool,
    quiet: bool,
    only_matching: bool,
    text_mode: bool,
    encoding_mode: EncodingMode,
    hidden: bool,
    no_ignore: bool,
    force_heading: Option<bool>,
    max_count: Option<u64>,
    max_depth: Option<usize>,
    before_ctx: usize,
    after_ctx: usize,
    globs: Vec<String>,
    types: Vec<String>,
    patterns: Vec<String>,
    positional: Vec<String>,
    /// grep: `-E` (ERE) instead of the default BRE.
    extended: bool,
    /// grep: `-r` / `-R`.
    recursive: bool,
    /// `--no-messages` (grep `-s`): drop per-file error messages.
    no_messages: bool,
    /// rg `--crlf`: let `$` match before `\r\n` (grep always strips the CR).
    crlf: bool,
}

pub(crate) enum SearchArgError {
    /// A flag the built-in does not implement faithfully (delegate to the real tool).
    Unsupported(String),
    /// A malformed invocation the real tool would reject as well.
    Invalid(i32, String),
}

fn parse_num<T: std::str::FromStr>(cmd: &str, flag: &str, v: Option<&String>) -> Result<T, SearchArgError> {
    let v = v.ok_or_else(|| SearchArgError::Invalid(2, format!("{cmd}: {flag} requires a value")))?;
    v.parse()
        .map_err(|_| SearchArgError::Invalid(2, format!("{cmd}: invalid {flag} value '{v}'")))
}

fn color_value_ok(v: &str) -> bool {
    matches!(v, "never" | "auto")
}

fn take_short_val(
    chars: &[char],
    j: usize,
    args: &[String],
    i: &mut usize,
    cmd_name: &str,
    flag: &str,
) -> Result<String, SearchArgError> {
    if j + 1 < chars.len() {
        Ok(chars[j + 1..].iter().collect())
    } else {
        *i += 1;
        args.get(*i)
            .cloned()
            .ok_or_else(|| SearchArgError::Invalid(2, format!("{cmd_name}: {flag} requires a value")))
    }
}

pub(crate) fn parse_search_args(is_rg: bool, args: &[String]) -> Result<SearchArgs, SearchArgError> {
    use SearchArgError::{Invalid, Unsupported};
    let cmd = if is_rg { "rg" } else { "grep" };
    let mut p = SearchArgs {
        case_mode: CaseMode::Sensitive,
        fixed_strings: false,
        word_regexp: false,
        line_regexp: false,
        invert_match: false,
        show_line_numbers: None,
        files_with_matches: false,
        count_only: false,
        per_pattern_counts: false,
        files_mode: false,
        quiet: false,
        only_matching: false,
        text_mode: false,
        encoding_mode: EncodingMode::Auto,
        hidden: !is_rg,
        no_ignore: !is_rg,
        force_heading: None,
        max_count: None,
        max_depth: None,
        before_ctx: 0,
        after_ctx: 0,
        globs: Vec::new(),
        types: Vec::new(),
        patterns: Vec::new(),
        positional: Vec::new(),
        extended: false,
        recursive: false,
        no_messages: false,
        crlf: false,
    };
    let mut after_dashdash = false;
    let mut unrestricted = 0;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if !after_dashdash && arg == "--" {
            after_dashdash = true;
            i += 1;
            continue;
        }
        if !after_dashdash && arg.starts_with("--") {
            let (name, inline) = match arg.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (arg, None),
            };
            // value for flags that take one: inline `--x=v` or the next argument
            let value = |i: &mut usize| -> Option<String> {
                if inline.is_some() {
                    inline.clone()
                } else {
                    *i += 1;
                    args.get(*i).cloned()
                }
            };
            match (name, is_rg) {
                ("--ignore-case", _) => p.case_mode = CaseMode::Insensitive,
                ("--fixed-strings", _) => p.fixed_strings = true,
                ("--word-regexp", _) => p.word_regexp = true,
                ("--line-regexp", _) => p.line_regexp = true,
                ("--invert-match", _) => p.invert_match = true,
                ("--line-number", _) => p.show_line_numbers = Some(true),
                ("--files-with-matches", _) => p.files_with_matches = true,
                ("--count", _) => p.count_only = true,
                ("--quiet", _) => p.quiet = true,
                ("--silent", false) => p.quiet = true,
                ("--only-matching", _) => p.only_matching = true,
                ("--with-filename", _) => p.force_heading = Some(true),
                ("--no-filename", _) => p.force_heading = Some(false),
                ("--text", _) => p.text_mode = true,
                ("--no-messages", _) => p.no_messages = true,
                ("--smart-case", true) => p.case_mode = CaseMode::Smart,
                ("--case-sensitive", true) => p.case_mode = CaseMode::Sensitive,
                ("--no-line-number", true) => p.show_line_numbers = Some(false),
                ("--counts", true) => p.per_pattern_counts = true,
                ("--files", true) => p.files_mode = true,
                ("--hidden", true) => p.hidden = true,
                ("--no-ignore" | "--no-ignore-vcs", true) => p.no_ignore = true,
                ("--no-heading" | "--no-config", true) => {}
                ("--crlf", true) => p.crlf = true,
                ("--no-crlf", true) => p.crlf = false,
                ("--extended-regexp", false) => p.extended = true,
                ("--basic-regexp", false) => p.extended = false,
                ("--recursive" | "--dereference-recursive", false) => p.recursive = true,
                ("--color" | "--colour", false) if inline.as_deref().is_none_or(color_value_ok) => {}
                ("--color" | "--colour", true) => {
                    let v = value(&mut i).unwrap_or_default();
                    if !color_value_ok(&v) {
                        return Err(Unsupported(format!("{name} {v}")));
                    }
                }
                ("--threads", true) => {
                    let _: usize = parse_num(cmd, name, value(&mut i).as_ref())?;
                }
                ("--glob", true) => {
                    let g = value(&mut i).ok_or_else(|| Invalid(2, format!("{cmd}: --glob requires a value")))?;
                    p.globs.push(g);
                }
                ("--type", true) => {
                    let t = value(&mut i).ok_or_else(|| Invalid(2, format!("{cmd}: --type requires a value")))?;
                    p.types.push(t.to_ascii_lowercase());
                }
                ("--max-count", _) => p.max_count = Some(parse_num(cmd, name, value(&mut i).as_ref())?),
                ("--max-depth", true) => p.max_depth = Some(parse_num(cmd, name, value(&mut i).as_ref())?),
                ("--before-context", _) => p.before_ctx = parse_num(cmd, name, value(&mut i).as_ref())?,
                ("--after-context", _) => p.after_ctx = parse_num(cmd, name, value(&mut i).as_ref())?,
                ("--context", _) => {
                    let n: usize = parse_num(cmd, name, value(&mut i).as_ref())?;
                    p.before_ctx = n;
                    p.after_ctx = n;
                }
                ("--regexp", _) => {
                    let v = value(&mut i).ok_or_else(|| Invalid(2, format!("{cmd}: --regexp requires a pattern")))?;
                    p.patterns.push(v);
                }
                ("--encoding", true) => {
                    let v = value(&mut i).ok_or_else(|| Invalid(2, format!("{cmd}: --encoding requires an encoding name")))?;
                    p.encoding_mode = resolve_encoding_mode(&v).map_err(|e| Invalid(2, format!("{cmd}: {e}")))?;
                }
                _ => return Err(Unsupported(name.to_string())),
            }
            i += 1;
            continue;
        }
        if !after_dashdash && arg.starts_with('-') && arg.len() > 1 {
            let chars: Vec<char> = arg[1..].chars().collect();
            let mut j = 0;
            while j < chars.len() {
                let c = chars[j];
                // short flags taking a value: rest of the cluster or the next argument
                let takes_value = matches!(c, 'm' | 'A' | 'B' | 'C' | 'e')
                    || (is_rg && matches!(c, 'E' | 'g' | 't' | 'j'));
                if takes_value {
                    let flag = format!("-{c}");
                    let val = take_short_val(&chars, j, args, &mut i, cmd, &flag)?;
                    let num = |v: &str| -> Result<usize, SearchArgError> {
                        v.parse().map_err(|_| Invalid(2, format!("{cmd}: invalid {flag} '{v}'")))
                    };
                    match c {
                        'm' => p.max_count = Some(num(&val)? as u64),
                        'A' => p.after_ctx = num(&val)?,
                        'B' => p.before_ctx = num(&val)?,
                        'C' => {
                            let n = num(&val)?;
                            p.before_ctx = n;
                            p.after_ctx = n;
                        }
                        'e' => p.patterns.push(val),
                        'E' => {
                            p.encoding_mode = resolve_encoding_mode(&val).map_err(|e| Invalid(2, format!("{cmd}: {e}")))?;
                        }
                        'g' => p.globs.push(val),
                        't' => p.types.push(val.to_ascii_lowercase()),
                        _ => {
                            num(&val)?; // -j threads: output is identical
                        }
                    }
                    break;
                }
                match (c, is_rg) {
                    ('i', _) => p.case_mode = CaseMode::Insensitive,
                    ('F', _) => p.fixed_strings = true,
                    ('w', _) => p.word_regexp = true,
                    ('x', _) => p.line_regexp = true,
                    ('v', _) => p.invert_match = true,
                    ('n', _) => p.show_line_numbers = Some(true),
                    ('l', _) => p.files_with_matches = true,
                    ('c', _) => p.count_only = true,
                    ('q', _) => p.quiet = true,
                    ('o', _) => p.only_matching = true,
                    ('H', _) => p.force_heading = Some(true),
                    ('a', _) => p.text_mode = true,
                    ('S', true) => p.case_mode = CaseMode::Smart,
                    ('s', true) => p.case_mode = CaseMode::Sensitive,
                    ('N', true) => p.show_line_numbers = Some(false),
                    ('I', true) => p.force_heading = Some(false),
                    ('.', true) => p.hidden = true,
                    ('u', true) => {
                        unrestricted += 1;
                        p.no_ignore = true;
                        if unrestricted >= 2 {
                            p.hidden = true;
                        }
                        if unrestricted >= 3 {
                            p.text_mode = true;
                        }
                    }
                    ('h', false) => p.force_heading = Some(false),
                    ('s', false) => p.no_messages = true,
                    ('r' | 'R', false) => p.recursive = true,
                    ('E', false) => p.extended = true,
                    ('G', false) => p.extended = false,
                    _ => return Err(Unsupported(format!("-{c}"))),
                }
                j += 1;
            }
            i += 1;
            continue;
        }
        p.positional.push(arg.to_string());
        i += 1;
    }
    Ok(p)
}

/// Patterns as the matcher sees them: grep BRE/ERE translated to Rust syntax, `-x`
/// applied. Returns the patterns and whether they are still fixed strings.
fn finalize_search_patterns(
    is_rg: bool,
    patterns: Vec<String>,
    fixed_strings: bool,
    extended: bool,
    line_regexp: bool,
) -> Result<(Vec<String>, bool), String> {
    let mut out = Vec::with_capacity(patterns.len());
    for pat in patterns {
        let rust = if fixed_strings {
            if line_regexp { crate::compat::regex_escape(&pat) } else { pat }
        } else if is_rg {
            pat
        } else {
            crate::compat::posix_to_rust_regex(&pat, !extended)?
        };
        out.push(if line_regexp { format!("^(?:{rust})$") } else { rust });
    }
    Ok((out, fixed_strings && !line_regexp))
}

/// Pre-execution check used by the compatibility layer.
pub(crate) fn search_args_supported(is_rg: bool, args: &[String]) -> Result<(), String> {
    let p = match parse_search_args(is_rg, args) {
        Ok(p) => p,
        Err(SearchArgError::Unsupported(tok)) => return Err(tok),
        Err(SearchArgError::Invalid(..)) => return Ok(()),
    };
    if is_rg || p.files_mode {
        return Ok(());
    }
    let mut patterns = p.patterns;
    if patterns.is_empty() {
        match p.positional.into_iter().next() {
            Some(pat) => patterns.push(pat),
            None => return Ok(()),
        }
    }
    let (pats, fixed) = finalize_search_patterns(false, patterns, p.fixed_strings, p.extended, p.line_regexp)
        .map_err(|e| format!("pattern ({e})"))?;
    let mut builder = RegexMatcherBuilder::new();
    builder.fixed_strings(fixed);
    builder
        .build_many(&pats)
        .map(|_| ())
        .map_err(|_| "pattern syntax".to_string())
}

/// Longest operand root containing `path`, and `path` spelled from that operand as typed.
pub(crate) fn find_display_path(roots: &[(String, PathBuf)], path: &Path) -> Option<(usize, String)> {
    let (idx, (disp, root)) = roots
        .iter()
        .enumerate()
        .filter(|(_, (_, r))| path.starts_with(r))
        .max_by_key(|(_, (_, r))| r.as_os_str().len())?;
    let rest = path.strip_prefix(root).ok()?;
    let rest: Vec<String> = rest.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
    if rest.is_empty() {
        return Some((idx, disp.clone()));
    }
    let joined = rest.join("/");
    if disp.ends_with('/') || disp.ends_with('\\') {
        Some((idx, format!("{disp}{joined}")))
    } else {
        Some((idx, format!("{disp}/{joined}")))
    }
}

/// Output path for a searched file: relative to the operand as typed when paths were
/// given (`grep -r x .` prints `./src/a`), otherwise relative to the cwd.
pub(crate) fn operand_display(operands: &[(String, PathBuf)], cwd: &Path, path: &Path) -> String {
    if !operands.is_empty() {
        if let Some((_, s)) = find_display_path(operands, path) {
            return s;
        }
    }
    format_path_display(cwd, path)
}

pub(super) fn run_search_sync(
    is_rg: bool,
    args: &[String],
    cwd: &Path,
    has_stdin: bool,
    stdin: &mut ShellPipeReader,
    env: Option<&HashMap<OsString, OsString>>,
    ctx: &ExecCtx,
) -> Result<(i32, String, String), (i32, String)> {
    let cmd_name = if is_rg { "rg" } else { "grep" };
    let mut parsed = parse_search_args(is_rg, args).map_err(|e| match e {
        SearchArgError::Unsupported(tok) => (2, format!("{cmd_name}: unsupported flag '{tok}'")),
        SearchArgError::Invalid(code, msg) => (code, msg),
    })?;
    let no_messages = parsed.no_messages;
    let quiet = parsed.quiet;

    // GNU grep: without -r, directories are errors and no path means stdin.
    let mut dir_errors = String::new();
    if !is_rg && !parsed.recursive && !parsed.files_mode {
        let pattern_slots = usize::from(parsed.patterns.is_empty());
        if parsed.positional.len() <= pattern_slots && !has_stdin {
            return Ok((1, String::new(), String::new()));
        }
        let mut kept = Vec::with_capacity(parsed.positional.len());
        for (idx, a) in std::mem::take(&mut parsed.positional).into_iter().enumerate() {
            if idx >= pattern_slots && a != "-" && super::fence::resolve_arg_path(cwd, &a).is_dir() {
                dir_errors.push_str(&format!("grep: {a}: Is a directory\n"));
            } else {
                kept.push(a);
            }
        }
        parsed.positional = kept;
        if !dir_errors.is_empty() && parsed.positional.len() <= pattern_slots {
            let err = if no_messages { String::new() } else { dir_errors };
            return Ok((2, String::new(), err));
        }
    }

    match run_search_parsed(is_rg, parsed, cwd, has_stdin, stdin, env, ctx) {
        Ok((code, out, err)) => {
            let mut err = if no_messages { String::new() } else { err };
            let mut code = code;
            if !dir_errors.is_empty() {
                if !no_messages {
                    err.insert_str(0, &dir_errors);
                }
                if !(quiet && code == 0) {
                    code = 2;
                }
            }
            Ok((code, out, err))
        }
        Err(e) => Err(e),
    }
}

fn run_search_parsed(
    is_rg: bool,
    parsed: SearchArgs,
    cwd: &Path,
    has_stdin: bool,
    stdin: &mut ShellPipeReader,
    env: Option<&HashMap<OsString, OsString>>,
    ctx: &ExecCtx,
) -> Result<(i32, String, String), (i32, String)> {
    let stats = &ctx.stats;
    let cmd_name = if is_rg { "rg" } else { "grep" };
    let SearchArgs {
        case_mode,
        fixed_strings,
        word_regexp,
        line_regexp,
        invert_match,
        show_line_numbers,
        files_with_matches,
        count_only,
        per_pattern_counts,
        files_mode,
        quiet,
        only_matching,
        text_mode,
        encoding_mode,
        hidden,
        no_ignore,
        force_heading,
        max_count,
        max_depth,
        before_ctx,
        after_ctx,
        globs,
        types,
        mut patterns,
        positional,
        extended,
        crlf,
        ..
    } = parsed;

    let mut pos_iter = positional.into_iter();
    if !files_mode && patterns.is_empty() {
        let pat = pos_iter
            .next()
            .ok_or_else(|| (2, format!("{cmd_name}: missing search pattern")))?;
        patterns.push(pat);
    }
    let path_args: Vec<String> = pos_iter.collect();
    let (patterns, fixed_strings) =
        finalize_search_patterns(is_rg, patterns, fixed_strings, extended, line_regexp)
            .map_err(|e| (2, format!("{cmd_name}: unsupported pattern: {e}")))?;

    let path_error_code = if is_rg { 2 } else { 1 };
    if files_mode {
        let roots: Vec<PathBuf> = if path_args.is_empty() {
            vec![ctx
                .resolve_path(cwd, ".", PathAccess::Read)
                .map_err(|m| (path_error_code, m))?]
        } else {
            path_args
                .iter()
                .map(|p| {
                    ctx.resolve_path(cwd, p, PathAccess::Read)
                        .map_err(|m| (path_error_code, m))
                })
                .collect::<Result<Vec<_>, _>>()?
        }
        .into_iter()
        .map(|p| if p.is_dir() { canonicalize_clean(&p).unwrap_or(p) } else { p })
        .collect();
        let operands: Vec<(String, PathBuf)> =
            path_args.iter().cloned().zip(roots.iter().cloned()).collect();
        return run_rg_files(&roots, &operands, cwd, hidden, no_ignore, max_depth, &globs, &types, ctx);
    }

    let mut roots: Vec<PathBuf> = if path_args.is_empty() && has_stdin {
        Vec::new()
    } else if path_args.is_empty() {
        vec![ctx
            .resolve_path(cwd, ".", PathAccess::Read)
            .map_err(|m| (path_error_code, m))?]
    } else {
        path_args
            .iter()
            .map(|p| {
                ctx.resolve_path(cwd, p, PathAccess::Read)
                    .map_err(|m| (path_error_code, m))
            })
            .collect::<Result<Vec<_>, _>>()?
    }
    .into_iter()
    .map(|p| if p.is_dir() { canonicalize_clean(&p).unwrap_or(p) } else { p })
    .collect();
    // Explicit operands: output paths keep the operand as typed (`./src/x` for `.`), and a
    // missing operand is an error (exit 2) while the others are still searched.
    let single_file = path_args.len() <= 1 && roots.len() == 1 && roots[0].is_file();
    let mut operand_errs = String::new();
    let mut operands: Vec<(String, PathBuf)> = Vec::new();
    if !path_args.is_empty() {
        let mut kept = Vec::with_capacity(roots.len());
        for (a, r) in path_args.iter().zip(roots.iter()) {
            match fs::metadata(r) {
                Ok(_) => {
                    operands.push((a.clone(), r.clone()));
                    kept.push(r.clone());
                }
                Err(e) => operand_errs
                    .push_str(&format!("{cmd_name}: {a}: {}\n", super::fs_ops::posix_io_error(&e))),
            }
        }
        roots = kept;
        if roots.is_empty() {
            return Ok((2, String::new(), operand_errs));
        }
    }
    let with_operand_errs = |res: Result<(i32, String, String), (i32, String)>| {
        res.map(|(code, out, err)| {
            if operand_errs.is_empty() {
                (code, out, err)
            } else {
                let code = if quiet && code == 0 { 0 } else { 2 };
                (code, out, format!("{operand_errs}{err}"))
            }
        })
    };

    let fallback_enc = if encoding_mode == EncodingMode::Auto {
        fallback_encoding_from_env_map(env)
    } else {
        None
    };

    if per_pattern_counts {
        return with_operand_errs(run_rg_counts(
            cwd,
            &roots,
            &patterns,
            fixed_strings,
            case_mode,
            word_regexp,
            hidden,
            no_ignore,
            text_mode,
            encoding_mode,
            fallback_enc,
            max_depth,
            &globs,
            &types,
            has_stdin,
            stdin,
            ctx,
        ));
    }

    // grep (and Git Bash's grep) treat a trailing CR as line end; rg only with --crlf.
    let line_crlf = !is_rg || crlf;
    let mut builder = RegexMatcherBuilder::new();
    builder.fixed_strings(fixed_strings);
    builder.crlf(line_crlf);
    // Enable `(?m)` so `^` and `$` match every line boundary rather than whole-buffer ends.
    builder.multi_line(true);
    case_mode.apply(&mut builder);
    if word_regexp {
        builder.word(true);
    }
    let matcher = builder
        .build_many(&patterns)
        .map_err(|e| (2, format!("{cmd_name}: invalid pattern: {e}")))?;

    let explicit_grep_enc = match encoding_mode {
        EncodingMode::Explicit(enc) => to_grep_encoding(enc),
        EncodingMode::Auto | EncodingMode::None => None,
    };
    let bom_sniffing = encoding_mode.bom_sniffing();

    // Piped stdin search when no path arguments are given and stdin is connected
    if path_args.is_empty() && has_stdin {
        let mut buf = Vec::new();
        stdin
            .clone()
            .pipe_to(&mut buf)
            .map_err(|e| (2, format!("{cmd_name}: stdin read error: {e}")))?;
        let line_nums = show_line_numbers.unwrap_or(false);
        let bin_det = if text_mode {
            BinaryDetection::none()
        } else {
            BinaryDetection::convert(b'\x00')
        };
        let use_fb = encoding_mode == EncodingMode::Auto
            && fallback_enc.is_some_and(|fb| {
                probe_needs_fallback(
                    &buf[..buf.len().min(FALLBACK_PROBE_BYTES)],
                    buf.len() <= FALLBACK_PROBE_BYTES,
                    fb,
                    text_mode,
                )
            });
        let searcher_enc = if use_fb {
            fallback_enc.and_then(to_grep_encoding)
        } else {
            explicit_grep_enc
        };
        let mut searcher = build_searcher(
            bin_det,
            invert_match,
            before_ctx,
            after_ctx,
            max_count,
            searcher_enc,
            if use_fb { false } else { bom_sniffing },
            line_crlf,
        );
        let (match_count, mut out, binary_offset) = search_slice_matches(
            &mut searcher,
            &matcher,
            &buf,
            invert_match,
            only_matching,
            quiet,
            count_only,
            files_with_matches,
            line_nums,
            None,
        )
        .map_err(|e| (2, format!("{cmd_name}: {e}")))?;
        if quiet {
            return Ok((if match_count > 0 { 0 } else { 1 }, String::new(), String::new()));
        }
        if files_with_matches && match_count > 0 {
            out = "(standard input)\n".to_string();
        } else if count_only {
            out = format!("{match_count}\n");
        } else if !text_mode && match_count > 0 {
            if let Some(off) = binary_offset {
                out = format!("binary file matches (found \"\\0\" byte around offset {off})\n");
            }
        }
        return Ok((if match_count > 0 { 0 } else { 1 }, out, String::new()));
    }

    if !is_rg && path_args.is_empty() {
        return Err((2, "grep: no input paths or stdin provided".to_string()));
    }

    let show_prefix = force_heading.unwrap_or(!single_file);
    // Like rg/grep writing to a pipe (not a TTY): no line numbers unless -n.
    let line_nums = show_line_numbers.unwrap_or(false);

    let walk_cfg = WalkConfig {
        roots: &roots,
        cwd,
        standard_filters: is_rg,
        hidden,
        no_ignore,
        max_depth,
        globs: &globs,
        types: &types,
    };
    let ov_base = WorkspaceWalk::override_base(&roots, cwd);
    let ov = WorkspaceWalk::compile_overrides(ov_base, &globs).map_err(|e| (2, e))?;

    let results: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());
    let search_errors: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let found_any = AtomicBool::new(false);
    let explicit_files: HashSet<PathBuf> = roots.iter().filter(|r| r.is_file()).cloned().collect();

    struct SearchWorkerState {
        local: Vec<(String, String)>,
        local_errs: Vec<String>,
        walk_searcher: grep_searcher::Searcher,
        explicit_searcher: Option<grep_searcher::Searcher>,
        fallback_walk_searcher: Option<grep_searcher::Searcher>,
    }

    let visit_outcome = WorkspaceWalk::visit_entries_parallel(
        &walk_cfg,
        ctx,
        ov.as_ref(),
        !quiet,
        true,
        true,
        || {
            let walk_bin_det = if text_mode {
                BinaryDetection::none()
            } else {
                BinaryDetection::quit(b'\x00')
            };
            let walk_searcher = build_searcher(
                walk_bin_det.clone(),
                invert_match,
                before_ctx,
                after_ctx,
                max_count,
                explicit_grep_enc.clone(),
                bom_sniffing,
                line_crlf,
            );
            let explicit_searcher = if !text_mode && !explicit_files.is_empty() {
                Some(build_searcher(
                    BinaryDetection::convert(b'\x00'),
                    invert_match,
                    before_ctx,
                    after_ctx,
                    max_count,
                    explicit_grep_enc.clone(),
                    bom_sniffing,
                    line_crlf,
                ))
            } else {
                None
            };
            let fallback_walk_searcher = if encoding_mode == EncodingMode::Auto {
                fallback_enc.and_then(to_grep_encoding).map(|ge| {
                    build_searcher(
                        walk_bin_det,
                        invert_match,
                        before_ctx,
                        after_ctx,
                        max_count,
                        Some(ge),
                        false,
                        line_crlf,
                    )
                })
            } else {
                None
            };
            SearchWorkerState {
                local: Vec::new(),
                local_errs: Vec::new(),
                walk_searcher,
                explicit_searcher,
                fallback_walk_searcher,
            }
        },
        |ws, entry, preloaded| {
            if quiet && found_any.load(Ordering::Relaxed) {
                return;
            }
            let is_explicit = explicit_files.contains(&entry.abs_path);
            let active_searcher = if !text_mode && is_explicit {
                ws.explicit_searcher.as_mut().unwrap_or(&mut ws.walk_searcher)
            } else {
                &mut ws.walk_searcher
            };
            let display = if operands.is_empty() {
                entry.rel_path.clone()
            } else {
                operand_display(&operands, cwd, &entry.abs_path)
            };
            match search_one_file(
                &entry.abs_path,
                &display,
                preloaded,
                is_explicit,
                entry.watched,
                &matcher,
                active_searcher,
                ws.fallback_walk_searcher.as_mut(),
                invert_match,
                only_matching,
                quiet,
                count_only,
                files_with_matches,
                show_prefix,
                line_nums,
                text_mode,
                encoding_mode,
                fallback_enc,
                &found_any,
                &stats.abort_flag,
            ) {
                Ok(Some(chunk)) => ws.local.push((display, chunk)),
                Ok(None) => {
                    if count_only && !is_rg && !quiet && !files_with_matches {
                        // GNU grep -c reports every file it searched, zero counts included.
                        let line = if show_prefix { format!("{display}:0\n") } else { "0\n".to_string() };
                        ws.local.push((display, line));
                    }
                }
                Err(err) => {
                    if is_rg {
                        ws.local_errs.push(format!("{cmd_name}: {display}: {err}\n"));
                    }
                }
            }
        },
        |mut ws| {
            if !ws.local.is_empty() {
                if let Ok(mut g) = results.lock() {
                    g.append(&mut ws.local);
                }
            }
            if !ws.local_errs.is_empty() {
                if let Ok(mut g) = search_errors.lock() {
                    g.append(&mut ws.local_errs);
                }
            }
        },
    )
    .map_err(|e| (2, e))?;

    if visit_outcome.aborted || stats.abort_flag.load(Ordering::Relaxed) {
        return Ok((124, String::new(), String::new()));
    }

    let mut err_out = String::new();
    for e in visit_outcome.errors {
        err_out.push_str(&format!("{cmd_name}: {e}\n"));
    }
    if let Ok(g) = search_errors.lock() {
        for e in g.iter() {
            err_out.push_str(e);
        }
    }
    let code = search_exit_code(found_any.load(Ordering::Relaxed), quiet, !err_out.is_empty());
    if quiet {
        let err_out = if is_rg { err_out } else { String::new() };
        return with_operand_errs(Ok((code, String::new(), err_out)));
    }

    let mut collected = results.into_inner().map_err(|_| (2, "lock poisoned".to_string()))?;
    collected.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = String::new();
    for (_, chunk) in collected {
        out.push_str(&chunk);
    }

    with_operand_errs(Ok((code, out, err_out)))
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn search_cached_tree(
    is_rg: bool,
    entries: &[CachedFileEntry],
    cwd: &Path,
    matcher: &grep_regex::RegexMatcher,
    types: &[String],
    globs: &[String],
    invert_match: bool,
    only_matching: bool,
    quiet: bool,
    count_only: bool,
    files_with_matches: bool,
    show_prefix: bool,
    line_nums: bool,
    text_mode: bool,
    encoding_mode: EncodingMode,
    fallback_enc: Option<&'static encoding_rs::Encoding>,
    before_ctx: usize,
    after_ctx: usize,
    max_count: Option<u64>,
    ctx: &ExecCtx,
) -> Result<(i32, String, String), (i32, String)> {
    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
        return Ok((124, String::new(), String::new()));
    }
    if entries.is_empty() {
        return Ok((1, String::new(), String::new()));
    }
    let ov = WorkspaceWalk::compile_overrides(cwd, globs).map_err(|e| (2, e))?;
    const STEAL_CHUNK: usize = 16;
    let _permit = WalkPermit::acquire();
    let workers = _permit.threads().min(entries.len()).max(1);
    let next_idx = AtomicUsize::new(0);
    let found_any = AtomicBool::new(false);
    let shard_results = Mutex::new(Vec::<(String, String)>::new());
    let explicit_grep_enc = match encoding_mode {
        EncodingMode::Explicit(enc) => to_grep_encoding(enc),
        EncodingMode::Auto | EncodingMode::None => None,
    };
    let bom_sniffing = encoding_mode.bom_sniffing();
    let errors = Mutex::new(Vec::<String>::new());

    std::thread::scope(|s| {
        for _ in 0..workers {
            let found_any_ref = &found_any;
            let shard_results_ref = &shard_results;
            let explicit_grep_enc_worker = explicit_grep_enc.clone();
            let errors = &errors;
            let ov_ref = ov.as_ref();
            let next_ref = &next_idx;
            s.spawn(move || {
                let mut local = Vec::new();
                let bin_det = if text_mode {
                    BinaryDetection::none()
                } else {
                    BinaryDetection::quit(b'\x00')
                };
                let mut searcher = build_searcher(
                    bin_det.clone(),
                    invert_match,
                    before_ctx,
                    after_ctx,
                    max_count,
                    explicit_grep_enc_worker,
                    bom_sniffing,
                    true,
                );
                let mut fallback_searcher = if encoding_mode == EncodingMode::Auto {
                    fallback_enc.and_then(to_grep_encoding).map(|ge| {
                        build_searcher(
                            bin_det,
                            invert_match,
                            before_ctx,
                            after_ctx,
                            max_count,
                            Some(ge),
                            false,
                            true,
                        )
                    })
                } else {
                    None
                };
                loop {
                    let start = next_ref.fetch_add(STEAL_CHUNK, Ordering::Relaxed);
                    if start >= entries.len() {
                        break;
                    }
                    let end = (start + STEAL_CHUNK).min(entries.len());
                    for e in &entries[start..end] {
                        if ctx.stats.abort_flag.load(Ordering::Relaxed)
                            || (quiet && found_any_ref.load(Ordering::Relaxed))
                        {
                            break;
                        }
                        if !e.is_file {
                            continue;
                        }
                        if ctx.root.is_some()
                            && e.is_symlink
                            && ctx
                                .resolve_path(cwd, &e.abs_path.to_string_lossy(), PathAccess::Read)
                                .is_err()
                        {
                            continue;
                        }
                        if !matches_types(&e.ext_lower, types) {
                            continue;
                        }
                        if let Some(ov_r) = ov_ref {
                            if !WorkspaceWalk::override_allows(ov_r, &e.abs_path, e.is_dir) {
                                continue;
                            }
                        }
                        let display = format_path_display(cwd, &e.abs_path);
                        match search_one_file(
                            &e.abs_path,
                            &display,
                            None,
                            false,
                            true,
                            matcher,
                            &mut searcher,
                            fallback_searcher.as_mut(),
                            invert_match,
                            only_matching,
                            quiet,
                            count_only,
                            files_with_matches,
                            show_prefix,
                            line_nums,
                            text_mode,
                            encoding_mode,
                            fallback_enc,
                            found_any_ref,
                            &ctx.stats.abort_flag,
                        ) {
                            Ok(Some(chunk_out)) => local.push((display, chunk_out)),
                            Ok(None) => {}
                            Err(err) => {
                                if is_rg {
                                    if let Ok(mut errors) = errors.lock() {
                                        errors.push(format!("rg: {display}: {err}\n"));
                                    }
                                }
                            }
                        }
                    }
                    if ctx.stats.abort_flag.load(Ordering::Relaxed)
                        || (quiet && found_any_ref.load(Ordering::Relaxed))
                    {
                        break;
                    }
                }
                if !local.is_empty() {
                    if let Ok(mut g) = shard_results_ref.lock() {
                        g.extend(local);
                    }
                }
            });
        }
    });

    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
        return Ok((124, String::new(), String::new()));
    }
    let err_out = errors.into_inner().map_err(|_| (2, "lock poisoned".to_string()))?.concat();
    let code = search_exit_code(found_any.load(Ordering::Relaxed), quiet, !err_out.is_empty());
    if quiet {
        return Ok((code, String::new(), err_out));
    }
    let mut matched_pairs = shard_results.into_inner().unwrap_or_default();
    matched_pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = String::new();
    for (_, chunk) in matched_pairs {
        out.push_str(&chunk);
    }
    Ok((code, out, err_out))
}

#[allow(clippy::too_many_arguments)]
fn run_rg_counts(
    cwd: &Path,
    roots: &[PathBuf],
    patterns: &[String],
    fixed_strings: bool,
    case_mode: CaseMode,
    word_regexp: bool,
    hidden: bool,
    no_ignore: bool,
    text_mode: bool,
    encoding_mode: EncodingMode,
    fallback_enc: Option<&'static encoding_rs::Encoding>,
    max_depth: Option<usize>,
    globs: &[String],
    types: &[String],
    has_stdin: bool,
    stdin: &mut ShellPipeReader,
    ctx: &ExecCtx,
) -> Result<(i32, String, String), (i32, String)> {
    let mut counts = vec![0usize; patterns.len()];
    let all_lower = !patterns.iter().any(|p| p.chars().any(|c| c.is_uppercase()));
    let all_has_upper = patterns.iter().all(|p| p.chars().any(|c| c.is_uppercase()));
    let ac_ci = match case_mode {
        CaseMode::Insensitive => Some(true),
        CaseMode::Smart => {
            if all_lower {
                Some(true)
            } else if all_has_upper {
                Some(false)
            } else {
                None
            }
        }
        CaseMode::Sensitive => Some(false),
    };
    let use_ac = fixed_strings && !word_regexp && ac_ci.is_some();
    let ac = if use_ac {
        let ci = ac_ci.unwrap();
        let norm_pats: Vec<String> = if ci {
            patterns.iter().map(|p| p.to_ascii_lowercase()).collect()
        } else {
            patterns.to_vec()
        };
        Some((AhoCorasick::new(&norm_pats).map_err(|e| (2, format!("rg: {e}")))?, ci))
    } else {
        None
    };
    let matchers: Vec<grep_regex::RegexMatcher> = if ac.is_none() {
        patterns
            .iter()
            .map(|p| {
                let mut b = RegexMatcherBuilder::new();
                b.fixed_strings(fixed_strings);
                case_mode.apply(&mut b);
                if word_regexp {
                    b.word(true);
                }
                b.build(p).map_err(|e| (2, format!("rg: invalid pattern '{p}': {e}")))
            })
            .collect::<Result<Vec<_>, _>>()?
    } else {
        Vec::new()
    };

    let count_line = |raw_line: &[u8], acc: &mut [usize], seen: &mut [bool]| {
        let line = trim_crlf_bytes(raw_line);
        if let Some((ref automaton, ci)) = ac {
            seen.fill(false);
            let hay_cow;
            let hay: &[u8] = if ci {
                hay_cow = line.to_ascii_lowercase();
                &hay_cow
            } else {
                line
            };
            for m in automaton.find_overlapping_iter(hay) {
                let pid = m.pattern().as_usize();
                if !seen[pid] {
                    seen[pid] = true;
                    acc[pid] += 1;
                }
            }
        } else {
            for (idx, rm) in matchers.iter().enumerate() {
                if rm.is_match(line).unwrap_or(false) {
                    acc[idx] += 1;
                }
            }
        }
    };

    let mut err_out = String::new();
    if roots.is_empty() && has_stdin {
        let mut seen = vec![false; patterns.len()];
        for_each_decoded_line(
            PipeReaderAdapter(stdin.clone()),
            encoding_mode,
            fallback_enc,
            text_mode,
            |line| count_line(line, &mut counts, &mut seen),
        )
        .map_err(|e| (2, format!("rg: {e}")))?;
    } else if !roots.is_empty() {
        let walk_cfg = WalkConfig {
            roots,
            cwd,
            standard_filters: true,
            hidden,
            no_ignore,
            max_depth,
            globs,
            types,
        };
        let ov_base = WorkspaceWalk::override_base(roots, cwd);
        let ov = WorkspaceWalk::compile_overrides(ov_base, globs).map_err(|e| (2, e))?;
        let total_acc = Mutex::new(vec![0usize; patterns.len()]);
        let read_errors = Mutex::new(Vec::<String>::new());
        let n_pats = patterns.len();

        struct CountsWorkerState {
            local: Vec<usize>,
            seen: Vec<bool>,
            local_errs: Vec<String>,
        }

        let visit_outcome = WorkspaceWalk::visit_entries_parallel(
            &walk_cfg,
            ctx,
            ov.as_ref(),
            true,
            true,
            true,
            || CountsWorkerState {
                local: vec![0usize; n_pats],
                seen: vec![false; n_pats],
                local_errs: Vec::new(),
            },
            |ws, entry, preloaded| {
                let bytes_res = if let Some(b) = preloaded {
                    Ok(SearchReadResult::Bytes(b))
                } else if entry.watched {
                    workspace_cache::global().read_or_probe_for_search(&entry.abs_path, text_mode)
                } else {
                    Ok(SearchReadResult::StreamFromDisk)
                };
                let res = match bytes_res {
                    Ok(SearchReadResult::SkipBinary) => Ok(()),
                    Ok(SearchReadResult::Bytes(bytes)) => {
                        for_each_decoded_slice_line(
                            &bytes,
                            encoding_mode,
                            fallback_enc,
                            text_mode,
                            |line| count_line(line, &mut ws.local, &mut ws.seen),
                        );
                        Ok(())
                    }
                    Ok(SearchReadResult::StreamFromDisk) => File::open(&entry.abs_path).and_then(|file| {
                        for_each_decoded_line(
                            file,
                            encoding_mode,
                            fallback_enc,
                            text_mode,
                            |line| count_line(line, &mut ws.local, &mut ws.seen),
                        )
                    }),
                    Err(err) => Err(err),
                };
                if let Err(err) = res {
                    ws.local_errs
                        .push(format!("rg: {}: {err}\n", entry.rel_path));
                }
            },
            |mut ws| {
                if let Ok(mut g) = total_acc.lock() {
                    for (dst, src) in g.iter_mut().zip(ws.local.iter()) {
                        *dst += *src;
                    }
                }
                if !ws.local_errs.is_empty() {
                    if let Ok(mut g) = read_errors.lock() {
                        g.append(&mut ws.local_errs);
                    }
                }
            },
        )
        .map_err(|e| (2, e))?;

        if visit_outcome.aborted || ctx.stats.abort_flag.load(Ordering::Relaxed) {
            return Ok((124, String::new(), String::new()));
        }
        counts = total_acc.into_inner().unwrap_or(counts);
        for e in visit_outcome.errors {
            err_out.push_str(&format!("rg: {e}\n"));
        }
        for e in read_errors.into_inner().unwrap_or_default() {
            err_out.push_str(&e);
        }
    }

    if ctx.stats.abort_flag.load(Ordering::Relaxed) {
        return Ok((124, String::new(), String::new()));
    }

    let mut out = String::new();
    let any = counts.iter().any(|&c| c > 0);
    for (pat, c) in patterns.iter().zip(counts.iter()) {
        out.push_str(&format!("{pat}\t{c}\n"));
    }
    Ok((search_exit_code(any, false, !err_out.is_empty()), out, err_out))
}

#[allow(clippy::too_many_arguments)]
fn run_rg_files(
    roots: &[PathBuf],
    operands: &[(String, PathBuf)],
    cwd: &Path,
    hidden: bool,
    no_ignore: bool,
    max_depth: Option<usize>,
    globs: &[String],
    types: &[String],
    ctx: &ExecCtx,
) -> Result<(i32, String, String), (i32, String)> {
    let walk_cfg = WalkConfig {
        roots,
        cwd,
        standard_filters: true,
        hidden,
        no_ignore,
        max_depth,
        globs,
        types,
    };
    let outcome = WorkspaceWalk::collect_files(&walk_cfg, ctx, true, true).map_err(|e| (2, e))?;
    if outcome.aborted {
        return Ok((124, String::new(), String::new()));
    }
    let mut err_out = String::new();
    for e in outcome.errors {
        err_out.push_str(&format!("rg: {e}\n"));
    }
    let mut list: Vec<String> = outcome
        .files
        .into_iter()
        .map(|f| {
            if operands.is_empty() {
                f.rel_path
            } else {
                operand_display(operands, cwd, &f.abs_path)
            }
        })
        .collect();
    list.sort();
    emit_skipped_hint(&ctx.stats, outcome.skipped_ignored, "--hidden --no-ignore");
    let code = search_exit_code(!list.is_empty(), false, !err_out.is_empty());
    let mut out = list.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    Ok((code, out, err_out))
}

// ============================================================================
// Built-in: `fd` and `find`
// ============================================================================

const FD_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("hidden", Some('H'), Some("hidden")),
    FlagSpec::flag("no_ignore", Some('I'), Some("no-ignore")),
    FlagSpec::flag("ignore_case", Some('i'), Some("ignore-case")),
    FlagSpec::flag("case_sensitive", Some('s'), Some("case-sensitive")),
    FlagSpec::flag("fixed_strings", Some('F'), Some("fixed-strings")),
    FlagSpec::flag("glob", Some('g'), Some("glob")),
    FlagSpec::flag("full_path", Some('p'), Some("full-path")),
    FlagSpec::flag("absolute_path", Some('a'), Some("absolute-path")),
    FlagSpec::flag("print0", Some('0'), Some("print0")),
    FlagSpec::opt_str("color", None, Some("color")),
    FlagSpec::str("extension", Some('e'), Some("extension")),
    FlagSpec::str("type", Some('t'), Some("type")),
    FlagSpec::usize_range("max_depth", Some('d'), Some("max-depth"), 0, usize::MAX),
    FlagSpec::str("exclude", Some('E'), Some("exclude")),
];

pub(super) struct FdCommand {
    pub ctx: ExecCtx,
}

impl ShellCommand for FdCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || match run_fd_sync(&args, &cwd, &ctx) {
                Ok((code, out)) => {
                    if !out.is_empty() {
                        let _ = stdout.write_all(out.as_bytes());
                    }
                    code
                }
                Err(e) => {
                    let _ = stderr.write_line(&format!("fd: {e}"));
                    if e.starts_with("[blocked by --root") { 1 } else { 2 }
                }
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

pub(super) fn run_fd_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
) -> Result<(i32, String), String> {
    let parsed = PosixArgParser::parse("fd", FD_FLAGS, args, ParseOptions::default())
        .map_err(|e| e.strip_prefix("fd: ").unwrap_or(&e).to_string())?;

    let hidden = parsed.has("hidden");
    let no_ignore = parsed.has("no_ignore");
    let case_mode = match parsed.last_of(&["ignore_case", "case_sensitive"]) {
        Some("ignore_case") => CaseMode::Insensitive,
        Some("case_sensitive") => CaseMode::Sensitive,
        _ => CaseMode::Smart,
    };
    let fixed_strings = parsed.has("fixed_strings");
    let glob_mode = parsed.has("glob");
    let full_path = parsed.has("full_path");
    let absolute_path = parsed.has("absolute_path");
    let null_sep = parsed.has("print0");
    let max_depth = parsed.last_usize("max_depth");
    let exts: Vec<String> = parsed
        .strs("extension")
        .into_iter()
        .map(|v| v.trim_start_matches('.').to_ascii_lowercase())
        .collect();
    let mut types = Vec::new();
    for v in parsed.strs("type") {
        let Some(c) = v.chars().next().filter(|c| matches!(c, 'f' | 'd' | 'l')) else {
            return Err(format!("invalid --type '{v}' (expected f, d, or l)"));
        };
        if v.len() > 1 {
            return Err(format!("invalid --type '{v}' (expected f, d, or l)"));
        }
        types.push(c);
    }
    let excludes: Vec<String> = parsed
        .strs("exclude")
        .into_iter()
        .map(|v| {
            let norm = v.replace('\\', "/");
            if norm.starts_with('!') {
                norm
            } else {
                format!("!{norm}")
            }
        })
        .collect();
    let positional = parsed.into_positionals();

    let (pattern_opt, roots): (Option<String>, Vec<PathBuf>) = if positional.is_empty() {
        (None, vec![ctx.resolve_path(cwd, ".", PathAccess::Read)?])
    } else {
        let mut iter = positional.into_iter();
        let pat = iter.next().unwrap();
        let rest: Vec<PathBuf> = iter
            .map(|p| ctx.resolve_path(cwd, &p, PathAccess::Read))
            .collect::<Result<Vec<_>, _>>()?;
        let lone_dir_root: Option<PathBuf> = if rest.is_empty() {
            match ctx.resolve_path(cwd, &pat, PathAccess::Read) {
                Ok(p) if p.is_dir() => Some(p),
                _ => None,
            }
        } else {
            None
        };
        if let Some(dir_root) = lone_dir_root {
            (None, vec![dir_root])
        } else if rest.is_empty() {
            (Some(pat), vec![ctx.resolve_path(cwd, ".", PathAccess::Read)?])
        } else {
            (Some(pat), rest)
        }
    };
    let roots: Vec<PathBuf> = roots
        .into_iter()
        .map(|p| if p.is_dir() { canonicalize_clean(&p).unwrap_or(p) } else { p })
        .collect();

    let glob_ov = if glob_mode {
        if let Some(p) = &pattern_opt {
            let mut ob = OverrideBuilder::new("");
            ob.add(&p.replace('\\', "/"))
                .map_err(|e| format!("invalid glob '{p}': {e}"))?;
            Some(ob.build().map_err(|e| format!("invalid glob '{p}': {e}"))?)
        } else {
            None
        }
    } else {
        None
    };

    let regex_matcher = if !glob_mode {
        if let Some(p) = &pattern_opt {
            let mut b = RegexMatcherBuilder::new();
            b.fixed_strings(fixed_strings);
            case_mode.apply(&mut b);
            Some(b.build(p).map_err(|e| format!("invalid pattern '{p}': {e}"))?)
        } else {
            None
        }
    } else {
        None
    };

    let walk_cfg = WalkConfig {
        roots: &roots,
        cwd,
        standard_filters: true,
        hidden,
        no_ignore,
        max_depth,
        globs: &excludes,
        types: &[],
    };
    let outcome = WorkspaceWalk::collect_files(&walk_cfg, ctx, false, false)?;
    if outcome.aborted {
        return Ok((124, String::new()));
    }

    let mut list: Vec<String> = Vec::new();
    for entry in outcome.files {
        if !types.is_empty() {
            let matches_t = types.iter().any(|t| match t {
                'f' => entry.is_file,
                'd' => entry.is_dir,
                'l' => entry.is_symlink,
                _ => false,
            });
            if !matches_t {
                continue;
            }
        }
        if !exts.is_empty() && (!entry.is_file || !exts.contains(&entry.ext_lower)) {
            continue;
        }
        let fname_or_rel = if entry.file_name.is_empty() {
            entry.rel_path.as_str()
        } else {
            entry.file_name.as_str()
        };
        let target_str = if full_path {
            entry.rel_path.as_str()
        } else {
            fname_or_rel
        };
        if let Some(ref gp) = glob_ov {
            if !gp.matched(target_str, false).is_whitelist() {
                continue;
            }
        }
        if let Some(ref rm) = regex_matcher {
            if !matches!(rm.is_match(target_str.as_bytes()), Ok(true)) {
                continue;
            }
        }
        list.push(if absolute_path {
            entry.abs_path.to_string_lossy().replace('\\', "/")
        } else {
            entry.rel_path
        });
    }

    emit_skipped_hint(&ctx.stats, outcome.skipped_ignored, "-HI");
    list.sort();
    let mut out = if null_sep {
        list.join("\0")
    } else {
        list.join("\n")
    };
    if !out.is_empty() {
        out.push(if null_sep { '\0' } else { '\n' });
    }
    Ok((0, out))
}

pub(super) struct FindCommand {
    pub ctx: ExecCtx,
}

impl ShellCommand for FindCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let env = context.state.env_vars().clone();
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                match run_find_sync(&args, &cwd, &env, &ctx) {
                    Ok((code, out, err)) => {
                        if !out.is_empty() {
                            let _ = stdout.write_all(out.as_bytes());
                        }
                        if !err.is_empty() {
                            let _ = stderr.write_all(err.as_bytes());
                        }
                        code
                    }
                    Err(e) => {
                        let _ = stderr.write_line(&format!("find: {e}"));
                        1
                    }
                }
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

pub(super) fn run_find_sync(
    args: &[String],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
) -> Result<(i32, String, String), String> {
    let stats = &ctx.stats;
    // (operand as typed, resolved path): output keeps the operand prefix like GNU find.
    let mut operands: Vec<(String, PathBuf)> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if (a.starts_with('-') && a.len() > 1) || a == "!" || a == "(" {
            break;
        }
        operands.push((a.clone(), ctx.resolve_path(cwd, a, PathAccess::Read)?));
        i += 1;
    }
    if operands.is_empty() {
        operands.push((".".to_string(), ctx.resolve_path(cwd, ".", PathAccess::Read)?));
    }
    let mut early_err = String::new();
    let mut exit_code = 0;
    let mut roots: Vec<(String, PathBuf)> = Vec::new();
    for (disp, path) in operands {
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                let path = if path.is_dir() { canonicalize_clean(&path).unwrap_or(path) } else { path };
                roots.push((disp, path));
            }
            Err(e) => {
                early_err.push_str(&format!("find: '{disp}': {}\n", super::fs_ops::posix_io_error(&e)));
                exit_code = 1;
            }
        }
    }

    let mut max_depth: Option<usize> = None;
    let mut min_depth: usize = 0;
    let mut type_filter: Option<(bool, char)> = None;
    let mut name_filters: Vec<(bool, bool, glob::Pattern)> = Vec::new();
    let mut path_filters: Vec<(bool, glob::Pattern)> = Vec::new();
    let mut exec_cmd: Option<(String, Vec<String>, bool)> = None;

    let mut next_negated = false;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "!" | "-not" => {
                next_negated = !next_negated;
                i += 1;
            }
            "-maxdepth" => {
                i += 1;
                let v = args.get(i).ok_or("-maxdepth requires a value")?;
                max_depth = Some(v.parse().map_err(|_| format!("invalid -maxdepth '{v}'"))?);
                next_negated = false;
                i += 1;
            }
            "-mindepth" => {
                i += 1;
                let v = args.get(i).ok_or("-mindepth requires a value")?;
                min_depth = v.parse().map_err(|_| format!("invalid -mindepth '{v}'"))?;
                next_negated = false;
                i += 1;
            }
            "-type" => {
                i += 1;
                let v = args.get(i).ok_or("-type requires a value")?;
                let c = v.chars().next().ok_or("empty -type")?;
                type_filter = Some((next_negated, c));
                next_negated = false;
                i += 1;
            }
            "-name" => {
                i += 1;
                let v = args.get(i).ok_or("-name requires a pattern")?;
                let pat =
                    glob::Pattern::new(v).map_err(|e| format!("invalid -name '{v}': {e}"))?;
                name_filters.push((next_negated, false, pat));
                next_negated = false;
                i += 1;
            }
            "-iname" => {
                i += 1;
                let v = args.get(i).ok_or("-iname requires a pattern")?;
                let pat = glob::Pattern::new(&v.to_ascii_lowercase())
                    .map_err(|e| format!("invalid -iname '{v}': {e}"))?;
                name_filters.push((next_negated, true, pat));
                next_negated = false;
                i += 1;
            }
            "-path" => {
                i += 1;
                let v = args.get(i).ok_or("-path requires a pattern")?;
                let pat =
                    glob::Pattern::new(v).map_err(|e| format!("invalid -path '{v}': {e}"))?;
                path_filters.push((next_negated, pat));
                next_negated = false;
                i += 1;
            }
            "-exec" => {
                i += 1;
                let mut cmd_parts = Vec::new();
                let mut batch_plus = false;
                while i < args.len() {
                    if args[i] == ";" {
                        break;
                    }
                    if args[i] == "+" {
                        batch_plus = true;
                        break;
                    }
                    cmd_parts.push(args[i].clone());
                    i += 1;
                }
                if i >= args.len() {
                    return Err("-exec missing ';' or '+' terminator".to_string());
                }
                if cmd_parts.is_empty() {
                    return Err("-exec missing command".to_string());
                }
                let prog = cmd_parts.remove(0);
                exec_cmd = Some((prog, cmd_parts, batch_plus));
                next_negated = false;
                i += 1;
            }
            "-print" | "-a" | "-and" => {
                next_negated = false;
                i += 1;
            }
            other => return Err(format!("unsupported expression '{other}'")),
        }
    }

    if roots.is_empty() {
        return Ok((exit_code, String::new(), early_err));
    }
    let root_paths: Vec<PathBuf> = roots.iter().map(|(_, p)| p.clone()).collect();
    let permit = WalkPermit::acquire();
    let wb = build_walk(&root_paths, false, true, true, max_depth, false, permit.threads());

    let out_paths = Arc::new(Mutex::new(Vec::<(usize, String)>::new()));
    let walk_errors = Arc::new(AtomicBool::new(false));
    let type_filter = Arc::new(type_filter);
    let name_filters = Arc::new(name_filters);
    let path_filters = Arc::new(path_filters);
    let cwd_owned = cwd.to_path_buf();
    let roots_shared = Arc::new(roots);

    struct FlushFind {
        local: Vec<(usize, String)>,
        shared: Arc<Mutex<Vec<(usize, String)>>>,
    }
    impl Drop for FlushFind {
        fn drop(&mut self) {
            if !self.local.is_empty() {
                if let Ok(mut g) = self.shared.lock() {
                    g.append(&mut self.local);
                }
            }
        }
    }

    wb.build_parallel().run(|| {
        let out_paths = out_paths.clone();
        let type_filter = type_filter.clone();
        let name_filters = name_filters.clone();
        let path_filters = path_filters.clone();
        let cwd_owned = cwd_owned.clone();
        let ctx_worker = ctx.clone();
        let roots = roots_shared.clone();
        let walk_errors = walk_errors.clone();
        let mut flush = FlushFind {
            local: Vec::new(),
            shared: out_paths,
        };

        Box::new(move |entry| {
            if ctx_worker.stats.abort_flag.load(Ordering::Relaxed) {
                return WalkState::Quit;
            }
            let e = match entry {
                Ok(e) => e,
                Err(_) => {
                    walk_errors.store(true, Ordering::Relaxed);
                    return WalkState::Continue;
                }
            };
            if e.depth() < min_depth {
                return WalkState::Continue;
            }
            if ctx_worker.root.is_some()
                && e.path_is_symlink()
                && ctx_worker
                    .resolve_path(&cwd_owned, &e.path().to_string_lossy(), PathAccess::Read)
                    .is_err()
            {
                return WalkState::Continue;
            }
            let path = e.path();
            let ft = e.file_type();
            let Some((root_idx, rel)) = find_display_path(&roots, path) else {
                return WalkState::Continue;
            };

            if let Some((neg, tc)) = *type_filter {
                let m = match tc {
                    'f' => ft.map(|f| f.is_file()).unwrap_or(false),
                    'd' => ft.map(|f| f.is_dir()).unwrap_or(false),
                    'l' => ft.map(|f| f.is_symlink()).unwrap_or(false),
                    _ => false,
                };
                if m == neg {
                    return WalkState::Continue;
                }
            }

            let file_name = if e.depth() == 0 {
                find_operand_basename(&rel)
            } else {
                path.file_name().and_then(|n| n.to_str()).unwrap_or("")
            };
            let file_name_lower = file_name.to_ascii_lowercase();
            for (neg, ci, pat) in name_filters.iter() {
                let m = if *ci {
                    pat.matches(&file_name_lower)
                } else {
                    pat.matches(file_name)
                };
                if m == *neg {
                    return WalkState::Continue;
                }
            }

            for (neg, pat) in path_filters.iter() {
                if pat.matches(&rel) == *neg {
                    return WalkState::Continue;
                }
            }

            flush.local.push((root_idx, rel));
            WalkState::Continue
        })
    });

    if stats.abort_flag.load(Ordering::Relaxed) {
        return Ok((124, String::new(), String::new()));
    }
    let mut keyed = std::mem::take(&mut *out_paths.lock().map_err(|_| "lock poisoned".to_string())?);
    // Pre-order with siblings in NTFS directory order (case-insensitive), as GNU find prints.
    keyed.sort_by(|a, b| {
        a.0.cmp(&b.0).then_with(|| {
            let ka = a.1.split('/').map(|c| (c.to_lowercase(), c));
            let kb = b.1.split('/').map(|c| (c.to_lowercase(), c));
            ka.cmp(kb)
        })
    });
    let list: Vec<String> = keyed.into_iter().map(|(_, p)| p).collect();
    if walk_errors.load(Ordering::Relaxed) {
        exit_code = 1;
    }

    if let Some((prog, tpl, batch_plus)) = exec_cmd {
        if list.is_empty() {
            return Ok((exit_code, String::new(), early_err));
        }
        let mut overall_code = exit_code;
        let mut all_out = String::new();
        let mut all_err = early_err;
        if batch_plus {
            let mut full_args = Vec::new();
            let mut substituted = false;
            for t in &tpl {
                if t == "{}" {
                    full_args.extend(list.iter().cloned());
                    substituted = true;
                } else {
                    full_args.push(t.clone());
                }
            }
            if !substituted {
                full_args.extend(list.iter().cloned());
            }
            let (code, o, e, used_ext) = dispatch_subcommand(&prog, &full_args, cwd, env, ctx, None);
            if used_ext {
                stats.used_external.store(true, Ordering::Relaxed);
            }
            // GNU find: a failing `-exec ... +` command makes find exit 1.
            if code != 0 {
                overall_code = 1;
            }
            all_out.push_str(&o);
            all_err.push_str(&e);
        } else {
            for item in list.iter() {
                if stats.abort_flag.load(Ordering::Relaxed) {
                    return Ok((124, all_out, all_err));
                }
                let full_args: Vec<String> = tpl.iter().map(|t| t.replace("{}", item)).collect();
                // `-exec ... ;` is a test: its status filters, it never changes find's exit code.
                let (_, o, e, used_ext) = dispatch_subcommand(&prog, &full_args, cwd, env, ctx, None);
                if used_ext {
                    stats.used_external.store(true, Ordering::Relaxed);
                }
                all_out.push_str(&o);
                all_err.push_str(&e);
            }
        }
        return Ok((overall_code, all_out, all_err));
    }

    let mut out = list.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    Ok((exit_code, out, early_err))
}

fn find_operand_basename(disp: &str) -> &str {
    let trimmed = disp.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return "/";
    }
    trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed)
}

// Keep unused-import lints quiet on platforms/configs where NoError isn't directly named
const _: Option<NoError> = None;
