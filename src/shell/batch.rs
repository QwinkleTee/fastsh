use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use crate::output;

use super::exec::{run_command_with_root_cancel, run_command_with_root_env_and_files_cancel};
use super::fence::canonicalize_clean;
use super::{BatchJob, BatchOutput, CancelHandle, RunOutput};

/// `$OUT_<id>` is capped so one job cannot blow up the environment of every
/// dependent; `$FILE_<id>` always keeps the full text.
const BATCH_OUT_ENV_CAP: usize = 16_384;

/// Strips trailing newlines (and the `\r` of CRLF) like shell command
/// substitution, leaving trailing spaces and tabs intact.
fn trim_trailing_newlines(mut s: &str) -> &str {
    loop {
        let Some(rest) = s.strip_suffix('\n') else {
            return s;
        };
        s = rest.strip_suffix('\r').unwrap_or(rest);
    }
}

/// Truncation marker matching the `output.rs` `[capped: ...]` style.
fn out_cap_marker(id: &str, total: usize) -> String {
    let marker = format!("\n... [capped: {total}B; use $FILE_{id}] ...");
    if marker.len() < BATCH_OUT_ENV_CAP {
        marker
    } else {
        "\n... [capped] ...".to_string()
    }
}

/// Runs N independent commands in parallel across CPU threads.
pub async fn run_batch(jobs: Vec<BatchJob>, max_concurrency: Option<usize>) -> BatchOutput {
    run_batch_with_root(jobs, max_concurrency, None).await
}

/// Runs N commands in parallel, optionally fenced inside canonical `root`.
pub async fn run_batch_with_root(
    jobs: Vec<BatchJob>,
    max_concurrency: Option<usize>,
    root: Option<&Path>,
) -> BatchOutput {
    run_batch_with_opts(jobs, max_concurrency, root, false).await
}

#[derive(Clone)]
struct JobDone {
    ok: bool,
    out_val: String,
    file_val: Option<PathBuf>,
}

enum DepResolution {
    Pending,
    Skip(String),
    Ready {
        dep_env: HashMap<OsString, OsString>,
        dep_allowed_files: Vec<PathBuf>,
    },
}

fn resolve_ready_deps(
    job: &BatchJob,
    id_map: &HashMap<String, usize>,
    done_states: &[Option<JobDone>],
) -> DepResolution {
    let mut all_ready = true;
    for dep_id in &job.after {
        let d_idx = id_map[dep_id];
        match &done_states[d_idx] {
            None => all_ready = false,
            Some(st) if !st.ok => {
                return DepResolution::Skip(format!("skipped: dependency '{dep_id}' failed"));
            }
            Some(_) => {}
        }
    }
    for dep_id in &job.after_any {
        let d_idx = id_map[dep_id];
        if done_states[d_idx].is_none() {
            all_ready = false;
        }
    }
    if !all_ready {
        return DepResolution::Pending;
    }

    let mut dep_env: HashMap<OsString, OsString> = HashMap::new();
    let mut dep_allowed_files: Vec<PathBuf> = Vec::new();
    let mut seen_files: HashSet<PathBuf> = HashSet::new();
    // Every already-completed job is visible, not only direct `after`/`after_any`
    // dependencies, so `$OUT_<id>` / `$FILE_<id>` resolve for any finished job.
    for (id, idx) in id_map {
        if let Some(st) = &done_states[*idx] {
            dep_env.insert(
                OsString::from(format!("OUT_{id}")),
                OsString::from(&st.out_val),
            );
            if let Some(ref fp) = st.file_val {
                dep_env.insert(
                    OsString::from(format!("FILE_{id}")),
                    fp.as_os_str().to_os_string(),
                );
                if seen_files.insert(fp.clone()) {
                    dep_allowed_files.push(fp.clone());
                }
            }
        }
    }
    // A reference to an unknown or not-yet-completed id must never silently
    // expand to an empty string.
    if let Some(err) = validate_output_refs(job, id_map, done_states) {
        return DepResolution::Skip(err);
    }
    DepResolution::Ready {
        dep_env,
        dep_allowed_files,
    }
}

/// Extracts `$<prefix><id>` / `${<prefix><id>}` references from an upper-cased
/// command (e.g. `$OUT_a`, `${FILE_b}`), returning the id text.
fn referenced_ids(cmd_upper: &str, prefix: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let mut search = 0usize;
    while let Some(rel) = cmd_upper[search..].find(prefix) {
        let pos = search + rel;
        let id_start = pos + prefix.len();
        let id_end = cmd_upper[id_start..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .map(|n| id_start + n)
            .unwrap_or(cmd_upper.len());
        let before = &cmd_upper[..pos];
        if (before.ends_with('$') || before.ends_with("${")) && id_end > id_start {
            ids.push(cmd_upper[id_start..id_end].to_string());
        }
        search = id_start;
    }
    ids
}

/// Returns a clear error when a command references an `$OUT_`/`$FILE_` id that
/// does not exist in this batch or whose job has not finished yet.
fn validate_output_refs(
    job: &BatchJob,
    id_map: &HashMap<String, usize>,
    done_states: &[Option<JobDone>],
) -> Option<String> {
    let cmd_upper = job.cmd.to_ascii_uppercase();
    for prefix in ["OUT_", "FILE_"] {
        for raw_id in referenced_ids(&cmd_upper, prefix) {
            let Some((id, idx)) = id_map
                .iter()
                .find(|(id, _)| id.eq_ignore_ascii_case(&raw_id))
            else {
                return Some(format!(
                    "error: ${prefix}{raw_id} references unknown job id '{raw_id}' (no such id in this batch)"
                ));
            };
            if done_states[*idx].is_none() {
                return Some(format!(
                    "error: ${prefix}{raw_id} is not available yet: job '{id}' has not completed (add after: [\"{id}\"])"
                ));
            }
        }
    }
    None
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct BatchTempCleaner(Arc<parking_lot::Mutex<Vec<PathBuf>>>);

impl Drop for BatchTempCleaner {
    fn drop(&mut self) {
        let paths = std::mem::take(&mut *self.0.lock());
        for p in paths {
            let _ = fs::remove_file(p);
        }
    }
}

fn validate_batch_dag(jobs: &[BatchJob]) -> Result<(), String> {
    let mut id_to_idx: HashMap<&str, usize> = HashMap::new();
    let mut id_lower: HashSet<String> = HashSet::new();
    for (i, job) in jobs.iter().enumerate() {
        if let Some(ref id) = job.id {
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return Err(format!(
                    "invalid job id '{id}' (must match [A-Za-z0-9_]+)"
                ));
            }
            if !id_lower.insert(id.to_ascii_lowercase()) {
                return Err(format!(
                    "duplicate job id '{id}' (case-insensitive collision on Windows)"
                ));
            }
            id_to_idx.insert(id.as_str(), i);
        }
    }
    for job in jobs {
        for dep in job.after.iter().chain(job.after_any.iter()) {
            if !id_to_idx.contains_key(dep.as_str()) {
                return Err(format!("unknown dependency id '{dep}'"));
            }
        }
    }
    // Kahn's topological check for cycles
    let n = jobs.len();
    let mut indeg = vec![0usize; n];
    let mut rev: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, job) in jobs.iter().enumerate() {
        let mut seen = HashSet::new();
        for dep in job.after.iter().chain(job.after_any.iter()) {
            let d = id_to_idx[dep.as_str()];
            if seen.insert(d) {
                indeg[i] += 1;
                rev[d].push(i);
            }
        }
    }
    let mut q: VecDeque<usize> = (0..n).filter(|&i| indeg[i] == 0).collect();
    let mut visited = 0usize;
    while let Some(u) = q.pop_front() {
        visited += 1;
        for &v in &rev[u] {
            indeg[v] -= 1;
            if indeg[v] == 0 {
                q.push_back(v);
            }
        }
    }
    if visited != n {
        return Err("dependency cycle detected in run_batch `after` graph".into());
    }
    Ok(())
}

/// Runs N commands in parallel or topological DAG order, with optional fail-fast cancellation.
pub async fn run_batch_with_opts(
    jobs: Vec<BatchJob>,
    max_concurrency: Option<usize>,
    root: Option<&Path>,
    fail_fast: bool,
) -> BatchOutput {
    run_batch_with_opts_cancel(jobs, max_concurrency, root, fail_fast, None).await
}

/// Runs N commands in parallel or topological DAG order with cooperative cancellation.
pub async fn run_batch_with_opts_cancel(
    jobs: Vec<BatchJob>,
    max_concurrency: Option<usize>,
    root: Option<&Path>,
    fail_fast: bool,
    cancel: Option<CancelHandle>,
) -> BatchOutput {
    let start = Instant::now();
    let default_conc = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8)
        .min(32);
    let conc = max_concurrency.unwrap_or(default_conc).clamp(1, 32);

    let has_dag = jobs.iter().any(|j| {
        !j.after.is_empty()
            || !j.after_any.is_empty()
            || j.id.is_some()
            || {
                let cmd_upper = j.cmd.to_ascii_uppercase();
                !referenced_ids(&cmd_upper, "OUT_").is_empty()
                    || !referenced_ids(&cmd_upper, "FILE_").is_empty()
            }
    });

    if !has_dag && !fail_fast {
        let sem = Arc::new(tokio::sync::Semaphore::new(conc));
        let futs = jobs.into_iter().map(|job| {
            let sem = sem.clone();
            let cancel = cancel.clone();
            async move {
                if cancel.as_ref().is_some_and(CancelHandle::is_cancelled) {
                    return Err("cancelled".to_string());
                }
                let _permit = sem
                    .acquire()
                    .await
                    .map_err(|e| format!("semaphore error: {e}"))?;
                if cancel.as_ref().is_some_and(CancelHandle::is_cancelled) {
                    return Err("cancelled".to_string());
                }
                run_command_with_root_cancel(
                    &job.cmd,
                    job.cwd.as_deref(),
                    job.timeout_ms,
                    root,
                    cancel,
                )
                .await
                .map_err(|e| e.to_string())
            }
        });
        let results = futures::future::join_all(futs).await;
        return BatchOutput {
            results,
            total_elapsed_ms: start.elapsed().as_millis(),
        };
    }

    if let Err(err) = validate_batch_dag(&jobs) {
        let results = jobs.iter().map(|_| Err(err.clone())).collect();
        return BatchOutput {
            results,
            total_elapsed_ms: start.elapsed().as_millis(),
        };
    }

    let n = jobs.len();
    let sem = Arc::new(tokio::sync::Semaphore::new(conc));
    let notify = Arc::new(tokio::sync::Notify::new());
    let aborted = Arc::new(AtomicBool::new(false));
    let batch_cancel = CancelHandle::new();
    let _parent_cancel_guard = if fail_fast {
        cancel.as_ref().map(|parent| {
            if parent.is_cancelled() {
                batch_cancel.cancel();
            }
            let parent = parent.clone();
            let child = batch_cancel.clone();
            AbortOnDrop(tokio::spawn(async move {
                parent.cancelled().await;
                child.cancel();
            }))
        })
    } else {
        None
    };
    let id_map: Arc<HashMap<String, usize>> = Arc::new(
        jobs.iter()
            .enumerate()
            .filter_map(|(i, j)| j.id.as_ref().map(|id| (id.clone(), i)))
            .collect(),
    );
    // A spill file is kept for every id a command references through
    // `$OUT_<id>` or `$FILE_<id>` (case-insensitively: Windows env vars and
    // shell variable names are case-insensitive, `exec.rs` uppercases
    // `$file_a` -> `FILE_A`), so a truncated `$OUT_` can always point at the
    // full text via `$FILE_`.
    let mut referenced_file_ids: HashSet<usize> = HashSet::new();
    for j in &jobs {
        let cmd_upper = j.cmd.to_ascii_uppercase();
        for prefix in ["OUT_", "FILE_"] {
            for raw_id in referenced_ids(&cmd_upper, prefix) {
                if let Some((_, idx)) = id_map
                    .iter()
                    .find(|(id, _)| id.eq_ignore_ascii_case(&raw_id))
                {
                    referenced_file_ids.insert(*idx);
                }
            }
        }
    }
    let file_referenced_ids: Arc<HashSet<usize>> = Arc::new(referenced_file_ids);
    let temp_files = Arc::new(parking_lot::Mutex::new(Vec::<PathBuf>::new()));
    let _temp_cleaner = BatchTempCleaner(temp_files.clone());
    let done_states: Arc<parking_lot::Mutex<Vec<Option<JobDone>>>> =
        Arc::new(parking_lot::Mutex::new(vec![None; n]));

    let futs = jobs.into_iter().map(|job| {
        let sem = sem.clone();
        let notify = notify.clone();
        let aborted = aborted.clone();
        let batch_cancel = batch_cancel.clone();
        let cancel = cancel.clone();
        let id_map = id_map.clone();
        let file_referenced_ids = file_referenced_ids.clone();
        let temp_files = temp_files.clone();
        let done_states = done_states.clone();
        let my_idx = job.id.as_ref().and_then(|id| id_map.get(id).copied());

        async move {
            let mut dep_env: HashMap<OsString, OsString> = HashMap::new();
            let mut dep_allowed_files: Vec<PathBuf> = Vec::new();
            let mut skip_reason: Option<String> = None;
            let has_after_any = !job.after_any.is_empty();
            // fail_fast cancels only jobs that are still waiting. Once a job
            // starts its command it uses the outer cancel handle, so a sibling
            // failure cannot kill it mid-run (issue #163).
            let wait_cancel = if has_after_any {
                cancel.clone()
            } else if fail_fast {
                Some(batch_cancel.clone())
            } else {
                cancel.clone()
            };

            if !job.after.is_empty() || has_after_any {
                loop {
                    let mut notified = std::pin::pin!(notify.notified());
                    notified.as_mut().enable();
                    let resolution = {
                        let guard = done_states.lock();
                        resolve_ready_deps(&job, &id_map, &guard)
                    };
                    match resolution {
                        DepResolution::Ready {
                            dep_env: ready_env,
                            dep_allowed_files: ready_files,
                        } => {
                            dep_env = ready_env;
                            dep_allowed_files = ready_files;
                            break;
                        }
                        DepResolution::Skip(reason) => {
                            skip_reason = Some(reason);
                            break;
                        }
                        DepResolution::Pending => {}
                    }
                    if cancel.as_ref().is_some_and(CancelHandle::is_cancelled) {
                        skip_reason = Some("cancelled".to_string());
                        break;
                    }
                    if fail_fast && !has_after_any && aborted.load(Ordering::Acquire) {
                        skip_reason = Some("skipped: fail_fast aborted batch".to_string());
                        break;
                    }
                    if let Some(ref c) = wait_cancel {
                        tokio::select! {
                            _ = notified => {}
                            _ = c.cancelled() => {
                                skip_reason = Some(
                                    if !cancel.as_ref().is_some_and(CancelHandle::is_cancelled)
                                        && fail_fast
                                        && !has_after_any
                                        && aborted.load(Ordering::Acquire)
                                    {
                                        "skipped: fail_fast aborted batch".to_string()
                                    } else {
                                        "cancelled".to_string()
                                    },
                                );
                                break;
                            }
                        }
                    } else {
                        notified.await;
                    }
                }
            }

            // Jobs without dependency edges still resolve `$OUT_`/`$FILE_`
            // from every already-completed job, and get a clear error for
            // unknown or unfinished ids instead of an empty expansion.
            if job.after.is_empty() && !has_after_any && skip_reason.is_none() {
                let guard = done_states.lock();
                match resolve_ready_deps(&job, &id_map, &guard) {
                    DepResolution::Ready {
                        dep_env: ready_env,
                        dep_allowed_files: ready_files,
                    } => {
                        dep_env = ready_env;
                        dep_allowed_files = ready_files;
                    }
                    DepResolution::Skip(reason) => skip_reason = Some(reason),
                    DepResolution::Pending => {}
                }
            }

            let res: Result<RunOutput, String> = if let Some(reason) = skip_reason {
                Err(reason)
            } else if cancel.as_ref().is_some_and(CancelHandle::is_cancelled) {
                Err("cancelled".to_string())
            } else if fail_fast && !has_after_any && aborted.load(Ordering::Acquire) {
                Err("skipped: fail_fast aborted batch".to_string())
            } else {
                let _permit = sem
                    .acquire()
                    .await
                    .map_err(|e| format!("semaphore error: {e}"))?;
                if cancel.as_ref().is_some_and(CancelHandle::is_cancelled) {
                    Err("cancelled".to_string())
                } else if fail_fast && !has_after_any && aborted.load(Ordering::Acquire) {
                    Err("skipped: fail_fast aborted batch".to_string())
                } else {
                    run_command_with_root_env_and_files_cancel(
                        &job.cmd,
                        job.cwd.as_deref(),
                        job.timeout_ms,
                        root,
                        if dep_env.is_empty() { None } else { Some(&dep_env) },
                        dep_allowed_files,
                        cancel.clone(),
                    )
                    .await
                    .map_err(|e| e.to_string())
                }
            };

            let ok = res
                .as_ref()
                .map(|r| r.exit_code == 0 && !r.timed_out)
                .unwrap_or(false);
            if fail_fast && !ok {
                aborted.store(true, Ordering::Release);
                batch_cancel.cancel();
            }

            if let Some(idx) = my_idx {
                let (out_val, file_val) = match &res {
                    Ok(r) => {
                        // Shell convention: strip trailing newlines only. Trailing
                        // spaces/tabs are data and must survive.
                        let trimmed = trim_trailing_newlines(&r.stdout);
                        let file_opt = if file_referenced_ids.contains(&idx) {
                            let payload = r.stdout.clone();
                            tokio::task::spawn_blocking(move || {
                                crate::output::save_overflow_file(&payload)
                                    .ok()
                                    .map(|p| canonicalize_clean(&p).unwrap_or(p))
                            })
                            .await
                            .ok()
                            .flatten()
                            .inspect(|canon| {
                                temp_files.lock().push(canon.clone());
                            })
                        } else {
                            None
                        };
                        let env_val = if trimmed.len() > BATCH_OUT_ENV_CAP {
                            let id = job.id.as_deref().unwrap_or("");
                            let marker = out_cap_marker(id, trimmed.len());
                            let budget = BATCH_OUT_ENV_CAP.saturating_sub(marker.len());
                            let cut = output::floor_char_boundary(trimmed, budget);
                            format!("{}{}", &trimmed[..cut], marker)
                        } else {
                            trimmed.to_string()
                        };
                        (env_val, file_opt)
                    }
                    Err(_) => (String::new(), None),
                };
                done_states.lock()[idx] = Some(JobDone {
                    ok,
                    out_val,
                    file_val,
                });
                notify.notify_waiters();
            } else if fail_fast && !ok {
                notify.notify_waiters();
            }

            res
        }
    });

    let results = futures::future::join_all(futs).await;
    BatchOutput {
        results,
        total_elapsed_ms: start.elapsed().as_millis(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(id: &str, cmd: &str, after: &[&str]) -> BatchJob {
        BatchJob {
            id: Some(id.into()),
            cmd: cmd.into(),
            cwd: None,
            timeout_ms: Some(60_000),
            after: after.iter().map(|s| (*s).to_string()).collect(),
            after_any: Vec::new(),
            reserve_output_bytes: None,
        }
    }

    #[test]
    fn trailing_newlines_are_stripped_but_spaces_and_tabs_survive() {
        assert_eq!(trim_trailing_newlines("x   \n"), "x   ");
        assert_eq!(trim_trailing_newlines("x\t\t\n\n"), "x\t\t");
        assert_eq!(trim_trailing_newlines("x   \r\n"), "x   ");
        assert_eq!(trim_trailing_newlines("x\r"), "x\r");
        assert_eq!(trim_trailing_newlines("x \t "), "x \t ");
    }

    #[tokio::test]
    async fn out_env_preserves_trailing_spaces_and_trims_only_newlines() {
        let out = run_batch_with_opts(
            vec![
                job("a", "echo 'x   '", &[]),
                job("b", "echo \"[$OUT_a]\"", &["a"]),
            ],
            Some(2),
            None,
            false,
        )
        .await;
        let b = out.results[1].as_ref().unwrap();
        assert_eq!(b.stdout.trim_end_matches('\n'), "[x   ]");
    }

    #[tokio::test]
    async fn out_env_over_cap_is_marked_and_file_keeps_full_text() {
        let out = run_batch_with_opts(
            vec![
                job(
                    "big",
                    "awk 'BEGIN { for (i = 0; i < 20000; i++) printf \"x\" }'",
                    &[],
                ),
                job("show", "echo \"$OUT_big\"", &["big"]),
                job("size", "cat \"$FILE_big\" | wc -c", &["big"]),
            ],
            Some(3),
            None,
            false,
        )
        .await;
        let shown = out.results[1].as_ref().unwrap();
        assert!(
            shown.stdout.contains("[capped: ") && shown.stdout.contains("use $FILE_big"),
            "silent cut, stdout: {:?}",
            shown.stdout
        );
        assert!(
            shown.stdout.trim_end_matches('\n').len() <= BATCH_OUT_ENV_CAP,
            "marker must stay inside the cap, got {} bytes",
            shown.stdout.len()
        );
        let sized = out.results[2].as_ref().unwrap();
        assert_eq!(sized.stdout.trim(), "20000");
    }

    #[tokio::test]
    async fn out_env_is_visible_to_indirect_references() {
        let out = run_batch_with_opts(
            vec![
                job("a", "echo alpha", &[]),
                job("b", "echo beta", &["a"]),
                job("c", "echo \"$OUT_a\"", &["b"]),
            ],
            Some(3),
            None,
            false,
        )
        .await;
        let c = out.results[2].as_ref().unwrap();
        assert_eq!(c.stdout.trim_end_matches('\n'), "alpha");
    }

    #[tokio::test]
    async fn out_env_unknown_id_is_a_clear_error_not_empty_success() {
        let out = run_batch_with_opts(
            vec![job("a", "echo \"$OUT_missing\"", &[])],
            Some(1),
            None,
            false,
        )
        .await;
        let err = out.results[0].as_ref().unwrap_err();
        assert!(
            err.contains("unknown job id 'MISSING'"),
            "expected a clear error, got: {err}"
        );
    }
}
