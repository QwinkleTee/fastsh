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

struct JobDone {
    ok: bool,
    out_val: String,
    file: DependencyFile,
}

enum DependencyFile {
    NotRequested,
    Ready(PathBuf),
    Failed(String),
}

impl DependencyFile {
    async fn save(payload: String) -> Self {
        tokio::task::spawn_blocking(move || match output::save_dependency_file(&payload) {
            Ok(path) => Self::Ready(canonicalize_clean(&path).unwrap_or(path)),
            Err(err) => Self::Failed(err.to_string()),
        })
        .await
        .unwrap_or_else(|err| Self::Failed(format!("writer task failed: {err}")))
    }
}

// The job state owns its file, including when a pending writer outlives cancellation.
impl Drop for DependencyFile {
    fn drop(&mut self) {
        if let Self::Ready(path) = self {
            let _ = fs::remove_file(path);
        }
    }
}

fn variable_delimiter(c: char) -> bool {
    !c.is_ascii_alphanumeric() && c != '_'
}

/// Generate files conservatively so native programs can read the environment.
fn references_file(cmd: &str, id: &str) -> bool {
    cmd.split(variable_delimiter).any(|word| {
        word.len() == 5 + id.len()
            && word[..5].eq_ignore_ascii_case("FILE_")
            && word[5..].eq_ignore_ascii_case(id)
    })
}

/// A failed save is not grounds to skip a literal filename or quoted text.
/// Recognize explicit expansions and simple printenv lookups, not dynamic commands.
fn needs_file(cmd: &str, id: &str) -> bool {
    let key = format!("FILE_{id}");
    let mut words = cmd.split_ascii_whitespace();
    if words
        .next()
        .is_some_and(|s| s.eq_ignore_ascii_case("printenv"))
        && words
            .take_while(|s| !s.contains([';', '|', '&', '#']))
            .any(|s| s.trim_matches(['\'', '"']).eq_ignore_ascii_case(&key))
    {
        return true;
    }
    let mut chars = cmd.char_indices();
    let mut double_quoted = false;
    while let Some((i, ch)) = chars.next() {
        match ch {
            '\\' => {
                chars.next();
            }
            '"' => double_quoted = !double_quoted,
            '\'' if !double_quoted => {
                chars.find(|&(_, c)| c == '\'');
            }
            '#' if !double_quoted && (i == 0 || cmd.as_bytes()[i - 1].is_ascii_whitespace()) => {
                chars.find(|&(_, c)| c == '\n');
            }
            '$' | '%' => {
                let rest = chars.as_str();
                let (name, end) = match ch {
                    '%' => (rest, "%"),
                    _ if rest.starts_with('{') => (&rest[1..], "}"),
                    _ => (rest, ""),
                };
                let word = name.split(variable_delimiter).next().unwrap_or_default();
                if word.eq_ignore_ascii_case(&key) && name[word.len()..].starts_with(end) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// OUT_<id> receives a trimmed UTF-8 prefix, not a copy of the full file payload.
fn dependency_value(stdout: &str) -> &str {
    let trimmed = stdout.trim_end();
    &trimmed[..output::floor_char_boundary(trimmed, 16_384)]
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
    for dep_id in job.after.iter().chain(job.after_any.iter()) {
        let d_idx = id_map[dep_id];
        if let Some(st) = &done_states[d_idx] {
            dep_env.insert(
                OsString::from(format!("OUT_{dep_id}")),
                OsString::from(&st.out_val),
            );
            match &st.file {
                DependencyFile::Ready(path) => {
                    dep_env.insert(
                        OsString::from(format!("FILE_{dep_id}")),
                        path.as_os_str().to_os_string(),
                    );
                    if seen_files.insert(path.clone()) {
                        dep_allowed_files.push(path.clone());
                    }
                }
                DependencyFile::Failed(reason) if needs_file(&job.cmd, dep_id) => {
                    return DepResolution::Skip(format!(
                        "skipped: FILE_{dep_id} unavailable: {reason}"
                    ));
                }
                _ => {}
            }
        }
    }
    DepResolution::Ready {
        dep_env,
        dep_allowed_files,
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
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
    run_batch_borrowed(&jobs, max_concurrency, root, fail_fast, cancel).await
}

/// The CLI and MCP still need the jobs for rendering and metrics. All job
/// futures are joined here, so they can borrow the original list.
pub(crate) async fn run_batch_borrowed(
    jobs: &[BatchJob],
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

    let has_dag = jobs
        .iter()
        .any(|j| !j.after.is_empty() || !j.after_any.is_empty() || j.id.is_some());

    if !has_dag && !fail_fast {
        let sem = Arc::new(tokio::sync::Semaphore::new(conc));
        let futs = jobs.iter().map(|job| {
            let sem = sem.clone();
            let cancel = cancel.clone();
            async move {
                if cancel.as_ref().is_some_and(CancelHandle::is_cancelled) {
                    return Err("cancelled".to_string());
                }
                let _permit = match cancel.as_ref() {
                    Some(c) => {
                        tokio::select! {
                            p = sem.acquire() => p.map_err(|e| format!("semaphore error: {e}"))?,
                            _ = c.cancelled() => return Err("cancelled".to_string()),
                        }
                    }
                    None => sem
                        .acquire()
                        .await
                        .map_err(|e| format!("semaphore error: {e}"))?,
                };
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

    if let Err(err) = validate_batch_dag(jobs) {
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
    let file_referenced_ids: HashSet<usize> = jobs
        .iter()
        .flat_map(|job| {
            job.after
                .iter()
                .chain(&job.after_any)
                .filter(|id| references_file(&job.cmd, id))
                .map(|id| id_map[id])
        })
        .collect();
    let done_states: Arc<parking_lot::Mutex<Vec<Option<JobDone>>>> =
        Arc::new(parking_lot::Mutex::new((0..n).map(|_| None).collect()));

    let futs = jobs.iter().map(|job| {
        let sem = sem.clone();
        let notify = notify.clone();
        let aborted = aborted.clone();
        let batch_cancel = batch_cancel.clone();
        let cancel = cancel.clone();
        let id_map = id_map.clone();
        let file_referenced_ids = &file_referenced_ids;
        let done_states = done_states.clone();
        let my_idx = job.id.as_ref().and_then(|id| id_map.get(id).copied());

        async move {
            let mut dep_env: HashMap<OsString, OsString> = HashMap::new();
            let mut dep_allowed_files: Vec<PathBuf> = Vec::new();
            let mut skip_reason: Option<String> = None;
            let has_after_any = !job.after_any.is_empty();
            let job_cancel = if has_after_any {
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
                        resolve_ready_deps(job, &id_map, &guard)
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
                    if let Some(ref c) = job_cancel {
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

            let res: Result<RunOutput, String> = if let Some(reason) = skip_reason {
                Err(reason)
            } else if cancel.as_ref().is_some_and(CancelHandle::is_cancelled) {
                Err("cancelled".to_string())
            } else if fail_fast && !has_after_any && aborted.load(Ordering::Acquire) {
                Err("skipped: fail_fast aborted batch".to_string())
            } else {
                let maybe_permit = match job_cancel.as_ref() {
                    Some(jc) => {
                        tokio::select! {
                            p = sem.acquire() => Some(p.map_err(|e| format!("semaphore error: {e}"))?),
                            _ = jc.cancelled() => None,
                        }
                    }
                    None => Some(
                        sem.acquire()
                            .await
                            .map_err(|e| format!("semaphore error: {e}"))?,
                    ),
                };
                if let Some(_permit) = maybe_permit {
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
                            job_cancel.clone(),
                        )
                        .await
                        .map_err(|e| e.to_string())
                    }
                } else if fail_fast && !has_after_any && aborted.load(Ordering::Acquire) {
                    Err("skipped: fail_fast aborted batch".to_string())
                } else {
                    Err("cancelled".to_string())
                }
            };

            let ok = res.as_ref().is_ok_and(|run| !run.failed());
            if fail_fast && !ok {
                aborted.store(true, Ordering::Release);
                batch_cancel.cancel();
            }

            if let Some(idx) = my_idx {
                let out_val = res
                    .as_ref()
                    .map(|run| dependency_value(&run.stdout).to_owned())
                    .unwrap_or_default();
                let file = if file_referenced_ids.contains(&idx) {
                    match &res {
                        Ok(run) => DependencyFile::save(run.stdout.clone()).await,
                        // Nothing to save: `after` consumers are skipped anyway, and
                        // `after_any` cleanup must run with FILE_<id> unset.
                        Err(_) => DependencyFile::NotRequested,
                    }
                } else {
                    DependencyFile::NotRequested
                };
                done_states.lock()[idx] = Some(JobDone { ok, out_val, file });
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

    #[test]
    fn dependency_file_names_are_case_insensitive_and_exact() {
        for cmd in [
            "cat $file_a",
            "cat ${FILE_A}",
            "echo %FILE_a%",
            "printenv FILE_a",
        ] {
            assert!(references_file(cmd, "a"), "{cmd}");
            assert!(needs_file(cmd, "a"), "{cmd}");
        }
        for cmd in [
            "cat $FILE_aa",
            "cat $FILE_a_1",
            "echo $OUT_a",
            "echo PROFILE_a",
        ] {
            assert!(!references_file(cmd, "a"), "{cmd}");
            assert!(!needs_file(cmd, "a"), "{cmd}");
        }
    }

    #[test]
    fn failed_artifact_skips_only_consumers_of_that_file() {
        let states = [Some(JobDone {
            ok: true,
            out_val: "payload".into(),
            file: DependencyFile::Failed("disk full".into()),
        })];
        let ids = HashMap::from([("a".to_owned(), 0)]);
        let mut job = BatchJob {
            cmd: "cat $FILE_a".into(),
            id: None,
            cwd: None,
            timeout_ms: None,
            after: vec!["a".into()],
            after_any: vec![],
        };
        for _ in 0..2 {
            for cmd in [r#"cat "$FILE_a""#, "cat ${file_a}", "printenv 'FILE_a'"] {
                job.cmd = cmd.into();
                assert!(matches!(
                    resolve_ready_deps(&job, &ids, &states),
                    DepResolution::Skip(msg) if msg.contains("FILE_a") && msg.contains("disk full")
                ));
            }
            for cmd in [
                "echo 'FILE_a'",
                "cat FILE_a.txt",
                "echo '$FILE_a'",
                r"echo \$FILE_a",
                "echo ok # $FILE_a",
                "echo $OUT_a",
                "cat $FILE_aa",
            ] {
                job.cmd = cmd.into();
                assert!(
                    matches!(
                        resolve_ready_deps(&job, &ids, &states),
                        DepResolution::Ready { .. }
                    ),
                    "{cmd}"
                );
            }
            std::mem::swap(&mut job.after, &mut job.after_any);
        }
        job.cmd = "echo $OUT_a".into();
        let DepResolution::Ready { dep_env, .. } = resolve_ready_deps(&job, &ids, &states) else {
            panic!("an OUT consumer should not require a file");
        };
        assert_eq!(dep_env[&OsString::from("OUT_a")], "payload");
    }

    #[test]
    fn dependency_value_trims_before_clipping_at_a_utf8_boundary() {
        assert_eq!(dependency_value("value \t\r\n"), "value");
        let exact = format!("{}日", "a".repeat(16_381));
        assert_eq!(dependency_value(&exact), exact);
        let prefix = format!("{} ", "a".repeat(16_382));
        let long = format!("{prefix}日\n");
        assert_eq!(dependency_value(&long), prefix);
    }
}
