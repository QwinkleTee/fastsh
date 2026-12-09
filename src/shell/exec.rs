use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use deno_task_shell::parser::{self, SequentialList};
use deno_task_shell::{
    execute_with_pipes, pipe, EnvChange, ExecuteResult, KillSignal, ShellCommand,
    ShellCommandContext, ShellPipeReader, ShellPipeWriter, ShellState, SignalKind,
};
use futures::future::LocalBoxFuture;
use futures::FutureExt;

use crate::args::{FlagSpec, ParseOptions, PosixArgParser};
use crate::builtins_code::{
    run_jq_sync, run_outline_sync, run_slice_sync, JqCommand, OutlineCommand, SliceCommand,
};
use crate::builtins_text::{
    run_awk_sync, run_compact_sync, run_cut_sync, run_du_sync, run_env_sync, run_fold_sync,
    run_nl_sync, run_path_util_sync, run_printf_sync, run_stat_sync, run_tee_sync,
    run_touch_sync, run_tr_sync, run_which_sync, run_xargs_sync, AwkCommand, CompactCommand,
    CutCommand, DuCommand, EnvCommand, FoldCommand, NlCommand, PathUtilCommand, PathUtilKind,
    PrintfCommand, StatCommand, TeeCommand, TouchCommand, TrCommand, WhichCommand, XargsCommand,
};
use crate::encoding::{run_iconv_sync, IconvCommand};
use crate::runner_win;
use crate::web;
use crate::workspace_cache;

use super::fence::{
    blocked_root_err, canonicalize_clean, check_path_within_root_access, resolve_cwd, ExecCtx,
    PathAccess,
};
use super::fs_ops::{
    arg_strings, run_cat_sync, run_cp_sync, run_head_or_tail_sync, run_ls_sync, run_mkdir_sync,
    run_mv_sync, run_rm_sync, run_wc_sync, stdin_is_connected, CatCommand, GuardedCdCommand,
    GuardedCpCommand, GuardedMkdirCommand, GuardedMvCommand, GuardedRmCommand, HeadCommand,
    LsCommand, PipeReadAdapter, TailCommand, WcCommand,
};
use super::preprocess::{
    collect_ast_commands, eval_arith_expr, literal_simple_command, preprocess_arithmetic,
    preprocess_command, rewrite_dynamic_commands, uppercase_var_names, AstWalkInfo, FetchPipeSpec,
    ARITH_EXEC_INTERNAL, DYN_EXEC_INTERNAL,
};
use super::search::{
    run_fd_sync, run_find_sync, run_search_sync, FdCommand, FindCommand, SearchCommand,
};
use super::text_ops::{
    run_diff_sync, run_sed_sync, run_sort_sync, run_uniq_sync, DiffCommand, SedCommand,
    SortCommand, UniqCommand,
};
use super::{CancelHandle, ExecStats, RunOutput};

// ============================================================================
// Declarative `BuiltinRegistry`
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum DirectTier {
    None,
    Fast,
    Instant,
}

type DenoFactory =
    fn(&ExecCtx, &AstWalkInfo, Option<Instant>) -> Option<Rc<dyn ShellCommand>>;
type DirectDispatchFn = fn(
    &str,
    &[String],
    &Path,
    &HashMap<OsString, OsString>,
    &ExecCtx,
    Option<ShellPipeReader>,
) -> (i32, String, String);

struct BuiltinSpec {
    name: &'static str,
    deno_factory: Option<DenoFactory>,
    direct_dispatch: Option<DirectDispatchFn>,
    direct_tier: DirectTier,
    case_sensitive_deno: bool,
    control_flow: bool,
}

impl BuiltinSpec {
    const fn deno_only(
        name: &'static str,
        deno_factory: Option<DenoFactory>,
        case_sensitive_deno: bool,
        control_flow: bool,
    ) -> Self {
        Self {
            name,
            deno_factory,
            direct_dispatch: None,
            direct_tier: DirectTier::None,
            case_sensitive_deno,
            control_flow,
        }
    }

    const fn full(
        name: &'static str,
        deno_factory: Option<DenoFactory>,
        direct_dispatch: DirectDispatchFn,
        direct_tier: DirectTier,
        case_sensitive_deno: bool,
        control_flow: bool,
    ) -> Self {
        Self {
            name,
            deno_factory,
            direct_dispatch: Some(direct_dispatch),
            direct_tier,
            case_sensitive_deno,
            control_flow,
        }
    }
}

fn d_echo(
    _n: &str,
    args: &[String],
    _cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    _ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    (0, crate::builtins_text::echo_output(args), String::new())
}

fn d_true(
    _n: &str,
    _args: &[String],
    _cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    _ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    (0, String::new(), String::new())
}

fn d_false(
    _n: &str,
    _args: &[String],
    _cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    _ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    (1, String::new(), String::new())
}

fn d_pwd(
    _n: &str,
    _args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    _ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    (0, format!("{}\n", cwd.display()), String::new())
}

fn d_test(
    name: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_test_sync(args, cwd, ctx, name == "[")
}

fn d_wc(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_with_captured_pipes(stdin, |st, out, err| run_wc_sync(args, cwd, ctx, st, out, err))
}

fn d_search(
    name: &str,
    args: &[String],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    let is_rg = name == "rg";
    let has_stdin = stdin.as_ref().is_some_and(stdin_is_connected);
    run_with_captured_pipes(stdin, |mut st, out, err| {
        match run_search_sync(is_rg, args, cwd, has_stdin, &mut st, Some(env), ctx) {
            Ok((code, o, e)) => {
                if !o.is_empty() {
                    let _ = out.write_all(o.as_bytes());
                }
                if !e.is_empty() {
                    let _ = err.write_all(e.as_bytes());
                }
                code
            }
            Err((code, e)) => {
                let _ = err.write_line(&e);
                code
            }
        }
    })
}

fn d_fd(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    match run_fd_sync(args, cwd, ctx) {
        Ok((code, out)) => (code, out, String::new()),
        Err(e) => (
            if e.starts_with("[blocked by --root") { 1 } else { 2 },
            String::new(),
            format!("fd: {e}\n"),
        ),
    }
}

fn d_find(
    _n: &str,
    args: &[String],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    match run_find_sync(args, cwd, env, ctx) {
        Ok((code, out, err)) => (code, out, err),
        Err(e) => (
            if e.starts_with("[blocked by --root") { 1 } else { 2 },
            String::new(),
            format!("find: {e}\n"),
        ),
    }
}

fn d_ls(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    match run_ls_sync(args, cwd, ctx) {
        Ok((code, out, err)) => (code, out, err),
        Err(e) => (
            if e.starts_with("[blocked by --root") { 1 } else { 2 },
            String::new(),
            format!("ls: {e}\n"),
        ),
    }
}

fn d_cat(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_with_captured_pipes(stdin, |st, out, err| run_cat_sync(args, cwd, ctx, st, out, err))
}

fn d_head_tail(
    name: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    let is_head = name == "head";
    run_with_captured_pipes(stdin, |st, out, err| {
        run_head_or_tail_sync(is_head, args, cwd, ctx, st, out, err)
    })
}

fn d_sort(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_with_captured_pipes(stdin, |st, out, err| run_sort_sync(args, cwd, ctx, st, out, err))
}

fn d_uniq(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_with_captured_pipes(stdin, |st, out, err| run_uniq_sync(args, cwd, ctx, st, out, err))
}

fn d_sed(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_with_captured_pipes(stdin, |st, out, err| run_sed_sync(args, cwd, ctx, st, out, err))
}

fn d_diff(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_with_captured_pipes(stdin, |st, out, err| run_diff_sync(args, cwd, ctx, st, out, err))
}

fn d_mkdir(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_mkdir_sync(args, cwd, ctx)
}

fn d_rm(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_rm_sync(args, cwd, ctx)
}

fn d_cp(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_cp_sync(args, cwd, ctx)
}

fn d_mv(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_mv_sync(args, cwd, ctx)
}

fn d_outline(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_outline_sync(args, cwd, ctx)
}

fn d_slice(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_slice_sync(args, cwd, ctx)
}

fn d_jq(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_with_captured_pipes(stdin, |st, out, err| run_jq_sync(args, cwd, ctx, st, out, err))
}

fn d_iconv(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_with_captured_pipes(stdin, |st, out, err| run_iconv_sync(args, cwd, ctx, st, out, err))
}

fn d_cut(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_with_captured_pipes(stdin, |st, out, err| run_cut_sync(args, cwd, ctx, st, out, err))
}

fn d_tr(
    _n: &str,
    args: &[String],
    _cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    _ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_with_captured_pipes(stdin, |st, out, err| run_tr_sync(args, st, out, err))
}

fn d_tee(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_with_captured_pipes(stdin, |st, out, err| run_tee_sync(args, cwd, ctx, st, out, err))
}

fn d_xargs(
    _n: &str,
    args: &[String],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_with_captured_pipes(stdin, |st, out, err| {
        run_xargs_sync(args, cwd, env, ctx, st, out, err)
    })
}

fn d_nl(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_with_captured_pipes(stdin, |st, out, err| run_nl_sync(args, cwd, ctx, st, out, err))
}

fn d_stat(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_stat_sync(args, cwd, ctx)
}

fn d_du(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_du_sync(args, cwd, ctx)
}

fn d_path_util(
    name: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    let kind = match name {
        "basename" => PathUtilKind::Basename,
        "dirname" => PathUtilKind::Dirname,
        _ => PathUtilKind::Realpath,
    };
    run_path_util_sync(kind, args, cwd, ctx)
}

fn d_touch(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_touch_sync(args, cwd, ctx)
}

fn d_printf(
    _n: &str,
    args: &[String],
    _cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    _ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_printf_sync(args)
}

fn d_which(
    _n: &str,
    args: &[String],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    _ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_which_sync(args, cwd, env)
}

fn d_fold(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_with_captured_pipes(stdin, |st, out, err| run_fold_sync(args, cwd, ctx, st, out, err))
}

fn d_compact(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_with_captured_pipes(stdin, |st, out, err| {
        run_compact_sync(args, cwd, ctx, st, out, err)
    })
}

fn d_awk(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_with_captured_pipes(stdin, |st, out, err| run_awk_sync(args, cwd, ctx, st, out, err))
}

fn d_env(
    _n: &str,
    args: &[String],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    run_with_captured_pipes(stdin, |st, out, err| {
        let s_opt = if stdin_is_connected(&st) {
            Some(st)
        } else {
            None
        };
        run_env_sync(args, cwd, env, ctx, s_opt, out, err)
    })
}

fn d_fetch(
    _n: &str,
    args: &[String],
    cwd: &Path,
    _env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    let opts = match parse_fetch_args(args, cwd, None, ctx) {
        Ok(Some(o)) => o,
        Ok(None) => return (0, FETCH_USAGE.to_string(), String::new()),
        Err(msg) => {
            let code = if msg.starts_with("[blocked by --root") { 1 } else { 2 };
            return (code, String::new(), format!("{msg}\n"));
        }
    };
    let out_saved = opts.out_file.clone();
    let res = block_on_tokio_future(web::fetch_url_with_root(opts, ctx.root.as_deref()));
    if let Some(p) = out_saved {
        if res.exit_code == 0 {
            workspace_cache::global().invalidate_file_mutation(&p, true);
        }
    }
    if let Ok(mut tag) = ctx.stats.web_tag.lock() {
        *tag = Some(res.web_tag);
    }
    ctx.stats.web_hits.fetch_add(1, Ordering::Relaxed);
    ctx.stats
        .web_raw_bytes
        .fetch_add(res.original_bytes, Ordering::Relaxed);
    if res.from_cache {
        ctx.stats.web_cached_hits.fetch_add(1, Ordering::Relaxed);
    }
    (res.exit_code, res.stdout, res.stderr)
}

fn d_websearch(
    _n: &str,
    args: &[String],
    _cwd: &Path,
    env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    _stdin: Option<ShellPipeReader>,
) -> (i32, String, String) {
    let opts = match parse_websearch_args(args) {
        Ok(Some(o)) => o,
        Ok(None) => return (0, WEBSEARCH_USAGE.to_string(), String::new()),
        Err(msg) => return (2, String::new(), format!("{msg}\n")),
    };
    let res = block_on_tokio_future(web::run_websearch_with_env(opts, env));
    if let Ok(mut tag) = ctx.stats.web_tag.lock() {
        *tag = Some(res.web_tag);
    }
    ctx.stats
        .web_hits
        .fetch_add(res.fetched_pages.max(1), Ordering::Relaxed);
    ctx.stats
        .web_raw_bytes
        .fetch_add(res.original_bytes, Ordering::Relaxed);
    ctx.stats
        .web_cached_hits
        .fetch_add(res.cached_hits, Ordering::Relaxed);
    (res.exit_code, res.stdout, res.stderr)
}

static BUILTIN_REGISTRY: &[BuiltinSpec] = &[
    BuiltinSpec::full("rg", Some(|c, _, _| Some(Rc::new(SearchCommand { is_rg: true, ctx: c.clone() }))), d_search, DirectTier::Fast, false, false),
    BuiltinSpec::full("grep", Some(|c, _, _| Some(Rc::new(SearchCommand { is_rg: false, ctx: c.clone() }))), d_search, DirectTier::Fast, false, false),
    BuiltinSpec::full("fd", Some(|c, _, _| Some(Rc::new(FdCommand { ctx: c.clone() }))), d_fd, DirectTier::Fast, false, false),
    BuiltinSpec::full("find", Some(|c, _, _| Some(Rc::new(FindCommand { ctx: c.clone() }))), d_find, DirectTier::None, false, false),
    BuiltinSpec::full("ls", Some(|c, _, _| Some(Rc::new(LsCommand { ctx: c.clone() }))), d_ls, DirectTier::Fast, false, false),
    BuiltinSpec::full("cat", Some(|c, _, _| Some(Rc::new(CatCommand { ctx: c.clone() }))), d_cat, DirectTier::Fast, false, false),
    BuiltinSpec::full("head", Some(|c, _, _| Some(Rc::new(HeadCommand { ctx: c.clone() }))), d_head_tail, DirectTier::Fast, false, false),
    BuiltinSpec::full("tail", Some(|c, _, _| Some(Rc::new(TailCommand { ctx: c.clone() }))), d_head_tail, DirectTier::Fast, false, false),
    BuiltinSpec::full("wc", Some(|c, _, _| Some(Rc::new(WcCommand { ctx: c.clone() }))), d_wc, DirectTier::Fast, false, false),
    BuiltinSpec::full("sort", Some(|c, _, _| Some(Rc::new(SortCommand { ctx: c.clone() }))), d_sort, DirectTier::Fast, false, false),
    BuiltinSpec::full("uniq", Some(|c, _, _| Some(Rc::new(UniqCommand { ctx: c.clone() }))), d_uniq, DirectTier::Fast, false, false),
    BuiltinSpec::full("sed", Some(|c, _, _| Some(Rc::new(SedCommand { ctx: c.clone() }))), d_sed, DirectTier::Fast, false, false),
    BuiltinSpec::full("diff", Some(|c, _, _| Some(Rc::new(DiffCommand { ctx: c.clone() }))), d_diff, DirectTier::Fast, false, false),
    BuiltinSpec::full("[", Some(|c, _, _| Some(Rc::new(BracketTestCommand { ctx: c.clone() }))), d_test, DirectTier::None, false, true),
    BuiltinSpec::full("cut", Some(|c, _, _| Some(Rc::new(CutCommand { ctx: c.clone() }))), d_cut, DirectTier::Fast, false, false),
    BuiltinSpec::full("tr", Some(|c, _, _| Some(Rc::new(TrCommand { stats: c.stats.clone() }))), d_tr, DirectTier::Fast, false, false),
    BuiltinSpec::full("tee", Some(|c, _, _| Some(Rc::new(TeeCommand { ctx: c.clone() }))), d_tee, DirectTier::None, false, false),
    BuiltinSpec::full("xargs", Some(|c, _, _| Some(Rc::new(XargsCommand { ctx: c.clone() }))), d_xargs, DirectTier::None, false, false),
    BuiltinSpec::full("nl", Some(|c, _, _| Some(Rc::new(NlCommand { ctx: c.clone() }))), d_nl, DirectTier::Fast, false, false),
    BuiltinSpec::full("stat", Some(|c, _, _| Some(Rc::new(StatCommand { ctx: c.clone() }))), d_stat, DirectTier::Fast, false, false),
    BuiltinSpec::full("du", Some(|c, _, _| Some(Rc::new(DuCommand { ctx: c.clone() }))), d_du, DirectTier::Fast, false, false),
    BuiltinSpec::full("basename", Some(|c, _, _| Some(Rc::new(PathUtilCommand { ctx: c.clone(), kind: PathUtilKind::Basename }))), d_path_util, DirectTier::Instant, false, false),
    BuiltinSpec::full("dirname", Some(|c, _, _| Some(Rc::new(PathUtilCommand { ctx: c.clone(), kind: PathUtilKind::Dirname }))), d_path_util, DirectTier::Instant, false, false),
    BuiltinSpec::full("realpath", Some(|c, _, _| Some(Rc::new(PathUtilCommand { ctx: c.clone(), kind: PathUtilKind::Realpath }))), d_path_util, DirectTier::Instant, false, false),
    BuiltinSpec::full("touch", Some(|c, _, _| Some(Rc::new(TouchCommand { ctx: c.clone() }))), d_touch, DirectTier::None, false, false),
    BuiltinSpec::full("printf", Some(|c, _, _| Some(Rc::new(PrintfCommand { stats: c.stats.clone() }))), d_printf, DirectTier::Fast, false, false),
    BuiltinSpec::full("which", Some(|c, _, _| Some(Rc::new(WhichCommand { stats: c.stats.clone() }))), d_which, DirectTier::None, false, false),
    BuiltinSpec::full("env", Some(|c, _, _| Some(Rc::new(EnvCommand { ctx: c.clone() }))), d_env, DirectTier::None, false, false),
    BuiltinSpec::full("fold", Some(|c, _, _| Some(Rc::new(FoldCommand { ctx: c.clone() }))), d_fold, DirectTier::Fast, false, false),
    BuiltinSpec::full("compact", Some(|c, _, _| Some(Rc::new(CompactCommand { ctx: c.clone() }))), d_compact, DirectTier::Fast, false, false),
    BuiltinSpec::full("awk", Some(|c, _, _| Some(Rc::new(AwkCommand { ctx: c.clone() }))), d_awk, DirectTier::Fast, false, false),
    BuiltinSpec::full("jq", Some(|c, _, _| Some(Rc::new(JqCommand { ctx: c.clone() }))), d_jq, DirectTier::Fast, false, false),
    BuiltinSpec::full("iconv", Some(|c, _, _| Some(Rc::new(IconvCommand { ctx: c.clone() }))), d_iconv, DirectTier::Fast, false, false),
    BuiltinSpec::full("outline", Some(|c, _, _| Some(Rc::new(OutlineCommand { ctx: c.clone() }))), d_outline, DirectTier::Fast, false, false),
    BuiltinSpec::full("slice", Some(|c, _, _| Some(Rc::new(SliceCommand { ctx: c.clone() }))), d_slice, DirectTier::Fast, false, false),
    BuiltinSpec::full(
        "fetch",
        Some(|c, info, _| {
            Some(Rc::new(FetchCommand {
                ctx: c.clone(),
                fetch_pipes: Arc::new(info.fetch_pipes.clone()),
                has_unpiped_fetch: info.has_unpiped_fetch,
                is_single_fetch: info.is_single_fetch,
            }))
        }),
        d_fetch,
        DirectTier::None,
        false,
        false,
    ),
    BuiltinSpec::full("websearch", Some(|c, _, _| Some(Rc::new(WebsearchCommand { stats: c.stats.clone() }))), d_websearch, DirectTier::None, false, false),
    BuiltinSpec::full("mkdir", Some(|c, _, _| Some(Rc::new(GuardedMkdirCommand { ctx: c.clone() }))), d_mkdir, DirectTier::None, false, false),
    BuiltinSpec::full("rm", Some(|c, _, _| Some(Rc::new(GuardedRmCommand { ctx: c.clone() }))), d_rm, DirectTier::None, false, false),
    BuiltinSpec::full("cp", Some(|c, _, _| Some(Rc::new(GuardedCpCommand { ctx: c.clone() }))), d_cp, DirectTier::None, false, false),
    BuiltinSpec::full("mv", Some(|c, _, _| Some(Rc::new(GuardedMvCommand { ctx: c.clone() }))), d_mv, DirectTier::None, false, false),
    BuiltinSpec::deno_only("unset", Some(|c, _, _| Some(Rc::new(WindowsUnsetCommand { stats: c.stats.clone() }))), false, true),
    BuiltinSpec::deno_only(
        "cd",
        Some(|c, _, _| Some(Rc::new(GuardedCdCommand { stats: c.stats.clone(), root: c.root.clone() }) as Rc<dyn ShellCommand>)),
        false,
        true,
    ),
    BuiltinSpec::deno_only(
        "export",
        Some(|c, _, _| c.root.as_ref().map(|_| Rc::new(GuardedExportCommand { stats: c.stats.clone() }) as Rc<dyn ShellCommand>)),
        false,
        true,
    ),
    BuiltinSpec::full(
        "test",
        Some(|c, _, _| c.root.as_ref().map(|_| Rc::new(GuardedTestCommand { ctx: c.clone() }) as Rc<dyn ShellCommand>)),
        d_test,
        DirectTier::None,
        false,
        true,
    ),
    BuiltinSpec::full(
        "echo",
        Some(|c, _, _| Some(Rc::new(crate::builtins_text::EchoCommand { stats: c.stats.clone() }))),
        d_echo,
        DirectTier::Instant,
        true,
        true,
    ),
    BuiltinSpec::full("true", None, d_true, DirectTier::Instant, true, true),
    BuiltinSpec::full("false", None, d_false, DirectTier::Instant, true, true),
    BuiltinSpec::full(":", None, d_true, DirectTier::Instant, true, true),
    BuiltinSpec::full("pwd", None, d_pwd, DirectTier::Instant, true, true),
    BuiltinSpec::deno_only("exit", None, false, true),
    BuiltinSpec::deno_only("set", None, false, true),
    BuiltinSpec::deno_only("shopt", None, false, true),
    BuiltinSpec::deno_only("sleep", None, false, true),
];

fn lookup_builtin(name: &str) -> Option<&'static BuiltinSpec> {
    let lower = name.to_ascii_lowercase();
    BUILTIN_REGISTRY.iter().find(|b| b.name == lower)
}

pub fn is_builtin_name(name: &str) -> bool {
    lookup_builtin(name).is_some()
}

pub(super) fn is_control_flow_builtin(name: &str, has_root: bool) -> bool {
    match lookup_builtin(name) {
        Some(spec) => {
            if matches!(spec.name, "export" | "test") {
                !has_root
            } else {
                spec.deno_factory.is_none()
            }
        }
        None => false,
    }
}

fn parse_no_builtin_opt_out(raw: &str, name: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "0"
        || trimmed.eq_ignore_ascii_case("false")
        || trimmed.eq_ignore_ascii_case("no")
    {
        return false;
    }
    if trimmed == "1" || trimmed == "*" || trimmed.eq_ignore_ascii_case("all") {
        return true;
    }
    trimmed
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(name))
}

fn lookup_env_ci<'a>(env: &'a HashMap<OsString, OsString>, key: &str) -> Option<&'a OsString> {
    env.iter()
        .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case(key))
        .map(|(_, v)| v)
}

fn is_builtin_opted_out_env(
    spec: &BuiltinSpec,
    env: Option<&HashMap<OsString, OsString>>,
) -> bool {
    if spec.control_flow {
        return false;
    }
    let val_opt = match env {
        Some(map) => lookup_env_ci(map, "FASTSH_NO_BUILTIN").map(|v| v.to_string_lossy().into_owned()),
        None => std::env::var_os("FASTSH_NO_BUILTIN").map(|v| v.to_string_lossy().into_owned()),
    };
    val_opt.is_some_and(|v| parse_no_builtin_opt_out(&v, spec.name))
}

fn is_builtin_opted_out_state(spec: &BuiltinSpec, state: &ShellState) -> bool {
    if spec.control_flow {
        return false;
    }
    state
        .get_var(OsStr::new("FASTSH_NO_BUILTIN"))
        .map(|v| v.to_string_lossy())
        .is_some_and(|v| parse_no_builtin_opt_out(&v, spec.name))
}

struct OptOutBuiltinCommand {
    spec: &'static BuiltinSpec,
    builtin: Rc<dyn ShellCommand>,
    ctx: ExecCtx,
    deadline: Option<Instant>,
}

impl ShellCommand for OptOutBuiltinCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        if is_builtin_opted_out_state(self.spec, &context.state) {
            ExternalWinCommand::new(self.spec.name.to_string(), self.ctx.clone(), self.deadline)
                .execute(context)
        } else {
            self.builtin.execute(context)
        }
    }
}

/// Tier-1 guard around a built-in that shadows a real tool: when the invocation uses a
/// flag the built-in does not implement faithfully, run the real tool instead.
struct CompatShim {
    name: String,
    inner: Rc<dyn ShellCommand>,
    ctx: ExecCtx,
    deadline: Option<Instant>,
}

impl ShellCommand for CompatShim {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        let args = arg_strings(&context.args);
        if let Some(reason) = crate::compat::delegate_reason(&self.name, &args) {
            if crate::compat::fallback_allowed(self.ctx.root.is_some()) {
                let exe = crate::compat::resolve_real_tool(
                    &self.name,
                    context.state.cwd(),
                    context.state.env_vars(),
                );
                if let Some(exe) = exe {
                    self.ctx.stats.note_fallback(fallback_note(&self.name, &reason, &exe));
                    let crlf_files = if self.name == "sed" {
                        crate::compat::sed_inplace_crlf_files(&args, context.state.cwd())
                    } else {
                        Vec::new()
                    };
                    let ext = ExternalWinCommand {
                        command_name: self.name.clone(),
                        ctx: self.ctx.clone(),
                        deadline: self.deadline,
                        fixed_exe: Some(exe),
                        invalidate_cache: crate::compat::mutates_files(&self.name),
                    };
                    let fut = ext.execute(context);
                    if crlf_files.is_empty() {
                        return fut;
                    }
                    return Box::pin(async move {
                        let res = fut.await;
                        crate::compat::restore_crlf(&crlf_files);
                        res
                    });
                }
            }
            note_unsupported(&self.ctx, &self.name, &reason);
        }
        self.inner.execute(context)
    }
}

fn fallback_note(name: &str, reason: &str, exe: &Path) -> String {
    let file = exe.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
    format!("{name} {reason} → {file}")
}

fn note_unsupported(ctx: &ExecCtx, name: &str, reason: &str) {
    ctx.stats.unsupported.store(true, Ordering::Relaxed);
    let why = if ctx.root.is_some() {
        "real tools are not used under --root".to_string()
    } else if crate::compat::fallback_disabled() {
        "fallback disabled by FASTSH_NO_FALLBACK".to_string()
    } else {
        format!("install the real `{name}` (or Git for Windows) for automatic fallback")
    };
    if let Ok(mut h) = ctx.stats.hint.lock() {
        if h.is_none() {
            *h = Some(format!("{name}: {reason} is not built in; {why}"));
        }
    }
}

struct ArithCommand {
    ctx: ExecCtx,
}

impl ShellCommand for ArithCommand {
    fn execute(&self, mut context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let expr = arg_strings(&context.args).join(" ");
        let res = eval_arith_expr(&expr, &|name| {
            context
                .state
                .get_var(OsStr::new(name))
                .map(|v| v.to_string_lossy().into_owned())
        });
        match res {
            Ok(val) => {
                let _ = context.stdout.write_line(&val.to_string());
                Box::pin(futures::future::ready(ExecuteResult::from_exit_code(0)))
            }
            Err(msg) => {
                self.ctx.stats.arith_failed.store(true, Ordering::Relaxed);
                let _ = context.stderr.write_line(&format!("arithmetic error: {msg}"));
                Box::pin(futures::future::ready(ExecuteResult::from_exit_code(1)))
            }
        }
    }
}

fn build_custom_commands(
    ctx: &ExecCtx,
    info: &AstWalkInfo,
    deadline: Option<Instant>,
) -> HashMap<String, Rc<dyn ShellCommand>> {
    let mut map: HashMap<String, Rc<dyn ShellCommand>> = HashMap::new();
    for spec in BUILTIN_REGISTRY {
        if let Some(factory) = spec.deno_factory {
            if let Some(cmd) = factory(ctx, info, deadline) {
                let cmd: Rc<dyn ShellCommand> = if crate::compat::shadows_real_tool(spec.name) {
                    Rc::new(CompatShim {
                        name: spec.name.to_string(),
                        inner: cmd,
                        ctx: ctx.clone(),
                        deadline,
                    })
                } else {
                    cmd
                };
                let wrapped: Rc<dyn ShellCommand> = if spec.control_flow {
                    cmd
                } else {
                    Rc::new(OptOutBuiltinCommand {
                        spec,
                        builtin: cmd,
                        ctx: ctx.clone(),
                        deadline,
                    })
                };
                map.insert(spec.name.to_string(), wrapped);
            }
        }
    }
    map.insert(
        DYN_EXEC_INTERNAL.to_string(),
        Rc::new(DynExecCommand {
            ctx: ctx.clone(),
            deadline,
        }),
    );
    map.insert(
        ARITH_EXEC_INTERNAL.to_string(),
        Rc::new(ArithCommand { ctx: ctx.clone() }),
    );
    for alias in &info.builtin_aliases {
        let lower = alias.to_ascii_lowercase();
        if let Some(target) = map.get(&lower).cloned() {
            map.insert(alias.clone(), target);
        }
    }
    for ext_name in &info.externals {
        if !map.contains_key(ext_name) {
            map.insert(
                ext_name.clone(),
                Rc::new(ExternalWinCommand::new(ext_name.clone(), ctx.clone(), deadline)),
            );
        }
    }
    map
}

// ============================================================================
// Shell Control & Guarded Built-ins (`export`, `test`, `[`, `unset`, `fetch`, `websearch`)
// ============================================================================

struct GuardedExportCommand {
    stats: Arc<ExecStats>,
}

impl ShellCommand for GuardedExportCommand {
    fn execute(&self, mut context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.stats.used_builtin.store(true, Ordering::Relaxed);
        let mut changes = Vec::new();
        for arg in &context.args {
            if let Some(s) = arg.to_str() {
                if let Some((name, val)) = s.split_once('=') {
                    if name.eq_ignore_ascii_case("PWD") {
                        let _ = context
                            .stderr
                            .write_line("[blocked by --root: cannot export PWD under --root]");
                        return Box::pin(futures::future::ready(ExecuteResult::from_exit_code(1)));
                    }
                    changes.push(EnvChange::SetEnvVar(name.into(), val.into()));
                }
            }
        }
        Box::pin(futures::future::ready(ExecuteResult::Continue(
            0,
            changes,
            Vec::new(),
        )))
    }
}

fn eval_test_unary(op: &str, arg: &str, cwd: &Path, ctx: &ExecCtx) -> Result<bool, String> {
    match op {
        "-n" => Ok(!arg.is_empty()),
        "-z" => Ok(arg.is_empty()),
        "-e" | "-f" | "-d" | "-s" => {
            let resolved = ctx.resolve_path(cwd, arg, PathAccess::Read)?;
            let meta = std::fs::metadata(&resolved).ok();
            Ok(match op {
                "-e" => meta.is_some(),
                "-f" => meta.is_some_and(|m| m.is_file()),
                "-d" => meta.is_some_and(|m| m.is_dir()),
                "-s" => meta.is_some_and(|m| m.len() > 0),
                _ => unreachable!(),
            })
        }
        _ => Err(format!("unary operator expected: {op}")),
    }
}

fn eval_test_binary(lhs: &str, op: &str, rhs: &str) -> Result<bool, String> {
    match op {
        "=" => Ok(lhs == rhs),
        "!=" => Ok(lhs != rhs),
        "-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge" => {
            let l: i64 = lhs
                .parse()
                .map_err(|_| format!("integer expression expected: {lhs}"))?;
            let r: i64 = rhs
                .parse()
                .map_err(|_| format!("integer expression expected: {rhs}"))?;
            Ok(match op {
                "-eq" => l == r,
                "-ne" => l != r,
                "-lt" => l < r,
                "-le" => l <= r,
                "-gt" => l > r,
                "-ge" => l >= r,
                _ => unreachable!(),
            })
        }
        _ => Err(format!("binary operator expected: {op}")),
    }
}

fn run_test_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    is_bracket: bool,
) -> (i32, String, String) {
    let cmd_name = if is_bracket { "[" } else { "test" };
    let slice: &[String] = if is_bracket {
        if args.last().map(String::as_str) != Some("]") {
            return (2, String::new(), "[: missing ']'\n".to_string());
        }
        &args[..args.len() - 1]
    } else {
        args
    };
    let res = match slice.len() {
        0 => Ok(false),
        1 => Ok(!slice[0].is_empty()),
        2 => {
            if slice[0] == "!" {
                Ok(slice[1].is_empty())
            } else {
                eval_test_unary(&slice[0], &slice[1], cwd, ctx)
            }
        }
        3 => {
            if slice[0] == "!" {
                eval_test_unary(&slice[1], &slice[2], cwd, ctx).map(|b| !b)
            } else {
                eval_test_binary(&slice[0], &slice[1], &slice[2])
            }
        }
        4 if slice[0] == "!" => eval_test_binary(&slice[1], &slice[2], &slice[3]).map(|b| !b),
        _ => Err("too many arguments".to_string()),
    };
    match res {
        Ok(true) => (0, String::new(), String::new()),
        Ok(false) => (1, String::new(), String::new()),
        Err(msg) => {
            if msg.starts_with("[blocked by --root") {
                (1, String::new(), format!("{msg}\n"))
            } else {
                (2, String::new(), format!("{cmd_name}: {msg}\n"))
            }
        }
    }
}

struct GuardedTestCommand {
    ctx: ExecCtx,
}

impl ShellCommand for GuardedTestCommand {
    fn execute(&self, mut context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let args = arg_strings(&context.args);
        let cwd = context.state.cwd().clone();
        let (code, _, err) = run_test_sync(&args, &cwd, &self.ctx, false);
        if !err.is_empty() {
            let _ = context.stderr.write_all(err.as_bytes());
        }
        Box::pin(futures::future::ready(ExecuteResult::from_exit_code(code)))
    }
}

struct BracketTestCommand {
    ctx: ExecCtx,
}

impl ShellCommand for BracketTestCommand {
    fn execute(&self, mut context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let args = arg_strings(&context.args);
        let cwd = context.state.cwd().clone();
        let (code, _, err) = run_test_sync(&args, &cwd, &self.ctx, true);
        if !err.is_empty() {
            let _ = context.stderr.write_all(err.as_bytes());
        }
        Box::pin(futures::future::ready(ExecuteResult::from_exit_code(code)))
    }
}

struct DynExecCommand {
    ctx: ExecCtx,
    deadline: Option<Instant>,
}

impl ShellCommand for DynExecCommand {
    fn execute(&self, mut context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        if context.args.is_empty() {
            return Box::pin(futures::future::ready(ExecuteResult::from_exit_code(0)));
        }
        let cmd_os = context.args.remove(0);
        let cmd_str = cmd_os.to_string_lossy().into_owned();
        if cmd_str.is_empty() {
            let _ = context.stderr.write_line("command name was empty");
            return Box::pin(futures::future::ready(ExecuteResult::from_exit_code(1)));
        }
        if cmd_str == DYN_EXEC_INTERNAL {
            let _ = context.stderr.write_line(&format!("{cmd_str}: command not found"));
            return Box::pin(futures::future::ready(ExecuteResult::from_exit_code(127)));
        }
        if let Some(cmd) = context.state.resolve_custom_command(&cmd_os) {
            return cmd.execute(context);
        }
        let lower = cmd_str.to_ascii_lowercase();
        if is_builtin_name(&lower) {
            if let Some(cmd) = context.state.resolve_custom_command(OsStr::new(&lower)) {
                return cmd.execute(context);
            }
        }
        ExternalWinCommand::new(cmd_str, self.ctx.clone(), self.deadline).execute(context)
    }
}

const UNSET_FLAGS: &[FlagSpec] = &[FlagSpec::flag("var", Some('v'), None)];

struct WindowsUnsetCommand {
    stats: Arc<ExecStats>,
}

impl ShellCommand for WindowsUnsetCommand {
    fn execute(&self, mut context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.stats.used_builtin.store(true, Ordering::Relaxed);
        let args = arg_strings(&context.args);
        let parsed = match PosixArgParser::parse("unset", UNSET_FLAGS, &args, ParseOptions::default())
        {
            Ok(p) => p,
            Err(msg) => {
                let _ = context.stderr.write_line(&msg);
                return Box::pin(futures::future::ready(ExecuteResult::Continue(
                    1,
                    Vec::new(),
                    Vec::new(),
                )));
            }
        };
        let mut changes = Vec::new();
        for name in parsed.into_positionals() {
            let upper = name.to_ascii_uppercase();
            changes.push(EnvChange::UnsetVar(OsString::from(&upper)));
            if upper != name {
                changes.push(EnvChange::UnsetVar(OsString::from(&name)));
            }
        }
        Box::pin(futures::future::ready(ExecuteResult::Continue(
            0,
            changes,
            Vec::new(),
        )))
    }
}

async fn write_pipes_async(
    mut stdout: ShellPipeWriter,
    mut stderr: ShellPipeWriter,
    out: Vec<u8>,
    err: Vec<u8>,
) {
    if out.is_empty() && err.is_empty() {
        return;
    }
    let _ = tokio::task::spawn_blocking(move || {
        if !out.is_empty() {
            let _ = stdout.write_all(&out);
        }
        if !err.is_empty() {
            let _ = stderr.write_all(&err);
        }
    })
    .await;
}

const FETCH_USAGE: &str = "\
Usage: fetch <url> [OPTIONS]
Options:
  --raw              Print raw response without smart digest
  --fresh            Bypass 1-hour cache
  --links            Preserve markdown links in output
  --max-chars N      Maximum output characters
  -n, --lines A-B    Extract line range (or N for 1..=N)
  --find REGEX       Filter lines matching regex
  --section HEADING  Extract matching section
  -q, --query TEXT   Search/rank sections by query
  --timeout MS       Request timeout in milliseconds
  -o, --output FILE  Save response body to file
  -h, --help         Show this help message\n";

const FETCH_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("help", Some('h'), Some("help")),
    FlagSpec::flag("raw", None, Some("raw")),
    FlagSpec::flag("fresh", None, Some("fresh")),
    FlagSpec::flag("links", None, Some("links")),
    FlagSpec::usize_range("max_chars", None, Some("max-chars"), 0, usize::MAX),
    FlagSpec::str("lines", Some('n'), Some("lines")),
    FlagSpec::str("find", None, Some("find")),
    FlagSpec::str("section", None, Some("section")),
    FlagSpec::str("query", None, Some("query")).with_aliases(&["q"]),
    FlagSpec::u64_range("timeout", None, Some("timeout"), 0, u64::MAX),
    FlagSpec::str("output", Some('o'), Some("output")),
];

struct FetchCommand {
    ctx: ExecCtx,
    fetch_pipes: Arc<Vec<FetchPipeSpec>>,
    has_unpiped_fetch: bool,
    is_single_fetch: bool,
}

impl ShellCommand for FetchCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        let fetch_pipes = self.fetch_pipes.clone();
        let has_unpiped_fetch = self.has_unpiped_fetch;
        let is_single_fetch = self.is_single_fetch;
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let stdout = context.stdout;
            let mut stderr = context.stderr;

            let (is_piped, pipe_lines) = if let Some((_, piped, lines)) =
                fetch_pipes.iter().find(|(ak, _, _)| *ak == args)
            {
                (*piped, *lines)
            } else if !has_unpiped_fetch && fetch_pipes.len() == 1 {
                (fetch_pipes[0].1, fetch_pipes[0].2)
            } else {
                (false, None)
            };

            let opts = match parse_fetch_args(&args, &cwd, pipe_lines.map(|n| (1, n)), &ctx) {
                Ok(Some(o)) => o,
                Ok(None) => {
                    write_pipes_async(stdout, stderr, FETCH_USAGE.as_bytes().to_vec(), Vec::new()).await;
                    return ExecuteResult::from_exit_code(0);
                }
                Err(msg) => {
                    let _ = stderr.write_line(&msg);
                    let code = if msg.starts_with("[blocked by --root") { 1 } else { 2 };
                    return ExecuteResult::from_exit_code(code);
                }
            };

            let out_saved = opts.out_file.clone();
            let res = web::fetch_url_with_root(opts, ctx.root.as_deref()).await;
            if let Some(p) = out_saved {
                if res.exit_code == 0 {
                    workspace_cache::global().invalidate_file_mutation(&p, true);
                }
            }
            if let Ok(mut tag) = ctx.stats.web_tag.lock() {
                *tag = Some(res.web_tag);
            }
            ctx.stats.web_hits.fetch_add(1, Ordering::Relaxed);
            ctx.stats
                .web_raw_bytes
                .fetch_add(res.original_bytes, Ordering::Relaxed);
            if res.from_cache {
                ctx.stats.web_cached_hits.fetch_add(1, Ordering::Relaxed);
            }
            if is_single_fetch && !is_piped {
                if let Ok(mut sr) = ctx.stats.source_ref.lock() {
                    *sr = res.source_ref;
                }
            }
            write_pipes_async(stdout, stderr, res.stdout.into_bytes(), res.stderr.into_bytes()).await;
            ExecuteResult::from_exit_code(res.exit_code)
        }
        .boxed_local()
    }
}

fn parse_fetch_line_range(v: &str) -> Result<(usize, usize), String> {
    if let Some((a, b)) = v.split_once('-') {
        let start: usize = a
            .trim()
            .parse()
            .map_err(|_| format!("fetch: invalid --lines '{v}' (expected N or START-END)"))?;
        let end: usize = b
            .trim()
            .parse()
            .map_err(|_| format!("fetch: invalid --lines '{v}' (expected N or START-END)"))?;
        if start == 0 || end < start {
            return Err(format!(
                "fetch: invalid --lines '{v}' (expected 1 <= START <= END)"
            ));
        }
        Ok((start, end))
    } else {
        let n: usize = v
            .trim()
            .parse()
            .map_err(|_| format!("fetch: invalid --lines '{v}' (expected N or START-END)"))?;
        if n == 0 {
            return Err(format!("fetch: invalid --lines '{v}' (must be >= 1)"));
        }
        Ok((1, n))
    }
}

fn resolve_fetch_out_path(cwd: &Path, raw: &str, ctx: &ExecCtx) -> Result<PathBuf, String> {
    if raw.trim().is_empty() {
        return Err("fetch: -o requires a non-empty file path".to_string());
    }
    let resolved = ctx.resolve_path(cwd, raw, PathAccess::Write)?;
    if crate::atomic_fs::is_raw_dir_target(raw) {
        return Err(format!("fetch: output target '{raw}' is a directory"));
    }
    Ok(resolved)
}

fn parse_fetch_args(
    args: &[String],
    cwd: &Path,
    default_lines: Option<(usize, usize)>,
    ctx: &ExecCtx,
) -> Result<Option<web::FetchOptions>, String> {
    let parsed = PosixArgParser::parse("fetch", FETCH_FLAGS, args, ParseOptions::default())?;
    if parsed.has("help") {
        return Ok(None);
    }
    let lines = match parsed.last_str("lines") {
        Some(v) => Some(parse_fetch_line_range(v)?),
        None => default_lines,
    };
    let out_file = match parsed.last_str("output") {
        Some(v) => Some(resolve_fetch_out_path(cwd, v, ctx)?),
        None => None,
    };
    let mut pos = parsed.positionals().iter();
    let url = pos
        .next()
        .cloned()
        .ok_or_else(|| "fetch: missing URL (usage: fetch <url> [--raw] [--fresh] [--links] [--lines A-B] [--find RE] [--section HD] [--query Q] [-o FILE])".to_string())?;
    if let Some(extra) = pos.next() {
        return Err(format!("fetch: unexpected extra argument '{extra}'"));
    }

    Ok(Some(web::FetchOptions {
        url,
        raw: parsed.has("raw"),
        fresh: parsed.has("fresh"),
        keep_links: parsed.has("links"),
        max_chars: parsed.last_usize("max_chars").unwrap_or(0),
        lines,
        find: parsed.last_str("find").map(str::to_string),
        section: parsed.last_str("section").map(str::to_string),
        query: parsed.last_str("query").map(str::to_string),
        timeout_ms: parsed.last_u64("timeout"),
        out_file,
    }))
}

const WEBSEARCH_USAGE: &str = "\
Usage: websearch <query>... [OPTIONS]
Options:
  -n, --limit N      Maximum search results (default 8)
  --fetch N          Fetch and digest top N result pages
  --max-chars N      Maximum output characters per page
  --fresh            Bypass search/page cache
  --timeout MS       Request timeout in milliseconds
  -h, --help         Show this help message\n";

const WEBSEARCH_FLAGS: &[FlagSpec] = &[
    FlagSpec::flag("help", Some('h'), Some("help")),
    FlagSpec::flag("fresh", None, Some("fresh")),
    FlagSpec::usize_range("limit", Some('n'), Some("limit"), 0, usize::MAX),
    FlagSpec::usize_range("fetch", None, Some("fetch"), 0, usize::MAX),
    FlagSpec::usize_range("max_chars", None, Some("max-chars"), 0, usize::MAX),
    FlagSpec::u64_range("timeout", None, Some("timeout"), 0, u64::MAX),
];

struct WebsearchCommand {
    stats: Arc<ExecStats>,
}

impl ShellCommand for WebsearchCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.stats.used_builtin.store(true, Ordering::Relaxed);
        let stats = self.stats.clone();
        async move {
            let args = arg_strings(&context.args);
            let stdout = context.stdout;
            let mut stderr = context.stderr;

            let env = context.state.env_vars().clone();
            let opts = match parse_websearch_args(&args) {
                Ok(Some(o)) => o,
                Ok(None) => {
                    write_pipes_async(stdout, stderr, WEBSEARCH_USAGE.as_bytes().to_vec(), Vec::new()).await;
                    return ExecuteResult::from_exit_code(0);
                }
                Err(msg) => {
                    let _ = stderr.write_line(&msg);
                    return ExecuteResult::from_exit_code(2);
                }
            };

            let res = web::run_websearch_with_env(opts, &env).await;
            if let Ok(mut tag) = stats.web_tag.lock() {
                *tag = Some(res.web_tag);
            }
            stats
                .web_hits
                .fetch_add(res.fetched_pages.max(1), Ordering::Relaxed);
            stats
                .web_raw_bytes
                .fetch_add(res.original_bytes, Ordering::Relaxed);
            stats
                .web_cached_hits
                .fetch_add(res.cached_hits, Ordering::Relaxed);
            write_pipes_async(stdout, stderr, res.stdout.into_bytes(), res.stderr.into_bytes()).await;
            ExecuteResult::from_exit_code(res.exit_code)
        }
        .boxed_local()
    }
}

fn parse_websearch_args(args: &[String]) -> Result<Option<web::SearchOptions>, String> {
    let parsed = PosixArgParser::parse("websearch", WEBSEARCH_FLAGS, args, ParseOptions::default())?;
    if parsed.has("help") {
        return Ok(None);
    }
    let limit = parsed.last_usize("limit").unwrap_or(8);
    let fetch_count = parsed.last_usize("fetch").unwrap_or(0);
    let query_parts = parsed.positionals();
    if query_parts.is_empty() {
        return Err(
            "websearch: missing query (usage: websearch <query> [-n 8] [--fetch N] [--max-chars N])"
                .to_string(),
        );
    }
    let effective_limit = limit.max(fetch_count).max(1);
    Ok(Some(web::SearchOptions {
        query: query_parts.join(" "),
        limit: effective_limit,
        fetch_count,
        max_chars: parsed.last_usize("max_chars"),
        fresh: parsed.has("fresh"),
        timeout_ms: parsed.last_u64("timeout"),
    }))
}

struct ExternalWinCommand {
    command_name: String,
    ctx: ExecCtx,
    deadline: Option<Instant>,
    /// Pre-resolved executable (tier-1 delegation of a built-in to the real tool).
    fixed_exe: Option<PathBuf>,
    /// Drop the workspace cache afterwards (delegated file-mutating built-ins).
    invalidate_cache: bool,
}

impl ExternalWinCommand {
    fn new(command_name: String, ctx: ExecCtx, deadline: Option<Instant>) -> Self {
        Self { command_name, ctx, deadline, fixed_exe: None, invalidate_cache: false }
    }
}

fn not_found_message(command_name: &str, msg: &str) -> String {
    match crate::compat::powershell_hint(command_name) {
        Some(hint) => format!("{msg}\n{hint}"),
        None => msg.to_string(),
    }
}

impl ShellCommand for ExternalWinCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_external.store(true, Ordering::Relaxed);
        let command_name = self.command_name.clone();
        let ctx = self.ctx.clone();
        let deadline = self.deadline;
        let fixed_exe = self.fixed_exe.clone();
        let invalidate_cache = self.invalidate_cache;

        async move {
            if let Some(code) = context.state.kill_signal().aborted_code() {
                return ExecuteResult::from_exit_code(code);
            }
            let cwd = context.state.cwd().clone();
            let env = context.state.env_vars().clone();
            let args = context.args;
            let has_stdin = stdin_is_connected(&context.stdin);
            let stdin_opt = if has_stdin {
                Some(PipeReadAdapter(context.stdin))
            } else {
                None
            };
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;

            let stats_for_ext = ctx.stats.clone();
            let abort_ev = ctx.abort_event.clone();
            let has_root = ctx.root.is_some();
            let code = tokio::task::spawn_blocking(move || {
                let resolved = match fixed_exe {
                    Some(p) => Ok(p),
                    None => crate::compat::resolve_command(&command_name, &cwd, &env, has_root),
                };
                let exe = match resolved {
                    Ok(p) => p,
                    Err(msg) => {
                        let _ = stderr.write_line(&not_found_message(&command_name, &msg));
                        return if msg.contains("command not found") { 127 } else { 1 };
                    }
                };
                let env = crate::compat::tool_env(&exe, &env).unwrap_or(env);
                struct CacheGuard(bool);
                impl Drop for CacheGuard {
                    fn drop(&mut self) {
                        if self.0 {
                            workspace_cache::global().clear_all();
                        }
                    }
                }
                let _cache_guard = CacheGuard(invalidate_cache);
                match runner_win::run_external(
                    &exe,
                    &args,
                    &cwd,
                    &env,
                    stdin_opt,
                    deadline,
                    &stats_for_ext.abort_flag,
                    abort_ev.as_deref(),
                ) {
                    Ok(ext) => {
                        if ext.reaped_helpers > 0 {
                            stats_for_ext
                                .reaped_helpers
                                .fetch_add(ext.reaped_helpers, Ordering::Relaxed);
                        }
                        if ext.timed_out {
                            stats_for_ext.timed_out.store(true, Ordering::Relaxed);
                        }
                        if !ext.stdout.is_empty() {
                            let _ = stdout.write_all(&ext.stdout);
                        }
                        if !ext.stderr.is_empty() {
                            let _ = stderr.write_all(&ext.stderr);
                        }
                        ext.exit_code
                    }
                    Err(msg) => {
                        let _ = stderr.write_line(&msg);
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

// ============================================================================
// Command Execution & Dispatch
// ============================================================================

/// Runs a single command string in `deno_task_shell` with embedded multi-threaded built-ins.
pub async fn run_command(
    cmd: &str,
    cwd: Option<&str>,
    timeout_ms: Option<u64>,
) -> anyhow::Result<RunOutput> {
    run_command_with_root(cmd, cwd, timeout_ms, None).await
}

/// Runs a single command string, optionally fenced inside canonical `root`.
pub async fn run_command_with_root(
    cmd: &str,
    cwd: Option<&str>,
    timeout_ms: Option<u64>,
    root: Option<&Path>,
) -> anyhow::Result<RunOutput> {
    run_command_with_root_cancel(cmd, cwd, timeout_ms, root, None).await
}

/// Runs a single command string with optional `--root` fence and cooperative cancellation.
pub async fn run_command_with_root_cancel(
    cmd: &str,
    cwd: Option<&str>,
    timeout_ms: Option<u64>,
    root: Option<&Path>,
    cancel: Option<CancelHandle>,
) -> anyhow::Result<RunOutput> {
    run_command_with_root_env_and_files_cancel(
        cmd,
        cwd,
        timeout_ms,
        root,
        None,
        Vec::new(),
        cancel,
    )
    .await
}

fn quick_error_output(start: Instant, msg: &str, exit_code: i32) -> RunOutput {
    let elapsed = start.elapsed();
    RunOutput {
        stdout: String::new(),
        stderr: if msg.ends_with('\n') {
            msg.to_string()
        } else {
            format!("{msg}\n")
        },
        exit_code,
        elapsed_ms: elapsed.as_millis(),
        elapsed_us: elapsed.as_micros(),
        used_builtin: true,
        used_external: false,
        reaped_helpers: 0,
        timed_out: false,
        web_tag: None,
        hint: None,
        source_ref: None,
        web_raw_bytes: 0,
        web_hits: 0,
        web_cached_hits: 0,
        fallbacks: Vec::new(),
        unsupported: false,
    }
}

async fn try_direct_builtin(
    list: &SequentialList,
    cwd: &Path,
    root: Option<&Path>,
    allowed_read_files: &Arc<Vec<PathBuf>>,
    start: Instant,
) -> anyhow::Result<Option<RunOutput>> {
    let Some((name, args)) = literal_simple_command(list) else {
        return Ok(None);
    };
    let lower = name.to_ascii_lowercase();
    let Some(spec) = BUILTIN_REGISTRY.iter().find(|b| b.name == lower) else {
        return Ok(None);
    };
    if crate::compat::shadows_real_tool(&lower) && crate::compat::delegate_reason(&lower, &args).is_some() {
        // Delegation (or the unsupported-flag diagnostics) happens on the full shell path.
        return Ok(None);
    }
    if spec.direct_tier == DirectTier::None
        || (spec.case_sensitive_deno && name != lower)
        || (lower == "pwd" && args.iter().any(|a| a.starts_with('-')))
        || is_builtin_opted_out_env(spec, None)
    {
        return Ok(None);
    }
    let stats = Arc::new(ExecStats::default());
    stats.used_builtin.store(true, Ordering::Relaxed);
    let ctx = ExecCtx {
        stats: stats.clone(),
        root: root.map(|p| p.to_path_buf()),
        abort_event: None,
        allowed_read_files: Arc::clone(allowed_read_files),
    };
    let (exit_code, stdout, stderr, used_external) = if spec.direct_tier == DirectTier::Instant {
        dispatch_subcommand(&lower, &args, cwd, &HashMap::new(), &ctx, None)
    } else {
        let cwd_owned = cwd.to_path_buf();
        let lower_owned = lower.clone();
        let ctx_owned = ctx.clone();
        tokio::task::spawn_blocking(move || {
            dispatch_subcommand(&lower_owned, &args, &cwd_owned, &HashMap::new(), &ctx_owned, None)
        })
        .await
        .map_err(|e| anyhow::anyhow!("direct builtin task failed: {e}"))?
    };
    if used_external {
        stats.used_external.store(true, Ordering::Relaxed);
    }
    let exit_code = if exit_code == 0 && stats.arith_failed.load(Ordering::Relaxed) {
        1
    } else {
        exit_code
    };
    let elapsed = start.elapsed();
    Ok(Some(RunOutput {
        stdout,
        stderr,
        exit_code,
        used_builtin: true,
        timed_out: false,
        elapsed_ms: elapsed.as_millis(),
        elapsed_us: elapsed.as_micros(),
        used_external: stats.used_external.load(Ordering::Relaxed),
        reaped_helpers: stats.reaped_helpers.load(Ordering::Relaxed),
        web_tag: stats.web_tag.lock().ok().and_then(|g| g.clone()),
        hint: stats.hint.lock().ok().and_then(|g| g.clone()),
        source_ref: stats.source_ref.lock().ok().and_then(|g| g.clone()),
        web_raw_bytes: stats.web_raw_bytes.load(Ordering::Relaxed),
        web_hits: stats.web_hits.load(Ordering::Relaxed),
        web_cached_hits: stats.web_cached_hits.load(Ordering::Relaxed),
        fallbacks: stats.take_fallbacks(),
        unsupported: stats.unsupported.load(Ordering::Relaxed),
    }))
}

pub(super) async fn run_command_with_root_env_and_files_cancel(
    cmd: &str,
    cwd: Option<&str>,
    timeout_ms: Option<u64>,
    root: Option<&Path>,
    extra_env: Option<&HashMap<OsString, OsString>>,
    allowed_read_files: Vec<PathBuf>,
    cancel: Option<CancelHandle>,
) -> anyhow::Result<RunOutput> {
    let start = Instant::now();
    let root_owned = root
        .map(|r| canonicalize_clean(r).map_err(|_| blocked_root_err()))
        .transpose()
        .map_err(anyhow::Error::msg)?;
    let resolved_cwd = match (&root_owned, cwd) {
        (Some(r), None) => r.clone(),
        (Some(r), Some(raw)) if raw.trim().is_empty() => r.clone(),
        (Some(r), Some(raw)) => {
            let candidate = super::fence::resolve_arg_path(r, raw);
            match check_path_within_root_access(r, &candidate, PathAccess::Read) {
                Ok(ok_path) => ok_path,
                Err(msg) => return Ok(quick_error_output(start, &msg, 1)),
            }
        }
        (None, _) => resolve_cwd(cwd)?,
    };
    if root_owned.is_some() && !resolved_cwd.is_dir() {
        return Ok(quick_error_output(
            start,
            &format!("cwd is not an existing directory: {}", resolved_cwd.display()),
            1,
        ));
    }

    let normalized_cmd = preprocess_command(cmd);
    // Tier 2: syntax deno_task_shell cannot execute faithfully goes to Git Bash.
    let mut bash_reason: Option<String> =
        crate::compat::bash_only_syntax(&normalized_cmd).map(str::to_string);
    let mut parse_error: Option<String> = None;
    let parsed = if bash_reason.is_some() {
        None
    } else {
        // Arithmetic errors (overflow, division by zero, malformed `$((...))`) fail closed
        // like upstream instead of letting bash silently wrap; only parser gaps go to bash.
        let arith = preprocess_arithmetic(&normalized_cmd).map_err(anyhow::Error::msg)?;
        match parser::parse(&arith).map_err(|e| format!("shell parse error: {e}")) {
            Ok(l) => Some(l),
            Err(msg) => {
                bash_reason = Some(first_line(&msg).to_string());
                parse_error = Some(msg);
                None
            }
        }
    };

    let mut ast_info = AstWalkInfo::default();
    if let Some(extra) = extra_env {
        ast_info.extra_env_upper = extra
            .keys()
            .map(|k| k.to_string_lossy().to_ascii_uppercase())
            .collect();
    }
    if let Some(ref l) = parsed {
        match collect_ast_commands(l, &resolved_cwd, root_owned.as_deref(), &mut ast_info) {
            Err(msg) if msg.starts_with("[blocked by --root") => {
                return Ok(quick_error_output(start, &msg, 1));
            }
            Err(msg) => {
                parse_error = Some(msg.clone());
                bash_reason = Some(msg);
            }
            Ok(()) => {
                if let Some(word) = ast_info.bash_words.first() {
                    bash_reason = Some(format!("`{word}`"));
                }
            }
        }
    }
    let Some(mut list) = parsed.filter(|_| bash_reason.is_none()) else {
        // `for` / `while read` loops whose pieces fastsh runs natively skip Git Bash.
        if let Some(script) = crate::loops::plan(cmd) {
            if loop_pieces_native(&script, &resolved_cwd, root_owned.as_deref()) {
                return run_loop_script(
                    &script,
                    &resolved_cwd,
                    timeout_ms,
                    root_owned.as_deref(),
                    extra_env,
                    cancel,
                    start,
                )
                .await;
            }
        }
        let reason = bash_reason.unwrap_or_default();
        return Ok(run_bash_fallback(
            cmd,
            &resolved_cwd,
            timeout_ms,
            root_owned.is_some(),
            extra_env,
            cancel,
            start,
            &reason,
            parse_error.as_deref(),
        )
        .await);
    };
    let allowed_read_files = Arc::new(allowed_read_files);
    if timeout_ms.is_none()
        && cancel.is_none()
        && extra_env.is_none_or(|env| env.is_empty())
    {
        if let Some(out) = try_direct_builtin(
            &list,
            &resolved_cwd,
            root_owned.as_deref(),
            &allowed_read_files,
            start,
        )
        .await?
        {
            return Ok(out);
        }
    }
    uppercase_var_names(&mut list);
    rewrite_dynamic_commands(&mut list);

    let stats = Arc::new(ExecStats::default());
    if ast_info.has_builtin {
        stats.used_builtin.store(true, Ordering::Relaxed);
    }
    if !ast_info.externals.is_empty() {
        stats.used_external.store(true, Ordering::Relaxed);
    }

    let abort_event = runner_win::create_manual_reset_event().ok().map(Arc::new);

    let mut env_vars = runner_win::cached_process_env();
    if let Some(live_val) = std::env::var_os("FASTSH_NO_BUILTIN") {
        let stale_key = env_vars
            .keys()
            .find(|existing| {
                existing
                    .to_string_lossy()
                    .eq_ignore_ascii_case("FASTSH_NO_BUILTIN")
            })
            .cloned();
        if let Some(sk) = stale_key {
            env_vars.remove(&sk);
        }
        env_vars.insert(OsString::from("FASTSH_NO_BUILTIN"), live_val);
    }
    if let Some(extra) = extra_env {
        for (k, v) in extra {
            let stale_key = env_vars
                .keys()
                .find(|existing| {
                    existing
                        .to_string_lossy()
                        .eq_ignore_ascii_case(&k.to_string_lossy())
                })
                .cloned();
            if let Some(sk) = stale_key {
                env_vars.remove(&sk);
            }
            env_vars.insert(k.clone(), v.clone());
        }
    }
    let handle = tokio::runtime::Handle::current();
    let stats_for_thread = stats.clone();
    let deadline = timeout_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
    let ctx = ExecCtx {
        stats: stats_for_thread.clone(),
        root: root_owned,
        abort_event: abort_event.clone(),
        allowed_read_files,
    };

    let (exit_code, stdout, stderr) =
        tokio::task::spawn_blocking(move || -> anyhow::Result<(i32, String, String)> {
            let local = tokio::task::LocalSet::new();
            handle.block_on(local.run_until(async move {
                let custom_commands = build_custom_commands(&ctx, &ast_info, deadline);
                let kill_signal = KillSignal::default();
                let state = ShellState::new(
                    env_vars,
                    resolved_cwd,
                    custom_commands,
                    kill_signal.clone(),
                );

                let stdin = match File::open("NUL") {
                    Ok(f) => ShellPipeReader::from_std(f),
                    Err(_) => {
                        let (r, w) = pipe();
                        drop(w);
                        r
                    }
                };
                let (stdout_r, stdout_w) = pipe();
                let (stderr_r, stderr_w) = pipe();

                let stdout_handle = stdout_r.pipe_to_string_handle();
                let stderr_handle = stderr_r.pipe_to_string_handle();

                let exec_fut = execute_with_pipes(list, state, stdin, stdout_w, stderr_w);
                let cancel_task = cancel.as_ref().map(|c| {
                    let c = c.clone();
                    let stats_c = stats_for_thread.clone();
                    let kill_c = kill_signal.clone();
                    let ev_c = abort_event.clone();
                    tokio::task::spawn_local(async move {
                        c.cancelled().await;
                        stats_c.abort_flag.store(true, Ordering::Relaxed);
                        if let Some(ref ev) = ev_c {
                            runner_win::signal_event(ev);
                        }
                        kill_c.send(SignalKind::SIGKILL);
                    })
                });

                let exit_code = if let Some(ms) = timeout_ms {
                    let stats_timer = stats_for_thread.clone();
                    let kill_timer = kill_signal.clone();
                    let ev_timer = abort_event.clone();
                    let timer_handle = tokio::task::spawn_local(async move {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                        stats_timer.timed_out.store(true, Ordering::Relaxed);
                        stats_timer.abort_flag.store(true, Ordering::Relaxed);
                        if let Some(ref ev) = ev_timer {
                            runner_win::signal_event(ev);
                        }
                        kill_timer.send(SignalKind::SIGKILL);
                    });
                    let code = match tokio::time::timeout(
                        Duration::from_millis(ms.saturating_add(200)),
                        exec_fut,
                    )
                    .await
                    {
                        Ok(code) => {
                            if stats_for_thread.timed_out.load(Ordering::Relaxed)
                                || stats_for_thread.abort_flag.load(Ordering::Relaxed)
                            {
                                124
                            } else {
                                code
                            }
                        }
                        Err(_) => {
                            stats_for_thread.timed_out.store(true, Ordering::Relaxed);
                            stats_for_thread.abort_flag.store(true, Ordering::Relaxed);
                            if let Some(ref ev) = abort_event {
                                runner_win::signal_event(ev);
                            }
                            kill_signal.send(SignalKind::SIGKILL);
                            124
                        }
                    };
                    timer_handle.abort();
                    code
                } else if let Some(ref c) = cancel {
                    tokio::pin!(exec_fut);
                    tokio::select! {
                        code = &mut exec_fut => {
                            if stats_for_thread.abort_flag.load(Ordering::Relaxed) {
                                124
                            } else {
                                code
                            }
                        }
                        _ = c.cancelled() => {
                            stats_for_thread.abort_flag.store(true, Ordering::Relaxed);
                            if let Some(ref ev) = abort_event {
                                runner_win::signal_event(ev);
                            }
                            kill_signal.send(SignalKind::SIGKILL);
                            match tokio::time::timeout(Duration::from_millis(120), exec_fut).await {
                                Ok(_) | Err(_) => 124,
                            }
                        }
                    }
                } else {
                    exec_fut.await
                };
                if let Some(ct) = cancel_task {
                    ct.abort();
                }

                let aborted = stats_for_thread.timed_out.load(Ordering::Relaxed)
                    || stats_for_thread.abort_flag.load(Ordering::Relaxed);
                let (stdout, stderr) = if aborted {
                    let mut stdout_handle = stdout_handle;
                    let mut stderr_handle = stderr_handle;
                    let out_s = match tokio::time::timeout(
                        Duration::from_millis(60),
                        &mut stdout_handle,
                    )
                    .await
                    {
                        Ok(res) => res.unwrap_or_default(),
                        Err(_) => {
                            stdout_handle.abort();
                            String::new()
                        }
                    };
                    let err_s = match tokio::time::timeout(
                        Duration::from_millis(60),
                        &mut stderr_handle,
                    )
                    .await
                    {
                        Ok(res) => res.unwrap_or_default(),
                        Err(_) => {
                            stderr_handle.abort();
                            String::new()
                        }
                    };
                    (out_s, err_s)
                } else {
                    (
                        stdout_handle.await.unwrap_or_default(),
                        stderr_handle.await.unwrap_or_default(),
                    )
                };
                Ok((exit_code, stdout, stderr))
            }))
        })
        .await??;

    let exit_code = if exit_code == 0 && stats.arith_failed.load(Ordering::Relaxed) {
        1
    } else {
        exit_code
    };
    let elapsed = start.elapsed();
    let elapsed_ms = elapsed.as_millis();
    let elapsed_us = elapsed.as_micros();
    let web_tag = stats.web_tag.lock().ok().and_then(|g| g.clone());
    let hint = stats.hint.lock().ok().and_then(|g| g.clone());
    let source_ref = stats.source_ref.lock().ok().and_then(|g| g.clone());
    Ok(RunOutput {
        stdout,
        stderr,
        exit_code,
        elapsed_ms,
        elapsed_us,
        used_builtin: stats.used_builtin.load(Ordering::Relaxed),
        used_external: stats.used_external.load(Ordering::Relaxed),
        reaped_helpers: stats.reaped_helpers.load(Ordering::Relaxed),
        timed_out: stats.timed_out.load(Ordering::Relaxed),
        web_tag,
        hint,
        source_ref,
        web_raw_bytes: stats.web_raw_bytes.load(Ordering::Relaxed),
        web_hits: stats.web_hits.load(Ordering::Relaxed),
        web_cached_hits: stats.web_cached_hits.load(Ordering::Relaxed),
        fallbacks: stats.take_fallbacks(),
        unsupported: stats.unsupported.load(Ordering::Relaxed),
    })
}

fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or(s)
}

// ============================================================================
// Native `for` / `while read` loops (crate::loops) and the Git Bash tier
// ============================================================================

/// The shell text a loop script runs for its `for` word list.
fn loop_words_cmd(words: &str) -> String {
    format!("printf '%s\\0' _ {words}")
}

/// The shell text that feeds a loop's captured output into its `done | CONSUMER`.
fn loop_consumer_cmd(tmp: &Path, consumer: &str) -> String {
    format!("cat '{}' | {consumer}", tmp.to_string_lossy().replace('\\', "/"))
}

/// Whether every piece of a loop script runs natively (no Git Bash syntax, parses,
/// no bash-only command words), so running it piecewise matches bash.
fn loop_pieces_native(script: &crate::loops::Script, cwd: &Path, root: Option<&Path>) -> bool {
    let mut texts: Vec<String> = Vec::new();
    for (_, item) in &script.items {
        match item {
            crate::loops::Item::Plain(t) => texts.push(t.clone()),
            crate::loops::Item::Loop(l) => {
                texts.push(l.body.clone());
                match &l.kind {
                    crate::loops::LoopKind::For { words, .. } => texts.push(loop_words_cmd(words)),
                    crate::loops::LoopKind::WhileRead { producer, .. } => texts.push(producer.clone()),
                }
                if let Some(c) = &l.consumer {
                    texts.push(loop_consumer_cmd(Path::new("x"), c));
                }
            }
        }
    }
    texts.iter().all(|t| {
        let n = preprocess_command(t);
        if crate::compat::bash_only_syntax(&n).is_some() {
            return false;
        }
        let Ok(arith) = preprocess_arithmetic(&n) else { return false };
        let Ok(list) = parser::parse(&arith) else { return false };
        let mut info = AstWalkInfo::default();
        collect_ast_commands(&list, cwd, root, &mut info).is_ok() && info.bash_words.is_empty()
    })
}

/// Accumulates the output of the pieces of a loop script.
#[derive(Default)]
struct LoopAcc {
    out: RunOutput,
}

impl LoopAcc {
    fn absorb(&mut self, r: RunOutput, keep_stdout: bool) -> i32 {
        if keep_stdout {
            self.out.stdout.push_str(&r.stdout);
        }
        self.out.stderr.push_str(&r.stderr);
        self.out.used_builtin |= r.used_builtin;
        self.out.used_external |= r.used_external;
        self.out.reaped_helpers += r.reaped_helpers;
        self.out.timed_out |= r.timed_out;
        self.out.unsupported |= r.unsupported;
        self.out.web_raw_bytes += r.web_raw_bytes;
        self.out.web_hits += r.web_hits;
        self.out.web_cached_hits += r.web_cached_hits;
        if self.out.hint.is_none() {
            self.out.hint = r.hint;
        }
        for f in r.fallbacks {
            if !self.out.fallbacks.contains(&f) {
                self.out.fallbacks.push(f);
            }
        }
        r.exit_code
    }
}

type BoxedRun<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<RunOutput>> + Send + 'a>>;

/// One piece of a loop script, through the normal native path.
fn loop_sub_run<'a>(
    cmd: String,
    cwd: &'a Path,
    deadline: Option<Instant>,
    root: Option<&'a Path>,
    env: Option<HashMap<OsString, OsString>>,
    files: Vec<PathBuf>,
    cancel: Option<CancelHandle>,
) -> BoxedRun<'a> {
    Box::pin(async move {
        let remaining =
            deadline.map(|d| d.saturating_duration_since(Instant::now()).as_millis() as u64);
        if remaining == Some(0) {
            return Ok(RunOutput { exit_code: 124, timed_out: true, ..Default::default() });
        }
        let cwd_s = cwd.to_string_lossy().into_owned();
        let env = env.filter(|e| !e.is_empty());
        run_command_with_root_env_and_files_cancel(
            &cmd,
            Some(&cwd_s),
            remaining,
            root,
            env.as_ref(),
            files,
            cancel,
        )
        .await
    })
}

/// Runs a [`crate::loops::Script`]: plain pieces, word lists, producers, loop bodies and
/// consumers each through the native path, loop variables passed in the environment.
fn run_loop_script<'a>(
    script: &'a crate::loops::Script,
    cwd: &'a Path,
    timeout_ms: Option<u64>,
    root: Option<&'a Path>,
    extra_env: Option<&'a HashMap<OsString, OsString>>,
    cancel: Option<CancelHandle>,
    start: Instant,
) -> BoxedRun<'a> {
    use crate::loops::{Item, Join, LoopKind};
    Box::pin(async move {
        let deadline = timeout_ms.map(|ms| start + Duration::from_millis(ms));
        let base_env: HashMap<OsString, OsString> = extra_env.cloned().unwrap_or_default();
        let cancelled = || cancel.as_ref().is_some_and(CancelHandle::is_cancelled);
        let mut acc = LoopAcc::default();
        let mut last = 0;
        for (join, item) in &script.items {
            if (*join == Join::And && last != 0) || (*join == Join::Or && last == 0) {
                continue;
            }
            if acc.out.timed_out || cancelled() {
                break;
            }
            match item {
                Item::Plain(t) => {
                    let r = loop_sub_run(t.clone(), cwd, deadline, root, Some(base_env.clone()), Vec::new(), cancel.clone()).await?;
                    last = acc.absorb(r, true);
                }
                Item::Loop(l) => {
                    // The loop's input: one value per iteration, each a set of variables.
                    let mut iterations: Vec<Vec<(String, String)>> = Vec::new();
                    match &l.kind {
                        LoopKind::For { var, words } => {
                            let r = loop_sub_run(loop_words_cmd(words), cwd, deadline, root, Some(base_env.clone()), Vec::new(), cancel.clone()).await?;
                            let text = r.stdout.clone();
                            acc.absorb(r, false);
                            let globbed = words.contains(['*', '?', '[']) && !words.contains('\\');
                            let mut vals: Vec<&str> = text.split('\0').collect();
                            vals.pop();
                            for v in vals.into_iter().skip(1) {
                                let v = if globbed { v.replace('\\', "/") } else { v.to_string() };
                                iterations.push(vec![(var.clone(), v)]);
                            }
                        }
                        LoopKind::WhileRead { vars, raw, keep_ifs, producer } => {
                            let r = loop_sub_run(producer.clone(), cwd, deadline, root, Some(base_env.clone()), Vec::new(), cancel.clone()).await?;
                            let text = r.stdout.clone();
                            acc.absorb(r, false);
                            for line in crate::loops::input_lines(&text, *raw) {
                                let fields = crate::loops::read_fields(&line, vars.len(), *raw, *keep_ifs);
                                iterations.push(vars.iter().cloned().zip(fields).collect());
                            }
                        }
                    }
                    let mut body_out = String::new();
                    let mut code = 0;
                    for vars in iterations {
                        if acc.out.timed_out || cancelled() {
                            break;
                        }
                        let mut env = base_env.clone();
                        for (k, v) in vars {
                            env.insert(OsString::from(k), OsString::from(v));
                        }
                        let r = loop_sub_run(l.body.clone(), cwd, deadline, root, Some(env), Vec::new(), cancel.clone()).await?;
                        body_out.push_str(&r.stdout);
                        code = acc.absorb(r, false);
                    }
                    match &l.consumer {
                        None => {
                            acc.out.stdout.push_str(&body_out);
                            last = code;
                        }
                        Some(consumer) => {
                            let nanos = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_nanos())
                                .unwrap_or(0);
                            let tmp = std::env::temp_dir()
                                .join(format!("fastsh-loop-{}-{nanos}.txt", std::process::id()));
                            std::fs::write(&tmp, body_out.as_bytes())?;
                            let r = loop_sub_run(
                                loop_consumer_cmd(&tmp, consumer),
                                cwd,
                                deadline,
                                root,
                                Some(base_env.clone()),
                                vec![tmp.clone()],
                                cancel.clone(),
                            )
                            .await;
                            let _ = std::fs::remove_file(&tmp);
                            last = acc.absorb(r?, true);
                        }
                    }
                }
            }
        }
        let mut out = acc.out;
        if out.timed_out || cancelled() {
            last = 124;
        }
        out.exit_code = last;
        let elapsed = start.elapsed();
        out.elapsed_ms = elapsed.as_millis();
        out.elapsed_us = elapsed.as_micros();
        Ok(out)
    })
}

/// Tier 2: runs the whole command in Git Bash (still isolated in a Job Object with the
/// 150 ms orphan-pipe close). Without Git Bash, or under `--root`, fails explicitly instead
/// of letting `deno_task_shell` misexecute it.
#[allow(clippy::too_many_arguments)]
async fn run_bash_fallback(
    cmd: &str,
    cwd: &Path,
    timeout_ms: Option<u64>,
    has_root: bool,
    extra_env: Option<&HashMap<OsString, OsString>>,
    cancel: Option<CancelHandle>,
    start: Instant,
    reason: &str,
    parse_error: Option<&str>,
) -> RunOutput {
    let bash = crate::compat::bash_path().filter(|_| crate::compat::fallback_allowed(has_root));
    let Some(bash) = bash else {
        let why = if has_root {
            "bash fallback is disabled under --root"
        } else if crate::compat::fallback_disabled() {
            "bash fallback disabled by FASTSH_NO_FALLBACK"
        } else {
            "Git Bash not found; install Git for Windows or set FASTSH_BASH to run full bash syntax"
        };
        let base = parse_error
            .map(str::to_string)
            .unwrap_or_else(|| format!("fastsh: {reason} needs bash"));
        let mut out = quick_error_output(
            start,
            &format!("{base}\nhint: {why}"),
            if parse_error.is_some() { 1 } else { 2 },
        );
        out.unsupported = true;
        return out;
    };
    let script = crate::compat::command_for_bash(cmd);
    let mut env = runner_win::cached_process_env();
    if let Some(extra) = extra_env {
        for (k, v) in extra {
            env.retain(|existing, _| {
                !existing.to_string_lossy().eq_ignore_ascii_case(&k.to_string_lossy())
            });
            env.insert(k.clone(), v.clone());
        }
    }
    let deadline = timeout_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
    let cwd_owned = cwd.to_path_buf();
    let bash_owned = bash.to_path_buf();
    let abort = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let abort_event = runner_win::create_manual_reset_event().ok().map(Arc::new);
    let cancel_task = cancel.map(|c| {
        let abort = abort.clone();
        let ev = abort_event.clone();
        tokio::spawn(async move {
            c.cancelled().await;
            abort.store(true, Ordering::Relaxed);
            if let Some(ref ev) = ev {
                runner_win::signal_event(ev);
            }
        })
    });
    let abort_run = abort.clone();
    let ev_run = abort_event.clone();
    let res = tokio::task::spawn_blocking(move || {
        let args = [OsString::from("-c"), OsString::from(script)];
        runner_win::run_external::<std::io::Empty>(
            &bash_owned,
            &args,
            &cwd_owned,
            &env,
            None,
            deadline,
            &abort_run,
            ev_run.as_deref(),
        )
    })
    .await;
    if let Some(t) = cancel_task {
        t.abort();
    }
    let elapsed = start.elapsed();
    let note = format!("bash ({})", truncate_note(reason));
    match res {
        Ok(Ok(ext)) => RunOutput {
            stdout: String::from_utf8_lossy(&ext.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&ext.stderr).into_owned(),
            exit_code: if abort.load(Ordering::Relaxed) { 124 } else { ext.exit_code },
            elapsed_ms: elapsed.as_millis(),
            elapsed_us: elapsed.as_micros(),
            used_builtin: false,
            used_external: true,
            reaped_helpers: ext.reaped_helpers,
            timed_out: ext.timed_out,
            fallbacks: vec![note],
            ..Default::default()
        },
        Ok(Err(msg)) => quick_error_output(start, &format!("bash fallback failed: {msg}"), 1),
        Err(e) => quick_error_output(start, &format!("bash fallback task failed: {e}"), 1),
    }
}

fn truncate_note(s: &str) -> String {
    let s = first_line(s);
    if s.chars().count() <= 48 {
        s.to_string()
    } else {
        let cut: String = s.chars().take(45).collect();
        format!("{cut}...")
    }
}

fn run_with_captured_pipes<F>(stdin_opt: Option<ShellPipeReader>, f: F) -> (i32, String, String)
where
    F: FnOnce(ShellPipeReader, &mut ShellPipeWriter, &mut ShellPipeWriter) -> i32,
{
    let stdin = match stdin_opt {
        Some(r) => r,
        None => match File::open("NUL") {
            Ok(f) => ShellPipeReader::from_std(f),
            Err(_) => {
                let (r, w) = pipe();
                drop(w);
                r
            }
        },
    };
    let (out_r, mut out_w) = pipe();
    let (err_r, mut err_w) = pipe();

    std::thread::scope(|s| {
        let t_out = s.spawn(move || {
            let mut v = Vec::new();
            let _ = out_r.pipe_to(&mut v);
            v
        });
        let t_err = s.spawn(move || {
            let mut v = Vec::new();
            let _ = err_r.pipe_to(&mut v);
            v
        });
        let code = f(stdin, &mut out_w, &mut err_w);
        drop(out_w);
        drop(err_w);
        let out_bytes = t_out.join().unwrap_or_default();
        let err_bytes = t_err.join().unwrap_or_default();
        (
            code,
            String::from_utf8_lossy(&out_bytes).into_owned(),
            String::from_utf8_lossy(&err_bytes).into_owned(),
        )
    })
}

fn block_on_tokio_future<F: std::future::Future>(fut: F) -> F::Output {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.block_on(fut)
    } else {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("create fallback tokio runtime")
            .block_on(fut)
    }
}

/// Shared subcommand dispatcher for `xargs`, `env`, and `find -exec` (direct zero-injection fast path).
pub(crate) fn dispatch_subcommand(
    cmd_name: &str,
    args: &[String],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
    stdin_opt: Option<ShellPipeReader>,
) -> (i32, String, String, bool) {
    let lower = cmd_name.to_ascii_lowercase();
    if let Some(spec) = BUILTIN_REGISTRY.iter().find(|b| b.name == lower) {
        if !is_builtin_opted_out_env(spec, Some(env)) {
            if let Some(dispatch) = spec.direct_dispatch {
                let (c, o, e) = dispatch(&lower, args, cwd, env, ctx, stdin_opt);
                return (c, o, e, false);
            }
        }
    }

    let exe = match runner_win::resolve_executable(OsStr::new(cmd_name), cwd, env) {
        Ok(p) => p,
        Err(msg) => {
            return (
                if msg.contains("command not found") { 127 } else { 1 },
                String::new(),
                format!("{msg}\n"),
                true,
            )
        }
    };
    let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let ext_stdin = stdin_opt.map(PipeReadAdapter);
    match runner_win::run_external(
        &exe,
        &os_args,
        cwd,
        env,
        ext_stdin,
        None,
        &ctx.stats.abort_flag,
        ctx.abort_event.as_deref(),
    ) {
        Ok(ext) => (
            ext.exit_code,
            String::from_utf8_lossy(&ext.stdout).into_owned(),
            String::from_utf8_lossy(&ext.stderr).into_owned(),
            true,
        ),
        Err(msg) => (1, String::new(), format!("{msg}\n"), true),
    }
}
