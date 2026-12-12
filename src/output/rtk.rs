//! Opt-in display filter. RTK reads diagnostics from stdin, not the original command.
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use super::{
    fold_compact, normalize_cmd_verb, save_overflow_file, strip_ansi, tokenize_stage_without_redirects,
    FormattedOutput, StreamBody,
};
use crate::{runner_win, shell::RunOutput};

fn is_tsc(cmd: &str) -> bool {
    // A compound command can mix diagnostics with unrelated stdout.
    if cmd.contains(['|', '&', ';', '<', '>', '\n', '`', '$']) {
        return false;
    }
    let args = tokenize_stage_without_redirects(cmd);
    let Some(program) = args.first() else {
        return false;
    };
    match normalize_cmd_verb(program).as_str() {
        "tsc" => true,
        "npx" => args.get(1).is_some_and(|arg| arg == "tsc"),
        "pnpm" => {
            args.get(1).is_some_and(|arg| arg == "exec")
                && args.get(2).is_some_and(|arg| arg == "tsc")
        }
        _ => false,
    }
}

pub(super) async fn try_tsc(
    out: &RunOutput,
    cmd: &str,
    max_bytes: usize,
    timeout_ms: Option<u64>,
) -> Option<FormattedOutput> {
    let exe = PathBuf::from(std::env::var_os("FASTSH_RTK_EXE")?);
    if !exe.is_absolute() || !is_tsc(cmd) || !out.stdout.contains("error TS") {
        return None;
    }

    let remaining = timeout_ms
        .unwrap_or(u64::MAX)
        .saturating_sub(out.elapsed_ms as u64);
    let deadline = Instant::now() + Duration::from_millis(remaining.min(1_000));
    let raw = StreamBody {
        stdout: strip_ansi(&out.stdout),
        stderr: strip_ansi(&out.stderr),
    };
    let footer = out.timing_footer();
    tokio::task::spawn_blocking(move || {
        let result = runner_win::run_external(
            &exe,
            &["pipe".into(), "-f".into(), "tsc".into()],
            exe.parent()?,
            runner_win::cached_process_env_ref(),
            Some(Cursor::new(raw.stdout.as_bytes().to_owned())),
            Some(deadline),
            &AtomicBool::new(false),
            None,
        )
        .ok()?;
        if result.timed_out || result.exit_code != 0 {
            return None;
        }
        let summary = String::from_utf8(result.stdout).ok()?;
        if summary.trim().is_empty() || summary.len() >= raw.stdout.len() {
            return None;
        }

        // A summary that still needs truncation is less useful than FastSH's native digest.
        let raw_bytes = raw.combined_len() + footer.len();
        let display = StreamBody {
            stdout: strip_ansi(&summary),
            stderr: fold_compact(&raw.stderr),
        };
        let mut text = display.render_combined();
        if max_bytes != 0 && text.len() + footer.len() > max_bytes {
            return None;
        }
        let spilled = max_bytes != 0 && raw_bytes > max_bytes;
        if spilled {
            let path = save_overflow_file(&raw.render_combined()).ok()?;
            text.push_str(&format!("[full output saved to: {}]\n", path.display()));
        }
        text.push_str(&footer);
        if text.len() >= raw_bytes || (max_bytes != 0 && text.len() > max_bytes) {
            return None;
        }
        Some(FormattedOutput {
            raw_bytes,
            sent_bytes: text.len(),
            spilled,
            text,
        })
    })
    .await
    .ok()?
}
