//! Budgeted MCP batches. Keep each job's streams, codec and spill metadata
//! together so the digest cannot pick up the adjacent job's diagnostics.

use super::layout::{line_breaks, BatchCounts};
use super::{
    classify_command_codec, digest_local_output_with_codec, render_source_ref,
    resolve_compact_for_codec, save_overflow_file_with_writer, truncate_cmd_header,
    truncate_head_tail_strict, BatchJob, BatchOutput, FormattedOutput, JumpHint, OutputCodec,
    RunOutput, SourceRef, StreamBody, COMPACT_CMD_HEADER_CHARS, MAX_CMD_HEADER_CHARS,
};

struct JobText<'a> {
    header: String,
    body: StreamBody<'a>,
    footer: String,
    codec: OutputCodec,
    source: Option<&'a SourceRef>,
    failed: bool,
}

fn header(i: usize, job: &BatchJob, limit: usize) -> String {
    let cmd = truncate_cmd_header(&job.cmd, limit);
    match &job.id {
        Some(id) => format!("=== [{} · {id}] {cmd} ===\n", i + 1),
        None => format!("=== [{}] {cmd} ===\n", i + 1),
    }
}

impl<'a> JobText<'a> {
    fn new(
        i: usize,
        job: &BatchJob,
        result: &'a Result<RunOutput, String>,
        compact: Option<bool>,
    ) -> Self {
        let header = header(i, job, MAX_CMD_HEADER_CHARS);
        let codec = classify_command_codec(&job.cmd);
        match result {
            Ok(run) => {
                let compact = resolve_compact_for_codec(compact, &codec);
                Self {
                    header,
                    body: StreamBody::from_run_for_codec(run, compact, &codec),
                    footer: run.timing_footer(),
                    codec,
                    source: run.source_ref.as_ref(),
                    failed: run.failed(),
                }
            }
            Err(err) => Self {
                header,
                body: StreamBody::from_error(err),
                footer: "[0ms · error]".into(),
                codec,
                source: None,
                failed: true,
            },
        }
    }

    fn digest(&self, share: usize, line_offset: usize, hint: &JumpHint) -> String {
        if share == 0 {
            String::new()
        } else if let Some(src) = self.source {
            render_source_ref(src, &self.body.render_combined(), share)
        } else {
            digest_local_output_with_codec(
                &self.body,
                &self.codec,
                self.failed,
                share,
                line_offset,
                hint,
            )
        }
    }
}

/// Give short jobs their complete output and divide the remainder equally.
fn allocate(body_lens: &[usize], mut budget: usize) -> (Vec<bool>, usize) {
    let mut short = vec![false; body_lens.len()];
    let mut remaining = body_lens.len();
    while remaining > 0 {
        let share = budget / remaining;
        let before = remaining;
        for (allocated, &len) in short.iter_mut().zip(body_lens) {
            if !*allocated && len <= share {
                *allocated = true;
                budget -= len;
                remaining -= 1;
            }
        }
        if remaining == before {
            return (short, share);
        }
    }
    (short, 0)
}

fn assemble(items: &[JobText<'_>], bodies: &[String], footer: &str, note: &str) -> String {
    let mut out = String::new();
    for (i, (item, body)) in items.iter().zip(bodies).enumerate() {
        if i > 0 {
            out.push_str("\n\n");
        }
        out.push_str(&item.header);
        out.push_str(body);
        if !body.is_empty() && !body.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&item.footer);
    }
    out.push_str(footer);
    out.push('\n');
    out.push_str(note);
    out
}

pub fn format_budgeted_batch_measured_opt(
    batch: &BatchOutput,
    jobs: &[BatchJob],
    total_budget: usize,
    compact: Option<bool>,
) -> FormattedOutput {
    let mut counts = BatchCounts::default();
    let mut items = Vec::with_capacity(jobs.len());
    for (i, (job, result)) in jobs.iter().zip(&batch.results).enumerate() {
        counts.record(result);
        items.push(JobText::new(i, job, result, compact));
    }
    let mut footer = String::with_capacity(80);
    counts.append_footer(&mut footer, batch, true);

    let separators = items.len().saturating_sub(1) * 2;
    let fixed_bytes = |items: &[JobText<'_>]| {
        items
            .iter()
            .map(|item| item.header.len() + item.footer.len())
            .sum::<usize>()
            + separators
            + footer.len()
    };
    let fixed = fixed_bytes(&items);
    let raw_bytes = fixed
        + items
            .iter()
            .map(|item| item.body.combined_len())
            .sum::<usize>();
    if total_budget == 0 || raw_bytes <= total_budget {
        let mut text = String::with_capacity(raw_bytes);
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                text.push_str("\n\n");
            }
            text.push_str(&item.header);
            item.body.push_combined_into(&mut text);
            text.push_str(&item.footer);
        }
        text.push_str(&footer);
        return FormattedOutput::verbatim(text);
    }

    // Zero-based source offsets refer to the original full headers, even
    // when tiny response budgets require shorter headers for display.
    let mut offsets = Vec::with_capacity(items.len());
    let mut lines = 0;
    for item in &items {
        lines += line_breaks(&item.header);
        offsets.push(lines);
        lines += item.body.combined_line_count() + line_breaks(&item.footer) + 2;
    }
    let spill = save_overflow_file_with_writer(|out| {
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                out.write_all(b"\n\n")?;
            }
            out.write_all(item.header.as_bytes())?;
            item.body.write_combined_to(out)?;
            out.write_all(item.footer.as_bytes())?;
        }
        out.write_all(footer.as_bytes())
    });
    let spilled = spill.is_ok();
    let (hint, spill_note) = match spill {
        Ok(path) => {
            let note = format!("full batch saved to: {}", path.display());
            (
                JumpHint::SpillFile {
                    path: path.display().to_string(),
                    is_batch: true,
                },
                note,
            )
        }
        Err(e) => (JumpHint::None, format!("failed to save batch: {e}")),
    };
    let notice =
        format!("[batch output capped at {total_budget}B from {raw_bytes}B — {spill_note}]");
    // A shortened job body may need a newline before its footer. Reserve
    // this only for the digest, never when measuring the original bytes.
    let allowance = items.len() + notice.len() + 8;
    let mut overhead = fixed + allowance;
    if overhead.saturating_mul(2) > total_budget && items.len() >= 8 {
        for (i, (item, job)) in items.iter_mut().zip(jobs).enumerate() {
            item.header = header(i, job, COMPACT_CMD_HEADER_CHARS);
        }
        overhead = fixed_bytes(&items) + allowance;
    }

    let lens: Vec<_> = items.iter().map(|item| item.body.combined_len()).collect();
    let (short, share) = allocate(&lens, total_budget.saturating_sub(overhead));
    let mut bodies: Vec<_> = items
        .iter()
        .enumerate()
        .map(|(i, item)| {
            if short[i] {
                item.body.render_combined()
            } else {
                item.digest(share, offsets[i], &hint)
            }
        })
        .collect();

    let assembled = assemble(&items, &bodies, &footer, &notice);
    let text = if assembled.len() <= total_budget {
        assembled
    } else {
        // Preserve short jobs on retry; truncate the original as a last resort.
        for (body, allocated) in bodies.iter_mut().zip(short) {
            if body.len() > 128 && !(allocated && body.len() <= 256) {
                *body = truncate_head_tail_strict(body, 128, "");
            }
        }
        let retry = assemble(&items, &bodies, &footer, &notice);
        if retry.len() <= total_budget {
            retry
        } else {
            truncate_head_tail_strict(&assembled, total_budget, &spill_note)
        }
    };
    FormattedOutput {
        sent_bytes: text.len(),
        text,
        raw_bytes,
        spilled,
    }
}
