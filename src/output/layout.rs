//! Shared text framing. The execution layer owns facts, not presentation.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::io::{self, Write};

use super::{fold_compact, strip_ansi_cow, BatchJob, BatchOutput, OutputCodec, RunOutput};

pub(crate) struct StreamBody<'a> {
    pub(super) stdout: Cow<'a, str>,
    pub(super) stderr: Cow<'a, str>,
}

impl<'a> StreamBody<'a> {
    fn raw(run: &'a RunOutput) -> Self {
        Self {
            stdout: Cow::Borrowed(&run.stdout),
            stderr: Cow::Borrowed(&run.stderr),
        }
    }

    pub(crate) fn from_run_for_codec(
        run: &'a RunOutput,
        compact: bool,
        codec: &OutputCodec,
    ) -> Self {
        let clean = |raw: &'a str, fold: bool| {
            if raw.is_empty() {
                return Cow::Borrowed("");
            }
            let text = strip_ansi_cow(raw);
            if fold {
                Cow::Owned(fold_compact(&text))
            } else {
                text
            }
        };
        Self {
            stdout: clean(&run.stdout, compact && !codec.is_exact()),
            stderr: clean(&run.stderr, compact),
        }
    }

    pub(super) fn from_error(err: &str) -> Self {
        Self {
            stdout: Cow::Owned(format!("{err}\n")),
            stderr: Cow::Borrowed(""),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.stdout.is_empty() && self.stderr.is_empty()
    }

    pub(super) fn has_both_streams(&self) -> bool {
        !self.stdout.is_empty() && !self.stderr.is_empty()
    }

    /// One layout for display, spill bytes, budgets and source line offsets.
    /// Every nonempty stream ends in a newline; stderr alone has no marker.
    pub(super) fn parts(&self) -> [&str; 5] {
        fn terminator(text: &str) -> &'static str {
            if text.is_empty() || text.ends_with('\n') {
                ""
            } else {
                "\n"
            }
        }
        [
            &self.stdout,
            terminator(&self.stdout),
            if self.has_both_streams() {
                "[stderr]\n"
            } else {
                ""
            },
            &self.stderr,
            terminator(&self.stderr),
        ]
    }

    pub(super) fn combined_len(&self) -> usize {
        self.parts().into_iter().map(str::len).sum()
    }

    pub(super) fn push_combined_into(&self, out: &mut String) {
        for part in self.parts() {
            out.push_str(part);
        }
    }

    pub(crate) fn write_combined_to<W: Write + ?Sized>(&self, out: &mut W) -> io::Result<()> {
        for part in self.parts() {
            out.write_all(part.as_bytes())?;
        }
        Ok(())
    }

    pub(crate) fn combined_line_count(&self) -> usize {
        self.parts().into_iter().map(line_breaks).sum()
    }

    pub(super) fn render_combined(&self) -> String {
        let mut out = String::with_capacity(self.combined_len());
        self.push_combined_into(&mut out);
        out
    }
}

pub(super) fn line_breaks(text: &str) -> usize {
    memchr::memchr_iter(b'\n', text.as_bytes()).count()
}

impl RunOutput {
    pub fn timing_footer(&self) -> String {
        let mut out = String::with_capacity(48);
        self.push_timing_footer(&mut out);
        out
    }

    fn push_timing_footer(&self, out: &mut String) {
        if self.web_tag.is_some() && self.elapsed_us < 1000 {
            let _ = write!(out, "[{:.1}ms", self.elapsed_us as f64 / 1000.0);
        } else {
            let _ = write!(out, "[{}ms", self.elapsed_ms);
        }
        let label = match (
            self.web_tag.as_deref(),
            self.used_builtin,
            self.used_external,
        ) {
            (Some(tag), _, false) => tag,
            (_, _, false) => "built-in",
            (_, false, true) => "external",
            (_, true, true) => "mixed",
        };
        out.push_str(" · ");
        out.push_str(label);
        if self.reaped_helpers == 1 {
            out.push_str(" · closed 1 background helper");
        } else if self.reaped_helpers > 1 {
            let _ = write!(out, " · closed {} background helpers", self.reaped_helpers);
        }
        if let Some(hint) = self.hint.as_deref().filter(|h| !h.is_empty()) {
            out.push_str(" · ");
            out.push_str(hint);
        }
        if self.timed_out {
            out.push_str(" · timed out");
        } else if self.exit_code != 0 {
            let _ = write!(out, " · exit {}", self.exit_code);
        }
        out.push(']');
    }

    // Keep standalone rendering available without coupling execution to CLI framing.
    #[cfg(test)]
    pub(super) fn format_output(&self) -> String {
        let mut out = String::with_capacity(self.stdout.len() + self.stderr.len() + 64);
        StreamBody::raw(self).push_combined_into(&mut out);
        self.push_timing_footer(&mut out);
        out
    }
}

#[derive(Default)]
pub(super) struct BatchCounts {
    builtin: usize,
    external: usize,
    failed: usize,
    skipped: usize,
}

impl BatchCounts {
    pub(super) fn record(&mut self, result: &Result<RunOutput, String>) {
        match result {
            Ok(run) => {
                if run.used_external {
                    self.external += 1;
                } else {
                    self.builtin += 1;
                }
                self.failed += usize::from(run.failed());
            }
            Err(err) => {
                self.failed += 1;
                self.skipped += usize::from(err.starts_with("skipped:"));
            }
        }
    }

    pub(super) fn append_footer(&self, out: &mut String, batch: &BatchOutput, show_skipped: bool) {
        let _ = write!(
            out,
            "\n\n[{}ms · {} jobs · ",
            batch.total_elapsed_ms,
            batch.results.len()
        );
        let _ = match (self.builtin, self.external) {
            (builtins, 0) => write!(out, "{builtins} built-in"),
            (0, external) => write!(out, "{external} external"),
            (builtins, external) => write!(out, "{builtins} built-in, {external} external"),
        };
        if self.failed != 0 {
            let _ = write!(out, " · {} failed", self.failed);
        }
        if show_skipped && self.skipped != 0 {
            let _ = write!(out, " · {} skipped", self.skipped);
        }
        out.push(']');
    }
}

impl BatchOutput {
    /// Raw CLI framing, without the final println newline. Keep measuring after
    /// the first write error: the CLI ledger records the full formatted length.
    pub(crate) fn write_output(
        &self,
        cmds: &[BatchJob],
        out: &mut impl Write,
    ) -> (usize, io::Result<()>) {
        let mut counts = BatchCounts::default();
        let mut frame = String::with_capacity(128);
        let mut bytes = 0;
        let mut written = Ok(());
        for (i, (job, result)) in cmds.iter().zip(&self.results).enumerate() {
            // Coalesce the previous footer and the next header, never the bodies.
            if i > 0 {
                frame.push_str("\n\n");
            }
            let _ = writeln!(frame, "=== [{}] {} ===", i + 1, job.cmd);
            bytes += frame.len();
            written = written.and_then(|()| out.write_all(frame.as_bytes()));
            frame.clear();
            counts.record(result);
            match result {
                Ok(run) => {
                    let body = StreamBody::raw(run);
                    bytes += body.combined_len();
                    written = written.and_then(|()| body.write_combined_to(out));
                    run.push_timing_footer(&mut frame);
                }
                Err(err) => {
                    let _ = write!(frame, "error: {err}\n[0ms · error]");
                }
            }
        }
        counts.append_footer(&mut frame, self, false);
        bytes += frame.len();
        (
            bytes,
            written.and_then(|()| out.write_all(frame.as_bytes())),
        )
    }

    #[cfg(test)]
    pub(super) fn format_output(&self, cmds: &[BatchJob]) -> String {
        let mut bytes = Vec::new();
        self.write_output(cmds, &mut bytes).1.expect("write to Vec");
        String::from_utf8(bytes).expect("CLI framing and output are UTF-8")
    }
}
