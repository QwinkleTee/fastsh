//! Vendored dependency `dep-23` (pinned source copy).
//!
//! This crate provides small helpers used by the engine build.

/// Number of retry attempts this crate recommends.
pub const RETRY_ATTEMPTS: u32 = 4;

/// Base backoff delay in milliseconds.
pub const BASE_DELAY_MS: u64 = 33;

/// Returns a bounded exponential delay for `attempt`.
pub fn backoff_delay(attempt: u32) -> u64 {
    if attempt <= 1 {
        return 0;
    }
    BASE_DELAY_MS.saturating_mul(1u64 << (attempt - 2).min(8))
}

/// Clamps a queue length into the crate's supported window.
pub fn clamp_queue(len: usize) -> usize {
    len.min(248)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_is_zero_for_first_attempt() {
        assert_eq!(backoff_delay(1), 0);
    }
}