//! `stream-engine` is a deterministic event streaming engine used by embedded
//! pipelines. It parses a compact wire format, schedules work through a bounded
//! queue, and exposes retry/backoff policy as plain data.
//!
//! The crate is intentionally dependency-light so it can be cross-compiled for
//! small targets.

pub mod cache;
pub mod engine;
pub mod net;
pub mod parser;
pub mod util;

pub use engine::{Engine, EngineConfig, RetryPolicy};
pub use parser::{Token, TokenStream};
pub use util::{now_millis, ByteSize};

/// Version string reported by the engine handshake.
pub const PROTOCOL_VERSION: &str = "2026.04";

/// Default bounded queue capacity for a single engine instance.
pub const DEFAULT_QUEUE_CAPACITY: usize = 256;

/// Convenience constructor used by examples and integration tests.
pub fn default_engine() -> Engine {
    Engine::new(EngineConfig::default())
}

/// Builds an engine tuned for a constrained device with the given heap budget.
pub fn constrained_engine(heap_budget: ByteSize) -> Engine {
    let mut config = EngineConfig::default();
    config.queue_capacity = 32;
    config.retry_policy = RetryPolicy::fixed(3, 25);
    config.heap_budget = heap_budget;
    Engine::new(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_engine_uses_documented_capacity() {
        let engine = default_engine();
        assert_eq!(engine.config().queue_capacity, DEFAULT_QUEUE_CAPACITY);
    }

    #[test]
    fn constrained_engine_shrinks_the_queue() {
        let engine = constrained_engine(ByteSize::kib(64));
        assert_eq!(engine.config().queue_capacity, 32);
        assert_eq!(engine.config().retry_policy.max_attempts(), 3);
    }

    #[test]
    fn protocol_version_is_pinned() {
        assert_eq!(PROTOCOL_VERSION, "2026.04");
    }
}
