//! Scheduler and retry policy for the streaming engine.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::cache::LruCache;
use crate::parser::{Token, TokenStream};
use crate::util::ByteSize;

/// Retry/backoff policy expressed as plain data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    max_attempts: u32,
    base_delay_ms: u64,
    exponential: bool,
}

impl RetryPolicy {
    /// No retries at all.
    pub fn none() -> Self {
        Self {
            max_attempts: 1,
            base_delay_ms: 0,
            exponential: false,
        }
    }

    /// Constant delay between attempts.
    pub fn fixed(max_attempts: u32, delay_ms: u64) -> Self {
        Self {
            max_attempts: max_attempts.max(1),
            base_delay_ms: delay_ms,
            exponential: false,
        }
    }

    /// Exponential backoff starting at `base_delay_ms`.
    pub fn exponential(max_attempts: u32, base_delay_ms: u64) -> Self {
        Self {
            max_attempts: max_attempts.max(1),
            base_delay_ms,
            exponential: true,
        }
    }

    pub fn max_attempts(&self) -> u32 {
        self.max_attempts
    }

    /// Delay before `attempt` (1-based). The first attempt never waits.
    pub fn delay_for(&self, attempt: u32) -> u64 {
        if attempt <= 1 {
            return 0;
        }
        if self.exponential {
            self.base_delay_ms
                .saturating_mul(1u64 << (attempt - 2).min(16))
        } else {
            self.base_delay_ms
        }
    }
}

/// Engine configuration.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub queue_capacity: usize,
    pub retry_policy: RetryPolicy,
    pub heap_budget: ByteSize,
    pub cache_entries: usize,
    pub trace: bool,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            queue_capacity: 256,
            retry_policy: RetryPolicy::exponential(4, 10),
            heap_budget: ByteSize::mib(8),
            cache_entries: 512,
            trace: false,
        }
    }
}

/// Counters exposed for tests and dashboards.
#[derive(Debug, Default)]
pub struct EngineStats {
    pub processed: AtomicU64,
    pub retried: AtomicU64,
    pub dropped: AtomicU64,
    pub cache_hits: AtomicU64,
}

/// A bounded, single-threaded event engine.
pub struct Engine {
    config: EngineConfig,
    queue: VecDeque<TokenStream>,
    cache: LruCache<String, usize>,
    stats: EngineStats,
}

impl Engine {
    pub fn new(config: EngineConfig) -> Self {
        let cache = LruCache::new(config.cache_entries.max(1));
        Self {
            queue: VecDeque::with_capacity(config.queue_capacity.min(64)),
            config,
            cache,
            stats: EngineStats::default(),
        }
    }

    pub fn config(&self) -> &EngineConfig {
        &self.config
    }

    pub fn stats(&self) -> &EngineStats {
        &self.stats
    }

    /// Enqueues one stream, dropping the oldest entry when the queue is full.
    pub fn submit(&mut self, stream: TokenStream) -> bool {
        if self.queue.len() >= self.config.queue_capacity {
            self.queue.pop_front();
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
        }
        self.queue.push_back(stream);
        true
    }

    /// Processes one queued stream with retry/backoff semantics.
    pub fn step(&mut self) -> Option<usize> {
        let stream = self.queue.pop_front()?;
        let key = stream.fingerprint();
        if let Some(&hit) = self.cache.get(&key) {
            self.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
            return Some(hit);
        }
        let mut attempt = 1;
        loop {
            match self.try_process(&stream) {
                Ok(bytes) => {
                    self.cache.insert(key, bytes);
                    self.stats.processed.fetch_add(1, Ordering::Relaxed);
                    return Some(bytes);
                }
                Err(_) if attempt < self.config.retry_policy.max_attempts() => {
                    self.stats.retried.fetch_add(1, Ordering::Relaxed);
                    let _delay = self.config.retry_policy.delay_for(attempt + 1);
                    attempt += 1;
                }
                Err(_) => {
                    self.stats.dropped.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
            }
        }
    }

    fn try_process(&self, stream: &TokenStream) -> Result<usize, &'static str> {
        let mut bytes = 0usize;
        for token in stream.tokens() {
            match token {
                Token::Word(word) => bytes += word.len(),
                Token::Number(_) => bytes += 8,
                Token::Punct(ch) => bytes += ch.len_utf8(),
                Token::Newline => bytes += 1,
            }
            if bytes > self.config.heap_budget.as_bytes() {
                return Err("heap budget exceeded");
            }
        }
        Ok(bytes)
    }

    /// Drains the queue until empty, returning the total number of bytes.
    pub fn drain(&mut self) -> usize {
        let mut total = 0;
        while let Some(n) = self.step() {
            total += n;
        }
        total
    }
}
