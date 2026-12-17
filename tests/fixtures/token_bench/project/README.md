# stream-engine

A small deterministic event streaming engine.

## Layout

- `src/engine.rs` — scheduler, retry policy, and backpressure
- `src/parser.rs` — tokenizer for the wire format
- `src/cache.rs` — bounded LRU cache with metrics
- `src/net/` — client and server adapters
- `tests/` — integration tests

## Development

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```
