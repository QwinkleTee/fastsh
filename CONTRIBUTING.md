# Contributing to `fastsh`

Build on Windows 10/11 or macOS with the Rust toolchain pinned in
`rust-toolchain.toml`. Windows uses MSVC and SChannel. On macOS, install the
Xcode Command Line Tools. Both platforms use the system TLS implementation.

## Development checks

```sh
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
cargo build --release --locked
```

On Windows, run `.\target\release\fastsh.exe doctor` in PowerShell. On macOS,
run the following from the repository root:

```sh
./target/release/fastsh doctor
python3 scripts/verify-macos.py ./target/release/fastsh
rustup target add aarch64-apple-darwin x86_64-apple-darwin
bash scripts/build-macos-universal.sh
```

The packaging script places the executable and ZIP in
`universal-apple-darwin/release` under Cargo's target directory. It verifies
both architectures and the ad-hoc signature. On an Apple Silicon Mac with
Rosetta, run the smoke test with both `--arch arm64` and `--arch x86_64`
against the extracted executable.

## Guidelines

1. **Preserve the 3-tool MCP schema:** `fastsh mcp` exposes strictly `run`, `run_batch`, and `session` with `0` `anyOf` and `0` `oneOf` fields (`mcp_schema_has_zero_anyof_and_keeps_three_tools` must pass). Add new utilities as built-ins, not new MCP tools.
2. **Preserve `--root` & SSRF safety:** Route built-in file operations through `ctx.resolve_path`, call `workspace_cache::global().invalidate_file_mutation` on writes/deletes, and preserve `validate_url_ssrf`.
3. **Keep dependencies minimal:** Avoid adding crates when pure Rust or `windows-sys` suffices, and avoid non-standard native build toolchains.
4. **Test edge cases:** Cover UTF-8 boundaries, Windows path normalization (`/c/...`, `\\?\`, spaces), `--root` symlink/junction escapes, and strict byte caps without personal paths or secrets.

Before opening a PR, confirm `cargo test --locked`, `cargo clippy --all-targets -- -D warnings`, `cargo build --release --locked`, and doc updates (`README.md`, `AGENTS.md`, `llms.txt`) are clean.
