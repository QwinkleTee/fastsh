# Native macOS and Linux builds

Build from source with `cargo build --release --locked`. Native Unix CI tests x86_64 and ARM64 on macOS 15 and Ubuntu 24.04. Linux CI binaries require glibc and OpenSSL 3. CI archives are workflow artifacts, not GitHub releases, and macOS CI binaries are not signed or notarized. If using an archive from a trusted run, compare its SHA-256 with that run’s `SHA256SUMS.txt` before extracting it.

Run `target/release/fastsh doctor` to inspect a local build. `fastsh install` copies the executable to `~/.local/bin/fastsh` without editing shell startup files or registering an MCP client. Preview an optional client configuration with `fastsh install --only <agent> --dry-run`. Unix `--with-rules` requires an explicit `--only` and does not install enforcement hooks. For manual MCP setup, use the executable’s absolute path and pass `mcp` as an argument. Unix updates are manual; replace your copy with a verified build.

## Provenance

The native Unix adaptation incorporates selected MIT-licensed work by **GodModeAI2025** from [QwinkleTee/fastsh#115](https://github.com/QwinkleTee/fastsh/pull/115), [source commit aa07386](https://github.com/GodModeAI2025/fastsh/commit/aa07386f6890ce88847f81788b20bce3de99d5bb). That work informed the macOS process runner, hashing, cache validation, filesystem and client integration, and smoke tests. The port adapts those pieces to the current capture, search and metrics code and adds the Linux backend; it does not include an upstream release or signing workflow. The accompanying MIT license and copyright notice apply.
