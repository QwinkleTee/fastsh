# Security Policy & Threat Model

`fastsh` is a local developer command runner and MCP server for Windows 10/11 (`x86_64-pc-windows-msvc`). Fixes apply to the latest release on `main`.

---

## What `fastsh` Protects

| Control | Scope | Source |
| --- | --- | --- |
| **Zero telemetry** | Zero external analytics or update pings; outbound requests run only on `fetch` or `websearch`. | `src/web.rs` |
| **Local-only UI & metrics** | `metrics.jsonl` stores only counts, sanitized leaf names, and command verbs (`FASTSH_NO_METRICS=1` disables). `fastsh ui` binds `127.0.0.1` with `Host` and per-session `X-Fastsh-Token` CSRF guards. | `src/metrics.rs`, `src/ui.rs` |
| **`--root` / `FASTSH_ROOT` fence** | Step-by-step canonicalization resolves symlinks and NTFS junctions eagerly so `..` cannot escape. Blocks out-of-root `cwd`, `cd`, redirects, uppercase aliases, reads, writes, unlinks, and `fetch -o`. | `src/shell.rs` |
| **SSRF guard** | Blocks non-HTTP(S) schemes, private/loopback/CGNAT/link-local/metadata IPs, `.local`/`.internal` hosts, and matching DNS answers on cross-origin redirects (max 5 hops) and all `websearch --fetch` calls. `FASTSH_SSRF_ALLOW_CIDRS` can exempt explicitly named ranges (see below); the default is empty, so the guard stays fail-closed. | `src/web.rs` |
| **Process isolation & cleanup** | External processes spawn via `CreateProcessW` with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` inside a Win32 Job Object (`KILL_ON_JOB_CLOSE`); child pipe holders close after 150 ms. | `src/runner_win.rs` |
| **Bounded output & web reads** | Caps text downloads at `2 MiB` and `-o` binaries at `50 MiB`, detects NUL bytes in the first 8 KB, and strips ANSI/OSC escapes before returning output. | `src/web.rs`, `src/output.rs` |
| **Safe config patching** | `fastsh install` writes `.fastsh.bak` backups and preserves existing servers/hooks. `fastsh hook` only denies accidental `run_command`/`Bash` fallbacks and fails open (`ask` / `{}`). | `src/install.rs` |

---

## Explicit Boundaries (Not an OS Sandbox)

1. **`--root` is not an OS sandbox:** External binaries (`python`, `node`, `git`, `cargo`, `powershell`) run under your normal Windows user token. Do not expose `fastsh mcp` to untrusted callers or repositories without OS isolation (VM, container, or Windows Sandbox).
2. **SSRF exceptions & DNS rebinding:** Direct `fetch` to `localhost`/private IPs is allowed so agents can check local dev servers (`websearch --fetch` always blocks them); `SEARXNG_URL` permits user-configured local URLs. No TCP-level IP pinning is performed between DNS check and connect.

   **Fake-IP DNS / TUN proxies (opt-in):** a TUN-mode VPN or a fake-IP resolver (Clash, mihomo, sing-box) rewrites public hosts into synthetic addresses such as `198.18.0.0/15`; the guard cannot tell those from real private targets, so every fetch is rejected. `FASTSH_SSRF_ALLOW_CIDRS=198.18.0.0/15` (comma-separated CIDRs or bare IPs, IPv4 and IPv6) exempts exactly the ranges you name — set it yourself, it is never inferred from a page or a prompt. Everything not listed stays blocked: IMDS (`169.254.0.0/16`), loopback (per policy), RFC1918/CGNAT, multicast, and reserved space.


3. **Plaintext local files:** Cached web pages (`%LOCALAPPDATA%\fastsh\cache\web\`, 1-hour reuse TTL), `metrics.jsonl`, `ui-profile\`, and spill files (`%TEMP%\fastsh-out-*.txt`) persist on disk until deleted:
   ```powershell
   Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "$env:LOCALAPPDATA\fastsh\cache\web", "$env:LOCALAPPDATA\fastsh\ui-profile"
   Remove-Item -Force -ErrorAction SilentlyContinue "$env:LOCALAPPDATA\fastsh\metrics.jsonl", "$env:TEMP\fastsh-out-*.txt"
   ```
4. **Search credentials:** `BRAVE_API_KEY`, `TAVILY_API_KEY`, `EXA_API_KEY`, `SEARXNG_URL`, and `KEENABLE_API_KEY` are sent only to the matching provider and never echoed. Keyless Keenable (`/v1/search/public`) runs only when `KEENABLE_KEYLESS=1` (or `true`) is explicitly set with no key above, sending queries to `api.keenable.ai` without a key.

---

## Verifying Releases & SmartScreen

Release binaries compile on GitHub Actions via [`.github/workflows/release.yml`](.github/workflows/release.yml) with `SHA256SUMS.txt`. Because they are not yet Authenticode-signed, SmartScreen may prompt once — verify the checksum or build locally with `--locked`:

```powershell
Get-FileHash .\fastsh-windows-x86_64.exe -Algorithm SHA256
# or build locally:
cargo test --locked; cargo build --release --locked
```

### Antivirus / Behavioral Heuristics (False Positives)

Static VirusTotal scans on release binaries are clean (`0/69` on `v1.1.0`), but some Windows behavioral monitors (such as Huorong Security reporting `ADV.Trojan.GenInjector`) can heuristically flag unsigned executables that launch child processes suspended (`CREATE_SUSPENDED`), attach them to a Win32 Job Object (`KILL_ON_JOB_CLOSE`), and inspect surviving child PIDs during cleanup (`src/runner_win.rs`). If your AV flags a release binary, verify its `SHA256SUMS.txt` digest or compile from source with `cargo build --release --locked`, and optionally submit the false positive to your AV vendor (e.g., the Huorong FP forum).

---

## Reporting a Vulnerability

Do **not** open a public issue for `--root`, SSRF, injection, or privilege bugs. Use GitHub's **Private Vulnerability Reporting** under the **Security** tab with `fastsh --version`, Windows build, and minimal repro steps (72-hour acknowledgment target).
