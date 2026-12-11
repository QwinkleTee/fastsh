# fastsh

fastsh is a local command runner and stdio MCP server for Windows and macOS.

## Quick start

| Platform | Package | First check |
| --- | --- | --- |
| macOS on Apple Silicon or Intel | `fastsh-macos-universal.zip` | Extract the ZIP and run `./fastsh doctor` in the extracted folder. |
| Windows 10/11 on x86_64 or ARM64 | `fastsh-windows-x86_64.exe` or `fastsh-windows-arm64.exe` | Follow the [Windows installation steps](#windows-installation). |

### macOS installation

If your [Releases page](../../releases) has no macOS ZIP yet, use the
[source build instructions](CONTRIBUTING.md#development-checks). For a release
that includes macOS assets, download the universal ZIP and
`SHA256SUMS.txt` from the same [release](../../releases). No Rust installation
or Homebrew packages are needed to run it. From the download directory:

```sh
awk '$2 == "fastsh-macos-universal.zip"' SHA256SUMS.txt | shasum -a 256 -c -
```

Continue only if the ZIP reports `OK`. Extract into an empty folder, then try
a command and preview the installer before it changes any client settings.

```sh
unzip fastsh-macos-universal.zip -d "fastsh for Mac"
cd "fastsh for Mac"
./fastsh doctor
./fastsh run -q "printf 'hello from macOS\n' | /usr/bin/tr a-z A-Z"
./fastsh install --dry-run
```

To configure a detected client, for example Claude Code, run
`./fastsh install --only claude-code` and restart the client. The installer
copies the executable to `~/.local/bin/fastsh`. Preview removal with
`./fastsh uninstall --dry-run`. Running `./fastsh uninstall` removes managed client
entries. The installed binary and local usage data remain on disk.

For manual setup, use the full installed path as the client's `command`.
Running `printf '%s\n' "$HOME/.local/bin/fastsh"` gives the value to paste.
Supply `mcp`, `--root`, and the absolute project directory as three separate
arguments. This also works for paths containing spaces and for GUI clients with
a different `PATH` from Terminal. If you move the executable, update the client
configuration. See the [agent setup guide](docs/AGENT_SETUP.md).

The universal executable has an ad-hoc signature with no signing identity.
Gatekeeper rejected this build when assessed as an Internet download. To use
it locally, follow the [source build instructions](CONTRIBUTING.md#development-checks).
Anyone redistributing a trusted download is responsible for their own Developer ID
signing and Apple notarization. This project does not submit builds to Apple.

The port was tested locally on macOS 27.2.1, natively on Apple Silicon and with
the Intel executable under Rosetta. The extracted universal ZIP also passed
`doctor` and the MCP smoke tests on native Intel and Apple Silicon macOS 15
runners. The [macOS workflow](.github/workflows/macos.yml) repeats those checks.
Earlier macOS versions have not been verified.
The optional `fastsh update` installs the release for the running architecture.
Use a new universal ZIP to retain both architectures.

For source builds and universal packaging, see [Contributing](CONTRIBUTING.md).

### Windows installation

Download the executable for your CPU and `SHA256SUMS.txt` from the same
[release](../../releases). In PowerShell, select the file you downloaded:

```powershell
$exe = ".\fastsh-windows-x86_64.exe"  # Use fastsh-windows-arm64.exe on ARM64
Get-FileHash $exe -Algorithm SHA256
```

Compare the hash with the matching entry in `SHA256SUMS.txt`. After it matches,
run the diagnostics and preview which client settings the installer would change:

```powershell
& $exe doctor
& $exe install --dry-run
```

To configure just Claude Code, run `& $exe install --only claude-code` and
restart the client. The Windows installer also creates a Start Menu shortcut.
Unsigned downloads may trigger SmartScreen.

---

## How fastsh runs commands

On both platforms, the client sends commands to one running MCP server.
Built-ins such as `rg`, `fd`, `jq` and `outline` run inside that process.
For example, `outline --match 'fn run_' src` lists matching Rust declarations
with their paths and line numbers. External tools such as Git run as child
processes with your account's permissions.

Use `run_batch` for independent commands or ordered jobs, and `session` for
a process that needs more input later. For web pages, `fetch` can return a
section map so a client can request only the relevant lines.

## Windows benchmarks

These measurements compare fastsh with PowerShell and agent workflows on
Windows 11. For timings on your own Mac or PC, run `fastsh doctor`.

![Antigravity and Claude Code side-by-side comparison with fastsh](docs/showcase.gif)

*Recorded side-by-side runs of the same 22-check Windows 11 benchmark, sped up to ~10 s: Antigravity drops from 61.5 s to 28.7 s wall time (38.0 s → 2.0 s tools), and the Claude Code app drops from 32.7 s to 19.6 s wall time (12.5 s → 0.72 s tools).*

### 1. Command & Microprocess Speed (up to ~3,730× faster)

![fastsh v1.4 vs stock Windows PowerShell 5.1 — 50 micro-commands in slow-mo and 1x real time](docs/benchmark-micro-50.gif)

*50 mixed micro-commands (`echo`, `pwd`, `basename`, `dirname`, `test`, `true`, `hostname`, `whoami`, `date`, `$(( ))` × 5): Stock PowerShell 5.1 runs first at `1×` real time (`6.34 s` total, `126.7 ms/cmd` avg), then `fastsh` sweeps all 50 built-ins in **`1.70 ms`** (`0.034 ms/cmd` avg, shown in `2,000×` slow-mo → **`~3,730× faster`**; `8.03 ms` / `789×` across 50 separate sequential MCP `run` calls).*

![fastsh v1.4 vs stock Windows PowerShell 5.1 — 6 real-world workloads live benchmark](docs/benchmark-v1.4.gif)

*Live Windows 11 run across 6 real-world workloads (`7,134`-file `django/django`, `60k`-line logs, `outline --match`, and `worker_boot.py`): **`176×` faster** overall (`40.12 s → 228 ms`, `100×` excluding the `25 s` pipe stall), up to **`1,048×`** on warm cached repo search.*

| Workload | Stock Windows | `fastsh` | Speedup |
| --- | ---: | ---: | --- |
| Tiny command (`echo ok`, median of 5) | `106.5 ms` *(PowerShell 5.1)* | **`0.03 ms`** | **`~3,500× faster`** |
| 60k-line log analytics (`awk`, 24 files) | Python subprocess | **`28.5 ms`** (`25.9 ms` warm) | Zero interpreter startup |
| Multi-pattern search (`7,134` files, `rg --counts`) | 6 separate passes | **`99.5 ms`** (`6.6 ms` warm) | Single walk (`~15×` faster warm in RAM cache) |
| 6× parallel `rg` (`7,134` files, `run_batch`) | 6 shell spawns | **`107.4 ms → 7.5 ms`** | **~14× warm cache speedup** (zero-syscall hits) |
| Orphaned background-child pipe stall | `25 s – 60 s` pipe-EOF stall | **`75–99 ms`** (`241 ms` in 8-job batch) | **Zero hangs** (IOCP + 150 ms pipe close) |

### 2. Real AI Agent Speedups & Lower API Cost

Identical 22-check Windows 11 workload (`django/django` inventory + symbol counts, 60k log analytics, orphaned background-child pipe stall, and 8 live Rust doc fetches):

| Agent | Wall Time | Tool Exec Time | Calls / Turns | Savings |
| --- | ---: | ---: | ---: | --- |
| **Antigravity IDE** | `61.5 s →` **`20.9 s`** (**2.9×**) | `38.0 s →` **`1.0 s`** (**38×**) | `12 calls →` **`1 batch`** | `4.1 KB` inline payload (zero spill) |
| **Claude Code CLI** | `39.1 s →` **`21.3 s`** (**1.8×**) | `25.2 s →` **`0.75 s`** (**34×**) | `11 calls →` **`2 calls`** | **`$0.43 → $0.22` (`-48%` API spend)** |
| **Claude Desktop** | `31.6 s →` **`18.9 s`** (**1.7×**) | `12.6 s →` **`0.72 s`** (**18×**) | `5 turns →` **`3 turns`** | `-40%` wall time |

See [`BENCHMARKS.md`](BENCHMARKS.md) for reproducible commands, recorded video runs, and footnotes.

---

## Built-In Utilities That Reduce Context & API Cost

- **Smart web & output distillation (`< 8.8 KB` inline):** Instead of dumping `150 KB` HTML pages or build logs into context — or spilling past Antigravity's `10 KB` inline cutoff — `fastsh` distills output into a compact line-numbered structural map (`L...`) and caches web pages locally for 1 hour so agents retrieve exact answers via `--query`, `--section`, `--find`, or `--lines A-B` in milliseconds.

| Target | Raw Size | Distilled Output | Compression | Warm Lookup & Recall |
| --- | ---: | ---: | ---: | --- |
| 4-site parallel batch | `402.8 KB` | **`7,387 B`** inline | **54.5×** | `10.8 ms` warm batch; all 4 fit inline |
| Rust `std::String` docs | `146.8 KB` | **`2,472 B`** | **59.4×** | `2 ms` warm map (`6.7 ms` MCP RPC) |
| arXiv HTML paper | `132.5 KB` | **`8,375 B`** | **15.8×** | `1 ms` warm map; **4/4** buried facts vs `0/4` blind head+tail |

- **Strictly 3 MCP tools (`run`, `run_batch`, `session`):** Zero `anyOf` / `oneOf` schema bloat across all 22 supported MCP clients (Antigravity, Claude Code, Claude Desktop, Cursor, Devin, Windsurf, Codex CLI, ZCode, DSH, Grok, Hermes, OpenCode, Muse, Oh-My-Pi, Pi, OpenClaw, MiniMax Code, Kimi Code, Copilot CLI, CodeBuddy (incl. WorkBuddy Code), Qoder CLI, and Strata), with `_meta: {"anthropic/alwaysLoad": true}` so Claude Code Tool Search keeps all 3 tools eagerly loaded. Batching commands into `run_batch` eliminates repeated multi-turn prompt replay overhead — where most of the **~48%** API cost reduction comes from.
- **100% local savings dashboard (`fastsh ui` / `fastsh stats`):** Run `fastsh ui` on either platform, or use the Windows Start Menu shortcut to inspect time saved, estimated money saved (`Gemini` / `Claude` / `ChatGPT` + `K tok / turn`), context trimmed, and categorized command traces strictly on `127.0.0.1` — zero outbound telemetry, zero raw commands stored:

![fastsh local dashboard — sample multi-week usage view](docs/dashboard.png)

*Sample dashboard view illustrating ~3 weeks of multi-project local usage.*

---

## Using fastsh on Windows and macOS

Once installed, your MCP client starts `fastsh` using its full path. To run it
yourself, use the commands below. They work even when the install directory is
missing from your shell's `PATH`.

| Task | macOS (Terminal) | Windows (PowerShell) |
| --- | --- | --- |
| Check the installation | `"$HOME/.local/bin/fastsh" doctor` | `& "$env:LOCALAPPDATA\fastsh\fastsh.exe" doctor` |
| Open the local dashboard | `"$HOME/.local/bin/fastsh" ui` | `& "$env:LOCALAPPDATA\fastsh\fastsh.exe" ui` |
| Preview removal of managed client settings | `"$HOME/.local/bin/fastsh" uninstall --dry-run` | `& "$env:LOCALAPPDATA\fastsh\fastsh.exe" uninstall --dry-run` |
| Default usage log | `~/Library/Application Support/fastsh/metrics.jsonl` | `%LOCALAPPDATA%\fastsh\metrics.jsonl` |

### Client settings, updates and command output

- **Client configuration.** Use `install --dry-run` to see which clients were
  detected. Choose clients with `--only`, for example `--only claude-code,codex`.
  The installer backs up modified configurations and preserves unrelated MCP
  entries. Add `--with-rules` for supported clients' usage rules and hooks,
  or combine it with `--no-hooks` to install rules alone.
- **Updates and removal.** `update --check` checks the latest release. Running
  `update` explicitly applies an available update after SHA-256 verification.
  On macOS, use a fresh universal ZIP to retain both CPU architectures.
  To apply the removal preview above, run the same command without `--dry-run`.
- **Pipes and redirects.** `run -q` suppresses the timing message. Command
  output goes to stdout and errors go to stderr, so a client can pipe the
  output to another command or save it to a file. On Windows, legacy text
  encodings also support the active console code page. See the
  [agent setup guide](docs/AGENT_SETUP.md) for client options and environment variables.

---

## Security on both platforms

- **Workspace access.** Set `--root` or `FASTSH_ROOT` to restrict the working
  directory and built-in file operations, including reads, writes and redirects.
  External programs still run with your account's permissions and can access
  the network. Use a separate, suitably isolated environment for untrusted code.
- **Web access and proxies.** On macOS and Windows, `fetch` reads `HTTP_PROXY`,
  `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY`. Windows also checks WinINET if
  no proxy is set in the environment. Direct fetches allow loopback by default
  and can use explicitly permitted ranges in `FASTSH_SSRF_ALLOW_CIDRS`.
  Cross-origin redirects and `websearch --fetch` apply stricter checks that
  also block loopback.
- **External tools.** Without a workspace root, eligible built-ins can fall
  back to a tool on `PATH` for unsupported flags. For example, set
  `FASTSH_NO_BUILTIN=awk,jq` to select the external versions of those tools.

---

## Go Deeper

- [`docs/AGENT_SETUP.md`](docs/AGENT_SETUP.md) — Manual MCP configs, drop-in rules, `--root` fences, and all environment variables
- [`BENCHMARKS.md`](BENCHMARKS.md) — Full benchmark methodology, raw numbers, and caveats
- [`SECURITY.md`](SECURITY.md) — Threat model, `--root` workspace guardrail, SSRF protection, and cache cleanup
- [`AGENTS.md`](AGENTS.md) / [`CONTRIBUTING.md`](CONTRIBUTING.md) — Architecture map, full built-in list, and contributor checks
- [`llms.txt`](llms.txt) — Compact machine-readable repo index
