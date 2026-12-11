# fastsh for Hermes — native terminal backend

Makes **fastsh the shell Hermes runs your commands in**, instead of MCP and instead of
PowerShell. Everything the agent already does through its `terminal` tool keeps working; the
work just stops spawning a shell for commands fastsh can run in-process.

```
terminal tool ──► fastsh (in-process POSIX subset)   ← most commands
                └► native shell (bash)               ← only what fastsh cannot run
```

No MCP server, no rule files to install separately, no second process per command.

## Why a backend and not the MCP server

Hermes' `terminal` tool is what an agent reaches for by default: it persists `cd` and exported
variables, tracks background processes, streams output and applies the approval guards. An MCP
server runs *beside* that, as a separate tool the model has to remember to prefer. A terminal
backend changes the thing the model already uses.

The trade is that the backend has to preserve every behaviour the local shell had, which is why
this plugin is a `LocalEnvironment` subclass that inserts fastsh in front of the spawn and
leaves everything else — the env snapshot, cwd tracking, Windows path quoting, secret handoff —
untouched.

## Install

```powershell
# 1. fastsh itself (Windows x86_64)
#    https://github.com/QwinkleTee/fastsh/releases  →  %LOCALAPPDATA%\fastsh\fastsh.exe

# 2. link this plugin into Hermes (no copy — edits are live)
cmd /c mklink /J "%LOCALAPPDATA%\hermes\plugins\fastsh-terminal" "<path-to-repo>\integrations\hermes"

# 3. enable it and select the backend
hermes plugins enable fastsh-terminal
hermes config set terminal.backend fastsh
```

Restart the gateway (or open a new session) so the plugin loads and a fresh terminal
environment is created.

If `fastsh.exe` is not on `PATH` or in `%LOCALAPPDATA%\fastsh\fastsh.exe`, point at it:

```powershell
hermes config set plugins.entries.fastsh-terminal.settings.binary_path "D:\tools\fastsh.exe"
```

## What runs where

| Command | Route |
| --- | --- |
| `git status`, `rg -n foo src`, `cat file`, `npm test`, `python x.py` | fastsh, in-process |
| `a && b`, `x \| y`, `echo $(date)`, `ls *.md`, `VAR=1 cmd` | fastsh, in-process |
| `if …; then …; fi`, `for …; do …; done`, `case`, functions | native shell |
| `{ cmd; }` groups, heredocs (`<<`), `[[ … ]]` | native shell |
| any call carrying stdin | native shell (fastsh does not forward stdin) |
| `cd`, `export`, `unset`, `alias`, `source` | native shell (must persist) |
| anything with a background `&` | native shell (Hermes owns the process) |

Routing is decided by `fastsh_terminal/classify.py` and is deliberately conservative: sending a
command the native shell should have handled is a correctness bug, so when in doubt the command
takes the shell. The one automatic retry is safe by construction — fastsh parses the whole script
before executing any of it, so a parse error means nothing ran.

Two details exist purely so a fastsh command behaves like its shell equivalent:

* **Environment.** `export` persists in Hermes because the local backend writes an
  `export -p` snapshot and re-sources it next call. fastsh cannot `source`, so the plugin reads
  those `declare -x` lines and hands them over as process environment, in the shell's own PATH
  order (POSIX drive paths converted, POSIX-only entries left to their native twins).
* **Noise.** When a fastsh built-in rejects a flag, fastsh runs the external program itself and
  says so on stderr. That notice is filtered out of the tool result, since the command already
  produced the right answer.

## Tools it adds

| Tool | Why the backend cannot express it |
| --- | --- |
| `fastsh_batch` | Run N independent commands in parallel in one call — one turn instead of N. |
| `fastsh_stats` | Routing split for this session (in-process vs native), the reason the last command took its route, plus fastsh's own measured ledger. |

## Diagnostics

Three places, because a backend that silently falls back is impossible to debug otherwise:

| Where | What |
| --- | --- |
| `%HERMES_HOME%\cache\scratch\fastsh-routing.log` | Rolling log of the last ~200 decisions: timestamp, route, reason, command. |
| `%HERMES_HOME%\cache\scratch\fastsh-backend-status.json` | The backend's own view at session start: binary, version, mode, cwd handed over, defaults. |
| `fastsh_stats` tool | Same counters, live, from inside the running session. |

`FASTSH_TERMINAL_TRACE=<file>` adds a per-call trace to that file when you need it without the
plugin logging (Hermes does not surface plugin loggers at INFO).

## Configuration

| Key | Default | Meaning |
| --- | --- | --- |
| `terminal.backend` | — | Set to `fastsh` to select this backend. |
| `plugins.entries.fastsh-terminal.settings.binary_path` | auto-detect | Explicit `fastsh.exe`. |
| `plugins.entries.fastsh-terminal.settings.mode` | `auto` | `auto` = screen then fall back; `force` = always fastsh; `off` = behaviour identical to the local backend. |
| `plugins.entries.fastsh-terminal.settings.persistent` | `true` | Mirrors `terminal.local_persistent`. |

`FASTSH_BINARY` and `FASTSH_TERMINAL_MODE` override the two settings if you prefer env vars.
`mode: off` is the escape hatch: same backend, every command on the native shell, useful for
bisecting a suspected routing difference.

## Verify

```powershell
python tests/test_classify.py                     # routing screen (stdlib only)
python tests/test_backend_live.py                 # real fastsh + real Hermes backend
```

The live test checks the things that would silently change behaviour if they broke: exit codes,
reserved-word fallback, `export` persistence, stdin handling, cwd, delegated-flag output and
notice filtering. `fastsh doctor` then confirms the binary and the latency numbers.

`hermes mcp test fastsh` is *not* part of this — the backend does not use MCP.

## Known limits

* fastsh's shell is a POSIX subset: no `if`/`for`/`while`/`case`, no functions, no `{ }` groups,
  no heredocs, no `read`. Those commands still run, on the native shell.
* `fastsh run` does not pass stdin to the command, so piped input always uses the native shell.
* The plugin subclasses `tools.environments.local.LocalEnvironment`. That is not in Hermes'
  published plugin API (`tools.environments.base:BaseEnvironment` is), so a future Hermes release
  that moves the local backend is a break here — the import is guarded, and Hermes'
  plugin validator reports it as a warning rather than refusing the plugin.

## Licence

MIT, same as fastsh.
