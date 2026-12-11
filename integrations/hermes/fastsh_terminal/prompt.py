"""System-prompt section for the fastsh backend.

The rules live here, inside the plugin, rather than in an external MCP
server's rule file: the backend is what makes fastsh the shell, so the
guidance about *using* that shell has to ship with it.
"""

from __future__ import annotations

USAGE_SECTION = """\
## Shell: fastsh (terminal backend)

`terminal` runs on the host through **fastsh** (`terminal.backend: fastsh`). fastsh executes
the POSIX subset in-process (no shell spawn) and delegates the rest to the native shell
automatically, so run commands exactly as you normally would — never reach for PowerShell.

What fastsh runs natively: single commands, `;`, `&&`, `||`, pipes, `>` `>>` `2>&1`, globs,
`$(...)`, backticks, `${VAR:-default}`, `VAR=value cmd`, and every external program
(`python`, `git`, `node`, `npm`, ...). Its built-ins are faster than the external tools and
cover `rg`, `grep`, `fd`/`find`, `cat`, `sed`, `awk`, `jq`, `wc`, `head`, `tail`, `sort`,
`uniq`, `diff`, `sha256sum`, `iconv`, `outline`, `slice`, `compact`.

These are routed to the native shell for you (no action needed): `if`/`for`/`while`/`case`
and functions, `{ ... }` groups, heredocs, stdin payloads, background jobs (`&`), and
`cd`/`export`/`unset`/`alias`/`source` (their effect must persist into later commands).

Working hints:
- Independent commands are cheaper in ONE call: use the `fastsh_batch` tool (parallel, one
  turn) instead of several sequential terminal calls.
- `fastsh_stats` shows this session's routing split (in-process vs native shell) plus fastsh's
  own measured ledger.
- If fastsh cannot handle a flag on one of its built-ins it runs the external program itself
  and says so on stderr; that notice is filtered from your output. Anything genuinely
  unsupported comes back as a normal error — retry it as a plain command, not as a script.
"""

__all__ = ["USAGE_SECTION"]
