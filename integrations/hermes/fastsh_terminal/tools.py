"""Native tools: parallel batches and routing stats.

These exist because the terminal backend itself cannot express them — one
tool call runs N commands in parallel, which is the single biggest token and
latency win fastsh offers an agent.
"""

from __future__ import annotations

import json
import os
import subprocess
from typing import Any

from .backend import LAST_DECISION, STATS
from .locate import fastsh_ledger, find_fastsh, fastsh_version

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0

BATCH_SCHEMA: dict[str, Any] = {
    "name": "fastsh_batch",
    "description": ("Run several independent shell commands in parallel through fastsh and get all "
                    "their outputs in one call. Use instead of several sequential terminal calls when "
                    "the commands do not depend on each other."),
    "parameters": {
        "type": "object",
        "properties": {
            "commands": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Shell commands to run in parallel, each independent of the others.",
            },
            "cwd": {"type": "string", "description": "Working directory for every command."},
            "max_concurrency": {"type": "integer",
                                "description": "Parallelism cap (default: CPU count, max 32)."},
            "timeout_ms": {"type": "integer", "description": "Per-command timeout in milliseconds."},
        },
        "required": ["commands"],
    },
}

STATS_SCHEMA: dict[str, Any] = {
    "name": "fastsh_stats",
    "description": ("Show how this session's terminal commands are being routed (fastsh in-process vs "
                    "native-shell fallback) and fastsh's own measured ledger."),
    "parameters": {"type": "object", "properties": {}, "required": []},
}


def _reply(**payload: Any) -> str:
    return json.dumps(payload)


def fastsh_batch(args: dict[str, Any], **_kwargs: Any) -> str:
    binary = find_fastsh()
    if not binary:
        return _reply(success=False, error="fastsh binary not found")
    commands = args.get("commands") or []
    if not isinstance(commands, list) or not commands:
        return _reply(success=False, error="'commands' must be a non-empty list of strings")
    commands = [str(c) for c in commands if str(c).strip()]
    if not commands:
        return _reply(success=False, error="every command was empty")
    cwd = args.get("cwd") or os.getcwd()
    argv = [binary, "batch", "--stdin", "--cwd", cwd]
    if args.get("max_concurrency"):
        argv += ["--max-concurrency", str(int(args["max_concurrency"]))]
    if args.get("timeout_ms"):
        argv += ["--timeout-ms", str(int(args["timeout_ms"]))]
    env = dict(os.environ)
    env.setdefault("FASTSH_QUIET", "1")
    try:
        proc = subprocess.run(argv, input=json.dumps(commands), capture_output=True,
                              text=True, encoding="utf-8", errors="replace",
                              timeout=int(args.get("timeout_ms") or 600_000) / 1000 + 30,
                              cwd=cwd, env=env, creationflags=_CREATE_NO_WINDOW)
    except (OSError, subprocess.SubprocessError) as exc:
        return _reply(success=False, error=f"fastsh batch failed: {exc}")
    output = (proc.stdout or "") + (proc.stderr or "")
    return _reply(success=proc.returncode == 0, output=output, exit_code=proc.returncode)


def fastsh_stats(args: dict[str, Any] | None = None, **_kwargs: Any) -> str:
    binary = find_fastsh()
    total = STATS["fastsh"] + STATS["bash"]
    share = (STATS["fastsh"] / total * 100) if total else 0.0
    payload: dict[str, Any] = {
        "success": True,
        "session": {
            "commands_total": total,
            "in_process": STATS["fastsh"],
            "native_shell": STATS["bash"],
            "parse_fallbacks": STATS["parse_fallback"],
            "notice_lines_filtered": STATS["notices"],
            "in_process_share_pct": round(share, 1),
            "avg_in_process_ms": round(STATS["fastsh_ms"] / STATS["fastsh"], 1) if STATS["fastsh"] else None,
            "avg_native_ms": round(STATS["bash_ms"] / STATS["bash"], 1) if STATS["bash"] else None,
        },
        "binary": binary,
        "version": fastsh_version(binary) if binary else None,
    }
    if binary:
        ledger = fastsh_ledger(binary)
        payload["ledger"] = ledger[:4000]
    return json.dumps(payload)
