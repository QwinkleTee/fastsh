"""fastsh terminal backend for Hermes.

Makes `terminal.backend: fastsh` a real backend: commands run through
fastsh's in-process shell when it can run them exactly as the native shell
would, and through the untouched local backend otherwise. No MCP server is
involved — the backend, its rules and its tools all live here.
"""

from __future__ import annotations

import logging

logger = logging.getLogger(__name__)

PLUGIN_ID = "fastsh-terminal"


def _settings(ctx) -> dict:
    out = {}
    for key in ("binary_path", "mode", "persistent"):
        try:
            value = ctx.get_config(key, None)
            if value is not None:
                out[key] = value
        except Exception:
            pass
    return out


def _guard(label, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
        return True
    except Exception:
        logger.warning("fastsh-terminal: %s registration failed", label, exc_info=True)
        return False


def register(ctx) -> None:
    from .fastsh_terminal.backend import FastshTerminalProvider
    from .fastsh_terminal.prompt import USAGE_SECTION
    from .fastsh_terminal.tools import BATCH_SCHEMA, STATS_SCHEMA, fastsh_batch, fastsh_stats

    settings = _settings(ctx)
    provider = FastshTerminalProvider(binary=settings.get("binary_path"),
                                     mode=settings.get("mode"),
                                     persistent=settings.get("persistent", True))
    _guard("terminal environment", ctx.register_terminal_environment_provider, provider)
    _guard("fastsh_batch tool", ctx.register_tool, name="fastsh_batch", toolset="terminal",
           schema=BATCH_SCHEMA, handler=fastsh_batch,
           description="Run independent shell commands in parallel through fastsh.")
    _guard("fastsh_stats tool", ctx.register_tool, name="fastsh_stats", toolset="terminal",
           schema=STATS_SCHEMA, handler=fastsh_stats,
           description="Show this session's fastsh routing split and fastsh's ledger.")
    _guard("system prompt section", ctx.register_system_prompt_section,
           "fastsh-terminal-usage", USAGE_SECTION, position="after_memory")
