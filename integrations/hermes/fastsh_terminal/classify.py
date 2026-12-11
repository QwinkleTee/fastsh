"""Decide whether fastsh can run a command, or the native shell must.

fastsh's in-process shell is a deliberate POSIX subset. Measured against
fastsh 1.4.3 on Windows 11:

  works    ``;`` ``&&`` ``||``, pipes, ``>`` ``>>`` ``2>&1``, ``$(...)``,
           backticks, ``${VAR:-default}``, globs, ``VAR=value cmd``, and any
           external program (``python``, ``git``, ``node`` ...)
  rejects  ``if`` ``for`` ``while`` ``until`` ``case`` ``select``, functions,
           ``read``, and ``{ ... }`` groups — exit 1 with "shell parse error"
           or "Unsupported reserved word" before anything executes
  ignores  stdin, so a call carrying ``stdin_data`` never takes this path
           (see :meth:`backend.FastshEnvironment.execute`)

A command this module routes away from fastsh simply runs in the native
shell, exactly as it would without the plugin, so a false negative costs one
process spawn and nothing else. The reverse WOULD cost correctness:
``cd``/``export``/``unset``/``alias``/``source`` only survive into the next
command because Hermes re-snapshots the environment through the native
shell after every run, and fastsh's shell cannot write that snapshot.
"""

from __future__ import annotations

import re
from typing import Optional

#: Words the subset parser rejects outright (and ``read``, which it lacks).
_RESERVED = ("if", "then", "else", "elif", "fi", "for", "while", "until", "do",
             "done", "case", "esac", "function", "select", "time", "read", "coproc")
_RESERVED_RE = re.compile(
    r"(?:^|[\s;|&(){}])(?:" + "|".join(_RESERVED) + r")(?=$|[\s;|&(){}<])")

#: Builtins whose effect has to land in Hermes' shell snapshot.
_STATEFUL_RE = re.compile(
    r"(?:^|[;|&]\s*)(?:cd|pushd|popd|export|unset|alias|unalias|source|declare|"
    r"typeset|local|shopt|trap|exec|set|umask|eval)(?=$|[\s;|&])")

#: A brace GROUP (``{ cmd; }``) — not a brace expansion (``{a,b}``) and not a
#: parameter expansion (``${VAR:-x}``), both of which fastsh handles.
_GROUP_OPEN_RE = re.compile(r"(?:^|[\s;|&(])\{[\s;|&)]")
_GROUP_CLOSE_RE = re.compile(r"[\s;|&(]\}(?=$|[\s;|&)])")


def _blank_quotes(command: str) -> str:
    """*command* with every quoted span replaced by spaces, length preserved.

    Keyword screening must ignore ``grep "if " log`` while still catching
    ``if true; then``; blanking preserves offsets so the same string can be
    searched positionally.
    """
    out: list[str] = []
    quote = ""
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if quote:
            if ch == "\\" and quote == '"' and i + 1 < n:
                out.append("  ")
                i += 2
                continue
            if ch == quote:
                quote = ""
            out.append(" ")
        elif ch in ("'", '"'):
            quote = ch
            out.append(" ")
        elif ch == "\\" and i + 1 < n:
            out.append("  ")
            i += 2
            continue
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _has_background_job(unquoted: str) -> bool:
    """A lone ``&`` (job control). ``&&``, ``>&2``, ``2>&1`` and ``&>`` are not."""
    for i, ch in enumerate(unquoted):
        if ch != "&":
            continue
        prev = unquoted[i - 1] if i else ""
        nxt = unquoted[i + 1] if i + 1 < len(unquoted) else ""
        if prev == "&" or nxt == "&":
            continue
        if prev == ">" or nxt == ">":
            continue
        return True
    return False


def ineligible_reason(command: str) -> Optional[str]:
    """Why *command* must stay in the native shell, or ``None`` when fastsh can run it."""
    stripped = (command or "").strip()
    if not stripped:
        return "empty command"
    if "\n" in stripped or "\r" in stripped:
        return "multi-line script"
    unquoted = _blank_quotes(stripped)
    if _GROUP_OPEN_RE.search(unquoted) or _GROUP_CLOSE_RE.search(unquoted):
        return "brace group"
    if "<<" in unquoted:
        return "heredoc"
    if "[[" in unquoted or "((" in unquoted:
        return "extended test or arithmetic"
    if _has_background_job(unquoted):
        return "background job"
    match = _STATEFUL_RE.search(unquoted)
    if match:
        return f"state-changing builtin '{match.group(0).strip()}'"
    match = _RESERVED_RE.search(unquoted)
    if match:
        return f"reserved word '{match.group(0).strip()}'"
    return None


def is_single_command(command: str) -> bool:
    """True when *command* has no earlier side effects to replay.

    Used for the one retry that is safe after fastsh has already started
    executing: with a single command, a failure cannot have left anything
    behind for the native shell to repeat.
    """
    unquoted = _blank_quotes((command or "").strip())
    return not re.search(r"[;|]|&&|\|\|", unquoted)
