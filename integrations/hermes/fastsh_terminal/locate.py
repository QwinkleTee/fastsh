"""Find the fastsh binary and read its version."""

from __future__ import annotations

import os
import shutil
import subprocess
from functools import lru_cache
from pathlib import Path
from typing import Optional

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0


def _candidates() -> list[str]:
    out: list[str] = []
    explicit = os.environ.get("FASTSH_BINARY", "").strip()
    if explicit:
        out.append(explicit)
    local_appdata = os.environ.get("LOCALAPPDATA", "")
    if local_appdata:
        out.append(str(Path(local_appdata) / "fastsh" / "fastsh.exe"))
    out.append("fastsh")
    return out


@lru_cache(maxsize=1)
def find_fastsh() -> Optional[str]:
    """Absolute path to a working fastsh, or ``None``.

    Cached for the life of the process: a backend that re-resolved the binary
    on every command would spend more time in ``shutil.which`` than fastsh
    saves. ``FASTSH_BINARY`` overrides the search.
    """
    for candidate in _candidates():
        resolved = candidate if os.path.isabs(candidate) else shutil.which(candidate)
        if not resolved or not os.path.isfile(resolved):
            continue
        if fastsh_version(resolved) is None:
            continue
        return str(Path(resolved))
    # fastsh may have been installed after this process started.
    find_fastsh.cache_clear()
    for candidate in _candidates():
        resolved = candidate if os.path.isabs(candidate) else shutil.which(candidate)
        if resolved and os.path.isfile(resolved) and fastsh_version(resolved) is not None:
            return str(Path(resolved))
    return None


@lru_cache(maxsize=8)
def fastsh_version(binary: str) -> Optional[str]:
    """``"1.4.3"``-style version, or ``None`` when *binary* is not a working fastsh."""
    try:
        proc = subprocess.run([binary, "--version"], capture_output=True, text=True,
                              timeout=10, creationflags=_CREATE_NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return None
    blob = f"{proc.stdout or ''} {proc.stderr or ''}".strip()
    if proc.returncode != 0 or "fastsh" not in blob.lower():
        return None
    parts = [tok for tok in blob.split() if tok[:1].isdigit()]
    return parts[0] if parts else "unknown"


def fastsh_ledger(binary: str, timeout: int = 20) -> str:
    """Raw ``fastsh stats`` report (the binary's own measured ledger)."""
    try:
        proc = subprocess.run([binary, "stats"], capture_output=True, text=True,
                              timeout=timeout, creationflags=_CREATE_NO_WINDOW)
    except (OSError, subprocess.SubprocessError) as exc:
        return f"fastsh stats failed: {exc}"
    return (proc.stdout or "") + (proc.stderr or "")
