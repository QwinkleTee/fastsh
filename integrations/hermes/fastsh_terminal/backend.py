"""The ``fastsh`` terminal backend: a fast path in front of the local shell.

Hermes normally spawns ``bash -c <script>`` for every terminal call. This
backend keeps that machinery — the environment snapshot that makes
``export`` persist, cwd marker tracking, the secret handoff, Windows path
quoting — and inserts fastsh in front of it: a command fastsh can run
in-process never spawns a shell at all, and a command it cannot run falls
straight through to the untouched local path.

Declared as a ``LocalEnvironment`` subclass on purpose. A command that takes
the fast path must behave *identically* to the same command on the local
backend, and the only way to guarantee that is to keep every piece of the
local backend that is not the spawn itself.
"""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import time
from typing import Any, Optional

from agent.terminal_env_provider import TerminalEnvironmentProvider
from tools.environments.local import (LocalEnvironment, _make_run_env,
                                     _resolve_local_initial_cwd)

from .classify import ineligible_reason, is_single_command
from .locate import find_fastsh, fastsh_version

logger = logging.getLogger(__name__)

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0

#: fastsh parses the whole script before executing it, so these markers mean
#: nothing ran and the native shell can replay the command safely.
_PARSE_ERROR_MARKERS = (
    "shell parse error",
    "Unsupported reserved word",
    "uses a subset POSIX parser",
)

#: fastsh's own diagnostics ("[fastsh: grep: unsupported flag ... — falling
#: back to external 'grep']") go to stderr. The external program already ran,
#: so the Notice is noise in a tool result and is dropped from the output.
_NOTICE_RE = re.compile(r"^\[fastsh: [^\n]*\]\r?\n?", re.MULTILINE)

#: Windows caps one argv string at 32767 characters; the local path is the
#: proven route for anything near it.
_MAX_FASTSH_COMMAND = 30000

#: Seconds of grace on top of fastsh's own --timeout-ms before this backend
#: kills the process itself.
_TIMEOUT_GRACE = 15

#: Process-lifetime counters, surfaced by the ``fastsh_stats`` tool.
STATS: dict[str, int] = {"fastsh": 0, "bash": 0, "parse_fallback": 0, "notices": 0,
                         "fastsh_ms": 0, "bash_ms": 0}

#: Why the most recent command took the route it did (surfaced by ``fastsh_stats``).
LAST_DECISION: dict[str, str] = {"route": "", "reason": "", "command": ""}

#: ``export -p`` line the local backend's shell snapshot is made of.
_SNAPSHOT_LINE_RE = re.compile(r"^declare -x ([A-Za-z_][A-Za-z0-9_]*)=(.*)$")

#: Parsed-snapshot cache: {path: (mtime_ns, size, vars)}. The snapshot is rewritten
#: after every native-shell command, so mtime is the only safe key.
_SNAPSHOT_CACHE: dict[str, tuple[int, int, dict[str, str]]] = {}


def _unquote_bash(value: str) -> str:
    """Decode one ``export -p`` value the way bash wrote it."""
    if len(value) >= 3 and value.startswith("$'") and value.endswith("'"):
        body, out, i = value[2:-1], [], 0
        escapes = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"',
                   "a": "\a", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}
        while i < len(body):
            ch = body[i]
            if ch == "\\" and i + 1 < len(body):
                nxt = body[i + 1]
                out.append(escapes.get(nxt, nxt))
                i += 2
                continue
            out.append(ch)
            i += 1
        return "".join(out)
    if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
        body, out, i = value[1:-1], [], 0
        while i < len(body):
            ch = body[i]
            if ch == "\\" and i + 1 < len(body):
                nxt = body[i + 1]
                out.append(nxt if nxt in '"\\$`' else "\\" + nxt)
                i += 2
                continue
            out.append(ch)
            i += 1
        return "".join(out)
    if len(value) >= 2 and value.startswith("'") and value.endswith("'"):
        return value[1:-1].replace("'\\''", "'")
    return value


def _read_snapshot(path: str) -> dict[str, str]:
    """``declare -x`` lines of a Hermes shell snapshot, decoded to a dict."""
    try:
        stat = os.stat(path)
    except OSError:
        return {}
    cached = _SNAPSHOT_CACHE.get(path)
    if cached and cached[0] == stat.st_mtime_ns and cached[1] == stat.st_size:
        return cached[2]
    values: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                match = _SNAPSHOT_LINE_RE.match(line.rstrip("\r\n"))
                if match:
                    values[match.group(1)] = _unquote_bash(match.group(2))
    except OSError:
        return {}
    _SNAPSHOT_CACHE[path] = (stat.st_mtime_ns, stat.st_size, values)
    return values


#: Snapshot variables that describe the *shell*, not the user's intent. The snapshot
#: writes them POSIX-style (``/c/Users/...``, ``/usr/bin``) because bash is the reader;
#: handing those to a native process would break executable lookup. The local
#: backend already computed the native equivalents for native children.
_SHELL_PATH_VARS = frozenset({"PATH", "HOME", "TMPDIR", "TMP", "TEMP", "SHELL", "PWD",
                              "OLDPWD", "SHLVL", "ORIGINAL_PATH", "_", "MSYSTEM",
                              "BASH", "BASH_VERSION", "TERM"})

def _normalise_path_entry(entry: str) -> str:
    value = entry.strip().strip('"').replace("\\", "/").rstrip("/").lower()
    if re.match(r"^/[a-z]/", value):          # /c/Users/... -> c:/users/...
        value = f"{value[1]}:{value[2:]}"
    return value


def _native_path(snapshot_path: str, base_path: str) -> str:
    """The shell's PATH as a native Windows PATH.

    The snapshot spells PATH the way bash wants it (``/c/Users/...``, ``/usr/bin``).
    A native process cannot resolve either spelling, so each POSIX drive entry is
    converted (``/c/x`` -> ``C:\\x``) and kept in the shell's own order — a
    user-prepended directory still wins — while the base PATH fills in the rest,
    which is where the native twin of ``/usr/bin`` and friends already lives.
    Entries with no native equivalent are dropped for the same reason bash would
    find nothing behind them.
    """
    ordered: list[str] = []
    seen: set[str] = set()

    def add(entry: str) -> None:
        entry = entry.strip()
        key = _normalise_path_entry(entry)
        if entry and key not in seen:
            seen.add(key)
            ordered.append(entry)

    for raw in (snapshot_path or "").split(":"):
        entry = raw.strip().strip('"')
        if not entry:
            continue
        drive = re.match(r"^/([a-zA-Z])(/.*)?$", entry)
        if drive:
            add(f"{drive.group(1).upper()}:{(drive.group(2) or '/')}".replace("/", "\\"))
        elif re.match(r"^[a-zA-Z]:", entry) or entry.startswith("\\\\"):
            add(entry.replace("/", "\\"))
        # Anything else is a POSIX-internal path (/usr/bin, /opt/bin, /bin): bash-only,
        # and its native twin already comes from the base PATH below.

    for raw in (base_path or "").split(os.pathsep):
        add(raw)
    return os.pathsep.join(ordered)


def _max_bytes() -> Optional[int]:
    try:
        from tools.tool_output_limits import get_max_bytes
        return int(get_max_bytes())
    except Exception:
        return None


def _trace(message: str, *args: Any) -> None:
    """Line-append trace to ``$FASTSH_TERMINAL_TRACE`` when set.

    Hermes' logging config does not surface plugin logger output at INFO, so
    routing decisions are only observable through this switch (or ``fastsh_stats``).
    """
    path = os.environ.get("FASTSH_TERMINAL_TRACE")
    if not path:
        return
    try:
        with open(os.path.expanduser(path), "a", encoding="utf-8") as handle:
            stamp = time.strftime("%H:%M:%S")
            handle.write(f"{stamp} {message % args if args else message}\n")
    except OSError:
        pass


def _record(route: str, reason: str, command: str) -> None:
    LAST_DECISION.update({"route": route, "reason": reason or "", "command": (command or "")[:200]})
    _trace("%s (%s): %s", route, reason, (command or "")[:100])
    # A rolling routing log is the only observability this backend has inside the
    # gateway: plugin logger output is not surfaced at INFO, and a per-process
    # counter is invisible from outside. Last 200 decisions, cheapest-possible append.
    try:
        from hermes_constants import get_hermes_home
        path = get_hermes_home() / "cache" / "scratch" / "fastsh-routing.log"
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and path.stat().st_size > 64_000:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()[-100:]
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {route:6s} "
                         f"{reason[:60]:60s} {command[:120]}\n")
    except Exception:
        pass


def _skip_reason(binary, mode, stdin_data, yield_handler, command) -> str:
    if not binary:
        return "no fastsh binary"
    if mode == "off":
        return "mode=off"
    if stdin_data is not None:
        return "call carries stdin"
    if yield_handler is not None:
        return "call carries a streaming yield_handler"
    if len(command or "") > _MAX_FASTSH_COMMAND:
        return "command too long for one argv"
    return "unknown"


def _cap(text: str) -> str:
    limit = _max_bytes()
    if not limit or len(text) <= limit:
        return text
    head = limit // 2
    tail = limit - head
    omitted = len(text) - limit
    return f"{text[:head]}\n[… {omitted} bytes truncated by fastsh backend …]\n{text[-tail:]}"


class FastshEnvironment(LocalEnvironment):
    """LocalEnvironment whose commands run through fastsh when fastsh can run them."""

    def __init__(self, cwd: str = "", timeout: int = 60, env: Optional[dict] = None,
                 persistent: bool = True, binary: Optional[str] = None, mode: str = "auto"):
        super().__init__(cwd=cwd, timeout=timeout, env=env, persistent=persistent)
        self._fastsh_path = binary or find_fastsh()
        self._fastsh_mode = mode
        self._dead_cwd_warned = False

    # --- provenance, for tests and the stats tool -------------------
    @property
    def fastsh_routing(self) -> dict[str, Any]:
        return {"binary": self._fastsh_path, "mode": self._fastsh_mode, "stats": dict(STATS)}

    def execute(self, command: str, cwd: str = "", *, timeout: Optional[int] = None,
                stdin_data: Optional[str] = None, rewrite_compound_background: bool = True,
                bounded_capture: bool = False, yield_handler=None,
                allow_cwd_fallback: bool = False) -> dict:  # type: ignore[override]
        """Run *command* through fastsh when possible, else through the local backend.

        fastsh never receives a call that needs anything the local path owns:
        stdin (fastsh does not forward it), a streaming consumer
        (``yield_handler``), or a command whose effect must persist.
        """
        started = time.monotonic()
        if self._fastsh_path and self._fastsh_mode != "off" and stdin_data is None \
                and yield_handler is None and len(command or "") <= _MAX_FASTSH_COMMAND:
            reason = None if self._fastsh_mode == "force" else ineligible_reason(command)
            if reason is None:
                result = self._execute_fastsh(command, cwd or self.cwd,
                                              int(timeout or self.timeout), bounded_capture)
                if result is not None:
                    _record("fastsh", "in-process", command)
                    return result
                _record("native", "fastsh declined (dead cwd or spawn failure)", command)
            else:
                _record("native", reason, command)
        else:
            _record("native", _skip_reason(self._fastsh_path, self._fastsh_mode, stdin_data,
                                           yield_handler, command), command)
        outcome = super().execute(
            command, cwd, timeout=timeout, stdin_data=stdin_data,
            rewrite_compound_background=rewrite_compound_background,
            bounded_capture=bounded_capture, yield_handler=yield_handler,
            allow_cwd_fallback=allow_cwd_fallback)
        STATS["bash"] += 1
        STATS["bash_ms"] += int((time.monotonic() - started) * 1000)
        return outcome

    # --- fast path --------------------------------------------------
    def _resolved_cwd(self, cwd: str) -> Optional[str]:
        """Absolute existing host directory for fastsh's ``--cwd``.

        Uses the local environment's own resolver so ``~``, a relative session cwd
        and a marker-reported MSYS path (``/c/Users/...``) all become the native
        path a Windows process can actually start in. ``None`` means the local
        backend should decide — a dead cwd has a fallback rule this must not bypass.
        """
        candidate = (cwd or "").strip() or (self.cwd or "").strip()
        if not candidate:
            return None
        try:
            resolved = _resolve_local_initial_cwd(candidate)
        except (OSError, ValueError):
            return None
        return resolved if os.path.isdir(resolved) else None

    def _snapshot_env(self) -> dict[str, str]:
        """Variables the native shell would have sourced before running the command.

        The local backend persists ``export`` by writing ``declare -x`` lines to a
        snapshot file and re-sourcing it on the next call. fastsh cannot source a
        file (``.``/``source`` are not built-ins), so the same variables are read
        out of that snapshot and handed over as process environment — one snapshot
        is sourced, exactly like the shell: this session's own, else the first
        existing ancestor's.
        """
        for raw in self._shell_state_paths():
            path = os.path.expanduser(str(raw)).replace("\\", "/")
            if os.path.isfile(path):
                return _read_snapshot(path)
        return {}

    def _execute_fastsh(self, command: str, cwd: str, timeout: int,
                        bounded_capture: bool) -> Optional[dict]:
        work_dir = self._resolved_cwd(cwd)
        if work_dir is None:
            return None
        if timeout <= 0:
            return None
        env = _make_run_env(self.env)
        snapshot = self._snapshot_env()
        if snapshot.get("PATH"):
            env["PATH"] = _native_path(snapshot["PATH"], env.get("PATH", ""))
        env.update({name: value for name, value in snapshot.items()
                    if name not in _SHELL_PATH_VARS})
        env["FASTSH_QUIET"] = "1"
        args = [self._fastsh_path, "run", "-q", "--cwd", work_dir,
                "--timeout-ms", str(max(1000, timeout * 1000)), "--", command]
        started = time.monotonic()
        try:
            proc = subprocess.Popen(
                args, cwd=work_dir, env=env, text=True, encoding="utf-8", errors="replace",
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                creationflags=_CREATE_NO_WINDOW)
        except OSError:
            logger.debug("fastsh could not be spawned; using the local backend", exc_info=True)
            return None
        try:
            output, _ = proc.communicate(timeout=timeout + _TIMEOUT_GRACE)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.communicate(timeout=10)
            except Exception:
                pass
            # The command may have partially run: never replay it in bash.
            STATS["fastsh"] += 1
            return {"output": f"[fastsh: command timed out after {timeout}s]",
                    "returncode": 124}
        text = _NOTICE_RE.sub("", output or "")
        if text != (output or ""):
            STATS["notices"] += 1
        if proc.returncode == 1 and any(m in text for m in _PARSE_ERROR_MARKERS):
            STATS["parse_fallback"] += 1
            logger.debug("fastsh could not parse '%s'; native shell will run it", command[:120])
            return None
        STATS["fastsh"] += 1
        STATS["fastsh_ms"] += int((time.monotonic() - started) * 1000)
        return {"output": _cap(text) if bounded_capture else text,
                "returncode": proc.returncode}

    # --- background process support --------------------------------
    def _run_bash(self, cmd_string: str, *, login: bool = False, timeout: int = 120,
                  stdin_data: Optional[str] = None):
        """Every non-foreground path (background jobs, REPLs, streams) stays native."""
        return super()._run_bash(cmd_string, login=login, timeout=timeout,
                                 stdin_data=stdin_data)


class FastshTerminalProvider(TerminalEnvironmentProvider):
    """``terminal.backend: fastsh``."""

    name = "fastsh"

    #: Commands run on this machine, in this user's own filesystem.
    is_remote = False
    is_container = False

    def __init__(self, binary: Optional[str] = None, mode: Optional[str] = None,
                 persistent: bool = True):
        self._binary = binary or os.environ.get("FASTSH_BINARY") or find_fastsh()
        self._mode = (mode or os.environ.get("FASTSH_TERMINAL_MODE") or "auto").strip().lower()
        if self._mode not in ("auto", "force", "off"):
            self._mode = "auto"
        self._persistent = bool(persistent)

    @property
    def display_name(self) -> str:
        return "fastsh"

    @property
    def default_cwd(self) -> Optional[str]:
        """Where a session starts when ``terminal.cwd`` is unset.

        ``"~"`` is the only host value the terminal tool accepts from a plugin
        backend (anything else must be a POSIX absolute path, and a ``C:\\``
        path is rejected into the container default ``/root``, which does not
        exist here and silently demotes every session to a cwd fallback). The
        local environment expands it to the real home.
        """
        return "~"

    @property
    def env_description(self) -> str:
        return "the local host through fastsh's in-process shell"

    @property
    def binary(self) -> Optional[str]:
        return self._binary

    @property
    def mode(self) -> str:
        return self._mode

    def is_available(self) -> bool:
        if not self._binary or not os.path.isfile(self._binary):
            self._binary = find_fastsh()
        return bool(self._binary)

    def check_requirements(self, config: dict[str, Any]) -> bool:
        if self.is_available():
            return True
        logger.error("terminal.backend is 'fastsh' but no fastsh binary was found. "
                     "Install fastsh (https://github.com/QwinkleTee/fastsh) or set "
                     "FASTSH_BINARY / plugins.entries.fastsh-terminal.settings.binary_path.")
        return False

    def probe(self) -> tuple[str, str]:
        if not self.is_available():
            return ("unavailable", "fastsh binary not found")
        version = fastsh_version(self._binary) or "unknown"
        return ("ready", f"fastsh {version} (mode={self._mode})")

    def setup_instructions(self) -> list[str]:
        return [
            "Install fastsh: https://github.com/QwinkleTee/fastsh/releases (Windows x86_64).",
            "Point Hermes at it with FASTSH_BINARY or plugins.entries.fastsh-terminal.settings.binary_path.",
            "terminal.backend: fastsh is already saved; commands fall back to the native shell",
            "for anything fastsh cannot run (reserved words, heredocs, stdin, background jobs).",
        ]

    def doctor_checks(self) -> list[tuple[bool, str, str]]:
        ok = self.is_available()
        version = fastsh_version(self._binary) if ok else None
        return [
            (ok, "fastsh backend", f"{self._binary} ({version})" if ok else "(binary not found)"),
            (True, "fastsh routing mode", self._mode),
        ]

    def create_environment(self, *, cwd: str, timeout: int, task_id: str = "default",
                          image: Optional[str] = None,
                          container_config: Optional[dict[str, Any]] = None, **kwargs: Any):
        self._record_status(cwd=cwd, timeout=timeout, task_id=task_id)
        return FastshEnvironment(cwd=cwd, timeout=timeout, env=None,
                                 persistent=self._persistent, binary=self._binary,
                                 mode=self._mode)

    def _record_status(self, **payload: Any) -> None:
        """Write the backend's own view of this session to a status file.

        Plugin logger output is not surfaced at INFO, so a support report needs a
        file the user can read: which binary, which mode, and the cwd handed over.
        """
        try:
            from hermes_constants import get_hermes_home
            path = get_hermes_home() / "cache" / "scratch" / "fastsh-backend-status.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            record = {"binary": self._binary, "mode": self._mode,
                      "default_cwd": self.default_cwd, "persistent": self._persistent,
                      "version": fastsh_version(self._binary) if self._binary else None,
                      "stats": dict(STATS), **payload}
            path.write_text(json.dumps(record, indent=2), encoding="utf-8")
        except Exception:
            pass
