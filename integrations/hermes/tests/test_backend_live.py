"""Live end-to-end test of the backend against a real fastsh binary and real Hermes.

Needs the Hermes interpreter (it imports tools.environments.local):
run through the Hermes venv python, e.g.

    "C:/Users/<you>/AppData/Local/hermes/.../venv/Scripts/python.exe" tests/test_backend_live.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastsh_terminal.backend import STATS, FastshEnvironment, FastshTerminalProvider  # noqa: E402

failures: list[str] = []


def _norm_path(value: str) -> str:
    """Lowercase, forward slashes, MSYS drive form (/f/x) expanded to (f:/x)."""
    text = value.strip().replace("\\", "/").lower()
    match = re.match(r"^/([a-z])/", text)
    if match:
        text = f"{match.group(1)}:{text[2:]}"
    return text.rstrip("/")


def check(label: str, ok: bool, detail: str = "") -> None:
    print(f"{'PASS' if ok else 'FAIL'}  {label}{'' if ok else '  ' + detail}")
    if not ok:
        failures.append(label)


def main() -> int:
    provider = FastshTerminalProvider()
    check("provider reports available", provider.is_available(), str(provider.probe()))
    check("display name", provider.display_name == "fastsh", provider.display_name)
    check("host-local classification", provider.is_remote is False and provider.is_container is False)
    check("doctor rows", len(provider.doctor_checks()) >= 2)

    env = provider.create_environment(cwd=str(Path.cwd()), timeout=120)
    check("environment is a LocalEnvironment subclass",
          isinstance(env, FastshEnvironment), type(env).__name__)

    before = dict(STATS)

    # 1. a plain command must take the in-process path
    out = env.execute("echo fastsh-path")
    check("plain command output", out["output"].strip() == "fastsh-path", repr(out["output"]))
    check("plain command exit 0", out["returncode"] == 0, str(out["returncode"]))
    check("plain command used fastsh", STATS["fastsh"] == before["fastsh"] + 1,
          f"{before['fastsh']} -> {STATS['fastsh']}")

    # 2. exit codes must survive
    out = env.execute("exit 7")
    check("exit code preserved", out["returncode"] == 7, str(out["returncode"]))

    # 3. a reserved-word script must fall through to the native shell
    before = dict(STATS)
    out = env.execute("if true; then echo branch-ok; fi")
    check("reserved word ran on native shell", "branch-ok" in out["output"], repr(out["output"]))
    check("reserved word counted as bash", STATS["bash"] == before["bash"] + 1,
          f"{before['bash']} -> {STATS['bash']}")

    # 4. exported state must persist through the native-shell snapshot
    env.execute("export FASTSH_BACKEND_TEST=kept")
    out = env.execute("echo $FASTSH_BACKEND_TEST")
    check("export persists across calls", out["output"].strip() == "kept", repr(out["output"]))
    env.execute("unset FASTSH_BACKEND_TEST")

    # 5. unsupported built-in flag: fastsh delegates, its notice is filtered out
    Path("fastsh_flag_probe.txt").write_text("fn main() {}\n", encoding="utf-8")
    try:
        out = env.execute("grep --perl-regexp -c fn fastsh_flag_probe.txt")
        check("delegated flag produced output", out["returncode"] == 0, repr(out["output"]))
        check("fastsh notice filtered", "[fastsh:" not in out["output"], repr(out["output"]))
        check("delegated flag still correct", out["output"].strip().endswith("1"),
              repr(out["output"]))
    finally:
        Path("fastsh_flag_probe.txt").unlink(missing_ok=True)

    # 6. stdin payloads must never take the fast path (fastsh does not forward stdin)
    before = dict(STATS)
    out = env.execute("cat", stdin_data="stdin-payload")
    check("stdin content arrives", "stdin-payload" in out["output"], repr(out["output"]))
    check("stdin counted as bash", STATS["bash"] == before["bash"] + 1)

    # 7. cwd is honoured
    out = env.execute("pwd")
    check("cwd honoured", _norm_path(str(Path.cwd())) == _norm_path(out["output"]),
          repr(out["output"]))

    print()
    print("routing:", STATS)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
