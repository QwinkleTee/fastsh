"""Live CLI and stdio protocol checks for the packaged Unix executable.

Runs on native GitHub-hosted runners. All write targets, including client
profiles, are disposable. Test scenarios adapted from QwinkleTee/fastsh#115
(GodModeAI2025, aa07386, MIT); see docs/UNIX.md.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import select
import subprocess
import sys
import tempfile
import time


def require(ok, message):
    if not ok:
        raise AssertionError(message)


class Mcp:
    def __init__(self, executable, root, env):
        self.p = subprocess.Popen(
            [executable, "mcp", "--root", root], cwd=root, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0,
        )
        self.serial = 0
        self.cancelled = set()

    def send(self, method, params, notify=False):
        frame = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notify:
            self.serial += 1
            frame["id"] = self.serial
        self.p.stdin.write((json.dumps(frame) + "\n").encode())
        return self.serial

    def request(self, method, **params):
        index = self.send(method, params)
        deadline = time.monotonic() + 20
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.p.stdout], [], [], remaining)[0]:
                raise TimeoutError(f"no reply to {method} ({index})")
            line = self.p.stdout.readline()
            require(line, f"server closed during {method} ({index})")
            frame = json.loads(line)
            if "id" not in frame or frame["id"] in self.cancelled:
                continue
            require(frame["id"] == index and "result" in frame, frame)
            return frame["result"]

    def call(self, name, *, error=False, **args):
        result = self.request("tools/call", name=name, arguments=args)
        require(result.get("isError", False) == error, (name, args, result))
        return "\n".join(c["text"] for c in result["content"])

    def run(self, cmd, **args):
        return self.call("run", cmd=cmd, **args)

    def initialize(self):
        self.request("initialize", capabilities={}, protocolVersion="2024-11-05",
                     clientInfo={"name": "native-package-ci", "version": "1"})
        self.send("notifications/initialized", {}, notify=True)
        tools = self.request("tools/list")["tools"]
        require(sorted(t["name"] for t in tools) == ["run", "run_batch", "session"], tools)
        for tool in tools:
            require(tool["_meta"]["anthropic/alwaysLoad"] is True, tool)
            require(not re.search(r'"(anyOf|oneOf)"\s*:', json.dumps(tool["inputSchema"])), tool)

    def close(self):
        try:
            self.p.stdin.close()
            require(self.p.wait(timeout=10) == 0, "server did not exit cleanly")
        finally:
            if self.p.poll() is None:
                self.p.kill()
                self.p.wait()


def verify_files(mcp, root):
    require(hashlib.sha256(b"abc").hexdigest() in mcp.run("printf abc | sha256sum"), "hash")
    require("2" in mcp.run("printf 'one\\ntwo\\n' > in && /usr/bin/wc -l < in"), "external stdin")
    outside = root.parent / "outside"
    outside.write_text("untouched")
    (root / "escaped").symlink_to(outside)
    for cmd in ("cat ../outside", "cat escaped", "echo changed > ../outside"):
        require("blocked" in mcp.run(cmd, error=True).lower(), cmd)
    require(outside.read_text() == "untouched", "root fence")
    special = root / "München 資料 "
    special.mkdir()
    special.with_name(special.name.rstrip()).mkdir()
    target = special / r"NUL:test\v1."
    target.write_text("before\n")
    target.chmod(0o640)
    edit = f"sed -i 's/before/after/' '{target.name}' && cat '{target.name}'"
    require("after" in mcp.run(edit, cwd=str(special)), "non-Windows filename or cwd")
    require(target.stat().st_mode & 0o777 == 0o640, "sed -i stripped mode")
    require(target.name in mcp.run("fd -H", cwd=str(special)), "literal backslash")
    require("separate" in mcp.run("printf separate > NUL && cat NUL"), "NUL file")
    require((root / "NUL").read_bytes() == b"separate", "NUL device confusion")
    (root / "legacy").write_bytes("確定申告\n".encode("cp932"))
    require("確定申告" in mcp.run("rg -E cp932 確定申告 legacy"), "cp932")
    (root / "utf16").write_bytes("您好\n".encode("utf-16"))
    require("您好" in mcp.run("rg 您好 utf16"), "UTF-16 BOM")
    (root / "nobom").write_bytes("wideword\n".encode("utf-16-le"))
    require("wideword" in mcp.run("FASTSH_FALLBACK_ENCODING=utf-16le rg wideword nobom"),
            "UTF-16 fallback without BOM")
    print("OK: root fence, POSIX paths, UTF-8/16 and cp932, modes, native child and hashes")


def verify_search(mcp, root):
    a, b = root / "a", root / "ab"
    a.mkdir()
    b.mkdir()
    first, second = a / "first", b / "second"
    first.write_bytes(b"MATCH\n")
    second.write_bytes(b"MATCH\n")

    def count(n, roots="a ab"):
        output = mcp.run("rg --counts -F -e MATCH " + roots)
        require(f"MATCH\t{n}" in output.splitlines(), (n, output))

    count(2, "a a ab")
    count(2)
    count(2)
    before = first.stat()
    first.write_bytes(b"OTHER\n")
    os.utime(first, ns=(before.st_atime_ns, before.st_mtime_ns))
    count(1)
    mcp.run("sed -i 's/OTHER/MATCH/' a/first")
    count(2)
    first.write_bytes(b"\0ATCH\n")
    count(1)
    require("binary file matches" in mcp.run("rg ATCH a/first"), "explicit binary skipped")
    require("ATCH" in mcp.run("rg -a ATCH a/first"), "text override ignored")
    first.write_bytes(b"MATCH\n")
    count(2)
    added = a / "third"
    added.write_bytes(b"MATCH\n")
    count(3)
    added.unlink()
    count(2)
    (a / "large").write_bytes(b"x" * (512 * 1024) + b"\nMATCH\n")
    count(3)
    print("OK: disjoint roots, duplicate roots, warm reads, edits, binary transition, create/delete")


def wait_gone(pid):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.04)
    raise AssertionError(f"managed child {pid} still alive")


def verify_processes(mcp, root):
    batch = mcp.call("run_batch", jobs=[
        {"id": "a", "cmd": "printf payload"},
        {"id": "b", "after": ["a"], "cmd": 'echo "got:$OUT_a"'},
    ])
    require("got:payload" in batch, batch)
    session = mcp.call("session", action="start", cmd="/bin/cat")
    match = re.search(r"session (\S+) started \(pid (\d+)\)", session)
    require(match, session)
    id_, pid = match.groups()
    require(id_ in mcp.call("session", action="list"), "session missing")
    output = mcp.call("session", action="write", id=id_, input="ready\n", wait_for="ready")
    require("ready" in output, output)
    mcp.call("session", action="read", id=id_, wait_ms=10)
    mcp.call("session", action="kill", id=id_)
    wait_gone(int(pid))
    require(id_ not in mcp.call("session", action="list"), "session retained")
    started = time.monotonic()
    timeout = mcp.run("/bin/sleep 15", timeout_ms=100, error=True)
    require("timed out" in timeout and time.monotonic() - started < 5, timeout)
    # Wait for a real foreground child before cancellation. A client may not
    # receive a response to the cancelled request, so probe the next request.
    command = "/bin/sh -c 'echo $$ > live.pid; exec /bin/sleep 30'"
    index = mcp.send("tools/call", {"name": "run", "arguments": {"cmd": command}})
    live = root / "live.pid"
    deadline = time.monotonic() + 8
    while not (live.exists() and live.read_text().strip()):
        require(time.monotonic() < deadline, "child failed to start")
        time.sleep(0.02)
    pid = int(live.read_text())
    require(pid > 1, "invalid child PID")
    mcp.cancelled.add(index)
    mcp.send("notifications/cancelled", {"requestId": index, "reason": "native test"}, notify=True)
    wait_gone(pid)
    require("retry-ok" in mcp.run("echo retry-ok"), "unresponsive after cancel")
    print("OK: run_batch DAG, session I/O/list/kill, timeout, MCP cancellation, child reap and retry")


def verify(binary, base):
    home, root = base / "test home", base / "project ä"
    for p in (home, root, base / "tmp"):
        p.mkdir()
    env = {"HOME": str(home), "TMPDIR": str(base / "tmp"), "PATH": "/usr/bin:/bin",
           "FASTSH_NO_METRICS": "1", "LANG": "en_US.UTF-8"}

    def cli(*args, stdin=None, expected=0):
        proc = subprocess.run([binary, *args], cwd=root, env=env, input=stdin, timeout=30,
                              capture_output=True, encoding="utf-8")
        require(proc.returncode == expected, (args, proc.stdout, proc.stderr))
        return proc.stdout if not expected else proc.stderr

    info = json.loads(binary.with_name("BUILD.json").read_text(encoding="utf-8"))
    version = cli("--version").strip()
    require(version == "fastsh " + info["version"], ("version mismatch", version, info))
    if os.environ.get("GITHUB_REF") == "refs/heads/release/fastsh-1.5.0":
        require(version == "fastsh 1.5.0", "wrong version for v1.5.0")
    require(info["sha256"] == hashlib.sha256(binary.read_bytes()).hexdigest(), "binary digest")
    print(version)
    cmd = 'word=lower; WORD=upper; printf "%s %s" "$word" "$WORD" | /usr/bin/tr a-z A-Z; cat /dev/null'
    require(cli("run", "-q", "--cwd", str(root), cmd) == "LOWER UPPER", "CLI pipeline")
    batch = cli("batch", "--stdin", stdin=json.dumps(["printf left", {"cmd": "printf right"}]))
    require("left" in batch and "right" in batch, batch)
    doctor = cli("doctor")
    os_name = "macOS" if sys.platform == "darwin" else "Linux"
    require(f"OS / CPU: {os_name}" in doctor and re.search(r"self-test:\s+PASS", doctor), doctor)
    require("unavailable" in cli("update", "--check", expected=1), "unexpected update channel")
    print("OK: CLI run/batch, case-sensitive environment, doctor, Unix updater disabled")

    cursor, claude = home / ".cursor", home / ".claude"
    cursor.mkdir()
    claude.mkdir()
    profile = home / ".claude.json"
    settings = claude / "settings.json"
    profile.write_text("{}")
    settings.write_text("{}")
    target = home / ".local/bin/fastsh"
    cli("install", "--dry-run")
    require(not target.exists(), "dry-run copied an executable")
    require("--only" in cli("install", "--with-rules", expected=1), "ambiguous rule install")
    target.parent.mkdir(parents=True)
    target.symlink_to(profile)
    require("symlink" in cli("install", expected=1), "symlink target overwritten")
    require(target.is_symlink() and profile.read_text() == "{}", "symlink destination changed")
    target.unlink()
    cli("install")
    require(target.read_bytes() == binary.read_bytes() and os.access(target, os.X_OK), "install")
    require(profile.read_text() == "{}" and not list(cursor.iterdir()), "implicit registration")
    cli("install", "--only", "cursor", "--root", str(root))
    conf = json.loads((cursor / "mcp.json").read_text())["mcpServers"]["fastsh"]
    require(conf["command"] == str(target) and conf["args"] == ["mcp", "--root", str(root)], conf)
    require(profile.read_text() == "{}", "affected unselected agent")
    cli("install", "--only", "claude-code", "--with-rules")
    require("fastsh" in json.loads(profile.read_text())["mcpServers"], "explicit MCP config")
    require(settings.read_text() == "{}", "unexpected enforcement hook")
    print("OK: disposable profile, binary-only install, selective MCP registration, no hooks")

    mcp = Mcp(target, root, env)
    try:
        mcp.initialize()
        verify_files(mcp, root)
        verify_search(mcp, root)
        verify_processes(mcp, root)
    finally:
        mcp.close()
    cli("uninstall")
    require("fastsh" not in profile.read_text() and settings.read_text() == "{}", "cleanup")
    # Validate actual per-platform state locations without touching the runner's home.
    env.pop("FASTSH_NO_METRICS")
    env["XDG_STATE_HOME"] = str(home / "state")
    directory = home / ("Library/Application Support" if sys.platform == "darwin" else "state")
    ledger = directory / "fastsh" / "metrics.jsonl"
    require(not ledger.exists(), "metrics opt-out ignored")
    cli("run", "-q", "echo metrics-fixture")
    require(ledger.stat().st_mode & 0o777 == 0o600, "unexpected metrics file mode")
    require(ledger.read_text().strip(), "empty usage ledger")
    json.loads(cli("stats", "--json"))
    print("Native Unix smoke tests passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="fastsh-native-") as tmp:
        verify(Path(sys.argv[1]).resolve(strict=True), Path(tmp).resolve())
