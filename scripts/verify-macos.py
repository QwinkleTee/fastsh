"""Smoke-test a local macOS release over stdio without changing agent configs."""

import json
import os
import argparse
from pathlib import Path
import re
import select
import subprocess
import tempfile


def verify(binary, root, arch):
    env = dict(os.environ, FASTSH_NO_METRICS="1")
    process = subprocess.Popen(
        (["/usr/bin/arch", "-" + arch] if arch else []) +
        [binary, "mcp", "--root", str(root)], cwd=root, env=env,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )
    seq = 0

    def request(method, params, notify=False):
        nonlocal seq
        message = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notify:
            seq += 1
            message["id"] = seq
        process.stdin.write(json.dumps(message) + "\n")
        process.stdin.flush()
        if notify:
            return
        if not select.select([process.stdout], [], [], 20)[0]:
            raise TimeoutError(method)
        reply = json.loads(process.stdout.readline())
        assert reply.get("id") == seq and "result" in reply, reply
        return reply["result"]

    def call(name, expect_error=False, **args):
        result = request("tools/call", {"name": name, "arguments": args})
        assert result.get("isError", False) == expect_error, result
        return "\n".join(item["text"] for item in result["content"])

    try:
        request("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                "clientInfo": {"name": "release-check", "version": "1"}})
        request("notifications/initialized", {}, notify=True)
        tools = request("tools/list", {})["tools"]
        assert {t["name"] for t in tools} == {"run", "run_batch", "session"}
        for tool in tools:
            assert tool["_meta"]["anthropic/alwaysLoad"] is True
            assert not re.search(r'"(?:anyOf|oneOf)"', json.dumps(tool["inputSchema"]))
        assert "ba7816bf8f01cfea414140de5dae2223" in call("run", cmd="printf abc | sha256sum")
        assert "2" in call("run", cmd="printf 'one\\ntwo\\n' > sample && /usr/bin/wc -l < sample")
        assert "blocked" in call("run", cmd="cat ../outside", expect_error=True)
        nested = root / "Skripte für zwei Macs "
        nested.mkdir()
        nested.with_name(nested.name.rstrip()).mkdir()
        special = nested / r"NUL:Grüße\v1."
        special.write_text("before\n")
        special.chmod(0o640)
        cmd = f"sed -i 's/before/after/' '{special.name}' && cat '{special.name}'"
        assert "after" in call("run", cmd=cmd, cwd=str(nested))
        assert special.stat().st_mode & 0o777 == 0o640
        assert special.name in call("run", cmd="fd -H", cwd=str(nested))
        (nested / "link").symlink_to(root.parent / "outside")
        assert "blocked" in call("run", cmd="cat link", cwd=str(nested), expect_error=True)
        assert "separate" in call("run", cmd="printf separate > NUL && cat NUL", cwd=str(nested))
        assert (nested / "NUL").read_bytes() == b"separate"
        batch = call("run_batch", jobs=[{"id": "a", "cmd": "echo first"},
                                       {"id": "b", "after": ["a"], "cmd": "echo second"}])
        assert "first" in batch and "second" in batch, batch
        started = call("session", action="start", cmd="/bin/cat")
        session_id = re.search(r"session (\S+) started", started)[1]
        assert "ready" in call("session", action="write", id=session_id, input="ready\n", wait_for="ready")
        call("session", action="read", id=session_id, wait_ms=10)
        call("session", action="kill", id=session_id)
        process.stdin.close()
        assert process.wait(timeout=10) == 0
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--arch", choices=["arm64", "x86_64"])
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        root = Path(work) / "Projekt ä"
        root.mkdir()
        (root.parent / "outside").write_text("outside")
        verify(args.binary.resolve(), root, args.arch)
    print("macOS MCP smoke tests passed")
