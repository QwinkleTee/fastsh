"""Unit tests for the eligibility screen (stdlib only, no Hermes import).

Run: python tests/test_classify.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastsh_terminal.classify import ineligible_reason, is_single_command  # noqa: E402

ELIGIBLE = [
    "echo hi",
    "ls -la",
    "git status --short",
    "rg -n 'def main' src",
    "printf '%s\\n' a b | wc -l",
    "echo $(date +%s)",
    "git add -A && git commit -m x",
    "echo a || echo b",
    "cat Cargo.toml > /tmp/out; wc -l /tmp/out",
    "X=1 echo $X",
    "echo ${HOME:-none}",
    "ls *.md | head -3",
    "echo 'if true; then' > /tmp/q.txt",
    "grep -rn \"if \" src | head",
    "echo {a,b}",
    "x={1}; echo $x",
]

INELIGIBLE = {
    "if true; then echo x; fi": "reserved word",
    "for i in 1 2; do echo $i; done": "reserved word",
    "while true; do sleep 1; done": "reserved word",
    "case $x in a) echo a;; esac": "reserved word",
    "f() { echo hi; }": "brace group",
    "cat <<EOF": "heredoc",
    "echo hi &": "background job",
    "echo a\necho b": "multi-line",
    "cd /tmp": "state-changing",
    "export FOO=bar": "state-changing",
    "unset FOO": "state-changing",
    "alias g=git": "state-changing",
    "source ~/.bashrc": "state-changing",
    "": "empty",
}

SINGLE = ["echo hi", "ls -la", "git status"]
COMPOUND = ["a; b", "a && b", "a || b", "a | b"]

failures = []


def check(label, ok, detail=""):
    if not ok:
        failures.append(f"{label} {detail}")


for command in ELIGIBLE:
    reason = ineligible_reason(command)
    check(f"eligible {command!r}", reason is None, f"-> unexpectedly {reason}")

for command, want in INELIGIBLE.items():
    reason = ineligible_reason(command)
    check(f"ineligible {command!r}", reason is not None, "-> unexpectedly eligible")
    if reason:
        check(f"reason for {command!r}", want in reason, f"-> {reason!r} lacks {want!r}")

for command in SINGLE:
    check(f"single {command!r}", is_single_command(command), "-> not single")
for command in COMPOUND:
    check(f"compound {command!r}", not is_single_command(command), "-> wrongly single")

if failures:
    print("FAIL")
    for line in failures:
        print("  -", line)
    sys.exit(1)

print(f"PASS  {len(ELIGIBLE) + len(INELIGIBLE) + len(SINGLE) + len(COMPOUND)} checks")
