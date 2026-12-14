"""Package one native GitHub Actions build, without signing or publishing."""
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tarfile


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def package(target):
    binary = Path("target/release/fastsh")
    host = next(line[6:] for line in subprocess.check_output(
        ["rustc", "-vV"], text=True).splitlines() if line.startswith("host: "))
    cpu = {"arm64": "aarch64", "aarch64": "aarch64", "x86_64": "x86_64"}[platform.machine()]
    system = {"Darwin": "macos", "Linux": "linux"}[platform.system()]
    expected = cpu + {"macos": "-apple-darwin", "linux": "-unknown-linux-gnu"}[system]
    if target != host or host != expected:
        raise RuntimeError(f"native target mismatch: {target} vs {host} vs {expected}")

    with binary.open("rb") as f:
        header = f.read(32)
    if system == "macos":
        magic, offset, size = b"\xcf\xfa\xed\xfe", 4, 4
        arch_id = {"x86_64": 0x01000007, "aarch64": 0x0100000C}[cpu]
        deps = ["otool", "-L"]
    else:
        magic, offset, size = b"\x7fELF\x02\x01", 18, 2
        arch_id = {"x86_64": 62, "aarch64": 183}[cpu]
        deps = ["ldd"]
    if not header.startswith(magic) or int.from_bytes(header[offset:offset+size], "little") != arch_id:
        raise RuntimeError("wrong executable format or CPU type")
    subprocess.run([*deps, binary], check=True)

    build = Path("dist")
    build.mkdir(exist_ok=True)
    label = "arm64" if cpu == "aarch64" else cpu
    filename = f"fastsh-{system}-{label}"
    meta = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--filter-platform", target, "--format-version", "1", "--locked"]))
    packages = sorted(meta["packages"], key=lambda p: (p["name"], p["version"]))
    project = next(p for p in packages if p["id"] == meta["resolve"]["root"])
    licenses = [
        f"{p['name']} {p['version']} | {p['license'] or p['license_file'] or 'unspecified'}"
        f" | {p['repository'] or ''}" for p in packages if p["id"] != project["id"]
    ]
    notice = build / "THIRD_PARTY_LICENSES.txt"
    notice.write_text("\n".join(licenses) + "\n", encoding="utf-8")
    buildinfo = build / "BUILD.json"
    buildinfo.write_text(json.dumps({
        "version": project["version"], "commit": os.environ["GITHUB_SHA"], "target": target,
        "sha256": sha256(binary), "run": os.environ["GITHUB_RUN_ID"],
    }, indent=2) + "\n", encoding="utf-8")

    archive = build / (filename + ".tar.gz")
    # GitHub's outer zip discards executable permissions. Preserve mode in tar.
    with tarfile.open(archive, "w:gz") as tar:
        for path in (binary, Path("LICENSE"), Path("docs/UNIX.md"), notice, buildinfo):
            record = tar.gettarinfo(str(path), arcname=path.name)
            record.mode = 0o755 if path == binary else 0o644
            record.uid = record.gid = 0
            record.uname = record.gname = ""
            with path.open("rb") as f:
                tar.addfile(record, f)
    checksums = build / "SHA256SUMS.txt"
    checksums.write_text(f"{sha256(archive)}  {archive.name}\n", encoding="ascii")
    print(buildinfo.read_text(), checksums.read_text(), sep="")


if __name__ == "__main__":
    package(sys.argv[1])
