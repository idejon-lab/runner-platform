#!/usr/bin/env python3
"""Offline content-addressed host bundle builder; does not fetch or deploy."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile

FILES = ("bin/bootstrap-runner.sh", "src/enrollment.py", "src/bundle.py")
MAX_FILE = 128 * 1024 * 1024


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def reviewed_commit(root):
    def git(*args):
        return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, check=True).stdout.strip()
    commit = git("rev-parse", "HEAD")
    if not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError("committed bundle source required")
    git("ls-files", "--error-unmatch", *FILES)
    if git("status", "--porcelain", "--untracked-files=no"):
        raise ValueError("bundle source must have a clean committed worktree")
    return commit


def check_archive(path):
    """Never extract links, devices, duplicate names, or names outside the bundle."""
    with tarfile.open(path, "r:gz") as archive:
        members = archive.getmembers()
        names = set()
        total = 0
        for member in members:
            parts = member.name.split("/")
            if (not member.isfile() or member.name.startswith("/") or
                    any(part in ("", ".", "..") for part in parts) or
                    member.name in names or member.size > MAX_FILE):
                raise ValueError("unsafe archive member")
            names.add(member.name)
            total += member.size
        if total > 128 * 1024 * 1024:
            raise ValueError("bundle too large")
        if "manifest.json" not in names:
            raise ValueError("manifest missing")
        manifest = json.load(archive.extractfile("manifest.json"))
        expected = set(FILES) | {"bin/helm", "charts/controller.tgz", "charts/runners.tgz"}
        if manifest.get("schema_version") != 1 or set(manifest.get("files", {})) != expected:
            raise ValueError("unexpected manifest contents")
        if not re.fullmatch(r"[a-f0-9]{40}", manifest.get("source_commit", "")):
            raise ValueError("source provenance missing")
        if names != expected | {"manifest.json"}:
            raise ValueError("unexpected files")
        for name, digest in manifest["files"].items():
            if sha256(archive.extractfile(name).read()) != digest:
                raise ValueError("file digest mismatch")
    return manifest


def build(helm, controller, runners, output, lock):
    root = Path(__file__).resolve().parents[1]
    payload = {name: (root / name).read_bytes() for name in FILES}
    payload.update({"bin/helm": Path(helm).read_bytes(),
                    "charts/controller.tgz": Path(controller).read_bytes(),
                    "charts/runners.tgz": Path(runners).read_bytes()})
    reviewed = json.loads(Path(lock).read_text())
    tools = {"bin/helm", "charts/controller.tgz", "charts/runners.tgz"}
    if set(reviewed) != tools:
        raise ValueError("reviewed input lock must specify all three tool digests")
    for name in tools:
        if sha256(payload[name]) != reviewed[name]:
            raise ValueError("tool input does not match reviewed digest")
    elf = payload["bin/helm"]
    if not (len(elf) >= 20 and elf[:6] == b"\x7fELF\x02\x01" and elf[18:20] == b"\x3e\x00"):
        raise ValueError("Linux amd64 Helm executable required")
    if any(len(data) > MAX_FILE for data in payload.values()):
        raise ValueError("input too large")
    manifest = {"schema_version": 1, "source_commit": reviewed_commit(root),
                "files": {name: sha256(data) for name, data in payload.items()}}
    payload["manifest.json"] = (json.dumps(manifest, sort_keys=True) + "\n").encode()
    # Normalized metadata; gzip header time may vary, so always use emitted archive digest.
    with tarfile.open(output, "w:gz", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in sorted(payload.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755 if name.startswith("bin/") else 0o600
            info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
    check_archive(output)
    print(json.dumps({"bundle_sha256": sha256(Path(output).read_bytes()), "bytes": os.path.getsize(output)}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helm", required=True, help="audited Linux amd64 Helm executable")
    parser.add_argument("--controller-chart", required=True)
    parser.add_argument("--runner-chart", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--lock", required=True, help="reviewed JSON input path-to-SHA256 map")
    args = parser.parse_args()
    build(args.helm, args.controller_chart, args.runner_chart, args.output, args.lock)
