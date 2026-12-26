#!/usr/bin/env python3
"""Check that nothing which must stay private is in the repository tree.

    python scripts/check_repo.py            # the files git tracks or would add
    python scripts/check_repo.py --history  # also every file in every commit

It looks for the accidents that matter for this project: disk images, footage, case databases,
key stores, telemetry exports, access tokens, private keys, VIN-shaped strings, positions and
paths into somebody's home directory. It is a net for mistakes, not a proof of absence: read your
diff as well. Matched values are never printed in full, so the output is safe in a CI log.

Exit status 0 when nothing was found, 1 otherwise.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# invented identifiers the test fixtures are allowed to contain
ALLOWED_VINS = {"5YJSYNTHET1C00001"}
MAX_BYTES = 512 * 1024

FORBIDDEN_NAMES = [
    (r"\.(dd|raw|img|e01|ex01|aff4?|001|vhdx?|vmdk|iso)$", "disk image"),
    (r"\.(mp4|mov|m4v|avi|mkv|h264|h265|avcc|hevc)$", "video"),
    (r"(^|/)case\.sqlite", "case database"),
    (r"\.(sqlite3?|db)(-wal|-shm|-journal)?$", "database"),
    (r"(^|/)keystore\.json$|\.keys\.json$", "decryption keys"),
    (r"\.truth\.json$|\.tdrt\.json$", "image sidecar"),
    (r"\.(gpx|kml)$", "position track"),
    (r"(^|/)\.env(\..+)?$|\.(token|jwt|pem|p12|pfx|key)$", "credential file"),
    (r"\.log$", "log file"),
    (r"(^|/)(TeslaCam|EncryptedClips|SavedClips|SentryClips|RecentClips)/", "dashcam folder"),
    (r"(^|/)(\.venv|venv|__pycache__|\.pytest_cache|build|dist)/|\.egg-info/|\.py[cod]$", "build or environment file"),
]

CONTENT = [
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "access token (JWT)"),
    (re.compile(r"Bearer\s+[A-Za-z0-9_\-.]{24,}"), "bearer token"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key"),
    (re.compile(r"\b(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b"), "service credential"),
    (re.compile(r"[A-Za-z]:\\Users\\(?!you\b|user\b|name\b)[^\\\s<>\"']+|/(home|Users)/(?!you\b|user\b|name\b)[A-Za-z][\w.-]*/"),
     "path into a home directory"),
    (re.compile(r"(?i)\b(lat|lon|latitude|longitude)\w*\"?\s*[:=]\s*-?[1-9]\d{0,2}\.\d{4,}"), "position"),
]
VIN = re.compile(r"(?<![A-Za-z0-9])[A-HJ-NPR-Z0-9]{17}(?![A-Za-z0-9])")


def mask(value: str) -> str:
    return value[:4] + "..." if len(value) > 8 else "..."


def check_name(rel: str) -> list[str]:
    return [f"{rel}: {what} must not be committed" for rx, what in FORBIDDEN_NAMES if re.search(rx, rel, re.I)]


def check_content(rel: str, data: bytes) -> list[str]:
    out = []
    if len(data) > MAX_BYTES:
        out.append(f"{rel}: {len(data)} bytes; nothing this large belongs here (test data is generated)")
    if b"\0" in data[:8192]:
        return out + [f"{rel}: binary file"]
    for n, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
        for rx, what in CONTENT:
            m = rx.search(line)
            if m:
                out.append(f"{rel}:{n}: {what} ({mask(m.group(0))})")
        for m in VIN.finditer(line):
            v = m.group(0)
            if v not in ALLOWED_VINS and re.search(r"[A-Z]", v) and re.search(r"[0-9]", v):
                out.append(f"{rel}:{n}: VIN-shaped string ({mask(v)})")
    return out


def git(*args: str) -> bytes:
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True).stdout


def working_files() -> list[str]:
    """Tracked files plus untracked ones git would add; outside a checkout, every file in the tree."""
    try:
        names = git("ls-files", "-z", "--cached", "--others", "--exclude-standard").decode().split("\0")
        return sorted(n for n in names if n and (ROOT / n).is_file())
    except (OSError, subprocess.CalledProcessError):
        skip = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "build", "dist", "demo", "cases"}
        return sorted(p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*")
                      if p.is_file() and not skip.intersection(p.relative_to(ROOT).parts)
                      and not any(part.endswith(".egg-info") for part in p.parts))


def history_blobs() -> list[tuple[str, str]]:
    """(blob id, path) for every file in every commit reachable from any ref."""
    seen, out = set(), []
    for line in git("rev-list", "--all", "--objects").decode().splitlines():
        blob, _, path = line.partition(" ")
        if path and blob not in seen and git("cat-file", "-t", blob).strip() == b"blob":
            seen.add(blob)
            out.append((blob, path))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--history", action="store_true", help="also check every file in every commit")
    args = ap.parse_args(argv)
    problems: list[str] = []
    files = working_files()
    for rel in files:
        problems += check_name(rel) + check_content(rel, (ROOT / rel).read_bytes())
    checked = f"{len(files)} files"
    if args.history:
        blobs = history_blobs()
        for blob, path in blobs:
            found = check_name(path) + check_content(path, git("cat-file", "blob", blob))
            problems += [f"[history {blob[:10]}] {p}" for p in found]
        checked += f" and {len(blobs)} objects in history"
    for p in sorted(set(problems)):
        print(p)
    print(f"check_repo: {checked} checked, {len(set(problems))} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
