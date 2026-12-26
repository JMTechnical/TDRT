#!/usr/bin/env python3
"""Cross-check TDRT's exFAT analysis against The Sleuth Kit.

    python scripts/compare_tsk.py image.dd [--fls /path/to/fls] [--json]

Runs TSK's ``fls -r -p`` and TDRT's own directory walk over each exFAT volume of the image and
lists entries only one of them reports, and entries whose active/deleted state differs. An
independent implementation agreeing is evidence the parser is right; a difference is a prompt
to look at the raw structures, not a verdict on which tool is wrong.

The Sleuth Kit must be installed separately (https://www.sleuthkit.org). It is run as an external
program; no TSK code is included in or linked into TDRT.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys

_FLS_LINE = re.compile(r"^(\S)/(\S)\s+(\*\s+)?(\S+?):\t(.*)$")


def parse_fls(text: str) -> dict:
    """``fls -r -p`` output -> {'/path': {'deleted': bool, 'is_dir': bool}}. TSK's virtual files ($MBR,
    $FAT1, ...) are skipped; entries under $OrphanFiles are kept, keyed by that path."""
    out = {}
    for line in text.splitlines():
        m = _FLS_LINE.match(line)
        if not m:
            continue
        name_type, meta_type, deleted, _, path = m.groups()
        path = re.sub(r" \(deleted-realloc\)$", "", path)
        if path.startswith("$") and not path.startswith("$OrphanFiles/"):
            continue
        out["/" + path] = {"deleted": bool(deleted), "is_dir": "d" in (name_type, meta_type)}
    return out


def tdrt_entries(src, volume_offset: int, volume_size: int) -> dict:
    from tdrt.acquisition.source import SubSource
    from tdrt.filesystems.exfat import ExFAT
    fs = ExFAT(SubSource(src, volume_offset, volume_size))
    return {e.path: {"deleted": e.deleted, "is_dir": e.is_dir} for e in fs.walk()}


def compare(tsk: dict, tdrt: dict) -> dict:
    """Orphan files are matched by name only: each tool invents its own parent for them."""
    tsk_named = {p: v for p, v in tsk.items() if not p.startswith("/$OrphanFiles/")}
    both = tsk_named.keys() & tdrt.keys()
    return {
        "agree": sorted(p for p in both if tsk_named[p]["deleted"] == tdrt[p]["deleted"]),
        "state_differs": sorted(p for p in both if tsk_named[p]["deleted"] != tdrt[p]["deleted"]),
        "only_tsk": sorted(tsk_named.keys() - tdrt.keys()),
        "only_tdrt": sorted(tdrt.keys() - tsk_named.keys()),
        "tsk_orphans": sorted(p.rsplit("/", 1)[1] for p in tsk if p.startswith("/$OrphanFiles/")),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("image")
    ap.add_argument("--fls", default=shutil.which("fls"), help="path to TSK's fls (default: found on PATH)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if not args.fls:
        ap.error("The Sleuth Kit's 'fls' was not found on PATH; install TSK or pass --fls")

    from tdrt.acquisition.source import open_source
    from tdrt.filesystems.partition import read_partitions
    results, differences = [], 0
    with open_source(args.image) as src:
        for part in read_partitions(src):
            if part.fs_type != "exfat":
                continue
            cmd = [args.fls, "-r", "-p", "-f", "exfat", "-o", str(part.offset // 512), args.image]
            proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
            if proc.returncode != 0:
                print(f"fls failed on the volume at offset {part.offset}: {proc.stderr.strip()}", file=sys.stderr)
                return 2
            res = compare(parse_fls(proc.stdout), tdrt_entries(src, part.offset, part.size))
            res["volume_offset"] = part.offset
            results.append(res)
            differences += len(res["state_differs"]) + len(res["only_tsk"]) + len(res["only_tdrt"])
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for res in results:
            print(f"volume at offset {res['volume_offset']}: {len(res['agree'])} entries agree")
            for key, label in (("state_differs", "active/deleted state differs"), ("only_tsk", "only TSK lists"),
                               ("only_tdrt", "only TDRT lists")):
                for path in res[key]:
                    print(f"  {label}: {path}")
            if res["tsk_orphans"]:
                print(f"  TSK orphan files (compare with 'tdrt recover' orphan_dirent results): "
                      f"{', '.join(res['tsk_orphans'])}")
        if not results:
            print("no exFAT volume found in the image")
    return 1 if differences else 0


if __name__ == "__main__":
    sys.exit(main())
