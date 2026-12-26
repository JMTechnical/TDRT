"""tdrt inspect / scan / recover"""
from __future__ import annotations

import json
import os
import sys

from ..util import ProgressPrinter, human_size


def _case(args):
    from ..engine import Case
    if not args.case:
        raise SystemExit("this command needs --case <directory> (or TDRT_CASE)")
    return Case(args.case)


def parse_size(text: str) -> int:
    """'4096', '0x1000', '10M', '2G' -> bytes"""
    t = text.strip().lower()
    mult = 1
    for suffix, m in (("k", 1 << 10), ("m", 1 << 20), ("g", 1 << 30), ("t", 1 << 40)):
        if t.endswith(suffix + "ib"):
            t, mult = t[:-3], m
        elif t.endswith(suffix + "b") or t.endswith(suffix):
            t, mult = t.rstrip("b")[:-1], m
    return int(t, 0) * mult


def cmd_inspect(args) -> int:
    case = _case(args)
    try:
        if args.hash:
            src = case.open_source(args.source)
            if not src.is_device and not case.source.get("sha256"):
                print(f"hashing {src.path}")
                case.hash_source(progress=ProgressPrinter(src.size, "hash   ") if not args.json else None)
        rep = case.inspect(args.source)
        if args.json:
            print(json.dumps(rep, indent=2, default=str))
            return 0
        print(f"source: {rep['source']}  {human_size(rep['size'])}  sector {rep['sector_size']}"
              + (f"  sha256 {rep['sha256']}" if rep.get("sha256") else ""))
        for p in rep["partitions"]:
            print(f"\npartition {p['index']} ({p['scheme']}, type {p['type']}): offset {p['offset']} "
                  f"size {human_size(p['size'])} filesystem {p['fs_type'] or 'unknown'}")
            if "error" in p:
                print(f"  ! {p['error']}")
            x = p.get("exfat")
            if not x:
                continue
            print(f"  label '{x['label']}' serial {x['serial']} cluster {human_size(x['cluster_size'])} "
                  f"clusters {x['cluster_count']} ({x['allocated_clusters']} allocated)")
            print(f"  boot region: using {x['boot_source']}; main checksum ok={x['main_boot_checksum_ok']} "
                  f"backup ok={x['backup_boot_checksum_ok']}; volume dirty flag={x['volume_dirty']}")
            for note in x["notes"]:
                print(f"  ! {note}")
            e = p["entries"]
            print(f"  entries: {e['files']} files, {e['dirs']} dirs active; {e['deleted_files']} files, "
                  f"{e['deleted_dirs']} dirs deleted; {e['fragmented']} fragmented; {e['hidden']} hidden; "
                  f"{e['bad_checksum']} with bad set checksum")
        if args.list:
            where = {"deleted": "deleted=1", "hidden": "(attrs & 2)!=0", "all": "1=1"}[args.list]
            rows = case.db.query(f"SELECT * FROM fs_entries WHERE {where} AND orphan=0 ORDER BY path")
            print(f"\n{len(rows)} entries ({args.list}):")
            for r in rows:
                flags = ("d" if r["is_dir"] else "-") + ("D" if r["deleted"] else "-") + \
                        ("h" if r["attrs"] & 2 else "-")
                alloc = r["alloc"] or {}
                state = f" reused {alloc['allocated']}/{alloc['clusters']} clusters" if alloc.get("clusters") else ""
                print(f"  {flags} {r['size']:>12} {r['created'] or '-':<30} {r['path']}  [{r['extent_method']}]{state}")
        return 0
    finally:
        case.close()


def cmd_scan(args) -> int:
    case = _case(args)
    try:
        src = case.open_source(args.source)
        if not case.volumes():
            case.inspect()
        start = parse_size(args.start) if args.start else None
        end = parse_size(args.end) if args.end else None
        if start is not None or end is not None:
            total = (end or src.size) - (start or 0)
        else:
            total = sum(e - s for s, e in case.scan_ranges(args.unallocated_only))
        print(f"scanning {human_size(total)} of {src.path} "
              f"({'deep' if not args.no_deep else 'signatures only'}, {args.workers} workers)")
        stats = case.scan(start=start, end=end, unallocated_only=args.unallocated_only, deep=not args.no_deep,
                          workers=args.workers, restart=args.restart,
                          progress=ProgressPrinter(total, "scan   ", interval=args.progress_interval))
        if args.json:
            print(json.dumps(stats, indent=2))
        else:
            print(f"scanned {human_size(stats['bytes_scanned'])}"
                  + (f" (resumed from offset {stats['resumed_from']})" if stats["resumed_from"] else ""))
            print("new hits this run: " + ", ".join(f"{k}={v}" for k, v in stats["hits"].items()))
            print("candidates in case: " + ", ".join(f"{k}={v}" for k, v in stats["candidates_in_case"].items()))
        return 0
    finally:
        case.close()


def cmd_recover(args) -> int:
    from ..carving.recover import recover
    case = _case(args)
    try:
        case.open_source(args.source)
        if not case.volumes():
            case.inspect()
        stats = recover(case, extract=not args.index_only, include_active=args.include_active,
                        progress=lambda m: print(f"  {m}", flush=True))
        if args.json:
            print(json.dumps(stats, indent=2))
        else:
            print(f"recordings: {stats['active']} active, {stats['deleted']} deleted (entry survives), "
                  f"{stats['orphan_dirent']} from orphaned entries, {stats['carved']} carved; "
                  f"{stats['moved_aliases']} superseded entries of moved files")
            print("status: " + ", ".join(f"{k}={v}" for k, v in stats["status"].items()))
            print(f"extracted {stats['extracted']} files ({human_size(stats['extracted_bytes'])}) "
                  f"to {os.path.join(args.case, 'recovered')}")
        return 0
    finally:
        case.close()


def register(sub) -> None:
    tty = sys.stdout.isatty()
    p = sub.add_parser("inspect", help="partition table, exFAT structures, active + deleted entries")
    p.add_argument("source", nargs="?", help="image or device (default: the case's current source)")
    p.add_argument("--list", choices=["deleted", "hidden", "all"], help="list entries")
    p.add_argument("--hash", action="store_true",
                   help="record a SHA-256 for an image that was not created by 'tdrt image'")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_inspect)

    p = sub.add_parser("scan", help="raw signature scan independent of the filesystem")
    p.add_argument("source", nargs="?")
    p.add_argument("--start", help="first byte to scan (e.g. 0, 0x1000, 10G)")
    p.add_argument("--end", help="end offset (exclusive)")
    p.add_argument("--unallocated-only", action="store_true", help="scan only space the bitmap marks free")
    p.add_argument("--no-deep", action="store_true", help="skip the headless H.264 fragment search")
    p.add_argument("--workers", type=int, default=min(8, os.cpu_count() or 4))
    p.add_argument("--restart", action="store_true", help="ignore the saved checkpoint")
    p.add_argument("--progress-interval", type=float, default=5.0 if tty else 60.0)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("recover", help="build recordings from entries + scan hits and extract them")
    p.add_argument("source", nargs="?")
    p.add_argument("--index-only", action="store_true", help="do not write recovered copies")
    p.add_argument("--include-active", action="store_true", help="also copy files still listed by the filesystem")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_recover)
