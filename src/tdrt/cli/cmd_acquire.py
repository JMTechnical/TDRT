"""tdrt devices / tdrt image"""
from __future__ import annotations

import json
import sys

from ..acquisition import devices as devmod
from ..acquisition.source import open_source
from ..util import ProgressPrinter, human_size


def cmd_devices(args) -> int:
    devs = devmod.list_devices(removable_only=not args.all)
    if args.json:
        print(json.dumps([d.to_dict() for d in devs], indent=2))
        return 0
    if not devs:
        print("no removable storage devices found (use --all to list every disk)")
        return 0
    for d in devs:
        ro = " read-only" if d.read_only else ""
        print(f"{d.source_path}  {d.name or '?'}  {human_size(d.size)}  bus={d.bus} "
              f"sector={d.sector_size} table={d.partition_style}{ro}")
        for p in d.partitions:
            print(f"    partition {p.index}: offset={p.offset} size={human_size(p.size)} "
                  f"fs={p.filesystem or '?'} label={p.label or ''} mount={p.mount or '-'} "
                  f"source={p.source_path or '-'}")
    print("\nWhole-disk sources usually need administrator/root rights. For formal work attach the "
          "device through a hardware write blocker; tdrt itself only ever opens sources read-only.")
    return 0


def cmd_image(args) -> int:
    from ..workflow import acquire_image
    with open_source(args.source) as src:
        print(f"source {src.path}: {human_size(src.size)} ({src.size} bytes), sector {src.sector_size}")
    meters: dict = {}

    def on_bytes(phase: str, done: int, total: int) -> None:
        if phase not in meters:
            meters[phase] = ProgressPrinter(total, f"{phase:<7}", interval=args.progress_interval)
        meters[phase](done)

    res = acquire_image(args.source, args.dest, case_dir=args.case, verify=not args.no_verify,
                        chunk_size=args.chunk_mib << 20, resume=args.resume, overwrite=args.overwrite,
                        on_bytes=on_bytes)
    print(f"acquired: sha256={res.sha256} unreadable_ranges={len(res.bad_ranges)}")
    for off, n, err in res.bad_ranges[:50]:
        print(f"  unreadable: offset={off} length={n} ({err})")
    ok = True
    v = res.verification
    if v:
        print(f"verify: image_sha256={v['image_sha256']} source_sha256={v['source_sha256']}")
        print(f"verify: image matches acquisition hash: {v['image_matches_acquisition_hash']}; "
              f"image matches source re-read: {v['image_matches_source']} "
              f"({v['mismatch_bytes']} differing bytes in {len(v['mismatch_ranges'])} ranges)")
        ok = v["image_matches_acquisition_hash"]
    if args.case:
        print(f"registered as the source of case {args.case}")
    return 0 if ok else 3


def register(sub) -> None:
    p = sub.add_parser("devices", help="list attached storage devices")
    p.add_argument("--all", action="store_true", help="include non-removable disks")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_devices)

    p = sub.add_parser("image", help="create a hashed raw image (.dd/.raw/.img) of a device or volume")
    p.add_argument("source", help=r"device, volume (e.g. E: or \\.\PhysicalDrive2 or /dev/sdb) or file")
    p.add_argument("dest", help="output image path ending in .dd, .raw or .img")
    p.add_argument("--resume", action="store_true", help="continue an interrupted acquisition")
    p.add_argument("--overwrite", action="store_true")
    p.add_argument("--no-verify", action="store_true", help="skip the second pass comparing image and source")
    p.add_argument("--chunk-mib", type=int, default=4)
    p.add_argument("--progress-interval", type=float, default=5.0 if sys.stdout.isatty() else 60.0)
    p.set_defaults(func=cmd_image)
