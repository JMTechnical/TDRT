#!/usr/bin/env python3
"""Write the synthetic reference image for trying TDRT out by hand.

    python scripts/make_test_image.py demo
    tdrt --case demo/case run demo/tesla_usb.img --offline --import-keys demo/tesla_usb.keys.json

Creates <dir>/tesla_usb.img, tesla_usb.truth.json (what was planted, and where) and
tesla_usb.keys.json (the keys the "owner" may obtain). Everything is generated: there is no
genuine footage, vehicle or key material in the output.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))

from forensic_fixtures import write_scenario  # noqa: E402
from forensic_fixtures.media import encode_real_frames  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("directory")
    ap.add_argument("--size-mib", type=int, default=16)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--noise", action="store_true", help="random bytes instead of zeros in unused space")
    ap.add_argument("--damage", choices=["main_boot"], help="destroy the main exFAT boot region")
    ap.add_argument("--no-partition-table", action="store_true", help="bare volume instead of MBR + partition")
    ap.add_argument("--real-video", action="store_true", help="decodable H.264 test pattern (needs FFmpeg)")
    args = ap.parse_args()

    real = None
    if args.real_video:
        from tdrt.video import ffmpeg
        if not ffmpeg.available():
            ap.error("--real-video needs FFmpeg")
        Path(args.directory).mkdir(parents=True, exist_ok=True)
        real = encode_real_frames(ffmpeg.find_ffmpeg(), args.directory)
    res = write_scenario(args.directory, seed=args.seed, size=args.size_mib << 20, noise=args.noise,
                         damage=args.damage, real=real, partition_offset=0 if args.no_partition_table else 1 << 20)
    for name, path in res["paths"].items():
        print(f"{name:<6} {path}")
    print(f"{len(res['truth']['objects'])} objects planted; sha256 {res['truth']['image_sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
