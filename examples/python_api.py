#!/usr/bin/env python3
"""Using the recovery engine directly: find what was recorded in a period and where it came from.

    python examples/python_api.py demo/tesla_usb.img demo/api_case "2026-11-03 10:00" "2026-11-03 10:02"

Create the demo image first with:  python scripts/make_test_image.py demo
"""
from __future__ import annotations

import sys

from tdrt.engine import Case
from tdrt.timeline.index import build, query
from tdrt.util import parse_when
from tdrt.workflow import STEP_LABELS, WorkflowOptions, run_workflow


def main(image: str, case_dir: str, start: str, end: str) -> int:
    case = Case(case_dir)
    try:
        run_workflow(case, WorkflowOptions(source=image, steps=("inspect", "scan", "recover", "validate")),
                     on_step=lambda step, n, total: step != "done" and print(f"[{n + 1}/{total}] {STEP_LABELS[step]}"))

        found = query(build(case), parse_when(start), parse_when(end, end=True))
        print(f"\n{len(found['overlapping'])} recordings overlap {start} .. {end} (vehicle local time):")
        for e in found["overlapping"]:
            rec = case.db.one("SELECT method, missing FROM recordings WHERE id=?", (e["id"],))
            lost = sum(m[1] for m in rec["missing"] or [])
            print(f"  {e['start_local']}  {e['camera']:<15} {e['status']:<10} {e['origin']:<13} "
                  f"offset {e['offset']:>10}  via {rec['method']}" + (f"  ({lost} bytes overwritten)" if lost else ""))
        print(f"{len(found['unresolved'])} further candidates have no usable time and may or may not fall "
              f"inside the period.")
        return 0
    finally:
        case.close()


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    sys.exit(main(*sys.argv[1:]))
