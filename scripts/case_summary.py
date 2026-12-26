#!/usr/bin/env python3
"""Print a compact overview of a TDRT case database (counts by origin / status / method)."""
import sqlite3
import sys


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: case_summary.py <case-dir> [sample-count]")
        return 2
    samples = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    c = sqlite3.connect(sys.argv[1].rstrip("\\/") + "/case.sqlite")
    c.row_factory = sqlite3.Row
    print("candidates:", {r[0]: r[1] for r in c.execute("select kind, count(*) from candidates group by 1")})
    print(f"{'n':>6} {'bytes':>14}  origin / kind / status / method / encrypted / key / decrypt")
    for r in c.execute("select origin,kind,status,method,encrypted,key_status,decrypt_status,count(*) n,"
                       "sum(size) s from recordings group by 1,2,3,4,5,6,7 order by 1,2,3"):
        print(f"{r['n']:>6} {r['s'] or 0:>14}  " + " / ".join(str(r[k]) for k in
              ("origin", "kind", "status", "method", "encrypted", "key_status", "decrypt_status")))
    if samples:
        print("\nsamples (not active):")
        for r in c.execute("select * from recordings where origin!='active' order by random() limit ?", (samples,)):
            print(f"#{r['id']} {r['origin']} {r['status']} {r['original_path'] or r['original_name']} "
                  f"size={r['size']} missing={(r['missing'] or '')[:100]} | {(r['notes'] or '')[:160]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
