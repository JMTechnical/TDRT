"""tdrt timeline / export / report / audit / run / gui"""
from __future__ import annotations

import json
import os
import sys

from ..util import ProgressPrinter, human_size
from .common import add_source, add_window, need_recordings, open_case


def _say(msg: str) -> None:
    print(f"  {msg}", flush=True)


def _line(e: dict) -> str:
    when = e["start_local"] or "time unresolved   "
    flags = ("E" if e["encrypted"] else "-") + ("!" if e["discrepancies"] else "-")
    return (f"  {when:<19} {e['duration_s']:>5.0f}s {e['camera']:<15} {e['status']:<13} {flags} "
            f"#{e['id']:<5} {e['origin']:<13} {e['path'] or e['name']}  [{e['start_basis']}]")


def cmd_timeline(args) -> int:
    from ..timeline.index import write_timeline
    case = open_case(args)
    try:
        need_recordings(case)
        tl = write_timeline(case, args.out, start=args.start, end=args.end, include_duplicates=args.include_duplicates)
        if args.json:
            print(json.dumps({k: v for k, v in tl.items() if k != "entries" or args.all}, indent=2, default=str))
            return 0
        a, off = tl["analysis"], tl["utc_offsets"]
        print(f"{a['recordings']} recordings indexed; cameras seen: {', '.join(a['cameras_seen']) or 'none'}")
        print(f"unresolved: {a['unresolved_time']} without a usable time, {a['unresolved_camera']} without a camera; "
              f"{a['with_discrepancies']} with timestamp discrepancies")
        print("vehicle UTC offset: " + (f"{off['default']:+d} min (derived from directory entry times)"
                                        if off["default"] is not None else "could not be derived"))
        print(f"{len(a['gaps'])} gaps between consecutive clips, {len(a['missing_cameras'])} time slots with a "
              f"camera missing")
        entries = tl["entries"]
        if tl["window"]:
            w = tl["window"]
            print(f"\nwindow {w['from'] or 'start'} .. {w['to'] or 'end'} (vehicle local time): "
                  f"{len(w['overlapping'])} overlapping recordings, {len(w['unresolved'])} unresolved candidates")
            entries = w["overlapping"] + (w["unresolved"] if args.all else [])
            if w["unresolved"] and not args.all:
                print("  (unresolved candidates may fall inside the window; list them with --all)")
        elif not args.all:
            entries = []
        if args.camera:
            entries = [e for e in entries if e["camera"] in args.camera]
        for e in entries:
            print(_line(e))
            for d in e["discrepancies"]:
                print(f"      ! {d}")
        print(f"\nwritten to {tl['dir']}: {', '.join(tl['files'])}")
        print(a["note"])
        return 0
    finally:
        case.close()


def cmd_export(args) -> int:
    from ..export.exporter import export_case
    case = open_case(args)
    try:
        need_recordings(case)
        s = export_case(case, args.dest, layout=args.layout, link=args.link, all_encrypted=args.all_encrypted,
                        start=args.start, end=args.end, grid=args.grid, grid_limit=args.grid_limit, progress=_say)
        if args.json:
            print(json.dumps(s, indent=2))
            return 0
        print(f"exported {s['files']} files ({human_size(s['bytes'])}) to {s['dest']} [{s['layout']} layout]")
        print(f"  intact viewable clips {s['viewable']}, damaged clips as found {s['partial']} (under Partial/), "
              f"original encrypted containers {s['encrypted_originals']}, repaired/salvaged {s['repaired']}, "
              f"event/thumbnail files {s['metadata_files']}, multi-camera layouts {s['grids']}")
        print(f"  {s['unresolved']} files placed under Unresolved/ (folder, time or camera not established)")
        if s["skipped_still_on_source"]:
            print(f"  {s['skipped_still_on_source']} encrypted recordings exist only in the source "
                  "(not decrypted, not extracted); use --all-encrypted to copy their containers")
        if s.get("grid_note"):
            print(f"  {s['grid_note']}")
        print("  see manifest.csv / manifest.json for provenance; in-car playback has not been tested by this tool")
        return 0
    finally:
        case.close()


def _print_audit(a: dict) -> None:
    print(f"audit: {a['files_ok']} of {a['files_checked']} stored files match their recorded SHA-256; "
          f"{a['keys_in_keystore']} keys in the key store, key material found elsewhere: "
          f"{a['key_material_outside_keystore']}")
    if "image_sha256_matches" in a:
        print(f"  source image re-hashed: matches recorded hash = {a['image_sha256_matches']}")
    for w in a["warnings"]:
        print(f"  note: {w}")
    for p in a["problems"]:
        print(f"  PROBLEM: {p}")
    print("audit result: " + ("OK" if a["ok"] else "PROBLEMS FOUND"))


def cmd_report(args) -> int:
    from ..reporting.report import write_reports
    case = open_case(args)
    try:
        rep = write_reports(case, args.out, mask=not args.show_vin)
        if args.json:
            print(json.dumps(rep, indent=2, default=str))
            return 0
        print(f"reports for {rep['recordings']} recordings written to {rep['dir']}: {', '.join(rep['files'])}")
        s = rep["summary"]
        print("clips by classification: " + (", ".join(f"{k}={v}" for k, v in s["clips_by_classification"].items()) or "none"))
        print(s["disclaimer"])
        return 0
    finally:
        case.close()


def cmd_audit(args) -> int:
    from ..reporting.report import audit, write_reports
    case = open_case(args)
    try:
        rep = None if args.no_report else write_reports(case, mask=not args.show_vin)
        size = case.source["size"]
        a = audit(case, rehash_image=args.rehash_image,
                  progress=ProgressPrinter(size, "rehash ", interval=args.progress_interval)
                  if args.rehash_image and not args.json else None)
        if args.json:
            print(json.dumps(a, indent=2))
        else:
            if rep:
                print(f"reports written to {rep['dir']}: {', '.join(rep['files'])}")
            _print_audit(a)
        return 0 if a["ok"] else 4
    finally:
        case.close()


def cmd_run(args) -> int:
    from ..decryption.keys import obtain_token
    from ..engine import Case
    from ..workflow import STEP_LABELS, STEPS, WorkflowOptions, run_workflow
    if not args.case:
        raise SystemExit("this command needs --case <directory> (or TDRT_CASE)")
    steps = tuple(s for s in STEPS if s not in (args.skip or []))
    if args.only:
        steps = tuple(s for s in STEPS if s in args.only)
    token = None
    if "decrypt" in steps and not args.offline:
        token = obtain_token(args.token_file, prompt=False)
        if not token and args.sign_in:
            from ..decryption.signin import sign_in
            token = sign_in(on_status=_say)
    opts = WorkflowOptions(
        source=args.source, steps=steps, unallocated_only=args.unallocated_only, deep=not args.no_deep,
        workers=args.workers, token=token, vin=args.vin, import_keys=args.import_keys,
        keys_only=args.keys_only, decode=args.decode,
        thumbs=args.thumbs, start=args.start, end=args.end, layout=args.layout, export_dest=args.export_dest,
        grid=args.grid, mask_vin=not args.show_vin)
    case = Case(args.case)
    meter: dict = {}

    def on_step(step: str, n: int, total: int) -> None:
        meter.clear()
        if step != "done":
            print(f"[{n + 1}/{total}] {STEP_LABELS[step]}", flush=True)

    def on_bytes(done: int, total: int) -> None:
        if "p" not in meter:
            meter["p"] = ProgressPrinter(total, "    ", interval=args.progress_interval)
        meter["p"](done)

    try:
        res = run_workflow(case, opts, on_step=on_step, on_message=None if args.json else _say,
                           on_bytes=None if args.json else on_bytes)
        if args.json:
            print(json.dumps(res, indent=2, default=str))
            return 0
        print()
        if "recover" in res:
            r = res["recover"]
            print(f"recordings: {r['active']} active, {r['deleted']} deleted, {r['orphan_dirent']} from orphaned "
                  f"entries, {r['carved']} carved")
        if "decrypt" in res and res["decrypt"].get("keys_only"):
            d = res["decrypt"]
            print(f"encrypted: {d['encrypted_recordings']}; keys stored for {d['keys_available']}, decryption not "
                  f"run (--keys-only); {d['keys_unavailable']} unavailable, {d['vehicle_only']} in-vehicle key only")
        elif "decrypt" in res:
            d = res["decrypt"]
            print(f"encrypted: {d['encrypted_recordings']}; decrypted {d['decrypted_ok']} complete, "
                  f"{d['decrypted_partial']} partial; {d['keys_not_requested']} keys not requested, "
                  f"{d['keys_unavailable']} unavailable, {d['vehicle_only']} in-vehicle key only")
        if "validate" in res:
            v = res["validate"]
            print(f"video: {v['valid']} of {v['checked']} viewable clips structurally valid")
        if "repair" in res:
            r = res["repair"]
            print(f"repair: {r['repaired_playable']} playable, {r['stream_only']} stream only, "
                  f"{r['nothing_salvaged']} nothing salvageable")
        if "metadata" in res:
            m = res["metadata"]
            print(f"telemetry: {m['clips_with_telemetry']} clips, {m['gps_points']} GPS points")
        if "export" in res:
            print(f"export: {res['export']['files']} files in {res['export']['dest']}")
        if "report" in res:
            print(f"reports: {res['report']['dir']}")
            _print_audit(res["report"]["audit"])
            return 0 if res["report"]["audit"]["ok"] else 4
        return 0
    finally:
        case.close()


def cmd_gui(args) -> int:
    try:
        from ..gui.app import main as gui_main
    except ImportError as e:
        raise SystemExit(f"the graphical interface needs Tk (python3-tk): {e}") from None
    return gui_main(args.case)


def register(sub) -> None:
    from ..workflow import STEPS
    tty = sys.stdout.isatty()
    p = sub.add_parser("timeline", help="unified time index; find recordings overlapping a period")
    add_source(p)
    add_window(p)
    p.add_argument("--camera", action="append", help="only list this camera (repeatable)")
    p.add_argument("--all", action="store_true", help="list every recording (and unresolved candidates)")
    p.add_argument("--include-duplicates", action="store_true")
    p.add_argument("--out", help="output directory (default: <case>/reports)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_timeline)

    p = sub.add_parser("export", help="export recordings as a Tesla-compatible tree, by date, or flat")
    p.add_argument("dest", nargs="?", help="output directory (default: <case>/export/<layout>)")
    add_source(p)
    add_window(p)
    p.add_argument("--layout", choices=["tesla", "chrono", "flat"], default="tesla")
    p.add_argument("--link", action="store_true", help="hard-link instead of copying where possible")
    p.add_argument("--all-encrypted", action="store_true",
                   help="also copy encrypted containers that are still only in the source")
    p.add_argument("--grid", action="store_true", help="render synchronised multi-camera layouts (needs FFmpeg)")
    p.add_argument("--grid-limit", type=int, default=0, help="render at most this many layouts")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("report", help="write provenance and investigation reports (JSON / CSV / HTML)")
    add_source(p)
    p.add_argument("--out", help="output directory (default: <case>/reports)")
    p.add_argument("--show-vin", action="store_true", help="do not mask VINs in the reports")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("audit", help="write reports, re-verify stored hashes, check for leaked key material")
    add_source(p)
    p.add_argument("--rehash-image", action="store_true", help="re-read the whole source image and compare its hash")
    p.add_argument("--no-report", action="store_true", help="verify only; do not rewrite the reports")
    p.add_argument("--show-vin", action="store_true")
    p.add_argument("--progress-interval", type=float, default=5.0 if tty else 60.0)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("run", help="whole workflow: inspect, scan, recover, decrypt, validate, repair, "
                                   "metadata, timeline, export, report")
    p.add_argument("source", nargs="?", help="image or device (default: the case's most recent source)")
    add_window(p)
    p.add_argument("--skip", action="append", choices=STEPS, metavar="STEP",
                   help="skip a step (repeatable): " + ", ".join(STEPS))
    p.add_argument("--only", action="append", choices=STEPS, metavar="STEP", help="run only these steps (repeatable)")
    p.add_argument("--unallocated-only", action="store_true")
    p.add_argument("--no-deep", action="store_true")
    p.add_argument("--workers", type=int, default=min(8, os.cpu_count() or 4))
    p.add_argument("--vin")
    p.add_argument("--token-file", help="Tesla bearer token file (or TDRT_TESLA_TOKEN); never prompted for here")
    p.add_argument("--sign-in", action="store_true", help="sign in to Tesla in a browser window for the token")
    p.add_argument("--keys-only", action="store_true", help="fetch and store keys without decrypting yet")
    p.add_argument("--offline", action="store_true", help="do not contact Tesla")
    p.add_argument("--import-keys", metavar="JSON")
    p.add_argument("--decode", action="store_true")
    p.add_argument("--thumbs", action="store_true")
    p.add_argument("--layout", choices=["tesla", "chrono", "flat"], default="tesla")
    p.add_argument("--export-dest")
    p.add_argument("--grid", action="store_true")
    p.add_argument("--show-vin", action="store_true")
    p.add_argument("--progress-interval", type=float, default=5.0 if tty else 60.0)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("gui", help="open the graphical interface")
    p.set_defaults(func=cmd_gui)
