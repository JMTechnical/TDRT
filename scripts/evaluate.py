#!/usr/bin/env python3
"""Measure TDRT against ground truth.

Builds the synthetic reference image, runs the whole workflow on it and reports recovery rate,
partial-recovery accuracy, false positives, timestamp accuracy, processing speed and peak memory.

    python scripts/evaluate.py                      # 16 MiB image, zeros in free space
    python scripts/evaluate.py --size-mib 512 --noise --real-video --json

These numbers describe behaviour on synthetic data whose layout follows the public format
documentation. They are not a claim about recovery rates on genuine Tesla media.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))

from forensic_fixtures.evaluate import score  # noqa: E402

from tdrt.engine import Case  # noqa: E402
from tdrt.video import ffmpeg  # noqa: E402
from tdrt.workflow import STEPS, WorkflowOptions, run_workflow  # noqa: E402


def peak_rss_bytes() -> int:
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
                (n, ctypes.c_size_t) for n in ("PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
                                               "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage",
                                               "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage")]
        c = Counters()
        c.cb = ctypes.sizeof(c)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
        psapi.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(c), c.cb)
        return int(c.PeakWorkingSetSize)
    import resource
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak if sys.platform == "darwin" else peak * 1024


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--size-mib", type=int, default=16, help="image size; the scenario content is the same")
    ap.add_argument("--noise", action="store_true", help="fill unused space with random bytes instead of zeros")
    ap.add_argument("--real-video", action="store_true", help="decodable H.264 and decode tests (needs FFmpeg)")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--keep", metavar="DIR", help="keep the image, ground truth and case in this directory")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    work = Path(args.keep) if args.keep else Path(tempfile.mkdtemp(prefix="tdrt_eval_"))
    work.mkdir(parents=True, exist_ok=True)
    try:
        if args.real_video and not ffmpeg.available():
            ap.error("--real-video needs FFmpeg (PATH, TDRT_FFMPEG or the imageio-ffmpeg package)")
        # the image is built in a separate process so that this one's peak memory is the workflow's own
        build = [sys.executable, str(Path(__file__).with_name("make_test_image.py")), str(work),
                 "--size-mib", str(args.size_mib), "--seed", str(args.seed)]
        build += ["--noise"] * args.noise + ["--real-video"] * args.real_video
        subprocess.run(build, check=True, capture_output=True)
        paths = {k: work / f"tesla_usb.{ext}" for k, ext in (("image", "img"), ("truth", "truth.json"),
                                                             ("keys", "keys.json"))}
        truth = json.loads(paths["truth"].read_text(encoding="utf-8"))
        scn = {"paths": paths}
        real = args.real_video

        timings: dict[str, float] = {}
        mark = {"step": None, "t": time.perf_counter()}

        def on_step(step: str, n: int, total: int) -> None:
            now = time.perf_counter()
            if mark["step"]:
                timings[mark["step"]] = round(now - mark["t"], 3)
            mark.update(step=step, t=now)

        case_dir = work / "case"
        shutil.rmtree(case_dir, ignore_errors=True)
        case = Case(case_dir)
        try:
            t0 = time.perf_counter()
            res = run_workflow(case, WorkflowOptions(
                source=str(scn["paths"]["image"]), import_keys=str(scn["paths"]["keys"]), workers=args.workers,
                decode=args.real_video, thumbs=False, steps=tuple(s for s in STEPS if s != "export")), on_step=on_step)
            total_s = time.perf_counter() - t0
            s = score(case, truth)
            cands = {r["kind"]: r["n"] for r in case.db.query("SELECT kind, COUNT(*) AS n FROM candidates GROUP BY kind")}
        finally:
            case.close()

        scan_s = timings.get("scan") or 1e-9
        report = {
            "image": {"size_bytes": truth["image_size"], "free_space": "random noise" if args.noise else "zeros",
                      "decodable_video": bool(real), "planted_objects": s["objects"]},
            "accuracy": {
                "objects_found": f"{s['found']}/{s['objects']}",
                "recovery_rate_exact": s["recovery_rate"],
                "exact": f"{s['exact_recovered']}/{s['exact_expected']}",
                "partial_recoveries_correct": f"{s['partial_correct']}/{s['partial_expected']}",
                "classification_correct": f"{s['status_correct']}/{s['found']}",
                "false_confirmed_recordings": len(s["false_confirmed"]),
                "unexpected_candidate_recordings": len(s["unexpected_recordings"]),
                "start_time_exact": f"{s['time_correct']}/{s['time_expected']}",
                "start_time_error_s_without_filename": s["time_errors_s"],
                "telemetry_frames": f"{s['telemetry_frames_extracted']}/{s['telemetry_frames_expected']}",
                "failures": s["failures"]},
            "scan_candidates": cands,
            "performance": {
                "seconds_per_step": timings, "total_seconds": round(total_s, 2),
                "scan_mib_per_s": round(res["scan"]["bytes_scanned"] / scan_s / (1 << 20), 1),
                "peak_rss_mib": round(peak_rss_bytes() / (1 << 20), 1),
                "workers": args.workers, "ffmpeg": ffmpeg.version()},
            "audit_ok": res["report"]["audit"]["ok"],
        }
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            a, p = report["accuracy"], report["performance"]
            print(f"image {truth['image_size'] >> 20} MiB, free space = {report['image']['free_space']}, "
                  f"{s['objects']} planted objects")
            print(f"found {a['objects_found']}; bit-exact recovery {a['exact']} (rate {a['recovery_rate_exact']:.3f}); "
                  f"partial recoveries correct {a['partial_recoveries_correct']}; classification {a['classification_correct']}")
            print(f"false positives: {a['false_confirmed_recordings']} confirmed, "
                  f"{a['unexpected_candidate_recordings']} unexpected candidate recordings")
            print(f"timestamps: {a['start_time_exact']} exact from file names; error without a name "
                  f"{a['start_time_error_s_without_filename']} s; telemetry frames {a['telemetry_frames']}")
            print(f"scan {p['scan_mib_per_s']} MiB/s with {p['workers']} workers; total {p['total_seconds']} s; "
                  f"peak RSS of the workflow process {p['peak_rss_mib']} MiB")
            print("per step (s): " + ", ".join(f"{k}={v}" for k, v in p["seconds_per_step"].items()))
            for f in a["failures"]:
                print(f"  FAILURE: {f}")
        ok = not s["failures"] and not s["false_confirmed"] and s["found"] == s["objects"]
        return 0 if ok else 1
    finally:
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
