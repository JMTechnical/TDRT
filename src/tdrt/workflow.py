"""End-to-end investigation workflow. `tdrt run` and the GUI both call this, so they cannot drift apart.

Each step is one of the engine phases; any subset can be run, and every phase is resumable or
idempotent, so re-running the workflow on an existing case only does the outstanding work.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Callable, Optional

from .engine import Case

STEPS = ("inspect", "scan", "recover", "decrypt", "validate", "repair", "metadata", "timeline", "export", "report")

STEP_LABELS = {
    "inspect": "Filesystem analysis", "scan": "Raw signature scan", "recover": "Recovering recordings",
    "decrypt": "Decrypting", "validate": "Validating video", "repair": "Repairing damaged video",
    "metadata": "Extracting telemetry", "timeline": "Building timeline", "export": "Exporting",
    "report": "Writing reports",
}


class Cancelled(Exception):
    pass


def acquire_image(source: str, dest, *, case_dir=None, verify: bool = True, chunk_size: int = 4 << 20,
                  resume: bool = False, overwrite: bool = False,
                  on_bytes: Optional[Callable[[str, int, int], None]] = None,
                  cancel: Optional[Callable[[], bool]] = None):
    """Image a device/volume read-only, optionally verify it against the source, and register the
    image (with its acquisition hash) as the source of a case. ``on_bytes(phase, done, total)``
    reports the 'image' and 'verify' passes. Returns the AcquisitionResult."""
    from .acquisition import imager
    from .acquisition.source import open_source
    from .database import CaseDB
    src = open_source(source)
    try:
        def progress(phase: str):
            return (lambda done: on_bytes(phase, done, src.size)) if on_bytes else None
        res = imager.acquire(src, dest, chunk_size=chunk_size, resume=resume, overwrite=overwrite,
                             progress=progress("image"), cancel=cancel)
        if verify:
            res.verification = imager.verify(src, dest, expected_sha256=res.sha256, chunk_size=chunk_size,
                                             progress=progress("verify"))
        if case_dir:
            db = CaseDB(case_dir)
            try:
                sid = db.add_source(str(dest), "image", res.size, res.sector_size, res.sha256,
                                    {"acquisition": res.to_dict()})
                db.log("image", source_id=sid, origin=src.path, sha256=res.sha256, bad_ranges=len(res.bad_ranges),
                       verification=res.verification)
            finally:
                db.close()
        return res
    finally:
        src.close()


@dataclass
class WorkflowOptions:
    source: Optional[str] = None
    steps: tuple = STEPS
    hash_source: bool = True
    unallocated_only: bool = False
    deep: bool = True
    workers: int = 4
    restart_scan: bool = False
    token: Optional[str] = None          # held in memory only
    vin: Optional[str] = None
    import_keys: Optional[str] = None
    keys_only: bool = False              # fetch and store keys; decrypt in a later run (needs no token)
    decode: bool = False
    thumbs: bool = False
    start: Optional[datetime] = None     # vehicle local time
    end: Optional[datetime] = None
    layout: str = "tesla"
    export_dest: Optional[str] = None
    link: bool = False
    grid: bool = False
    mask_vin: bool = True


def run_workflow(case: Case, opts: WorkflowOptions, *, on_step: Optional[Callable[[str, int, int], None]] = None,
                 on_message: Optional[Callable[[str], None]] = None,
                 on_bytes: Optional[Callable[[int, int], None]] = None,
                 cancel: Optional[Callable[[], bool]] = None) -> dict:
    """Run the selected steps in order. Returns {step: result}. Raises Cancelled between/within steps."""
    say = on_message or (lambda m: None)
    steps = [s for s in STEPS if s in opts.steps]
    results: dict = {}

    def check() -> None:
        if cancel and cancel():
            raise Cancelled("cancelled; run again to continue where it stopped")

    src = case.open_source(opts.source)
    for n, step in enumerate(steps):
        check()
        if on_step:
            on_step(step, n, len(steps))
        if step == "inspect":
            if opts.hash_source and not src.is_device and not case.source.get("sha256"):
                say("hashing source image")
                case.hash_source(progress=(lambda d: on_bytes(d, src.size)) if on_bytes else None)
            results[step] = case.inspect()
        elif step == "scan":
            if not case.volumes():
                case.inspect()
            total = sum(e - s for s, e in case.scan_ranges(opts.unallocated_only))
            results[step] = case.scan(unallocated_only=opts.unallocated_only, deep=opts.deep, workers=opts.workers,
                                      restart=opts.restart_scan, cancel=cancel,
                                      progress=(lambda d: on_bytes(d, total)) if on_bytes else None)
            if not results[step]["complete"]:
                check()
        elif step == "recover":
            from .carving.recover import recover
            if not case.volumes():
                case.inspect()
            results[step] = recover(case, progress=say)
        elif step == "decrypt":
            from .decryption.batch import decrypt_case
            results[step] = decrypt_case(case, token=opts.token, vin=opts.vin, workers=opts.workers,
                                         import_keys=opts.import_keys, keys_only=opts.keys_only, progress=say)
        elif step == "validate":
            from .video.pipeline import validate_case
            results[step] = validate_case(case, decode=opts.decode, thumbs=opts.thumbs, progress=say)
        elif step == "repair":
            from .video.pipeline import repair_case
            results[step] = repair_case(case, progress=say)
        elif step == "metadata":
            from .telemetry.pipeline import extract_case
            results[step] = extract_case(case, progress=say)
        elif step == "timeline":
            from .timeline.index import write_timeline
            tl = write_timeline(case, start=opts.start, end=opts.end)
            results[step] = {k: v for k, v in tl.items() if k != "entries"}
        elif step == "export":
            from .export.exporter import export_case
            results[step] = export_case(case, opts.export_dest, layout=opts.layout, link=opts.link, start=opts.start,
                                        end=opts.end, grid=opts.grid, progress=say)
        elif step == "report":
            from .reporting.report import audit, write_reports
            rep = write_reports(case, mask=opts.mask_vin)
            results[step] = {"dir": rep["dir"], "files": rep["files"], "recordings": rep["recordings"],
                             "audit": audit(case)}
    if on_step:
        on_step("done", len(steps), len(steps))
    return results
