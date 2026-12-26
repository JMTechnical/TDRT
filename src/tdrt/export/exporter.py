"""Export recovered recordings: Tesla-compatible tree, chronological folders or a flat list.

Only what is known is encoded in paths. A recording whose folder kind, start time or camera could
not be established goes under Unresolved/ with a descriptive name - it is never given an invented
Tesla file name. Encrypted originals are kept as they were found; decrypted and repaired outputs
are exported alongside and labelled as such in the manifest.
"""
from __future__ import annotations

import csv
import json
import os
import shutil
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional

from ..engine import Case
from ..recordio import ExtentReader
from ..tesla import ENCRYPTED_DIR, ROOT_DIR, TS_FORMAT
from ..timeline.index import parse_iso
from ..util import sha256_file, utc_now_iso
from ..video import ffmpeg
from ..video.pipeline import ensure_file

LAYOUTS = ("tesla", "chrono", "flat")

README = """TDRT export
===========
Layout: {layout}
Created: {created}

TeslaCam/                 intact recordings whose folder, start time and camera are known, as viewable MP4
TeslaCam/EncryptedClips/  original encrypted containers exactly as found on the medium
Partial/                  damaged recordings as found: incomplete, truncated or failing validation. Ranges
                          that were overwritten on the medium are zero-filled. Kept out of TeslaCam/ so that
                          tree holds only recordings that validated. Same sub-paths as they would have there.
Repaired/                 reconstructed or salvaged video; derived outputs, see manifest for operations
MultiCam/                 synchronised mosaics rendered from the exported clips (derived, re-encoded)
Unresolved/               recordings whose folder kind, start time or camera could not be established

manifest.csv / manifest.json list every exported file with its recording id, origin, status,
physical offset in the source and SHA-256. Names under Unresolved/ are descriptive, not original.
In-car playback of this tree has not been tested by this tool; verify in a vehicle before relying on it.
"""


def _place(src_file: Path, dest: Path, link: bool) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        dest.unlink()
    if link:
        try:
            os.link(src_file, dest)
            return
        except OSError:
            pass
    shutil.copy2(src_file, dest)


def _unique(dest: Path, rec_id: int, used: set) -> Path:
    if str(dest).lower() in used:
        dest = dest.with_name(f"{dest.stem}__id{rec_id}{dest.suffix}")
    used.add(str(dest).lower())
    return dest


def _descriptive(rec: dict) -> str:
    cam = rec["camera"] or "camera-unresolved"
    ts = (rec["name_ts"] or "time-unresolved").replace(":", "-").replace("T", "_")
    ext = Path(rec["original_name"] or "x.mp4").suffix or ".bin"
    return f"{ts}-{cam}__{rec['origin']}_id{rec['id']}_offset{rec['offset']}{ext}"


def _dest_rel(rec: dict, layout: str, encrypted_original: bool) -> Path:
    name = rec["original_name"] or _descriptive(rec)
    if layout == "flat":
        return Path(f"{rec['id']:06d}_{name}")
    resolved = bool(rec["folder_kind"]) and (rec["kind"] != "clip" or (rec["name_ts"] and rec["camera"]))
    if layout == "chrono":
        ts = parse_iso(rec["name_ts"])
        if ts is None and rec["event_folder"]:
            try:
                ts = datetime.strptime(rec["event_folder"], TS_FORMAT)
            except ValueError:
                ts = None
        base = Path(ts.strftime("%Y-%m-%d")) if ts else Path("Unresolved")
        sub = "encrypted" if encrypted_original else ""
        return base / sub / (name if resolved else _descriptive(rec))
    if not resolved:
        folder = rec["event_folder"] or ""
        return Path("Unresolved") / ("encrypted" if encrypted_original else "") / folder / _descriptive(rec)
    root = Path(ROOT_DIR) / ENCRYPTED_DIR if encrypted_original else Path(ROOT_DIR)
    return root / rec["folder_kind"] / (rec["event_folder"] or "") / name


def _clear_previous(root: Path) -> None:
    """Remove the files a previous export listed in its manifest, so no stale file outlives its record."""
    try:
        files = json.loads((root / "manifest.json").read_text(encoding="utf-8"))["files"]
    except (OSError, ValueError, KeyError):
        return
    base = root.resolve()
    for entry in files:
        p = (root / str(entry.get("export_path", ""))).resolve()
        if p.is_file() and base in p.parents:
            p.unlink()
    for d in sorted((d for d in root.rglob("*") if d.is_dir()), key=lambda d: len(d.parts), reverse=True):
        try:
            d.rmdir()
        except OSError:
            pass


def export_case(case: Case, dest: Optional[str] = None, *, layout: str = "tesla", link: bool = False,
                all_encrypted: bool = False, start: Optional[datetime] = None, end: Optional[datetime] = None,
                grid: bool = False, grid_limit: int = 0,
                progress: Optional[Callable[[str], None]] = None) -> dict:
    if layout not in LAYOUTS:
        raise ValueError(f"layout must be one of {LAYOUTS}")
    say = progress or (lambda m: None)
    root = Path(dest) if dest else case.dir / "export" / layout
    root.mkdir(parents=True, exist_ok=True)
    _clear_previous(root)
    stats = {"dest": str(root), "layout": layout, "viewable": 0, "partial": 0, "encrypted_originals": 0,
             "repaired": 0, "metadata_files": 0, "unresolved": 0, "skipped_still_on_source": 0, "grids": 0,
             "bytes": 0}
    manifest: list[dict] = []
    used: set = set()
    groups: dict[tuple, dict] = defaultdict(dict)

    rows = case.db.query("SELECT * FROM recordings WHERE source_id=? AND duplicate_of IS NULL AND "
                         "status!='unrecoverable' AND kind IN ('clip','event','thumb','fragment') ORDER BY id",
                         (case.source_id,))
    for i, rec in enumerate(rows):
        if i % 200 == 0:
            say(f"exporting {i}/{len(rows)}")
        if start or end:
            ts = parse_iso(rec["name_ts"])
            if ts is not None and ((end and ts > end) or (start and ts.timestamp() + 60 < start.timestamp())):
                continue

        def add(src_file: Path, rel: Path, artefact: str, extra: Optional[dict] = None) -> Path:
            target = _unique(root / rel, rec["id"], used)
            _place(src_file, target, link)
            size = target.stat().st_size
            stats["bytes"] += size
            if "Unresolved" in rel.parts[:2]:
                stats["unresolved"] += 1
            manifest.append({"export_path": target.relative_to(root).as_posix(), "artefact": artefact,
                             "recording_id": rec["id"], "origin": rec["origin"], "status": rec["status"],
                             "confidence": rec["confidence"], "original_path": rec["original_path"],
                             "original_name": rec["original_name"], "camera": rec["camera"] or "unresolved",
                             "clip_start_local": rec["name_ts"] or "unresolved", "source_offset": rec["offset"],
                             "size": size, "sha256": sha256_file(target), "method": rec["method"],
                             "decrypt_status": rec["decrypt_status"], "notes": rec["notes"], **(extra or {})})
            return target

        viewable = None
        if not rec["encrypted"] or rec["decrypted_path"]:
            if rec["kind"] != "fragment":
                viewable = ensure_file(case, rec)
        if viewable and viewable.exists():
            intact = rec["kind"] != "clip" or rec["status"] == "confirmed"
            rel = _dest_rel(rec, layout, False)
            artefact = "decrypted" if rec["encrypted"] else "plain_original"
            target = add(viewable, rel if intact else Path("Partial") / rel, artefact if intact else artefact + "_partial")
            stats["metadata_files" if rec["kind"] != "clip" else "viewable" if intact else "partial"] += 1
            if intact and rec["kind"] == "clip" and rec["name_ts"] and rec["camera"] and \
                    (rec.get("validation") or {}).get("status") == "valid":
                groups[(rec["folder_kind"], rec["event_folder"], rec["name_ts"])][rec["camera"]] = target
        if rec["encrypted"]:
            enc_rel, enc_artefact = _dest_rel(rec, layout, True), "encrypted_original"
            if rec.get("missing"):  # container itself incomplete: overwritten ranges are zero-filled
                enc_rel, enc_artefact = Path("Partial") / enc_rel, "encrypted_original_partial"
            if rec["recovered_path"] and (case.dir / rec["recovered_path"]).exists():
                add(case.dir / rec["recovered_path"], enc_rel, enc_artefact)
                stats["encrypted_originals"] += 1
            elif all_encrypted and rec["extents"]:
                tmp = root / ".tmp_container"
                with open(tmp, "wb") as f:
                    ExtentReader(case.src, rec["extents"], rec.get("missing")).copy_to(f)
                add(tmp, enc_rel, enc_artefact)
                tmp.unlink()
                stats["encrypted_originals"] += 1
            elif not rec["decrypted_path"]:
                stats["skipped_still_on_source"] += 1
        rep = rec.get("repair") or {}
        for out in rep.get("outputs", []):
            p = case.dir / out
            if p.exists():
                add(p, Path("Repaired") / p.name, "repaired",
                    {"repair_operations": "; ".join(o["operation"] for o in rep.get("operations", []))})
                stats["repaired"] += 1

    if grid and ffmpeg.available():
        todo = sorted(((k, v) for k, v in groups.items() if len(v) >= 2),
                      key=lambda kv: tuple(part or "" for part in kv[0]))
        if grid_limit:
            todo = todo[:grid_limit]
        for n, ((kind, folder, ts), cams) in enumerate(todo):
            say(f"multi-camera layout {n + 1}/{len(todo)}")
            out = root / "MultiCam" / (kind or "unknown") / (folder or "") / f"{ts.replace(':', '-')}_multicam.mp4"
            out.parent.mkdir(parents=True, exist_ok=True)
            ok, err = ffmpeg.grid(cams, out)
            if ok:
                stats["grids"] += 1
                manifest.append({"export_path": out.relative_to(root).as_posix(), "artefact": "multicam_derived",
                                 "clip_start_local": ts, "camera": "+".join(sorted(cams)),
                                 "size": out.stat().st_size, "sha256": sha256_file(out),
                                 "notes": "re-encoded mosaic of the listed cameras; not original footage"})
    elif grid:
        stats["grid_note"] = "ffmpeg not available; multi-camera layouts skipped"

    fields = ["export_path", "artefact", "recording_id", "origin", "status", "confidence", "camera",
              "clip_start_local", "original_path", "original_name", "source_offset", "size", "sha256", "method",
              "decrypt_status", "repair_operations", "notes"]
    with open(root / "manifest.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(manifest)
    src = case.source
    with open(root / "manifest.json", "w", encoding="utf-8") as f:
        json.dump({"created": utc_now_iso(), "layout": layout,
                   "source": {"path": src["path"], "sha256": src["sha256"], "size": src["size"]},
                   "files": manifest}, f, indent=1, default=str)
    (root / "README.txt").write_text(README.format(layout=layout, created=utc_now_iso()), encoding="utf-8")
    stats["files"] = len(manifest)
    case.db.log("export", **stats)
    return stats
