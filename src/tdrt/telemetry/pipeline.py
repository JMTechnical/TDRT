"""Case-level telemetry extraction: per-clip CSV/JSON plus combined GPX and map."""
from __future__ import annotations

import logging
from datetime import timedelta
from pathlib import Path
from typing import Callable, Optional

from ..engine import Case
from ..recordio import plaintext_reader
from ..timeline.index import estimate_utc_offsets, offset_for, parse_iso
from . import sei

log = logging.getLogger("tdrt.telemetry")

REQUIREMENTS_NOTE = ("Tesla documents SEI telemetry only for firmware 2025.44.25 or later on HW3 and above, and "
                     "notes it may be absent while parked. A clip without telemetry is reported as such; no "
                     "values are inferred.")


def extract_case(case: Case, *, redo: bool = False, progress: Optional[Callable[[str], None]] = None) -> dict:
    say = progress or (lambda m: None)
    out_dir = case.dir / "telemetry"
    out_dir.mkdir(exist_ok=True)
    stats = {"clips_examined": 0, "clips_with_telemetry": 0, "frames_with_telemetry": 0, "gps_points": 0,
             "clips_still_encrypted": 0, "outputs": [], "note": REQUIREMENTS_NOTE}
    offsets = estimate_utc_offsets(case)
    tracks = []
    rows = case.db.query("SELECT * FROM recordings WHERE source_id=? AND kind IN ('clip','fragment') AND duplicate_of IS NULL "
                         "AND status!='unrecoverable' ORDER BY name_ts, id", (case.source_id,))
    for i, rec in enumerate(rows):
        if i % 100 == 0:
            say(f"telemetry {i}/{len(rows)}")
        pr = plaintext_reader(case.dir, case.src, rec)
        if pr is None:
            stats["clips_still_encrypted"] += 1
            continue
        read, size, close, _ = pr
        stem = f"{rec['id']:06d}_{Path(rec['original_name'] or 'clip').stem}"
        try:
            prev = rec.get("telemetry")
            if prev and not redo and not prev.get("frames_with_telemetry") and "error" not in prev:
                summary, frames = prev, []  # already known to carry no telemetry
            else:
                res = sei.extract(read, size)
                frames = res["frames"]
                summary = {**sei.summarise(frames), "method": res["method"], "video_frames": res["video_frames"]}
        except Exception as e:  # damaged media must not stop the batch
            log.warning("telemetry extraction failed for recording %s: %s", rec["id"], e)
            summary, frames = {"frames_with_telemetry": 0, "error": str(e)}, []
        finally:
            close()
        stats["clips_examined"] += 1
        n = summary.get("frames_with_telemetry", 0)
        if n:
            stats["clips_with_telemetry"] += 1
            stats["frames_with_telemetry"] += n
            stats["gps_points"] += summary.get("gps_points", 0)
            name_ts = parse_iso(rec["name_ts"])
            off = offset_for(name_ts, offsets)
            start_utc = name_ts - timedelta(minutes=off) if name_ts and off is not None else None
            meta = {"recording_id": rec["id"], "name": rec["original_name"], "camera": rec["camera"],
                    "clip_start_local": rec["name_ts"], "utc_offset_minutes": off,
                    "time_basis": "seconds from clip start (MP4 sample table)" if summary.get("method") ==
                    "sample_table" else "frame order only (no sample table)"}
            sei.write_csv(frames, out_dir / f"{stem}.csv")
            sei.write_json(frames, out_dir / f"{stem}.json", meta)
            summary.update(csv=f"telemetry/{stem}.csv", json=f"telemetry/{stem}.json")
            if summary.get("gps_points") and (rec["camera"] in (None, "front") or
                                              not any(t["start"] == rec["name_ts"] for t in tracks)):
                tracks.append({"name": rec["original_name"], "frames": frames, "start_utc": start_utc,
                               "start": rec["name_ts"]})
        case.db.update("recordings", rec["id"], commit=False, telemetry=summary)
    case.db.commit()
    if tracks:
        seen = set()
        unique = [t for t in tracks if not (t["start"] in seen or seen.add(t["start"]))]
        sei.write_gpx(unique, out_dir / "tracks.gpx")
        sei.write_map_html(unique, out_dir / "map.html")
        stats["outputs"] = ["telemetry/tracks.gpx", "telemetry/map.html"]
    case.db.log("metadata", **{k: v for k, v in stats.items() if k != "note"})
    return stats
