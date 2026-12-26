"""Unified temporal index of recordings.

Every timestamp keeps its own identity and time basis:

  name_ts_local       clip start encoded in the file name (vehicle local time, no zone)
  event_folder_local  event time encoded in the Saved/Sentry folder name (vehicle local time)
  fs_created/modified/accessed   exFAT directory entry times (with UTC offset when the entry marks one)
  container_utc       timestamp in the encrypted container's key block (UTC epoch)
  mp4_creation_utc    mvhd creation time inside the MP4 (UTC)
  duration_s          mvhd duration

``start_local`` is a best estimate with its basis named; it is None (unresolved) when nothing
reliable exists. Nominal durations are labelled as assumed.
"""
from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

from ..engine import Case
from ..tesla import EVENT_DIR_RE, parse_ts

NOMINAL_CLIP_S = 60.0
MODIFIED_GRANULARITY_S = 5.0


def parse_iso(s: Optional[str]) -> Optional[datetime]:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s)
    except ValueError:
        return None


def _round15(delta: timedelta) -> tuple[int, float]:
    minutes = delta.total_seconds() / 60
    rounded = round(minutes / 15) * 15
    return int(rounded), abs(minutes - rounded)


def estimate_utc_offsets(case: Case) -> dict:
    """Vehicle local-time offset from UTC per calendar date, derived from pairs of
    (local time in a name, UTC time in the same object's directory entry)."""
    votes: dict[str, Counter] = defaultdict(Counter)
    for r in case.db.query("SELECT name, created FROM fs_entries WHERE is_dir=1"):
        if not EVENT_DIR_RE.match(r["name"] or ""):
            continue
        local, created = parse_ts(r["name"]), parse_iso(r["created"])
        if local and created and created.tzinfo:
            off, resid = _round15(local - created.replace(tzinfo=None) + created.utcoffset())
            if resid <= 3 and -14 * 60 <= off <= 14 * 60:
                votes[local.date().isoformat()][off] += 3
    for r in case.db.query("SELECT name_ts, times FROM recordings WHERE source_id=? AND folder_kind='RecentClips' "
                           "AND name_ts IS NOT NULL", (case.source_id,)):
        local, created = parse_iso(r["name_ts"]), parse_iso((r["times"] or {}).get("fs_created"))
        if local and created and created.tzinfo:
            delta = local + timedelta(seconds=NOMINAL_CLIP_S) - (created.replace(tzinfo=None) - created.utcoffset())
            off, resid = _round15(delta)
            if resid <= 5 and -14 * 60 <= off <= 14 * 60:
                votes[local.date().isoformat()][off] += 1
    by_date = {d: c.most_common(1)[0][0] for d, c in votes.items()}
    overall = Counter(by_date.values()).most_common(1)
    return {"by_date": by_date, "default": overall[0][0] if overall else None}


def offset_for(local: Optional[datetime], table: dict) -> Optional[int]:
    if local is None or not table["by_date"]:
        return table.get("default")
    key = local.date().isoformat()
    if key in table["by_date"]:
        return table["by_date"][key]
    nearest = min(table["by_date"], key=lambda d: abs((datetime.fromisoformat(d).date() - local.date()).days))
    if abs((datetime.fromisoformat(nearest).date() - local.date()).days) <= 3:
        return table["by_date"][nearest]
    return None


def _to_utc_naive(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None or dt.tzinfo is None:
        return None
    return dt.replace(tzinfo=None) - dt.utcoffset()


def build(case: Case, include_duplicates: bool = False) -> list[dict]:
    table = estimate_utc_offsets(case)
    default_off = table.get("default")
    out = []
    q = "SELECT * FROM recordings WHERE source_id=? AND kind IN ('clip','fragment')"
    if not include_duplicates:
        q += " AND duplicate_of IS NULL"
    for r in case.db.query(q + " ORDER BY id", (case.source_id,)):
        t = r["times"] or {}
        name_ts = parse_iso(t.get("name_ts_local"))
        event_ts = parse_ts(t.get("event_folder_local") or "")
        created, modified = parse_iso(t.get("fs_created")), parse_iso(t.get("fs_modified"))
        container = _to_utc_naive(parse_iso(t.get("container_utc")))
        mp4_created = _to_utc_naive(parse_iso(t.get("mp4_creation_utc")))
        created_utc = _to_utc_naive(created)
        duration = t.get("duration_s")
        dur_basis = "mp4_index" if duration else "assumed_nominal_60s"
        dur = float(duration) if duration else NOMINAL_CLIP_S

        start = basis = None
        confidence = 0.0
        off = offset_for(name_ts, table)
        if name_ts:
            start, basis, confidence = name_ts, "filename", 0.9
        else:
            guess_off = off if off is not None else default_off
            for utc, label, conf, back in ((mp4_created, "mp4_creation_time", 0.5, 0.0),
                                          (container, "container_timestamp_minus_duration", 0.4, dur),
                                          (created_utc, "fs_created_minus_duration", 0.3, dur)):
                if utc is not None:
                    start = utc + timedelta(minutes=guess_off or 0) - timedelta(seconds=back)
                    basis = label + ("" if guess_off is not None else "_utc_offset_unknown")
                    confidence = conf if guess_off is not None else conf / 2
                    off = guess_off
                    break
        end = start + timedelta(seconds=dur) if start else None

        issues: list[str] = []
        if name_ts and off is not None:
            start_utc = name_ts - timedelta(minutes=off)
            if container is not None:
                d = (container - start_utc).total_seconds()
                if d < -5:
                    issues.append(f"container timestamp is {-d:.0f}s before the start time in the file name")
                elif d > 20 * 60:
                    issues.append(f"container timestamp is {d / 60:.0f} min after the start time in the file name")
            if created_utc is not None and (created_utc - start_utc).total_seconds() < -5:
                issues.append("directory entry creation time precedes the start time in the file name")
            if mp4_created is not None and abs((mp4_created - start_utc).total_seconds()) > 120:
                issues.append(f"MP4 creation time differs from the file name by "
                              f"{(mp4_created - start_utc).total_seconds():+.0f}s")
        elif name_ts and off is None and (container or created_utc or mp4_created):
            issues.append("vehicle UTC offset could not be derived; UTC-based timestamps not cross-checked")
        # Vehicles write 'modified' with 2 s granularity and no sub-second part while 'created' has one,
        # so on genuine media modified routinely reads up to ~3 s before created. Only a larger lead is
        # worth reporting, and it is not an inconsistency: it is what a later copy looks like.
        if created and modified and created.tzinfo == modified.tzinfo:
            lead = (created - modified).total_seconds()
            if lead > MODIFIED_GRANULARITY_S:
                issues.append(f"directory entry was created {lead:.0f}s after the file's last modification "
                              "(the file was placed here after it was written: saved, decrypted or copied later)")
        if event_ts and name_ts and name_ts > event_ts + timedelta(minutes=2):
            issues.append("clip starts after the event time of its folder")

        out.append({
            "id": r["id"], "name": r["original_name"], "path": r["original_path"], "origin": r["origin"],
            "status": r["status"], "confidence": r["confidence"], "kind": r["kind"],
            "folder_kind": r["folder_kind"], "event_folder": r["event_folder"],
            "camera": r["camera"] or "unresolved", "encrypted": r["encrypted"],
            "decrypt_status": r["decrypt_status"], "offset": r["offset"], "size": r["size"],
            "start_local": start.isoformat() if start else None, "end_local": end.isoformat() if end else None,
            "start_basis": basis or "unresolved", "start_confidence": confidence,
            "duration_s": dur, "duration_basis": dur_basis, "utc_offset_minutes": off,
            "recording_start_name": t.get("name_ts_local"), "event_time_folder": t.get("event_folder_local"),
            "fs_created": t.get("fs_created"), "fs_modified": t.get("fs_modified"),
            "container_utc": t.get("container_utc"), "mp4_creation_utc": t.get("mp4_creation_utc"),
            "discrepancies": issues})
    out.sort(key=lambda e: (e["start_local"] is None, e["start_local"] or "", e["camera"]))
    return out


def query(entries: list[dict], start: Optional[datetime], end: Optional[datetime]) -> dict:
    """Recordings overlapping [start, end] (vehicle local time) plus those whose time is unresolved."""
    hits, unresolved = [], []
    for e in entries:
        if e["start_local"] is None:
            unresolved.append(e)
            continue
        s, f = datetime.fromisoformat(e["start_local"]), datetime.fromisoformat(e["end_local"])
        if (end is None or s <= end) and (start is None or f >= start):
            hits.append(e)
    return {"overlapping": hits, "unresolved": unresolved}


def analyse(entries: list[dict]) -> dict:
    """Gaps between consecutive clips and cameras missing from a time slot, per folder."""
    cameras = sorted({e["camera"] for e in entries if e["camera"] != "unresolved"})
    groups: dict[tuple, dict[str, dict]] = defaultdict(dict)
    for e in entries:
        if e["start_local"] is None or e["start_basis"] != "filename":
            continue
        slot = groups[(e["folder_kind"] or "unknown", e["event_folder"] or "")]
        slot.setdefault(e["start_local"], {"cameras": set(), "dur": 0.0})
        slot[e["start_local"]]["cameras"].add(e["camera"])
        slot[e["start_local"]]["dur"] = max(slot[e["start_local"]]["dur"], e["duration_s"])
    gaps, missing = [], []
    for (kind, folder), slots in sorted(groups.items()):
        starts = sorted(slots)
        for a, b in zip(starts, starts[1:]):
            expected = datetime.fromisoformat(a) + timedelta(seconds=slots[a]["dur"])
            gap = (datetime.fromisoformat(b) - expected).total_seconds()
            if gap > 5:
                gaps.append({"folder_kind": kind, "event_folder": folder, "after": a, "next": b,
                             "gap_seconds": round(gap, 1)})
        for s in starts:
            absent = [c for c in cameras if c not in slots[s]["cameras"]]
            if absent:
                missing.append({"folder_kind": kind, "event_folder": folder, "start_local": s,
                                "missing_cameras": absent})
    return {
        "cameras_seen": cameras, "recordings": len(entries),
        "unresolved_time": sum(1 for e in entries if e["start_local"] is None),
        "unresolved_camera": sum(1 for e in entries if e["camera"] == "unresolved"),
        "with_discrepancies": sum(1 for e in entries if e["discrepancies"]),
        "gaps": gaps, "missing_cameras": missing,
        "note": "A gap or missing camera means no recording for that slot was found on this medium. It is "
                "not evidence that nothing was recorded, nor that anything was deliberately deleted."}


CSV_FIELDS = ["id", "start_local", "end_local", "start_basis", "start_confidence", "duration_s", "duration_basis",
              "camera", "folder_kind", "event_folder", "origin", "status", "confidence", "encrypted",
              "decrypt_status", "name", "path", "offset", "size", "utc_offset_minutes", "recording_start_name",
              "event_time_folder", "fs_created", "fs_modified", "container_utc", "mp4_creation_utc", "discrepancies"]


def write_csv(entries: list[dict], path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS, extrasaction="ignore")
        w.writeheader()
        for e in entries:
            w.writerow({**e, "discrepancies": " | ".join(e["discrepancies"])})


def write_json(obj, path) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1, default=str)


def write_timeline(case: Case, out_dir=None, *, start: Optional[datetime] = None, end: Optional[datetime] = None,
                   include_duplicates: bool = False) -> dict:
    """Build the index, analyse it and write timeline.csv / timeline.json (plus the window, if one is given)."""
    entries = build(case, include_duplicates)
    out = Path(out_dir) if out_dir else case.dir / "reports"
    out.mkdir(parents=True, exist_ok=True)
    result = {"dir": str(out), "files": ["timeline.csv", "timeline.json"], "utc_offsets": estimate_utc_offsets(case),
              "analysis": analyse(entries), "entries": entries, "window": None}
    write_csv(entries, out / "timeline.csv")
    if start or end:
        found = query(entries, start, end)
        result["window"] = {"from": start.isoformat() if start else None, "to": end.isoformat() if end else None,
                            "time_basis": "vehicle local time", **found}
        write_csv(found["overlapping"] + found["unresolved"], out / "timeline_window.csv")
        result["files"].append("timeline_window.csv")
    write_json({k: v for k, v in result.items() if k not in ("dir", "files")}, out / "timeline.json")
    case.db.log("timeline", recordings=len(entries), window=bool(start or end),
                unresolved_time=result["analysis"]["unresolved_time"])
    return result
