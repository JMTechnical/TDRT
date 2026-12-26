"""Score a processed case against a scenario's ground truth.

Used by the integration tests (as assertions) and by scripts/evaluate.py (as a report), so the
acceptance criteria and the published metrics come from the same matching logic.
"""
from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Optional

from tdrt.recordio import container_reader, plaintext_reader
from tdrt.timeline.index import build as build_timeline


def _read_all(read, size: int) -> bytes:
    out, pos = bytearray(), 0
    while pos < size:
        b = read(pos, min(8 << 20, size - pos))
        if not b:
            break
        out += b
        pos += len(b)
    return bytes(out)


def content_of(case, rec: dict) -> Optional[bytes]:
    """Viewable bytes of a recording (decrypted copy, recovered copy or in-source extents); None if still encrypted."""
    pr = plaintext_reader(case.dir, case.src, rec)
    if pr is None:
        return None
    read, size, close, _ = pr
    try:
        return _read_all(read, size)
    finally:
        close()


def as_found(case, rec: dict) -> bytes:
    read, size, close = container_reader(case.dir, case.src, rec)
    try:
        return _read_all(read, size)
    finally:
        close()


def sha(b: Optional[bytes]) -> Optional[str]:
    return hashlib.sha256(b).hexdigest() if b is not None else None


def match(case, truth: dict) -> dict:
    """{object id: recording row or None}, matched on physical offset and expected origin."""
    recs = case.db.query("SELECT * FROM recordings WHERE source_id=? ORDER BY id", (case.source_id,))
    out = {}
    for obj in truth["objects"]:
        cands = [r for r in recs if r["offset"] == obj["image_offset"] and r["origin"] == obj["expect"]["origin"]]
        if obj["path"] and obj["state"] != "orphan":
            cands = [r for r in cands if r["original_path"] == obj["path"]] or cands
        out[obj["id"]] = cands[0] if cands else None
    return out


def score(case, truth: dict) -> dict:
    matched = match(case, truth)
    by_id = {o["id"]: o for o in truth["objects"]}
    timeline = {e["id"]: e for e in build_timeline(case, include_duplicates=True)}
    offset_min = truth["utc_offset_minutes"]
    res = {"objects": len(by_id), "found": 0, "exact_expected": 0, "exact_recovered": 0, "partial_expected": 0,
           "partial_correct": 0, "status_correct": 0, "origin_correct": 0, "time_expected": 0, "time_correct": 0,
           "time_errors_s": [], "telemetry_frames_expected": 0, "telemetry_frames_extracted": 0, "failures": []}

    for oid, obj in by_id.items():
        rec, exp = matched[oid], obj["expect"]
        if rec is None:
            res["failures"].append(f"{oid}: not found")
            continue
        res["found"] += 1
        res["origin_correct"] += rec["origin"] == exp["origin"]
        if rec["status"] == exp["status"]:
            res["status_correct"] += 1
        else:
            res["failures"].append(f"{oid}: status {rec['status']}, expected {exp['status']}")
        data = content_of(case, rec)
        if exp["outcome"] in ("exact", "duplicate"):
            res["exact_expected"] += 1
            if sha(data) == obj["content_sha256"]:
                res["exact_recovered"] += 1
            else:
                res["failures"].append(f"{oid}: content differs from ground truth")
        elif exp["outcome"] == "partial":
            res["partial_expected"] += 1
            want = exp.get("decrypted_sha256") or exp.get("recovered_sha256")
            got_missing = sorted([m[0], m[1]] for m in rec["missing"] or [])
            if got_missing == sorted(exp["missing"]) and sha(data) == want:
                res["partial_correct"] += 1
            else:
                res["failures"].append(f"{oid}: partial recovery wrong (missing={got_missing}, expected {exp['missing']})")
        elif exp["outcome"] in ("no_key", "vehicle_only"):
            if data is not None or sha(as_found(case, rec)) != obj["on_disk_sha256"]:
                res["failures"].append(f"{oid}: expected to stay encrypted with its container intact")

        entry = timeline.get(rec["id"])
        if obj["kind"] == "clip" and entry:
            truth_start = obj["start_local"]
            if truth_start:
                res["time_expected"] += 1
                res["time_correct"] += entry["start_local"] == truth_start
                if entry["start_local"] != truth_start:
                    res["failures"].append(f"{oid}: start {entry['start_local']}, expected {truth_start}")
            elif entry["start_local"] and obj.get("mp4_creation_utc"):
                # no name survives: compare the estimate with the clip's true start (its MP4 creation time)
                true_local = datetime.fromisoformat(obj["mp4_creation_utc"]).replace(tzinfo=None)
                est = datetime.fromisoformat(entry["start_local"])
                res["time_errors_s"].append(round(abs((est - true_local).total_seconds() - offset_min * 60), 1))
        if obj.get("telemetry_frames") and exp["outcome"] in ("exact", "duplicate"):
            holder = rec  # a byte-identical duplicate is examined once, through its primary
            if rec["duplicate_of"]:
                holder = case.db.one("SELECT telemetry FROM recordings WHERE id=?", (rec["duplicate_of"],))
            res["telemetry_frames_expected"] += obj["telemetry_frames"]
            res["telemetry_frames_extracted"] += (holder.get("telemetry") or {}).get("frames_with_telemetry", 0)

    # false positives: anything presented as a confirmed clip must be byte-identical to a planted object
    known = {o["content_sha256"] for o in by_id.values()}
    matched_ids = {r["id"] for r in matched.values() if r}
    recs = case.db.query("SELECT * FROM recordings WHERE source_id=?", (case.source_id,))
    res["false_confirmed"] = [r["id"] for r in recs if r["status"] == "confirmed" and r["kind"] == "clip"
                              and sha(content_of(case, r)) not in known and r["encrypted"] != 1]
    aliases = {a["path"] for a in truth.get("aliases", [])}
    res["unexpected_recordings"] = [
        r["id"] for r in recs if r["id"] not in matched_ids and r["kind"] in ("clip", "fragment", "event", "thumb")
        and r["original_path"] not in aliases]
    res["recovery_rate"] = res["exact_recovered"] / res["exact_expected"] if res["exact_expected"] else None
    res["partial_rate"] = res["partial_correct"] / res["partial_expected"] if res["partial_expected"] else None
    res["time_accuracy"] = res["time_correct"] / res["time_expected"] if res["time_expected"] else None
    return res
