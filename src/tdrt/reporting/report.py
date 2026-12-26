"""Provenance records, investigation reports (JSON / CSV / HTML) and integrity audit."""
from __future__ import annotations

import base64
import csv
import json
from html import escape
from pathlib import Path
from typing import Optional

from .. import __version__
from ..acquisition.imager import hash_image
from ..engine import Case
from ..util import human_size, mask_vin, sha256_file, utc_now_iso

DISCLAIMER = ("The absence of a recording from this report means only that no recoverable trace of it was found "
              "on this medium. It is not evidence that a recording was never made, nor that one was deliberately "
              "deleted. Dashcam storage is a rolling buffer that the vehicle overwrites in normal operation.")

CLASSES = {
    "confirmed": "content verified (listed by the filesystem, or structure validated after recovery/decryption)",
    "partial": "some content recovered; ranges are missing, overwritten or failed validation",
    "unverified": "candidate located but its content could not be verified (e.g. still encrypted)",
    "unrecoverable": "evidence that the file existed, but its content is no longer on the medium",
}


def _clusters(case: Case, rec: dict) -> list:
    """Cluster runs [first, count] for a recording's byte extents, when it lies inside an exFAT volume."""
    out = []
    vols = [(v, case.exfat(v)) for v in case.volumes() if v["fs_type"] == "exfat"]
    for off, n in rec.get("extents") or []:
        for vol, fs in vols:
            if fs and vol["offset"] <= off < vol["offset"] + vol["size"]:
                first = fs.offset_to_cluster(off - vol["offset"])
                if first is not None:
                    out.append([first, -(-n // fs.cluster_size)])
                break
    return out


def provenance_records(case: Case, mask: bool = True) -> list[dict]:
    sid = case.source_id
    src = case.source
    records = []
    for r in case.db.query("SELECT * FROM recordings WHERE source_id=? ORDER BY id", (sid,)):
        c = r["container"] if isinstance(r["container"], dict) else {}
        v = r["validation"] if isinstance(r["validation"], dict) else {}
        t = r["times"] or {}
        vin = c.get("vin")
        records.append({
            "recording_id": r["id"],
            "classification": r["status"],
            "confidence": r["confidence"],
            "source_image": src["path"], "source_sha256": src["sha256"],
            "physical_offset": r["offset"], "byte_extents": r["extents"], "clusters": _clusters(case, r),
            "original_path": r["original_path"] or None, "original_name": r["original_name"],
            "kind": r["kind"], "origin": r["origin"], "recovery_method": r["method"],
            "folder_kind": r["folder_kind"], "event_folder": r["event_folder"],
            "camera": r["camera"] or "unresolved",
            "original_size": r["size"], "recovered_size": r["recovered_size"],
            "recovered_path": r["recovered_path"], "recovered_sha256": r["recovered_sha256"],
            "encryption": {None: "unknown", 0: "not encrypted", 1: "encrypted"}[r["encrypted"]],
            "vin": mask_vin(vin) if mask else vin,
            "key_status": r["key_status"], "decryption_status": r["decrypt_status"],
            "decrypted_path": r["decrypted_path"], "decrypted_sha256": r["decrypted_sha256"],
            "video_validation": v.get("status"), "validation_problems": v.get("problems"),
            "video": v.get("video"), "decode_test": v.get("decode"),
            "timestamps": {
                "recording_start_from_name_local": {"value": t.get("name_ts_local"), "confidence": "high"},
                "event_time_from_folder_local": {"value": t.get("event_folder_local"), "confidence": "high"},
                "fs_created": {"value": t.get("fs_created"), "confidence": "medium"},
                "fs_modified": {"value": t.get("fs_modified"), "confidence": "medium"},
                "fs_accessed": {"value": t.get("fs_accessed"), "confidence": "low"},
                "container_key_block_utc": {"value": t.get("container_utc"), "confidence": "medium"},
                "mp4_creation_utc": {"value": t.get("mp4_creation_utc"), "confidence": "medium"},
                "duration_s": {"value": t.get("duration_s"), "confidence": "high" if t.get("duration_s") else None},
            },
            "missing_or_overwritten": r["missing"] or [],
            "repair": r["repair"], "telemetry": r["telemetry"],
            "duplicate_of": r["duplicate_of"], "notes": r["notes"],
        })
    return records


def summary(case: Case) -> dict:
    sid = case.source_id
    src = case.source
    acq = ((src.get("details") or {}).get("acquisition") or {})
    def grp(col, where="1=1"):
        return {str(r["k"]): r["n"] for r in case.db.query(
            f"SELECT {col} AS k, COUNT(*) AS n FROM recordings WHERE source_id=? AND {where} GROUP BY {col}", (sid,))}
    vols = [{"offset": v["offset"], "size": v["size"], "fs_type": v["fs_type"], "details": v["details"]}
            for v in case.volumes()]
    return {
        "tool": f"tdrt {__version__}", "generated": utc_now_iso(),
        "source": {"path": src["path"], "kind": src["kind"], "size": src["size"], "sha256": src["sha256"],
                   "hash_origin": (src.get("details") or {}).get("hash_origin") or
                   ("acquisition (tdrt image)" if src["sha256"] else None),
                   "acquired_from": acq.get("source"), "acquisition_started": acq.get("started"),
                   "acquisition_finished": acq.get("finished"), "unreadable_ranges": acq.get("bad_ranges"),
                   "verification": acq.get("verification")},
        "volumes": vols,
        "candidates": {r["kind"]: r["n"] for r in case.db.query(
            "SELECT kind, COUNT(*) AS n FROM candidates WHERE source_id=? GROUP BY kind", (sid,))},
        "recordings_by_classification": grp("status"),
        "recordings_by_origin": grp("origin"),
        "clips_by_classification": grp("status", "kind='clip' AND duplicate_of IS NULL"),
        "clips_by_origin": grp("origin", "kind='clip' AND duplicate_of IS NULL"),
        "clips_by_encryption": grp("encrypted", "kind='clip' AND duplicate_of IS NULL"),
        "clips_by_key_status": grp("key_status", "kind='clip' AND duplicate_of IS NULL AND encrypted=1"),
        "clips_by_decrypt_status": grp("decrypt_status", "kind='clip' AND duplicate_of IS NULL AND encrypted=1"),
        "duplicates": case.db.one("SELECT COUNT(*) AS n FROM recordings WHERE source_id=? AND duplicate_of "
                                  "IS NOT NULL", (sid,))["n"],
        "classification_meaning": CLASSES, "disclaimer": DISCLAIMER,
    }


_CSV_FIELDS = ["recording_id", "classification", "confidence", "origin", "recovery_method", "kind", "original_path",
               "original_name", "folder_kind", "event_folder", "camera", "physical_offset", "original_size",
               "recovered_size", "recovered_path", "recovered_sha256", "encryption", "vin", "key_status",
               "decryption_status", "decrypted_path", "decrypted_sha256", "video_validation", "duplicate_of",
               "missing_bytes", "start_from_name_local", "fs_created", "container_utc", "mp4_creation_utc",
               "duration_s", "repair_operations", "notes"]


def _flat(p: dict) -> dict:
    ts = p["timestamps"]
    return {**p, "missing_bytes": sum(m[1] for m in p["missing_or_overwritten"]),
            "start_from_name_local": ts["recording_start_from_name_local"]["value"],
            "fs_created": ts["fs_created"]["value"], "container_utc": ts["container_key_block_utc"]["value"],
            "mp4_creation_utc": ts["mp4_creation_utc"]["value"], "duration_s": ts["duration_s"]["value"],
            "repair_operations": "; ".join(o["operation"] for o in (p["repair"] or {}).get("operations", []))}


def _html(summ: dict, records: list[dict]) -> str:
    def table(d: dict) -> str:
        return "<table>" + "".join(f"<tr><th>{escape(str(k))}</th><td>{escape(str(v))}</td></tr>"
                                   for k, v in d.items()) + "</table>"
    s = summ["source"]
    rows = []
    for p in records:
        f = _flat(p)
        rows.append(
            f"<tr class='{escape(p['classification'])}'><td>{p['recording_id']}</td><td>{escape(p['classification'])}"
            f"</td><td>{escape(p['origin'])}</td><td>{escape(p['original_path'] or p['original_name'] or '')}</td>"
            f"<td>{escape(p['camera'])}</td><td>{escape(str(f['start_from_name_local'] or 'unresolved'))}</td>"
            f"<td>{p['physical_offset']}</td><td>{p['original_size']}</td><td>{escape(p['encryption'])}</td>"
            f"<td>{escape(str(p['key_status'] or ''))}</td><td>{escape(str(p['decryption_status'] or ''))}</td>"
            f"<td>{escape(str(p['video_validation'] or ''))}</td><td>{f['missing_bytes']}</td>"
            f"<td>{escape(str(p['recovery_method'] or ''))}</td>"
            f"<td>{escape((p['recovered_sha256'] or p['decrypted_sha256'] or '')[:16])}</td>"
            f"<td>{escape(str(p['notes'] or ''))}</td></tr>")
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>TDRT investigation report</title>
<style>body{{font:14px/1.4 system-ui,sans-serif;margin:24px}}table{{border-collapse:collapse;margin:8px 0 20px}}
th,td{{border:1px solid #ccc;padding:3px 8px;text-align:left;vertical-align:top}}th{{background:#f3f3f3}}
tr.partial td{{background:#fff7e0}}tr.unverified td{{background:#eef4ff}}tr.unrecoverable td{{background:#fdeaea}}
.note{{border-left:4px solid #888;padding:6px 12px;background:#f7f7f7;max-width:70em}}
#recs{{font-size:12px}}</style></head><body>
<h1>Tesla Dashcam Recovery Toolkit &mdash; investigation report</h1>
<p>{escape(summ['tool'])}, generated {escape(summ['generated'])}</p>
<p class="note">{escape(summ['disclaimer'])}</p>
<h2>Source</h2>{table({'image': s['path'], 'size': f"{s['size']} bytes ({human_size(s['size'])})",
                       'SHA-256': s['sha256'], 'hash recorded': s['hash_origin'], 'acquired from': s['acquired_from'],
                       'acquisition': f"{s['acquisition_started']} to {s['acquisition_finished']}",
                       'unreadable ranges': len(s['unreadable_ranges'] or []),
                       'image matches source on re-read': (s['verification'] or {}).get('image_matches_source')})}
<h2>Classification</h2>{table(summ['classification_meaning'])}
<h2>Video clips (duplicates excluded)</h2>
<h3>By classification</h3>{table(summ['clips_by_classification'])}
<h3>By origin</h3>{table(summ['clips_by_origin'])}
<h3>Key availability (encrypted clips)</h3>{table(summ['clips_by_key_status'])}
<h3>Decryption result (encrypted clips)</h3>{table(summ['clips_by_decrypt_status'])}
<h2>Raw-scan candidates</h2>{table(summ['candidates'])}
<h2>Recordings ({len(records)})</h2>
<table id="recs"><tr><th>id</th><th>class</th><th>origin</th><th>original path / name</th><th>camera</th>
<th>start (name, local)</th><th>offset</th><th>size</th><th>encryption</th><th>key</th><th>decryption</th>
<th>validation</th><th>missing bytes</th><th>method</th><th>sha256</th><th>notes</th></tr>
{''.join(rows)}</table></body></html>"""


def write_reports(case: Case, out_dir: Optional[str] = None, mask: bool = True) -> dict:
    out = Path(out_dir) if out_dir else case.dir / "reports"
    out.mkdir(parents=True, exist_ok=True)
    records = provenance_records(case, mask)
    summ = summary(case)
    (out / "summary.json").write_text(json.dumps(summ, indent=1, default=str), encoding="utf-8")
    (out / "provenance.json").write_text(json.dumps(records, indent=1, default=str), encoding="utf-8")
    with open(out / "provenance.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=_CSV_FIELDS, extrasaction="ignore")
        w.writeheader()
        for p in records:
            w.writerow(_flat(p))
    (out / "report.html").write_text(_html(summ, records), encoding="utf-8")
    case.db.log("report", out=str(out), recordings=len(records))
    return {"dir": str(out), "files": ["summary.json", "provenance.json", "provenance.csv", "report.html"],
            "recordings": len(records), "summary": summ}


def audit(case: Case, rehash_image: bool = False, progress=None) -> dict:
    """Re-verify every stored hash and check that no key material leaked into the database or logs."""
    res = {"checked_at": utc_now_iso(), "files_checked": 0, "files_ok": 0, "problems": [], "warnings": []}
    case.source_id
    src = case.source
    p = Path(src["path"])
    if src["kind"] == "image":
        if not p.exists():
            res["problems"].append(f"source image missing: {p}")
        elif p.stat().st_size != src["size"]:
            res["problems"].append("source image size differs from the registered size")
        elif rehash_image and src["sha256"]:
            digest = hash_image(p, progress=progress)
            res["image_sha256_matches"] = digest == src["sha256"]
            if digest != src["sha256"]:
                res["problems"].append("source image SHA-256 no longer matches the registered hash")
        if not src["sha256"]:
            res["warnings"].append("source has no recorded hash (image not created by 'tdrt image'); "
                                   "run 'tdrt inspect --hash' to record one")
        elif (src.get("details") or {}).get("hash_origin"):
            res["warnings"].append("source hash was computed when the image was registered, not during "
                                   "acquisition; it cannot show whether the image matches the original device")
    else:
        res["warnings"].append("source is a live device, not an image; its content cannot be re-verified later")
    for r in case.db.query("SELECT id, recovered_path, recovered_sha256, decrypted_path, decrypted_sha256, "
                           "duplicate_of FROM recordings WHERE source_id=?", (case.source_id,)):
        pairs = [(r["recovered_path"], r["recovered_sha256"])]
        if not r["duplicate_of"]:
            pairs.append((r["decrypted_path"], r["decrypted_sha256"]))
        for rel, digest in pairs:
            if not rel:
                continue
            res["files_checked"] += 1
            f = case.dir / rel
            if not f.exists():
                res["problems"].append(f"recording {r['id']}: {rel} is missing")
            elif digest and sha256_file(f) != digest:
                res["problems"].append(f"recording {r['id']}: {rel} hash mismatch")
            else:
                res["files_ok"] += 1
    ks = case.dir / "keys" / "keystore.json"
    secrets: list[str] = []
    if ks.exists():
        for b64 in json.loads(ks.read_text(encoding="utf-8")).get("keys", {}).values():
            secrets += [b64, base64.b64decode(b64).hex()]
    leaks = 0
    haystacks = [f for f in (case.dir / "logs").glob("*") if f.is_file()] + \
                [f for f in (case.dir / "reports").glob("*") if f.is_file()]
    for f in haystacks:
        text = f.read_text(encoding="utf-8", errors="replace")
        leaks += sum(1 for s in secrets if s in text)
        if "Bearer " in text and "Authorization: Bearer'" not in text:
            res["problems"].append(f"{f.name} contains what looks like a bearer token")
    if secrets:
        dump = "\n".join(str(row) for row in case.db.conn.execute(
            "SELECT container, notes, validation, key_status FROM recordings").fetchall())
        leaks += sum(1 for s in secrets if s in dump)
    res["keys_in_keystore"] = len(secrets) // 2
    res["key_material_outside_keystore"] = leaks
    if leaks:
        res["problems"].append("key material found outside the keystore")
    res["ok"] = not res["problems"]
    case.db.log("audit", ok=res["ok"], files_checked=res["files_checked"], problems=len(res["problems"]))
    return res
