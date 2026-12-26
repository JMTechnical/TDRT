"""Batch decryption workflow over a case: keys -> local decryption -> structural validation.

Three outcomes are tracked separately for every encrypted recording:
  key_status       not_requested | available | unavailable: <reason> | vehicle_only | header_unusable
  decrypt_status   ok | partial (<n> pages lost) | failed: <reason>
  validation       result of video.mp4.validate() on the decrypted bytes
"""
from __future__ import annotations

import hashlib
import logging
import shutil
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable, Optional

from ..encryption.container import HEADER_PROBE, PAGE, PAYLOAD_OFFSET, parse_header
from ..engine import Case
from ..recordio import FileReader, container_reader
from ..tesla import VIN_RE
from ..util import human_size
from ..video import mp4
from .decryptor import decrypt_container, decrypt_pages
from .keys import TOKEN_ENV, AuthError, KeyServiceError, KeyStore, TeslaKeyClient

log = logging.getLogger("tdrt.decrypt")


def keystore_path(case: Case) -> Path:
    return case.dir / "keys" / "keystore.json"


def _safe_name(rec: dict) -> str:
    name = rec["original_name"] or f"recording_{rec['id']}.mp4"
    return f"{rec['id']:06d}_{''.join(c if c.isalnum() or c in '._-' else '_' for c in name)}"


def _decrypt_one(case: Case, rec: dict, key: bytes) -> dict:
    """Decrypt one recording to <case>/decrypted/. Returns the column updates for its row."""
    read, size, close = container_reader(case.dir, case.src, rec)
    rel = Path("decrypted") / _safe_name(rec)
    dest = case.dir / rel
    try:
        hdr = parse_header(read(0, HEADER_PROBE))
        if hdr is None or not hdr.layout_known:
            return {"decrypt_status": "failed: container header unreadable or unrecognised layout"}
        first = decrypt_pages(key, read(PAYLOAD_OFFSET, PAGE), 0)
        is_clip = first[4:8] == b"ftyp"
        if rec["kind"] == "clip" and not is_clip:
            return {"decrypt_status": "failed: key does not yield an MP4 header (wrong key or damaged first page)"}
        missing = [(m[0], m[1]) for m in (rec.get("missing") or [])]
        with open(dest, "wb") as out:
            info = decrypt_container(read, hdr, key, out, available=size, missing=missing)
        h = hashlib.sha256()
        with open(dest, "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                h.update(block)
        cols: dict = {"decrypted_path": rel.as_posix(), "decrypted_sha256": h.hexdigest(),
                      "decrypt_status": "ok" if info["complete"] else f"partial ({info['pages_lost']} of "
                                                                      f"{info['pages_total']} pages lost)"}
        times = dict(rec.get("times") or {})
        if is_clip:
            cols["kind"] = "clip"  # a container whose type was unknown until decrypted
            fr = FileReader(dest)
            try:
                v = mp4.validate(fr.read, fr.size)
            finally:
                fr.close()
            v["decrypt"] = info
            cols["validation"] = v
            times.update(mp4_creation_utc=v.get("creation_time"), duration_s=v.get("duration_s"))
            cols["times"] = times
            good = v["status"] == "valid" and info["complete"]
            cols["status"] = "confirmed" if good else "partial"
            cols["confidence"] = 1.0 if good and rec["origin"] == "active" else 0.95 if good else 0.3
        else:
            cols["status"] = "confirmed" if info["complete"] else "partial"
            cols["confidence"] = 0.9 if info["complete"] else 0.3
        return cols
    except OSError as e:
        if dest.exists():
            dest.unlink()
        return {"decrypt_status": f"failed: {e}"}
    finally:
        close()


def decrypt_case(case: Case, *, token: Optional[str] = None, vin: Optional[str] = None, workers: int = 4,
                 only_ids: Optional[list[int]] = None, import_keys: Optional[str] = None, store_keys: bool = True,
                 redo: bool = False, base_url: Optional[str] = None, allow_non_tesla_host: bool = False,
                 batch_size: int = 20, keys_only: bool = False,
                 progress: Optional[Callable[[str], None]] = None) -> dict:
    """``keys_only`` fetches and stores the keys without decrypting: tokens last hours, keys do not
    expire, so the (large, slow) decryption can then be run later, offline, with no token."""
    say = progress or (lambda m: None)
    if vin and not VIN_RE.match(vin):
        raise ValueError("VIN must be 17 characters (letters except I, O, Q, and digits)")
    db = case.db
    stats = {"encrypted_recordings": 0, "vehicle_only": 0, "header_unusable": 0, "duplicates_skipped": 0,
             "keys_already_stored": 0, "keys_fetched": 0, "keys_unavailable": 0, "keys_not_requested": 0,
             "decrypted_ok": 0, "decrypted_partial": 0, "decrypt_failed": 0, "validated_ok": 0,
             "already_done": 0, "vins": []}
    store = KeyStore(keystore_path(case) if store_keys else None)
    if import_keys:
        say(f"imported {store.import_raw(import_keys)} keys")
        if store_keys:
            store.save()

    where = "source_id=? AND encrypted=1 AND status!='unrecoverable'"
    params: list = [case.source_id]
    if only_ids:
        where += f" AND id IN ({','.join('?' * len(only_ids))})"
        params += only_ids
    rows = db.query(f"SELECT * FROM recordings WHERE {where} ORDER BY id", params)
    stats["encrypted_recordings"] = len(rows)

    todo: list[tuple[dict, object]] = []
    vins: set[str] = set()
    for rec in rows:
        if rec["duplicate_of"]:
            stats["duplicates_skipped"] += 1
            continue
        done = rec["decrypt_status"] == "ok" or str(rec["decrypt_status"] or "").startswith("partial")
        if done and not redo and rec["decrypted_path"] and (case.dir / rec["decrypted_path"]).exists():
            stats["already_done"] += 1
            continue
        read, _, close = container_reader(case.dir, case.src, rec)
        try:
            hdr = parse_header(read(0, HEADER_PROBE))
        finally:
            close()
        if hdr is None or not hdr.layout_known:
            db.update("recordings", rec["id"], commit=False, key_status="header_unusable")
            stats["header_unusable"] += 1
            continue
        if not hdr.key_block_present:
            db.update("recordings", rec["id"], commit=False, key_status="vehicle_only")
            stats["vehicle_only"] += 1
            continue
        if not (hdr.key_block_complete or (vin and hdr.cloud_material_present)):
            db.update("recordings", rec["id"], commit=False,
                      key_status="header_unusable" + (" (VIN unreadable; supply --vin)" if
                                                      hdr.cloud_material_present else ""))
            stats["header_unusable"] += 1
            continue
        if hdr.vin:
            vins.add(hdr.vin)
        todo.append((rec, hdr))
    db.commit()
    stats["vins"] = sorted(vins)

    need = {}
    for rec, hdr in todo:
        if hdr.file_id in store:
            stats["keys_already_stored"] += 1
        else:
            need.setdefault(hdr.file_id, hdr.api_item(None if hdr.vin else vin))
    errors: dict[str, str] = {}
    if need and token:
        kwargs = {"batch_size": batch_size, "allow_non_tesla_host": allow_non_tesla_host}
        if base_url:
            kwargs["base_url"] = base_url
        try:
            client = TeslaKeyClient(token, **kwargs)
            say(f"requesting {len(need)} keys from {client.base_url} (header metadata only; no video leaves "
                "this machine)")
            results = client.fetch(need.values(), progress=lambda d, t: say(f"keys: {d}/{t}"))
        except (AuthError, KeyServiceError) as e:
            results = {}
            stats["key_service_error"] = str(e)
            say(f"key service: {e}")
        for fid, r in results.items():
            if "key" in r:
                store.add(fid, r["key"])
                stats["keys_fetched"] += 1
            else:
                errors[fid] = r["error"]
        if store_keys:
            store.save()

    jobs = []
    for rec, hdr in todo:
        key = store.get(hdr.file_id)
        if key is None:
            if hdr.file_id in errors:
                db.update("recordings", rec["id"], commit=False, key_status=f"unavailable: {errors[hdr.file_id]}"[:200])
                stats["keys_unavailable"] += 1
            else:
                db.update("recordings", rec["id"], commit=False, key_status="not_requested")
                stats["keys_not_requested"] += 1
            continue
        db.update("recordings", rec["id"], commit=False, key_status="available")
        jobs.append((rec, key))
    db.commit()
    stats["keys_available"] = len(jobs)
    if keys_only:
        stats["keys_only"] = True
        db.log("decrypt", **{k: v for k, v in stats.items() if k != "vins"}, vehicles=len(stats["vins"]))
        return stats
    wanted = sum(hdr.plaintext_size for rec, hdr in todo if store.get(hdr.file_id) is not None)
    free = shutil.disk_usage(case.dir).free
    if wanted + (1 << 30) > free:
        raise RuntimeError(
            f"decrypting {len(jobs)} recordings needs about {human_size(wanted)} in {case.dir}, but only "
            f"{human_size(free)} is free. Free some space, or decrypt selected recordings (tdrt decrypt --id N). "
            "The keys already fetched are stored, so no token is needed to continue later.")

    done = 0
    with ThreadPoolExecutor(max(1, workers)) as pool:
        futures = {pool.submit(_decrypt_one, case, rec, key): rec for rec, key in jobs}
        for fut in as_completed(futures):
            rec = futures[fut]
            cols = fut.result()
            db.update("recordings", rec["id"], **cols)
            st = cols.get("decrypt_status", "")
            if st == "ok":
                stats["decrypted_ok"] += 1
            elif st.startswith("partial"):
                stats["decrypted_partial"] += 1
            else:
                stats["decrypt_failed"] += 1
            if (cols.get("validation") or {}).get("status") == "valid":
                stats["validated_ok"] += 1
            done += 1
            if done % 25 == 0 or done == len(jobs):
                say(f"decrypted {done}/{len(jobs)}")

    # entries that are the same physical file (moved/copied) share the primary's result
    for rec in db.query("SELECT id, duplicate_of FROM recordings WHERE source_id=? AND encrypted=1 "
                        "AND duplicate_of IS NOT NULL", (case.source_id,)):
        prim = db.one("SELECT key_status, decrypt_status, decrypted_path, decrypted_sha256, validation, status, "
                      "confidence FROM recordings WHERE id=?", (rec["duplicate_of"],))
        if prim and prim["decrypt_status"]:
            db.update("recordings", rec["id"], commit=False, **prim)
    db.commit()
    db.log("decrypt", **{k: v for k, v in stats.items() if k != "vins"}, vehicles=len(stats["vins"]))
    return stats


def have_token_hint() -> str:
    return ("To fetch keys, run 'tdrt decrypt --sign-in' (or use 'Sign in to Tesla' in the GUI): Tesla's sign-in "
            "page opens in a separate browser window and the token from that session is used. Sign in with the "
            "account that owns the vehicle. Alternatively supply a token yourself via the "
            f"{TOKEN_ENV} environment variable, --token-file, or the hidden prompt (never as a command-line flag).")
