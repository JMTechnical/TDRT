"""Case-level video phases: validation, duplicate detection, repair. Originals are never modified;
repaired / reconstructed outputs go to <case>/repaired/ with a record of every operation."""
from __future__ import annotations

import hashlib
import logging
import statistics
import struct
from pathlib import Path
from typing import Callable, Optional

from ..engine import Case
from ..recordio import ExtentReader, FileReader, plaintext_path, plaintext_reader
from . import ffmpeg, mp4
from .h264 import chain_to_annexb, parameter_sets_in, parse_sps, scan_chains

log = logging.getLogger("tdrt.video")

ORIGIN_RANK = {"active": 0, "deleted": 1, "orphan_dirent": 2, "carved": 3}
# First 40 bytes of every genuine Tesla clip examined: ftyp(mp42; mp42 mp41 isom iso2) + empty free box
TESLA_HEAD = bytes.fromhex("00000020667479706d703432000000006d7034326d70343169736f6d69736f32"
                           "0000000866726565")


def _safe(rec: dict) -> str:
    name = rec["original_name"] or "recording"
    return f"{rec['id']:06d}_{''.join(c if c.isalnum() or c in '._-' else '_' for c in name)}"


def ensure_file(case: Case, rec: dict) -> Optional[Path]:
    """A file on disk holding the viewable content; plain recordings still only in the source are extracted."""
    p = plaintext_path(case.dir, rec)
    if p or rec.get("encrypted") or not rec.get("extents"):
        return p
    rel = Path("recovered") / rec["origin"] / _safe(rec)
    dest = case.dir / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256()
    with open(dest, "wb") as f:
        n = ExtentReader(case.src, rec["extents"], rec.get("missing")).copy_to(f, hasher=h)
    case.db.update("recordings", rec["id"], recovered_path=rel.as_posix(), recovered_sha256=h.hexdigest(),
                   recovered_size=n)
    rec.update(recovered_path=rel.as_posix(), recovered_sha256=h.hexdigest(), recovered_size=n)
    return dest


def _viewable(case: Case, where: str = "", params: tuple = ()) -> list[dict]:
    # encrypted IS NULL: the head is gone so the type is unknown; any video still in it is found by content
    return case.db.query(
        "SELECT * FROM recordings WHERE source_id=? AND status!='unrecoverable' AND "
        "(encrypted IS NULL OR encrypted=0 OR decrypted_path IS NOT NULL) " + where + " ORDER BY id",
        (case.source_id, *params))


def validate_case(case: Case, *, decode: bool = False, thumbs: bool = False, redo: bool = False,
                  progress: Optional[Callable[[str], None]] = None) -> dict:
    say = progress or (lambda m: None)
    stats = {"checked": 0, "valid": 0, "truncated": 0, "no_moov": 0, "corrupt": 0, "not_mp4": 0,
             "decode_tested": 0, "decode_ok": 0, "thumbnails": 0, "ffmpeg": ffmpeg.version()}
    rows = _viewable(case, "AND kind='clip'")
    for i, rec in enumerate(rows):
        if i % 100 == 0:
            say(f"validating {i}/{len(rows)}")
        pr = plaintext_reader(case.dir, case.src, rec)
        if pr is None:
            continue
        read, size, close, label = pr
        try:
            v = rec.get("validation") or {}
            if redo or "status" not in v:
                keep = {k: v[k] for k in ("decrypt",) if k in v}
                v = {**mp4.validate(read, size), **keep}
            if "content_sha256" not in v:
                h = hashlib.sha256()
                pos = 0
                while pos < size:
                    b = read(pos, min(4 << 20, size - pos))
                    if not b:
                        break
                    h.update(b)
                    pos += len(b)
                v["content_sha256"] = h.hexdigest()
        finally:
            close()
        v["content_from"] = label
        if (decode or thumbs) and ffmpeg.available():
            path = ensure_file(case, rec)
            if path and decode and (redo or "decode" not in v):
                v["decode"] = ffmpeg.decode_test(path)
                stats["decode_tested"] += 1
                stats["decode_ok"] += bool(v["decode"].get("ok"))
            if path and thumbs:
                rel = Path("thumbs") / f"{rec['id']:06d}.jpg"
                if (case.dir / rel).exists() or ffmpeg.thumbnail(path, case.dir / rel):
                    v["thumbnail"] = rel.as_posix()
                    stats["thumbnails"] += 1
        stats["checked"] += 1
        stats[v["status"]] = stats.get(v["status"], 0) + 1
        times = dict(rec.get("times") or {})
        # keep what an earlier phase established (e.g. from a carved index) when this copy no longer parses
        times.update({k: val for k, val in (("mp4_creation_utc", v.get("creation_time")),
                                            ("duration_s", v.get("duration_s"))) if val is not None})
        cols = {"validation": v, "times": times}
        decode_bad = "decode" in v and v["decode"].get("available") and not v["decode"].get("ok")
        incomplete = bool(rec.get("missing")) or (rec.get("decrypt_status") or "ok") != "ok"
        if v["status"] == "valid" and not incomplete and not decode_bad:
            cols["status"] = "confirmed"
            cols["confidence"] = 1.0 if rec["origin"] == "active" else 0.95
        elif rec["origin"] != "active" or v["status"] != "valid":
            cols["status"], cols["confidence"] = "partial", 0.3
        case.db.update("recordings", rec["id"], commit=False, **cols)
    case.db.commit()
    stats["duplicates"] = dedupe(case)
    case.db.log("validate", **stats)
    return stats


def dedupe(case: Case) -> int:
    """Mark recordings whose content is byte-identical (same container header or same plaintext hash)."""
    groups: dict[str, list[dict]] = {}
    for r in case.db.query("SELECT id, origin, encrypted, container, validation, recovered_sha256, "
                           "decrypted_sha256, duplicate_of, missing, decrypt_status FROM recordings "
                           "WHERE source_id=?", (case.source_id,)):
        keys = []
        c, v = r["container"] or {}, r["validation"] or {}
        if r["encrypted"] and isinstance(c, dict) and c.get("header_sha256"):
            keys.append("hdr:" + c["header_sha256"])
        plain = r["decrypted_sha256"] or (isinstance(v, dict) and v.get("content_sha256")) or \
            (None if r["encrypted"] else r["recovered_sha256"])
        # a hash over zero-filled gaps identifies the gaps, not the recording
        complete = not r["missing"] and (r["decrypt_status"] or "ok") == "ok"
        if plain and complete:
            keys.append("sha:" + plain)
        for k in keys:
            groups.setdefault(k, []).append(r)
    marked = 0
    for members in groups.values():
        if len(members) < 2:
            continue
        members.sort(key=lambda r: (ORIGIN_RANK.get(r["origin"], 9), r["id"]))
        primary = members[0]["id"]
        for m in members[1:]:
            if m["duplicate_of"] is None and m["id"] != primary:
                case.db.update("recordings", m["id"], commit=False, duplicate_of=primary)
                m["duplicate_of"] = primary
                marked += 1
    case.db.commit()
    return marked


def reference_streams(case: Case) -> list[dict]:
    """Distinct H.264 parameter sets (with frame rate) seen in intact recordings of this case."""
    seen: dict[bytes, dict] = {}
    for rec in _viewable(case, "AND kind='clip' AND duplicate_of IS NULL"):
        v = rec.get("validation") or {}
        if v.get("status") != "valid":
            continue
        pr = plaintext_reader(case.dir, case.src, rec)
        if pr is None:
            continue
        read, size, close, _ = pr
        try:
            box = next((b for b in v["boxes"] if b["type"] == "moov"), None)
            moov = mp4.parse_moov(read(box["offset"], box["size"])) if box else None
        finally:
            close()
        trk = moov.video if moov else None
        if not trk or not trk.sps or not trk.pps:
            continue
        entry = seen.setdefault(trk.sps[0] + b"|" + trk.pps[0], {
            "sps": trk.sps[0], "pps": trk.pps[0], "width": trk.width, "height": trk.height, "fps": [],
            "from_recording": rec["id"]})
        if trk.fps:
            entry["fps"].append(trk.fps)
        if len(seen) >= 12 and all(len(e["fps"]) >= 5 for e in seen.values()):
            break
    for e in seen.values():
        e["fps"] = round(statistics.median(e["fps"]), 3) if e["fps"] else None
    return list(seen.values())


def _rebuild_head(src_path: Path, dest: Path, carve: dict) -> Optional[dict]:
    """moov-tail carve: restore the fixed 48-byte Tesla file head so the surviving index is usable."""
    data_end = carve["moov_offset"] - carve["implied_file_start"]
    if carve.get("first_chunk_offset") != 48 or data_end >= 1 << 32:
        return None
    head = TESLA_HEAD + struct.pack(">I4s", data_end - 40, b"mdat")
    with open(src_path, "rb") as f, open(dest, "wb") as out:
        out.write(head)
        f.seek(48)
        while True:
            b = f.read(4 << 20)
            if not b:
                break
            out.write(b)
    return {"operation": "rebuild_container_head",
            "detail": "first 48 bytes (ftyp, free, mdat header) synthesised from the fixed Tesla layout; "
                      "all other bytes are as found on the medium, overwritten ranges left as zeros"}


def _own_parameter_sets(fr: FileReader, chains: list[dict]) -> Optional[dict]:
    """SPS/PPS that belong to this very recording: from its index when the moov survives, otherwise
    from the first keyframe of its own video data (genuine clips carry them there and nowhere else)."""
    moov = mp4.find_moov(fr.read, fr.size)
    trk = moov.video if moov else None
    if trk and trk.sps and trk.pps and parse_sps(trk.sps[0]):
        dims = parse_sps(trk.sps[0])
        return {"sps": trk.sps[0], "pps": trk.pps[0], "width": dims["width"], "height": dims["height"],
                "fps": round(trk.fps, 3) if trk.fps else None, "origin": "the recording's own index"}
    for ch in chains:
        found = parameter_sets_in(fr.read, ch["start"], ch["end"])
        if found:
            dims = parse_sps(found[0])
            return {"sps": found[0], "pps": found[1], "width": dims["width"], "height": dims["height"],
                    "fps": None, "origin": "the recording's own video data"}
    return None


def _salvage_stream(fr: FileReader, stream: Path, get_refs: Callable[[], list[dict]]) -> tuple[dict, Optional[dict]]:
    """Copy every surviving run of well-formed video into one Annex-B stream, each run from its
    first keyframe. Returns (statistics, parameter-set source used).

    Runs that carry no parameter sets get the recording's own when they survive anywhere in it.
    Only if it has none are those of an intact recording tried (``from_recording`` is then set):
    with FFmpeg the candidate that decodes the most frames wins; without it the first is used and
    the caller flags the result as unverified. Bytes that are not video are skipped, never altered.
    """
    chains = scan_chains(fr.read, fr.size)
    found = {"frames": 0, "chains": len(chains), "frames_located": sum(c["frames"] for c in chains)}
    if not chains:
        return found, None
    own = _own_parameter_sets(fr, chains)
    candidates = [own] if own else get_refs()
    best = None
    for n, ps in enumerate(candidates):
        tmp = stream.with_name(f"{stream.stem}.try{n}.h264")
        total = {"frames": 0, "keyframes": 0, "frames_dropped_before_first_keyframe": 0, "bytes_written": 0,
                 "chains": len(chains), "runs": []}
        with open(tmp, "wb") as out:
            for ch in chains:
                st = chain_to_annexb(fr.read, ch["start"], ch["end"], out, prefix_nals=(ps["sps"], ps["pps"]))
                for k in ("frames", "keyframes", "frames_dropped_before_first_keyframe", "bytes_written"):
                    total[k] += st[k]
                if st["frames"]:
                    total["runs"].append({"offset": ch["start"], "length": ch["end"] - ch["start"],
                                          "frames": st["frames"]})
        score = (0, 0)
        if len(candidates) > 1 and ffmpeg.available() and total["frames"]:
            dec = ffmpeg.decode_test(tmp, input_args=("-f", "h264"))
            score = (dec.get("frames_decoded", 0), -dec.get("errors", 0))
        if best is None or score > best[0]:
            if best:
                best[1].unlink(missing_ok=True)
            best = (score, tmp, total, ps)
        else:
            tmp.unlink(missing_ok=True)
        if not ffmpeg.available():
            break
    if best is None:
        return {**found, "reason": "no_parameter_sets"}, None
    _, tmp, total, ps = best
    if not total["frames"]:
        tmp.unlink(missing_ok=True)
        return {**found, "reason": "no_complete_keyframe"}, None
    tmp.replace(stream)
    total["sps"] = {"width": ps["width"], "height": ps["height"]}
    total["bytes_skipped"] = max(0, fr.size - sum(r["length"] for r in total["runs"]))
    return total, ps


def repair_case(case: Case, *, redo: bool = False, progress: Optional[Callable[[str], None]] = None) -> dict:
    """Salvage decodable video from damaged recordings into <case>/repaired/."""
    say = progress or (lambda m: None)
    stats = {"candidates": 0, "repaired_playable": 0, "stream_only": 0, "nothing_salvaged": 0,
             "ffmpeg": ffmpeg.version()}
    out_dir = case.dir / "repaired"
    refs: list[list[dict]] = []

    def get_refs() -> list[dict]:
        if not refs:
            refs.append(reference_streams(case))
        return refs[0]

    rows = [r for r in _viewable(case, "AND kind IN ('clip','fragment') AND duplicate_of IS NULL")
            if r["kind"] == "fragment" or r["method"] == "moov_tail_carve"
            or (r.get("validation") or {}).get("status") in ("truncated", "no_moov", "corrupt", "not_mp4")]
    for rec in rows:
        if rec.get("repair") and not redo:
            continue
        stats["candidates"] += 1
        say(f"repairing #{rec['id']} {rec['original_name']}")
        out_dir.mkdir(parents=True, exist_ok=True)
        path = ensure_file(case, rec)
        if path is None:
            continue
        stem = _safe(rec).rsplit(".", 1)[0]
        ops: list[dict] = []
        outputs: list[str] = []
        result: dict = {"source": path.relative_to(case.dir).as_posix(), "operations": ops, "outputs": outputs}
        carve = ((rec.get("container") or {}).get("carved") or {}) if isinstance(rec.get("container"), dict) else {}
        playable = False

        if rec["method"] == "moov_tail_carve":
            dest = out_dir / f"{stem}_rebuilt.mp4"
            op = _rebuild_head(path, dest, carve)
            if op:
                ops.append(op)
                fr = FileReader(dest)
                try:
                    v = mp4.validate(fr.read, fr.size)
                    box = next((b for b in v["boxes"] if b["type"] == "moov"), None)
                    moov = mp4.parse_moov(fr.read(box["offset"], box["size"])) if box else None
                    if moov and moov.video:
                        result["frame_integrity"] = mp4.count_valid_samples(fr.read, fr.size, moov.video)
                finally:
                    fr.close()
                result["validation"] = {k: v.get(k) for k in ("status", "problems", "video", "duration_s")}
                outputs.append(dest.relative_to(case.dir).as_posix())
                result["timing_basis"] = "original index (moov) of the recording"
                if ffmpeg.available():
                    result["decode"] = ffmpeg.decode_test(dest)
                playable = (result.get("frame_integrity") or {}).get("frames_from_first_intact_keyframe", 0) > 0
        else:
            fr = FileReader(path)
            stream = out_dir / f"{stem}_salvaged.h264"
            try:
                s, ps = _salvage_stream(fr, stream, get_refs)
            finally:
                fr.close()
            borrowed = ps if ps and "from_recording" in ps else None
            result["salvage"] = {**s, "runs": s["runs"][:50]} if "runs" in s else s
            if borrowed:
                ops.append({"operation": "borrow_parameter_sets",
                            "detail": f"data has no SPS/PPS of its own; used those of recording "
                                      f"#{borrowed['from_recording']} ({borrowed['width']}x{borrowed['height']})"
                                      + ("" if ffmpeg.available() else "; not verified (no ffmpeg)")})
            elif not s["frames"] and s["chains"]:
                why = ("none of them is a complete keyframe, so there is nowhere to start decoding from"
                       if s.get("reason") == "no_complete_keyframe" else
                       "neither this recording nor any intact recording in the case supplies the stream "
                       "parameter sets needed to decode them")
                ops.append({"operation": "none", "detail": f"{s['frames_located']} frames of video data found, but {why}"})
            if s["frames"]:
                ops.append({"operation": "extract_elementary_stream",
                            "detail": f"{s['frames']} frames of well-formed H.264 in {len(s['runs'])} run(s) copied "
                                      f"bit-exact to Annex-B" + ("" if borrowed else f"; parameter sets from {ps['origin']}")})
                outputs.append(stream.relative_to(case.dir).as_posix())
                if ffmpeg.available():
                    fps, basis = ps.get("fps"), "the recording's own index"
                    if not fps:
                        match = next((r for r in get_refs() if (r["width"], r["height"]) == (ps["width"], ps["height"])
                                      and r["fps"]), None)
                        fps, basis = (match["fps"], "intact recordings with the same picture size") if match \
                            else (None, None)
                    dest = out_dir / f"{stem}_salvaged.mp4"
                    ok, err = ffmpeg.remux(stream, dest, fps=fps, raw_h264=True)
                    if ok:
                        ops.append({"operation": "remux", "detail": "stream-copied into a new MP4 (no re-encoding)"})
                        outputs.append(dest.relative_to(case.dir).as_posix())
                        result["decode"] = ffmpeg.decode_test(dest)
                        result["timing_basis"] = (
                            f"frame rate {fps} taken from {basis}; frames are evenly spaced and gaps left by "
                            "missing data are closed up, so original frame timing is lost" if fps else
                            "unknown; FFmpeg default frame rate applied, original timing is lost")
                        playable = bool(result["decode"].get("frames_decoded"))
                    else:
                        ops.append({"operation": "remux_failed", "detail": err})
        if playable:
            stats["repaired_playable"] += 1
        elif outputs:
            stats["stream_only"] += 1
        else:
            stats["nothing_salvaged"] += 1
        result["playable_output"] = playable
        case.db.update("recordings", rec["id"], repair=result)
    case.db.log("repair", **stats)
    return stats
