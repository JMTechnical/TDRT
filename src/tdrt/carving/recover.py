"""Phase 2b: turn filesystem entries and raw-scan candidates into recordings.

Three sources of evidence are merged, strongest first:

  1. active directory entries        (origin 'active')
  2. deleted / orphaned entry sets   (origin 'deleted' / 'orphan_dirent') - name, timestamps,
     first cluster and size survive; cluster runs come from the FAT, the NoFatChain flag, or a
     clearly-labelled contiguity assumption
  3. signature hits with no directory entry at all (origin 'carved')

Every recording keeps its physical byte ranges, how they were derived, and which ranges are known
to be overwritten. Overwritten ranges are zero-filled in extracted copies and listed as missing;
foreign data is never stitched into a recovered file.
"""
from __future__ import annotations

import bisect
import hashlib
import logging
import re
from pathlib import Path
from typing import Callable, Optional

import numpy as np

from ..encryption.container import PAYLOAD_OFFSET, parse_header
from ..engine import Case
from ..filesystems.exfat import DirEntry, ExFAT, _runs
from ..recordio import ExtentReader
from ..tesla import EVENT_JSON_NAMES, classify_path, parse_clip_name
from ..video import mp4

log = logging.getLogger("tdrt.recover")

ORPHAN_ROOT = "/$OrphanFiles"
CONFIDENCE = {"confirmed": 1.0, "unverified": 0.5, "partial": 0.3, "unrecoverable": 0.0}
MAX_CARVE_GUESS = 256 << 20


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_") or "unnamed"


def _kind_from_name(name: str) -> str:
    low = name.lower()
    if low.endswith(".mp4"):
        return "clip"
    if low in EVENT_JSON_NAMES:
        return "event"
    if low == "thumb.png":
        return "thumb"
    return "other"


def _sniff(head: bytes) -> tuple[str, Optional[object]]:
    """Content type from leading bytes: ('ecryptfs', header) | ('mp4'|'png'|'json'|'text'|'unknown', None)."""
    hdr = parse_header(head)
    if hdr:
        return "ecryptfs", hdr
    if head[4:8] == b"ftyp":
        return "mp4", None
    if head[:8] == b"\x89PNG\r\n\x1a\n":
        return "png", None
    if head[:1] == b"{":
        return "json", None
    if head and not any(head[:64].translate(None, bytes(range(32, 127)) + b"\r\n\t")):
        return "text", None
    return "unknown", None


def _data_ranges(run_lo: int, run_hi: int, tails: list[int], used: dict[int, int], cs: int) -> list[tuple[int, int]]:
    """Byte ranges, relative to the start of the cluster heap, of clusters [run_lo, run_hi) that
    hold the data of the files owning them. The unused tail of a file's last cluster (slack) is
    left out: whatever an earlier file wrote there is still on the medium."""
    out, pos = [], run_lo * cs
    for ci in tails[bisect.bisect_left(tails, run_lo):bisect.bisect_left(tails, run_hi)]:
        out.append((pos, ci * cs + used[ci]))
        pos = (ci + 1) * cs
    out.append((pos, run_hi * cs))
    return [(a, b) for a, b in out if b > a]


class _Intervals:
    """Sorted, merged [start, end) byte ranges with containment queries."""

    def __init__(self):
        self.raw: list[tuple[int, int]] = []
        self.starts: list[int] = []
        self.ends: list[int] = []

    def add(self, start: int, length: int) -> None:
        if length > 0:
            self.raw.append((start, start + length))

    def build(self) -> None:
        merged: list[list[int]] = []
        for s, e in sorted(self.raw):
            if merged and s <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], e)
            else:
                merged.append([s, e])
        self.starts = [m[0] for m in merged]
        self.ends = [m[1] for m in merged]

    def contains(self, off: int) -> bool:
        i = bisect.bisect_right(self.starts, off) - 1
        return i >= 0 and off < self.ends[i]

    def next_start_after(self, off: int) -> Optional[int]:
        i = bisect.bisect_right(self.starts, off)
        return self.starts[i] if i < len(self.starts) else None


class Recoverer:
    def __init__(self, case: Case, *, extract: bool = True, include_active: bool = False,
                 progress: Optional[Callable[[str], None]] = None):
        self.case = case
        self.db = case.db
        self.src = case.src
        self.sid = case.source_id
        self.extract = extract
        self.include_active = include_active
        self.say = progress or (lambda msg: None)
        self.stats = {"active": 0, "deleted": 0, "orphan_dirent": 0, "carved": 0, "moved_aliases": 0,
                      "extracted": 0, "extracted_bytes": 0,
                      "status": {"confirmed": 0, "partial": 0, "unverified": 0, "unrecoverable": 0}}
        self.known = _Intervals()
        self.active_iv = _Intervals()
        self.known_starts: set[int] = set()
        sig = self.db.query("SELECT offset, est_size FROM candidates WHERE source_id=? AND kind IN "
                            "('ecryptfs','mp4') ORDER BY offset", (self.sid,))
        self.sig_starts = [s["offset"] for s in sig]
        self.sig_sizes = {s["offset"]: s["est_size"] for s in sig}

    def _headers_inside(self, start: int, length: int) -> list[tuple[int, int]]:
        """File headers found by the raw scan strictly inside (start, start+length): (offset, est size)."""
        i = bisect.bisect_right(self.sig_starts, start)
        out = []
        while i < len(self.sig_starts) and self.sig_starts[i] < start + length:
            out.append((self.sig_starts[i], self.sig_sizes[self.sig_starts[i]] or 0))
            i += 1
        return out

    @staticmethod
    def _merge_missing(missing: list[list]) -> list[list]:
        out: list[list] = []
        for off, ln, reason in sorted(missing):
            if out and off <= out[-1][0] + out[-1][1]:
                out[-1][1] = max(out[-1][1], off + ln - out[-1][0])
            else:
                out.append([off, ln, reason])
        return out

    # --- database helpers -------------------------------------------------
    def _upsert(self, origin: str, offset: int, original_path: str, **cols) -> int:
        row = self.db.one("SELECT id, decrypt_status FROM recordings WHERE source_id=? AND origin=? AND offset=? "
                          "AND original_path=?", (self.sid, origin, offset, original_path))
        if row:
            if row["decrypt_status"]:  # already judged on decrypted content; keep that verdict
                cols.pop("status", None)
                cols.pop("confidence", None)
            self.db.update("recordings", row["id"], commit=False, **cols)
            return row["id"]
        return self.db.insert("recordings", commit=False, source_id=self.sid, origin=origin, offset=offset,
                              original_path=original_path, **cols)

    def _extract(self, rec_id: int, origin: str, name: str, reader: ExtentReader) -> dict:
        rel = Path("recovered") / origin / f"{rec_id:06d}_{_safe(name)}"
        dest = self.case.dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        h = hashlib.sha256()
        with open(dest, "wb") as f:
            n = reader.copy_to(f, hasher=h)
        self.stats["extracted"] += 1
        self.stats["extracted_bytes"] += n
        return {"recovered_path": rel.as_posix(), "recovered_sha256": h.hexdigest(), "recovered_size": n}

    # --- step 1: orphaned entry sets from the raw scan ----------------------
    def _import_orphans(self, vol: dict, fs: ExFAT) -> int:
        vid, base = vol["id"], vol["offset"]
        rows = self.db.query("SELECT * FROM fs_entries WHERE volume_id=?", (vid,))
        known_offsets = {r["dirent_offset"] for r in rows}
        seen_files = {(r["name"], r["first_cluster"], r["size"]) for r in rows if not r["is_dir"]}
        dir_of_cluster: dict[int, str] = {}
        for r in rows:
            if r["is_dir"]:
                for first, count in r["extents"] or []:
                    for c in range(first, first + min(count, 4096)):
                        dir_of_cluster.setdefault(c, r["path"])
        cands = self.db.query(
            "SELECT * FROM candidates WHERE source_id=? AND kind='dirent' AND offset>=? AND offset<? ORDER BY offset",
            (self.sid, base, base + vol["size"]))
        orphan_dirs = [c for c in cands if c["details"].get("is_dir") and c["offset"] - base not in known_offsets]
        for c in orphan_dirs:
            d = c["details"]
            if fs.valid_cluster(d["first_cluster"]):
                n = max(1, min(-(-d["size"] // fs.cluster_size), 256))
                for cl in range(d["first_cluster"], d["first_cluster"] + n):
                    dir_of_cluster.setdefault(cl, f"{ORPHAN_ROOT}/{d['name']}")
        added = 0
        for c in cands:
            rel = c["offset"] - base
            d = c["details"]
            if rel in known_offsets or d.get("is_dir"):
                continue
            key = (d["name"], d["first_cluster"], d["size"])
            if key in seen_files:
                continue
            seen_files.add(key)
            e = DirEntry(name=d["name"], is_dir=False, deleted=True, orphan=True, attrs=d.get("attrs", 0),
                         size=d["size"], valid_size=d.get("valid_size", 0), first_cluster=d["first_cluster"],
                         no_fat_chain=bool(d.get("no_fat_chain")), dirent_offset=rel, created=d.get("created"),
                         modified=d.get("modified"), accessed=d.get("accessed"), checksum_ok=True)
            parent = dir_of_cluster.get(fs.offset_to_cluster(rel) or -1)
            e.path = f"{parent or ORPHAN_ROOT}/{e.name}"
            fs.resolve_extents(e)
            self.db.insert("fs_entries", ignore=True, commit=False, volume_id=vid, path=e.path, name=e.name,
                           is_dir=0, deleted=1, orphan=1, attrs=e.attrs, size=e.size, valid_size=e.valid_size,
                           first_cluster=e.first_cluster, no_fat_chain=e.no_fat_chain, dirent_offset=rel,
                           created=e.created, modified=e.modified, accessed=e.accessed, checksum_ok=1,
                           extents=e.extents, extent_method=e.extent_method,
                           alloc={**fs.allocation_state(e.extents), "entry_in_use_bit": not d.get("deleted")})
            added += 1
        self.db.commit()
        return added

    # --- step 2: recordings from directory entries ----------------------------
    def _from_entries(self, vol: dict, fs: ExFAT) -> None:
        vid, base, cs = vol["id"], vol["offset"], fs.cluster_size
        rows = self.db.query("SELECT * FROM fs_entries WHERE volume_id=? ORDER BY id", (vid,))
        owner = np.zeros(fs.cluster_count, dtype=np.int32)
        claim = np.zeros(fs.cluster_count, dtype=np.int32)
        active_at: dict[tuple[int, int], dict] = {}
        tail_used: dict[int, int] = {}  # last cluster of an active file (0-based) -> bytes of it the file uses
        for r in rows:
            if r["deleted"]:
                continue
            for first, count in r["extents"] or []:
                owner[max(first - 2, 0):first - 2 + count] = r["id"]
            if not r["is_dir"] and r["extents"] and r["size"] % cs:
                last_first, last_count = r["extents"][-1]
                tail_used[last_first - 2 + last_count - 1] = r["size"] % cs
            if not r["is_dir"] and r["extents"]:
                active_at[(r["first_cluster"], r["size"])] = r
        rec_of_entry: dict[int, int] = {}
        rec_status: dict[int, str] = {}
        deleted_at: dict[tuple[int, int], int] = {}

        files = [r for r in rows if not r["is_dir"]]
        active = [r for r in files if not r["deleted"]]
        gone = sorted((r for r in files if r["deleted"]), key=lambda r: r["created"] or "", reverse=True)
        total = len(active) + len(gone)
        for n, r in enumerate(active + gone):
            if n % 500 == 0:
                self.say(f"directory entries: {n}/{total}")
            origin = "active" if not r["deleted"] else ("orphan_dirent" if r["orphan"] else "deleted")
            cls = classify_path(r["path"])
            name_ts, camera = parse_clip_name(r["name"])
            kind = _kind_from_name(r["name"])
            ext_bytes = [(base + off, ln) for off, ln in fs.byte_extents(r["extents"] or [], r["size"])]
            offset = ext_bytes[0][0] if ext_bytes else base + r["dirent_offset"]
            cols = dict(fs_entry_id=r["id"], original_name=r["name"], folder_kind=cls["folder_kind"],
                        event_folder=cls["event_folder"], camera=camera,
                        name_ts=name_ts.isoformat() if name_ts else None, kind=kind, size=r["size"],
                        extents=ext_bytes, method=r["extent_method"] or "filesystem",
                        times={"name_ts_local": name_ts.isoformat() if name_ts else None,
                               "event_folder_local": cls["event_folder"], "fs_created": r["created"],
                               "fs_modified": r["modified"], "fs_accessed": r["accessed"]})
            notes: list[str] = []
            missing: list[list] = []
            alias_of: Optional[int] = None

            if r["deleted"] and r["extents"]:
                key = (r["first_cluster"], r["size"])
                if key in active_at:
                    alias_of = rec_of_entry.get(active_at[key]["id"])
                    notes.append(f"same clusters and size as active file {active_at[key]['path']} "
                                 "(entry superseded by a move/rename; not a lost recording)")
                elif key in deleted_at:
                    alias_of = deleted_at[key]
                    notes.append("same clusters and size as another deleted entry (file was moved before deletion)")
                else:
                    pos = 0
                    for first, count in r["extents"]:
                        lo, hi = first - 2, first - 2 + count
                        by_active, by_later = owner[lo:hi] != 0, claim[lo:hi] != 0
                        # Whole clusters: once a cluster has been given to another file it is lost to this
                        # one, slack included. What an entry's old clusters hold now cannot be attributed
                        # to it by position; leftover data in slack is found by content in the raw scan.
                        for a, cnt in _runs(np.flatnonzero(by_active | by_later)):
                            reason = "reused_by_active_file" if by_active[a] else "reused_by_later_deleted_file"
                            m_off, m_len = pos + a * cs, min(cnt * cs, r["size"] - (pos + a * cs))
                            if m_len > 0:
                                missing.append([m_off, m_len, reason])
                        free = claim[lo:hi] == 0
                        claim[lo:hi][free] = r["id"]
                        pos += count * cs
                    lost = (r["alloc"] or {}).get("allocated", 0) - sum(-(-m[1] // cs) for m in missing
                                                                        if m[2] == "reused_by_active_file")
                    if lost > 0:
                        notes.append(f"{lost} cluster(s) marked allocated in the bitmap but owned by no active "
                                     "file (dirty volume); treated as surviving data")
                    pos = 0
                    for e_off, e_len in ext_bytes:
                        for h_off, h_size in self._headers_inside(e_off, e_len):
                            m_off = pos + h_off - e_off
                            m_len = min(max(h_size, cs), r["size"] - m_off)
                            if m_len > 0:
                                missing.append([m_off, m_len, "another_file_header_inside"])
                        pos += e_len
                    missing = self._merge_missing(missing)

            head_missing = any(m[0] == 0 for m in missing)
            reader = ExtentReader(self.src, ext_bytes, missing)
            head = b"" if head_missing or not ext_bytes else reader.read(0, PAYLOAD_OFFSET)
            content, hdr = _sniff(head) if head else ("unknown", None)
            encrypted: Optional[int] = None
            if content == "ecryptfs":
                encrypted = 1
                cols["container"] = {**hdr.public_dict(), "header_sha256": hashlib.sha256(head).hexdigest()}
                cols["times"]["container_utc"] = hdr.timestamp_iso
                if hdr.container_size != r["size"]:
                    notes.append(f"container header implies {hdr.container_size} bytes, directory entry says {r['size']}")
                cols["key_status"] = ("not_requested" if hdr.key_block_complete else
                                      "vehicle_only" if hdr.layout_known else "unknown_layout")
            elif content in ("mp4", "png", "json", "text"):
                encrypted = 0
            elif cls["encrypted_tree"] and origin != "active":
                encrypted = 1  # inferred from the folder only: the start of the file can no longer be examined
            elif cls["encrypted_tree"]:
                notes.append("in the encrypted folder tree but does not start with a container header; "
                             "content type not recognised, so whether it is encrypted is unknown")

            if origin == "active":
                status = "confirmed"
                if kind == "clip" and content not in ("ecryptfs", "mp4"):
                    status = "unverified"
                    notes.append("active file does not start with an MP4 or Tesla container header")
            elif alias_of is not None:
                status = rec_status.get(alias_of, "confirmed")
            elif not ext_bytes:
                status = "unrecoverable"
                notes.append("directory entry has no usable cluster reference")
            elif head_missing or content == "unknown":
                if kind == "clip" and not cls["encrypted_tree"] and sum(m[1] for m in missing) < r["size"]:
                    status = "partial"
                    notes.append("start of file overwritten; surviving video data may be salvageable")
                else:
                    status = "unrecoverable"
                    notes.append("first cluster overwritten or unrecognisable" +
                                 ("; an encrypted container cannot be decrypted without its header"
                                  if cls["encrypted_tree"] else ""))
            elif missing:
                status = "partial"
            else:
                status = "unverified"
                if content == "mp4":
                    v = mp4.validate(reader.read, reader.size)
                    cols["validation"] = v
                    cols["times"].update(mp4_creation_utc=v.get("creation_time"), duration_s=v.get("duration_s"))
                    status = "confirmed" if v["status"] == "valid" else "partial"
                elif content in ("png", "json", "text"):
                    status = "confirmed" if r["extent_method"] != "deleted_contiguous_assumed" else "unverified"
            if r["extent_method"] in ("deleted_contiguous_assumed", "deleted_skip_allocated_assumed") and ext_bytes:
                notes.append("cluster run is an assumption (FAT chain no longer available)")

            rec_id = self._upsert(origin, offset, r["path"], encrypted=encrypted, status=status,
                                  confidence=CONFIDENCE[status] if not ("assumption" in " ".join(notes))
                                  else min(CONFIDENCE[status], 0.4),
                                  missing=missing, duplicate_of=alias_of, notes="; ".join(notes), **cols)
            rec_of_entry[r["id"]] = rec_id
            rec_status[rec_id] = status
            if r["deleted"] and r["extents"] and alias_of is None:
                deleted_at.setdefault((r["first_cluster"], r["size"]), rec_id)
            if alias_of is not None:
                self.stats["moved_aliases"] += 1
            self.stats[origin] += 1
            self.stats["status"][status] += 1
            if status != "unrecoverable":
                for (o, ln) in ext_bytes:
                    self.known.add(o, ln)
                    if origin == "active":
                        self.active_iv.add(o, ln)
            if ext_bytes and (origin == "active" or content != "unknown"):
                self.known_starts.add(offset)
            want = (origin != "active" and alias_of is None and status != "unrecoverable") or \
                   (origin == "active" and self.include_active)
            if self.extract and want and ext_bytes:
                self.db.update("recordings", rec_id, commit=False, **self._extract(rec_id, origin, r["name"], reader))
        self.db.commit()
        self._owner = owner
        self._tail = (sorted(tail_used), tail_used)
        self._fs_base = base

    # --- step 3: carved candidates with no directory entry ------------------------
    def _volume_for(self, offset: int):
        for vol, fs in self._vols:
            if vol["offset"] <= offset < vol["offset"] + vol["size"]:
                return vol, fs
        return None, None

    def _foreign_ranges(self, start: int, length: int) -> list[list]:
        """Ranges of [start, start+length) that now hold the data of active files (logical offsets).

        Used for candidates identified by their own content. The unused tail of a file's last
        cluster (slack) is not that file's data: whatever an earlier file left there is still on
        the medium, so it is not counted as overwritten.
        """
        vol, fs = self._volume_for(start)
        if fs is None:
            return []
        owner = self._owners[vol["id"]]
        tails, used = self._tails[vol["id"]]
        base, cs = vol["offset"] + fs.heap_offset, fs.cluster_size
        out = []
        first = max(0, (start - base) // cs)
        last = min(fs.cluster_count, -(-(start + length - base) // cs))
        if last <= first:
            return out
        for a, cnt in _runs(np.flatnonzero(owner[first:last] != 0)):
            for b0, b1 in _data_ranges(first + a, first + a + cnt, tails, used, cs):
                lo, hi = max(start, base + b0), min(start + length, base + b1)
                if hi > lo:
                    out.append([lo - start, hi - lo, "reused_by_active_file"])
        return out

    def _slack_of(self, offset: int) -> Optional[str]:
        """Path of the active file in whose last-cluster slack ``offset`` lies, if any."""
        vol, fs = self._volume_for(offset)
        if fs is None:
            return None
        ci = (offset - vol["offset"] - fs.heap_offset) // fs.cluster_size
        used = self._tails[vol["id"]][1].get(ci)
        if used is None or (offset - vol["offset"] - fs.heap_offset) % fs.cluster_size < used:
            return None
        row = self.db.one("SELECT path FROM fs_entries WHERE id=?", (int(self._owners[vol["id"]][ci]),))
        return row["path"] if row else None

    def _add_carved(self, cand: dict, *, kind: str, name: str, size: int, method: str, status: str,
                    encrypted: Optional[int], extra: dict, notes: list[str], missing: Optional[list] = None,
                    extract: bool = True) -> int:
        off = cand["offset"]
        size = max(0, min(size, self.src.size - off))
        missing = missing if missing is not None else self._foreign_ranges(off, size)
        if missing and status in ("confirmed", "unverified"):
            status = "partial"
        ext = [(off, size)]
        rec_id = self._upsert("carved", off, "", candidate_id=cand["id"], original_name=name, kind=kind, size=size,
                              extents=ext, method=method, encrypted=encrypted, status=status,
                              confidence=min(CONFIDENCE[status], 0.9 if status == "confirmed" else 0.4),
                              missing=missing, notes="; ".join(notes), **extra)
        self.stats["carved"] += 1
        self.stats["status"][status] += 1
        self.known.add(off, size)
        self.known_starts.add(off)
        if self.extract and extract and size:
            self.db.update("recordings", rec_id, commit=False,
                           **self._extract(rec_id, "carved", name, ExtentReader(self.src, ext, missing)))
        return rec_id

    def _carve(self) -> None:
        self.known.build()
        self.active_iv.build()
        cands = self.db.query("SELECT * FROM candidates WHERE source_id=? AND kind!='dirent' ORDER BY offset",
                              (self.sid,))
        order = {"ecryptfs": 0, "mp4": 1, "png": 2, "event_json": 3, "moov": 4, "h264": 5}
        cands.sort(key=lambda c: (order.get(c["kind"], 9), c["offset"]))
        last_kind = None
        fragment_end = 0
        for n, c in enumerate(cands):
            if c["kind"] != last_kind:  # earlier kinds become 'known' before later kinds are judged
                self.known.build()
                last_kind = c["kind"]
                self.say(f"carving {c['kind']} candidates")
            off, d = c["offset"], c["details"] or {}
            if off in self.known_starts:
                continue
            # File headers are judged against active files only: a header inside a *deleted* file's
            # old range is newer data and must not be discarded.
            if (self.active_iv if c["kind"] in ("ecryptfs", "mp4") else self.known).contains(off):
                continue
            if c["kind"] == "ecryptfs":
                ts = (d.get("timestamp_utc") or "unknown-time").replace(":", "-").replace("+00-00", "Z")
                cloud = d.get("kind") == "cloud"
                notes = ["no directory entry; size taken from the container header and the data is "
                         "assumed contiguous (unverifiable until decrypted)"]
                size = max(0, min(c["est_size"] or 0, self.src.size - off))
                missing = self._foreign_ranges(off, size)
                inside = self._headers_inside(off, size)
                if inside:
                    cut = inside[0][0] - off
                    missing.append([cut, size - cut, "unknown_after_other_file_header"])
                    notes.append(f"another file header sits {cut} bytes in; data beyond it cannot be attributed "
                                 "to this container (fragmented or overwritten)")
                self._add_carved(
                    c, kind="clip" if cloud and size > (64 << 10) else "other",
                    name=f"carved_{off:012x}_{ts}.mp4", size=size, method="header_carve_contiguous_assumed",
                    status="unverified", encrypted=1, notes=notes, missing=self._merge_missing(missing),
                    extra={"container": {**d, "header_sha256": hashlib.sha256(
                               self.src.read_at(off, PAYLOAD_OFFSET)).hexdigest()},
                           "times": {"container_utc": d.get("timestamp_utc")},
                           "key_status": "not_requested" if cloud else "vehicle_only"})
            elif c["kind"] == "mp4":
                if c["est_size"]:
                    reader = ExtentReader(self.src, [(off, c["est_size"])])
                    v = mp4.validate(reader.read, reader.size)
                    ok = v["status"] == "valid"
                    self._add_carved(
                        c, kind="clip", name=f"carved_{off:012x}.mp4", size=c["est_size"], method="ftyp_carve",
                        status="confirmed" if ok else "partial", encrypted=0,
                        notes=["no directory entry; box structure and sampled frames verified in place" if ok
                               else "no directory entry; moov found where expected but validation failed"],
                        extra={"validation": v, "times": {"mp4_creation_utc": v.get("creation_time"),
                                                          "duration_s": v.get("duration_s")}})
                else:
                    guess = d.get("expected_moov_offset") or MAX_CARVE_GUESS
                    nxt = self.known.next_start_after(off)
                    if nxt is not None:
                        guess = min(guess, nxt - off)
                    self._add_carved(
                        c, kind="clip", name=f"carved_{off:012x}_incomplete.mp4", size=min(guess, MAX_CARVE_GUESS),
                        method="ftyp_carve_no_index", status="partial", encrypted=0,
                        notes=["MP4 start found but no moov index where expected (truncated, fragmented or "
                               "overwritten); extent is an estimate"], extra={})
            elif c["kind"] in ("png", "event_json"):
                if not c["est_size"]:
                    continue
                is_png = c["kind"] == "png"
                self._add_carved(c, kind="thumb" if is_png else "event",
                                 name=f"carved_{off:012x}." + ("png" if is_png else "json"), size=c["est_size"],
                                 method="signature_carve", status="unverified", encrypted=0,
                                 notes=["no directory entry; carved by signature"],
                                 extra={"container": {"carved": d}})
            elif c["kind"] == "moov":
                self._carve_moov(c)
            elif c["kind"] == "h264":
                size = c["est_size"] or 0
                nxt = self.known.next_start_after(off)
                if nxt is not None and nxt < off + size:
                    size = nxt - off
                if size < 4096 or off < fragment_end:  # too small, or inside the fragment just carved
                    continue
                fragment_end = off + size
                slack = self._slack_of(off)
                self._add_carved(c, kind="fragment", name=f"fragment_{off:012x}.avcc", size=size,
                                 method="nal_chain_carve", status="partial", encrypted=0,
                                 notes=[f"headless H.264 data: {d.get('frames')} frames, {d.get('keyframes')} "
                                        "keyframes; no container, timestamps or camera known"]
                                 + ([f"found in file slack: the unused tail of the last cluster of active file "
                                     f"{slack}; left over from an earlier file"] if slack else []),
                                 extra={"container": {"carved": d}})
        self.db.commit()

    def _carve_moov(self, c: dict) -> None:
        off = c["offset"]
        moov = mp4.parse_moov(self.src.read_at(off, c["est_size"]))
        v = moov.video if moov else None
        if not v or not v.chunk_offsets or not v.sample_sizes:
            return
        samples = v.samples()
        if not samples:
            return
        data_end = max(o + n for o, n in samples)
        file_start = off - data_end
        vol, fs = self._volume_for(off)
        floor = vol["offset"] if vol else 0
        if file_start < floor:
            return
        if self.src.read_at(file_start + 4, 4) == b"ftyp":
            return  # complete file; handled as an mp4 candidate or a directory entry
        size = data_end + c["est_size"]
        missing = self._foreign_ranges(file_start, size)
        intact = sum(1 for o, n in samples
                     if not any(m[0] < o + n and o < m[0] + m[1] for m in missing))
        self._add_carved(
            {"id": c["id"], "offset": file_start}, kind="clip", name=f"carved_tail_{off:012x}.mp4", size=size,
            method="moov_tail_carve", status="partial", encrypted=0, missing=missing,
            notes=[f"moov index found at {off} without a file header at the implied start; "
                   f"{intact} of {len(samples)} indexed frames lie in ranges not reused by active files"],
            extra={"container": {"carved": {"moov_offset": off, "moov_size": c["est_size"],
                                            "implied_file_start": file_start, "frames_indexed": len(samples),
                                            "first_chunk_offset": min(v.chunk_offsets)}},
                   "times": {"mp4_creation_utc": moov.creation_time, "duration_s": moov.duration_s}})

    # --- driver ----------------------------------------------------------------
    def run(self) -> dict:
        self._vols = []
        self._owners: dict[int, np.ndarray] = {}
        self._tails: dict[int, tuple[list[int], dict[int, int]]] = {}
        for vol in self.case.volumes():
            fs = self.case.exfat(vol) if vol["fs_type"] == "exfat" else None
            if fs is None:
                continue
            self._vols.append((vol, fs))
            self.stats.setdefault("orphan_entries_imported", 0)
            self.stats["orphan_entries_imported"] += self._import_orphans(vol, fs)
            self._from_entries(vol, fs)
            self._owners[vol["id"]] = self._owner
            self._tails[vol["id"]] = self._tail
        self._carve()
        self.db.log("recover", source_id=self.sid, **self.stats)
        return self.stats


def recover(case: Case, **kw) -> dict:
    return Recoverer(case, **kw).run()
