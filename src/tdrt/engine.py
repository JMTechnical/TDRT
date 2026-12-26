"""Shared recovery engine used by both the CLI and the GUI.

``Case`` ties a case directory (SQLite + artefacts) to a read-only source and exposes the
analysis phases. Later phases (recover, decrypt, video, telemetry, timeline, export, reporting)
live in their own modules and take a Case.
"""
from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from typing import Callable, Optional

from .acquisition.imager import hash_image, state_path
from .acquisition.source import ByteSource, SubSource, open_source
from .carving.scanner import Hit, RawScanner
from .database import CaseDB
from .filesystems.exfat import ExFAT, ExFATError
from .filesystems.partition import read_partitions

log = logging.getLogger("tdrt.engine")

Progress = Optional[Callable[[int], None]]


class Case:
    def __init__(self, case_dir):
        self.dir = Path(case_dir)
        self.db = CaseDB(self.dir)
        self._src: Optional[ByteSource] = None
        self.source: Optional[dict] = None
        self._volumes: dict[int, ExFAT] = {}

    # sources ------------------------------------------------------------
    def open_source(self, path: Optional[str] = None) -> ByteSource:
        """Open (and register) a source. With no path, re-open the case's most recent source."""
        if self._src is not None and (path is None or self._src.path == open_source_path(path)):
            return self._src
        if path is None:
            row = self.db.get_source()
            if not row:
                raise RuntimeError("no source registered in this case; run 'tdrt inspect <source>' first")
            path = row["path"]
        src = open_source(path)
        sha, details = None, {}
        sidecar = state_path(src.path) if not src.is_device else None
        if sidecar and sidecar.exists():
            details["acquisition"] = json.loads(sidecar.read_text(encoding="utf-8"))
            if details["acquisition"].get("complete"):
                sha = details["acquisition"].get("sha256")
        existing = self.db.one("SELECT * FROM sources WHERE path=?", (src.path,))
        if existing and not details:
            details = None
        sid = self.db.add_source(src.path, "device" if src.is_device else "image", src.size, src.sector_size,
                                 sha, details)
        self._src = src
        self.source = self.db.get_source(sid)
        self._volumes.clear()
        return src

    @property
    def src(self) -> ByteSource:
        return self._src or self.open_source()

    @property
    def source_id(self) -> int:
        self.src
        return self.source["id"]

    def hash_source(self, progress: Progress = None) -> Optional[str]:
        """SHA-256 of an image-file source that has no acquisition hash (imaged with another tool)."""
        src = self.src
        if self.source.get("sha256") or src.is_device:
            return self.source.get("sha256")
        digest = hash_image(src.path, progress=progress)
        details = dict(self.source.get("details") or {})
        details["hash_origin"] = "computed by tdrt when the image was registered; not an acquisition hash"
        self.db.update("sources", self.source["id"], sha256=digest, details=details)
        self.source = self.db.get_source(self.source["id"])
        self.db.log("hash_source", source_id=self.source["id"], sha256=digest)
        return digest

    def volumes(self) -> list[dict]:
        return self.db.query("SELECT * FROM volumes WHERE source_id=? ORDER BY offset", (self.source_id,))

    def exfat(self, volume: dict) -> Optional[ExFAT]:
        """Cached ExFAT object for a volume row (None when the volume is not usable exFAT)."""
        vid = volume["id"]
        if vid not in self._volumes:
            try:
                self._volumes[vid] = ExFAT(SubSource(self.src, volume["offset"], volume["size"]))
            except ExFATError as e:
                log.warning("volume at %d: %s", volume["offset"], e)
                return None
        return self._volumes[vid]

    # phase 1: filesystem analysis --------------------------------------------
    def inspect(self, path: Optional[str] = None) -> dict:
        """Parse partition table + filesystems, index every active and deleted directory entry."""
        src = self.open_source(path)
        sid = self.source_id
        report = {"source": self.source["path"], "size": src.size, "sector_size": src.sector_size,
                  "sha256": self.source.get("sha256"), "partitions": []}
        for part in read_partitions(src):
            info = part.to_dict()
            vol = self.db.one("SELECT id FROM volumes WHERE source_id=? AND offset=?", (sid, part.offset))
            vid = vol["id"] if vol else self.db.insert(
                "volumes", source_id=sid, part_index=part.index, offset=part.offset, size=part.size,
                fs_type=part.fs_type, details={})
            if part.fs_type == "exfat":
                try:
                    fs = ExFAT(SubSource(src, part.offset, part.size))
                except ExFATError as e:
                    info["error"] = str(e)
                    self.db.update("volumes", vid, fs_type="exfat", details={"error": str(e)})
                    report["partitions"].append(info)
                    continue
                self._volumes[vid] = fs
                info["exfat"] = fs.summary()
                counts = {"files": 0, "dirs": 0, "deleted_files": 0, "deleted_dirs": 0, "hidden": 0,
                          "fragmented": 0, "bad_checksum": 0}
                self.db.execute("DELETE FROM fs_entries WHERE volume_id=? AND orphan=0", (vid,))
                for e in fs.walk():
                    alloc = fs.allocation_state(e.extents) if e.deleted and e.extents else None
                    self.db.insert(
                        "fs_entries", ignore=True, commit=False, volume_id=vid, path=e.path, name=e.name,
                        is_dir=e.is_dir, deleted=e.deleted, orphan=0, attrs=e.attrs, size=e.size,
                        valid_size=e.valid_size, first_cluster=e.first_cluster, no_fat_chain=e.no_fat_chain,
                        dirent_offset=e.dirent_offset, created=e.created, modified=e.modified,
                        accessed=e.accessed, checksum_ok=e.checksum_ok, extents=e.extents,
                        extent_method=e.extent_method, alloc=alloc)
                    key = ("deleted_" if e.deleted else "") + ("dirs" if e.is_dir else "files")
                    counts[key] += 1
                    counts["hidden"] += e.hidden
                    counts["fragmented"] += len(e.extents) > 1
                    counts["bad_checksum"] += not e.checksum_ok
                self.db.commit()
                info["entries"] = counts
                self.db.update("volumes", vid, fs_type="exfat", details={"exfat": info["exfat"], "entries": counts})
            else:
                self.db.update("volumes", vid, fs_type=part.fs_type,
                               details={"note": "filesystem not analysed; raw scanning still applies"})
            report["partitions"].append(info)
        self.db.log("inspect", source_id=sid, partitions=len(report["partitions"]))
        return report

    # phase 2: raw scan --------------------------------------------------------
    def scan_ranges(self, unallocated_only: bool) -> list[tuple[int, int]]:
        src = self.src
        if not unallocated_only:
            return [(0, src.size)]
        ranges: list[tuple[int, int]] = []
        covered: list[tuple[int, int]] = []
        for vol in self.volumes():
            fs = self.exfat(vol) if vol["fs_type"] == "exfat" else None
            if fs is None or not fs.bitmap_ok:
                continue
            covered.append((vol["offset"], vol["offset"] + vol["size"]))
            ranges += [(vol["offset"] + off, vol["offset"] + off + n) for off, n in fs.free_runs()]
        pos = 0
        for lo, hi in sorted(covered):  # everything outside analysed volumes is scanned in full
            if lo > pos:
                ranges.append((pos, lo))
            pos = max(pos, hi)
        if pos < src.size:
            ranges.append((pos, src.size))
        return sorted(ranges)

    def scan(self, *, start: Optional[int] = None, end: Optional[int] = None, unallocated_only: bool = False,
             deep: bool = True, workers: int = 4, restart: bool = False, progress: Progress = None,
             cancel: Optional[Callable[[], bool]] = None, chunk_size: int = 8 << 20) -> dict:
        """Signature scan; hits go to the candidates table. Resumable via a checkpoint."""
        src = self.src
        sid = self.source_id
        if start is not None or end is not None:
            ranges = [(start or 0, min(end or src.size, src.size))]
        else:
            ranges = self.scan_ranges(unallocated_only)
        digest = hashlib.sha1(repr(ranges).encode()).hexdigest()[:16]
        params = {"ranges_digest": digest, "n_ranges": len(ranges), "deep": deep,
                  "unallocated_only": unallocated_only, "start": start, "end": end}
        name = f"scan:{sid}"
        cp = self.db.get_checkpoint(name)
        resume_at = chain_end = 0
        if cp and not restart and cp.get("params") == params and not cp.get("complete"):
            resume_at, chain_end = cp.get("next", 0), cp.get("chain_end", 0)
            log.info("resuming scan at offset %d", resume_at)

        def on_hits(hits: list[Hit], next_offset: int, chain_end: int) -> None:
            for h in hits:
                self.db.insert("candidates", ignore=True, commit=False, source_id=sid, offset=h.offset,
                               kind=h.kind, est_size=h.est_size, details=h.details)
            self.db.insert("checkpoints", replace=True, commit=False, name=name,
                           value={"params": params, "next": next_offset, "chain_end": chain_end,
                                  "complete": False}, updated="")
            self.db.commit()

        scanner = RawScanner(src, chunk_size=chunk_size, deep=deep, workers=workers)
        stats = scanner.scan(ranges, on_hits=on_hits, progress=progress, resume_at=resume_at, chain_end=chain_end,
                             cancel=cancel)
        if stats["complete"]:
            self.db.set_checkpoint(name, {"params": params, "next": src.size, "complete": True})
        totals = {r["kind"]: r["n"] for r in self.db.query(
            "SELECT kind, COUNT(*) AS n FROM candidates WHERE source_id=? GROUP BY kind", (sid,))}
        stats.update(resumed_from=resume_at, candidates_in_case=totals, ranges=len(ranges))
        self.db.log("scan", source_id=sid, **{k: v for k, v in stats.items() if k != "hits"}, hits=stats["hits"])
        return stats

    def close(self) -> None:
        if self._src is not None:
            self._src.close()
            self._src = None
        self.db.close()


def open_source_path(path: str) -> str:
    from .acquisition.source import normalise_source_path
    return normalise_source_path(path)
