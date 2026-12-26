"""Filesystem-independent raw scanner.

Walks a source in large sequential chunks and recognises, with numpy-vectorised signature tests:

  ecryptfs    Tesla encrypted containers (sector-aligned header; VIN, timestamp, key id)
  mp4         MP4 files by their ftyp box (sector-aligned), with a top-level box walk
  moov        moov boxes anywhere (Tesla writes moov last, so this finds headless files)
  dirent      exFAT file entry sets, active or deleted, anywhere on the medium (checksum-verified)
  event_json  Tesla event.json sidecars
  png         PNG images (thumb.png)
  h264        runs of well-formed length-prefixed H.264 NAL units (headless video fragments)

A signature hit is only a candidate. Nothing here decides that a hit is a valid recording, and
no assumption is made that a file is contiguous: sizes are estimates recorded as such.
"""
from __future__ import annotations

import json
import logging
import struct
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

import numpy as np

from ..encryption.container import HEADER_PROBE, MAGIC_XOR_BYTES, parse_header
from ..filesystems.exfat import ENTRY, parse_entry_set
from ..telemetry.sei import decode_sei_metadata, sei_payload
from ..tesla import CLIP_RE
from ..video import mp4
from ..video.h264 import NAL_LUT as _NAL_LUT
from ..video.h264 import find_chain_starts, iter_avcc_nals, parse_sps

log = logging.getLogger("tdrt.scan")

SECTOR = 512
OVERLAP = 4096
PNG_SIG = b"\x89PNG\r\n\x1a\n"
KINDS = ("ecryptfs", "mp4", "moov", "dirent", "event_json", "png", "h264")
MIN_CHAIN_NALS = 8

_MAGIC = np.frombuffer(MAGIC_XOR_BYTES, dtype=np.uint8)
_FTYP = np.frombuffer(b"ftyp", dtype=np.uint8)
_PNG = np.frombuffer(PNG_SIG, dtype=np.uint8)


@dataclass
class Hit:
    offset: int
    kind: str
    est_size: Optional[int] = None
    details: dict = field(default_factory=dict)


def probe_mp4(src, offset: int) -> tuple[Optional[int], dict]:
    """Top-level box walk of an MP4 starting at ``offset``; returns (size if bounded, details)."""
    limit = src.size - offset
    boxes = mp4.top_level_boxes(lambda o, n: src.read_at(offset + o, n), limit, max_boxes=32)
    details = {"brand": src.read_at(offset + 8, 4).decode("latin1"),
               "boxes": [[b.name, b.offset, b.size] for b in boxes]}
    moov = next((b for b in boxes if b.type == b"moov"), None)
    mdat = next((b for b in boxes if b.type == b"mdat"), None)
    details["has_moov_at_expected_offset"] = bool(moov and not moov.truncated)
    if mdat is not None:
        details["mdat_offset"], details["mdat_size"] = mdat.offset, mdat.size
        details["mdat_runs_past_source"] = mdat.truncated
    if moov and not moov.truncated:
        return boxes[-1].end if not boxes[-1].truncated else moov.end, details
    if mdat is not None and not mdat.truncated:
        details["expected_moov_offset"] = mdat.end
    return None, details


def _scan_chunk(src, base: int, core_len: int, deep: bool) -> tuple[list[Hit], list[int], int]:
    """Scan [base, base+core_len). Returns (hits, h264 chain-start candidates, core_len)."""
    data = src.read_at(base, core_len + OVERLAP)
    hits: list[Hit] = []
    a = np.frombuffer(data, dtype=np.uint8)
    if len(a) < SECTOR or not a.any():
        return hits, [], core_len

    def tail(off: int, n: int) -> bytes:
        return data[off:off + n] if off + n <= len(data) else src.read_at(base + off, n)

    ns = min(len(a), core_len) // SECTOR
    sect = a[:ns * SECTOR].reshape(ns, SECTOR)

    for r in np.flatnonzero(((sect[:, 8:12] ^ sect[:, 12:16]) == _MAGIC).all(axis=1)):
        off = int(r) * SECTOR
        hdr = parse_header(tail(off, HEADER_PROBE))
        if hdr:
            hits.append(Hit(base + off, "ecryptfs", hdr.container_size, hdr.public_dict()))

    for r in np.flatnonzero((sect[:, 4:8] == _FTYP).all(axis=1)):
        off = int(r) * SECTOR
        size, = struct.unpack_from(">I", data, off)
        if 8 <= size <= 512 and all(32 <= c < 127 for c in data[off + 8:off + 12]):
            est, details = probe_mp4(src, base + off)
            hits.append(Hit(base + off, "mp4", est, details))

    for r in np.flatnonzero((sect[:, 0:8] == _PNG).all(axis=1)):
        off = int(r) * SECTOR
        head = tail(off, 33)
        if head[12:16] != b"IHDR":
            continue
        w, h = struct.unpack_from(">II", head, 16)
        blob = src.read_at(base + off, 8 << 20)
        end = blob.find(b"IEND")
        hits.append(Hit(base + off, "png", end + 8 if end != -1 else None, {"width": w, "height": h}))

    for r in np.flatnonzero(sect[:, 0] == 0x7B):
        off = int(r) * SECTOR
        blob = tail(off, 2048)
        if b'"timestamp"' not in blob[:600] or not (b'"reason"' in blob or b'"est_lat"' in blob):
            continue
        end = blob.find(b"}")
        if end == -1:
            continue
        try:
            obj = json.loads(blob[:end + 1].decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        if isinstance(obj, dict):
            hits.append(Hit(base + off, "event_json", end + 1, {k: obj[k] for k in list(obj)[:16]}))

    n32 = len(a) // ENTRY
    types = a[:n32 * ENTRY:ENTRY] & 0x7F
    if n32 >= 3:
        for i in np.flatnonzero((types[:-2] == 0x05) & (types[1:-1] == 0x40) & (types[2:] == 0x41)):
            off = int(i) * ENTRY
            if off >= core_len:
                break
            e = parse_entry_set(tail(off, 19 * ENTRY))
            if e and e.checksum_ok:
                d = e.to_dict()
                for k in ("extents", "extent_method", "path", "orphan", "dirent_offset"):
                    d.pop(k, None)
                d["tesla_name"] = bool(CLIP_RE.match(e.name))
                hits.append(Hit(base + off, "dirent", e.size, d))

    p = data.find(b"moov")
    while p != -1 and p - 4 < core_len:
        if p >= 4 and tail(p + 8, 4) == b"mvhd":
            size, = struct.unpack_from(">I", data, p - 4)
            if 100 <= size <= mp4.MAX_MOOV:
                hits.append(Hit(base + p - 4, "moov", size, {}))
        p = data.find(b"moov", p + 1)

    chain_starts: list[int] = []
    if deep:
        chain_starts = [base + int(c) for c in find_chain_starts(a) if c < core_len]
    return hits, chain_starts, core_len


def follow_chain(src, start: int) -> Optional[Hit]:
    """Follow a run of AVCC NAL units from ``start``; None when it is too short to be video."""
    nals = frames = idr = sei = telem = 0
    end = start
    first_idr = None
    sps = None
    for off, nal in iter_avcc_nals(src.read_at, start, src.size):
        t = nal[0] & 0x1F
        if not _NAL_LUT[nal[0]]:
            break
        nals += 1
        end = off + 4 + len(nal)
        if t in (1, 5):
            frames += 1
            if t == 5:
                idr += 1
                if first_idr is None:
                    first_idr = off
        elif t == 6:
            sei += 1
            payload = sei_payload(nal)
            if payload and decode_sei_metadata(payload):
                telem += 1
        elif t == 7 and sps is None:
            sps = parse_sps(nal)
    if nals < MIN_CHAIN_NALS or frames < 2:
        return None
    return Hit(start, "h264", end - start, {"nals": nals, "frames": frames, "keyframes": idr,
                                           "first_keyframe_offset": first_idr, "sei_nals": sei,
                                           "sei_telemetry_nals": telem, "sps": sps})


class RawScanner:
    def __init__(self, src, chunk_size: int = 8 << 20, deep: bool = True, workers: int = 4):
        self.src = src
        self.chunk_size = chunk_size - chunk_size % SECTOR
        self.deep = deep
        self.workers = max(1, workers)

    def _tasks(self, ranges: Iterable[tuple[int, int]], resume_at: int):
        for start, end in ranges:
            start -= start % SECTOR
            end = min(end, self.src.size)
            pos = start
            while pos < end:
                n = min(self.chunk_size, end - pos)
                if pos + n > resume_at:
                    yield pos, n
                pos += n

    def scan(self, ranges: Optional[list[tuple[int, int]]] = None, *,
             on_hits: Optional[Callable[[list[Hit], int, int], None]] = None,
             progress: Optional[Callable[[int], None]] = None, resume_at: int = 0, chain_end: int = 0,
             cancel: Optional[Callable[[], bool]] = None) -> dict:
        """Scan byte ranges [(start, end), ...] (default: whole source) in ascending order.

        ``on_hits(hits, next_offset, chain_end)`` is called per chunk, in order, so the caller can
        persist hits and a checkpoint together. ``chain_end`` (end of the last H.264 run followed)
        is part of the resume state: without it a resumed scan would re-report the tail of a run
        that straddles the checkpoint.
        """
        ranges = sorted(ranges or [(0, self.src.size)])
        total = sum(min(e, self.src.size) - s for s, e in ranges)
        done = sum(max(0, min(e, resume_at) - s) for s, e in ranges)
        counts = {k: 0 for k in KINDS}
        tasks = self._tasks(ranges, resume_at)
        pending: deque = deque()
        with ThreadPoolExecutor(self.workers) as pool:
            def fill():
                while len(pending) < self.workers * 2:
                    t = next(tasks, None)
                    if t is None:
                        return
                    pending.append((t, pool.submit(_scan_chunk, self.src, t[0], t[1], self.deep)))
            fill()
            while pending:
                if cancel and cancel():
                    for _, fut in pending:
                        fut.cancel()
                    break
                (base, n), fut = pending.popleft()
                hits, chain_starts, _ = fut.result()
                for start in chain_starts:
                    if start < chain_end:
                        continue
                    h = follow_chain(self.src, start)
                    if h:
                        hits.append(h)
                        chain_end = h.offset + h.est_size
                    else:
                        chain_end = start + 1
                for h in hits:
                    counts[h.kind] += 1
                done += n
                if on_hits:
                    on_hits(hits, base + n, chain_end)
                if progress:
                    progress(done)
                fill()
        return {"bytes_scanned": done, "bytes_total": total, "hits": counts, "complete": done >= total}
