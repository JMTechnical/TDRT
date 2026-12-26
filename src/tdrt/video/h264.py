"""H.264 / H.265 elementary-stream helpers: NAL walking, SPS parsing, signature checks, salvage."""
from __future__ import annotations

from typing import Callable, Iterator, Optional

import numpy as np

Reader = Callable[[int, int], bytes]

START_CODE = b"\x00\x00\x00\x01"

# NAL header bytes accepted as the start of an H.264 NAL unit inside a headless fragment
NAL_LUT = np.zeros(256, dtype=bool)
for _ref in range(4):
    for _t in (1, 5, 6, 7, 8, 9):
        if (_t in (5, 7, 8) and _ref == 0) or (_t in (6, 9) and _ref != 0):
            continue
        NAL_LUT[(_ref << 5) | _t] = True


def find_chain_starts(a: np.ndarray) -> np.ndarray:
    """Offsets in a uint8 buffer where a plausible length-prefixed NAL is directly followed by another."""
    if len(a) <= 16:
        return np.empty(0, dtype=np.int64)
    m = (a[:-4] == 0) & (a[1:-3] < 0x40) & NAL_LUT[a[4:]]
    cand = np.flatnonzero(m)
    if not len(cand):
        return cand
    length = (a[cand + 1].astype(np.int64) << 16) | (a[cand + 2].astype(np.int64) << 8) | a[cand + 3]
    nxt = cand + 4 + length
    ok = (length > 0) & (nxt < len(m))
    ok[ok] &= m[nxt[ok]]
    return cand[ok]


def scan_chains(read: Reader, size: int, block: int = 8 << 20, min_nals: int = 8) -> list[dict]:
    """Locate runs of well-formed AVCC NAL units anywhere in a file (no container needed)."""
    chains: list[dict] = []
    pos = 0
    covered = 0
    while pos < size:
        data = read(pos, min(block + 4096, size - pos))
        if not data:
            break
        for c in find_chain_starts(np.frombuffer(data, dtype=np.uint8)):
            start = pos + int(c)
            if start < covered or int(c) >= block:
                continue
            end, nals, frames, keys = start, 0, 0, 0
            for off, nal in iter_avcc_nals(read, start, size):
                if not NAL_LUT[nal[0]]:
                    break
                nals += 1
                t = nal[0] & 0x1F
                frames += t in (1, 5)
                keys += t == 5
                end = off + 4 + len(nal)
            covered = max(end, start + 1)
            if nals >= min_nals and frames >= 2:
                chains.append({"start": start, "end": end, "frames": frames, "keyframes": keys})
        pos += block
    return chains


MAX_NAL = 8 << 20


def strip_emulation_prevention(data: bytes) -> bytes:
    out = bytearray()
    zeros = 0
    for b in data:
        if zeros >= 2 and b == 3:
            zeros = 0
            continue
        out.append(b)
        zeros = zeros + 1 if b == 0 else 0
    return bytes(out)


class _Bits:
    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def u(self, n: int) -> int:
        v = 0
        for _ in range(n):
            byte = self.data[self.pos >> 3]
            v = (v << 1) | ((byte >> (7 - (self.pos & 7))) & 1)
            self.pos += 1
        return v

    def ue(self) -> int:
        zeros = 0
        while self.u(1) == 0:
            zeros += 1
            if zeros > 32:
                raise ValueError("bad exp-golomb code")
        return (1 << zeros) - 1 + (self.u(zeros) if zeros else 0)

    def se(self) -> int:
        k = self.ue()
        return (k + 1) // 2 if k & 1 else -(k // 2)


def parse_sps(nal: bytes) -> Optional[dict]:
    """Decode profile, level and picture size from an H.264 SPS NAL (with its 1-byte header)."""
    try:
        if len(nal) < 4 or nal[0] & 0x1F != 7:
            return None
        b = _Bits(strip_emulation_prevention(nal[1:]))
        profile = b.u(8)
        b.u(8)
        level = b.u(8)
        b.ue()
        chroma = 1
        if profile in (100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135):
            chroma = b.ue()
            if chroma == 3:
                b.u(1)
            b.ue()
            b.ue()
            b.u(1)
            if b.u(1):
                for i in range(8 if chroma != 3 else 12):
                    if b.u(1):
                        last, nxt = 8, 8
                        for _ in range(16 if i < 6 else 64):
                            if nxt:
                                nxt = (last + b.se()) % 256
                            last = nxt or last
        b.ue()
        poc = b.ue()
        if poc == 0:
            b.ue()
        elif poc == 1:
            b.u(1)
            b.se()
            b.se()
            for _ in range(b.ue()):
                b.se()
        b.ue()
        b.u(1)
        w_mbs = b.ue() + 1
        h_units = b.ue() + 1
        frame_mbs_only = b.u(1)
        if not frame_mbs_only:
            b.u(1)
        b.u(1)
        crop = [0, 0, 0, 0]
        if b.u(1):
            crop = [b.ue(), b.ue(), b.ue(), b.ue()]
        sub_w = 1 if chroma in (0, 3) else 2
        sub_h = (2 - frame_mbs_only) * (2 if chroma == 1 else 1)
        width = w_mbs * 16 - (crop[0] + crop[1]) * sub_w
        height = (2 - frame_mbs_only) * h_units * 16 - (crop[2] + crop[3]) * sub_h
        if not (16 <= width <= 16384 and 16 <= height <= 16384):
            return None
        return {"profile": profile, "level": level, "width": width, "height": height}
    except (IndexError, ValueError):
        return None


def iter_avcc_nals(read: Reader, start: int, end: int, length_size: int = 4,
                   block: int = 4 << 20) -> Iterator[tuple[int, bytes]]:
    """Yield (offset, nal) for length-prefixed NAL units; stops at the first malformed unit."""
    pos = start
    buf = b""
    buf_off = start
    while pos + length_size < end:
        rel = pos - buf_off
        if rel + length_size + 1 > len(buf):
            buf = read(pos, min(block, end - pos))
            buf_off, rel = pos, 0
            if len(buf) < length_size + 1:
                return
        n = int.from_bytes(buf[rel:rel + length_size], "big")
        if n == 0 or n > MAX_NAL or pos + length_size + n > end or buf[rel + length_size] & 0x80:
            return
        if rel + length_size + n > len(buf):
            buf = read(pos, max(block, length_size + n))
            buf_off, rel = pos, 0
            if len(buf) < length_size + n:
                return
        yield pos, buf[rel + length_size:rel + length_size + n]
        pos += length_size + n


def _complete_nals(read: Reader, start: int, end: int) -> Iterator[tuple[int, bytes]]:
    """NAL units of a run, withholding a final unit that ends in a zero byte. No H.264 NAL ends in
    one, so such a unit runs into missing (zero-filled) data and is not a complete frame."""
    prev = None
    for item in iter_avcc_nals(read, start, end):
        if prev is not None:
            yield prev
        prev = item
    if prev is not None and prev[1][-1] != 0:
        yield prev


def chain_to_annexb(read: Reader, start: int, end: int, out, prefix_nals: tuple = ()) -> dict:
    """Convert a run of AVCC NAL units to Annex-B, starting at its first keyframe.

    Genuine Tesla clips carry SPS/PPS once, at the first keyframe of the file, so a run that
    begins anywhere else has none. ``prefix_nals`` (SPS, PPS) are written first in that case;
    the caller records where they came from. A run with neither is not written at all.
    """
    stats = {"frames": 0, "keyframes": 0, "frames_dropped_before_first_keyframe": 0, "bytes_written": 0,
             "own_parameter_sets": False, "no_parameter_sets": False}
    started = False
    held: list[bytes] = []  # non-slice NALs (parameter sets, SEI) of the access unit being read
    for _, nal in _complete_nals(read, start, end):
        t = nal[0] & 0x1F
        if not 1 <= t <= 12:
            break
        if not started:
            if t == 1:
                stats["frames_dropped_before_first_keyframe"] += 1
                held = []
                continue
            if t != 5:
                held.append(nal)
                continue
            own = {n[0] & 0x1F for n in held} >= {7, 8}
            if not own and not prefix_nals:
                stats["no_parameter_sets"] = True
                return stats
            started = True
            stats["own_parameter_sets"] = own
            held = ([] if own else list(prefix_nals)) + held
        if t not in (1, 5):
            held.append(nal)  # written with its picture; left out if the run ends before one arrives
            continue
        stats["frames"] += 1
        stats["keyframes"] += t == 5
        for p in held + [nal]:
            out.write(START_CODE + p)
            stats["bytes_written"] += 4 + len(p)
        held = []
    return stats


def parameter_sets_in(read: Reader, start: int, end: int, max_nals: int = 256) -> Optional[tuple[bytes, bytes]]:
    """First (SPS, PPS) pair among the leading NAL units of a run, if it carries one."""
    sps = pps = None
    for n, (_, nal) in enumerate(iter_avcc_nals(read, start, end)):
        t = nal[0] & 0x1F
        if t == 7 and sps is None:
            sps = nal
        elif t == 8 and pps is None:
            pps = nal
        if (sps and pps) or n >= max_nals:
            break
    return (sps, pps) if sps and pps and parse_sps(sps) else None
