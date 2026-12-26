"""ISO-BMFF (MP4) structure parsing and validation, independent of FFmpeg."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

Reader = Callable[[int, int], bytes]

TOP_LEVEL = {b"ftyp", b"free", b"skip", b"wide", b"mdat", b"moov", b"moof", b"mfra", b"sidx", b"styp",
             b"uuid", b"meta", b"pdin"}
CONTAINERS = {b"moov", b"trak", b"mdia", b"minf", b"stbl", b"edts", b"mvex", b"moof", b"traf", b"dinf", b"udta"}
VIDEO_CODECS = {b"avc1": "h264", b"avc3": "h264", b"hvc1": "h265", b"hev1": "h265"}
MP4_EPOCH = datetime(1904, 1, 1, tzinfo=timezone.utc)
MAX_MOOV = 64 << 20


def file_reader(path) -> tuple[Reader, int, Callable[[], None]]:
    import os
    f = open(path, "rb")
    size = os.fstat(f.fileno()).st_size

    def read(off: int, n: int) -> bytes:
        f.seek(off)
        return f.read(n)
    return read, size, f.close


def bytes_reader(data: bytes) -> Reader:
    return lambda off, n: data[off:off + n]


@dataclass
class Box:
    type: bytes
    offset: int
    size: int
    header: int
    truncated: bool = False

    @property
    def name(self) -> str:
        return self.type.decode("latin1")

    @property
    def end(self) -> int:
        return self.offset + self.size

    def to_dict(self) -> dict:
        return {"type": self.name, "offset": self.offset, "size": self.size, "truncated": self.truncated}


def read_box(read: Reader, off: int, limit: int) -> Optional[Box]:
    hdr = read(off, 16)
    if len(hdr) < 8:
        return None
    size, typ = struct.unpack(">I4s", hdr[:8])
    header = 8
    if size == 1:
        if len(hdr) < 16:
            return None
        size, = struct.unpack(">Q", hdr[8:16])
        header = 16
    elif size == 0:
        size = limit - off
    if size < header or not all(32 <= c < 127 for c in typ):
        return None
    return Box(typ, off, size, header, truncated=off + size > limit)


def top_level_boxes(read: Reader, limit: int, start: int = 0, max_boxes: int = 256) -> list[Box]:
    """Walk top-level boxes until the data stops looking like MP4."""
    boxes: list[Box] = []
    off = start
    while off < limit and len(boxes) < max_boxes:
        b = read_box(read, off, limit)
        if b is None or b.type not in TOP_LEVEL:
            break
        boxes.append(b)
        if b.truncated:
            break
        off = b.end
    return boxes


@dataclass
class Track:
    handler: str = ""
    codec: Optional[str] = None
    fourcc: str = ""
    width: int = 0
    height: int = 0
    timescale: int = 0
    duration: int = 0
    nal_length_size: int = 4
    sps: list = field(default_factory=list)
    pps: list = field(default_factory=list)
    stts: list = field(default_factory=list)
    stss: list = field(default_factory=list)
    stsc: list = field(default_factory=list)
    sample_sizes: list = field(default_factory=list)
    chunk_offsets: list = field(default_factory=list)

    @property
    def sample_count(self) -> int:
        return len(self.sample_sizes)

    @property
    def duration_s(self) -> Optional[float]:
        return self.duration / self.timescale if self.timescale else None

    @property
    def fps(self) -> Optional[float]:
        d = self.duration_s
        return self.sample_count / d if d else None

    def samples(self) -> list[tuple[int, int]]:
        """(file offset, size) for every sample, from stsc / stco / stsz."""
        out: list[tuple[int, int]] = []
        if not self.chunk_offsets or not self.stsc:
            return out
        sizes, n, si = self.sample_sizes, len(self.sample_sizes), 0
        for ci, coff in enumerate(self.chunk_offsets, 1):
            per = 0
            for first, count, _ in self.stsc:
                if first <= ci:
                    per = count
                else:
                    break
            off = coff
            for _ in range(per):
                if si >= n:
                    return out
                out.append((off, sizes[si]))
                off += sizes[si]
                si += 1
        return out

    def sample_times(self) -> list[float]:
        """Presentation-order decode time (s) per sample from stts."""
        out: list[float] = []
        t = 0
        ts = self.timescale or 1
        for count, delta in self.stts:
            for _ in range(count):
                out.append(t / ts)
                t += delta
        return out


@dataclass
class Moov:
    timescale: int = 0
    duration: int = 0
    creation_time: Optional[str] = None
    modification_time: Optional[str] = None
    tracks: list = field(default_factory=list)

    @property
    def duration_s(self) -> Optional[float]:
        return self.duration / self.timescale if self.timescale else None

    @property
    def video(self) -> Optional[Track]:
        for t in self.tracks:
            if t.handler == "vide":
                return t
        return None


def _mp4_time(v: int) -> Optional[str]:
    if not v:
        return None
    try:
        return (MP4_EPOCH + timedelta(seconds=v)).replace(tzinfo=timezone.utc).isoformat()
    except OverflowError:
        return None


def _children(data: bytes, start: int, end: int):
    off = start
    while off + 8 <= end:
        size, typ = struct.unpack_from(">I4s", data, off)
        header = 8
        if size == 1 and off + 16 <= end:
            size, = struct.unpack_from(">Q", data, off + 8)
            header = 16
        elif size == 0:
            size = end - off
        if size < header or off + size > end:
            return
        yield typ, off + header, off + size
        off += size


def _parse_stsd(data: bytes, s: int, e: int, trk: Track) -> None:
    if e - s < 8:
        return
    off = s + 8
    for typ, bs, be in _children(data, off, e):
        trk.fourcc = typ.decode("latin1")
        trk.codec = VIDEO_CODECS.get(typ, trk.fourcc)
        if typ in VIDEO_CODECS and be - bs >= 78:
            trk.width, trk.height = struct.unpack_from(">HH", data, bs + 24)
            for ctyp, cs, ce in _children(data, bs + 78, be):
                if ctyp == b"avcC" and ce - cs >= 7:
                    trk.nal_length_size = (data[cs + 4] & 3) + 1
                    p = cs + 6
                    for _ in range(data[cs + 5] & 0x1F):
                        n, = struct.unpack_from(">H", data, p)
                        trk.sps.append(data[p + 2:p + 2 + n])
                        p += 2 + n
                    npps = data[p]
                    p += 1
                    for _ in range(npps):
                        n, = struct.unpack_from(">H", data, p)
                        trk.pps.append(data[p + 2:p + 2 + n])
                        p += 2 + n
                elif ctyp == b"hvcC" and ce - cs >= 23:
                    trk.nal_length_size = (data[cs + 21] & 3) + 1
        return


def _parse_stbl(data: bytes, s: int, e: int, trk: Track) -> None:
    for typ, bs, be in _children(data, s, e):
        try:
            if typ == b"stsd":
                _parse_stsd(data, bs, be, trk)
            elif typ == b"stts":
                n, = struct.unpack_from(">I", data, bs + 4)
                n = min(n, (be - bs - 8) // 8)
                trk.stts = [struct.unpack_from(">II", data, bs + 8 + 8 * i) for i in range(n)]
            elif typ == b"stss":
                n, = struct.unpack_from(">I", data, bs + 4)
                n = min(n, (be - bs - 8) // 4)
                trk.stss = list(struct.unpack_from(f">{n}I", data, bs + 8))
            elif typ == b"stsc":
                n, = struct.unpack_from(">I", data, bs + 4)
                n = min(n, (be - bs - 8) // 12)
                trk.stsc = [struct.unpack_from(">III", data, bs + 8 + 12 * i) for i in range(n)]
            elif typ == b"stsz":
                uniform, n = struct.unpack_from(">II", data, bs + 4)
                if uniform:
                    trk.sample_sizes = [uniform] * min(n, 10_000_000)
                else:
                    n = min(n, (be - bs - 12) // 4)
                    trk.sample_sizes = list(struct.unpack_from(f">{n}I", data, bs + 12))
            elif typ == b"stco":
                n, = struct.unpack_from(">I", data, bs + 4)
                n = min(n, (be - bs - 8) // 4)
                trk.chunk_offsets = list(struct.unpack_from(f">{n}I", data, bs + 8))
            elif typ == b"co64":
                n, = struct.unpack_from(">I", data, bs + 4)
                n = min(n, (be - bs - 8) // 8)
                trk.chunk_offsets = list(struct.unpack_from(f">{n}Q", data, bs + 8))
        except struct.error:
            continue


def _parse_trak(data: bytes, s: int, e: int) -> Track:
    trk = Track()
    for typ, bs, be in _children(data, s, e):
        if typ != b"mdia":
            continue
        for mtyp, ms, me in _children(data, bs, be):
            try:
                if mtyp == b"mdhd":
                    if data[ms] == 1:
                        trk.timescale, trk.duration = struct.unpack_from(">IQ", data, ms + 20)
                    else:
                        trk.timescale, trk.duration = struct.unpack_from(">II", data, ms + 12)
                elif mtyp == b"hdlr":
                    trk.handler = data[ms + 8:ms + 12].decode("latin1")
                elif mtyp == b"minf":
                    for ityp, is_, ie in _children(data, ms, me):
                        if ityp == b"stbl":
                            _parse_stbl(data, is_, ie, trk)
            except (struct.error, IndexError):
                continue
    return trk


def parse_moov(data: bytes) -> Optional[Moov]:
    """Parse a complete moov box (including its 8/16 byte header)."""
    if len(data) < 16 or data[4:8] != b"moov":
        return None
    size, = struct.unpack_from(">I", data, 0)
    header = 8
    if size == 1:
        size, = struct.unpack_from(">Q", data, 8)
        header = 16
    end = min(size, len(data))
    moov = Moov()
    found_mvhd = False
    for typ, bs, be in _children(data, header, end):
        try:
            if typ == b"mvhd":
                found_mvhd = True
                if data[bs] == 1:
                    c, m, moov.timescale, moov.duration = struct.unpack_from(">QQIQ", data, bs + 4)
                else:
                    c, m, moov.timescale, moov.duration = struct.unpack_from(">IIII", data, bs + 4)
                moov.creation_time, moov.modification_time = _mp4_time(c), _mp4_time(m)
            elif typ == b"trak":
                moov.tracks.append(_parse_trak(data, bs, be))
        except struct.error:
            continue
    return moov if found_mvhd else None


def find_moov(read: Reader, size: int, block: int = 4 << 20) -> Optional[Moov]:
    """Locate and parse a moov box anywhere in the data, searching back from the end (where Tesla
    writes it). For recordings whose leading boxes are damaged and cannot be walked from offset 0."""
    end = size
    while end > 0:
        start = max(0, end - block)
        data = read(start, min(block + 16, size - start))
        p = data.rfind(b"moov")
        while p != -1:
            if p >= 4 and data[p + 8:p + 12] == b"mvhd":
                n = int.from_bytes(data[p - 4:p], "big")
                if 100 <= n <= MAX_MOOV and start + p - 4 + n <= size:
                    moov = parse_moov(read(start + p - 4, n))
                    if moov:
                        return moov
            p = data.rfind(b"moov", 0, p)
        end = start
    return None


def _check_nal_structure(read: Reader, samples: list, nal_len: int, checks: int = 64) -> tuple[int, int]:
    """Spot-check that sampled access units are made of well-formed length-prefixed NAL units."""
    if not samples:
        return 0, 0
    step = max(1, len(samples) // checks)
    ok = total = 0
    for off, size in samples[::step]:
        total += 1
        data = read(off, min(size, 1 << 20))
        if len(data) < min(size, 1 << 20) or size < nal_len + 1:
            continue
        p, good = 0, True
        while p + nal_len < len(data):
            n = int.from_bytes(data[p:p + nal_len], "big")
            if n == 0 or p + nal_len + n > size or data[p + nal_len] & 0x80:
                good = False
                break
            p += nal_len + n
            if p >= len(data):
                break
        if good and (p == size or len(data) < size):
            ok += 1
    return ok, total


def count_valid_samples(read: Reader, size: int, track: Track) -> dict:
    """Check every indexed frame for well-formed NAL structure (used on reconstructed files)."""
    samples = [s for s in track.samples()]
    flags = []
    for off, n in samples:
        if off + n > size:
            flags.append(False)
            continue
        ok, _ = _check_nal_structure(read, [(off, n)], track.nal_length_size, checks=1)
        flags.append(bool(ok))
    keyframes = [i - 1 for i in track.stss if 0 < i <= len(flags)]
    first_good_key = next((k for k in keyframes if flags[k]), None)
    return {"frames_indexed": len(flags), "frames_intact": sum(flags),
            "first_intact_keyframe": first_good_key,
            "frames_from_first_intact_keyframe": sum(flags[first_good_key:]) if first_good_key is not None else 0}


def validate(read: Reader, size: int) -> dict:
    """Structural validation. Never decodes video; see video.ffmpeg for decode tests."""
    res: dict = {"status": "not_mp4", "size": size, "boxes": [], "problems": []}
    boxes = top_level_boxes(read, size)
    res["boxes"] = [b.to_dict() for b in boxes]
    types = [b.type for b in boxes]
    if not boxes or boxes[0].type != b"ftyp":
        return res
    res["brand"] = read(8, 4).decode("latin1")
    mdat = next((b for b in boxes if b.type == b"mdat"), None)
    moov_box = next((b for b in boxes if b.type == b"moov"), None)
    covered = boxes[-1].end
    if boxes[-1].truncated:
        res["problems"].append(f"{boxes[-1].name} box runs past end of data ({boxes[-1].end} > {size})")
    elif covered < size:
        res["problems"].append(f"{size - covered} bytes after the last recognised box")
    if mdat is None:
        res["status"] = "corrupt"
        res["problems"].append("no mdat box")
        return res
    if moov_box is None or moov_box.truncated or moov_box.size > MAX_MOOV:
        res["status"] = "truncated" if (mdat.truncated or boxes[-1].truncated) else "no_moov"
        res["problems"].append("no usable moov box (index missing); video data may still be salvageable")
        return res
    moov = parse_moov(read(moov_box.offset, moov_box.size))
    if moov is None:
        res["status"] = "corrupt"
        res["problems"].append("moov box does not parse")
        return res
    res.update(moov_at_end=types.index(b"moov") > types.index(b"mdat"), duration_s=moov.duration_s,
               creation_time=moov.creation_time, modification_time=moov.modification_time)
    v = moov.video
    if v is None:
        res["status"] = "corrupt"
        res["problems"].append("no video track")
        return res
    samples = v.samples()
    lo, hi = mdat.offset + mdat.header, min(mdat.end, size)
    in_bounds = sum(1 for off, n in samples if lo <= off and off + n <= hi)
    ok, checked = (0, 0)
    if v.codec in ("h264", "h265"):
        ok, checked = _check_nal_structure(read, [s for s in samples if s[0] + s[1] <= size], v.nal_length_size)
    res["video"] = {"codec": v.codec, "width": v.width, "height": v.height, "samples": v.sample_count,
                    "duration_s": v.duration_s, "fps": round(v.fps, 3) if v.fps else None,
                    "keyframes": len(v.stss), "samples_in_bounds": in_bounds,
                    "nal_checks_ok": ok, "nal_checks": checked}
    if not samples:
        res["status"] = "corrupt"
        res["problems"].append("video track has no samples")
    elif in_bounds < len(samples):
        res["status"] = "truncated"
        res["problems"].append(f"{len(samples) - in_bounds} of {len(samples)} samples lie outside the media data")
    elif checked and ok < checked:
        res["status"] = "corrupt"
        res["problems"].append(f"{checked - ok} of {checked} sampled frames are not valid NAL data "
                               "(foreign or overwritten data inside the file)")
    else:
        res["status"] = "valid"
    return res
