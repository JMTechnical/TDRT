"""Partition table (MBR / GPT) parsing and filesystem signature detection."""
from __future__ import annotations

import struct
import uuid
from dataclasses import asdict, dataclass
from typing import Optional


@dataclass
class Partition:
    index: int
    offset: int
    size: int
    scheme: str  # mbr | gpt | none
    type: str
    fs_type: Optional[str] = None
    name: Optional[str] = None

    def to_dict(self) -> dict:
        return asdict(self)


def detect_fs(src, offset: int = 0) -> Optional[str]:
    b = src.read_at(offset, 2048)
    if len(b) < 512:
        return None
    if b[3:11] == b"EXFAT   ":
        return "exfat"
    if b[3:11] == b"NTFS    ":
        return "ntfs"
    if b[82:90] == b"FAT32   ":
        return "fat32"
    if b[54:59] in (b"FAT16", b"FAT12"):
        return "fat16"
    if len(b) >= 1082 and b[1080:1082] == b"\x53\xef":
        return "ext"
    # exFAT with a destroyed main boot sector: the backup lives 12 sectors in
    for sec in (512, 4096):
        bb = src.read_at(offset + 12 * sec, 512)
        if bb[3:11] == b"EXFAT   ":
            return "exfat"
    return None


def _mbr_entries(sector: bytes):
    for i in range(4):
        e = sector[446 + 16 * i: 462 + 16 * i]
        ptype = e[4]
        lba, count = struct.unpack("<II", e[8:16])
        if ptype and count:
            yield i + 1, ptype, lba, count


def _gpt(src, sec: int) -> list[Partition]:
    hdr = src.read_at(sec, 92)
    if hdr[:8] != b"EFI PART":
        return []
    entries_lba, n, esize = struct.unpack("<QII", hdr[72:88])
    n = min(n, 256)
    table = src.read_at(entries_lba * sec, n * esize)
    parts = []
    for i in range(n):
        e = table[i * esize:(i + 1) * esize]
        if len(e) < 128 or e[:16] == b"\0" * 16:
            continue
        first, last = struct.unpack("<QQ", e[32:48])
        name = e[56:128].decode("utf-16-le", "replace").rstrip("\0")
        off = first * sec
        parts.append(Partition(i + 1, off, (last - first + 1) * sec, "gpt", str(uuid.UUID(bytes_le=e[:16])),
                               detect_fs(src, off), name))
    return parts


def read_partitions(src) -> list[Partition]:
    """Partitions of a disk image; a bare volume is returned as a single 'none' scheme partition."""
    fs = detect_fs(src, 0)
    if fs:
        return [Partition(0, 0, src.size, "none", "volume", fs)]
    sector0 = src.read_at(0, 512)
    parts: list[Partition] = []
    if len(sector0) == 512 and sector0[510:512] == b"\x55\xaa":
        entries = list(_mbr_entries(sector0))
        if any(t == 0xEE for _, t, _, _ in entries):
            for sec in (src.sector_size, 512, 4096):
                parts = _gpt(src, sec)
                if parts:
                    return parts
        sec = src.sector_size if src.sector_size in (512, 4096) else 512
        for idx, ptype, lba, count in entries:
            if ptype in (0x05, 0x0F):  # extended: walk the EBR chain
                ext_base, nxt, n = lba, lba, 5
                seen = set()
                while nxt not in seen and len(seen) < 64:
                    seen.add(nxt)
                    ebr = src.read_at(nxt * sec, 512)
                    if len(ebr) < 512 or ebr[510:512] != b"\x55\xaa":
                        break
                    ents = list(_mbr_entries(ebr))
                    link = None
                    for _, t, l, c in ents:
                        if t in (0x05, 0x0F):
                            link = ext_base + l
                        else:
                            off = (nxt + l) * sec
                            parts.append(Partition(n, off, c * sec, "mbr", f"0x{t:02x}", detect_fs(src, off)))
                            n += 1
                    if link is None:
                        break
                    nxt = link
                continue
            off = lba * sec
            if off < src.size:
                parts.append(Partition(idx, off, min(count * sec, src.size - off), "mbr", f"0x{ptype:02x}",
                                       detect_fs(src, off)))
    if not parts:
        parts = [Partition(0, 0, src.size, "none", "unknown", None)]
    return parts
