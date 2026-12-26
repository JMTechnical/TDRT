"""Read-only exFAT analysis: boot region, FAT, allocation bitmap, active + deleted directory entries.

Written against Microsoft's published exFAT specification. Nothing here writes to the source.
"""
from __future__ import annotations

import struct
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Iterator, Optional

import numpy as np

EOC = 0xFFFFFFFF
BAD_CLUSTER = 0xFFFFFFF7
ENTRY = 32

ATTR_READONLY, ATTR_HIDDEN, ATTR_SYSTEM, ATTR_DIRECTORY, ATTR_ARCHIVE = 0x01, 0x02, 0x04, 0x10, 0x20


class ExFATError(Exception):
    pass


def boot_checksum(region: bytes, bytes_per_sector: int) -> int:
    cs = 0
    for i in range(11 * bytes_per_sector):
        if i in (106, 107, 112):
            continue
        cs = ((((cs & 1) << 31) | (cs >> 1)) + region[i]) & 0xFFFFFFFF
    return cs


def entry_set_checksum(data: bytes) -> int:
    cs = 0
    for i, b in enumerate(data):
        if i in (2, 3):
            continue
        cs = ((((cs & 1) << 15) | (cs >> 1)) + b) & 0xFFFF
    return cs


def decode_timestamp(ts: int, cs10: int = 0, tz: int = 0) -> Optional[str]:
    """exFAT timestamp -> ISO-8601. A UTC offset is appended only when the entry marks it valid."""
    if not ts:
        return None
    try:
        dt = datetime(((ts >> 25) & 0x7F) + 1980, (ts >> 21) & 0xF, (ts >> 16) & 0x1F,
                      (ts >> 11) & 0x1F, (ts >> 5) & 0x3F, min((ts & 0x1F) * 2, 59))
    except ValueError:
        return None
    if 0 < cs10 < 200:
        dt += timedelta(milliseconds=cs10 * 10)
    s = dt.isoformat(timespec="milliseconds" if dt.microsecond else "seconds")
    if tz & 0x80:
        q = tz & 0x7F
        if q >= 64:
            q -= 128
        mins = q * 15
        s += f"{'-' if mins < 0 else '+'}{abs(mins) // 60:02d}:{abs(mins) % 60:02d}"
    return s


@dataclass
class BootSector:
    partition_offset: int
    volume_length: int
    fat_offset: int
    fat_length: int
    cluster_heap_offset: int
    cluster_count: int
    root_cluster: int
    serial: int
    revision: int
    flags: int
    bps_shift: int
    spc_shift: int
    num_fats: int
    percent_in_use: int

    @property
    def bytes_per_sector(self) -> int:
        return 1 << self.bps_shift

    @property
    def cluster_size(self) -> int:
        return 1 << (self.bps_shift + self.spc_shift)

    @property
    def volume_dirty(self) -> bool:
        return bool(self.flags & 0x2)

    @classmethod
    def parse(cls, b: bytes) -> "BootSector":
        if len(b) < 512 or b[3:11] != b"EXFAT   ":
            raise ExFATError("no exFAT signature")
        (po, vl, fo, fl, cho, cc, rc, serial, rev, flags, bps, spc, nf, _drive, pct) = struct.unpack_from(
            "<QQIIIIIIHHBBBBB", b, 64)
        bs = cls(po, vl, fo, fl, cho, cc, rc, serial, rev, flags, bps, spc, nf, pct)
        if not (9 <= bps <= 12 and spc <= 25 - bps and nf in (1, 2) and cc > 0 and rc >= 2
                and fo >= 24 and cho >= fo + fl and b[510:512] == b"\x55\xaa"):
            raise ExFATError("exFAT boot sector fields out of range")
        return bs

    def to_dict(self) -> dict:
        d = asdict(self)
        d.update(bytes_per_sector=self.bytes_per_sector, cluster_size=self.cluster_size,
                 volume_dirty=self.volume_dirty, serial=f"{self.serial:08X}")
        return d


@dataclass
class DirEntry:
    name: str
    path: str = ""
    is_dir: bool = False
    deleted: bool = False
    orphan: bool = False
    attrs: int = 0
    size: int = 0
    valid_size: int = 0
    first_cluster: int = 0
    no_fat_chain: bool = False
    dirent_offset: int = -1  # volume-relative byte offset of the File entry
    created: Optional[str] = None
    modified: Optional[str] = None
    accessed: Optional[str] = None
    checksum_ok: bool = True
    set_len: int = 0
    extents: list = field(default_factory=list)  # [[first_cluster, count], ...]
    extent_method: str = ""

    @property
    def hidden(self) -> bool:
        return bool(self.attrs & ATTR_HIDDEN)

    def to_dict(self) -> dict:
        return asdict(self)


def parse_entry_set(raw: bytes) -> Optional[DirEntry]:
    """Parse a File + Stream Extension + File Name entry set starting at raw[0] (active or deleted)."""
    if len(raw) < 3 * ENTRY or raw[0] & 0x7F != 0x05:
        return None
    secondaries = raw[1]
    total = (secondaries + 1) * ENTRY
    if not 2 <= secondaries <= 18 or len(raw) < total or raw[ENTRY] & 0x7F != 0x40:
        return None
    name_len = raw[ENTRY + 3]
    name_entries = -(-name_len // 15)
    if name_len == 0 or name_entries > secondaries - 1:
        return None
    chars = bytearray()
    for k in range(name_entries):
        e = raw[(2 + k) * ENTRY:(3 + k) * ENTRY]
        if e[0] & 0x7F != 0x41:
            return None
        chars += e[2:32]
    name = chars[:name_len * 2].decode("utf-16-le", "replace")
    restored = bytearray(raw[:total])
    for k in range(secondaries + 1):
        restored[k * ENTRY] |= 0x80
    checksum_ok = entry_set_checksum(restored) == struct.unpack_from("<H", raw, 2)[0]
    if not checksum_ok and (any(ord(c) < 0x20 for c in name) or "\ufffd" in name):
        return None
    attrs, = struct.unpack_from("<H", raw, 4)
    c_ts, m_ts, a_ts, c10, m10, c_tz, m_tz, a_tz = struct.unpack_from("<IIIBBBBB", raw, 8)
    flags = raw[ENTRY + 1]
    valid_len, = struct.unpack_from("<Q", raw, ENTRY + 8)
    first_cluster, data_len = struct.unpack_from("<IQ", raw, ENTRY + 20)
    return DirEntry(
        name=name, is_dir=bool(attrs & ATTR_DIRECTORY), deleted=not raw[0] & 0x80, attrs=attrs,
        size=data_len, valid_size=valid_len, first_cluster=first_cluster, no_fat_chain=bool(flags & 0x02),
        created=decode_timestamp(c_ts, c10, c_tz), modified=decode_timestamp(m_ts, m10, m_tz),
        accessed=decode_timestamp(a_ts, 0, a_tz), checksum_ok=checksum_ok, set_len=total)


def runs_from_clusters(clusters: list[int]) -> list[list[int]]:
    runs: list[list[int]] = []
    for c in clusters:
        if runs and runs[-1][0] + runs[-1][1] == c:
            runs[-1][1] += 1
        else:
            runs.append([c, 1])
    return runs


class ExFAT:
    """exFAT volume opened on a read-only source positioned at the volume start."""

    MAX_DELETED_DIR_CLUSTERS = 256

    def __init__(self, src):
        self.src = src
        self.notes: list[str] = []
        self.boot_source = "main"
        self.boot = self._load_boot()
        bs = self.boot
        self.bps = bs.bytes_per_sector
        self.cluster_size = bs.cluster_size
        self.cluster_count = bs.cluster_count
        self.heap_offset = bs.cluster_heap_offset * self.bps
        fat_bytes = src.read_at(bs.fat_offset * self.bps, min(bs.fat_length * self.bps, (bs.cluster_count + 2) * 4))
        self.fat = np.frombuffer(fat_bytes[:len(fat_bytes) // 4 * 4], dtype="<u4")
        self.label: Optional[str] = None
        self.bitmap_entry: Optional[tuple[int, int]] = None
        self.upcase_entry: Optional[tuple[int, int]] = None
        self.allocated = np.zeros(self.cluster_count, dtype=bool)
        self.bitmap_ok = False
        self._load_root_metadata()

    # boot region ------------------------------------------------------
    def _try_boot(self, sector_index: int, sector_size: int) -> Optional[tuple[BootSector, bool]]:
        base = sector_index * sector_size
        try:
            bs = BootSector.parse(self.src.read_at(base, 512))
        except ExFATError:
            return None
        region = self.src.read_at(base, 12 * bs.bytes_per_sector)
        ok = False
        if len(region) == 12 * bs.bytes_per_sector:
            stored, = struct.unpack_from("<I", region, 11 * bs.bytes_per_sector)
            ok = stored == boot_checksum(region, bs.bytes_per_sector)
        return bs, ok

    def _load_boot(self) -> BootSector:
        main = self._try_boot(0, 512)
        backup = None
        for sec in ((main[0].bytes_per_sector,) if main else (512, 4096, 1024, 2048)):
            backup = self._try_boot(12, sec)
            if backup:
                break
        self.main_boot_ok = bool(main and main[1])
        self.backup_boot_ok = bool(backup and backup[1])
        if main and (main[1] or not backup or not backup[1]):
            if not main[1]:
                self.notes.append("main boot region checksum mismatch")
            if not backup:
                self.notes.append("backup boot region unreadable or invalid")
            elif asdict(backup[0]) != asdict(main[0]):
                diff = [k for k, v in asdict(main[0]).items() if asdict(backup[0])[k] != v]
                if set(diff) - {"flags", "percent_in_use"}:
                    self.notes.append(f"backup boot sector differs from main in: {', '.join(diff)}")
            return main[0]
        if backup:
            self.boot_source = "backup"
            self.notes.append("main boot region damaged; geometry taken from the backup boot region")
            return backup[0]
        raise ExFATError("neither main nor backup exFAT boot region is usable")

    # geometry -----------------------------------------------------------
    def cluster_offset(self, cluster: int) -> int:
        return self.heap_offset + (cluster - 2) * self.cluster_size

    def offset_to_cluster(self, offset: int) -> Optional[int]:
        if offset < self.heap_offset:
            return None
        c = (offset - self.heap_offset) // self.cluster_size + 2
        return c if c < self.cluster_count + 2 else None

    def valid_cluster(self, c: int) -> bool:
        return 2 <= c < self.cluster_count + 2

    def chain(self, first: int, limit: Optional[int] = None) -> tuple[list[int], bool]:
        """Follow the FAT. Returns (clusters, terminated_by_end_of_chain_marker)."""
        limit = self.cluster_count if limit is None else limit
        out: list[int] = []
        seen: set[int] = set()
        c = first
        fat, n = self.fat, len(self.fat)
        while self.valid_cluster(c) and c < n and len(out) < limit and c not in seen:
            out.append(c)
            seen.add(c)
            nxt = int(fat[c])
            if nxt == EOC:
                return out, True
            c = nxt
        return out, False

    def is_allocated(self, cluster: int) -> bool:
        return self.valid_cluster(cluster) and bool(self.allocated[cluster - 2])

    def byte_extents(self, extents: list, size: Optional[int] = None) -> list[tuple[int, int]]:
        """Cluster runs -> (volume offset, length) ranges, trimmed to ``size`` bytes."""
        out = []
        left = size
        for first, count in extents:
            n = count * self.cluster_size
            if left is not None:
                n = min(n, left)
                left -= n
            if n > 0:
                out.append((self.cluster_offset(first), n))
        return out

    def read_extents(self, extents: list, size: Optional[int] = None) -> bytes:
        return b"".join(self.src.read_at(off, n) for off, n in self.byte_extents(extents, size))

    def allocation_state(self, extents: list) -> dict:
        """How many clusters of these runs are currently marked allocated in the bitmap."""
        allocated = 0
        total = 0
        alloc_runs = []
        for first, count in extents:
            lo, hi = max(first - 2, 0), min(first - 2 + count, self.cluster_count)
            if hi <= lo:
                continue
            seg = self.allocated[lo:hi]
            total += hi - lo
            n = int(seg.sum())
            allocated += n
            if n:
                idx = np.flatnonzero(seg)
                alloc_runs += [[int(a) + lo + 2, int(b)] for a, b in _runs(idx)]
        return {"clusters": total, "allocated": allocated, "free": total - allocated, "allocated_runs": alloc_runs}

    def free_runs(self) -> list[tuple[int, int]]:
        """Unallocated regions as (volume offset, length)."""
        idx = np.flatnonzero(~self.allocated)
        return [(self.cluster_offset(int(a) + 2), int(n) * self.cluster_size) for a, n in _runs(idx)]

    # directories --------------------------------------------------------
    def _dir_clusters(self, first: int, no_fat_chain: bool, length: int, deleted: bool) -> list[int]:
        if not self.valid_cluster(first):
            return []
        need = max(1, -(-length // self.cluster_size)) if length else None
        if no_fat_chain:
            n = need or 1
        else:
            clusters, _ = self.chain(first, need)
            if clusters and (not deleted or need is None or len(clusters) == need):
                return clusters
            n = need or 1
        if deleted:
            n = min(n, self.MAX_DELETED_DIR_CLUSTERS)
        return [c for c in range(first, first + n) if self.valid_cluster(c)]

    def _iter_dir(self, clusters: list[int]) -> Iterator[tuple[int, DirEntry | tuple]]:
        """Yield (offset, DirEntry) for file sets and (offset, (type, raw)) for other primaries."""
        offsets: list[int] = []
        buf = bytearray()
        for c in clusters:
            base = self.cluster_offset(c)
            data = self.src.read_at(base, self.cluster_size)
            buf += data
            offsets += range(base, base + len(data) - ENTRY + 1, ENTRY)
        n = len(buf) // ENTRY
        i = 0
        while i < n:
            t = buf[i * ENTRY]
            if t & 0x7F == 0x05:
                e = parse_entry_set(bytes(buf[i * ENTRY:(i + 19) * ENTRY]))
                if e:
                    e.dirent_offset = offsets[i]
                    yield offsets[i], e
                    i += e.set_len // ENTRY
                    continue
            elif t in (0x81, 0x82, 0x83):
                yield offsets[i], (t, bytes(buf[i * ENTRY:(i + 1) * ENTRY]))
            i += 1

    def _load_root_metadata(self) -> None:
        root, _ = self.chain(self.boot.root_cluster)
        self.root_clusters = root or [self.boot.root_cluster]
        for _, item in self._iter_dir(self.root_clusters):
            if isinstance(item, tuple):
                t, raw = item
                if t == 0x83:
                    self.label = raw[2:2 + min(raw[1], 11) * 2].decode("utf-16-le", "replace")
                else:
                    first, length = struct.unpack_from("<IQ", raw, 20)
                    if t == 0x81 and self.bitmap_entry is None:
                        self.bitmap_entry = (first, length)
                    elif t == 0x82:
                        self.upcase_entry = (first, length)
        if not self.bitmap_entry:
            self.notes.append("allocation bitmap entry not found in root directory")
            return
        first, length = self.bitmap_entry
        need = -(-length // self.cluster_size)
        clusters, _ = self.chain(first, need)
        if len(clusters) != need:
            clusters = list(range(first, first + need))
        data = self.read_extents(runs_from_clusters(clusters), length)
        bits = np.unpackbits(np.frombuffer(data, dtype=np.uint8), bitorder="little")[:self.cluster_count]
        if len(bits) == self.cluster_count:
            self.allocated = bits.astype(bool)
            self.bitmap_ok = True
        else:
            self.notes.append("allocation bitmap shorter than the cluster heap")

    def resolve_extents(self, e: DirEntry) -> None:
        """Fill e.extents / e.extent_method from the stream flags, the FAT and the bitmap."""
        if e.size <= 0 or not self.valid_cluster(e.first_cluster):
            e.extents, e.extent_method = [], "empty" if e.size <= 0 else "invalid_first_cluster"
            return
        need = -(-e.size // self.cluster_size)
        avail = self.cluster_count + 2 - e.first_cluster
        if e.no_fat_chain:
            e.extents = [[e.first_cluster, min(need, avail)]]
            e.extent_method = "deleted_contiguous_flag" if e.deleted else "contiguous_flag"
            return
        clusters, terminated = self.chain(e.first_cluster, need + 1)
        if len(clusters) == need and terminated:
            e.extents = runs_from_clusters(clusters)
            e.extent_method = "deleted_fat_chain" if e.deleted else "fat_chain"
            return
        if not e.deleted:
            e.extents = runs_from_clusters(clusters[:need])
            e.extent_method = "fat_chain_incomplete"
            return
        # Deleted, chain gone: classic undelete heuristics, both flagged as assumptions.
        contiguous = [[e.first_cluster, min(need, avail)]]
        state = self.allocation_state(contiguous)
        if self.bitmap_ok and state["allocated"] and not self.is_allocated(e.first_cluster):
            picked: list[int] = []
            c = e.first_cluster
            while len(picked) < need and self.valid_cluster(c):
                if not self.allocated[c - 2]:
                    picked.append(c)
                c += 1
            e.extents = runs_from_clusters(picked)
            e.extent_method = "deleted_skip_allocated_assumed"
        else:
            e.extents = contiguous
            e.extent_method = "deleted_contiguous_assumed"

    def walk(self) -> Iterator[DirEntry]:
        """All file and directory entries reachable from the root, active first, then deleted trees.

        A deleted directory entry is only descended into once every active directory is known, and
        only if no active directory owns its first cluster. Renaming or moving a directory leaves
        a deleted entry pointing at the same cluster; its contents belong to the live directory
        and must not be reported as deleted under the old name.
        """
        seen_offsets: set[int] = set()
        seen_dirs: set[int] = {self.boot.root_cluster}
        active: list[tuple[list[int], str, bool]] = [(self.root_clusters, "", False)]
        deleted_dirs: list[tuple[DirEntry, str]] = []
        while active or deleted_dirs:
            if active:
                clusters, parent, parent_deleted = active.pop()
            else:
                d, parent = deleted_dirs.pop()
                if d.first_cluster in seen_dirs:
                    continue
                seen_dirs.add(d.first_cluster)
                clusters = self._dir_clusters(d.first_cluster, d.no_fat_chain, d.size, True)
                parent_deleted = True
            for off, item in self._iter_dir(clusters):
                if isinstance(item, tuple) or off in seen_offsets:
                    continue
                seen_offsets.add(off)
                e = item
                e.path = f"{parent}/{e.name}"
                if parent_deleted:
                    e.deleted = True
                self.resolve_extents(e)
                yield e
                if not e.is_dir or not self.valid_cluster(e.first_cluster):
                    continue
                if e.deleted:
                    if e.checksum_ok:
                        deleted_dirs.append((e, e.path))
                elif e.first_cluster not in seen_dirs:
                    seen_dirs.add(e.first_cluster)
                    active.append((self._dir_clusters(e.first_cluster, e.no_fat_chain, e.size, False), e.path, False))

    def summary(self) -> dict:
        d = self.boot.to_dict()
        d.update(label=self.label, boot_source=self.boot_source, main_boot_checksum_ok=self.main_boot_ok,
                 backup_boot_checksum_ok=self.backup_boot_ok, bitmap_ok=self.bitmap_ok,
                 allocated_clusters=int(self.allocated.sum()), notes=self.notes)
        return d


def _runs(idx: np.ndarray) -> list[tuple[int, int]]:
    """Sorted index array -> (start, count) runs."""
    if len(idx) == 0:
        return []
    breaks = np.flatnonzero(np.diff(idx) != 1)
    starts = np.concatenate(([0], breaks + 1))
    ends = np.concatenate((breaks, [len(idx) - 1]))
    return [(int(idx[s]), int(e - s + 1)) for s, e in zip(starts, ends)]
