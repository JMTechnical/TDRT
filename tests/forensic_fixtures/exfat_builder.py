"""Minimal exFAT volume writer for building forensic test images.

Written from Microsoft's exFAT specification and independent of tdrt.filesystems.exfat. Besides
ordinary files and directories it can leave the traces a real medium carries after use: deleted
entry sets, freed clusters with their data still present, stale FAT chains, clusters reused by a
newer file, directories whose own entry is gone, data with no directory entry at all, and a
damaged main boot region.
"""
from __future__ import annotations

import random
import struct
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

ENTRY = 32
EOC = 0xFFFFFFFF


def _rot16(cs: int, b: int) -> int:
    return ((((cs & 1) << 15) | (cs >> 1)) + b) & 0xFFFF


def _rot32(cs: int, b: int) -> int:
    return ((((cs & 1) << 31) | (cs >> 1)) + b) & 0xFFFFFFFF


def _timestamp(dt: Optional[datetime]) -> tuple[int, int]:
    if dt is None:
        return 0, 0
    ts = ((dt.year - 1980) << 25) | (dt.month << 21) | (dt.day << 16) | (dt.hour << 11) | (dt.minute << 5) | (dt.second // 2)
    return ts, (dt.second % 2) * 100 + dt.microsecond // 10000


def _tz_byte(minutes: Optional[int]) -> int:
    return 0 if minutes is None else 0x80 | ((minutes // 15) & 0x7F)


@dataclass
class Node:
    path: str
    name: str
    is_dir: bool
    set_offset: int            # volume-relative offset of the File entry
    set_entries: int
    runs: list                 # [(first cluster, count), ...]
    size: int
    deleted: bool = False
    used: int = 0              # directory only: entry slots in use
    children: list = field(default_factory=list)

    @property
    def clusters(self) -> list[int]:
        return [c for first, n in self.runs for c in range(first, first + n)]


class ExFatImage:
    def __init__(self, size: int = 24 << 20, cluster_size: int = 4096, *, sector: int = 512,
                 partition_offset: int = 1 << 20, label: str = "TESLACAM", serial: int = 0x5E57DA7A,
                 dirty: bool = True, dir_clusters: int = 2):
        self.sector, self.cs = sector, cluster_size
        self.partition_offset = partition_offset
        self.spc = cluster_size // sector
        self.vol_size = size - partition_offset
        self.vol_sectors = self.vol_size // sector
        self.fat_offset = 128
        self.fat_length = -(-((self.vol_sectors // self.spc + 2) * 4) // sector)
        self.heap_offset = -(-(self.fat_offset + self.fat_length) // self.spc) * self.spc
        self.cluster_count = (self.vol_sectors - self.heap_offset) // self.spc
        self.vol = bytearray(self.vol_size)
        self.fat = [0] * (self.cluster_count + 2)
        self.fat[0], self.fat[1] = 0xFFFFFFF8, EOC
        self.bitmap = bytearray(-(-self.cluster_count // 8))
        self.serial, self.dirty, self.dir_clusters = serial, dirty, dir_clusters
        self._next = 2
        self.nodes: dict[str, Node] = {}

        bitmap_clusters = -(-len(self.bitmap) // cluster_size)
        self.bitmap_first = self.reserve(bitmap_clusters)
        self._claim([(self.bitmap_first, bitmap_clusters)], chain=True)
        upcase = b"".join(struct.pack("<H", ord(chr(c).upper()) if c < 128 else c) for c in range(128))
        upcase += struct.pack("<HH", 0xFFFF, 0x10000 - 128)
        upcase_first = self.reserve(1)
        self._claim([(upcase_first, 1)], chain=True)
        self._write([(upcase_first, 1)], upcase)
        checksum = 0
        for b in upcase:
            checksum = _rot32(checksum, b)

        root_first = self.reserve(dir_clusters)
        self._claim([(root_first, dir_clusters)], chain=True)
        self.root = Node("", "", True, -1, 0, [(root_first, dir_clusters)], dir_clusters * cluster_size)
        self.nodes[""] = self.root
        lab = bytearray(ENTRY)
        lab[0], lab[1] = 0x83, len(label)
        lab[2:2 + 2 * len(label)] = label.encode("utf-16-le")
        bm = bytearray(ENTRY)
        bm[0] = 0x81
        struct.pack_into("<IQ", bm, 20, self.bitmap_first, len(self.bitmap))
        up = bytearray(ENTRY)
        up[0] = 0x82
        struct.pack_into("<I", up, 4, checksum)
        struct.pack_into("<IQ", up, 20, upcase_first, len(upcase))
        self._append_entries(self.root, bytes(lab + bm + up))

    # --- geometry / allocation ---------------------------------------------------------------
    def cluster_offset(self, cluster: int) -> int:
        """Volume-relative byte offset of a cluster."""
        return self.heap_offset * self.sector + (cluster - 2) * self.cs

    def image_offset(self, cluster: int) -> int:
        """Byte offset within the finished image (partition offset included)."""
        return self.partition_offset + self.cluster_offset(cluster)

    def clusters_for(self, nbytes: int) -> int:
        return -(-nbytes // self.cs)

    def reserve(self, count: int) -> int:
        """Set aside ``count`` clusters at the allocation cursor without marking them used."""
        first = self._next
        if first + count > self.cluster_count + 2:
            raise ValueError("synthetic volume is full")
        self._next += count
        return first

    def _set_bits(self, runs: list, value: bool) -> None:
        for first, n in runs:
            for c in range(first - 2, first - 2 + n):
                if value:
                    self.bitmap[c >> 3] |= 1 << (c & 7)
                else:
                    self.bitmap[c >> 3] &= ~(1 << (c & 7))

    def _claim(self, runs: list, chain: bool) -> None:
        self._set_bits(runs, True)
        if chain:
            clusters = [c for first, n in runs for c in range(first, first + n)]
            for a, b in zip(clusters, clusters[1:]):
                self.fat[a] = b
            self.fat[clusters[-1]] = EOC

    def _write(self, runs: list, data: bytes) -> None:
        pos = 0
        for first, n in runs:
            chunk = data[pos:pos + n * self.cs]
            off = self.cluster_offset(first)
            self.vol[off:off + len(chunk)] = chunk
            pos += n * self.cs

    def write_raw(self, first_cluster: int, data: bytes) -> None:
        """Put bytes on the medium without any filesystem record (clusters stay free)."""
        off = self.cluster_offset(first_cluster)
        self.vol[off:off + len(data)] = data

    def read_runs(self, runs: list, size: int) -> bytes:
        return b"".join(bytes(self.vol[self.cluster_offset(f):self.cluster_offset(f) + n * self.cs])
                        for f, n in runs)[:size]

    # --- directory entries ---------------------------------------------------------------------
    def _slot_offset(self, directory: Node, slot: int) -> int:
        per = self.cs // ENTRY
        return self.cluster_offset(directory.clusters[slot // per]) + (slot % per) * ENTRY

    def _append_entries(self, directory: Node, raw: bytes) -> int:
        n = len(raw) // ENTRY
        if directory.used + n > len(directory.clusters) * self.cs // ENTRY:
            raise ValueError(f"directory {directory.path or '/'} is full; raise dir_clusters")
        first = self._slot_offset(directory, directory.used)
        for i in range(n):
            off = self._slot_offset(directory, directory.used + i)
            self.vol[off:off + ENTRY] = raw[i * ENTRY:(i + 1) * ENTRY]
        directory.used += n
        return first

    @staticmethod
    def entry_set(name: str, *, is_dir: bool, first_cluster: int, size: int, no_fat_chain: bool,
                  created: Optional[datetime], modified: Optional[datetime], accessed: Optional[datetime],
                  tz_minutes: Optional[int]) -> bytes:
        name16 = name.encode("utf-16-le")
        n_name = -(-len(name) // 15)
        f = bytearray(ENTRY)
        f[0], f[1] = 0x85, 1 + n_name
        struct.pack_into("<H", f, 4, 0x10 if is_dir else 0x20)
        (c_ts, c10), (m_ts, m10), (a_ts, _) = _timestamp(created), _timestamp(modified), _timestamp(accessed)
        struct.pack_into("<IIIBB", f, 8, c_ts, m_ts, a_ts, c10, m10)
        f[22] = f[23] = f[24] = _tz_byte(tz_minutes)
        s = bytearray(ENTRY)
        s[0], s[1], s[3] = 0xC0, 0x03 if no_fat_chain else 0x01, len(name)
        h = 0
        for b in name.upper().encode("utf-16-le"):
            h = _rot16(h, b)
        struct.pack_into("<H", s, 4, h)
        struct.pack_into("<Q", s, 8, size)
        struct.pack_into("<IQ", s, 20, first_cluster, size)
        raw = bytearray(f + s)
        for k in range(n_name):
            e = bytearray(ENTRY)
            e[0] = 0xC1
            part = name16[k * 30:(k + 1) * 30]
            e[2:2 + len(part)] = part
            raw += e
        cs = 0
        for i, b in enumerate(raw):
            if i not in (2, 3):
                cs = _rot16(cs, b)
        struct.pack_into("<H", raw, 2, cs)
        return bytes(raw)

    def _parent(self, path: str) -> tuple[Node, str]:
        parent, _, name = path.rpartition("/")
        return self.nodes[parent], name

    def mkdir(self, path: str, *, created: Optional[datetime] = None, tz_minutes: Optional[int] = 0) -> Node:
        path = path.rstrip("/")
        if path in self.nodes:
            return self.nodes[path]
        parent_path = path.rpartition("/")[0]
        if parent_path not in self.nodes:
            self.mkdir(parent_path, created=created, tz_minutes=tz_minutes)
        parent, name = self._parent(path)
        first = self.reserve(self.dir_clusters)
        runs = [(first, self.dir_clusters)]
        self._claim(runs, chain=True)
        size = self.dir_clusters * self.cs
        raw = self.entry_set(name, is_dir=True, first_cluster=first, size=size, no_fat_chain=False,
                             created=created, modified=created, accessed=created, tz_minutes=tz_minutes)
        node = Node(path, name, True, self._append_entries(parent, raw), len(raw) // ENTRY, runs, size)
        parent.children.append(node)
        self.nodes[path] = node
        return node

    def add_file(self, path: str, data: Optional[bytes], *, created: Optional[datetime] = None,
                 modified: Optional[datetime] = None, accessed: Optional[datetime] = None,
                 tz_minutes: Optional[int] = 0, runs: Optional[list] = None, size: Optional[int] = None,
                 no_fat_chain: Optional[bool] = None) -> Node:
        """Add a file. ``runs`` places it on specific clusters (fragmentation, reuse of freed space);
        ``data=None`` writes only the directory entry (a second name for clusters already on disk)."""
        parent, name = self._parent(path)
        size = len(data) if size is None else size
        if runs is None:
            n = self.clusters_for(size)
            runs = [(self.reserve(n), n)] if n else []
        contiguous = len(runs) <= 1 if no_fat_chain is None else no_fat_chain
        if runs:
            self._claim(runs, chain=not contiguous)
            if data is not None:
                self._write(runs, data)
        raw = self.entry_set(name, is_dir=False, first_cluster=runs[0][0] if runs else 0, size=size,
                             no_fat_chain=contiguous and bool(runs), created=created,
                             modified=modified or created, accessed=accessed or modified or created,
                             tz_minutes=tz_minutes)
        node = Node(path, name, False, self._append_entries(parent, raw), len(raw) // ENTRY, list(runs), size)
        parent.children.append(node)
        self.nodes[path] = node
        return node

    # --- the traces a used medium carries ------------------------------------------------------
    def delete(self, path: str, *, free: bool = True, wipe_entry: bool = False, keep_fat: bool = True) -> Node:
        """Delete as a driver would: clear the in-use bits and free the clusters; data stays.

        ``wipe_entry`` zeroes the entry set instead (as when the directory slot is later reused),
        ``free=False`` leaves the clusters allocated (entry superseded by a move/rename).
        """
        node = self.nodes[path]
        if node.is_dir:
            for child in list(node.children):
                if not child.deleted:
                    self.delete(child.path, free=free, keep_fat=keep_fat)
        for i in range(node.set_entries):
            off = node.set_offset + i * ENTRY
            if wipe_entry:
                self.vol[off:off + ENTRY] = b"\0" * ENTRY
            else:
                self.vol[off] &= 0x7F
        if free:
            self._set_bits(node.runs, False)
            if not keep_fat:
                for c in node.clusters:
                    self.fat[c] = 0
        node.deleted = True
        return node

    def rename(self, path: str, new_name: str, *, created: Optional[datetime] = None,
               tz_minutes: Optional[int] = 0) -> Node:
        """Rename as a driver does when the new name needs a different number of entries: the old
        entry set is marked deleted and a new one, pointing at the same clusters, is appended."""
        node = self.nodes.pop(path)
        parent, _ = self._parent(path)
        for i in range(node.set_entries):
            self.vol[node.set_offset + i * ENTRY] &= 0x7F
        raw = self.entry_set(new_name, is_dir=node.is_dir, first_cluster=node.runs[0][0], size=node.size,
                             no_fat_chain=not node.is_dir and len(node.runs) <= 1, created=created,
                             modified=created, accessed=created, tz_minutes=tz_minutes)
        node.set_offset, node.set_entries = self._append_entries(parent, raw), len(raw) // ENTRY
        old_prefix, node.name = path, new_name
        node.path = f"{parent.path}/{new_name}"
        self.nodes[node.path] = node
        for child_path in [p for p in self.nodes if p.startswith(old_prefix + "/")]:
            child = self.nodes.pop(child_path)
            child.path = node.path + child_path[len(old_prefix):]
            self.nodes[child.path] = child
        return node

    def corrupt_checksum(self, path: str) -> None:
        node = self.nodes[path]
        self.vol[node.set_offset + 2] ^= 0xFF

    # --- output ------------------------------------------------------------------------------
    def _boot_region(self) -> bytes:
        bs = bytearray(self.sector)
        bs[0:3], bs[3:11] = b"\xEB\x76\x90", b"EXFAT   "
        used = sum(bin(b).count("1") for b in self.bitmap)
        struct.pack_into("<QQIIIIIIHHBBBBB", bs, 64, self.partition_offset // self.sector, self.vol_sectors,
                         self.fat_offset, self.fat_length, self.heap_offset, self.cluster_count,
                         self.root.runs[0][0], self.serial, 0x0100, 0x0002 if self.dirty else 0,
                         self.sector.bit_length() - 1, self.spc.bit_length() - 1, 1, 0x80,
                         100 * used // self.cluster_count)
        bs[510:512] = b"\x55\xAA"
        region = bytearray(12 * self.sector)
        region[:self.sector] = bs
        for i in range(1, 9):
            region[(i + 1) * self.sector - 4:(i + 1) * self.sector] = b"\x00\x00\x55\xAA"
        cs = 0
        for i in range(11 * self.sector):
            if i not in (106, 107, 112):
                cs = _rot32(cs, region[i])
        region[11 * self.sector:] = struct.pack("<I", cs) * (self.sector // 4)
        return bytes(region)

    def build(self, damage: Optional[str] = None, noise_seed: Optional[int] = None) -> bytes:
        """Serialise the image. ``damage='main_boot'`` destroys the main boot region (backup intact);
        ``noise_seed`` fills every never-used cluster with random bytes instead of zeros."""
        vol = bytearray(self.vol)
        if noise_seed is not None:
            rng, pos = random.Random(noise_seed), self.cluster_offset(self._next)
            while pos < len(vol):
                n = min(16 << 20, len(vol) - pos)
                vol[pos:pos + n] = rng.randbytes(n)
                pos += n
        region = self._boot_region()
        vol[:len(region)] = region
        vol[len(region):2 * len(region)] = region
        fat = struct.pack(f"<{len(self.fat)}I", *self.fat)
        vol[self.fat_offset * self.sector:self.fat_offset * self.sector + len(fat)] = fat
        off = self.cluster_offset(self.bitmap_first)
        vol[off:off + len(self.bitmap)] = self.bitmap
        if damage == "main_boot":
            vol[:len(region)] = b"\xA5" * len(region)
        elif damage:
            raise ValueError(f"unknown damage mode {damage!r}")
        if not self.partition_offset:
            return bytes(vol)
        mbr = bytearray(self.partition_offset)
        mbr[446:462] = struct.pack("<B3sB3sII", 0, b"\x00\x02\x00", 0x07, b"\xFE\xFF\xFF",
                                   self.partition_offset // self.sector, self.vol_sectors)
        mbr[510:512] = b"\x55\xAA"
        return bytes(mbr) + bytes(vol)
