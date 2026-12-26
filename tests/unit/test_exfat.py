"""exFAT and partition-table parsing against volumes written by the independent fixture builder."""
from __future__ import annotations

import struct
import uuid
from datetime import datetime

import pytest
from forensic_fixtures.exfat_builder import ExFatImage

from tdrt.acquisition.source import MemorySource
from tdrt.filesystems.exfat import ExFAT, ExFATError, parse_entry_set
from tdrt.filesystems.partition import read_partitions

CS = 4096


def _small(**kw) -> ExFatImage:
    return ExFatImage(size=4 << 20, partition_offset=0, **kw)


def _entries(fs: ExFAT) -> dict:
    return {e.path: e for e in fs.walk()}


def test_entry_set_fields_timestamps_and_deletion_flag():
    name = "2026-11-03_10-00-00-left_repeater.mp4"
    raw = ExFatImage.entry_set(name, is_dir=False, first_cluster=77, size=123456, no_fat_chain=True,
                               created=datetime(2026, 11, 3, 18, 0, 1, 250000), modified=datetime(2026, 11, 3, 18, 1),
                               accessed=None, tz_minutes=-480)
    e = parse_entry_set(raw)
    assert (e.name, e.size, e.first_cluster, e.no_fat_chain, e.deleted, e.checksum_ok) == \
        (name, 123456, 77, True, False, True)
    assert e.created == "2026-11-03T18:00:01.250-08:00" and e.modified == "2026-11-03T18:01:00-08:00"
    assert e.accessed is None

    deleted = bytearray(raw)
    for i in range(0, len(raw), 32):
        deleted[i] &= 0x7F
    d = parse_entry_set(bytes(deleted))
    assert d.deleted and d.checksum_ok and d.name == name

    no_zone = ExFatImage.entry_set("a.mp4", is_dir=False, first_cluster=5, size=1, no_fat_chain=True,
                                   created=datetime(2026, 11, 3, 18, 0), modified=None, accessed=None, tz_minutes=None)
    assert parse_entry_set(no_zone).created == "2026-11-03T18:00:00"  # no offset claimed when none is recorded


@pytest.mark.parametrize("cluster_size,size", [(4096, 4 << 20), (131072, 32 << 20)])  # 128 KiB: car-formatted drives
def test_fragmented_file_is_read_through_its_fat_chain(cluster_size, size):
    img = ExFatImage(size=size, partition_offset=0, cluster_size=cluster_size)
    a, gap, b = img.reserve(2), img.reserve(3), img.reserve(2)
    data = bytes(range(256)) * (cluster_size * 15 // 4 // 256)
    img.add_file("/frag.bin", data, runs=[(a, 2), (b, 2)])
    fs = ExFAT(MemorySource(img.build()))
    e = _entries(fs)["/frag.bin"]
    assert fs.cluster_size == cluster_size
    assert e.extents == [[a, 2], [b, 2]] and e.extent_method == "fat_chain"
    assert fs.read_extents(e.extents, e.size) == data
    assert fs.is_allocated(a) and not fs.is_allocated(gap)
    assert (fs.cluster_offset(gap), 3 * cluster_size) in fs.free_runs()


def test_deleted_file_without_fat_chain_is_reconstructed_as_a_labelled_assumption():
    img = _small()
    a, gap, b = img.reserve(1), img.reserve(2), img.reserve(2)
    data = b"A" * CS + b"B" * (2 * CS)
    img.add_file("/gone.bin", data, runs=[(a, 1), (b, 2)])
    img.add_file("/neighbour.bin", b"N" * (2 * CS), runs=[(gap, 2)])
    img.delete("/gone.bin", keep_fat=False)
    fs = ExFAT(MemorySource(img.build()))
    e = _entries(fs)["/gone.bin"]
    assert e.deleted and e.extent_method == "deleted_skip_allocated_assumed"
    assert e.extents == [[a, 1], [b, 2]] and fs.read_extents(e.extents, e.size) == data


def test_deleted_directory_tree_is_walked_and_marked():
    img = _small()
    img.mkdir("/TeslaCam/SentryClips/2026-11-03_09-30-00", created=datetime(2026, 11, 3, 17, 30))
    img.add_file("/TeslaCam/SentryClips/2026-11-03_09-30-00/event.json", b"{}")
    img.delete("/TeslaCam/SentryClips/2026-11-03_09-30-00")
    entries = _entries(ExFAT(MemorySource(img.build())))
    folder = entries["/TeslaCam/SentryClips/2026-11-03_09-30-00"]
    child = entries["/TeslaCam/SentryClips/2026-11-03_09-30-00/event.json"]
    assert folder.is_dir and folder.deleted and child.deleted and not entries["/TeslaCam/SentryClips"].deleted


def test_renamed_directory_keeps_its_live_files_and_the_old_name_is_only_a_stale_entry():
    """Seen on a genuine drive: a folder created on a PC as 'New folder' and renamed. The deleted
    entry for the old name comes first in the parent and points at the same cluster."""
    img = _small()
    img.mkdir("/TeslaCam/SavedClips/New folder")
    for cam in ("front", "back"):
        img.add_file(f"/TeslaCam/SavedClips/New folder/2026-11-03_10-00-00-{cam}.mp4", b"v" * 9000)
    img.rename("/TeslaCam/SavedClips/New folder", "2026-11-03_10-05-30")
    img.mkdir("/TeslaCam/SavedClips/2026-11-03_09-00-00")
    img.add_file("/TeslaCam/SavedClips/2026-11-03_09-00-00/event.json", b"{}")
    img.delete("/TeslaCam/SavedClips/2026-11-03_09-00-00")           # a genuinely deleted folder still is one
    entries = _entries(ExFAT(MemorySource(img.build())))
    for cam in ("front", "back"):
        live = entries[f"/TeslaCam/SavedClips/2026-11-03_10-05-30/2026-11-03_10-00-00-{cam}.mp4"]
        assert not live.deleted and live.size == 9000
    stale, current = entries["/TeslaCam/SavedClips/New folder"], entries["/TeslaCam/SavedClips/2026-11-03_10-05-30"]
    assert stale.deleted and not current.deleted and stale.first_cluster == current.first_cluster
    assert not any(p.startswith("/TeslaCam/SavedClips/New folder/") for p in entries)
    assert entries["/TeslaCam/SavedClips/2026-11-03_09-00-00/event.json"].deleted


def test_boot_region_fallback_and_rejection():
    img = _small()
    good = ExFAT(MemorySource(img.build()))
    assert good.main_boot_ok and good.backup_boot_ok and good.boot_source == "main" and good.label == "TESLACAM"
    damaged = ExFAT(MemorySource(img.build(damage="main_boot")))
    assert damaged.boot_source == "backup" and damaged.cluster_count == good.cluster_count
    with pytest.raises(ExFATError):
        ExFAT(MemorySource(bytes(1 << 20)))


def _gpt_wrap(volume: bytes, first_lba: int = 2048) -> bytes:
    sectors = len(volume) // 512
    disk = bytearray((first_lba + sectors + 64) * 512)
    disk[446:462] = struct.pack("<B3sB3sII", 0, b"\0\2\0", 0xEE, b"\xff\xff\xff", 1, 0xFFFFFFFF)
    disk[510:512] = b"\x55\xaa"
    header = bytearray(92)
    header[:8] = b"EFI PART"
    struct.pack_into("<QII", header, 72, 2, 128, 128)
    disk[512:512 + 92] = header
    entry = bytearray(128)
    entry[:16] = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7").bytes_le
    entry[16:32] = uuid.uuid4().bytes_le
    struct.pack_into("<QQ", entry, 32, first_lba, first_lba + sectors - 1)
    entry[56:56 + 28] = "TESLA DASHCAM\0".encode("utf-16-le")
    disk[1024:1024 + 128] = entry
    disk[first_lba * 512:first_lba * 512 + len(volume)] = volume
    return bytes(disk)


def test_partition_tables_mbr_gpt_and_bare_volume():
    volume = _small().build()
    bare = read_partitions(MemorySource(volume))
    assert [(p.scheme, p.offset, p.fs_type) for p in bare] == [("none", 0, "exfat")]

    mbr = read_partitions(MemorySource(ExFatImage(size=5 << 20, partition_offset=1 << 20).build()))
    assert [(p.scheme, p.offset, p.size, p.type, p.fs_type) for p in mbr] == [("mbr", 1 << 20, 4 << 20, "0x07", "exfat")]

    gpt = read_partitions(MemorySource(_gpt_wrap(volume)))
    assert [(p.scheme, p.offset, p.size, p.fs_type, p.name) for p in gpt] == \
        [("gpt", 2048 * 512, len(volume), "exfat", "TESLA DASHCAM")]

    blank = read_partitions(MemorySource(bytes(1 << 20)))
    assert [(p.scheme, p.fs_type) for p in blank] == [("none", None)]  # still scannable as raw data
