"""scripts/compare_tsk.py: parsing of Sleuth Kit `fls` listings and the comparison itself.

The Sleuth Kit is not required to run these: they use a listing in fls's documented format. A
comparison against a live TSK install is a manual step (see docs/testing.md).
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from forensic_fixtures.exfat_builder import ExFatImage

from tdrt.acquisition.source import MemorySource

_spec = importlib.util.spec_from_file_location(
    "compare_tsk", Path(__file__).resolve().parents[2] / "scripts" / "compare_tsk.py")
compare_tsk = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(compare_tsk)

FLS = "\n".join([
    "d/d 5:\tTeslaCam",
    "d/d 133:\tTeslaCam/RecentClips",
    "r/r 261:\tTeslaCam/RecentClips/kept.mp4",
    "r/r * 266:\tTeslaCam/RecentClips/gone.mp4",
    "r/r * 271(realloc):\tTeslaCam/RecentClips/reused.mp4 (deleted-realloc)",
    "r/r 300:\tTeslaCam/RecentClips/tsk-only.mp4",
    "v/v 61149:\t$MBR",
    "v/v 61150:\t$FAT1",
    "V/V 61152:\t$OrphanFiles",
    "-/r * 400:\t$OrphanFiles/2026-11-03_09-39-00-front.mp4",
    "not an fls line",
])


def test_fls_listing_is_parsed():
    got = compare_tsk.parse_fls(FLS)
    assert got["/TeslaCam"] == {"deleted": False, "is_dir": True}
    assert got["/TeslaCam/RecentClips/gone.mp4"] == {"deleted": True, "is_dir": False}
    assert got["/TeslaCam/RecentClips/reused.mp4"]["deleted"]
    assert "/$MBR" not in got and "/$OrphanFiles" not in got
    assert "/$OrphanFiles/2026-11-03_09-39-00-front.mp4" in got


def test_comparison_against_tdrts_own_walk():
    img = ExFatImage(size=4 << 20, partition_offset=0)
    img.mkdir("/TeslaCam/RecentClips")
    for name in ("kept.mp4", "gone.mp4", "reused.mp4", "tdrt-only.mp4"):
        img.add_file(f"/TeslaCam/RecentClips/{name}", b"x" * 5000)
    img.delete("/TeslaCam/RecentClips/gone.mp4")
    volume = img.build()
    tdrt = compare_tsk.tdrt_entries(MemorySource(volume), 0, len(volume))
    res = compare_tsk.compare(compare_tsk.parse_fls(FLS), tdrt)
    assert res["agree"] == ["/TeslaCam", "/TeslaCam/RecentClips", "/TeslaCam/RecentClips/gone.mp4",
                            "/TeslaCam/RecentClips/kept.mp4"]
    assert res["state_differs"] == ["/TeslaCam/RecentClips/reused.mp4"]
    assert res["only_tsk"] == ["/TeslaCam/RecentClips/tsk-only.mp4"]
    assert res["only_tdrt"] == ["/TeslaCam/RecentClips/tdrt-only.mp4"]
    assert res["tsk_orphans"] == ["2026-11-03_09-39-00-front.mp4"]
