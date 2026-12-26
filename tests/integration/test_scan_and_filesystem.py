"""Scanning (resume, targeted, unallocated-only), damaged filesystem structures and volume layouts."""
from __future__ import annotations

import json
import random
from datetime import datetime, timezone

from forensic_fixtures.evaluate import score
from forensic_fixtures.exfat_builder import ExFatImage
from forensic_fixtures.media import make_clip

from tdrt.engine import Case
from tdrt.workflow import WorkflowOptions, run_workflow


def _candidates(case):
    return [(c["offset"], c["kind"], c["est_size"]) for c in
            case.db.query("SELECT offset, kind, est_size FROM candidates ORDER BY offset, kind")]


def test_interrupted_scan_resumes_to_the_same_result(scenario, tmp_path):
    full = Case(tmp_path / "full")
    part = Case(tmp_path / "part")
    try:
        full.inspect(str(scenario.image))
        assert full.scan(workers=2, chunk_size=1 << 20)["complete"]

        part.inspect(str(scenario.image))
        chunks = []
        first = part.scan(workers=1, chunk_size=1 << 20, cancel=lambda: len(chunks) >= 5 or chunks.append(1))
        assert not first["complete"] and 0 < first["bytes_scanned"] < scenario.truth["image_size"]
        second = part.scan(workers=1, chunk_size=1 << 20)
        assert second["complete"] and second["resumed_from"] == first["bytes_scanned"]
        assert _candidates(part) == _candidates(full)
        # a finished scan is not repeated unless asked
        again = part.scan(workers=1, chunk_size=1 << 20)
        assert again["resumed_from"] == 0 and _candidates(part) == _candidates(full)
    finally:
        full.close()
        part.close()


def test_targeted_scan_only_reports_the_selected_region(scenario, tmp_path):
    obj = scenario.objects["carved_plain"]
    case = Case(tmp_path / "case")
    try:
        case.inspect(str(scenario.image))
        start, end = obj["image_offset"], obj["image_offset"] + 8192
        case.scan(start=start, end=end, workers=1)
        cands = _candidates(case)
        assert (start, "mp4", obj["size"]) in cands
        assert all(start <= off < end for off, _, _ in cands)
    finally:
        case.close()


def test_unallocated_only_scan_skips_live_files_but_recovery_is_unchanged(scenario, tmp_path):
    case = Case(tmp_path / "case")
    try:
        res = run_workflow(case, WorkflowOptions(source=str(scenario.image), import_keys=str(scenario.keys),
                                                 unallocated_only=True, workers=2,
                                                 steps=("inspect", "scan", "recover", "decrypt", "validate",
                                                        "metadata")))
        headers = {off for off, kind, _ in _candidates(case) if kind in ("mp4", "ecryptfs")}
        assert scenario.objects["active_front"]["image_offset"] not in headers
        assert scenario.objects["carved_plain"]["image_offset"] in headers
        assert res["scan"]["bytes_scanned"] < scenario.truth["image_size"]
        s = score(case, scenario.truth)
        assert s["failures"] == [] and s["recovery_rate"] == 1.0 and s["unexpected_recordings"] == []
    finally:
        case.close()


def test_destroyed_main_boot_region_is_read_from_the_backup(make_scenario, processed, tmp_path):
    scn = make_scenario(damage="main_boot")
    case = Case(tmp_path / "case")
    try:
        part = case.inspect(str(scn.image))["partitions"][0]
        fs = part["exfat"]
        assert part["fs_type"] == "exfat" and fs["boot_source"] == "backup"
        assert not fs["main_boot_checksum_ok"] and fs["backup_boot_checksum_ok"]
        assert any("backup boot region" in n for n in fs["notes"])
        assert part["entries"] == processed.results["inspect"]["partitions"][0]["entries"]
    finally:
        case.close()


def test_volume_without_partition_table(make_scenario, tmp_path):
    scn = make_scenario(partition_offset=0)
    case = Case(tmp_path / "case")
    try:
        res = run_workflow(case, WorkflowOptions(source=str(scn.image), import_keys=str(scn.keys), workers=2,
                                                 steps=("inspect", "scan", "recover", "decrypt", "validate")))
        part = res["inspect"]["partitions"][0]
        assert (part["scheme"], part["offset"], part["fs_type"]) == ("none", 0, "exfat")
        s = score(case, scn.truth)
        assert s["recovery_rate"] == 1.0 and s["partial_rate"] == 1.0 and s["false_confirmed"] == []
    finally:
        case.close()


def test_inspect_reports_filesystem_state(processed):
    part = processed.results["inspect"]["partitions"][0]
    assert (part["scheme"], part["offset"]) == ("mbr", processed.truth["partition_offset"])
    fs, entries = part["exfat"], part["entries"]
    assert fs["label"] == "TESLACAM" and fs["cluster_size"] == 4096 and fs["volume_dirty"] and fs["bitmap_ok"]
    assert fs["main_boot_checksum_ok"] and fs["backup_boot_checksum_ok"] and fs["notes"] == []
    assert entries["deleted_dirs"] == 1 and entries["fragmented"] == 2 and entries["bad_checksum"] == 1
    deleted = processed.case.db.query("SELECT path, created, extent_method, alloc FROM fs_entries WHERE deleted=1 "
                                      "AND orphan=0 AND name LIKE '%right_repeater.mp4'")
    assert len(deleted) == 1 and deleted[0]["created"] == "2026-11-03T18:02:01.700+00:00"
    assert deleted[0]["alloc"]["allocated"] == \
        -(-processed.objects["deleted_overwritten_middle"]["expect"]["missing"][0][1] // 4096)


def test_video_left_in_file_slack_is_recovered_with_its_telemetry(tmp_path):
    """Seen on a genuine drive (128 KiB clusters): the unused tail of a live file's last cluster still
    held plain video, telemetry included, from an earlier recording."""
    cs = 131072
    img = ExFatImage(size=24 << 20, cluster_size=cs, partition_offset=0)
    img.mkdir("/TeslaCam/RecentClips")
    img.mkdir("/TeslaCam/EncryptedClips/SavedClips/2026-11-03_10-05-30")
    when = datetime(2026, 11, 3, 18, 0, tzinfo=timezone.utc)
    img.add_file("/TeslaCam/RecentClips/2026-11-03_10-00-00-front.mp4", make_clip(1, when).data)   # intact reference
    old = make_clip(2, when)
    frag = old.data[old.sample_offsets[3][0]:old.sample_offsets[27][0]]
    cluster, used = img.reserve(1), 20000
    img.write_raw(cluster, bytes(24 * 1024) + frag)                       # what an earlier, longer file left behind
    readme = "/TeslaCam/EncryptedClips/SavedClips/2026-11-03_10-05-30/-README_en-GB.txt"
    img.add_file(readme, random.Random(5).randbytes(used), runs=[(cluster, 1)])
    image = tmp_path / "slack.img"
    image.write_bytes(img.build())

    case = Case(tmp_path / "case")
    try:
        run_workflow(case, WorkflowOptions(source=str(image), workers=1,
                                           steps=("inspect", "scan", "recover", "validate", "repair", "metadata")))
        offset = img.image_offset(cluster) + 24 * 1024
        rec = case.db.one("SELECT * FROM recordings WHERE kind='fragment'")
        assert (rec["offset"], rec["size"], rec["missing"]) == (offset, len(frag), [])
        assert f"found in file slack: the unused tail of the last cluster of active file {readme}" in rec["notes"]
        assert (case.dir / rec["recovered_path"]).read_bytes() == frag
        ops = [o["operation"] for o in rec["repair"]["operations"]]
        assert ops[:2] == ["borrow_parameter_sets", "extract_elementary_stream"] and rec["repair"]["salvage"]["frames"] == 17
        tel = rec["telemetry"]
        assert (tel["frames_with_telemetry"], tel["gps_points"], tel["method"]) == (24, 24, "nal_scan")
        frames = json.loads((case.dir / tel["json"]).read_text(encoding="utf-8"))["frames"]
        assert all(f["t"] is None for f in frames)                         # no container, so no frame times
        assert frames[0]["latitude_deg"] == old.telemetry[3]["latitude_deg"]

        owner = case.db.one("SELECT * FROM recordings WHERE original_path=?", (readme,))
        assert owner["size"] == used and owner["status"] == "confirmed"
        # unrecognisable content in the encrypted tree is not asserted to be encrypted
        assert owner["encrypted"] is None and "whether it is encrypted is unknown" in owner["notes"]
    finally:
        case.close()
