"""Recovery accuracy against known ground truth: the reference scenario through the whole workflow."""
from __future__ import annotations

import csv
import hashlib
import json

import pytest
from forensic_fixtures.evaluate import as_found, content_of, match, score, sha

from tdrt.timeline.index import build as build_timeline
from tdrt.timeline.index import query as query_timeline
from tdrt.timeline.index import parse_iso


@pytest.fixture(scope="module")
def recs(processed):
    return match(processed.case, processed.truth)


def test_acceptance_metrics(processed):
    s = score(processed.case, processed.truth)
    assert s["failures"] == []
    assert s["found"] == s["objects"]
    assert s["recovery_rate"] == 1.0          # every object whose data fully survives is recovered bit-exact
    assert s["partial_rate"] == 1.0           # every damaged object is reported with exactly the lost ranges
    assert s["time_accuracy"] == 1.0
    assert s["false_confirmed"] == []         # nothing is presented as confirmed that was not planted
    assert s["unexpected_recordings"] == []   # no spurious candidates
    assert s["telemetry_frames_extracted"] == s["telemetry_frames_expected"] > 0


def test_source_image_is_never_modified(processed):
    digest = hashlib.sha256(processed.scenario.image.read_bytes()).hexdigest()
    assert digest == processed.truth["image_sha256"] == processed.case.source["sha256"]


@pytest.mark.parametrize("oid,method", [
    ("active_fragmented", "fat_chain"), ("deleted_contiguous", "deleted_contiguous_flag"),
    ("deleted_fragmented", "deleted_fat_chain"), ("carved_plain", "ftyp_carve"),
    ("carved_moov_tail", "moov_tail_carve"), ("encrypted_carved", "header_carve_contiguous_assumed"),
    ("fragment_headless", "nal_chain_carve")])
def test_recovery_method_is_recorded(recs, oid, method):
    assert recs[oid]["method"] == method


def test_fragmented_files_follow_their_cluster_runs(processed, recs):
    for oid in ("active_fragmented", "deleted_fragmented"):
        obj = processed.objects[oid]
        assert len(obj["extents"]) == obj["fragments"] > 1
        assert [list(e) for e in recs[oid]["extents"]] == obj["extents"]


def test_orphaned_entries_keep_name_time_and_camera_but_claim_no_folder(recs):
    r = recs["orphan_front"]
    assert r["original_name"] == "2026-11-03_09-39-00-front.mp4"
    assert (r["name_ts"], r["camera"]) == ("2026-11-03T09:39:00", "front")
    assert r["folder_kind"] is None and r["event_folder"] is None
    assert r["original_path"].startswith("/$OrphanFiles/")


def test_overwritten_ranges_are_zero_filled_never_foreign_data(processed, recs):
    for oid in ("deleted_overwritten_middle", "deleted_overwritten_head", "carved_moov_tail"):
        rec, obj = recs[oid], processed.objects[oid]
        data = content_of(processed.case, rec)
        for off, n in obj["expect"]["missing"]:
            assert not any(data[off:off + n])
        assert rec["status"] == "partial" and rec["confidence"] < 0.5
        assert all(m[2] == "reused_by_active_file" for m in rec["missing"])


def test_moved_file_entry_is_an_alias_not_a_lost_recording(processed, recs):
    alias = processed.truth["aliases"][0]
    row = processed.case.db.one("SELECT * FROM recordings WHERE original_path=?", (alias["path"],))
    assert row["duplicate_of"] == recs[alias["same_clusters_as"]]["id"]
    assert row["recovered_path"] is None
    assert processed.results["recover"]["moved_aliases"] == 1


def test_byte_identical_copies_are_linked_as_duplicates(recs):
    a, b = recs["active_front"], recs["saved_duplicate"]
    assert {a["duplicate_of"], b["duplicate_of"]} == {None, a["id"]} or \
        {a["duplicate_of"], b["duplicate_of"]} == {None, b["id"]}


def test_key_decryption_and_validation_are_reported_separately(processed, recs):
    ok = recs["encrypted_active_front"]
    assert (ok["key_status"], ok["decrypt_status"], ok["validation"]["status"]) == ("available", "ok", "valid")
    partial = recs["encrypted_deleted_overwritten"]
    lost = processed.objects["encrypted_deleted_overwritten"]["expect"]["lost_pages"]
    assert partial["key_status"] == "available" and partial["decrypt_status"].startswith(f"partial ({lost[1]} of")
    assert partial["validation"]["decrypt"]["lost_page_ranges"] == [lost]
    assert partial["validation"]["status"] != "valid" and partial["status"] == "partial"
    withheld = recs["encrypted_key_withheld"]
    assert withheld["key_status"] == "not_requested" and withheld["decrypt_status"] is None
    for oid in ("encrypted_vehicle_only_event", "encrypted_vehicle_only_thumb"):
        assert recs[oid]["key_status"] == "vehicle_only" and recs[oid]["decrypted_path"] is None
    d = processed.results["decrypt"]
    assert (d["decrypted_ok"], d["decrypted_partial"], d["keys_not_requested"], d["vehicle_only"]) == (6, 1, 1, 2)


def test_encrypted_clip_is_recognised_by_content_wherever_it_is_stored(processed, recs):
    rec = recs["encrypted_in_plain_tree"]                       # not under EncryptedClips/
    assert rec["original_path"].startswith("/TeslaCam/SentryClips/2026-11-03_10-20-00/")
    assert (rec["encrypted"], rec["key_status"], rec["decrypt_status"], rec["status"]) == (1, "available", "ok", "confirmed")
    assert (rec["folder_kind"], rec["event_folder"], rec["camera"]) == ("SentryClips", "2026-11-03_10-20-00", "front")


def test_encrypted_originals_are_preserved_bit_exact(processed, recs):
    for oid in ("encrypted_deleted", "encrypted_carved"):
        assert sha(as_found(processed.case, recs[oid])) == processed.objects[oid]["on_disk_sha256"]
        assert recs[oid]["recovered_path"] and recs[oid]["decrypted_path"]


def test_vin_is_read_from_the_container_header(processed, recs):
    assert recs["encrypted_carved"]["container"]["vin"] == processed.truth["vin"]
    assert processed.results["decrypt"]["vins"] == [processed.truth["vin"]]


def test_telemetry_values_match_what_was_embedded(processed, recs):
    rec, obj = recs["active_front"], processed.objects["active_front"]
    if rec["duplicate_of"]:
        rec = processed.case.db.one("SELECT * FROM recordings WHERE id=?", (rec["duplicate_of"],))
    frames = json.loads((processed.dir / rec["telemetry"]["json"]).read_text(encoding="utf-8"))["frames"]
    assert len(frames) == len(obj["telemetry"]) == obj["frames"]
    for got, want in zip(frames, obj["telemetry"]):
        assert got.keys() == want.keys()
        for k, v in want.items():
            assert got[k] == pytest.approx(v) if isinstance(v, float) else got[k] == v
    with open(processed.dir / rec["telemetry"]["csv"], newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert rows[0]["gear_state"] == "DRIVE"
    assert float(rows[0]["latitude_deg"]) == pytest.approx(obj["telemetry"][0]["latitude_deg"])
    gpx = (processed.dir / "telemetry" / "tracks.gpx").read_text(encoding="utf-8")
    assert gpx.count("<trkpt") >= obj["frames"] and "<time>2026-11-03T18:00:00.000Z</time>" in gpx


def test_still_encrypted_recordings_report_no_telemetry(processed, recs):
    assert recs["encrypted_key_withheld"]["telemetry"] is None
    assert processed.results["metadata"]["clips_still_encrypted"] == 1


def test_timeline_distinguishes_time_sources_and_flags_conflicts(processed, recs):
    entries = {e["id"]: e for e in build_timeline(processed.case)}
    tl = processed.results["timeline"]
    assert tl["utc_offsets"]["default"] == processed.truth["utc_offset_minutes"]
    e = entries[recs["deleted_contiguous"]["id"]]
    assert (e["start_basis"], e["start_local"], e["duration_basis"]) == ("filename", "2026-11-03T10:01:00", "mp4_index")
    assert e["fs_created"].endswith("+00:00") and e["mp4_creation_utc"].startswith("2026-11-03T18:01:00")
    assert e["fs_modified"] < e["fs_created"]      # as on genuine media: coarser 'modified' reads earlier
    assert e["discrepancies"] == []                # ...and that is not reported as a discrepancy
    copied = {x["id"]: x for x in build_timeline(processed.case, include_duplicates=True)}[recs["saved_duplicate"]["id"]]
    assert any("created 272s after the file's last modification" in d for d in copied["discrepancies"])
    conflict = entries[recs["conflicting_timestamps"]["id"]]
    text = " ".join(conflict["discrepancies"])
    assert "creation time precedes" in text and "MP4 creation time differs" in text
    enc = entries[recs["encrypted_active_front"]["id"]]
    assert enc["container_utc"].startswith("2026-11-03T18:11:00") and enc["discrepancies"] == []
    saved = entries[recs["saved_front"]["id"]]
    assert saved["event_time_folder"] == "2026-11-03_10-05-30" and saved["recording_start_name"] == "2026-11-03T10:04:30"


def test_unknown_times_and_cameras_stay_unresolved(processed, recs):
    entries = {e["id"]: e for e in build_timeline(processed.case)}
    frag = entries[recs["fragment_headless"]["id"]]
    assert frag["start_local"] is None and frag["start_basis"] == "unresolved" and frag["camera"] == "unresolved"
    carved = entries[recs["carved_plain"]["id"]]                 # no name: estimate labelled with its basis
    assert carved["start_basis"] == "mp4_creation_time" and carved["start_confidence"] <= 0.5
    assert carved["start_local"] == "2026-11-03T09:50:00" and carved["camera"] == "unresolved"
    enc = entries[recs["encrypted_carved"]["id"]]
    assert enc["start_basis"] == "mp4_creation_time" and enc["start_local"] == "2026-11-03T10:12:00"


def test_time_window_query_returns_overlapping_and_unresolved_candidates(processed, recs):
    entries = build_timeline(processed.case)
    res = query_timeline(entries, parse_iso("2026-11-03T10:01:30"), parse_iso("2026-11-03T10:02:10"))
    found = {e["id"] for e in res["overlapping"]}
    want = {recs[o]["id"] for o in ("active_fragmented", "deleted_contiguous", "deleted_fragmented",
                                    "deleted_overwritten_middle", "deleted_overwritten_head", "active_truncated")}
    assert found == want
    assert recs["fragment_headless"]["id"] in {e["id"] for e in res["unresolved"]}


def test_gap_and_missing_camera_analysis_is_qualified(processed):
    a = processed.results["timeline"]["analysis"]
    assert any(g["folder_kind"] == "RecentClips" and g["after"] == "2026-11-03T10:03:00" for g in a["gaps"])
    slot = next(m for m in a["missing_cameras"] if m["start_local"] == "2026-11-03T10:02:00"
                and m["folder_kind"] == "RecentClips")
    assert slot["missing_cameras"] == ["left_repeater", "right_repeater"]
    assert "not evidence" in a["note"]


def test_repair_keeps_originals_and_records_every_operation(processed, recs):
    tail, obj = recs["carved_moov_tail"], processed.objects["carved_moov_tail"]
    rep = tail["repair"]
    assert [o["operation"] for o in rep["operations"]] == ["rebuild_container_head"]
    assert rep["frame_integrity"]["frames_from_first_intact_keyframe"] == obj["frames_after_damage"]
    assert rep["playable_output"] and (processed.dir / rep["outputs"][0]).exists()
    assert sha((processed.dir / tail["recovered_path"]).read_bytes()) == tail["recovered_sha256"]

    # genuine clips carry SPS/PPS once, at the start: after damage they come from the recording's own index
    head, obj = recs["deleted_overwritten_head"], processed.objects["deleted_overwritten_head"]
    assert head["repair"]["salvage"]["frames"] == obj["frames_after_damage"]
    op = head["repair"]["operations"][0]
    assert op["operation"] == "extract_elementary_stream" and "parameter sets from the recording's own index" in op["detail"]

    middle, obj = recs["deleted_overwritten_middle"], processed.objects["deleted_overwritten_middle"]
    runs = middle["repair"]["salvage"]["runs"]                    # video on both sides of the hole is kept
    assert [r["frames"] for r in runs] == [obj["frames_before_damage"], obj["frames_after_damage"]]
    assert obj["frames_before_damage"] > 0 and obj["frames_after_damage"] > 0
    assert "borrow_parameter_sets" not in [o["operation"] for o in middle["repair"]["operations"]]

    trunc = recs["active_truncated"]                              # index lost: parameter sets from its first keyframe
    assert trunc["validation"]["status"] == "truncated"
    assert trunc["repair"]["salvage"]["frames"] == processed.objects["active_truncated"]["frames_complete"]
    assert "parameter sets from the recording's own video data" in trunc["repair"]["operations"][0]["detail"]

    own = recs["fragment_with_parameter_sets"]["repair"]
    assert own["salvage"]["frames"] == 17 and "borrow_parameter_sets" not in [o["operation"] for o in own["operations"]]
    borrowed = recs["fragment_headless"]["repair"]
    ops = {o["operation"]: o["detail"] for o in borrowed["operations"]}
    assert "borrow_parameter_sets" in ops and "used those of recording #" in ops["borrow_parameter_sets"]
    assert borrowed["salvage"]["frames_dropped_before_first_keyframe"] == 7 and borrowed["salvage"]["frames"] == 17


def test_export_tesla_tree(processed, recs):
    exp = processed.results["export"]
    root = processed.dir / "export" / "tesla"
    files = {f["export_path"]: f for f in json.loads((root / "manifest.json").read_text(encoding="utf-8"))["files"]}
    assert exp["files"] == len(files)
    for path, f in files.items():
        assert hashlib.sha256((root / path).read_bytes()).hexdigest() == f["sha256"]

    # intact recordings sit where the vehicle would have put them, decrypted ones in the plain tree
    assert files["TeslaCam/RecentClips/2026-11-03_10-01-00-back.mp4"]["origin"] == "deleted"
    assert files["TeslaCam/SentryClips/2026-11-03_09-30-00/event.json"]["artefact"] == "plain_original"
    dec = files["TeslaCam/SavedClips/2026-11-03_10-15-00/2026-11-03_10-14-00-front.mp4"]
    assert dec["artefact"] == "decrypted" and dec["sha256"] == processed.objects["encrypted_saved_front"]["content_sha256"]
    # original containers are kept as found
    enc = files["TeslaCam/EncryptedClips/RecentClips/2026-11-03_10-11-00-front.mp4"]
    assert enc["artefact"] == "encrypted_original" and enc["sha256"] == processed.objects["encrypted_deleted"]["on_disk_sha256"]
    # damaged recordings (plain, decrypted or still-encrypted containers) are kept out of the Tesla tree
    assert "Partial/TeslaCam/RecentClips/2026-11-03_10-02-00-front.mp4" in files
    assert files["Partial/TeslaCam/EncryptedClips/RecentClips/2026-11-03_10-11-00-back.mp4"]["artefact"] == \
        "encrypted_original_partial"
    assert not any(f["status"] == "partial" for p, f in files.items() if p.startswith("TeslaCam/"))
    # unknown folder / time / camera is never turned into a Tesla file name
    unresolved = [p for p in files if "Unresolved/" in p]
    assert any("time-unresolved-camera-unresolved__carved" in p for p in unresolved)
    assert any(p.startswith("Unresolved/2026-11-03_09-39-00-front__orphan_dirent") for p in unresolved)
    assert all(f["artefact"] == "repaired" and f["repair_operations"] for p, f in files.items() if p.startswith("Repaired/"))
    assert "has not been tested" in (root / "README.txt").read_text(encoding="utf-8")


def test_provenance_report_and_audit(processed, recs):
    reports = processed.dir / "reports"
    prov = {p["recording_id"]: p for p in json.loads((reports / "provenance.json").read_text(encoding="utf-8"))}
    p = prov[recs["deleted_overwritten_middle"]["id"]]
    obj = processed.objects["deleted_overwritten_middle"]
    assert p["source_sha256"] == processed.truth["image_sha256"]
    assert p["physical_offset"] == obj["image_offset"] and p["clusters"][0][1] == -(-obj["size"] // 4096)
    assert (p["classification"], p["origin"], p["recovery_method"]) == ("partial", "deleted", "deleted_contiguous_flag")
    assert p["original_size"] == obj["size"] == p["recovered_size"]
    assert [m[:2] for m in p["missing_or_overwritten"]] == obj["expect"]["missing"]
    assert p["timestamps"]["recording_start_from_name_local"] == {"value": "2026-11-03T10:01:00", "confidence": "high"}
    assert p["encryption"] == "not encrypted" and p["repair"]["operations"]
    enc = prov[recs["encrypted_deleted"]["id"]]
    assert (enc["encryption"], enc["key_status"], enc["decryption_status"], enc["video_validation"]) == \
        ("encrypted", "available", "ok", "valid")
    assert enc["vin"] == "5YJ**********0001" and enc["decrypted_sha256"] == processed.objects["encrypted_deleted"]["content_sha256"]

    summary = json.loads((reports / "summary.json").read_text(encoding="utf-8"))
    assert "not evidence that a recording was never made" in summary["disclaimer"]
    assert set(summary["classification_meaning"]) == {"confirmed", "partial", "unverified", "unrecoverable"}
    html = (reports / "report.html").read_text(encoding="utf-8")
    assert "not evidence that a recording was never made" in html and processed.truth["vin"] not in html

    audit = processed.results["report"]["audit"]
    assert audit["ok"] and audit["problems"] == [] and audit["files_ok"] == audit["files_checked"] > 0
    assert audit["keys_in_keystore"] == len(processed.truth["keys"]) - len(processed.truth["keys_withheld"])
    assert audit["key_material_outside_keystore"] == 0


def test_keys_exist_only_in_the_keystore(processed):
    keys = [k for fid, k in processed.truth["keys"].items() if fid not in processed.truth["keys_withheld"]]
    for path in processed.dir.rglob("*"):
        if not path.is_file() or path.parent.name in ("keys", "recovered", "decrypted", "repaired", "thumbs") \
                or "export" in path.parts:
            continue
        blob = path.read_bytes()
        for k in keys:
            assert k.encode() not in blob and bytes.fromhex(k) not in blob, f"key material in {path}"
