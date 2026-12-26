"""Decode-level checks with real H.264 (needs FFmpeg): validation, repair, thumbnails, multi-camera layouts."""
from __future__ import annotations

import json

import pytest
from datetime import datetime, timezone

from forensic_fixtures.evaluate import match, score
from forensic_fixtures.media import make_clip

from tdrt.video import ffmpeg

pytestmark = pytest.mark.ffmpeg


@pytest.fixture(scope="module")
def recs(processed_real):
    return match(processed_real.case, processed_real.truth)


def test_accuracy_holds_with_decodable_video(processed_real):
    s = score(processed_real.case, processed_real.truth)
    assert s["failures"] == []
    assert s["recovery_rate"] == 1.0 and s["partial_rate"] == 1.0 and s["false_confirmed"] == []


def test_recovered_and_decrypted_clips_decode_completely(processed_real, recs):
    for oid in ("active_front", "deleted_contiguous", "deleted_fragmented", "orphan_front", "carved_plain",
                "encrypted_deleted", "encrypted_carved"):
        rec = recs[oid]
        if rec["duplicate_of"]:
            continue
        decode = rec["validation"]["decode"]
        assert decode["ok"] and decode["frames_decoded"] == processed_real.objects[oid]["frames"], oid
        assert rec["status"] == "confirmed"
        thumb = processed_real.dir / rec["validation"]["thumbnail"]
        assert thumb.read_bytes()[:3] == b"\xff\xd8\xff"


def test_damaged_clips_fail_the_decode_test_and_are_not_confirmed(recs):
    for oid in ("deleted_overwritten_middle", "active_truncated", "encrypted_deleted_overwritten"):
        assert recs[oid]["status"] == "partial"
        assert not recs[oid]["validation"].get("decode", {}).get("ok")


def test_repaired_outputs_actually_decode(processed_real, recs):
    tail = recs["carved_moov_tail"]["repair"]
    assert tail["playable_output"] and tail["decode"]["frames_decoded"] > 0
    assert tail["timing_basis"] == "original index (moov) of the recording"

    head = recs["deleted_overwritten_head"]["repair"]
    want = processed_real.objects["deleted_overwritten_head"]["frames_after_damage"]
    assert head["salvage"]["frames"] == want and head["decode"]["frames_decoded"] == want and head["decode"]["ok"]
    assert [o["operation"] for o in head["operations"]] == ["extract_elementary_stream", "remux"]
    assert "original frame timing is lost" in head["timing_basis"]
    assert any(o.endswith("_salvaged.mp4") for o in head["outputs"])

    middle, obj = recs["deleted_overwritten_middle"]["repair"], processed_real.objects["deleted_overwritten_middle"]
    assert middle["decode"]["frames_decoded"] == obj["frames_before_damage"] + obj["frames_after_damage"]
    assert middle["decode"]["ok"] and len(middle["salvage"]["runs"]) == 2

    trunc = recs["active_truncated"]["repair"]
    assert trunc["decode"]["frames_decoded"] == processed_real.objects["active_truncated"]["frames_complete"]

    borrowed = recs["fragment_headless"]["repair"]
    assert borrowed["operations"][0]["operation"] == "borrow_parameter_sets"
    assert "not verified" not in borrowed["operations"][0]["detail"]
    assert borrowed["decode"]["frames_decoded"] == 17 and borrowed["playable_output"]


def test_multi_camera_layouts_are_rendered_and_labelled_as_derived(processed_real):
    exp = processed_real.results["export"]
    root = processed_real.dir / "export" / "tesla"
    assert exp["grids"] >= 2
    files = json.loads((root / "manifest.json").read_text(encoding="utf-8"))["files"]
    grids = [f for f in files if f["artefact"] == "multicam_derived"]
    assert len(grids) == exp["grids"]
    four = next(f for f in grids if f["export_path"] == "MultiCam/RecentClips/2026-11-03T10-00-00_multicam.mp4")
    assert "not original footage" in four["notes"] and four["camera"].count("+") >= 2
    decode = ffmpeg.decode_test(root / four["export_path"])
    assert decode["ok"] and decode["frames_decoded"] > 0


def test_irregular_frame_timestamps_are_not_reported_as_decode_errors(real_frames, tmp_path):
    """Genuine clips have variable and occasionally repeated frame times. FFmpeg's output stage warns
    about those on intact video; only decoder messages may fail the decode test."""
    n = len(real_frames["slices"])
    deltas = [33] * n
    deltas[5:9] = [0, 1, 0, 60]
    clip = make_clip(1, datetime(2026, 11, 3, 18, 0, tzinfo=timezone.utc), real=real_frames, frame_deltas=deltas)
    path = tmp_path / "irregular.mp4"
    path.write_bytes(clip.data)
    res = ffmpeg.decode_test(path)
    assert res["ok"] and res["errors"] == 0 and res["frames_decoded"] >= n - 2
    assert res.get("timestamp_warnings", 0) > 0

    damaged = bytearray(clip.data)
    off, size = clip.sample_offsets[12]
    damaged[off + 40:off + size] = bytes(size - 40)
    path.write_bytes(damaged)
    assert not ffmpeg.decode_test(path)["ok"]
