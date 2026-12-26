"""MP4 validation, H.264 helpers, telemetry decoding, naming conventions and small utilities."""
from __future__ import annotations

import io
import json
from datetime import datetime, timezone

import pytest
from forensic_fixtures.media import FAKE_PPS, expected_telemetry, make_clip, make_sps, telemetry_sei

from tdrt.acquisition import devices
from tdrt.acquisition.source import MemorySource
from tdrt.recordio import ExtentReader
from tdrt.telemetry import sei
from tdrt.tesla import CAMERAS, classify_path, parse_clip_name
from tdrt.util import human_size, merge_ranges
from tdrt.video import mp4
from tdrt.video.h264 import chain_to_annexb, parameter_sets_in, parse_sps, scan_chains

CLIP = make_clip(5, datetime(2026, 11, 3, 18, 0, tzinfo=timezone.utc))


def _validate(data: bytes) -> dict:
    return mp4.validate(mp4.bytes_reader(data), len(data))


def test_intact_clip_validates_with_its_metadata():
    v = _validate(CLIP.data)
    assert v["status"] == "valid" and v["problems"] == [] and v["moov_at_end"]
    assert [b["type"] for b in v["boxes"]] == ["ftyp", "free", "mdat", "moov"]
    assert v["creation_time"] == "2026-11-03T18:00:00+00:00" and v["duration_s"] == 60.0
    video = v["video"]
    assert (video["codec"], video["width"], video["height"], video["samples"], video["keyframes"]) == \
        ("h264", 1280, 960, 30, 3)
    assert video["samples_in_bounds"] == 30 and video["nal_checks_ok"] == video["nal_checks"]


def test_each_kind_of_damage_gets_its_own_status():
    assert _validate(CLIP.data[:len(CLIP.data) * 6 // 10])["status"] == "truncated"
    assert _validate(CLIP.data[:CLIP.moov_offset])["status"] == "no_moov"
    hole = bytearray(CLIP.data)
    off, size = CLIP.sample_offsets[12]
    hole[off:off + size] = bytes(size)
    v = _validate(bytes(hole))
    assert v["status"] == "corrupt" and "not valid NAL data" in v["problems"][0]
    assert _validate(b"\x00" * 4096)["status"] == "not_mp4"
    assert _validate(CLIP.data + b"junk" * 8)["problems"] == ["32 bytes after the last recognised box"]


def test_sps_picture_size():
    assert parse_sps(make_sps(1280, 960)) == {"profile": 66, "level": 31, "width": 1280, "height": 960}
    assert parse_sps(make_sps(2896, 1872))["width"] == 2896
    assert parse_sps(b"\x67\x42") is None and parse_sps(b"\x41" + bytes(20)) is None


def test_telemetry_round_trip_including_emulation_prevention():
    values = {"version": 1, "gear_state": 2, "frame_seq_no": 1 << 40, "vehicle_speed_mps": 27.5,
              "steering_wheel_angle": -12.25, "blinker_on_right": True, "autopilot_state": 3,
              "latitude_deg": 37.25, "longitude_deg": -122.5, "heading_deg": 2.0,   # 2.0 encodes with zero runs
              "linear_acceleration_mps2_z": 9.81}
    nal = telemetry_sei(values)
    assert b"\x00\x00\x03" in nal
    got = sei.decode_sei_metadata(sei.sei_payload(nal))
    assert got == expected_telemetry(values)
    assert got["gear_state"] == "REVERSE" and got["autopilot_state"] == "TACC" and "brake_applied" not in got


def test_malformed_or_foreign_sei_is_rejected_not_guessed():
    assert sei.sei_payload(b"\x65\x05\x10\x42\x69\x08\x01\x80") is None            # not an SEI NAL
    assert sei.sei_payload(b"\x06\x05\x10\x11\x22\x33\x44\x80") is None            # SEI without Tesla's marker
    assert sei.decode_sei_metadata(b"\xff\xff\xff") is None
    assert sei.decode_sei_metadata(b"\x25\x00\x00") is None                        # truncated float
    assert sei.decode_sei_metadata(bytes([4 << 3 | 0, 5])) is None                 # speed sent as a varint
    assert sei.decode_sei_metadata(b"") is None


def test_extraction_prefers_the_sample_table_and_degrades_honestly():
    full = sei.extract(mp4.bytes_reader(CLIP.data), len(CLIP.data))
    assert full["method"] == "sample_table" and full["video_frames"] == 30
    assert full["frames"] == [pytest.approx(f) for f in CLIP.telemetry]
    cut = CLIP.data[:CLIP.sample_offsets[18][0] + 50]                              # index lost with the tail
    part = sei.extract(mp4.bytes_reader(cut), len(cut))
    assert part["method"] == "sequential" and len(part["frames"]) == 18
    assert all(f["t"] is None for f in part["frames"])                             # frame order only, no invented times
    summary = sei.summarise(full["frames"])
    assert summary["gps_points"] == 30 and summary["gears"] == ["DRIVE"] and summary["max_speed_mps"] == 20.75


def test_telemetry_exports(tmp_path):
    frames = CLIP.telemetry
    sei.write_csv(frames, tmp_path / "t.csv")
    header, first = (tmp_path / "t.csv").read_text(encoding="utf-8").splitlines()[:2]
    assert header.startswith("frame,t,version,gear_state") and first.startswith("0,0.0,1,DRIVE")
    n = sei.write_gpx([{"name": "timed", "frames": frames, "start_utc": datetime(2026, 11, 3, 18, 0)},
                       {"name": "untimed", "frames": frames, "start_utc": None}], tmp_path / "t.gpx")
    gpx = (tmp_path / "t.gpx").read_text(encoding="utf-8")
    assert n == 60 and gpx.count("<time>") == 30 and "<time>2026-11-03T18:00:02.000Z</time>" in gpx
    assert sei.write_map_html([{"name": "a</script>", "frames": frames}], tmp_path / "m.html") == 30
    assert "</script><" not in (tmp_path / "m.html").read_text(encoding="utf-8").split("const tracks")[1].split(";\n")[0]


def test_video_runs_are_converted_from_their_first_keyframe_with_known_parameter_sets():
    sps, start = make_sps(1280, 960), CLIP.sample_offsets[0][0]
    read = mp4.bytes_reader(CLIP.data)
    # as in genuine clips, only the start of the file carries parameter sets
    assert parameter_sets_in(read, start, CLIP.moov_offset) == (sps, FAKE_PPS)
    out = io.BytesIO()
    st = chain_to_annexb(read, start, CLIP.moov_offset, out)
    assert st["own_parameter_sets"] and st["frames"] == 30 and out.getvalue().startswith(b"\0\0\0\1" + sps)

    frag = CLIP.data[CLIP.sample_offsets[3][0]:CLIP.sample_offsets[27][0]]      # a run from mid-file has none
    fread = mp4.bytes_reader(frag)
    chains = scan_chains(fread, len(frag))
    assert len(chains) == 1 and chains[0]["start"] == 0 and chains[0]["frames"] == 24
    assert parameter_sets_in(fread, 0, len(frag)) is None
    out = io.BytesIO()
    st = chain_to_annexb(fread, 0, len(frag), out)                             # nothing undecodable is written
    assert st["no_parameter_sets"] and st["frames"] == 0 and out.getvalue() == b""
    st = chain_to_annexb(fread, 0, len(frag), out, prefix_nals=(sps, FAKE_PPS))
    assert (st["frames"], st["keyframes"], st["frames_dropped_before_first_keyframe"]) == (17, 2, 7)
    assert not st["own_parameter_sets"] and out.getvalue().startswith(b"\0\0\0\1" + sps + b"\0\0\0\1" + FAKE_PPS)

    holed = bytearray(frag)                                                    # frame 25 runs into missing data
    cut = CLIP.sample_offsets[25][0] - CLIP.sample_offsets[3][0] + 600
    holed[cut:] = bytes(len(holed) - cut)
    st = chain_to_annexb(mp4.bytes_reader(bytes(holed)), 0, len(holed), io.BytesIO(), prefix_nals=(sps, FAKE_PPS))
    assert st["frames"] == 15                                                  # frames 10..24; the cut one is withheld
    out = io.BytesIO()                                                         # ...along with its telemetry packet:
    chain_to_annexb(mp4.bytes_reader(bytes(holed)), 0, len(holed), out, prefix_nals=(sps, FAKE_PPS))
    assert out.getvalue().split(b"\0\0\0\1")[-1][0] & 0x1F == 1               # the stream ends on a picture
    no_key = frag[:CLIP.sample_offsets[9][0] - CLIP.sample_offsets[3][0]]       # P-frames only: nothing to start from
    st = chain_to_annexb(mp4.bytes_reader(no_key), 0, len(no_key), io.BytesIO(), prefix_nals=(sps, FAKE_PPS))
    assert st["frames"] == 0 and st["frames_dropped_before_first_keyframe"] == 6
    assert scan_chains(mp4.bytes_reader(bytes(1 << 16)), 1 << 16) == []


def test_clip_names_and_cameras():
    for cam in CAMERAS:
        ts, got = parse_clip_name(f"2026-11-03_10-00-00-{cam}.mp4")
        assert got == cam and ts == datetime(2026, 11, 3, 10, 0)
    assert set(CAMERAS) == {"front", "back", "left_repeater", "right_repeater", "left_pillar", "right_pillar"}
    assert parse_clip_name("2026-11-03_10-00-00-roof.mp4") == (datetime(2026, 11, 3, 10, 0), None)  # not guessed
    assert parse_clip_name("holiday.mp4") == (None, None) and parse_clip_name("2026-13-40_10-00-00-front.mp4")[0] is None


def test_path_classification():
    enc = classify_path("/TeslaCam/EncryptedClips/SentryClips/2026-11-03_09-30-00/2026-11-03_09-29-00-front.mp4")
    assert enc == {"in_teslacam": True, "encrypted_tree": True, "folder_kind": "SentryClips",
                   "event_folder": "2026-11-03_09-30-00"}
    recent = classify_path("\\TeslaCam\\RecentClips\\2026-11-03_10-00-00-front.mp4")
    assert recent["folder_kind"] == "RecentClips" and recent["event_folder"] is None and not recent["encrypted_tree"]
    assert classify_path("/$OrphanFiles/2026-11-03_09-39-00-front.mp4")["folder_kind"] is None


def test_extent_reader_joins_runs_and_blanks_missing_ranges():
    src = MemorySource(b"A" * 100 + b"x" * 50 + b"B" * 100)
    r = ExtentReader(src, [(0, 100), (150, 100)], missing=[(90, 20)])
    assert r.size == 200 and r.read(80, 40) == b"A" * 10 + b"\0" * 20 + b"B" * 10
    assert r.read(195, 50) == b"B" * 5 and r.read(200, 10) == b""
    out = io.BytesIO()
    assert r.copy_to(out) == 200 and b"x" not in out.getvalue()


def test_small_utilities():
    assert merge_ranges([(10, 5), (0, 4), (15, 5), (4, 2)]) == [(0, 6), (10, 10)]
    assert human_size(1536) == "1.50 KiB" and human_size(None) == "?" and human_size(512) == "512 B"


def test_linux_device_listing(monkeypatch):
    lsblk = {"blockdevices": [
        {"name": "sda", "path": "/dev/sda", "size": 512110190592, "type": "disk", "rm": False, "tran": "nvme",
         "model": "Internal", "log-sec": 512, "ro": False, "hotplug": False},
        {"name": "sdb", "path": "/dev/sdb", "size": 128043712512, "type": "disk", "rm": True, "tran": "usb",
         "model": "Flash Drive ", "log-sec": 512, "ro": True, "hotplug": True,
         "children": [{"name": "sdb1", "path": "/dev/sdb1", "size": 128042663936, "fstype": "exfat",
                       "label": "TESLACAM", "mountpoint": None, "start": 2048}]}]}
    monkeypatch.setattr(devices.sys, "platform", "linux")
    monkeypatch.setattr(devices.subprocess, "run", lambda *a, **k: type("P", (), {"stdout": json.dumps(lsblk)})())
    found = devices.list_devices(removable_only=True)
    assert [d.source_path for d in found] == ["/dev/sdb"] and found[0].read_only and found[0].name == "Flash Drive"
    part = found[0].partitions[0]
    assert (part.offset, part.filesystem, part.label, part.source_path) == (2048 * 512, "exfat", "TESLACAM", "/dev/sdb1")
    assert len(devices.list_devices()) == 2
