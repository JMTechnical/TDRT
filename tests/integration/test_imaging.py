"""Forensic imaging: hashing, verification, resume, unreadable sectors, refusal to overwrite."""
from __future__ import annotations

import hashlib
import json

import pytest

from tdrt.acquisition import imager
from tdrt.acquisition.source import open_source
from tdrt.cli.main import main


class FlakySource:
    """Read-only source that fails on a byte range, like a device with unreadable sectors."""

    def __init__(self, inner, bad_start: int, bad_len: int):
        self.inner, self.bad = inner, (bad_start, bad_start + bad_len)
        self.size, self.sector_size, self.path, self.is_device = inner.size, inner.sector_size, inner.path, False

    def read_at(self, offset: int, length: int) -> bytes:
        if offset < self.bad[1] and offset + length > self.bad[0]:
            raise OSError("simulated unrecoverable read error")
        return self.inner.read_at(offset, length)


@pytest.fixture
def src(scenario):
    s = open_source(str(scenario.image))
    yield s
    s.close()


def test_acquisition_hashes_and_verifies(scenario, src, tmp_path):
    dest = tmp_path / "evidence.dd"
    res = imager.acquire(src, dest, chunk_size=1 << 20)
    assert res.complete and res.sha256 == scenario.truth["image_sha256"] and res.bad_ranges == []
    assert dest.read_bytes() == scenario.image.read_bytes()
    v = imager.verify(src, dest, expected_sha256=res.sha256)
    assert v["image_matches_source"] and v["image_matches_acquisition_hash"] and v["mismatch_bytes"] == 0
    sidecar = json.loads(imager.state_path(dest).read_text(encoding="utf-8"))
    assert sidecar["sha256"] == res.sha256 and sidecar["verification"]["image_matches_source"]

    with open(dest, "r+b") as f:  # later tampering with the image is detected, with the differing range
        f.seek(3 << 20)
        f.write(b"\xff" * 700)
    v = imager.verify(src, dest, expected_sha256=res.sha256)
    assert not v["image_matches_source"] and not v["image_matches_acquisition_hash"]
    assert v["mismatch_ranges"] == [[3 << 20, 1024]]


def test_interrupted_acquisition_resumes(scenario, src, tmp_path):
    dest = tmp_path / "evidence.img"
    seen = []
    with pytest.raises(imager.ImagingError, match="cancelled"):
        imager.acquire(src, dest, chunk_size=1 << 20, checkpoint_interval=0,
                       cancel=lambda: len(seen) >= 6 or seen.append(1))
    assert 0 < dest.stat().st_size < src.size
    res = imager.acquire(src, dest, chunk_size=1 << 20, resume=True)
    assert res.resumed_from == 6 << 20 and res.complete and res.sha256 == scenario.truth["image_sha256"]


def test_unreadable_sectors_are_zero_filled_and_logged(scenario, src, tmp_path):
    bad_start = (5 << 20) + 4096
    dest = tmp_path / "evidence.raw"
    res = imager.acquire(FlakySource(src, bad_start, 1024), dest, chunk_size=1 << 20)
    assert res.bad_ranges == [[bad_start, 1024, "unreadable"]]
    original, image = scenario.image.read_bytes(), dest.read_bytes()
    assert image[bad_start:bad_start + 1024] == b"\0" * 1024
    assert image[:bad_start] == original[:bad_start] and image[bad_start + 1024:] == original[bad_start + 1024:]
    assert res.sha256 == hashlib.sha256(image).hexdigest()


def test_refuses_unsafe_destinations(src, tmp_path):
    with pytest.raises(imager.ImagingError, match="must end with"):
        imager.acquire(src, tmp_path / "evidence.bin")
    existing = tmp_path / "evidence.dd"
    existing.write_bytes(b"do not clobber")
    with pytest.raises(imager.ImagingError, match="already exists"):
        imager.acquire(src, existing)
    assert existing.read_bytes() == b"do not clobber"


def test_image_command_registers_the_acquisition_hash(scenario, tmp_path, capsys):
    case, dest = tmp_path / "case", tmp_path / "usb.dd"
    assert main(["--case", str(case), "image", str(scenario.image), str(dest), "--chunk-mib", "1"]) == 0
    assert f"sha256={scenario.truth['image_sha256']}" in capsys.readouterr().out
    assert main(["--case", str(case), "inspect", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["sha256"] == scenario.truth["image_sha256"]
    assert main(["--case", str(case), "audit", "--rehash-image", "--json"]) == 0
    audit = json.loads(capsys.readouterr().out)
    assert audit["ok"] and audit["image_sha256_matches"] and audit["warnings"] == []
