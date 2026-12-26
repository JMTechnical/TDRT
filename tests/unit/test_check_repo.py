"""scripts/check_repo.py: the net that keeps footage, case data and credentials out of the repository.

Offending values are assembled at run time so that this file does not itself trip the check.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

from forensic_fixtures.tokens import fake_jwt

_spec = importlib.util.spec_from_file_location(
    "check_repo", Path(__file__).resolve().parents[2] / "scripts" / "check_repo.py")
check_repo = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_repo)

INVENTED_VIN = "ZZZ" + "N0TAREAL" + "V1N001"   # the right shape, no manufacturer


def test_private_material_is_reported_without_being_echoed():
    token = fake_jwt()
    text = "\n".join([
        "ordinary line",
        f"Authorization: Bearer {token}",
        f"vin = {INVENTED_VIN}",
        '"latitude_deg": ' + "12." + "345678,",
        "see C:" + "\\Users\\" + "someone\\cases\\a.txt",
        "-----BEGIN " + "RSA PRIVATE KEY-----",
    ]).encode()
    found = check_repo.check_content("notes.md", text)
    kinds = " | ".join(found)
    for expected in ("access token (JWT)", "bearer token", "VIN-shaped string", "position",
                     "path into a home directory", "private key"):
        assert expected in kinds
    assert all(p.startswith("notes.md:") for p in found)
    assert [p for p in found if "VIN" in p][0].startswith("notes.md:3:")
    # a CI log must not become the leak: neither secret is printed in full
    assert token not in kinds and INVENTED_VIN not in kinds


def test_what_the_project_legitimately_contains_passes():
    text = "\n".join([
        "vin = 5YJSYNTHET1C00001",                       # the invented VIN of the fixtures
        "lat=37.4 + 0.01 * (start.minute % 10)",        # generated positions
        '"latitude_deg": lat + 0.00012 * i,',
        "sha256 " + "0123456789abcdef" * 4,
        "tdrt --case cases/A123 image /dev/sdb evidence/A123.dd",
        "set TDRT_TESLA_TOKEN, or use Authorization: Bearer <token>",
        "paths such as /home/user/cases or C:" + "\\Users\\" + "you\\cases are placeholders",
    ]).encode()
    assert check_repo.check_content("docs/usage.md", text) == []
    assert check_repo.check_name("src/tdrt/video/mp4.py") == []
    assert check_repo.check_name("docs/formats.md") == []


def test_files_that_must_never_be_committed_are_refused_by_name():
    for name, what in (("evidence/A123.dd", "disk image"), ("cases/A123/case.sqlite", "case database"),
                       ("cases/A123/case.sqlite-wal", "case database"), ("cases/A123/keys/keystore.json", "decryption keys"),
                       ("demo/tesla_usb.keys.json", "decryption keys"), ("TeslaCam/RecentClips/x-front.mp4", "video"),
                       ("out/tracks.gpx", "position track"), (".env", "credential file"), ("logs/tdrt.log", "log file"),
                       ("src/tdrt/__pycache__/util.cpython-311.pyc", "build or environment file"),
                       (".venv/pyvenv.cfg", "build or environment file")):
        assert any(what in p for p in check_repo.check_name(name)), name
    big = check_repo.check_content("blob.txt", b"a" * (check_repo.MAX_BYTES + 1))
    assert any("nothing this large" in p for p in big)
    assert any("binary file" in p for p in check_repo.check_content("x.dat", b"\x00\x01\x02"))


def test_the_repository_itself_is_clean():
    problems = []
    for rel in check_repo.working_files():
        problems += check_repo.check_name(rel) + check_repo.check_content(rel, (check_repo.ROOT / rel).read_bytes())
    assert problems == []
