"""The command-line interface end to end, as a scripted investigation would use it."""
from __future__ import annotations

import json

import pytest

from tdrt.cli.cmd_analyse import parse_size
from tdrt.cli.common import parse_when
from tdrt.cli.main import main


@pytest.fixture(scope="module")
def cli_case(scenario, tmp_path_factory):
    """A case produced by `tdrt run` alone."""
    case = tmp_path_factory.mktemp("cli_case")
    code = main(["--case", str(case), "run", str(scenario.image), "--offline", "--import-keys", str(scenario.keys),
                 "--workers", "2"])
    assert code == 0
    return case


def test_run_reports_every_step_and_a_clean_audit(cli_case, capsys):
    capsys.readouterr()
    assert main(["--case", str(cli_case), "run", "--offline", "--only", "report"]) == 0
    out = capsys.readouterr().out
    assert "[1/1] Writing reports" in out and "audit result: OK" in out
    for name in ("report.html", "provenance.csv", "provenance.json", "summary.json", "timeline.csv"):
        assert (cli_case / "reports" / name).stat().st_size > 0
    assert (cli_case / "logs" / "tdrt.log").exists()


def test_timeline_window_query(cli_case, capsys):
    assert main(["--case", str(cli_case), "timeline", "--from", "2026-11-03 10:00", "--to", "2026-11-03_10-00-30",
                 "--json"]) == 0
    window = json.loads(capsys.readouterr().out)["window"]
    assert sorted(e["camera"] for e in window["overlapping"]) == ["back", "front", "left_repeater", "right_repeater"]
    assert window["time_basis"] == "vehicle local time" and len(window["unresolved"]) == 2

    assert main(["--case", str(cli_case), "timeline", "--from", "2026-11-03", "--to", "2026-11-03",
                 "--camera", "left_repeater"]) == 0
    out = capsys.readouterr().out
    assert "left_repeater" in out and "-back.mp4" not in out and "not evidence" in out


def test_decrypt_offline_explains_how_to_obtain_missing_keys(cli_case, capsys, monkeypatch):
    monkeypatch.delenv("TDRT_TESLA_TOKEN", raising=False)
    assert main(["--case", str(cli_case), "decrypt", "--offline"]) == 0
    out = capsys.readouterr().out
    assert "7 already decrypted" in out and "1 not requested" in out and "2 in-vehicle key only" in out
    assert "2. decryption: 0 complete, 0 partial, 0 failed" in out   # nothing is decrypted twice
    assert "TDRT_TESLA_TOKEN" in out and "5YJ**********0001" in out and "5YJSYNTHET1C00001" not in out


def test_export_by_date_for_a_period(cli_case, tmp_path, capsys):
    out_dir = tmp_path / "handover"
    assert main(["--case", str(cli_case), "export", str(out_dir), "--layout", "chrono",
                 "--from", "2026-11-03 10:10", "--to", "2026-11-03 10:20"]) == 0
    names = {p.name for p in out_dir.rglob("*") if p.is_file()}
    assert "2026-11-03_10-10-00-front.mp4" in names and "2026-11-03_10-00-00-back.mp4" not in names
    assert (out_dir / "2026-11-03" / "2026-11-03_10-14-00-front.mp4").exists()
    assert (out_dir / "2026-11-03" / "encrypted" / "2026-11-03_10-11-00-front.mp4").exists()
    manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["layout"] == "chrono" and manifest["source"]["sha256"]


def test_inspect_lists_deleted_entries(cli_case, capsys):
    assert main(["--case", str(cli_case), "inspect", "--list", "deleted"]) == 0
    out = capsys.readouterr().out
    assert "/TeslaCam/SentryClips/2026-11-03_09-30-00/2026-11-03_09-29-00-front.mp4" in out
    assert "main checksum ok=True" in out and "1 with bad set checksum" in out


def test_errors_are_reported_without_a_traceback(tmp_path, capsys):
    assert main(["--case", str(tmp_path / "empty"), "timeline"]) == 1
    assert "no source registered" in capsys.readouterr().err
    with pytest.raises(SystemExit, match="needs --case"):
        main(["recover"])
    assert main([]) == 2


def test_size_and_time_arguments():
    assert [parse_size(s) for s in ("4096", "0x1000", "10M", "2GiB", "1kb")] == [4096, 4096, 10 << 20, 2 << 30, 1024]
    assert parse_when("2026-11-03 10:05").isoformat() == "2026-11-03T10:05:00"
    assert parse_when("2026-11-03_10-05-30").isoformat() == "2026-11-03T10:05:30"
    assert parse_when("2026-11-03", end=True).isoformat() == "2026-11-03T23:59:59"
    with pytest.raises(Exception, match="cannot read date/time"):
        parse_when("yesterday")
