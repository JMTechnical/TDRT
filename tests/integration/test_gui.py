"""The graphical interface driven programmatically (window kept hidden): it must show what the
engine found and run the same workflow as the CLI."""
from __future__ import annotations

import shutil
import time

import pytest
from forensic_fixtures.evaluate import match
from forensic_fixtures.tokens import fake_jwt

tk = pytest.importorskip("tkinter")

from tdrt.gui.app import App  # noqa: E402


def wait(app, condition, timeout: float = 180.0) -> None:
    end = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > end:
            raise AssertionError("GUI operation did not finish in time")
        app.update()
        time.sleep(0.02)
    app.update()


def idle(app) -> bool:
    return not app.is_busy and app.events.empty()


def text_of(widget) -> str:
    return widget.get("1.0", "end")


@pytest.fixture(scope="module")
def window():
    """One window for the whole module: repeatedly creating Tk interpreters in a process is unreliable."""
    error = None
    for _ in range(3):
        try:
            a = App(interactive=False)
            break
        except tk.TclError as e:
            error = e
    else:
        pytest.skip(f"no display available: {error}")
    a.withdraw()
    yield a
    a.on_close()


@pytest.fixture
def app(window):
    a = window
    wait(a, lambda: idle(a))
    a.last_result = a.last_error = None
    for var in (a.from_var, a.to_var, a.source_var, a.token_var, a.keys_var, a.vin_var, a.dest_var):
        var.set("")
    for var in (*a.camera_vars.values(), *a.status_vars.values(), *a.step_vars.values(), a.unresolved_var):
        var.set(True)
    a.dups_var.set(False)
    a.thumbs_var.set(False)
    return a


@pytest.fixture
def loaded(app, processed, tmp_path):
    """The GUI opened on a private copy of the fully processed reference case."""
    processed.case.db.commit()
    shutil.copytree(processed.dir, tmp_path / "case")
    app.open_case(tmp_path / "case")
    app.recs = match(app.case, processed.truth)
    return app


def test_recordings_are_listed_with_classification_and_can_be_filtered(loaded):
    app = loaded
    total = len(app.entries)
    assert total == len(app.rec_tree.get_children()) > 20
    row = app.rec_tree.item(str(app.recs["deleted_overwritten_middle"]["id"]))
    assert row["tags"] == ["partial"] or tuple(row["tags"]) == ("partial",)
    assert row["values"][0] == "\u25cf\u25cf\u25cb\u25cb\u25cb" and row["values"][5] == "partial"
    assert f"{total} of {total} recordings shown" in app.count_var.get()

    app.from_var.set("2026-11-03 10:00")
    app.to_var.set("2026-11-03 10:00:30")
    app.unresolved_var.set(False)
    app.apply_filter()
    assert sorted(e["camera"] for e in app.visible) == ["back", "front", "left_repeater", "right_repeater"]
    app.unresolved_var.set(True)                      # unresolved candidates are kept visible by default
    app.apply_filter()
    assert sum(1 for e in app.visible if e["start_local"] is None) == 2
    app.camera_vars["front"].set(False)
    app.camera_vars["unresolved"].set(False)
    app.apply_filter()
    assert sorted(e["camera"] for e in app.visible) == ["back", "left_repeater", "right_repeater"]

    app.clear_filter()
    app.camera_vars["front"].set(True)
    app.camera_vars["unresolved"].set(True)
    for s in ("confirmed", "unverified", "unrecoverable"):
        app.status_vars[s].set(False)
    app.apply_filter()
    assert app.visible and all(e["status"] == "partial" for e in app.visible)

    app.from_var.set("yesterday")
    app.apply_filter()
    assert "cannot read date/time" in app.last_error


def test_selection_shows_provenance_without_exposing_the_vin(loaded, processed):
    app = loaded
    app.select_recording(app.recs["encrypted_deleted"]["id"])
    app.update()
    detail = text_of(app.detail)
    assert "CONFIRMED" in detail and "Encryption: encrypted" in detail and "decryption: ok" in detail
    assert "VIN: 5YJ**********0001" in detail and processed.truth["vin"] not in detail
    assert "container key block (UTC): 2026-11-03T18:12:00" in detail and "Video validation: valid" in detail

    app.select_recording(app.recs["carved_moov_tail"]["id"])
    app.update()
    detail = text_of(app.detail)
    assert "rebuild_container_head" in detail and "zero-filled, never replaced with other data" in detail
    assert "[mp4_creation_time, confidence 0.5]" in detail and "Camera: unresolved" in detail


def test_timeline_and_telemetry_views(loaded):
    app = loaded
    bars = app.tl_canvas.find_withtag("rec")
    timed = [e for e in app.visible if e["start_local"]]
    assert len(bars) == len(timed) > 20
    assert "with no usable time are not drawn" in app.tl_info.get()
    target = app.recs["conflicting_timestamps"]["id"]
    assert app.tl_canvas.itemcget(app.tl_canvas.find_withtag(f"rec{target}")[0], "outline") == "#b00"
    app._timeline_click(target)
    assert app.selected_id() == target

    app.select_recording(app.recs["deleted_contiguous"]["id"])
    app.show_telemetry()
    assert "30 frames with telemetry, 30 GPS points" in app.tm_info.get()
    assert any(app.map_canvas.type(i) == "line" for i in app.map_canvas.find_all())
    assert sum(1 for i in app.speed_canvas.find_all() if app.speed_canvas.type(i) == "line") >= 3

    app.select_recording(app.recs["encrypted_key_withheld"]["id"])
    app.show_telemetry()
    assert "no telemetry - it is still encrypted" in app.tm_info.get()
    app.show_all_tracks()
    assert "recordings with GPS positions" in app.tm_info.get()


def test_workflow_export_and_report_run_through_the_shared_engine(app, scenario, tmp_path):
    app.open_case(tmp_path / "fresh")
    assert app.entries == []
    app.run_clicked()
    assert "Choose a source" in app.status_var.get()

    app.source_var.set(str(scenario.image))
    app.keys_var.set(str(scenario.keys))
    token = fake_jwt(expires_in=3600)
    app.token_var.set(f"Bearer {token}\n")                 # pasted the way browser dev tools show it
    assert app.options().token == token
    app.token_var.set("Bearer " + fake_jwt(expires_in=-600))
    app.run_clicked()                                      # an expired token is caught before anything starts
    assert not app.is_busy and "expired 10 minutes ago" in app.last_error
    app.token_var.set("")
    app.keys_only_var.set(True)
    assert app.options().keys_only
    app.keys_only_var.set(False)
    for step in ("export", "report"):
        app.step_vars[step].set(False)
    app.run_clicked()
    assert app.is_busy
    wait(app, lambda: idle(app) and app.last_result is not None)
    assert app.token_var.get() == ""
    log = text_of(app.log_text)
    assert "[1/8] Filesystem analysis" in log and "[8/8] Building timeline" in log
    assert "Decryption: 6 complete, 1 partial, 0 failed" in log
    recs = match(app.case, scenario.truth)
    assert all(recs.values()) and len(app.entries) > 20
    assert app.rec_tree.exists(str(recs["encrypted_carved"]["id"]))

    app.export_clicked()
    wait(app, lambda: idle(app))
    assert "Exported" in text_of(app.exp_text) and (tmp_path / "fresh" / "export" / "tesla" / "manifest.json").exists()
    app.report_clicked()
    wait(app, lambda: idle(app))
    report = text_of(app.exp_text)
    assert "Audit result: OK" in report and "not evidence that a recording was never made" in report
    assert token not in (tmp_path / "fresh" / "logs" / "tdrt.log").read_text(encoding="utf-8")


def test_cancel_stops_at_a_safe_point_and_a_later_run_completes(app, scenario, tmp_path):
    app.open_case(tmp_path / "cancelled")
    app.source_var.set(str(scenario.image))
    for step, var in app.step_vars.items():
        var.set(step in ("inspect", "scan", "recover"))
    app.run_clicked()
    app.cancel()
    wait(app, lambda: idle(app))
    assert "stopped" in app.status_var.get() and app.last_result is None
    app.run_clicked()
    wait(app, lambda: idle(app) and app.last_result is not None)
    assert app.last_result["recover"]["carved"] == 5


def test_imaging_from_the_gui_registers_a_hashed_image(app, scenario, tmp_path):
    app.open_case(tmp_path / "imaging")
    dest = tmp_path / "usb.dd"
    app.start_imaging(str(scenario.image), str(dest))
    wait(app, lambda: idle(app) and app.last_result is not None)
    assert dest.stat().st_size == scenario.truth["image_size"]
    assert app.source_var.get() == str(dest)
    out = text_of(app.acq_text)
    assert f"SHA-256 {scenario.truth['image_sha256']}" in out and "image matches source on re-read: True" in out
    assert app.case.db.get_source()["sha256"] == scenario.truth["image_sha256"]
