"""Shared fixtures: the reference scenario and one fully processed case built from it."""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from forensic_fixtures import write_scenario  # noqa: E402
from forensic_fixtures.media import encode_real_frames  # noqa: E402

from tdrt.engine import Case  # noqa: E402
from tdrt.video import ffmpeg  # noqa: E402
from tdrt.workflow import WorkflowOptions, run_workflow  # noqa: E402


def pytest_collection_modifyitems(config, items):
    if ffmpeg.available():
        return
    skip = pytest.mark.skip(reason="no FFmpeg binary (PATH, TDRT_FFMPEG or imageio-ffmpeg)")
    for item in items:
        if "ffmpeg" in item.keywords:
            item.add_marker(skip)


@pytest.fixture(autouse=True)
def no_outside_network(monkeypatch):
    """No test may contact Tesla (or anything else off this machine)."""
    import urllib.parse
    import urllib.request
    real = urllib.request.urlopen

    def guarded(req, *args, **kw):
        url = req if isinstance(req, str) else req.full_url
        if urllib.parse.urlparse(url).hostname not in ("127.0.0.1", "localhost"):
            raise AssertionError(f"test tried to contact {urllib.parse.urlparse(url).hostname}")
        return real(req, *args, **kw)
    monkeypatch.setattr(urllib.request, "urlopen", guarded)


def _scenario(directory, **kw) -> SimpleNamespace:
    res = write_scenario(directory, **kw)
    return SimpleNamespace(dir=Path(directory), truth=res["truth"], image=res["paths"]["image"],
                           keys=res["paths"]["keys"], objects={o["id"]: o for o in res["truth"]["objects"]})


def _process(scn, case_dir, **opts) -> SimpleNamespace:
    case = Case(case_dir)
    results = run_workflow(case, WorkflowOptions(source=str(scn.image), import_keys=str(scn.keys), workers=2, **opts))
    return SimpleNamespace(case=case, results=results, dir=Path(case_dir), truth=scn.truth, objects=scn.objects,
                           scenario=scn)


@pytest.fixture(scope="session")
def scenario(tmp_path_factory):
    """The reference image with structurally valid but undecodable video (no FFmpeg needed)."""
    return _scenario(tmp_path_factory.mktemp("scenario"))


@pytest.fixture(scope="session")
def processed(scenario, tmp_path_factory):
    """The reference scenario taken through the whole workflow once, offline, with the owner's keys."""
    p = _process(scenario, tmp_path_factory.mktemp("case"))
    yield p
    p.case.close()


@pytest.fixture(scope="session")
def real_frames(tmp_path_factory):
    return encode_real_frames(ffmpeg.find_ffmpeg(), tmp_path_factory.mktemp("h264"))


@pytest.fixture(scope="session")
def processed_real(real_frames, tmp_path_factory):
    """Same scenario with decodable video, processed with decode tests, thumbnails and multi-camera layouts."""
    scn = _scenario(tmp_path_factory.mktemp("scenario_real"), real=real_frames)
    p = _process(scn, tmp_path_factory.mktemp("case_real"), decode=True, thumbs=True, grid=True)
    yield p
    p.case.close()


@pytest.fixture
def make_scenario(tmp_path):
    """Factory for scenario variants (damage, no partition table, ...) in a per-test directory."""
    def factory(name: str = "variant", **kw) -> SimpleNamespace:
        return _scenario(tmp_path / name, **kw)
    return factory
