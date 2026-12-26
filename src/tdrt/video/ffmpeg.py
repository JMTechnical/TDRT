"""Thin wrapper around an FFmpeg binary (optional). All decode-level checks go through here."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from functools import lru_cache
from pathlib import Path
from typing import Optional


@lru_cache(maxsize=1)
def find_ffmpeg() -> Optional[str]:
    """TDRT_FFMPEG, then PATH, then the binary bundled with the optional imageio-ffmpeg package."""
    env = os.environ.get("TDRT_FFMPEG")
    if env and Path(env).exists():
        return env
    exe = shutil.which("ffmpeg")
    if exe:
        return exe
    try:
        import imageio_ffmpeg
        return imageio_ffmpeg.get_ffmpeg_exe()
    except Exception:
        return None


def available() -> bool:
    return find_ffmpeg() is not None


def _run(args: list[str], timeout: float = 600) -> subprocess.CompletedProcess:
    return subprocess.run([find_ffmpeg(), "-hide_banner", "-nostdin", *args], capture_output=True,
                          timeout=timeout, text=True, errors="replace")


def version() -> Optional[str]:
    if not available():
        return None
    out = subprocess.run([find_ffmpeg(), "-version"], capture_output=True, text=True, errors="replace").stdout
    return out.splitlines()[0] if out else None


def decode_test(path, timeout: float = 600, input_args: tuple = ()) -> dict:
    """Decode the whole video stream to nowhere; count frames produced and decoder errors.

    Only messages from the demuxer/decoder count as errors. Genuine Tesla clips have irregular
    (sometimes repeated) frame timestamps, which make FFmpeg's *output* stage warn about
    non-monotonic timestamps on perfectly intact video; those are counted separately.
    """
    if not available():
        return {"available": False}
    try:
        p = _run(["-v", "error", "-progress", "pipe:1", "-nostats", *input_args, "-i", str(path), "-map", "0:v:0",
                  "-fps_mode", "passthrough", "-f", "null", "-"], timeout)
    except subprocess.TimeoutExpired:
        return {"available": True, "ok": False, "frames_decoded": 0, "errors": 1, "error_sample": ["timeout"]}
    frames = [int(m) for m in re.findall(r"^frame=(\d+)", p.stdout, re.M)]
    errs: list[str] = []
    output_stage: list[str] = []
    bucket = errs
    for line in (ln for ln in p.stderr.splitlines() if ln.strip()):
        if "Last message repeated" not in line:  # a repeat notice belongs with the message it repeats
            bucket = output_stage if line.startswith("[null @") or "non monotonically increasing dts" in line \
                else errs
        bucket.append(line)
    n = frames[-1] if frames else 0
    res = {"available": True, "ok": n > 0 and not errs and p.returncode == 0, "frames_decoded": n,
           "errors": len(errs), "error_sample": errs[:5]}
    if output_stage:
        res["timestamp_warnings"] = len(output_stage)
    return res


def thumbnail(path, out_path, at: float = 1.0, width: int = 480) -> bool:
    if not available():
        return False
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    for seek in (at, 0.0):
        try:
            p = _run(["-v", "error", "-y", "-ss", f"{seek}", "-i", str(path), "-frames:v", "1",
                      "-vf", f"scale={width}:-2", str(out_path)], 120)
        except subprocess.TimeoutExpired:
            return False
        if p.returncode == 0 and Path(out_path).exists() and Path(out_path).stat().st_size > 0:
            return True
    return False


def remux(src_path, out_path, fps: Optional[float] = None, raw_h264: bool = False) -> tuple[bool, str]:
    """Stream-copy into a fresh MP4 container (no re-encoding)."""
    if not available():
        return False, "ffmpeg not available"
    args = ["-v", "error", "-y"]
    if raw_h264:
        if fps:
            args += ["-r", f"{fps:.4f}"]
        args += ["-f", "h264"]
    args += ["-i", str(src_path), "-c", "copy", "-movflags", "+faststart", str(out_path)]
    try:
        p = _run(args, 900)
    except subprocess.TimeoutExpired:
        return False, "timeout"
    ok = p.returncode == 0 and Path(out_path).exists() and Path(out_path).stat().st_size > 0
    return ok, p.stderr.strip()[:500]


GRID_ORDER = ("left_pillar", "front", "right_pillar", "left_repeater", "back", "right_repeater")


def grid(inputs: dict, out_path, tile_w: int = 640, tile_h: int = 416) -> tuple[bool, str]:
    """Synchronised multi-camera mosaic (re-encoded; a derived view, never a replacement for originals)."""
    if not available():
        return False, "ffmpeg not available"
    cams = [c for c in GRID_ORDER if c in inputs] + [c for c in inputs if c not in GRID_ORDER]
    if not cams:
        return False, "no inputs"
    cols = 1 if len(cams) == 1 else 2 if len(cams) <= 4 else 3
    args = ["-v", "error", "-y"]
    filters = []
    for i, cam in enumerate(cams):
        args += ["-i", str(inputs[cam])]
        filters.append(f"[{i}:v]scale={tile_w}:{tile_h}:force_original_aspect_ratio=decrease,"
                       f"pad={tile_w}:{tile_h}:(ow-iw)/2:(oh-ih)/2[v{i}]")
    layout = "|".join(f"{(i % cols) * tile_w}_{(i // cols) * tile_h}" for i in range(len(cams)))
    if len(cams) == 1:
        fc = filters[0].replace("[v0]", "[out]")
    else:
        fc = ";".join(filters) + ";" + "".join(f"[v{i}]" for i in range(len(cams))) + \
             f"xstack=inputs={len(cams)}:layout={layout}:fill=black[out]"
    args += ["-filter_complex", fc, "-map", "[out]", "-c:v", "libx264", "-preset", "veryfast", "-crf", "23",
             "-pix_fmt", "yuv420p", str(out_path)]
    try:
        p = _run(args, 3600)
    except subprocess.TimeoutExpired:
        return False, "timeout"
    ok = p.returncode == 0 and Path(out_path).exists()
    return ok, p.stderr.strip()[:500]
