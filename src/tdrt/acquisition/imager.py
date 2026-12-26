"""Forensic raw imaging: sequential, hashed, resumable, with bad-sector logging and verification."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Optional

from ..util import atomic_write_json, human_size, merge_ranges, utc_now_iso

log = logging.getLogger("tdrt.imager")

IMAGE_SUFFIXES = (".dd", ".raw", ".img")


class ImagingError(Exception):
    pass


@dataclass
class AcquisitionResult:
    source: str
    dest: str
    size: int
    sector_size: int
    sha256: Optional[str] = None
    bad_ranges: list = field(default_factory=list)  # [offset, length, error]
    started: Optional[str] = None
    finished: Optional[str] = None
    resumed_from: int = 0
    bytes_done: int = 0
    complete: bool = False
    verification: Optional[dict] = None
    tool: str = "tdrt"

    def to_dict(self) -> dict:
        return asdict(self)


def state_path(dest: os.PathLike) -> Path:
    dest = Path(dest)
    return dest.with_name(dest.name + ".tdrt.json")


def _same_device(src_path: str, dest: Path) -> bool:
    if sys.platform == "win32":
        s = src_path.upper()
        drive = os.path.splitdrive(os.path.abspath(dest))[0].upper()
        return bool(drive) and s.endswith(drive) and s.startswith("\\\\.\\")
    try:
        return os.stat(src_path).st_rdev == os.stat(dest.parent).st_dev
    except OSError:
        return False


def read_resilient(src, offset: int, length: int, bad: list, fallback_block: int = 65536) -> bytes:
    """Read a range; unreadable sectors are zero-filled and appended to ``bad``."""
    try:
        data = src.read_at(offset, length)
        if len(data) == length:
            return data
        err = f"short read ({len(data)} of {length} bytes)"
    except OSError as e:
        err = str(e)
    if length <= src.sector_size:
        bad.append([offset, length, err])
        log.warning("unreadable sector at offset %d (%s)", offset, err)
        return b"\0" * length
    step = fallback_block if length > fallback_block else src.sector_size
    out = bytearray()
    pos = offset
    while pos < offset + length:
        n = min(step, offset + length - pos)
        out += read_resilient(src, pos, n, bad, fallback_block)
        pos += n
    return bytes(out)


def acquire(src, dest: os.PathLike, *, chunk_size: int = 4 << 20, resume: bool = False, overwrite: bool = False,
            progress: Optional[Callable[[int], None]] = None, checkpoint_interval: float = 20.0,
            cancel: Optional[Callable[[], bool]] = None) -> AcquisitionResult:
    """Copy ``src`` byte-for-byte into ``dest`` computing SHA-256 on the fly.

    The source is only ever read. Progress is checkpointed to ``<dest>.tdrt.json`` so an
    interrupted acquisition can be continued with ``resume=True``.
    """
    dest = Path(dest)
    if dest.suffix.lower() not in IMAGE_SUFFIXES:
        raise ImagingError(f"image name must end with one of {IMAGE_SUFFIXES}")
    if _same_device(src.path, dest):
        raise ImagingError("refusing to write the image onto the device being imaged")
    dest.parent.mkdir(parents=True, exist_ok=True)
    sp = state_path(dest)
    chunk_size -= chunk_size % src.sector_size

    res = AcquisitionResult(source=src.path, dest=str(dest), size=src.size, sector_size=src.sector_size,
                            started=utc_now_iso())
    hasher = hashlib.sha256()
    done = 0

    if dest.exists() and resume and sp.exists():
        prev = json.loads(sp.read_text(encoding="utf-8"))
        if prev.get("size") != src.size:
            raise ImagingError("cannot resume: source size differs from the interrupted acquisition")
        if prev.get("complete"):
            log.info("acquisition already complete")
            return AcquisitionResult(**{k: prev.get(k) for k in AcquisitionResult.__dataclass_fields__ if k in prev})
        done = min(int(prev.get("bytes_done", 0)), dest.stat().st_size)
        done -= done % chunk_size
        res.started = prev.get("started") or res.started
        res.bad_ranges = [r for r in prev.get("bad_ranges", []) if r[0] < done]
        res.resumed_from = done
        log.info("resuming at %s; re-hashing existing image data", human_size(done))
        with open(dest, "rb") as f:
            left = done
            while left:
                b = f.read(min(chunk_size, left))
                if not b:
                    raise ImagingError("existing partial image is shorter than its checkpoint")
                hasher.update(b)
                left -= len(b)
    elif dest.exists() and not overwrite:
        raise ImagingError(f"{dest} already exists (use resume or overwrite)")

    free = shutil.disk_usage(dest.parent).free
    if free < src.size - done:
        raise ImagingError(f"not enough free space: need {human_size(src.size - done)}, have {human_size(free)}")

    def checkpoint(complete: bool = False) -> None:
        res.bytes_done = done
        res.complete = complete
        atomic_write_json(sp, res.to_dict())

    mode = "r+b" if done else "wb"
    last_cp = time.monotonic()
    with open(dest, mode) as out:
        if done:
            out.truncate(done)
            out.seek(done)
        checkpoint()
        while done < src.size:
            if cancel and cancel():
                out.flush()
                os.fsync(out.fileno())
                checkpoint()
                raise ImagingError("acquisition cancelled; resume to continue")
            n = min(chunk_size, src.size - done)
            data = read_resilient(src, done, n, res.bad_ranges)
            out.write(data)
            hasher.update(data)
            done += n
            if progress:
                progress(done)
            if time.monotonic() - last_cp >= checkpoint_interval:
                out.flush()
                os.fsync(out.fileno())
                checkpoint()
                last_cp = time.monotonic()
        out.flush()
        os.fsync(out.fileno())

    res.sha256 = hasher.hexdigest()
    res.finished = utc_now_iso()
    res.bad_ranges = [[o, n, "unreadable"] for o, n in merge_ranges((r[0], r[1]) for r in res.bad_ranges)]
    checkpoint(complete=True)
    log.info("acquired %s sha256=%s bad_ranges=%d", human_size(src.size), res.sha256, len(res.bad_ranges))
    return res


def verify(src, dest: os.PathLike, *, expected_sha256: Optional[str] = None, chunk_size: int = 4 << 20,
           progress: Optional[Callable[[int], None]] = None, max_mismatches: int = 1000) -> dict:
    """Re-read source and image side by side; report hashes and differing ranges."""
    dest = Path(dest)
    chunk_size -= chunk_size % src.sector_size
    h_src, h_img = hashlib.sha256(), hashlib.sha256()
    mismatches: list[tuple[int, int]] = []
    bad: list = []
    done = 0
    img_size = dest.stat().st_size
    with open(dest, "rb") as f:
        while done < src.size:
            n = min(chunk_size, src.size - done)
            a = read_resilient(src, done, n, bad)
            b = f.read(n)
            h_src.update(a)
            h_img.update(b)
            if a != b and len(mismatches) < max_mismatches:
                sec = src.sector_size
                for i in range(0, n, sec):
                    if a[i:i + sec] != b[i:i + sec]:
                        mismatches.append((done + i, min(sec, n - i)))
            done += n
            if progress:
                progress(done)
    merged = merge_ranges(mismatches)
    result = {
        "verified_at": utc_now_iso(),
        "source_sha256": h_src.hexdigest(),
        "image_sha256": h_img.hexdigest(),
        "acquisition_sha256": expected_sha256,
        "image_size": img_size,
        "source_size": src.size,
        "image_matches_acquisition_hash": expected_sha256 is None or h_img.hexdigest() == expected_sha256,
        "image_matches_source": h_src.hexdigest() == h_img.hexdigest() and img_size == src.size,
        "mismatch_ranges": [list(m) for m in merged[:max_mismatches]],
        "mismatch_bytes": sum(n for _, n in merged),
        "source_unreadable_on_verify": [[o, n] for o, n in merge_ranges((r[0], r[1]) for r in bad)],
    }
    sp = state_path(dest)
    if sp.exists():
        st = json.loads(sp.read_text(encoding="utf-8"))
        st["verification"] = result
        atomic_write_json(sp, st)
    return result


def hash_image(dest: os.PathLike, chunk_size: int = 4 << 20, progress: Optional[Callable[[int], None]] = None) -> str:
    h = hashlib.sha256()
    done = 0
    with open(dest, "rb") as f:
        while True:
            b = f.read(chunk_size)
            if not b:
                break
            h.update(b)
            done += len(b)
            if progress:
                progress(done)
    return h.hexdigest()
