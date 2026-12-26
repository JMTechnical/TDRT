from __future__ import annotations

import hashlib
import json
import logging
import os
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Optional

log = logging.getLogger("tdrt")


def human_size(n: Optional[float]) -> str:
    if n is None:
        return "?"
    n = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024 or unit == "TiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.2f} {unit}"
        n /= 1024
    return f"{n:.2f} TiB"


def human_duration(seconds: Optional[float]) -> str:
    if seconds is None or seconds != seconds or seconds == float("inf"):
        return "?"
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{h:d}:{m:02d}:{s:02d}"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def sha256_file(path: os.PathLike, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def atomic_write_json(path: os.PathLike, obj) -> None:
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, default=str)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def merge_ranges(ranges: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    """Merge (offset, length) ranges that touch or overlap."""
    out: list[list[int]] = []
    for off, ln in sorted(ranges):
        if out and off <= out[-1][0] + out[-1][1]:
            out[-1][1] = max(out[-1][1], off + ln - out[-1][0])
        else:
            out.append([off, ln])
    return [(a, b) for a, b in out]


class RateMeter:
    """Windowed transfer-rate and ETA estimate."""

    def __init__(self, total: int, done: int = 0, window: float = 15.0):
        self.total = total
        self.window = window
        self.start = time.monotonic()
        self.start_done = done
        self.samples: deque[tuple[float, int]] = deque([(self.start, done)])
        self.done = done

    def update(self, done: int) -> None:
        now = time.monotonic()
        self.done = done
        self.samples.append((now, done))
        while len(self.samples) > 2 and now - self.samples[0][0] > self.window:
            self.samples.popleft()

    @property
    def speed(self) -> float:
        (t0, d0), (t1, d1) = self.samples[0], self.samples[-1]
        return (d1 - d0) / (t1 - t0) if t1 > t0 else 0.0

    @property
    def eta(self) -> Optional[float]:
        s = self.speed
        return (self.total - self.done) / s if s > 0 else None

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self.start

    def line(self, label: str = "") -> str:
        pct = 100.0 * self.done / self.total if self.total else 100.0
        return (f"{label}{pct:6.2f}%  {human_size(self.done)} / {human_size(self.total)}  "
                f"{human_size(self.speed)}/s  ETA {human_duration(self.eta)}")


class ProgressPrinter:
    """Rate-limited progress lines; one line per interval so it is safe in log files."""

    def __init__(self, total: int, label: str = "", done: int = 0, interval: float = 5.0,
                 sink: Callable[[str], None] = print):
        self.meter = RateMeter(total, done)
        self.label = label
        self.interval = interval
        self.sink = sink
        self._last = 0.0

    def __call__(self, done: int, force: bool = False) -> None:
        self.meter.update(done)
        now = time.monotonic()
        if force or now - self._last >= self.interval:
            self._last = now
            self.sink(self.meter.line(self.label))


class SecretFilter(logging.Filter):
    """Masks registered secret strings (tokens, keys) in every log record."""

    _secrets: set[str] = set()

    @classmethod
    def register(cls, secret: Optional[str]) -> None:
        if secret and len(secret) >= 6:
            cls._secrets.add(secret)

    def filter(self, record: logging.LogRecord) -> bool:
        if self._secrets:
            msg = record.getMessage()
            for s in self._secrets:
                if s in msg:
                    msg = msg.replace(s, "[REDACTED]")
            record.msg, record.args = msg, None
        return True


def setup_logging(verbose: bool = False, logfile: Optional[os.PathLike] = None) -> None:
    root = logging.getLogger("tdrt")
    root.setLevel(logging.DEBUG)
    for old in root.handlers:
        old.close()
    root.handlers.clear()
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%Y-%m-%d %H:%M:%S")
    console = logging.StreamHandler()
    console.setLevel(logging.DEBUG if verbose else logging.WARNING)
    console.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    console.addFilter(SecretFilter())
    root.addHandler(console)
    if logfile:
        Path(logfile).parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(logfile, encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(fmt)
        fh.addFilter(SecretFilter())
        root.addHandler(fh)


def mask_vin(vin: Optional[str]) -> Optional[str]:
    """Keep WMI + model-year position hidden; show only enough to tell vehicles apart."""
    if not vin or len(vin) != 17:
        return vin
    return vin[:3] + "*" * 10 + vin[-4:]


_WHEN_FORMATS = ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d_%H-%M-%S", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M")


def parse_when(text: Optional[str], end: bool = False) -> Optional[datetime]:
    """Vehicle-local date/time from user input. A bare date means the start of that day, or its
    end when it closes a range. Raises ValueError for anything else."""
    text = (text or "").strip()
    if not text:
        return None
    for fmt in _WHEN_FORMATS:
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            pass
    try:
        day = datetime.strptime(text, "%Y-%m-%d")
    except ValueError:
        raise ValueError(f"cannot read date/time {text!r}; use e.g. 2026-11-03, '2026-11-03 10:05' "
                         "or 2026-11-03_10-05-30") from None
    return day.replace(hour=23, minute=59, second=59) if end else day
