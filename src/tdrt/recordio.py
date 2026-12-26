"""Reading a recording's bytes wherever they live: source extents, recovered copy or decrypted copy."""
from __future__ import annotations

import bisect
import os
from pathlib import Path
from typing import Callable, Optional

Reader = Callable[[int, int], bytes]


class ExtentReader:
    """Logical file view over [(absolute source offset, length), ...].

    Ranges listed in ``missing`` ([(logical offset, length), ...]) read back as zeros so foreign
    data from whichever file overwrote them is never mixed into a recovered recording.
    """

    def __init__(self, src, extents: list, missing: Optional[list] = None):
        self.src = src
        self.extents = [(int(o), int(n)) for o, n in extents]
        self.starts: list[int] = []
        pos = 0
        for _, n in self.extents:
            self.starts.append(pos)
            pos += n
        self.size = pos
        self.missing = sorted((int(m[0]), int(m[1])) for m in (missing or []))

    def _raw(self, offset: int, length: int) -> bytes:
        out = bytearray()
        i = max(0, bisect.bisect_right(self.starts, offset) - 1)
        while length > 0 and i < len(self.extents):
            ext_off, ext_len = self.extents[i]
            rel = offset - self.starts[i]
            n = min(length, ext_len - rel)
            if n <= 0:
                break
            data = self.src.read_at(ext_off + rel, n)
            out += data
            if len(data) < n:
                break
            offset += n
            length -= n
            i += 1
        return bytes(out)

    def read(self, offset: int, length: int) -> bytes:
        if offset >= self.size or length <= 0:
            return b""
        length = min(length, self.size - offset)
        data = self._raw(offset, length)
        if self.missing:
            buf = bytearray(data)
            for m_off, m_len in self.missing:
                lo, hi = max(m_off, offset), min(m_off + m_len, offset + len(buf))
                if hi > lo:
                    buf[lo - offset:hi - offset] = b"\0" * (hi - lo)
            data = bytes(buf)
        return data

    def copy_to(self, out, chunk: int = 4 << 20, hasher=None) -> int:
        pos = 0
        while pos < self.size:
            data = self.read(pos, min(chunk, self.size - pos))
            if not data:
                break
            out.write(data)
            if hasher:
                hasher.update(data)
            pos += len(data)
        return pos


class FileReader:
    def __init__(self, path):
        self.path = Path(path)
        self._f = open(self.path, "rb")
        self.size = os.fstat(self._f.fileno()).st_size

    def read(self, offset: int, length: int) -> bytes:
        self._f.seek(offset)
        return self._f.read(length)

    def close(self) -> None:
        self._f.close()


def container_reader(case_dir: Path, src, rec: dict):
    """(read, size, close) for the bytes as found on the medium (encrypted or not)."""
    if rec.get("recovered_path") and (case_dir / rec["recovered_path"]).exists():
        fr = FileReader(case_dir / rec["recovered_path"])
        return fr.read, fr.size, fr.close
    er = ExtentReader(src, rec.get("extents") or [], rec.get("missing"))
    return er.read, er.size, (lambda: None)


def plaintext_reader(case_dir: Path, src, rec: dict):
    """(read, size, close, label) for viewable content, or None if it is still encrypted."""
    if rec.get("decrypted_path") and (case_dir / rec["decrypted_path"]).exists():
        fr = FileReader(case_dir / rec["decrypted_path"])
        return fr.read, fr.size, fr.close, "decrypted"
    if rec.get("encrypted"):
        return None
    read, size, close = container_reader(case_dir, src, rec)
    return read, size, close, "plain"


def plaintext_path(case_dir: Path, rec: dict) -> Optional[Path]:
    """A real file holding the viewable content, if one exists on disk."""
    for key in ("decrypted_path",) + (() if rec.get("encrypted") else ("recovered_path",)):
        if rec.get(key) and (case_dir / rec[key]).exists():
            return case_dir / rec[key]
    return None
