"""Read-only byte sources: image files, raw block devices and sub-ranges of either."""
from __future__ import annotations

import os
import re
import stat
import sys
import threading
from typing import Optional

IS_WINDOWS = sys.platform == "win32"

_WIN_DRIVE = re.compile(r"^([A-Za-z]):\\?$")
_WIN_DEVICE = re.compile(r"^\\\\[.?]\\")


def normalise_source_path(path: str) -> str:
    """'E:' -> '\\\\.\\E:' on Windows; everything else unchanged."""
    path = str(path)
    if IS_WINDOWS:
        m = _WIN_DRIVE.match(path)
        if m:
            return "\\\\.\\" + m.group(1).upper() + ":"
    return path


def is_device_path(path: str) -> bool:
    path = str(path)
    if IS_WINDOWS:
        return bool(_WIN_DEVICE.match(path))
    try:
        return stat.S_ISBLK(os.stat(path).st_mode)
    except OSError:
        return False


def _windows_device_geometry(fd: int) -> tuple[Optional[int], int]:
    import ctypes
    import msvcrt
    from ctypes import wintypes

    k32 = ctypes.windll.kernel32
    k32.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
                                    wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
                                    wintypes.LPVOID]
    k32.DeviceIoControl.restype = wintypes.BOOL
    handle = wintypes.HANDLE(msvcrt.get_osfhandle(fd))
    returned = wintypes.DWORD(0)

    # Lets a volume handle read up to the end of the partition; does not write anything.
    FSCTL_ALLOW_EXTENDED_DASD_IO = 0x00090083
    k32.DeviceIoControl(handle, FSCTL_ALLOW_EXTENDED_DASD_IO, None, 0, None, 0, ctypes.byref(returned), None)

    size: Optional[int] = None
    length = ctypes.c_longlong(0)
    IOCTL_DISK_GET_LENGTH_INFO = 0x0007405C
    if k32.DeviceIoControl(handle, IOCTL_DISK_GET_LENGTH_INFO, None, 0, ctypes.byref(length), 8,
                           ctypes.byref(returned), None):
        size = length.value

    class DISK_GEOMETRY(ctypes.Structure):
        _fields_ = [("Cylinders", ctypes.c_longlong), ("MediaType", wintypes.DWORD),
                    ("TracksPerCylinder", wintypes.DWORD), ("SectorsPerTrack", wintypes.DWORD),
                    ("BytesPerSector", wintypes.DWORD)]

    geo = DISK_GEOMETRY()
    sector = 512
    IOCTL_DISK_GET_DRIVE_GEOMETRY = 0x00070000
    if k32.DeviceIoControl(handle, IOCTL_DISK_GET_DRIVE_GEOMETRY, None, 0, ctypes.byref(geo),
                           ctypes.sizeof(geo), ctypes.byref(returned), None):
        sector = geo.BytesPerSector or 512
        if size is None:
            size = geo.Cylinders * geo.TracksPerCylinder * geo.SectorsPerTrack * sector
    return size, sector


class ByteSource:
    """Random-access read-only view of an image file or raw device.

    The handle is opened O_RDONLY and the class has no write path at all.
    """

    def __init__(self, path: str, *, size: Optional[int] = None, sector_size: Optional[int] = None):
        self.path = normalise_source_path(path)
        self.is_device = is_device_path(self.path)
        self._lock = threading.Lock()
        self._fd = os.open(self.path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        self.sector_size = sector_size or 512
        detected: Optional[int] = None
        try:
            if self.is_device and IS_WINDOWS:
                detected, sec = _windows_device_geometry(self._fd)
                self.sector_size = sector_size or sec
            else:
                detected = os.lseek(self._fd, 0, os.SEEK_END)
                if self.is_device and not sector_size:
                    self.sector_size = self._posix_sector_size()
        except OSError:
            detected = None
        self.size = size if size is not None else detected
        if self.size is None:
            self.close()
            raise OSError(f"cannot determine size of {self.path}; pass size explicitly")
        self._aligned = self.is_device

    def _posix_sector_size(self) -> int:
        try:
            import fcntl
            import struct
            BLKSSZGET = 0x1268
            return struct.unpack("I", fcntl.ioctl(self._fd, BLKSSZGET, b"\0" * 4))[0]
        except Exception:
            return 512

    def _raw_read(self, offset: int, length: int) -> bytes:
        if hasattr(os, "pread"):
            out = bytearray()
            while len(out) < length:
                b = os.pread(self._fd, length - len(out), offset + len(out))
                if not b:
                    break
                out += b
            return bytes(out)
        with self._lock:
            os.lseek(self._fd, offset, os.SEEK_SET)
            out = bytearray()
            while len(out) < length:
                b = os.read(self._fd, length - len(out))
                if not b:
                    break
                out += b
            return bytes(out)

    def read_at(self, offset: int, length: int) -> bytes:
        if offset < 0:
            raise ValueError("negative offset")
        if offset >= self.size or length <= 0:
            return b""
        length = min(length, self.size - offset)
        if not self._aligned:
            return self._raw_read(offset, length)
        s = self.sector_size
        start = offset - offset % s
        end = -(-(offset + length) // s) * s
        data = self._raw_read(start, end - start)
        return data[offset - start: offset - start + length]

    def close(self) -> None:
        if getattr(self, "_fd", None) is not None:
            try:
                os.close(self._fd)
            finally:
                self._fd = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def describe(self) -> dict:
        return {"path": self.path, "size": self.size, "sector_size": self.sector_size,
                "is_device": self.is_device}


class SubSource:
    """A window (partition, region) into another source."""

    def __init__(self, parent, offset: int, size: int):
        self.parent = parent
        self.offset = offset
        self.size = max(0, min(size, parent.size - offset))
        self.sector_size = parent.sector_size
        self.path = f"{parent.path}@{offset}+{self.size}"
        self.is_device = getattr(parent, "is_device", False)

    def read_at(self, offset: int, length: int) -> bytes:
        if offset >= self.size or length <= 0:
            return b""
        length = min(length, self.size - offset)
        return self.parent.read_at(self.offset + offset, length)

    def close(self) -> None:
        pass


class MemorySource:
    """In-memory source, used by tests and for small buffers."""

    def __init__(self, data: bytes, sector_size: int = 512, path: str = "<memory>"):
        self._data = data
        self.size = len(data)
        self.sector_size = sector_size
        self.path = path
        self.is_device = False

    def read_at(self, offset: int, length: int) -> bytes:
        return bytes(self._data[offset: offset + length])

    def close(self) -> None:
        pass


def open_source(path: str, **kw) -> ByteSource:
    return ByteSource(path, **kw)
