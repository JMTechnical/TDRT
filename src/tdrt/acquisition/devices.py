"""Enumerate attached storage devices without touching their contents."""
from __future__ import annotations

import json
import plistlib
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from typing import Optional


@dataclass
class PartitionInfo:
    index: int
    offset: Optional[int]
    size: Optional[int]
    filesystem: Optional[str] = None
    label: Optional[str] = None
    mount: Optional[str] = None
    source_path: Optional[str] = None


@dataclass
class DeviceInfo:
    source_path: str
    name: str
    size: Optional[int]
    bus: Optional[str]
    removable: bool
    sector_size: Optional[int]
    partition_style: Optional[str] = None
    read_only: Optional[bool] = None
    partitions: list[PartitionInfo] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


_PS_SCRIPT = r"""
$ErrorActionPreference='SilentlyContinue'
$disks = Get-Disk | Select-Object Number,FriendlyName,BusType,Size,PartitionStyle,LogicalSectorSize,IsReadOnly
$parts = Get-Partition | Select-Object DiskNumber,PartitionNumber,DriveLetter,Offset,Size,Type
$vols  = Get-Volume | Select-Object DriveLetter,FileSystem,FileSystemLabel,DriveType
@{disks=@($disks);parts=@($parts);vols=@($vols)} | ConvertTo-Json -Depth 4 -Compress
"""


def _windows() -> list[DeviceInfo]:
    out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS_SCRIPT],
                         capture_output=True, text=True, timeout=60).stdout
    data = json.loads(out or "{}")
    vols = {}
    for v in data.get("vols") or []:
        letter = v.get("DriveLetter")
        if letter:
            vols[str(letter)] = v
    devices = []
    for d in data.get("disks") or []:
        bus = str(d.get("BusType"))
        dev = DeviceInfo(source_path=f"\\\\.\\PhysicalDrive{d['Number']}", name=(d.get("FriendlyName") or "").strip(),
                         size=d.get("Size"), bus=bus, removable=bus in ("USB", "SD", "MMC", "7", "12", "13"),
                         sector_size=d.get("LogicalSectorSize"), partition_style=str(d.get("PartitionStyle")),
                         read_only=d.get("IsReadOnly"))
        for p in data.get("parts") or []:
            if p.get("DiskNumber") != d["Number"]:
                continue
            letter = p.get("DriveLetter")
            letter = str(letter) if letter and str(letter).strip("\x00 ") else None
            vol = vols.get(letter or "", {})
            dev.partitions.append(PartitionInfo(
                index=p.get("PartitionNumber"), offset=p.get("Offset"), size=p.get("Size"),
                filesystem=vol.get("FileSystem") or None, label=vol.get("FileSystemLabel") or None,
                mount=f"{letter}:\\" if letter else None,
                source_path=f"\\\\.\\{letter}:" if letter else None))
        devices.append(dev)
    return devices


def _linux() -> list[DeviceInfo]:
    cols = "NAME,PATH,SIZE,TYPE,RM,TRAN,FSTYPE,LABEL,MODEL,LOG-SEC,RO,MOUNTPOINT,START,HOTPLUG"
    out = subprocess.run(["lsblk", "-J", "-b", "-o", cols], capture_output=True, text=True, timeout=60).stdout
    devices = []
    for d in json.loads(out or "{}").get("blockdevices", []):
        if d.get("type") != "disk":
            continue
        sec = int(d.get("log-sec") or 512)
        dev = DeviceInfo(source_path=d.get("path") or f"/dev/{d['name']}", name=(d.get("model") or d["name"]).strip(),
                         size=int(d["size"]) if d.get("size") is not None else None, bus=d.get("tran"),
                         removable=bool(d.get("rm") in (True, "1", 1) or d.get("hotplug") in (True, "1", 1)
                                        or d.get("tran") == "usb"),
                         sector_size=sec, read_only=d.get("ro") in (True, "1", 1))
        for i, p in enumerate(d.get("children") or [], 1):
            start = p.get("start")
            dev.partitions.append(PartitionInfo(
                index=i, offset=int(start) * sec if start is not None else None,
                size=int(p["size"]) if p.get("size") is not None else None, filesystem=p.get("fstype"),
                label=p.get("label"), mount=p.get("mountpoint"), source_path=p.get("path")))
        devices.append(dev)
    return devices


def _macos() -> list[DeviceInfo]:
    out = subprocess.run(["diskutil", "list", "-plist"], capture_output=True, timeout=60).stdout
    devices = []
    for d in plistlib.loads(out).get("AllDisksAndPartitions", []):
        ident = d.get("DeviceIdentifier")
        info = plistlib.loads(subprocess.run(["diskutil", "info", "-plist", ident],
                                             capture_output=True, timeout=60).stdout)
        dev = DeviceInfo(source_path=f"/dev/r{ident}", name=info.get("MediaName") or ident, size=d.get("Size"),
                         bus=info.get("BusProtocol"), removable=bool(info.get("RemovableMedia") or
                                                                     info.get("Ejectable") or not info.get("Internal", True)),
                         sector_size=info.get("DeviceBlockSize"), partition_style=d.get("Content"),
                         read_only=not info.get("WritableMedia", True))
        for i, p in enumerate(d.get("Partitions") or [], 1):
            dev.partitions.append(PartitionInfo(index=i, offset=None, size=p.get("Size"), filesystem=p.get("Content"),
                                                label=p.get("VolumeName"), mount=p.get("MountPoint"),
                                                source_path=f"/dev/r{p.get('DeviceIdentifier')}"))
        devices.append(dev)
    return devices


def list_devices(removable_only: bool = False) -> list[DeviceInfo]:
    if sys.platform == "win32":
        devs = _windows()
    elif sys.platform == "darwin":
        devs = _macos()
    else:
        devs = _linux()
    return [d for d in devs if d.removable] if removable_only else devs
