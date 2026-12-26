"""Tesla dashcam naming conventions (folder layout, clip names, cameras)."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Optional

CAMERAS = ("front", "back", "left_repeater", "right_repeater", "left_pillar", "right_pillar")
FOLDER_KINDS = ("RecentClips", "SavedClips", "SentryClips")
ENCRYPTED_DIR = "EncryptedClips"
ROOT_DIR = "TeslaCam"
TS_FORMAT = "%Y-%m-%d_%H-%M-%S"

CLIP_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})-([A-Za-z0-9_]+)\.mp4$", re.IGNORECASE)
EVENT_DIR_RE = re.compile(r"^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}$")
VIN_RE = re.compile(r"^[A-HJ-NPR-Z0-9]{17}$")
EVENT_JSON_NAMES = ("event.json", "events.json")


def parse_ts(text: str) -> Optional[datetime]:
    try:
        return datetime.strptime(text, TS_FORMAT)
    except (ValueError, TypeError):
        return None


def parse_clip_name(name: str) -> tuple[Optional[datetime], Optional[str]]:
    """Return (clip start in vehicle local time, camera). Unknown camera suffixes are not guessed."""
    m = CLIP_RE.match(name or "")
    if not m:
        return None, None
    cam = m.group(2).lower()
    return parse_ts(m.group(1)), (cam if cam in CAMERAS else None)


def classify_path(path: str) -> dict:
    """Derive folder kind / event folder / encrypted-tree flag from a TeslaCam path."""
    parts = [p for p in re.split(r"[\\/]+", path or "") if p]
    info = {"in_teslacam": False, "encrypted_tree": False, "folder_kind": None, "event_folder": None}
    lowered = [p.lower() for p in parts]
    if ROOT_DIR.lower() in lowered:
        info["in_teslacam"] = True
    if ENCRYPTED_DIR.lower() in lowered:
        info["encrypted_tree"] = True
    for kind in FOLDER_KINDS:
        if kind.lower() in lowered:
            info["folder_kind"] = kind
            idx = lowered.index(kind.lower())
            if idx + 1 < len(parts) - 0 and EVENT_DIR_RE.match(parts[idx + 1]):
                info["event_folder"] = parts[idx + 1]
            break
    return info


def clip_name(ts: datetime, camera: str) -> str:
    return f"{ts.strftime(TS_FORMAT)}-{camera}.mp4"
