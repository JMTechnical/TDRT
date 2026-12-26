"""The reference scenario: a synthetic Tesla USB image with known ground truth.

One exFAT volume (optionally behind an MBR) holding every situation the toolkit has to handle.
``truth["objects"]`` says, for each planted object, where its bytes are, what state the
filesystem is in and what a correct recovery must report. Vehicle local time is UTC-8; directory
entry times are stored as UTC with the offset-valid flag set.
"""
from __future__ import annotations

import hashlib
import itertools
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from .exfat_builder import ExFatImage
from .media import FAKE_VIN, make_clip, make_container, make_event_json, make_png

UTC_OFFSET_MIN = -480
DAY = (2026, 11, 3)
TS = "%Y-%m-%d_%H-%M-%S"
RECENT, SAVED, SENTRY = "/TeslaCam/RecentClips", "/TeslaCam/SavedClips", "/TeslaCam/SentryClips"
ENC = "/TeslaCam/EncryptedClips"
FILLER_SLACK = 100   # fillers stop short of their last cluster's end: the old data there survives as file slack


def local(h: int, m: int, s: int = 0) -> datetime:
    return datetime(*DAY, h, m, s)


def to_utc(local_dt: datetime) -> datetime:
    """Naive UTC for a vehicle-local time."""
    return local_dt - timedelta(minutes=UTC_OFFSET_MIN)


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _zeroed(data: bytes, missing: list) -> bytes:
    buf = bytearray(data)
    for off, n in missing:
        buf[off:off + n] = b"\0" * len(buf[off:off + n])
    return bytes(buf)


class _Scenario:
    def __init__(self, seed: int, size: int, partition_offset: int, real: Optional[dict]):
        self.img = ExFatImage(size=size, partition_offset=partition_offset)
        self.cs = self.img.cs
        self.seq = itertools.count(seed * 1000 + 1)
        self.rng = random.Random(seed)
        self.real = real
        self.objects: list[dict] = []
        self.keys: dict[str, str] = {}
        self.withheld: list[str] = []
        self.fillers = 0

    # --- helpers -----------------------------------------------------------------------------
    def clip(self, start: datetime, **kw):
        return make_clip(next(self.seq), to_utc(start).replace(tzinfo=timezone.utc), real=self.real,
                         lat=37.4 + 0.01 * (start.minute % 10), **kw)

    def times(self, start: datetime) -> dict:
        """Directory times as observed on a genuine drive: the entry is created when the one-minute
        clip is closed (name time + ~62 s, with a sub-second part); 'modified' has 2 s granularity
        and no sub-second part, so it reads slightly *earlier* than 'created'."""
        u = to_utc(start)
        return {"created": u + timedelta(seconds=61, milliseconds=700), "modified": u + timedelta(seconds=60)}

    def filler(self, runs: list) -> str:
        """A newer, unrelated active file occupying specific clusters."""
        self.fillers += 1
        path = f"/filler_{self.fillers:02d}.bin"
        n = sum(c for _, c in runs)
        self.img.add_file(path, self.rng.randbytes(n * self.cs - FILLER_SLACK), created=to_utc(local(11, 0)),
                          runs=runs)
        return path

    def runs_bytes(self, runs: list, size: int) -> list:
        out, left = [], size
        for first, n in runs:
            ln = min(n * self.cs, left)
            if ln > 0:
                out.append([self.img.image_offset(first), ln])
            left -= ln
        return out

    def record(self, oid: str, scenario: str, data: bytes, runs: list, *, path: Optional[str], state: str,
               origin: str, outcome: str, status: str, kind: str = "clip", start: Optional[datetime] = None,
               camera: Optional[str] = None, missing: Optional[list] = None, clip=None, container=None,
               **extra) -> dict:
        parts = [p for p in (path or "").split("/") if p]
        folder_kind = next((p for p in parts if p in ("RecentClips", "SavedClips", "SentryClips")), None)
        event = next((p for p in parts[:-1] if len(p) == 19 and p[4] == "-" and p[10] == "_"), None)
        obj = {
            "id": oid, "scenario": scenario, "kind": kind, "path": path, "name": parts[-1] if parts else None,
            "state": state, "folder_kind": folder_kind, "event_folder": event, "camera": camera,
            "start_local": start.isoformat() if start else None, "size": len(data),
            "image_offset": self.img.image_offset(runs[0][0]), "extents": self.runs_bytes(runs, len(data)),
            "encrypted": container is not None, "on_disk_sha256": _sha(data),
            "content_sha256": container.plaintext_sha256 if container else _sha(data),
            "expect": {"origin": origin, "outcome": outcome, "status": status, "missing": missing or []},
        }
        if missing:
            obj["expect"]["recovered_sha256"] = _sha(_zeroed(data, missing))
        if clip is not None:
            obj.update(frames=clip.frames, telemetry_frames=len(clip.telemetry), duration_s=clip.duration_s,
                       mp4_creation_utc=clip.creation.isoformat(), telemetry=clip.telemetry)
        if container is not None:
            obj.update(file_id=container.file_id, key_block=container.cloud, container_timestamp=container.timestamp)
            self.keys[container.file_id] = container.key.hex()
        obj.update(extra)
        self.objects.append(obj)
        return obj

    def put_clip(self, oid: str, scenario: str, folder: str, start: datetime, camera: str, *, state: str = "active",
                 origin: str = "active", outcome: str = "exact", status: str = "confirmed", runs=None,
                 encrypted: bool = False, clip=None, times: Optional[dict] = None, name_start=None, **extra):
        clip = clip or self.clip(start)
        container = make_container(clip.data, next(self.seq), timestamp=to_utc(start) + timedelta(seconds=60)) \
            if encrypted else None
        data = container.data if container else clip.data
        path = f"{folder}/{(name_start or start).strftime(TS)}-{camera}.mp4"
        node = self.img.add_file(path, data, runs=runs, **(times or self.times(start)))
        obj = self.record(oid, scenario, data, node.runs, path=path, state=state, origin=origin, outcome=outcome,
                          status=status, start=name_start or start, camera=camera, clip=clip, container=container,
                          **extra)
        return node, clip, obj

    # --- the scenario --------------------------------------------------------------------------
    def build(self) -> None:
        img, cs = self.img, self.cs
        for d in ("/TeslaCam", RECENT, SAVED, SENTRY, f"{ENC}/RecentClips", f"{ENC}/SavedClips", f"{ENC}/SentryClips"):
            img.mkdir(d, created=to_utc(local(8, 0)))

        # active recordings, one minute, four cameras
        first_front = None
        for cam in ("front", "back", "left_repeater", "right_repeater"):
            _, c, _ = self.put_clip(f"active_{cam}", "active", RECENT, local(10, 0), cam)
            first_front = first_front or c

        # active but fragmented into three runs (FAT chain)
        c = self.clip(local(10, 1))
        n = img.clusters_for(len(c.data))
        a, gap1, b, gap2 = img.reserve(n // 3), img.reserve(3), img.reserve(n // 3), img.reserve(2)
        rest = n - 2 * (n // 3)
        runs = [(a, n // 3), (b, n // 3), (img.reserve(rest), rest)]
        self.filler([(gap1, 3)])
        self.filler([(gap2, 2)])
        self.put_clip("active_fragmented", "active_fragmented", RECENT, local(10, 1), "front", runs=runs, clip=c,
                      fragments=3)

        # deleted, contiguous, data untouched
        self.put_clip("deleted_contiguous", "deleted", RECENT, local(10, 1), "back", state="deleted", origin="deleted")
        img.delete(self.objects[-1]["path"])

        # deleted, fragmented, FAT chain still present
        c = self.clip(local(10, 1))
        n = img.clusters_for(len(c.data))
        a, gap = img.reserve(n // 2), img.reserve(4)
        runs = [(a, n // 2), (img.reserve(n - n // 2), n - n // 2)]
        self.filler([(gap, 4)])
        self.put_clip("deleted_fragmented", "deleted_fragmented", RECENT, local(10, 1), "left_repeater",
                      state="deleted", origin="deleted", runs=runs, clip=c, fragments=2)
        img.delete(self.objects[-1]["path"])

        # deleted, middle later reused by a newer file
        node, c, obj = self.put_clip("deleted_overwritten_middle", "partially_overwritten", RECENT, local(10, 1),
                                     "right_repeater", state="deleted", origin="deleted", outcome="partial",
                                     status="partial")
        img.delete(obj["path"])
        k, m = len(node.clusters) // 3, max(2, len(node.clusters) // 6)
        obj["overwritten_by"] = self.filler([(node.runs[0][0] + k, m)])
        self._set_missing(obj, c.data, [[k * cs, m * cs]])      # a deleted entry loses reused clusters whole
        resume = next(kf for kf in c.keyframes if c.sample_offsets[kf][0] >= (k + m) * cs)
        obj["frames_before_damage"] = sum(1 for off, size in c.sample_offsets if off + size <= k * cs)
        obj["frames_after_damage"] = c.frames - resume

        # deleted, start later reused by a newer file
        node, c, obj = self.put_clip("deleted_overwritten_head", "partially_overwritten", RECENT, local(10, 2),
                                     "front", state="deleted", origin="deleted", outcome="partial", status="partial")
        img.delete(obj["path"])
        obj["overwritten_by"] = self.filler([(node.runs[0][0], 3)])
        self._set_missing(obj, c.data, [[0, 3 * cs]])
        obj["frames_after_damage"] = c.frames - next(kf for kf in c.keyframes if c.sample_offsets[kf][0] >= 3 * cs)

        # active but truncated (recording interrupted before the index was written)
        c = self.clip(local(10, 2))
        cut = c.sample_offsets[int(c.frames * 0.6)][0] + 100
        path = f"{RECENT}/{local(10, 2).strftime(TS)}-back.mp4"
        node = img.add_file(path, c.data[:cut], **self.times(local(10, 2)))
        self.record("active_truncated", "truncated_mp4", c.data[:cut], node.runs, path=path, state="active",
                    origin="active", outcome="exact", status="partial", start=local(10, 2), camera="back",
                    frames_complete=int(c.frames * 0.6), validation="truncated")

        # active, with timestamps that disagree with the file name
        start = local(10, 3)
        c = make_clip(next(self.seq), (to_utc(start) + timedelta(minutes=10)).replace(tzinfo=timezone.utc),
                      real=self.real)
        self.put_clip("conflicting_timestamps", "conflicting_timestamps", RECENT, start, "front", clip=c,
                      times={"created": to_utc(start) - timedelta(hours=3), "modified": to_utc(start) + timedelta(seconds=60)})

        # active, directory entry set checksum damaged
        _, _, obj = self.put_clip("bad_entry_checksum", "damaged_entry", RECENT, local(10, 7), "front")
        img.corrupt_checksum(obj["path"])

        # saved event folder: clips, event.json, thumb.png, and a byte-identical copy of an earlier clip
        event = local(10, 5, 30)
        folder = f"{SAVED}/{event.strftime(TS)}"
        img.mkdir(folder, created=to_utc(event) + timedelta(seconds=2))
        saved_front, _, _ = self.put_clip("saved_front", "active", folder, local(10, 4, 30), "front")
        self.put_clip("saved_back", "active", folder, local(10, 4, 30), "back")
        self.put_clip("saved_duplicate", "duplicate", folder, local(10, 0), "front", clip=first_front,
                      outcome="duplicate", duplicate_of="active_front",   # copied in at save time: created later
                      times={"created": to_utc(event) + timedelta(seconds=2, milliseconds=400),
                             "modified": to_utc(local(10, 0)) + timedelta(seconds=60)})
        self._sidecars(folder, event, "saved", state="active", origin="active")
        # the saved clip was moved out of RecentClips: its old entry survives, deleted, on the same clusters
        alias = f"{RECENT}/{local(10, 4, 30).strftime(TS)}-front.mp4"
        img.add_file(alias, None, runs=saved_front.runs, size=saved_front.size, **self.times(local(10, 4, 30)))
        img.delete(alias, free=False)
        self.aliases = [{"path": alias, "same_clusters_as": "saved_front"}]

        # deleted event folder: the directory and everything in it
        event = local(9, 30)
        folder = f"{SENTRY}/{event.strftime(TS)}"
        img.mkdir(folder, created=to_utc(event) + timedelta(seconds=2))
        for cam in ("front", "back"):
            self.put_clip(f"deleted_dir_{cam}", "deleted_directory", folder, local(9, 29), cam, state="deleted",
                          origin="deleted")
        self._sidecars(folder, event, "deleted_dir", state="deleted", origin="deleted")
        img.delete(folder)

        # orphaned: the folder's own entry is gone, only its (deleted) contents' entries survive
        event = local(9, 40)
        folder = f"{SENTRY}/{event.strftime(TS)}"
        img.mkdir(folder, created=to_utc(event) + timedelta(seconds=2))
        for cam in ("front", "back"):
            self.put_clip(f"orphan_{cam}", "orphaned_entries", folder, local(9, 39), cam, state="orphan",
                          origin="orphan_dirent")
        img.delete(folder, wipe_entry=True)

        # no directory entry at all: a complete plain clip in free space
        c = self.clip(local(9, 50))
        first = img.reserve(img.clusters_for(len(c.data)))
        img.write_raw(first, c.data)
        self.record("carved_plain", "no_entry", c.data, [(first, img.clusters_for(len(c.data)))], path=None,
                    state="no_entry", origin="carved", outcome="exact", status="confirmed", clip=c)

        # no directory entry, and the first clusters reused: only the tail with its index survives
        c = self.clip(local(9, 51))
        n = img.clusters_for(len(c.data))
        first = img.reserve(n)
        img.write_raw(first, c.data)
        obj = self.record("carved_moov_tail", "no_entry_head_overwritten", c.data, [(first, n)], path=None,
                          state="no_entry", origin="carved", outcome="partial", status="partial", clip=c,
                          method="moov_tail_carve")
        obj["overwritten_by"] = self.filler([(first, 2)])
        # identified by its own index, so the bytes the filler left untouched in its slack count as surviving
        self._set_missing(obj, c.data, [[0, 2 * cs - FILLER_SLACK]])
        first_ok = next(kf for kf in c.keyframes if c.sample_offsets[kf][0] >= 2 * cs - FILLER_SLACK)
        obj["frames_after_damage"] = c.frames - first_ok

        # headless video: a run of frames with no container (with and without in-band parameter sets)
        for oid, inband in (("fragment_with_parameter_sets", True), ("fragment_headless", False)):
            c = self.clip(local(9, 52), ps_every_keyframe=inband)
            lo, hi = c.sample_offsets[3][0], c.sample_offsets[27][0]
            frag = c.data[lo:hi]
            n = img.clusters_for(len(frag))
            first = img.reserve(n + 1)
            img.write_raw(first, frag)
            self.record(oid, "video_fragment", frag, [(first, n)], path=None, state="no_entry", origin="carved",
                        outcome="exact", status="partial", kind="fragment", frames=24,
                        keyframes=sum(1 for kf in c.keyframes if 3 <= kf < 27), own_parameter_sets=inband)

        # encrypted recordings
        enc_recent = f"{ENC}/RecentClips"
        for cam in ("front", "back"):
            self.put_clip(f"encrypted_active_{cam}", "encrypted", enc_recent, local(10, 10), cam, encrypted=True)
        self.put_clip("encrypted_deleted", "encrypted_deleted", enc_recent, local(10, 11), "front", encrypted=True,
                      state="deleted", origin="deleted")
        img.delete(self.objects[-1]["path"])

        node, c, obj = self.put_clip("encrypted_deleted_overwritten", "encrypted_partially_overwritten", enc_recent,
                                     local(10, 11), "back", encrypted=True, state="deleted", origin="deleted",
                                     outcome="partial", status="partial")
        img.delete(obj["path"])
        k = len(node.clusters) * 2 // 3
        obj["overwritten_by"] = self.filler([(node.runs[0][0] + k, 4)])
        obj["expect"]["missing"] = [[k * cs, 4 * cs]]
        obj["expect"]["lost_pages"] = [k - 2, 4]          # payload starts two pages into the container
        plain = bytearray(c.data + b"\0" * (-len(c.data) % cs))
        plain[(k - 2) * cs:(k + 2) * cs] = b"\0" * (4 * cs)
        obj["expect"]["decrypted_sha256"] = _sha(bytes(plain[:len(c.data)]))

        c = self.clip(local(10, 12))
        cont = make_container(c.data, next(self.seq), timestamp=to_utc(local(10, 12)) + timedelta(seconds=60))
        n = img.clusters_for(len(cont.data))
        first = img.reserve(n)
        img.write_raw(first, cont.data)
        self.record("encrypted_carved", "encrypted_no_entry", cont.data, [(first, n)], path=None, state="no_entry",
                    origin="carved", outcome="exact", status="confirmed", clip=c, container=cont)

        _, _, obj = self.put_clip("encrypted_key_withheld", "encrypted_no_key", enc_recent, local(10, 13), "front",
                                  encrypted=True, outcome="no_key", status="confirmed")
        self.withheld.append(obj["file_id"])

        # public descriptions disagree on where encrypted clips live: some say under EncryptedClips/, some
        # say the folder layout is unchanged. Containers must be recognised by content in either place.
        event = local(10, 20)
        folder = f"{SENTRY}/{event.strftime(TS)}"
        img.mkdir(folder, created=to_utc(event) + timedelta(seconds=2))
        self.put_clip("encrypted_in_plain_tree", "encrypted", folder, local(10, 19), "front", encrypted=True)

        # encrypted event folder: clip decryptable through the key service, sidecars in-vehicle only
        event = local(10, 15)
        folder = f"{ENC}/SavedClips/{event.strftime(TS)}"
        img.mkdir(folder, created=to_utc(event) + timedelta(seconds=2))
        self.put_clip("encrypted_saved_front", "encrypted", folder, local(10, 14), "front", encrypted=True)
        for name, kind, plain in (("event.json", "event", make_event_json(event)),
                                  ("thumb.png", "thumb", make_png(next(self.seq)))):
            cont = make_container(plain, next(self.seq), cloud=False)
            node = img.add_file(f"{folder}/{name}", cont.data, created=to_utc(event) + timedelta(seconds=3))
            self.record(f"encrypted_vehicle_only_{kind}", "encrypted_vehicle_only", cont.data, node.runs,
                        path=f"{folder}/{name}", state="active", origin="active", outcome="vehicle_only",
                        status="confirmed", kind=kind, container=cont)

    def _set_missing(self, obj: dict, data: bytes, missing: list) -> None:
        obj["expect"]["missing"] = missing
        obj["expect"]["recovered_sha256"] = _sha(_zeroed(data, missing))

    def _sidecars(self, folder: str, event: datetime, prefix: str, *, state: str, origin: str) -> None:
        t = to_utc(event) + timedelta(seconds=3)
        for name, kind, data in (("event.json", "event", make_event_json(event)),
                                 ("thumb.png", "thumb", make_png(next(self.seq)))):
            node = self.img.add_file(f"{folder}/{name}", data, created=t)
            self.record(f"{prefix}_{kind}", "sidecar", data, node.runs, path=f"{folder}/{name}", state=state,
                        origin=origin, outcome="exact", status="confirmed", kind=kind)


def build_scenario(seed: int = 1, *, size: int = 16 << 20, partition_offset: int = 1 << 20,
                   damage: Optional[str] = None, real: Optional[dict] = None, noise: bool = False) -> tuple[bytes, dict]:
    """Returns (image bytes, ground truth). ``real`` makes every clip decodable (needs FFmpeg);
    ``noise`` fills unused space with random bytes, as on a medium that has been written all over."""
    s = _Scenario(seed, size, partition_offset, real)
    s.build()
    image = s.img.build(damage, noise_seed=seed if noise else None)
    truth = {
        "description": "synthetic TDRT reference scenario; no genuine footage, vehicle or key material",
        "seed": seed, "image_size": len(image), "image_sha256": _sha(image),
        "partition_offset": partition_offset, "cluster_size": s.cs, "damage": damage, "noise": noise,
        "utc_offset_minutes": UTC_OFFSET_MIN, "vin": FAKE_VIN, "decodable_video": bool(real),
        "objects": s.objects, "aliases": s.aliases, "fillers": s.fillers,
        "keys": s.keys, "keys_withheld": s.withheld,
    }
    return image, truth


def write_scenario(directory, name: str = "tesla_usb", **kw) -> dict:
    """Write <name>.img, <name>.truth.json and <name>.keys.json (keys the 'owner' may obtain)."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    image, truth = build_scenario(**kw)
    paths = {"image": directory / f"{name}.img", "truth": directory / f"{name}.truth.json",
             "keys": directory / f"{name}.keys.json"}
    paths["image"].write_bytes(image)
    paths["truth"].write_text(json.dumps(truth, indent=1), encoding="utf-8")
    available = {fid: key for fid, key in truth["keys"].items() if fid not in truth["keys_withheld"]}
    paths["keys"].write_text(json.dumps({"keys": available}), encoding="utf-8")
    return {"paths": paths, "truth": truth}
