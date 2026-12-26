"""Synthetic media for forensic fixtures.

Everything here is generated from a seed: no genuine footage, VINs, GPS histories or keys.
The writers are deliberately independent of tdrt's own parsers (they share no code), so a test
that round-trips through both checks two separate implementations of the same published layout.

Layouts reproduced:
  * MP4 as Tesla writes it: ftyp(mp42) + empty free + mdat + moov last, one H.264 video track
  * SEI user-data telemetry per teslamotors/dashcam (dashcam.proto, sei_extractor.py)
  * the encrypted container documented by XGxF3/tesla-dashcam-decrypt and umstandsheini/te_camhub

By default the video payload is random bytes behind valid NAL headers: structurally correct, not
decodable. Pass real access units (see ``encode_real_frames``) when a decoder has to accept it.
"""
from __future__ import annotations

import hashlib
import json
import random
import struct
import subprocess
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MP4_EPOCH = datetime(1904, 1, 1, tzinfo=timezone.utc)
FAKE_VIN = "5YJSYNTHET1C00001"  # syntactically valid, not a real vehicle
PAGE = 4096
MAGIC_XOR = 0x3C81B7F5

GEAR_NAMES = {0: "PARK", 1: "DRIVE", 2: "REVERSE", 3: "NEUTRAL"}
AUTOPILOT_NAMES = {0: "NONE", 1: "SELF_DRIVING", 2: "AUTOSTEER", 3: "TACC"}

# dashcam.proto: name -> (field number, wire kind)
PROTO_FIELDS = {
    "version": (1, "varint"), "gear_state": (2, "varint"), "frame_seq_no": (3, "varint"),
    "vehicle_speed_mps": (4, "float"), "accelerator_pedal_position": (5, "float"),
    "steering_wheel_angle": (6, "float"), "blinker_on_left": (7, "varint"), "blinker_on_right": (8, "varint"),
    "brake_applied": (9, "varint"), "autopilot_state": (10, "varint"), "latitude_deg": (11, "double"),
    "longitude_deg": (12, "double"), "heading_deg": (13, "double"), "linear_acceleration_mps2_x": (14, "double"),
    "linear_acceleration_mps2_y": (15, "double"), "linear_acceleration_mps2_z": (16, "double"),
}


# --- H.264 building blocks ---------------------------------------------------------------------
class _BitWriter:
    def __init__(self):
        self.bits: list[int] = []

    def u(self, n: int, v: int) -> None:
        self.bits += [(v >> (n - 1 - i)) & 1 for i in range(n)]

    def ue(self, v: int) -> None:
        v += 1
        n = v.bit_length()
        self.u(n - 1, 0)
        self.u(n, v)

    def rbsp(self) -> bytes:
        bits = self.bits + [1]
        bits += [0] * (-len(bits) % 8)
        return bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8))


def add_emulation_prevention(data: bytes) -> bytes:
    out = bytearray()
    zeros = 0
    for b in data:
        if zeros >= 2 and b <= 3:
            out.append(3)
            zeros = 0
        out.append(b)
        zeros = zeros + 1 if b == 0 else 0
    return bytes(out)


def make_sps(width: int, height: int) -> bytes:
    """Constrained-baseline SPS NAL for a picture whose sides are multiples of 16."""
    assert width % 16 == 0 and height % 16 == 0
    w = _BitWriter()
    w.u(8, 66)
    w.u(8, 0xC0)
    w.u(8, 31)
    w.ue(0)                  # seq_parameter_set_id
    w.ue(0)                  # log2_max_frame_num_minus4
    w.ue(2)                  # pic_order_cnt_type
    w.ue(1)                  # max_num_ref_frames
    w.u(1, 0)                # gaps_in_frame_num_value_allowed_flag
    w.ue(width // 16 - 1)
    w.ue(height // 16 - 1)
    w.u(1, 1)                # frame_mbs_only_flag
    w.u(1, 1)                # direct_8x8_inference_flag
    w.u(1, 0)                # frame_cropping_flag
    w.u(1, 0)                # vui_parameters_present_flag
    return b"\x67" + add_emulation_prevention(w.rbsp())


FAKE_PPS = bytes.fromhex("68ce3c80")


def _varint(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        out.append(b | (0x80 if v else 0))
        if not v:
            return bytes(out)


def encode_telemetry(values: dict) -> bytes:
    """proto3 encoding of SeiMetadata; default (zero) values are omitted, as a real encoder would."""
    out = bytearray()
    for name, (num, kind) in PROTO_FIELDS.items():
        v = values.get(name)
        if not v:
            continue
        if kind == "varint":
            out += _varint(num << 3) + _varint(int(v))
        elif kind == "float":
            out += _varint(num << 3 | 5) + struct.pack("<f", v)
        else:
            out += _varint(num << 3 | 1) + struct.pack("<d", v)
    return bytes(out)


def expected_telemetry(values: dict) -> dict:
    """What a correct decoder reports for ``values`` (enum names, float32 rounding, defaults absent)."""
    out = {}
    for name, (_, kind) in PROTO_FIELDS.items():
        v = values.get(name)
        if not v:
            continue
        if name == "gear_state":
            out[name] = GEAR_NAMES[v]
        elif name == "autopilot_state":
            out[name] = AUTOPILOT_NAMES[v]
        elif name.startswith("blinker") or name == "brake_applied":
            out[name] = True
        elif kind == "float":
            out[name] = struct.unpack("<f", struct.pack("<f", v))[0]
        else:
            out[name] = v
    return out


def telemetry_sei(values: dict) -> bytes:
    """SEI NAL (type 6, user_data_unregistered) in the framing Tesla's sei_extractor.py expects."""
    body = b"\x42\x42\x42\x69" + encode_telemetry(values)
    return b"\x06\x05" + bytes([min(len(body), 254)]) + add_emulation_prevention(body) + b"\x80"


def split_annexb(stream: bytes) -> list[bytes]:
    nals = []
    pos = stream.find(b"\x00\x00\x01")
    while pos != -1:
        nxt = stream.find(b"\x00\x00\x01", pos + 3)
        nal = stream[pos + 3:nxt if nxt != -1 else len(stream)].rstrip(b"\x00")
        if nal:
            nals.append(nal)
        pos = nxt
    return nals


def encode_real_frames(ffmpeg: str, workdir, *, frames: int = 30, gop: int = 10, width: int = 320,
                       height: int = 240, variant: int = 0) -> dict:
    """Encode a test pattern with FFmpeg/libx264. Returns {'sps','pps','slices': [(nal, is_idr), ...]}."""
    out = Path(workdir) / f"real_{width}x{height}_{frames}_{gop}_{variant}.h264"
    if not out.exists():
        subprocess.run(
            [ffmpeg, "-hide_banner", "-nostdin", "-v", "error", "-y", "-f", "lavfi", "-i",
             f"testsrc2=size={width}x{height}:rate=30,hue=h={variant * 47 % 360}", "-frames:v", str(frames),
             "-c:v", "libx264", "-profile:v", "baseline", "-pix_fmt", "yuv420p", "-g", str(gop), "-bf", "0",
             "-x264-params", f"keyint={gop}:min-keyint={gop}:scenecut=0:slices=1:repeat-headers=1",
             "-f", "h264", str(out)], check=True, capture_output=True, timeout=300)
    sps = pps = None
    slices = []
    for nal in split_annexb(out.read_bytes()):
        t = nal[0] & 0x1F
        if t == 7:
            sps = sps or nal
        elif t == 8:
            pps = pps or nal
        elif t in (1, 5):
            slices.append((nal, t == 5))
    assert sps and pps and len(slices) == frames, "unexpected libx264 output"
    return {"sps": sps, "pps": pps, "slices": slices, "width": width, "height": height}


# --- MP4 ---------------------------------------------------------------------------------------
def _box(typ: bytes, *payload: bytes) -> bytes:
    body = b"".join(payload)
    return struct.pack(">I4s", 8 + len(body), typ) + body


def _full(typ: bytes, version: int, flags: int, *payload: bytes) -> bytes:
    return _box(typ, struct.pack(">I", version << 24 | flags), *payload)


def build_mp4(samples: list[bytes], keyframes: list[int], sps: bytes, pps: bytes, width: int, height: int, *,
              creation: datetime, duration_s: float, timescale: int = 1000,
              deltas: Optional[list] = None) -> tuple[bytes, list[tuple[int, int]]]:
    """Returns (file bytes, [(offset, size) per sample]). ``deltas`` gives each frame its own duration."""
    n = len(samples)
    delta = round(duration_s * timescale / n)
    deltas = list(deltas) if deltas else [delta] * n
    dur = sum(deltas)
    ctime = int((creation - MP4_EPOCH).total_seconds())
    ftyp = _box(b"ftyp", b"mp42", struct.pack(">I", 0), b"mp42mp41isomiso2")
    free = _box(b"free")
    payload = b"".join(samples)
    mdat = struct.pack(">I4s", 8 + len(payload), b"mdat") + payload
    first = len(ftyp) + len(free) + 8
    matrix = struct.pack(">9I", 0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x40000000)
    mvhd = _full(b"mvhd", 0, 0, struct.pack(">IIII", ctime, ctime, timescale, dur), struct.pack(">IH", 0x10000, 0x100),
                 b"\0" * 10, matrix, b"\0" * 24, struct.pack(">I", 2))
    tkhd = _full(b"tkhd", 0, 3, struct.pack(">IIIII", ctime, ctime, 1, 0, dur), b"\0" * 8, struct.pack(">HHHH", 0, 0, 0, 0),
                 matrix, struct.pack(">II", width << 16, height << 16))
    mdhd = _full(b"mdhd", 0, 0, struct.pack(">IIIIHH", ctime, ctime, timescale, dur, 0x55C4, 0))
    hdlr = _full(b"hdlr", 0, 0, struct.pack(">I4s", 0, b"vide"), b"\0" * 12, b"VideoHandler\0")
    avcc = _box(b"avcC", bytes([1, sps[1], sps[2], sps[3], 0xFF, 0xE1]), struct.pack(">H", len(sps)), sps,
                b"\x01", struct.pack(">H", len(pps)), pps)
    avc1 = _box(b"avc1", b"\0" * 6, struct.pack(">H", 1), b"\0" * 16, struct.pack(">HH", width, height),
                struct.pack(">II", 0x480000, 0x480000), b"\0" * 4, struct.pack(">H", 1), b"\0" * 32,
                struct.pack(">Hh", 0x18, -1), avcc)
    stbl = _box(
        b"stbl",
        _full(b"stsd", 0, 0, struct.pack(">I", 1), avc1),
        _full(b"stts", 0, 0, struct.pack(f">I{2 * n}I", n, *[v for d in deltas for v in (1, d)])),
        _full(b"stss", 0, 0, struct.pack(f">I{len(keyframes)}I", len(keyframes), *[k + 1 for k in keyframes])),
        _full(b"stsc", 0, 0, struct.pack(">IIII", 1, 1, n, 1)),
        _full(b"stsz", 0, 0, struct.pack(f">II{n}I", 0, n, *map(len, samples))),
        _full(b"stco", 0, 0, struct.pack(">II", 1, first)))
    minf = _box(b"minf", _full(b"vmhd", 0, 1, b"\0" * 8),
                _box(b"dinf", _full(b"dref", 0, 0, struct.pack(">I", 1), _full(b"url ", 0, 1))), stbl)
    moov = _box(b"moov", mvhd, _box(b"trak", tkhd, _box(b"mdia", mdhd, hdlr, minf)))
    offsets, pos = [], first
    for s in samples:
        offsets.append((pos, len(s)))
        pos += len(s)
    return ftyp + free + mdat + moov, offsets


@dataclass
class Clip:
    data: bytes
    creation: datetime
    duration_s: float
    width: int
    height: int
    frames: int
    keyframes: list
    sample_offsets: list           # [(offset, size)] per frame
    telemetry: list = field(default_factory=list)   # expected decoder output per frame
    decodable: bool = False

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    @property
    def moov_offset(self) -> int:
        off, size = self.sample_offsets[-1]
        return off + size


def make_clip(seed: int, creation: datetime, *, frames: int = 30, gop: int = 10, width: int = 1280,
              height: int = 960, duration_s: float = 60.0, telemetry: bool = True,
              ps_every_keyframe: bool = False,
              key_size: int = 9000, p_size: int = 3600, lat: float = 37.4000, lon: float = -122.1000,
              heading: float = 45.0, speed: float = 13.5, real: Optional[dict] = None,
              frame_deltas: Optional[list] = None) -> Clip:
    """One synthetic dashcam clip. ``real`` (from encode_real_frames) makes the video decodable.

    As in genuine Tesla clips, SPS/PPS are carried in-band once, with the first keyframe of the
    file. ``ps_every_keyframe`` repeats them at each keyframe (other encoders do)."""
    rng = random.Random(seed)
    if real:
        sps, pps, width, height = real["sps"], real["pps"], real["width"], real["height"]
        frames = len(real["slices"])
    else:
        sps, pps = make_sps(width, height), FAKE_PPS
    samples, keys, expected = [], [], []
    timescale = 1000
    delta = round(duration_s * timescale / frames)
    for i in range(frames):
        if real:
            slice_nal, idr = real["slices"][i]
        else:
            idr = i % gop == 0
            size = (key_size if idr else p_size) + rng.randrange(-400, 400)
            # like a real NAL, never ending in a zero byte (the RBSP stop bit guarantees that)
            slice_nal = bytes([0x65 if idr else 0x41]) + rng.randbytes(size - 2) + b"\x80"
        nals = [sps, pps] if i == 0 or (idr and ps_every_keyframe) else []
        if telemetry:
            values = {
                "version": 1, "gear_state": 1, "frame_seq_no": seed * 100000 + i,
                "vehicle_speed_mps": speed + 0.25 * i, "accelerator_pedal_position": 12.5 + i,
                "steering_wheel_angle": -3.0 + 0.5 * i, "blinker_on_left": i % 7 == 3, "blinker_on_right": False,
                "brake_applied": i % 11 == 5, "autopilot_state": 2 if i >= frames // 2 else 0,
                "latitude_deg": lat + 0.00012 * i, "longitude_deg": lon + 0.00009 * i, "heading_deg": heading,
                "linear_acceleration_mps2_x": 0.1 * i, "linear_acceleration_mps2_y": -0.05,
                "linear_acceleration_mps2_z": 9.81,
            }
            nals.append(telemetry_sei(values))
            expected.append({"frame": i, "t": round(i * delta / timescale, 4), **expected_telemetry(values)})
        nals.append(slice_nal)
        if idr:
            keys.append(i)
        samples.append(b"".join(struct.pack(">I", len(n)) + n for n in nals))
    data, offsets = build_mp4(samples, keys, sps, pps, width, height, creation=creation, duration_s=duration_s,
                              timescale=timescale, deltas=frame_deltas)
    return Clip(data, creation, delta * frames / timescale, width, height, frames, keys, offsets, expected,
                decodable=bool(real))


# --- sidecars ----------------------------------------------------------------------------------
def make_png(seed: int, width: int = 96, height: int = 72) -> bytes:
    rng = random.Random(seed)
    raw = b"".join(b"\0" + rng.randbytes(width * 3) for _ in range(height))

    def chunk(typ: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + typ + body + struct.pack(">I", zlib.crc32(typ + body))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 1)) + chunk(b"IEND", b""))


def make_event_json(local_time: datetime, reason: str = "sentry_aware_object_detection") -> bytes:
    return json.dumps({"timestamp": local_time.strftime("%Y-%m-%dT%H:%M:%S"), "city": "Fixtureville",
                       "est_lat": "37.4000", "est_lon": "-122.1000", "reason": reason, "camera": "0"}).encode()


# --- encrypted container -----------------------------------------------------------------------
def page_iv(key: bytes, page: int) -> bytes:
    material = bytearray(32)
    material[:16] = hashlib.md5(key).digest()
    digits = str(page).encode("ascii")
    material[16:16 + len(digits)] = digits
    return hashlib.md5(bytes(material)).digest()


def encrypt_payload(key: bytes, plaintext: bytes) -> bytes:
    out = bytearray()
    for page, start in enumerate(range(0, len(plaintext), PAGE)):
        block = plaintext[start:start + PAGE]
        block += b"\0" * (-len(block) % PAGE)
        enc = Cipher(algorithms.AES(key), modes.CBC(page_iv(key, page))).encryptor()
        out += enc.update(block) + enc.finalize()
    return bytes(out)


@dataclass
class Container:
    data: bytes
    key: bytes
    file_id: str
    plaintext_sha256: str
    cloud: bool
    timestamp: Optional[int]

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()


def make_container(plaintext: bytes, seed: int, *, timestamp: Optional[datetime] = None, vin: str = FAKE_VIN,
                   cloud: bool = True, key_id: int = 1, version: int = 3) -> Container:
    """Encrypted container. ``cloud=False`` leaves the key block empty (the in-vehicle _CONSOLE path)."""
    rng = random.Random(seed)
    key = rng.randbytes(16)
    head = bytearray(2 * PAGE)
    struct.pack_into(">Q", head, 0, len(plaintext))
    m1 = rng.getrandbits(32)
    struct.pack_into(">II", head, 8, m1, m1 ^ MAGIC_XOR)
    head[16:20] = bytes([version, 0, 0, 2])
    struct.pack_into(">IH", head, 20, PAGE, 2)
    tag3 = bytes([0x04, 0x07, 0x03, 0x01]) + bytes.fromhex("0011223344556677") + b"\x60" + rng.randbytes(16)
    tag11 = b"\x62\x08_CONSOLE" + b"\0" * 4 + rng.randbytes(8)
    packets = b"\x8c" + bytes([len(tag3)]) + tag3 + b"\xed" + bytes([len(tag11)]) + tag11
    head[26:26 + len(packets)] = packets
    ts = int(timestamp.replace(tzinfo=timezone.utc).timestamp()) if timestamp else None
    if cloud:
        block = (struct.pack(">I", key_id) + b"\x04" + rng.randbytes(64) + vin.encode("ascii")
                 + struct.pack(">Q", ts) + rng.randbytes(44))
        head[PAGE:PAGE + len(block)] = block
    raw = bytes(head[4:20])
    file_id = f"{raw[0:4].hex()}-{raw[4:6].hex()}-{raw[6:8].hex()}-{raw[8:10].hex()}-{raw[10:16].hex()}"
    return Container(bytes(head) + encrypt_payload(key, plaintext), key, file_id,
                     hashlib.sha256(plaintext).hexdigest(), cloud, ts if cloud else None)
