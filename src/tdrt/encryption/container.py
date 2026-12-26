"""Tesla encrypted dashcam container (firmware 2026.20+) header parsing.

Layout confirmed against the public reverse-engineering write-ups (XGxF3/tesla-dashcam-decrypt,
umstandsheini/te_camhub) and against genuine containers:

    0x0000  u64 BE   plaintext size
    0x0008  u32,u32  eCryptfs marker pair, m1 XOR m2 == 0x3C81B7F5
    0x0010  u8       version (3)          0x0011 3 bytes flags (0x000002 = encrypted)
    0x0014  u32 BE   header extent size (4096)
    0x0018  u16 BE   header extents (2)
    0x001A  eCryptfs Tag 3 packet (passphrase-wrapped session key) + Tag 11 packet
    0x1000  cloud key block: key_id u32 | EC public key (65) | VIN (17) | timestamp u64 | wrapped key (44)
    0x2000  AES-128-CBC payload in 4096-byte pages

Any container whose version / extent fields differ is reported as an unrecognised layout and is
not decrypted: one layout is not assumed for every firmware version.
"""
from __future__ import annotations

import base64
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from ..tesla import VIN_RE

MAGIC_XOR = 0x3C81B7F5
MAGIC_XOR_BYTES = struct.pack(">I", MAGIC_XOR)
PAGE = 4096
KEYBLOCK_OFFSET = 0x1000
PAYLOAD_OFFSET = 0x2000
HEADER_PROBE = 0x1100  # bytes needed to parse everything in the header
PUBKEY_LEN, VIN_LEN, WRAPPED_LEN = 65, 17, 44
KEYBLOCK_LEN = 4 + PUBKEY_LEN + VIN_LEN + 8 + WRAPPED_LEN


@dataclass
class ContainerHeader:
    plaintext_size: int
    version: int
    flags: int
    header_extent_size: int
    header_extents: int
    file_id: str
    layout_known: bool
    tag3: Optional[dict] = None
    tag11_name: Optional[str] = None
    key_signature: Optional[str] = None
    key_block_present: bool = False
    key_block_complete: bool = False
    key_id: Optional[int] = None
    public_key: Optional[bytes] = field(default=None, repr=False)
    vin: Optional[str] = None
    timestamp: Optional[int] = None
    wrapped_key: Optional[bytes] = field(default=None, repr=False)
    problems: list = field(default_factory=list)

    @property
    def payload_size(self) -> int:
        return -(-self.plaintext_size // PAGE) * PAGE

    @property
    def container_size(self) -> int:
        return PAYLOAD_OFFSET + self.payload_size

    @property
    def kind(self) -> str:
        """'cloud' when Tesla's key service can unwrap the key, 'vehicle_only' otherwise."""
        return "cloud" if self.key_block_complete else "vehicle_only"

    @property
    def timestamp_iso(self) -> Optional[str]:
        if self.timestamp is None:
            return None
        try:
            return datetime.fromtimestamp(self.timestamp, timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            return None

    @property
    def cloud_material_present(self) -> bool:
        """Public key and wrapped key are usable even if the VIN field is damaged."""
        return bool(self.public_key and self.wrapped_key and self.public_key[0] == 0x04
                    and any(self.wrapped_key) and self.timestamp is not None)

    def api_item(self, vin_override: Optional[str] = None) -> dict:
        """Request item for Tesla's /api/1/decrypt/batch endpoint."""
        vin = vin_override or self.vin
        if not self.cloud_material_present or not vin:
            raise ValueError("container has no usable cloud key block")
        return {"id": self.file_id, "vin": vin, "key_id": self.key_id,
                "timestamp": self.timestamp,
                "wrapped_key": base64.b64encode(self.wrapped_key).decode("ascii"),
                "public_key": base64.b64encode(self.public_key).decode("ascii")}

    def public_dict(self) -> dict:
        """Metadata safe to store in the case database (no key material)."""
        return {"plaintext_size": self.plaintext_size, "container_size": self.container_size,
                "version": self.version, "flags": self.flags, "layout_known": self.layout_known,
                "file_id": self.file_id, "kind": self.kind, "key_block_present": self.key_block_present,
                "key_id": self.key_id, "vin": self.vin, "timestamp": self.timestamp,
                "timestamp_utc": self.timestamp_iso, "key_signature": self.key_signature,
                "tag11_name": self.tag11_name, "problems": self.problems}


def quick_match(b: bytes) -> bool:
    """Cheap signature test on the first 16+ bytes."""
    if len(b) < 16:
        return False
    m1, m2 = struct.unpack_from(">II", b, 8)
    return (m1 ^ m2) == MAGIC_XOR


def _packet_len(b: bytes, pos: int) -> tuple[int, int]:
    first = b[pos]
    if first < 192:
        return first, pos + 1
    return ((first - 192) << 8) + b[pos + 1] + 192, pos + 2


def _parse_packets(b: bytes, pos: int, hdr: ContainerHeader) -> None:
    try:
        if b[pos] != 0x8C:
            return
        n, body = _packet_len(b, pos + 1)
        if b[body] == 0x04 and n >= 13:
            hdr.tag3 = {"cipher_code": b[body + 1], "s2k": b[body + 2], "hash_code": b[body + 3],
                        "salt": b[body + 4:body + 12].hex(), "iterations_coded": b[body + 12],
                        "encrypted_key_bytes": n - 13}
        pos = body + n
        if b[pos] == 0xED:
            n, body = _packet_len(b, pos + 1)
            name_len = b[body + 1]
            hdr.tag11_name = b[body + 2:body + 2 + name_len].decode("ascii", "replace")
            sig = b[body + 2 + name_len + 4:body + n]
            hdr.key_signature = sig.hex() if sig else None
    except IndexError:
        hdr.problems.append("eCryptfs packet area truncated")


def parse_header(b: bytes) -> Optional[ContainerHeader]:
    """Parse a container header from the first bytes of a file/fragment; None if not a container."""
    if len(b) < 32 or not quick_match(b):
        return None
    size, = struct.unpack_from(">Q", b, 0)
    version, flags = b[16], int.from_bytes(b[17:20], "big")
    ext_size, ext_count = struct.unpack_from(">IH", b, 20)
    if not (0 < version < 16 and 512 <= ext_size <= 1 << 20 and 0 < ext_count <= 64 and size < 1 << 40):
        return None
    raw = b[4:20]
    file_id = f"{raw[0:4].hex()}-{raw[4:6].hex()}-{raw[6:8].hex()}-{raw[8:10].hex()}-{raw[10:16].hex()}"
    hdr = ContainerHeader(size, version, flags, ext_size, ext_count, file_id,
                          layout_known=(version == 3 and ext_size == PAGE and ext_count == 2))
    if not hdr.layout_known:
        hdr.problems.append(f"unrecognised layout (version={version}, extent={ext_size}x{ext_count})")
        return hdr
    _parse_packets(b, 26, hdr)
    if len(b) < KEYBLOCK_OFFSET + KEYBLOCK_LEN:
        hdr.problems.append("key block not available (header truncated)")
        return hdr
    blk = b[KEYBLOCK_OFFSET:KEYBLOCK_OFFSET + KEYBLOCK_LEN]
    hdr.key_block_present = any(blk)
    if not hdr.key_block_present:
        return hdr
    hdr.key_id, = struct.unpack_from(">I", blk, 0)
    pub = blk[4:4 + PUBKEY_LEN]
    vin = blk[69:69 + VIN_LEN].decode("ascii", "replace")
    hdr.timestamp, = struct.unpack_from(">Q", blk, 86)
    wrapped = blk[94:94 + WRAPPED_LEN]
    ok = True
    if pub[0] != 0x04:
        hdr.problems.append("public key is not an uncompressed EC point")
        ok = False
    if VIN_RE.match(vin):
        hdr.vin = vin
    else:
        hdr.problems.append("VIN field is not a valid VIN")
        ok = False
    if not 1_500_000_000 <= hdr.timestamp <= 4_102_444_800:
        hdr.problems.append("key block timestamp out of range")
        ok = False
    if not any(wrapped):
        hdr.problems.append("wrapped key is empty")
        ok = False
    hdr.public_key, hdr.wrapped_key = pub, wrapped
    hdr.key_block_complete = ok
    return hdr
