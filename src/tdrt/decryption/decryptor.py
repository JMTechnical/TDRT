"""Local decryption of Tesla dashcam containers (AES-128-CBC, 4096-byte pages, derived page IVs)."""
from __future__ import annotations

import hashlib
from typing import BinaryIO, Callable, Optional

import numpy as np
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from ..encryption.container import PAGE, PAYLOAD_OFFSET, ContainerHeader

Reader = Callable[[int, int], bytes]


def page_iv(root: bytes, page: int) -> bytes:
    """iv = MD5( MD5(key) || ascii(page) zero-padded to 32 bytes )"""
    material = bytearray(32)
    material[:16] = root
    digits = str(page).encode("ascii")
    material[16:16 + len(digits)] = digits
    return hashlib.md5(bytes(material)).digest()


def decrypt_pages(key: bytes, data: bytes, first_page: int) -> bytes:
    """Decrypt consecutive ciphertext pages starting at page index ``first_page``.

    CBC is P[i] = D(C[i]) xor C[i-1], so the whole buffer is ECB-decrypted in one call and then
    xor-ed with the shifted ciphertext, with the derived IV substituted at each page start.
    """
    n = len(data) - len(data) % 16
    if n == 0:
        return b""
    dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    plain = np.frombuffer(dec.update(data[:n]) + dec.finalize(), dtype=np.uint8)
    cipher = np.frombuffer(data, dtype=np.uint8, count=n)
    prev = np.empty(n, dtype=np.uint8)
    prev[16:] = cipher[:-16]
    root = hashlib.md5(key).digest()
    for i, start in enumerate(range(0, n, PAGE)):
        prev[start:start + 16] = np.frombuffer(page_iv(root, first_page + i), dtype=np.uint8)
    return (plain ^ prev).tobytes()


def encrypt_pages(key: bytes, data: bytes, first_page: int) -> bytes:
    """Inverse of decrypt_pages; used to build synthetic test containers."""
    root = hashlib.md5(key).digest()
    out = bytearray()
    for i, start in enumerate(range(0, len(data), PAGE)):
        page = data[start:start + PAGE]
        page += b"\0" * (-len(page) % PAGE)
        enc = Cipher(algorithms.AES(key), modes.CBC(page_iv(root, first_page + i))).encryptor()
        out += enc.update(page) + enc.finalize()
    return bytes(out)


def key_plausible(key: bytes, first_page_cipher: bytes, expect_mp4: bool = True) -> Optional[bool]:
    """Does this key turn page 0 into something that looks like the expected plaintext?

    None means 'cannot tell' (e.g. a non-video container whose plaintext has no fixed signature).
    """
    if len(first_page_cipher) < 16:
        return None
    head = decrypt_pages(key, first_page_cipher[:PAGE], 0)
    if head[4:8] == b"ftyp":
        return True
    return False if expect_mp4 else None


def decrypt_container(read: Reader, header: ContainerHeader, key: bytes, out: BinaryIO, *,
                      available: Optional[int] = None, missing: Optional[list] = None,
                      block_pages: int = 1024) -> dict:
    """Decrypt a container read through ``read(offset, length)`` (offsets relative to its start).

    ``available`` is how many container bytes actually exist (truncated containers); ``missing``
    lists (offset, length) container ranges known to be overwritten. Pages that cannot be
    decrypted are written as zeros so that later data stays at its true offset, and are reported
    in the result - they are never presented as recovered content.
    """
    if not header.layout_known:
        raise ValueError("unrecognised container layout; refusing to guess")
    if len(key) != 16:
        raise ValueError("expected a 16-byte AES-128 key")
    total_pages = header.payload_size // PAGE
    avail = header.container_size if available is None else min(available, header.container_size)
    bad_pages: set[int] = set()
    for off, n in missing or []:
        lo = max(off, PAYLOAD_OFFSET)
        hi = min(off + n, header.container_size)
        if hi > lo:
            bad_pages.update(range((lo - PAYLOAD_OFFSET) // PAGE, -(-(hi - PAYLOAD_OFFSET) // PAGE)))
    avail_pages = max(0, (avail - PAYLOAD_OFFSET) // PAGE)
    written = 0
    lost: list[int] = []
    page = 0
    while page < total_pages:
        n = min(block_pages, total_pages - page)
        if page >= avail_pages:
            lost.extend(range(page, total_pages))
            break
        n = min(n, avail_pages - page)
        data = read(PAYLOAD_OFFSET + page * PAGE, n * PAGE)
        got = len(data) // PAGE
        plain = bytearray(decrypt_pages(key, data[:got * PAGE], page)) if got else bytearray()
        for p in range(page, page + got):
            if p in bad_pages:
                plain[(p - page) * PAGE:(p - page + 1) * PAGE] = b"\0" * PAGE
                lost.append(p)
        if got < n:
            lost.extend(range(page + got, total_pages))
        remaining = header.plaintext_size - written
        chunk = bytes(plain[:remaining])
        out.write(chunk)
        written += len(chunk)
        if got < n:
            break
        page += n
    lost_sorted = sorted(set(lost))
    ranges = _ranges(lost_sorted)
    truncated_at = ranges[-1][0] if ranges and ranges[-1][0] + ranges[-1][1] == total_pages else None
    return {"plaintext_size": header.plaintext_size, "bytes_written": written, "pages_total": total_pages,
            "pages_lost": len(lost_sorted),
            "complete": written == header.plaintext_size and not lost_sorted,
            "truncated_at_page": truncated_at,
            "lost_page_ranges": ranges}


def _ranges(pages: list[int]) -> list[list[int]]:
    out: list[list[int]] = []
    for p in pages:
        if out and out[-1][0] + out[-1][1] == p:
            out[-1][1] += 1
        else:
            out.append([p, 1])
    return out
