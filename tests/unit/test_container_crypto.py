"""Encrypted container header parsing, page decryption, damaged containers, key store and secret masking."""
from __future__ import annotations

import base64
import io
import json
import logging
import random
from datetime import datetime

import pytest
from forensic_fixtures.media import FAKE_VIN, PAGE, encrypt_payload, make_container

from tdrt.decryption.decryptor import decrypt_container, decrypt_pages, encrypt_pages, key_plausible
from tdrt.decryption.keys import KeyStore
from tdrt.encryption.container import HEADER_PROBE, PAYLOAD_OFFSET, parse_header
from tdrt.util import SecretFilter, mask_vin

PLAIN = b"\0\0\0\x20ftypmp42" + random.Random(3).randbytes(5 * PAGE + 123)
STAMP = datetime(2026, 11, 3, 18, 1)


def _reader(data: bytes):
    return lambda off, n: data[off:off + n]


def test_cloud_container_header():
    c = make_container(PLAIN, 7, timestamp=STAMP)
    h = parse_header(c.data[:HEADER_PROBE])
    assert h.layout_known and h.plaintext_size == len(PLAIN) and h.container_size == len(c.data)
    assert (h.file_id, h.vin, h.timestamp, h.key_id) == (c.file_id, FAKE_VIN, c.timestamp, 1)
    assert h.key_block_complete and h.kind == "cloud" and h.timestamp_iso == "2026-11-03T18:01:00+00:00"
    assert h.tag11_name == "_CONSOLE" and h.tag3["salt"] == "0011223344556677" and h.problems == []
    item = h.api_item()
    assert set(item) == {"id", "vin", "key_id", "timestamp", "wrapped_key", "public_key"}
    assert len(base64.b64decode(item["public_key"])) == 65 and len(base64.b64decode(item["wrapped_key"])) == 44
    stored = json.dumps(h.public_dict())
    assert item["wrapped_key"] not in stored and item["public_key"] not in stored  # no key material in the case db


def test_container_without_key_block_is_vehicle_only():
    h = parse_header(make_container(b"{}", 8, cloud=False).data[:HEADER_PROBE])
    assert h.layout_known and not h.key_block_present and h.kind == "vehicle_only" and h.vin is None
    with pytest.raises(ValueError, match="no usable cloud key block"):
        h.api_item()


def test_damaged_vin_field_keeps_the_rest_of_the_key_block_usable():
    data = bytearray(make_container(PLAIN, 9, timestamp=STAMP).data)
    data[0x1000 + 69:0x1000 + 86] = b"\xff" * 17
    h = parse_header(bytes(data[:HEADER_PROBE]))
    assert not h.key_block_complete and h.vin is None and h.cloud_material_present
    assert "VIN field is not a valid VIN" in h.problems
    assert h.api_item(FAKE_VIN)["vin"] == FAKE_VIN


def test_unrecognised_layout_is_reported_and_never_decrypted():
    c = make_container(PLAIN, 10, timestamp=STAMP, version=4)
    h = parse_header(c.data[:HEADER_PROBE])
    assert h is not None and not h.layout_known and "unrecognised layout" in h.problems[0]
    with pytest.raises(ValueError, match="refusing to guess"):
        decrypt_container(_reader(c.data), h, c.key, io.BytesIO())


def test_other_data_is_not_mistaken_for_a_container():
    assert parse_header(bytes(HEADER_PROBE)) is None
    assert parse_header(PLAIN[:HEADER_PROBE]) is None
    assert parse_header(random.Random(1).randbytes(HEADER_PROBE)) is None


def test_page_decryption_depends_on_the_page_number():
    c = make_container(PLAIN, 11, timestamp=STAMP)
    payload = c.data[PAYLOAD_OFFSET:]
    padded = PLAIN + b"\0" * (-len(PLAIN) % PAGE)
    assert decrypt_pages(c.key, payload, 0) == padded
    assert decrypt_pages(c.key, payload[2 * PAGE:], 2) == padded[2 * PAGE:]
    wrong = decrypt_pages(c.key, payload[2 * PAGE:3 * PAGE], 0)
    assert wrong[:16] != padded[2 * PAGE:2 * PAGE + 16] and wrong[16:] == padded[2 * PAGE + 16:3 * PAGE]
    assert encrypt_pages(c.key, PLAIN, 0) == encrypt_payload(c.key, PLAIN) == payload
    assert key_plausible(c.key, payload[:PAGE]) is True and key_plausible(b"k" * 16, payload[:PAGE]) is False


def test_complete_container_decrypts_to_the_exact_plaintext():
    c = make_container(PLAIN, 12, timestamp=STAMP)
    out = io.BytesIO()
    info = decrypt_container(_reader(c.data), parse_header(c.data[:HEADER_PROBE]), c.key, out)
    assert out.getvalue() == PLAIN and info["complete"] and info["pages_lost"] == 0


def test_truncated_or_overwritten_container_yields_zeros_for_lost_pages_only():
    c = make_container(PLAIN, 13, timestamp=STAMP)
    h = parse_header(c.data[:HEADER_PROBE])

    out = io.BytesIO()
    cut = PAYLOAD_OFFSET + 3 * PAGE + 100
    info = decrypt_container(_reader(c.data[:cut]), h, c.key, out, available=cut)
    assert not info["complete"] and info["truncated_at_page"] == 3 and info["lost_page_ranges"] == [[3, 3]]
    assert out.getvalue() == PLAIN[:3 * PAGE]

    out = io.BytesIO()
    info = decrypt_container(_reader(c.data), h, c.key, out, missing=[(PAYLOAD_OFFSET + PAGE + 10, 20)])
    got = out.getvalue()
    assert not info["complete"] and info["lost_page_ranges"] == [[1, 1]] and len(got) == len(PLAIN)
    assert got[:PAGE] == PLAIN[:PAGE] and got[PAGE:2 * PAGE] == b"\0" * PAGE and got[2 * PAGE:] == PLAIN[2 * PAGE:]


def test_keystore_persists_and_imports_keys(tmp_path):
    store = KeyStore(tmp_path / "keys" / "keystore.json")
    store.add("id-1", b"0123456789abcdef")
    store.save()
    assert KeyStore(tmp_path / "keys" / "keystore.json").get("id-1") == b"0123456789abcdef"
    exported = tmp_path / "exported.json"
    exported.write_text(json.dumps({"hex": "00" * 16, "b64": base64.b64encode(b"k" * 16).decode(),
                                    "short": "abcd", "garbage": "!!"}), encoding="utf-8")
    assert store.import_raw(exported) == 2
    assert store.get("hex") == bytes(16) and store.get("b64") == b"k" * 16 and "short" not in store


def test_registered_secrets_are_masked_in_log_records():
    SecretFilter.register("tok_abcdef0123456789")
    record = logging.LogRecord("tdrt", logging.INFO, __file__, 1, "request with %s failed", ("tok_abcdef0123456789",), None)
    assert SecretFilter().filter(record)
    assert record.getMessage() == "request with [REDACTED] failed"
    assert mask_vin(FAKE_VIN) == "5YJ**********0001" and mask_vin(None) is None
