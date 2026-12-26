"""Key retrieval against a local stand-in for Tesla's key endpoint; secret handling."""
from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from forensic_fixtures.evaluate import content_of, match, sha
from forensic_fixtures.tokens import fake_jwt

from tdrt.decryption.batch import decrypt_case, keystore_path
from tdrt.decryption.keys import DECRYPT_BATCH_PATH, AuthError, TeslaKeyClient, normalise_token, token_problem
from tdrt.engine import Case
from tdrt.reporting.report import audit, write_reports
from tdrt.util import setup_logging
from tdrt.workflow import WorkflowOptions, run_workflow

TOKEN = "synthetic-owner-token-0123456789"


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        srv = self.server
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        srv.requests.append({"path": self.path, "auth": self.headers.get("Authorization"), "items": body["items"]})
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            self.send_response(401)
            self.end_headers()
            return
        results = []
        for item in body["items"]:
            if item["id"] in srv.withheld:
                results.append({"id": item["id"], "error": "vehicle is not associated with this account"})
            else:
                results.append({"id": item["id"], "key": base64.b64encode(bytes.fromhex(srv.keys[item["id"]])).decode()})
        data = json.dumps({"results": results}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


@pytest.fixture
def key_service(scenario):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.keys, srv.withheld, srv.requests = scenario.truth["keys"], set(scenario.truth["keys_withheld"]), []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.url = f"http://127.0.0.1:{srv.server_address[1]}"
    yield srv
    srv.shutdown()
    srv.server_close()


@pytest.fixture
def recovered_case(scenario, tmp_path):
    setup_logging(True, tmp_path / "case" / "logs" / "tdrt.log")
    case = Case(tmp_path / "case")
    run_workflow(case, WorkflowOptions(source=str(scenario.image), workers=2, steps=("inspect", "scan", "recover")))
    yield case
    case.close()
    setup_logging(False)


def test_keys_are_fetched_with_header_metadata_only(scenario, recovered_case, key_service):
    case = recovered_case
    stats = decrypt_case(case, token=TOKEN, base_url=key_service.url, allow_non_tesla_host=True, batch_size=3)
    assert (stats["keys_fetched"], stats["keys_unavailable"], stats["vehicle_only"]) == (7, 1, 2)
    assert (stats["decrypted_ok"], stats["decrypted_partial"], stats["decrypt_failed"]) == (6, 1, 0)

    assert len(key_service.requests) == 3 and all(len(r["items"]) <= 3 for r in key_service.requests)
    for req in key_service.requests:
        assert req["path"] == DECRYPT_BATCH_PATH
        for item in req["items"]:
            assert set(item) == {"id", "vin", "key_id", "timestamp", "wrapped_key", "public_key"}
            assert item["vin"] == scenario.truth["vin"] and len(base64.b64decode(item["wrapped_key"])) == 44

    recs = match(case, scenario.truth)
    refused = recs["encrypted_key_withheld"]
    assert refused["key_status"] == "unavailable: vehicle is not associated with this account"
    assert refused["decrypt_status"] is None and refused["decrypted_path"] is None
    got = recs["encrypted_carved"]
    assert sha(content_of(case, got)) == scenario.objects["encrypted_carved"]["content_sha256"]

    # a second run needs no network: keys come from the case key store
    key_service.requests.clear()
    again = decrypt_case(case, token=None, redo=True)
    assert again["keys_already_stored"] == 7 and again["decrypted_ok"] == 6 and key_service.requests == []


def test_token_and_keys_never_reach_logs_database_or_reports(scenario, recovered_case, key_service):
    case = recovered_case
    decrypt_case(case, token=TOKEN, base_url=key_service.url, allow_non_tesla_host=True)
    write_reports(case)
    result = audit(case)
    assert result["ok"] and result["keys_in_keystore"] == 7 and result["key_material_outside_keystore"] == 0
    keys = [bytes.fromhex(k) for k in scenario.truth["keys"].values()]
    secrets = [TOKEN.encode()] + keys + [k.hex().encode() for k in keys] + [base64.b64encode(k) for k in keys]
    case.db.commit()
    for path in case.dir.rglob("*"):
        if path.is_file() and path != keystore_path(case) and path.parent.name not in ("recovered", "decrypted"):
            blob = path.read_bytes()
            assert not any(s in blob for s in secrets), f"secret found in {path.relative_to(case.dir)}"
    assert TOKEN not in keystore_path(case).read_text(encoding="utf-8")


def test_rejected_token_is_reported_and_nothing_is_decrypted(scenario, recovered_case, key_service):
    stats = decrypt_case(recovered_case, token="expired-token-000000", base_url=key_service.url,
                         allow_non_tesla_host=True)
    assert "rejected the token" in stats["key_service_error"]
    assert stats["keys_fetched"] == 0 and stats["decrypted_ok"] == 0 and stats["keys_not_requested"] == 8
    assert not keystore_path(recovered_case).exists() or \
        json.loads(keystore_path(recovered_case).read_text(encoding="utf-8"))["keys"] == {}


@pytest.mark.parametrize("url", ["http://dashcam.tesla.com", "https://tesla.com.example.org",
                                 "https://example.org/tesla.com", "http://127.0.0.1:9"])
def test_key_requests_are_only_ever_sent_to_tesla(url):
    with pytest.raises(ValueError, match="only sent to"):
        TeslaKeyClient(TOKEN, base_url=url)
    assert TeslaKeyClient(TOKEN).base_url == "https://dashcam.tesla.com"


def test_manual_vin_recovers_a_container_with_a_damaged_vin_field(scenario, tmp_path, key_service):
    obj = scenario.objects["encrypted_carved"]
    image = bytearray(scenario.image.read_bytes())
    vin_at = obj["image_offset"] + 0x1000 + 4 + 65
    image[vin_at:vin_at + 17] = b"\xff" * 17
    damaged = tmp_path / "damaged.img"
    damaged.write_bytes(image)
    case = Case(tmp_path / "case")
    try:
        run_workflow(case, WorkflowOptions(source=str(damaged), workers=2, steps=("inspect", "scan", "recover")))
        kw = dict(token=TOKEN, base_url=key_service.url, allow_non_tesla_host=True, only_ids=None)
        decrypt_case(case, **kw)
        rec = case.db.one("SELECT * FROM recordings WHERE offset=? AND origin='carved'", (obj["image_offset"],))
        assert rec["key_status"].startswith("header_unusable") and "--vin" in rec["key_status"]
        with pytest.raises(ValueError, match="VIN must be 17"):
            decrypt_case(case, vin="NOT-A-VIN", **kw)
        decrypt_case(case, vin=scenario.truth["vin"], **kw)
        rec = case.db.one("SELECT * FROM recordings WHERE id=?", (rec["id"],))
        assert (rec["key_status"], rec["decrypt_status"]) == ("available", "ok")
        assert rec["kind"] == "clip" and rec["validation"]["status"] == "valid"   # recognised once decrypted
        assert sha(content_of(case, rec)) == obj["content_sha256"]
    finally:
        case.close()


@pytest.mark.parametrize("pasted", [
    f"Bearer {TOKEN}", f"bearer   {TOKEN}", f"Authorization: Bearer {TOKEN}", f'"{TOKEN}"',
    f"  Bearer {TOKEN[:12]}\r\n{TOKEN[12:]}  \n"])
def test_a_token_pasted_with_its_prefix_or_line_breaks_still_works(recovered_case, key_service, pasted):
    """Found on first real use: 'Bearer <token>' pasted into the GUI was sent as 'Bearer Bearer <token>'."""
    assert normalise_token(pasted) == TOKEN
    stats = decrypt_case(recovered_case, token=pasted, base_url=key_service.url, allow_non_tesla_host=True)
    assert "key_service_error" not in stats and stats["keys_fetched"] == 7
    assert {r["auth"] for r in key_service.requests} == {f"Bearer {TOKEN}"}


def test_an_unusable_token_is_explained_without_contacting_tesla(recovered_case):
    assert token_problem(fake_jwt()) is None and token_problem("opaque-token") is None
    assert "expired 5 minutes ago" in token_problem(fake_jwt(expires_in=-330))
    assert "not issued for dashcam.tesla.com" in token_problem(fake_jwt(audience=("https://owner-api.example/",)))
    with pytest.raises(AuthError, match="expired"):
        TeslaKeyClient("Bearer " + fake_jwt(expires_in=-60))
    stats = decrypt_case(recovered_case, token=fake_jwt(expires_in=-60))      # default (Tesla) host: never reached
    assert "expired" in stats["key_service_error"] and stats["keys_fetched"] == 0 and stats["decrypted_ok"] == 0


def test_keys_can_be_fetched_now_and_used_later_without_a_token(scenario, recovered_case, key_service):
    case = recovered_case
    first = decrypt_case(case, token=TOKEN, base_url=key_service.url, allow_non_tesla_host=True, keys_only=True)
    assert first["keys_only"] and first["keys_fetched"] == 7 and first["keys_available"] == 7
    assert first["decrypted_ok"] == 0 and not list((case.dir / "decrypted").iterdir())
    key_service.requests.clear()
    later = decrypt_case(case, token=None)
    assert (later["decrypted_ok"], later["decrypted_partial"], later["keys_already_stored"]) == (6, 1, 7)
    assert key_service.requests == []


def test_decryption_is_refused_up_front_when_the_disk_is_too_full(recovered_case, key_service, monkeypatch):
    import shutil
    from collections import namedtuple
    usage = namedtuple("usage", "total used free")
    monkeypatch.setattr(shutil, "disk_usage", lambda path: usage(10 << 30, (10 << 30) - 4096, 4096))
    with pytest.raises(RuntimeError, match="needs about .* but only 4.00 KiB is free"):
        decrypt_case(recovered_case, token=TOKEN, base_url=key_service.url, allow_non_tesla_host=True)
    assert json.loads(keystore_path(recovered_case).read_text(encoding="utf-8"))["keys"]   # keys were kept
