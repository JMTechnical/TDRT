"""The sign-in window, against a local stand-in for Tesla's page (needs a Chromium-based browser).

The stand-in does what the real page does after a successful sign-in: it puts a JSON-encoded
access token, and a refresh token, into the page's session storage. A real sign-in needs the
owner and cannot be automated here.
"""
from __future__ import annotations

import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from forensic_fixtures.tokens import fake_jwt

from tdrt.decryption import signin

pytestmark = pytest.mark.skipif(signin.find_browser() is None, reason="no Chromium-based browser installed")
EXTRA = ("--no-sandbox",) if sys.platform.startswith("linux") else ()

PAGE = """<!doctype html><title>stand-in sign-in page</title><script>
setTimeout(function () {
  if (!window.TOKEN) return;
  sessionStorage.setItem('ROCP_refreshToken', JSON.stringify('REFRESH-TOKEN-MUST-NOT-BE-TAKEN'));
  sessionStorage.setItem('ROCP_token', JSON.stringify(window.TOKEN));
}, 800);
</script>"""


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        srv = self.server
        if self.path.startswith("/elsewhere"):                      # sends the browser to another host
            self.send_response(302)
            self.send_header("Location", f"http://localhost:{srv.server_address[1]}/")
            self.end_headers()
            return
        body = PAGE.replace("window.TOKEN", repr(srv.token) if srv.token else "null").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def page():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.token = fake_jwt()
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.url = f"http://127.0.0.1:{srv.server_address[1]}"
    yield srv
    srv.shutdown()
    srv.server_close()


def _sign_in(page, tmp_path, **kw):
    return signin.sign_in(base_url=kw.pop("base_url", page.url), allow_non_tesla_host=True, headless=True,
                          profile_parent=tmp_path, extra_args=EXTRA, **kw)


def test_the_access_token_is_returned_once_the_page_holds_one_and_nothing_is_left_behind(page, tmp_path):
    said = []
    token = _sign_in(page, tmp_path, timeout=90, on_status=said.append)
    assert token == page.token and "REFRESH" not in token
    assert "Your password goes only to Tesla" in said[0] and said[-1].startswith("Signed in. The token is valid for about 5")
    assert list(tmp_path.iterdir()) == []                            # the temporary browser profile is deleted


def test_waiting_can_be_cancelled(page, tmp_path):
    page.token = None                                               # nobody signs in
    started = time.monotonic()
    with pytest.raises(signin.SignInError, match="cancelled"):
        _sign_in(page, tmp_path, timeout=90, cancel=lambda: time.monotonic() - started > 3)
    assert list(tmp_path.iterdir()) == []


def test_a_token_is_never_read_from_a_page_on_another_host(page, tmp_path):
    with pytest.raises(signin.SignInError, match="not completed in time"):
        _sign_in(page, tmp_path, base_url=page.url + "/elsewhere", timeout=8)


def test_an_expired_token_on_the_page_is_not_accepted(page, tmp_path):
    page.token = fake_jwt(expires_in=-60)
    with pytest.raises(signin.SignInError, match="not completed in time"):
        _sign_in(page, tmp_path, timeout=8)


def test_sign_in_is_only_ever_opened_on_tesla(tmp_path):
    with pytest.raises(ValueError, match="only opened on"):
        signin.sign_in(base_url="https://dashcam.tesla.com.example.org", profile_parent=tmp_path)
    assert list(tmp_path.iterdir()) == []
