"""Sign in to Tesla in a browser window and obtain the dashcam access token.

Tesla's dashcam page (dashcam.tesla.com) signs the owner in with a standard OAuth flow on
auth.tesla.com and then holds a short-lived access token in the page's own storage. This module
opens that page in a separate browser window and waits until the page holds a token:

  * the browser is the user's installed Chrome / Edge / Chromium, started with a throwaway profile
    in a temporary directory, so no existing session, cookie or extension is involved;
  * the password and any second factor are typed into Tesla's page and go only to Tesla. They
    are never visible to this program;
  * only the access token (valid for hours) is read. The refresh token is deliberately left alone;
  * the token is returned to the caller and kept in memory. It is not written anywhere;
  * the page is only read while it is on the expected https host;
  * afterwards the window is closed and the temporary profile deleted, which ends the session on
    this machine.

The browser is driven over the DevTools protocol on a random localhost port for the lifetime of
the window. Other programs running as the same user could connect to that port during that time.
"""
from __future__ import annotations

import base64
import json
import logging
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable, Optional

from ..util import SecretFilter
from .keys import TESLA_DASHCAM_BASE, AuthError, normalise_token, token_claims, token_problem

log = logging.getLogger("tdrt.signin")

BROWSER_ENV = "TDRT_BROWSER"
# Where the page's OAuth library keeps the access token (react-oauth2-code-pkce, default key prefix).
TOKEN_STORAGE_KEY = "ROCP_token"
_READ_TOKEN = ("(function(){try{return window.sessionStorage.getItem('%s')||window.localStorage.getItem('%s')}"
               "catch(e){return null}})()" % (TOKEN_STORAGE_KEY, TOKEN_STORAGE_KEY))


class SignInError(AuthError):
    pass


def find_browser() -> Optional[str]:
    """A Chromium-based browser: TDRT_BROWSER, then Chrome, Edge, Chromium, Brave."""
    env = os.environ.get(BROWSER_ENV)
    if env and Path(env).exists():
        return env
    if sys.platform == "win32":
        roots = [os.environ.get(v) for v in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA")]
        tails = (r"Google\Chrome\Application\chrome.exe", r"Microsoft\Edge\Application\msedge.exe",
                 r"Chromium\Application\chrome.exe", r"BraveSoftware\Brave-Browser\Application\brave.exe")
        candidates = [os.path.join(r, t) for t in tails for r in roots if r]
    elif sys.platform == "darwin":
        candidates = [f"/Applications/{n}.app/Contents/MacOS/{n}" for n in
                      ("Google Chrome", "Microsoft Edge", "Chromium", "Brave Browser")]
    else:
        names = ("google-chrome", "google-chrome-stable", "microsoft-edge", "microsoft-edge-stable", "chromium",
                 "chromium-browser", "brave-browser")
        candidates = [p for p in (shutil.which(n) for n in names) if p]
    return next((c for c in candidates if c and Path(c).exists()), None)


class _DevTools:
    """Just enough of a WebSocket client to send DevTools commands to a local browser."""

    def __init__(self, ws_url: str, timeout: float = 10.0):
        u = urllib.parse.urlparse(ws_url)
        self.sock = socket.create_connection((u.hostname, u.port), timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall((f"GET {u.path} HTTP/1.1\r\nHost: {u.hostname}:{u.port}\r\nUpgrade: websocket\r\n"
                           f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                           ).encode())
        self.buf = b""
        while b"\r\n\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise OSError("browser closed the DevTools connection")
            self.buf += chunk
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        if b" 101 " not in head.split(b"\r\n", 1)[0]:
            raise OSError("browser refused the DevTools connection")
        self._id = 0

    def _read(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise OSError("browser closed the DevTools connection")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _send(self, opcode: int, payload: bytes) -> None:
        mask = os.urandom(4)
        n = len(payload)
        head = bytes([0x80 | opcode]) + (bytes([0x80 | n]) if n < 126 else
                                         bytes([0x80 | 126]) + struct.pack(">H", n) if n < 65536 else
                                         bytes([0x80 | 127]) + struct.pack(">Q", n))
        self.sock.sendall(head + mask + bytes(b ^ mask[i & 3] for i, b in enumerate(payload)))

    def _message(self) -> str:
        data = b""
        while True:
            b0, b1 = self._read(2)
            n = b1 & 0x7F
            if n == 126:
                n, = struct.unpack(">H", self._read(2))
            elif n == 127:
                n, = struct.unpack(">Q", self._read(8))
            payload = self._read(n)
            opcode = b0 & 0x0F
            if opcode == 0x8:
                raise OSError("browser closed the DevTools connection")
            if opcode == 0x9:
                self._send(0xA, payload)
                continue
            if opcode in (0x0, 0x1):
                data += payload
                if b0 & 0x80:
                    return data.decode("utf-8", "replace")

    def call(self, method: str, params: Optional[dict] = None) -> dict:
        self._id += 1
        self._send(0x1, json.dumps({"id": self._id, "method": method, "params": params or {}}).encode())
        while True:
            msg = json.loads(self._message())
            if msg.get("id") == self._id:
                if "error" in msg:
                    raise OSError(f"DevTools {method}: {msg['error'].get('message')}")
                return msg.get("result", {})

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def _targets(port: int) -> list[dict]:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _token_on_page(target: dict) -> Optional[str]:
    dev = _DevTools(target["webSocketDebuggerUrl"])
    try:
        value = dev.call("Runtime.evaluate", {"expression": _READ_TOKEN, "returnByValue": True}) \
            .get("result", {}).get("value")
    finally:
        dev.close()
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = json.loads(value)  # the page stores it JSON-encoded
        value = parsed if isinstance(parsed, str) else value
    except ValueError:
        pass
    return normalise_token(value)


def sign_in(*, base_url: str = TESLA_DASHCAM_BASE, timeout: float = 900.0,
            cancel: Optional[Callable[[], bool]] = None, on_status: Optional[Callable[[str], None]] = None,
            browser: Optional[str] = None, allow_non_tesla_host: bool = False, headless: bool = False,
            extra_args: tuple = (), profile_parent: Optional[os.PathLike] = None) -> str:
    """Open Tesla's sign-in page in its own browser window and return the access token once the
    owner has signed in. Raises SignInError if there is no browser, the window is closed first,
    the wait is cancelled, or ``timeout`` seconds pass."""
    say = on_status or (lambda m: None)
    site = urllib.parse.urlparse(base_url)
    host = site.hostname or ""
    tesla_host = site.scheme == "https" and (host == "tesla.com" or host.endswith(".tesla.com"))
    if not tesla_host and not allow_non_tesla_host:
        raise ValueError("sign-in is only opened on https://*.tesla.com")
    exe = browser or find_browser()
    if not exe:
        raise SignInError("no Chrome, Edge or Chromium browser was found for the sign-in window; install one, "
                          f"set {BROWSER_ENV} to its path, or supply a token instead")
    profile = Path(tempfile.mkdtemp(prefix="tdrt_signin_", dir=profile_parent))
    args = [exe, f"--user-data-dir={profile}", "--remote-debugging-port=0", "--no-first-run",
            "--no-default-browser-check", "--disable-extensions", "--disable-sync", "--disable-background-mode",
            "--window-size=560,820", *extra_args]
    args += ["--headless=new", base_url] if headless else [f"--app={base_url}"]
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        say("Sign in to Tesla in the browser window that has opened. Your password goes only to Tesla.")
        deadline = time.monotonic() + timeout
        port_file = profile / "DevToolsActivePort"
        port = None
        seen_page, gone_since = False, None
        while True:
            if cancel and cancel():
                raise SignInError("sign-in cancelled")
            if time.monotonic() > deadline:
                raise SignInError("sign-in was not completed in time")
            if proc.poll() is not None:
                raise SignInError("the sign-in window was closed before sign-in completed")
            if port is None:
                try:
                    port = int(port_file.read_text(encoding="utf-8").splitlines()[0])
                except (OSError, ValueError, IndexError):
                    time.sleep(0.2)
                    continue
            try:
                pages = [t for t in _targets(port) if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]
            except (OSError, ValueError):
                pages = []
            if pages:
                seen_page, gone_since = True, None
            elif seen_page:  # the window was closed but the browser's helper processes linger
                gone_since = gone_since or time.monotonic()
                if time.monotonic() - gone_since > 3:
                    raise SignInError("the sign-in window was closed before sign-in completed")
            for target in pages:
                at = urllib.parse.urlparse(target.get("url", ""))
                if at.scheme != site.scheme or at.hostname != host or at.port != site.port:
                    continue  # e.g. still on auth.tesla.com: never read there
                try:
                    token = _token_on_page(target)
                except OSError:
                    continue
                if not token:
                    continue
                problem = token_problem(token, host if tesla_host else None)
                if problem:
                    log.debug("page holds a token that cannot be used: %s", problem)
                    continue
                SecretFilter.register(token)
                exp = (token_claims(token) or {}).get("exp")
                say("Signed in." + (f" The token is valid for about {max(0, int(exp - time.time())) // 60} minutes."
                                    if isinstance(exp, (int, float)) else ""))
                return token
            time.sleep(0.7)
    finally:
        _close(proc)
        for _ in range(20):  # the browser releases its files a moment after exiting
            shutil.rmtree(profile, ignore_errors=True)
            if not profile.exists():
                break
            time.sleep(0.25)


def _close(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        try:
            proc.kill()
            proc.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass
