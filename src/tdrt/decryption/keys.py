"""Key handling: local key store and Tesla's owner-authenticated key service.

Secrets policy:
  * the bearer token is only ever held in memory; it is read from an environment variable,
    a file the user points to, or an interactive hidden prompt - never from a command-line flag;
  * tokens and keys are registered with the log filter so they cannot reach log files;
  * keys are stored only in <case>/keys/keystore.json (owner-readable), never in the case
    database or reports;
  * the only network peer is Tesla's own dashcam endpoint, and only header metadata is sent.
"""
from __future__ import annotations

import base64
import getpass
import json
import logging
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Iterable, Optional

from ..util import SecretFilter

log = logging.getLogger("tdrt.keys")

TESLA_DASHCAM_BASE = "https://dashcam.tesla.com"
DECRYPT_BATCH_PATH = "/api/1/decrypt/batch"
TOKEN_ENV = "TDRT_TESLA_TOKEN"


class AuthError(Exception):
    pass


class KeyServiceError(Exception):
    pass


_BEARER_PREFIX = re.compile(r"^\s*(?:authorization\s*:\s*)?bearer\s+", re.IGNORECASE)


def normalise_token(text: Optional[str]) -> Optional[str]:
    """The bare token from whatever was pasted: an 'Authorization:' / 'Bearer' prefix, quotes and
    any spaces or line breaks are removed (a token contains none)."""
    if not text:
        return None
    t = _BEARER_PREFIX.sub("", text.strip().strip("'\""))
    return "".join(t.split()).strip("'\"") or None


def token_claims(token: Optional[str]) -> Optional[dict]:
    """Claims of a JWT access token, read locally and NOT verified (Tesla verifies it). None if the
    token is not a JWT."""
    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        return claims if isinstance(claims, dict) else None
    except (AttributeError, IndexError, ValueError):
        return None


def token_problem(token: Optional[str], audience_host: Optional[str] = "dashcam.tesla.com",
                  now: Optional[float] = None) -> Optional[str]:
    """Why this token cannot work, if that can be told without asking Tesla; otherwise None."""
    claims = token_claims(token)
    if claims is None:
        return None
    now = time.time() if now is None else now
    exp = claims.get("exp")
    if isinstance(exp, (int, float)) and exp <= now:
        return f"the token expired {max(1, int((now - exp) // 60))} minutes ago; sign in again for a new one"
    aud = claims.get("aud") or []
    auds = [aud] if isinstance(aud, str) else list(aud)
    if audience_host and auds and not any(urllib.parse.urlparse(str(a)).hostname == audience_host for a in auds):
        return (f"this token was not issued for {audience_host}; use the sign-in window, or copy the token "
                f"from a request made to {audience_host}")
    return None


def token_minutes_left(token: Optional[str]) -> Optional[int]:
    exp = (token_claims(token) or {}).get("exp")
    return int((exp - time.time()) // 60) if isinstance(exp, (int, float)) else None


class KeyStore:
    """file_id -> AES key, persisted as base64 in a JSON file kept apart from everything else."""

    def __init__(self, path: Optional[os.PathLike] = None):
        self.path = Path(path) if path else None
        self._keys: dict[str, bytes] = {}
        if self.path and self.path.exists():
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            for fid, b64 in raw.get("keys", {}).items():
                self._put(fid, base64.b64decode(b64))

    def _put(self, file_id: str, key: bytes) -> None:
        self._keys[file_id] = key
        SecretFilter.register(base64.b64encode(key).decode("ascii"))
        SecretFilter.register(key.hex())

    def get(self, file_id: str) -> Optional[bytes]:
        return self._keys.get(file_id)

    def __contains__(self, file_id: str) -> bool:
        return file_id in self._keys

    def __len__(self) -> int:
        return len(self._keys)

    def add(self, file_id: str, key: bytes) -> None:
        self._put(file_id, key)

    def save(self) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        payload = {"warning": "SECRET: per-file decryption keys. Do not share or commit.",
                   "keys": {fid: base64.b64encode(k).decode("ascii") for fid, k in self._keys.items()}}
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        os.replace(tmp, self.path)

    def import_raw(self, path: os.PathLike) -> int:
        """Import keys from a JSON mapping {file_id: base64-or-hex key} (e.g. exported elsewhere)."""
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        raw = raw.get("keys", raw)
        n = 0
        for fid, val in raw.items():
            try:
                key = bytes.fromhex(val) if len(val) == 32 else base64.b64decode(val)
            except ValueError:
                continue
            if len(key) == 16:
                self._put(fid, key)
                n += 1
        return n


def obtain_token(token_file: Optional[str] = None, prompt: bool = True) -> Optional[str]:
    """Bearer token from TDRT_TESLA_TOKEN, a file, or a hidden prompt (in that order)."""
    token = os.environ.get(TOKEN_ENV)
    if not token and token_file:
        token = Path(token_file).read_text(encoding="utf-8").strip()
    if not token and prompt:
        token = getpass.getpass("Tesla dashcam bearer token (input hidden): ").strip()
    token = normalise_token(token)
    SecretFilter.register(token)
    return token


class TeslaKeyClient:
    """Client for the key endpoint used by dashcam.tesla.com (owner's bearer token required)."""

    def __init__(self, token: str, base_url: str = TESLA_DASHCAM_BASE, batch_size: int = 20,
                 timeout: float = 30.0, allow_non_tesla_host: bool = False):
        parsed = urllib.parse.urlparse(base_url)
        host = parsed.hostname or ""
        tesla_host = parsed.scheme == "https" and (host == "tesla.com" or host.endswith(".tesla.com"))
        if not allow_non_tesla_host and not tesla_host:
            raise ValueError("key requests are only sent to https://*.tesla.com")
        token = normalise_token(token)
        SecretFilter.register(token)
        if not token:
            raise AuthError("no token supplied")
        problem = token_problem(token, host if tesla_host else None)
        if problem:
            raise AuthError(problem)
        self._token = token
        self.base_url = base_url.rstrip("/")
        self.batch_size = max(1, batch_size)
        self.timeout = timeout

    def _post(self, items: list[dict]) -> dict:
        body = json.dumps({"items": items}).encode("utf-8")
        req = urllib.request.Request(
            self.base_url + DECRYPT_BATCH_PATH, data=body, method="POST",
            headers={"Authorization": f"Bearer {self._token}", "Content-Type": "application/json",
                     "Accept": "application/json", "Origin": self.base_url, "Referer": self.base_url + "/"})
        for attempt in range(4):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as e:
                if e.code in (401, 403):
                    raise AuthError(f"Tesla rejected the token (HTTP {e.code}); sign in again and "
                                    "supply a fresh token") from None
                if e.code in (429, 500, 502, 503, 504) and attempt < 3:
                    time.sleep(2 ** attempt * 2)
                    continue
                raise KeyServiceError(f"key service returned HTTP {e.code}") from None
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
                if attempt < 3:
                    time.sleep(2 ** attempt)
                    continue
                raise KeyServiceError(f"key service unreachable: {e}") from None
        raise KeyServiceError("key service request failed")

    def fetch(self, items: Iterable[dict], progress=None) -> dict[str, dict]:
        """items -> {file_id: {'key': bytes} | {'error': str}}"""
        items = list(items)
        out: dict[str, dict] = {}
        for i in range(0, len(items), self.batch_size):
            batch = items[i:i + self.batch_size]
            data = self._post(batch)
            for r in data.get("results", []):
                fid = r.get("id")
                if not fid:
                    continue
                if r.get("error") or not r.get("key"):
                    out[fid] = {"error": str(r.get("error") or "no key returned")}
                    continue
                try:
                    key = base64.b64decode(r["key"])
                except ValueError:
                    out[fid] = {"error": "undecodable key in response"}
                    continue
                if len(key) != 16:
                    out[fid] = {"error": f"unexpected key length {len(key)}"}
                    continue
                SecretFilter.register(r["key"])
                out[fid] = {"key": key}
            for it in batch:
                out.setdefault(it["id"], {"error": "no result returned for this file"})
            if progress:
                progress(min(i + self.batch_size, len(items)), len(items))
        return out
