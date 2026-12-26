"""Made-up access tokens shaped like the ones Tesla issues (a JWT). They are signed by nobody."""
from __future__ import annotations

import base64
import json
import time


def fake_jwt(expires_in: int = 3600, audience: tuple = ("https://auth.tesla.com/oauth2/v3/userinfo",
                                                        "https://dashcam.tesla.com/")) -> str:
    def enc(obj) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
    claims = {"aud": list(audience), "azp": "dashcam", "exp": int(time.time()) + expires_in, "sub": "synthetic"}
    return f"{enc({'alg': 'RS256', 'typ': 'JWT'})}.{enc(claims)}.bm90LWEtc2lnbmF0dXJl"
