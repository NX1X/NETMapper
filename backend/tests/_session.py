"""Cookie-session headers for tests.

Routes that grant credentials or privileges (API tokens, users, roles, 2FA)
need a cookie session: an API token or a bearer header gets 403 (see
``auth.require_cookie_session``). The TestClient does not send the Secure
login cookies over http://testserver, so tests send the session cookie and
a matching CSRF pair as explicit headers.
"""

from __future__ import annotations

_CSRF = "test-csrf-token"


def cookie_session(access_token: str, csrf: str = _CSRF) -> dict:
    """Headers that authenticate as the cookie session for ``access_token``
    (a login JWT) and pass the CSRF double-submit check. An empty ``csrf``
    uses a fixed test value."""
    csrf = csrf or _CSRF
    return {
        "Cookie": f"access_token={access_token}; csrf_token={csrf}",
        "X-CSRF-Token": csrf,
    }


def as_cookie_session(headers: dict) -> dict:
    """Turn ``{"Authorization": "Bearer <login JWT>", ...}`` into cookie
    session headers. Other headers are kept, except the CSRF header, which
    must match the CSRF cookie set here."""
    out = {
        k: v
        for k, v in headers.items()
        if k.lower() not in {"authorization", "x-csrf-token", "cookie"}
    }
    auth = headers.get("Authorization", "")
    token = auth[len("Bearer ") :] if auth.startswith("Bearer ") else auth
    out.update(cookie_session(token))
    return out
