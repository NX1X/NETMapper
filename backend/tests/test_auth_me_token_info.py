"""GET /auth/me reports how the request authenticated.

A login session returns ``auth_method == "session"`` and null token fields.
An API token returns ``auth_method == "api_token"`` with the token's scopes,
name and expiry. The token value and its hash never appear in the response.

Every token test clears the TestClient cookie jar first: a cookie wins over
a Bearer header, so a leftover login cookie would hide the token.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from netmapper.api_tokens import generate_token, hash_token
from netmapper.database import ApiToken, User

pytestmark = [pytest.mark.integration, pytest.mark.api_tokens, pytest.mark.auth]

_TOKEN_FIELDS = ("token_scopes", "token_name", "token_expires_at")


def _store_token(
    db, user: User, scope: str, name: str, expires_at: datetime | None = None
) -> tuple[str, str]:
    """Insert an ApiToken row and return (plaintext, token_hash)."""
    plaintext, prefix = generate_token()
    token_hash = hash_token(plaintext)
    db.add(
        ApiToken(
            user_id=user.id,
            name=name,
            token_hash=token_hash,
            token_prefix=prefix,
            scope=scope,
            expires_at=expires_at,
        )
    )
    db.commit()
    return plaintext, token_hash


def _me_with_token(client, plaintext: str):
    client.cookies.clear()
    return client.get("/auth/me", headers={"Authorization": f"Bearer {plaintext}"})


def test_session_bearer_reports_session(client, auth_headers):
    resp = client.get("/auth/me", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["username"] == "test-admin"
    assert body["auth_method"] == "session"
    for field in _TOKEN_FIELDS:
        assert body[field] is None


def test_session_cookie_reports_session(client, admin_user, monkeypatch):
    # Without the Secure flag the TestClient sends cookies to http://testserver.
    monkeypatch.setenv("NETMAPPER_COOKIE_SECURE", "false")
    resp = client.post(
        "/auth/login", data={"username": "test-admin", "password": "admin-pw"}
    )
    assert resp.status_code == 200, resp.text
    # The login set the access_token cookie; send no Authorization header.
    resp = client.get("/auth/me")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["auth_method"] == "session"
    for field in _TOKEN_FIELDS:
        assert body[field] is None


def test_api_token_reports_scope_name_and_expiry(client, test_db, admin_user):
    expires_at = (datetime.now(timezone.utc) + timedelta(days=30)).replace(
        tzinfo=None, microsecond=0
    )
    plaintext, token_hash = _store_token(
        test_db, admin_user, "read", "ci-agent", expires_at=expires_at
    )

    resp = _me_with_token(client, plaintext)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["username"] == "test-admin"
    assert body["auth_method"] == "api_token"
    assert body["token_scopes"] == ["read"]
    assert body["token_name"] == "ci-agent"
    # Naive UTC in the database, an explicit UTC offset on the wire.
    assert body["token_expires_at"] == expires_at.isoformat() + "Z"
    # The user's role permissions are still reported.
    assert body["permissions"]

    # Never the secret, never its hash, never the stored prefix.
    raw = resp.text
    assert plaintext not in raw
    assert token_hash not in raw
    assert plaintext[:12] not in raw
    assert plaintext[4:12] not in raw
    assert "token_hash" not in body
    assert "plaintext_token" not in body


def test_api_token_without_expiry_and_sorted_scopes(client, test_db, admin_user):
    plaintext, _ = _store_token(test_db, admin_user, "write read", "deploy-bot")

    body = _me_with_token(client, plaintext).json()
    assert body["auth_method"] == "api_token"
    assert body["token_scopes"] == ["read", "write"]
    assert body["token_name"] == "deploy-bot"
    assert body["token_expires_at"] is None


def test_session_after_token_request_does_not_leak_token_info(
    client, test_db, admin_user, auth_headers
):
    """Token metadata is per request: a later session request sees none."""
    plaintext, _ = _store_token(test_db, admin_user, "read", "one-off")
    assert _me_with_token(client, plaintext).json()["auth_method"] == "api_token"

    body = client.get("/auth/me", headers=auth_headers).json()
    assert body["auth_method"] == "session"
    for field in _TOKEN_FIELDS:
        assert body[field] is None
