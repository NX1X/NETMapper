"""Tests for JWT revocation (jti claim + revoked_tokens table + logout).

Covers:

* ``create_access_token`` mints a `jti` on every call and the values are
  unique across calls.
* A token whose ``jti`` is present in `revoked_tokens` is rejected with
  401 by `/auth/me` (the simplest authenticated endpoint).
* `POST /auth/logout` writes the token's `jti` to `revoked_tokens`
  with the expected `expires_at` + `actor_username` + `reason="logout"`.
* `POST /auth/logout` is idempotent: a second call does not error
  and does not add a duplicate row.
* Legacy tokens issued before revocation support (no `jti` claim) still authenticate cleanly - the
  revocation lookup is skipped when `jti` is absent.
"""

from __future__ import annotations

import jwt as pyjwt
import pytest

from netmapper.database import RevokedToken, User
from netmapper.security import (
    JWT_ALGORITHM,
    _jwt_secret,
    create_access_token,
    decode_access_token,
    hash_password,
)


def _make_admin(db, username="alice", password="OriginalPass123!"):
    u = User(
        username=username,
        hashed_password=hash_password(password),
        role="admin",
        is_active=True,
        is_superuser=True,
        must_change_password=False,
    )
    db.add(u)
    db.commit()
    db.refresh(u)
    return u


def _login(client, username, password):
    r = client.post(
        "/auth/login/json",
        json={"username": username, "password": password},
    )
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


# ---------------------------------------------------------------- jti minting


@pytest.mark.unit
class TestJtiMinting:
    def test_token_carries_jti(self):
        token = create_access_token(subject="alice", role="admin")
        claims = decode_access_token(token)
        assert claims is not None
        assert "jti" in claims
        # secrets.token_urlsafe(16) -> 22 chars from 128 bits entropy
        assert isinstance(claims["jti"], str)
        assert len(claims["jti"]) >= 16

    def test_each_token_unique_jti(self):
        t1 = create_access_token(subject="alice", role="admin")
        t2 = create_access_token(subject="alice", role="admin")
        c1 = decode_access_token(t1)
        c2 = decode_access_token(t2)
        assert c1["jti"] != c2["jti"]


# -------------------------------------------- revocation lookup in get_current_user


@pytest.mark.integration
class TestRevokedTokenRejection:
    def test_revoked_token_returns_401(self, client, test_db):
        _make_admin(test_db, "alice", "OriginalPass123!")
        token = _login(client, "alice", "OriginalPass123!")
        claims = decode_access_token(token)
        jti = claims["jti"]

        # Stuff the jti into the revocation list directly.
        from datetime import datetime, timedelta, timezone

        test_db.add(
            RevokedToken(
                jti=jti,
                expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
                actor_username="alice",
                reason="test-revocation",
            )
        )
        test_db.commit()

        # /auth/me should now reject the token.
        r = client.get(
            "/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 401

    def test_legacy_token_without_jti_still_authenticates(self, client, test_db):
        """Hand-craft a token WITHOUT a jti claim and ensure it works.

        This protects the upgrade boundary: sessions issued before revocation
        support
        do not carry a jti and we don't want to invalidate them all on
        the day the migration lands.
        """
        _make_admin(test_db, "bob", "OriginalPass123!")

        from datetime import datetime, timedelta, timezone

        now = datetime.now(timezone.utc)
        payload = {
            "sub": "bob",
            "role": "admin",
            # Float seconds, like create_access_token: pyjwt would cut a
            # datetime to whole seconds, which falls before the new user's
            # tokens_valid_after (set at insert, with microseconds).
            "iat": now.timestamp(),
            "exp": now + timedelta(minutes=60),
            # NO jti
        }
        token = pyjwt.encode(payload, _jwt_secret(), algorithm=JWT_ALGORITHM)

        r = client.get(
            "/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert r.status_code == 200
        assert r.json()["username"] == "bob"


# ------------------------------------------------------------- /auth/logout


@pytest.mark.integration
class TestLogoutEndpoint:
    def test_logout_writes_revoked_token_row(self, client, test_db):
        _make_admin(test_db, "alice", "OriginalPass123!")
        token = _login(client, "alice", "OriginalPass123!")
        claims = decode_access_token(token)
        jti = claims["jti"]

        r = client.post(
            "/auth/logout",
            headers={"Authorization": f"Bearer {token}"},
        )
        # logout returns 204 No Content (idempotent by design)
        assert r.status_code == 204, r.text

        row = test_db.query(RevokedToken).filter(RevokedToken.jti == jti).first()
        assert row is not None
        assert row.actor_username == "alice"
        assert row.reason == "logout"

    def test_logout_invalidates_subsequent_requests(self, client, test_db):
        _make_admin(test_db, "alice", "OriginalPass123!")
        token = _login(client, "alice", "OriginalPass123!")

        # Before logout, /auth/me works.
        r = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200

        # Logout.
        r = client.post(
            "/auth/logout",
            headers={"Authorization": f"Bearer {token}"},
        )
        # logout returns 204
        assert r.status_code == 204

        # After logout, the same token is rejected.
        r = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 401

    def test_logout_is_idempotent(self, client, test_db):
        _make_admin(test_db, "alice", "OriginalPass123!")
        token = _login(client, "alice", "OriginalPass123!")
        claims = decode_access_token(token)
        jti = claims["jti"]

        # First call.
        r1 = client.post(
            "/auth/logout",
            headers={"Authorization": f"Bearer {token}"},
        )
        # both calls return 204 (idempotent)
        assert r1.status_code == 204

        r2 = client.post(
            "/auth/logout",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert (
            r2.status_code == 204
        )  # second call also 204 (already revoked, skips dup row)

        rows = test_db.query(RevokedToken).filter(RevokedToken.jti == jti).all()
        assert len(rows) == 1

    def test_logout_without_session_returns_204(self, client):
        r = client.post("/auth/logout")
        # logout is idempotent - no session -> 204 (cookies cleared, nothing to revoke)
        assert r.status_code == 204
