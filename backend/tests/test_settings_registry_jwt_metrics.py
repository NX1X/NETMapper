"""Session lifetime and metrics token in the settings registry.

The contract under test:

* ``jwt_expire_minutes`` resolves stored, then env, then 60 (env first under
  NETMAPPER_SETTINGS_ENV_LOCK); the UI accepts 5 to 1440 only; a new token
  uses the resolved value.
* ``metrics_token`` is a secret: stored encrypted, never returned by the API,
  never written to the audit log, and cleared by an empty value.
* ``/metrics`` compares against the effective token (the stored value first,
  then env; env first under the lock) and fails closed when a stored token
  cannot be decrypted, even when env also sets one.
* Every change is audited with old and new values; a secret only as
  "set" / "not set".
"""

from __future__ import annotations

import json

import jwt
import pytest

from netmapper import settings_registry as sr

_TOKEN = "Stored-Metrics-Token-0123456789abcdef"
_ENV_TOKEN = "Env-Metrics-Token-fedcba9876543210"


def _csrf_headers(client, auth_headers):
    csrf_cookie = client.cookies.get("csrf_token")
    if csrf_cookie:
        return {**auth_headers, "X-CSRF-Token": csrf_cookie}
    return dict(auth_headers)


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.delenv("NETMAPPER_JWT_EXPIRE_MINUTES", raising=False)
    monkeypatch.delenv("NETMAPPER_METRICS_TOKEN", raising=False)
    monkeypatch.delenv(sr.SETTINGS_ENV_LOCK_VAR, raising=False)
    sr.invalidate_cache()
    yield
    sr.invalidate_cache()


def _put(client, auth_headers, values):
    return client.put(
        "/admin/settings",
        json={"values": values},
        headers=_csrf_headers(client, auth_headers),
    )


def _audit_rows(db):
    from netmapper.database import AuditLog

    db.expire_all()
    return (
        db.query(AuditLog)
        .filter(AuditLog.action == "settings.update")
        .order_by(AuditLog.id.asc())
        .all()
    )


# ---------------------------------------------------------------------------
# Session lifetime
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestJwtExpireRegistry:
    def test_registered_with_bounds(self):
        s = sr.BY_KEY["jwt_expire_minutes"]
        assert s.env == "NETMAPPER_JWT_EXPIRE_MINUTES"
        assert (s.default, s.minimum, s.maximum) == (60, 5, 1440)
        assert not s.secret

    def test_default_is_60(self):
        assert sr.resolve("jwt_expire_minutes") == (60, "default")

    def test_stored_wins_over_env(self, test_db, monkeypatch):
        sr.set_values(test_db, {"jwt_expire_minutes": 30})
        test_db.commit()
        assert sr.resolve("jwt_expire_minutes", test_db) == (30, "database")
        monkeypatch.setenv("NETMAPPER_JWT_EXPIRE_MINUTES", "120")
        assert sr.resolve("jwt_expire_minutes", test_db) == (30, "database")

    def test_env_wins_over_stored_under_the_lock(self, test_db, monkeypatch):
        sr.set_values(test_db, {"jwt_expire_minutes": 30})
        test_db.commit()
        monkeypatch.setenv("NETMAPPER_JWT_EXPIRE_MINUTES", "120")
        monkeypatch.setenv(sr.SETTINGS_ENV_LOCK_VAR, "true")
        assert sr.resolve("jwt_expire_minutes", test_db) == (120, "env")

    @pytest.mark.parametrize("bad", [4, 0, -1, 1441, 100000])
    def test_api_rejects_out_of_bounds(self, test_db, bad):
        with pytest.raises(sr.SettingError):
            sr.set_values(test_db, {"jwt_expire_minutes": bad})

    @pytest.mark.parametrize("ok", [5, 1440])
    def test_api_accepts_the_bounds(self, test_db, ok):
        assert sr.set_values(test_db, {"jwt_expire_minutes": ok}) == {
            "jwt_expire_minutes": ok
        }

    def test_env_out_of_bounds_is_clamped(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_JWT_EXPIRE_MINUTES", "1")
        assert sr.resolve("jwt_expire_minutes") == (5, "env")
        monkeypatch.setenv("NETMAPPER_JWT_EXPIRE_MINUTES", "99999")
        assert sr.resolve("jwt_expire_minutes") == (1440, "env")

    def test_new_token_uses_the_resolved_lifetime(self, monkeypatch):
        from netmapper import security

        monkeypatch.setenv("NETMAPPER_JWT_EXPIRE_MINUTES", "15")
        assert security._access_token_expire_minutes() == 15
        token = security.create_access_token(subject="someone", role="viewer")
        claims = jwt.decode(token, options={"verify_signature": False})
        lifetime = claims["exp"] - claims["iat"]
        assert 15 * 60 - 2 <= lifetime <= 15 * 60 + 2


@pytest.mark.integration
class TestJwtExpireApi:
    def test_put_and_audit_old_and_new(self, client, auth_headers, test_db):
        res = _put(client, auth_headers, {"jwt_expire_minutes": 30})
        assert res.status_code == 200, res.text
        row = next(
            r for r in res.json()["settings"] if r["key"] == "jwt_expire_minutes"
        )
        assert (row["value"], row["source"]) == (30, "database")

        res = _put(client, auth_headers, {"jwt_expire_minutes": 45})
        assert res.status_code == 200, res.text
        last = _audit_rows(test_db)[-1]
        assert last.context["changes"] == [
            {"setting": "jwt_expire_minutes", "old": "30", "new": "45"}
        ]
        assert last.context["values"] == {"jwt_expire_minutes": "45"}

    def test_put_out_of_bounds_is_400(self, client, auth_headers):
        res = _put(client, auth_headers, {"jwt_expire_minutes": 1441})
        assert res.status_code == 400
        assert "jwt_expire_minutes" in res.json()["detail"]

    def test_env_set_is_writable(self, client, auth_headers, monkeypatch, test_db):
        monkeypatch.setenv("NETMAPPER_JWT_EXPIRE_MINUTES", "90")
        res = _put(client, auth_headers, {"jwt_expire_minutes": 30})
        assert res.status_code == 200, res.text
        row = next(
            r for r in res.json()["settings"] if r["key"] == "jwt_expire_minutes"
        )
        assert (row["value"], row["source"], row["env_value"]) == (30, "database", 90)
        # The audit row's old value is the env value that was in force.
        assert _audit_rows(test_db)[-1].context["changes"] == [
            {"setting": "jwt_expire_minutes", "old": "90", "new": "30"}
        ]

    def test_env_pinned_is_refused_under_the_lock(
        self, client, auth_headers, monkeypatch
    ):
        monkeypatch.setenv("NETMAPPER_JWT_EXPIRE_MINUTES", "90")
        monkeypatch.setenv(sr.SETTINGS_ENV_LOCK_VAR, "true")
        res = _put(client, auth_headers, {"jwt_expire_minutes": 30})
        assert res.status_code == 400
        assert "NETMAPPER_JWT_EXPIRE_MINUTES" in res.json()["detail"]

    def test_viewer_cannot_change_it(self, client, viewer_headers):
        res = client.put(
            "/admin/settings",
            json={"values": {"jwt_expire_minutes": 30}},
            headers=viewer_headers,
        )
        assert res.status_code in (401, 403)


# ---------------------------------------------------------------------------
# Metrics token: storage
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestMetricsTokenStorage:
    def test_registered_as_secret(self):
        s = sr.BY_KEY["metrics_token"]
        assert s.secret
        assert s.env == "NETMAPPER_METRICS_TOKEN"
        assert s.default is None

    def test_stored_encrypted(self, test_db):
        from netmapper.database import SystemSettings

        written = sr.set_values(test_db, {"metrics_token": _TOKEN})
        test_db.commit()
        assert written == {"metrics_token": "set"}
        row = (
            test_db.query(SystemSettings)
            .filter(SystemSettings.key == "metrics_token")
            .one()
        )
        assert row.value and _TOKEN not in row.value
        assert sr.resolve_secret("metrics_token", test_db) == (_TOKEN, "database")

    def test_stored_wins_over_env(self, test_db, monkeypatch):
        sr.set_values(test_db, {"metrics_token": _TOKEN})
        test_db.commit()
        monkeypatch.setenv("NETMAPPER_METRICS_TOKEN", _ENV_TOKEN)
        assert sr.resolve_secret("metrics_token", test_db) == (_TOKEN, "database")

    def test_env_used_when_nothing_is_stored(self, test_db, monkeypatch):
        monkeypatch.setenv("NETMAPPER_METRICS_TOKEN", _ENV_TOKEN)
        assert sr.resolve_secret("metrics_token", test_db) == (_ENV_TOKEN, "env")

    def test_env_wins_over_stored_under_the_lock(self, test_db, monkeypatch):
        sr.set_values(test_db, {"metrics_token": _TOKEN})
        test_db.commit()
        monkeypatch.setenv("NETMAPPER_METRICS_TOKEN", _ENV_TOKEN)
        monkeypatch.setenv(sr.SETTINGS_ENV_LOCK_VAR, "true")
        assert sr.resolve_secret("metrics_token", test_db) == (_ENV_TOKEN, "env")

    def test_undecryptable_row_fails_closed_even_with_env_set(
        self, test_db, monkeypatch
    ):
        """A stored token may exist to replace a leaked env token: never fall back."""
        from netmapper.database import SystemSettings

        monkeypatch.setenv("NETMAPPER_METRICS_TOKEN", _ENV_TOKEN)
        test_db.add(SystemSettings(key="metrics_token", value="not-a-fernet-token"))
        test_db.commit()
        assert sr.resolve_secret("metrics_token", test_db) == (None, "unreadable")

    def test_unreadable_store_fails_closed_even_with_env_set(self, monkeypatch):
        class _Broken:
            def query(self, *_a, **_k):
                raise RuntimeError("database is down")

            def rollback(self):
                pass

        monkeypatch.setenv("NETMAPPER_METRICS_TOKEN", _ENV_TOKEN)
        assert sr.resolve_secret("metrics_token", _Broken()) == (None, "unreadable")

    def test_clear_with_env_set_reports_set(self, test_db, monkeypatch):
        """After a clear the env token is in force, so the audit value is "set"."""
        sr.set_values(test_db, {"metrics_token": _TOKEN})
        test_db.commit()
        monkeypatch.setenv("NETMAPPER_METRICS_TOKEN", _ENV_TOKEN)
        assert sr.set_values(test_db, {"metrics_token": None}) == {
            "metrics_token": "set"
        }
        test_db.commit()
        assert sr.resolve_secret("metrics_token", test_db) == (_ENV_TOKEN, "env")

    def test_short_env_token_still_honoured(self, monkeypatch):
        """The UI shape check must never drop an env token: that would open /metrics."""
        monkeypatch.setenv("NETMAPPER_METRICS_TOKEN", "short")
        assert sr.resolve_secret("metrics_token") == ("short", "env")

    def test_empty_value_clears(self, test_db):
        sr.set_values(test_db, {"metrics_token": _TOKEN})
        test_db.commit()
        assert sr.set_values(test_db, {"metrics_token": ""}) == {
            "metrics_token": "not set"
        }
        test_db.commit()
        assert sr.resolve_secret("metrics_token", test_db) == (None, "default")

    @pytest.mark.parametrize("bad", ["too-short", "has a space in it 1234", "x" * 257])
    def test_bad_shape_rejected_without_echo(self, test_db, bad):
        with pytest.raises(sr.SettingError) as exc:
            sr.set_values(test_db, {"metrics_token": bad})
        assert bad not in str(exc.value)

    def test_undecryptable_row_is_unreadable(self, test_db):
        from netmapper.database import SystemSettings

        test_db.add(SystemSettings(key="metrics_token", value="not-a-fernet-token"))
        test_db.commit()
        assert sr.resolve_secret("metrics_token", test_db) == (None, "unreadable")
        assert sr.audit_value("metrics_token", test_db) == "set"

    def test_describe_never_returns_the_value(self, test_db):
        sr.set_values(test_db, {"metrics_token": _TOKEN})
        test_db.commit()
        row = next(r for r in sr.describe_all(test_db) if r["key"] == "metrics_token")
        assert row["secret"] is True
        assert row["is_set"] is True
        assert row["value"] is None and row["default"] is None
        assert _TOKEN not in json.dumps(row, default=str)


# ---------------------------------------------------------------------------
# Metrics token: API and audit
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestMetricsTokenApi:
    def test_secret_never_in_responses(self, client, auth_headers):
        res = _put(client, auth_headers, {"metrics_token": _TOKEN})
        assert res.status_code == 200, res.text
        assert _TOKEN not in res.text
        row = next(r for r in res.json()["settings"] if r["key"] == "metrics_token")
        assert row["is_set"] is True and row["value"] is None

        res = client.get("/admin/settings", headers=auth_headers)
        assert res.status_code == 200
        assert _TOKEN not in res.text

    def test_secret_never_in_audit_log(self, client, auth_headers, test_db):
        assert _put(client, auth_headers, {"metrics_token": _TOKEN}).status_code == 200
        second = _TOKEN + "-rotated"
        assert _put(client, auth_headers, {"metrics_token": second}).status_code == 200
        assert _put(client, auth_headers, {"metrics_token": ""}).status_code == 200

        rows = _audit_rows(test_db)
        assert len(rows) == 3
        dumped = json.dumps([r.context for r in rows], default=str)
        assert _TOKEN not in dumped and second not in dumped
        change = {"setting": "metrics_token"}
        assert rows[0].context["changes"] == [
            {**change, "old": "not set", "new": "set"}
        ]
        assert rows[1].context["changes"] == [{**change, "old": "set", "new": "set"}]
        assert rows[2].context["changes"] == [
            {**change, "old": "set", "new": "not set"}
        ]
        assert all(r.actor_username == "test-admin" for r in rows)

        res = client.get("/audit-log", headers=auth_headers)
        if res.status_code == 200:
            assert _TOKEN not in res.text and second not in res.text

    def test_bad_token_400_without_echo(self, client, auth_headers):
        res = _put(client, auth_headers, {"metrics_token": "short-one"})
        assert res.status_code == 400
        assert "short-one" not in res.text

    def test_env_set_can_be_replaced(self, client, auth_headers, monkeypatch):
        monkeypatch.setenv("NETMAPPER_METRICS_TOKEN", _ENV_TOKEN)
        res = _put(client, auth_headers, {"metrics_token": _TOKEN})
        assert res.status_code == 200, res.text
        assert _ENV_TOKEN not in res.text and _TOKEN not in res.text
        row = next(r for r in res.json()["settings"] if r["key"] == "metrics_token")
        assert row["pinned_by_env"] is False and row["is_set"] is True
        assert row["env_set"] is True and row["env_value"] is None
        assert row["source"] == "database"

    def test_env_pinned_is_refused_under_the_lock(
        self, client, auth_headers, monkeypatch
    ):
        monkeypatch.setenv("NETMAPPER_METRICS_TOKEN", _ENV_TOKEN)
        monkeypatch.setenv(sr.SETTINGS_ENV_LOCK_VAR, "true")
        res = _put(client, auth_headers, {"metrics_token": _TOKEN})
        assert res.status_code == 400
        assert _ENV_TOKEN not in res.text
        res = client.get("/admin/settings", headers=auth_headers)
        row = next(r for r in res.json()["settings"] if r["key"] == "metrics_token")
        assert row["pinned_by_env"] is True and row["is_set"] is True
        assert _ENV_TOKEN not in res.text

    def test_viewer_cannot_set_it(self, client, viewer_headers):
        res = client.put(
            "/admin/settings",
            json={"values": {"metrics_token": _TOKEN}},
            headers=viewer_headers,
        )
        assert res.status_code in (401, 403)


# ---------------------------------------------------------------------------
# /metrics uses the effective token
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.metrics
class TestMetricsGateWithStoredToken:
    def _store(self, test_db, token=_TOKEN):
        sr.set_values(test_db, {"metrics_token": token})
        test_db.commit()

    def test_open_when_nothing_is_set(self, client):
        assert client.get("/metrics").status_code == 200

    def test_stored_token_requires_bearer(self, client, test_db):
        self._store(test_db)
        assert client.get("/metrics").status_code == 401
        bad = client.get("/metrics", headers={"Authorization": "Bearer wrong-token"})
        assert bad.status_code == 401
        ok = client.get("/metrics", headers={"Authorization": f"Bearer {_TOKEN}"})
        assert ok.status_code == 200

    def test_stored_token_beats_env(self, client, test_db, monkeypatch):
        """A token saved in the UI replaces the env token, for example a leaked one."""
        self._store(test_db)
        monkeypatch.setenv("NETMAPPER_METRICS_TOKEN", _ENV_TOKEN)
        env = client.get("/metrics", headers={"Authorization": f"Bearer {_ENV_TOKEN}"})
        assert env.status_code == 401
        stored = client.get("/metrics", headers={"Authorization": f"Bearer {_TOKEN}"})
        assert stored.status_code == 200

    def test_env_token_beats_stored_under_the_lock(self, client, test_db, monkeypatch):
        self._store(test_db)
        monkeypatch.setenv("NETMAPPER_METRICS_TOKEN", _ENV_TOKEN)
        monkeypatch.setenv(sr.SETTINGS_ENV_LOCK_VAR, "true")
        stored = client.get("/metrics", headers={"Authorization": f"Bearer {_TOKEN}"})
        assert stored.status_code == 401
        env = client.get("/metrics", headers={"Authorization": f"Bearer {_ENV_TOKEN}"})
        assert env.status_code == 200

    def test_undecryptable_token_fails_closed_with_env_set(
        self, client, test_db, monkeypatch
    ):
        from netmapper.database import SystemSettings

        monkeypatch.setenv("NETMAPPER_METRICS_TOKEN", _ENV_TOKEN)
        test_db.add(SystemSettings(key="metrics_token", value="garbage-not-fernet"))
        test_db.commit()
        env = client.get("/metrics", headers={"Authorization": f"Bearer {_ENV_TOKEN}"})
        assert env.status_code == 401

    def test_cleared_token_opens_again(self, client, test_db):
        self._store(test_db)
        sr.set_values(test_db, {"metrics_token": ""})
        test_db.commit()
        assert client.get("/metrics").status_code == 200

    def test_undecryptable_token_fails_closed(self, client, test_db):
        from netmapper.database import SystemSettings

        test_db.add(SystemSettings(key="metrics_token", value="garbage-not-fernet"))
        test_db.commit()
        assert client.get("/metrics").status_code == 401
        res = client.get(
            "/metrics", headers={"Authorization": "Bearer garbage-not-fernet"}
        )
        assert res.status_code == 401

    def test_non_ascii_header_is_401_not_500(self, client, test_db):
        self._store(test_db)
        res = client.get(
            "/metrics", headers={"Authorization": "Bearer töken".encode("utf-8")}
        )
        assert res.status_code == 401
