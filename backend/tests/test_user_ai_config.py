"""test_user_ai_config.py - Tests for the MCP/AI credential store.

Covers:
  - GET /me/ai-configs: 401 without auth; user only sees own configs.
  - POST /me/ai-configs: 401 without auth; provider whitelist; api_key
    never in response; duplicate provider rejected; audit row written.
  - PATCH /me/ai-configs/{id}: 401/404 without auth; ownership enforced;
    api_key never in response; audit row written.
  - DELETE /me/ai-configs/{id}: 401/404 without auth; ownership enforced;
    audit row written.
  - A viewer cannot see an admin's configs (isolation).
  - api_key never leaks in any response or audit row.
"""

from __future__ import annotations

import pytest

from netmapper.database import AuditLog, User, UserAIConfig
from netmapper.security import hash_password

# ============================================
# Helpers
# ============================================


def _make_user(db, username: str, role: str = "operator") -> User:
    # Default role holds ai:query, which the AI config and conversation
    # routes require.
    user = User(
        username=username,
        hashed_password=hash_password("TestP@ss123!"),
        role=role,
        is_superuser=(role == "admin"),
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _token_for(client, username: str, password: str = "TestP@ss123!") -> str:
    resp = client.post(
        "/auth/login",
        data={"username": username, "password": password},
    )
    assert resp.status_code == 200, f"Login failed: {resp.text}"
    return resp.json()["access_token"]


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _create_config(
    db, user: User, provider="openai", api_key="sk-test-key"
) -> UserAIConfig:
    from datetime import datetime, timezone

    cfg = UserAIConfig(
        user_id=user.id,
        provider=provider,
        api_key=api_key,
        scope="read-only",
        is_active=True,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    db.add(cfg)
    db.commit()
    db.refresh(cfg)
    return cfg


# ============================================
# GET /me/ai-configs
# ============================================


@pytest.mark.integration
@pytest.mark.ai
class TestListAIConfigs:
    def test_401_without_auth(self, client):
        resp = client.get("/me/ai-configs")
        assert resp.status_code == 401

    def test_returns_empty_for_new_user(self, client, test_db):
        _make_user(test_db, "ai_list_user")
        token = _token_for(client, "ai_list_user")
        resp = client.get("/me/ai-configs", headers=_headers(token))
        assert resp.status_code == 200
        assert resp.json() == []

    def test_returns_own_configs_only(self, client, test_db):
        """User A cannot see user B's configs."""
        user_a = _make_user(test_db, "ai_user_a")
        user_b = _make_user(test_db, "ai_user_b")

        _create_config(test_db, user_a, provider="openai")
        _create_config(test_db, user_b, provider="anthropic")

        token_a = _token_for(client, "ai_user_a")
        resp = client.get("/me/ai-configs", headers=_headers(token_a))
        assert resp.status_code == 200
        body = resp.json()
        assert len(body) == 1
        assert body[0]["provider"] == "openai"

    def test_api_key_never_in_response(self, client, test_db):
        user = _make_user(test_db, "ai_key_check_user")
        _create_config(test_db, user, api_key="super-secret-key-never-expose")

        token = _token_for(client, "ai_key_check_user")
        resp = client.get("/me/ai-configs", headers=_headers(token))
        assert resp.status_code == 200
        body_str = str(resp.json())
        assert "super-secret-key-never-expose" not in body_str
        assert "api_key" not in resp.json()[0]
        # has_key should be True
        assert resp.json()[0]["has_key"] is True

    def test_has_key_false_when_empty(self, client, test_db):
        """has_key=False when the stored key is somehow empty (edge case)."""
        from datetime import datetime, timezone

        user = _make_user(test_db, "ai_haskey_false_user")
        # Bypass the ORM EncryptedString to directly test the logic path.
        # In practice this should not happen, but test the response builder.
        from netmapper.main import _ai_config_response

        row = UserAIConfig(
            id=9999,
            user_id=user.id,
            provider="local",
            api_key="",
            scope="read-only",
            is_active=True,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        result = _ai_config_response(row)
        assert result.has_key is False


# ============================================
# POST /me/ai-configs
# ============================================


@pytest.mark.integration
@pytest.mark.ai
class TestCreateAIConfig:
    def test_401_without_auth(self, client):
        resp = client.post(
            "/me/ai-configs",
            json={"provider": "openai", "api_key": "sk-x"},
        )
        assert resp.status_code == 401

    def test_invalid_provider_rejected(self, client, test_db):
        _make_user(test_db, "ai_create_inv_prov")
        token = _token_for(client, "ai_create_inv_prov")
        resp = client.post(
            "/me/ai-configs",
            json={"provider": "INVALID_PROVIDER", "api_key": "sk-x"},
            headers=_headers(token),
        )
        assert resp.status_code == 422
        assert "provider" in resp.json()["detail"]

    def test_create_returns_config_without_api_key(self, client, test_db):
        _make_user(test_db, "ai_create_happy")
        token = _token_for(client, "ai_create_happy")
        resp = client.post(
            "/me/ai-configs",
            json={"provider": "openai", "api_key": "sk-secret-test"},
            headers=_headers(token),
        )
        assert resp.status_code == 201, resp.text
        body = resp.json()
        assert body["provider"] == "openai"
        assert body["has_key"] is True
        assert "api_key" not in body
        assert "sk-secret-test" not in str(body)

    def test_duplicate_provider_rejected(self, client, test_db):
        user = _make_user(test_db, "ai_dup_user")
        _create_config(test_db, user, provider="openai")
        token = _token_for(client, "ai_dup_user")
        resp = client.post(
            "/me/ai-configs",
            json={"provider": "openai", "api_key": "sk-new"},
            headers=_headers(token),
        )
        assert resp.status_code == 409

    def test_audit_row_written_no_key(self, client, test_db):
        _make_user(test_db, "ai_audit_user")
        token = _token_for(client, "ai_audit_user")
        resp = client.post(
            "/me/ai-configs",
            json={"provider": "anthropic", "api_key": "ak-secret"},
            headers=_headers(token),
        )
        assert resp.status_code == 201
        test_db.expire_all()
        audit = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "user_ai_config.create")
            .order_by(AuditLog.id.desc())
            .first()
        )
        assert audit is not None
        # Key must never be in audit context.
        context_str = str(audit.context)
        assert "ak-secret" not in context_str
        assert "api_key" not in context_str or "***REDACTED***" in context_str

    def test_valid_providers_all_accepted(self, client, test_db):
        for i, provider in enumerate(["openai", "anthropic", "openrouter", "local"]):
            username = f"ai_prov_test_{i}"
            _make_user(test_db, username)
            token = _token_for(client, username)
            resp = client.post(
                "/me/ai-configs",
                json={"provider": provider, "api_key": f"key-{i}"},
                headers=_headers(token),
            )
            assert resp.status_code == 201, f"provider={provider} failed: {resp.text}"


# ============================================
# PATCH /me/ai-configs/{id}
# ============================================


@pytest.mark.integration
@pytest.mark.ai
class TestPatchAIConfig:
    def test_401_without_auth(self, client):
        resp = client.patch("/me/ai-configs/1", json={"model": "gpt-4o"})
        assert resp.status_code == 401

    def test_404_for_other_user_config(self, client, test_db):
        """A user cannot PATCH another user's config."""
        owner = _make_user(test_db, "ai_patch_owner")
        _make_user(test_db, "ai_patch_other")
        cfg = _create_config(test_db, owner, provider="openai")

        token_other = _token_for(client, "ai_patch_other")
        resp = client.patch(
            f"/me/ai-configs/{cfg.id}",
            json={"model": "gpt-4o"},
            headers=_headers(token_other),
        )
        assert resp.status_code == 404

    def test_patch_model_success(self, client, test_db):
        user = _make_user(test_db, "ai_patch_model_user")
        cfg = _create_config(test_db, user, provider="openai")
        token = _token_for(client, "ai_patch_model_user")
        resp = client.patch(
            f"/me/ai-configs/{cfg.id}",
            json={"model": "gpt-4o"},
            headers=_headers(token),
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["model"] == "gpt-4o"
        assert "api_key" not in body

    def test_patch_empty_body_returns_400(self, client, test_db):
        user = _make_user(test_db, "ai_patch_empty_user")
        cfg = _create_config(test_db, user)
        token = _token_for(client, "ai_patch_empty_user")
        resp = client.patch(
            f"/me/ai-configs/{cfg.id}",
            json={},
            headers=_headers(token),
        )
        assert resp.status_code == 400

    def test_patch_api_key_never_in_audit(self, client, test_db):
        user = _make_user(test_db, "ai_patch_audit_user")
        cfg = _create_config(test_db, user)
        token = _token_for(client, "ai_patch_audit_user")
        resp = client.patch(
            f"/me/ai-configs/{cfg.id}",
            json={"api_key": "new-secret-key"},
            headers=_headers(token),
        )
        assert resp.status_code == 200
        test_db.expire_all()
        audit = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "user_ai_config.update")
            .order_by(AuditLog.id.desc())
            .first()
        )
        assert audit is not None
        context_str = str(audit.context)
        assert "new-secret-key" not in context_str


# ============================================
# DELETE /me/ai-configs/{id}
# ============================================


@pytest.mark.integration
@pytest.mark.ai
class TestDeleteAIConfig:
    def test_401_without_auth(self, client):
        resp = client.delete("/me/ai-configs/1")
        assert resp.status_code == 401

    def test_404_for_other_user_config(self, client, test_db):
        owner = _make_user(test_db, "ai_del_owner")
        _make_user(test_db, "ai_del_other")
        cfg = _create_config(test_db, owner)

        token_other = _token_for(client, "ai_del_other")
        resp = client.delete(
            f"/me/ai-configs/{cfg.id}",
            headers=_headers(token_other),
        )
        assert resp.status_code == 404

    def test_delete_success_returns_204(self, client, test_db):
        user = _make_user(test_db, "ai_del_happy_user")
        cfg = _create_config(test_db, user)
        token = _token_for(client, "ai_del_happy_user")
        resp = client.delete(
            f"/me/ai-configs/{cfg.id}",
            headers=_headers(token),
        )
        assert resp.status_code == 204

        test_db.expire_all()
        assert (
            test_db.query(UserAIConfig).filter(UserAIConfig.id == cfg.id).first()
            is None
        )

    def test_delete_writes_audit(self, client, test_db):
        user = _make_user(test_db, "ai_del_audit_user")
        cfg = _create_config(test_db, user, provider="openrouter")
        token = _token_for(client, "ai_del_audit_user")
        client.delete(f"/me/ai-configs/{cfg.id}", headers=_headers(token))

        test_db.expire_all()
        audit = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "user_ai_config.delete")
            .order_by(AuditLog.id.desc())
            .first()
        )
        assert audit is not None
        assert audit.context["provider"] == "openrouter"

    def test_delete_404_for_missing_config(self, client, test_db):
        _make_user(test_db, "ai_del_404_user")
        token = _token_for(client, "ai_del_404_user")
        resp = client.delete("/me/ai-configs/99999", headers=_headers(token))
        assert resp.status_code == 404


# ============================================
# Cross-user isolation: viewer cannot see admin's configs
# ============================================


@pytest.mark.integration
@pytest.mark.ai
class TestUserIsolation:
    def test_viewer_cannot_see_admin_configs(self, client, test_db):
        admin = _make_user(test_db, "ai_iso_admin", role="admin")
        _make_user(test_db, "ai_iso_viewer", role="viewer")
        _create_config(test_db, admin, provider="openai")

        token_viewer = _token_for(client, "ai_iso_viewer")
        resp = client.get("/me/ai-configs", headers=_headers(token_viewer))
        assert resp.status_code == 200
        # Viewer has no configs of their own.
        assert resp.json() == []

    def test_scope_column_stored(self, client, test_db):
        """scope='read-only' is default and stored correctly."""
        _make_user(test_db, "ai_scope_user")
        token = _token_for(client, "ai_scope_user")
        resp = client.post(
            "/me/ai-configs",
            json={"provider": "openai", "api_key": "sk-scope-test"},
            headers=_headers(token),
        )
        assert resp.status_code == 201
        assert resp.json()["scope"] == "read-only"


# ============================================
# POST /me/ai-configs/{id}/test
# ============================================


@pytest.mark.integration
@pytest.mark.ai
class TestProbeAIConfig:
    def test_failed_probe_returns_generic_detail(
        self, client, test_db, monkeypatch, caplog
    ):
        """The provider error stays out of the response. It goes to the
        server log and to last_error, which the provider card shows."""
        from netmapper import ai_query

        async def _fail(**_kwargs):
            raise ai_query.AIQueryError("openai rejected the API key (401).")

        monkeypatch.setattr(ai_query, "run_query", _fail)
        user = _make_user(test_db, "ai_probe_fail")
        cfg = _create_config(test_db, user, provider="openai")
        token = _token_for(client, "ai_probe_fail")

        with caplog.at_level("WARNING"):
            resp = client.post(f"/me/ai-configs/{cfg.id}/test", headers=_headers(token))

        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["ok"] is False
        assert "rejected the API key" not in body["detail"]
        assert body["detail"].startswith("Connection test failed.")
        assert "rejected the API key" in caplog.text

        test_db.refresh(cfg)
        assert cfg.last_status == "error"
        assert "rejected the API key" in cfg.last_error
