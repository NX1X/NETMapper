"""AI assistant feature tests.

Conversation search - GET /me/ai-conversations/search
    Hits in both title + message body; recency sort; limit cap; empty
    query rejection (422 from min_length=1 validation).

HTML export - GET /me/ai-conversations/{id}/export.html
    Contains expected sections + message body; HTML-escapes injection
    attempts.

Suggest-action scope - scope enum + org-level toggle + system-prompt clause.
    The scope value is accepted; the org toggle gates it; the system prompt
    contains the recommendation block instructions when enabled.

Pinning - POST /me/ai-conversations/{id}/pin  and  /unpin
    Pin sets pinned_at; unpin clears it; list sorts pinned first;
    404 on unknown id.

Prompt templates - CRUD for AI prompt templates.
    Happy paths; user A cannot edit user B's template (403); scope=org
    requires admin.

Response cache - In-memory LRU cache for AI provider responses.
    Cache hit on identical prompt; miss on different temperature; TTL
    expiry; NETMAPPER_AI_CACHE_DISABLED=1 disables; /admin/ai-cache/stats
    returns correct shape; non-admin gets 403.
"""

# ruff: noqa: F841 - test functions bind `user = _make_user(...)` even
# when they only use the login token; the assignment documents intent
# and keeps the failure messages legible when something does start
# referencing the row.

from __future__ import annotations

import os
import time
import unittest.mock as mock
from datetime import datetime, timedelta, timezone
from typing import Optional

import pytest

from netmapper.database import (
    AIConversation,
    AIMessage,
    OrganizationSettings,
    User,
    UserAIConfig,
)
from netmapper.security import hash_password

# ---------------------------------------------------------------------------
# Helpers shared across test classes
# ---------------------------------------------------------------------------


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


def _login(client, username: str, password: str = "TestP@ss123!") -> str:
    resp = client.post("/auth/login", data={"username": username, "password": password})
    assert resp.status_code == 200, f"Login failed: {resp.text}"
    return resp.json()["access_token"]


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _make_ai_config(db, user: User, provider: str = "openai") -> UserAIConfig:
    cfg = UserAIConfig(
        user_id=user.id,
        provider=provider,
        api_key="sk-test",
        scope="read-only",
        is_active=True,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    db.add(cfg)
    db.commit()
    db.refresh(cfg)
    return cfg


def _make_conv(
    db,
    user: User,
    title: Optional[str] = None,
    pinned_at: Optional[datetime] = None,
    updated_at: Optional[datetime] = None,
) -> AIConversation:
    now = updated_at or datetime.now(timezone.utc)
    conv = AIConversation(
        user_id=user.id,
        title=title,
        provider="openai",
        model=None,
        created_at=now,
        updated_at=now,
        pinned_at=pinned_at,
    )
    db.add(conv)
    db.commit()
    db.refresh(conv)
    return conv


def _make_msg(db, conv: AIConversation, content: str, role: str = "user") -> AIMessage:
    msg = AIMessage(
        conversation_id=conv.id,
        role=role,
        content=content,
        tool_calls_json=None,
        created_at=datetime.now(timezone.utc),
    )
    db.add(msg)
    db.commit()
    db.refresh(msg)
    return msg


def _get_or_create_org(db) -> OrganizationSettings:
    row = db.query(OrganizationSettings).filter_by(id=1).first()
    if row is None:
        row = OrganizationSettings(id=1)
        db.add(row)
        db.commit()
        db.refresh(row)
    return row


# ===========================================================================
# Conversation search
# ===========================================================================


@pytest.mark.ai
class TestConversationSearch:
    """GET /me/ai-conversations/search."""

    def test_search_hit_in_title(self, client, test_db):
        user = _make_user(test_db, "aa1-user-a")
        token = _login(client, "aa1-user-a")
        _make_conv(test_db, user, title="Firewall config review")

        resp = client.get(
            "/me/ai-conversations/search",
            params={"q": "Firewall"},
            headers=_auth(token),
        )
        assert resp.status_code == 200
        data = resp.json()
        assert len(data) >= 1
        hit = next((r for r in data if r["matched_in"] == "title"), None)
        assert hit is not None
        assert "Firewall" in hit["snippet"]

    def test_search_hit_in_message_body(self, client, test_db):
        user = _make_user(test_db, "aa1-user-b")
        token = _login(client, "aa1-user-b")
        conv = _make_conv(test_db, user, title="General questions")
        _make_msg(test_db, conv, "How do I configure VLAN 100 on the core switch?")

        resp = client.get(
            "/me/ai-conversations/search",
            params={"q": "VLAN 100"},
            headers=_auth(token),
        )
        assert resp.status_code == 200
        data = resp.json()
        assert len(data) >= 1
        hit = next((r for r in data if r["matched_in"] == "message"), None)
        assert hit is not None
        assert "VLAN 100" in hit["snippet"]
        assert hit["message_id"] is not None

    def test_search_empty_query_rejected(self, client, test_db):
        """q= with no value should fail FastAPI validation (422)."""
        user = _make_user(test_db, "aa1-user-c")
        token = _login(client, "aa1-user-c")
        # Pass an empty string; min_length=1 should reject it.
        resp = client.get(
            "/me/ai-conversations/search",
            params={"q": ""},
            headers=_auth(token),
        )
        assert resp.status_code == 422

    def test_search_limit_cap(self, client, test_db):
        """Requesting limit > 100 should be capped / rejected by validation."""
        user = _make_user(test_db, "aa1-user-d")
        token = _login(client, "aa1-user-d")
        resp = client.get(
            "/me/ai-conversations/search",
            params={"q": "anything", "limit": 999},
            headers=_auth(token),
        )
        assert resp.status_code == 422

    def test_search_no_cross_user_leak(self, client, test_db):
        """User A's search must not return user B's conversations."""
        _make_user(test_db, "aa1-user-e")  # user_a is the searcher; only token used
        user_b = _make_user(test_db, "aa1-user-f")
        _make_conv(test_db, user_b, title="Private conversation secret")
        token_a = _login(client, "aa1-user-e")

        resp = client.get(
            "/me/ai-conversations/search",
            params={"q": "secret"},
            headers=_auth(token_a),
        )
        assert resp.status_code == 200
        data = resp.json()
        # Should be empty - the "secret" conversation belongs to user_b
        assert data == []

    def test_search_recency_sort(self, client, test_db):
        """Newer hits appear before older hits."""
        user = _make_user(test_db, "aa1-user-g")
        token = _login(client, "aa1-user-g")
        old_time = datetime.now(timezone.utc) - timedelta(days=5)
        new_time = datetime.now(timezone.utc)
        old_conv = _make_conv(test_db, user, title="bgp route old", updated_at=old_time)
        new_conv = _make_conv(test_db, user, title="bgp route new", updated_at=new_time)

        resp = client.get(
            "/me/ai-conversations/search",
            params={"q": "bgp route"},
            headers=_auth(token),
        )
        assert resp.status_code == 200
        data = resp.json()
        assert len(data) >= 2
        ids_in_order = [r["conversation_id"] for r in data]
        assert ids_in_order.index(new_conv.id) < ids_in_order.index(old_conv.id)

    def test_search_requires_auth(self, client, test_db):
        resp = client.get("/me/ai-conversations/search", params={"q": "anything"})
        assert resp.status_code == 401


# ===========================================================================
# HTML export
# ===========================================================================


@pytest.mark.ai
class TestHtmlExport:
    """GET /me/ai-conversations/{id}/export.html."""

    def test_export_contains_letterhead(self, client, test_db):
        user = _make_user(test_db, "aa2-user-a")
        token = _login(client, "aa2-user-a")
        conv = _make_conv(test_db, user, title="My Conversation")

        resp = client.get(
            f"/me/ai-conversations/{conv.id}/export.html",
            headers=_auth(token),
        )
        assert resp.status_code == 200
        assert "text/html" in resp.headers.get("content-type", "")
        body = resp.text
        assert "NETMapper" in body
        assert "AI Conversation Export" in body
        # Style-language fonts, with system fallbacks for offline viewing.
        assert '"Source Sans 3", system-ui' in body
        assert '"IBM Plex Mono", ui-monospace' in body

    def test_export_contains_message_content(self, client, test_db):
        user = _make_user(test_db, "aa2-user-b")
        token = _login(client, "aa2-user-b")
        conv = _make_conv(test_db, user, title="Chat export test")
        _make_msg(test_db, conv, "How do I reset the BGP session?")

        resp = client.get(
            f"/me/ai-conversations/{conv.id}/export.html",
            headers=_auth(token),
        )
        assert resp.status_code == 200
        assert "How do I reset the BGP session?" in resp.text

    def test_export_html_escapes_injection(self, client, test_db):
        """Message content with HTML special chars must be escaped."""
        user = _make_user(test_db, "aa2-user-c")
        token = _login(client, "aa2-user-c")
        conv = _make_conv(test_db, user, title="XSS test")
        _make_msg(test_db, conv, '<script>alert("xss")</script>')

        resp = client.get(
            f"/me/ai-conversations/{conv.id}/export.html",
            headers=_auth(token),
        )
        assert resp.status_code == 200
        # The raw <script> tag must NOT appear in the output.
        assert "<script>" not in resp.text
        # But the escaped version should be present.
        assert "&lt;script&gt;" in resp.text

    def test_export_404_for_other_users_conversation(self, client, test_db):
        _make_user(test_db, "aa2-user-d")  # user_a is the caller; only token used
        user_b = _make_user(test_db, "aa2-user-e")
        conv = _make_conv(test_db, user_b, title="Private")
        token_a = _login(client, "aa2-user-d")

        resp = client.get(
            f"/me/ai-conversations/{conv.id}/export.html",
            headers=_auth(token_a),
        )
        assert resp.status_code == 404

    def test_export_requires_auth(self, client, test_db):
        user = _make_user(test_db, "aa2-user-f")
        conv = _make_conv(test_db, user, title="Unauth test")
        resp = client.get(f"/me/ai-conversations/{conv.id}/export.html")
        assert resp.status_code == 401


# ===========================================================================
# Suggest-action scope + org toggle + system prompt
# ===========================================================================


@pytest.mark.ai
class TestSuggestActionScope:
    """Suggest-action scope tier."""

    def test_scope_enum_accepts_suggest_action(self, client, test_db):
        """POST /me/ai-configs with scope=suggest-action is accepted."""
        user = _make_user(test_db, "aa3-user-a")
        token = _login(client, "aa3-user-a")

        resp = client.post(
            "/me/ai-configs",
            json={
                "provider": "openai",
                "api_key": "sk-test",
                "scope": "suggest-action",
            },
            headers=_auth(token),
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["scope"] == "suggest-action"

    def test_org_toggle_default_is_off(self, client, test_db):
        """ai_suggest_action_enabled defaults to False."""
        _get_or_create_org(test_db)
        org_row = test_db.query(OrganizationSettings).filter_by(id=1).first()
        # Default should be False (or None treated as False).
        enabled = bool(org_row.ai_suggest_action_enabled) if org_row else False
        assert not enabled

    def test_org_toggle_can_be_enabled(self, test_db):
        """Setting ai_suggest_action_enabled=True on the org row works."""
        row = _get_or_create_org(test_db)
        row.ai_suggest_action_enabled = True
        test_db.commit()
        test_db.refresh(row)
        assert row.ai_suggest_action_enabled is True

    def test_system_prompt_read_only_scope(self):
        """read-only scope produces a prompt without recommendation block."""
        from netmapper import ai_query

        prompt = ai_query.build_system_prompt("read-only")
        assert "NO ability to modify" in prompt or "NO ability" in prompt
        assert "recommendation" not in prompt.lower()

    def test_system_prompt_suggest_action_scope(self):
        """suggest-action scope produces a prompt with the recommendation block."""
        from netmapper import ai_query

        prompt = ai_query.build_system_prompt("suggest-action")
        assert "recommendation" in prompt.lower() or "```recommendation" in prompt

    def test_system_prompt_unknown_scope_defaults_to_read_only(self):
        """Unknown scope value falls back gracefully to read-only."""
        from netmapper import ai_query

        prompt = ai_query.build_system_prompt("unknown-tier")
        assert "recommendation" not in prompt.lower()

    def test_suggest_action_requires_org_toggle_in_message_endpoint(
        self, client, test_db
    ) -> None:
        """When org toggle is off, suggest-action config is downgraded to read-only.

        We can't easily do a full round-trip (no real LLM), so we verify
        that the effective scope is downgraded by mocking run_query and
        checking what scope value it receives.
        """
        user = _make_user(test_db, "aa3-user-b")
        cfg = UserAIConfig(
            user_id=user.id,
            provider="openai",
            api_key="sk-test",
            scope="suggest-action",
            is_active=True,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        test_db.add(cfg)
        test_db.commit()

        conv = _make_conv(test_db, user, title="Scope test conv")
        token = _login(client, "aa3-user-b")

        # Org toggle is off (default).
        _get_or_create_org(test_db)

        captured_scope: list = []

        async def _mock_run_query(**kwargs):
            captured_scope.append(kwargs.get("scope"))
            return {"answer": "mocked", "tool_calls": [], "iterations": 1}

        with mock.patch("netmapper.ai_query.run_query", side_effect=_mock_run_query):
            resp = client.post(
                f"/me/ai-conversations/{conv.id}/messages",
                json={"content": "Hello"},
                headers=_auth(token),
            )

        assert resp.status_code == 201
        assert captured_scope == [
            "read-only"
        ], f"Expected scope='read-only' (org toggle off) but got {captured_scope}"

    def test_suggest_action_scope_when_org_toggle_on(self, client, test_db) -> None:
        """When org toggle is on, suggest-action scope is passed through."""
        user = _make_user(test_db, "aa3-user-c")
        cfg = UserAIConfig(
            user_id=user.id,
            provider="openai",
            api_key="sk-test",
            scope="suggest-action",
            is_active=True,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        test_db.add(cfg)
        test_db.commit()

        conv = _make_conv(test_db, user, title="Scope toggle on test")
        token = _login(client, "aa3-user-c")

        # Enable org toggle.
        org_row = _get_or_create_org(test_db)
        org_row.ai_suggest_action_enabled = True
        test_db.commit()

        captured_scope: list = []

        async def _mock_run_query(**kwargs):
            captured_scope.append(kwargs.get("scope"))
            return {"answer": "mocked", "tool_calls": [], "iterations": 1}

        with mock.patch("netmapper.ai_query.run_query", side_effect=_mock_run_query):
            resp = client.post(
                f"/me/ai-conversations/{conv.id}/messages",
                json={"content": "Hello"},
                headers=_auth(token),
            )

        assert resp.status_code == 201
        assert captured_scope == [
            "suggest-action"
        ], f"Expected scope='suggest-action' (org toggle on) but got {captured_scope}"


# ===========================================================================
# Conversation pinning
# ===========================================================================


@pytest.mark.ai
class TestConversationPin:
    """Pin / unpin endpoints + list sort."""

    def test_pin_sets_pinned_at(self, client, test_db):
        user = _make_user(test_db, "aa4-user-a")
        token = _login(client, "aa4-user-a")
        conv = _make_conv(test_db, user, title="Pinnable")

        resp = client.post(
            f"/me/ai-conversations/{conv.id}/pin",
            headers=_auth(token),
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["pinned_at"] is not None

    def test_unpin_clears_pinned_at(self, client, test_db):
        user = _make_user(test_db, "aa4-user-b")
        token = _login(client, "aa4-user-b")
        conv = _make_conv(
            test_db, user, title="Already pinned", pinned_at=datetime.now(timezone.utc)
        )

        resp = client.post(
            f"/me/ai-conversations/{conv.id}/unpin",
            headers=_auth(token),
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["pinned_at"] is None

    def test_pin_404_on_unknown_id(self, client, test_db):
        user = _make_user(test_db, "aa4-user-c")
        token = _login(client, "aa4-user-c")

        resp = client.post(
            "/me/ai-conversations/99999/pin",
            headers=_auth(token),
        )
        assert resp.status_code == 404

    def test_unpin_404_on_unknown_id(self, client, test_db):
        user = _make_user(test_db, "aa4-user-d")
        token = _login(client, "aa4-user-d")

        resp = client.post(
            "/me/ai-conversations/99999/unpin",
            headers=_auth(token),
        )
        assert resp.status_code == 404

    def test_list_sorts_pinned_first(self, client, test_db):
        """Pinned conversations appear before unpinned ones regardless of updated_at."""
        user = _make_user(test_db, "aa4-user-e")
        token = _login(client, "aa4-user-e")

        older_time = datetime.now(timezone.utc) - timedelta(hours=2)
        newer_time = datetime.now(timezone.utc)

        # Create an older unpinned conversation and a newer pinned one.
        unpinned = _make_conv(
            test_db, user, title="Unpinned newest", updated_at=newer_time
        )
        pinned = _make_conv(
            test_db,
            user,
            title="Pinned older",
            updated_at=older_time,
            pinned_at=older_time,
        )

        resp = client.get("/me/ai-conversations", headers=_auth(token))
        assert resp.status_code == 200
        data = resp.json()
        ids = [r["id"] for r in data]
        assert ids.index(pinned.id) < ids.index(
            unpinned.id
        ), "Pinned conversation should appear before the newer unpinned one"

    def test_pin_response_includes_pinned_at(self, client, test_db):
        user = _make_user(test_db, "aa4-user-f")
        token = _login(client, "aa4-user-f")
        conv = _make_conv(test_db, user)

        resp = client.post(
            f"/me/ai-conversations/{conv.id}/pin",
            headers=_auth(token),
        )
        assert resp.status_code == 200
        assert "pinned_at" in resp.json()

    def test_pin_requires_auth(self, client, test_db):
        user = _make_user(test_db, "aa4-user-g")
        conv = _make_conv(test_db, user)
        resp = client.post(f"/me/ai-conversations/{conv.id}/pin")
        assert resp.status_code == 401


# ===========================================================================
# AI prompt template CRUD
# ===========================================================================


@pytest.mark.ai
class TestPromptTemplates:
    """GET / POST / PUT / DELETE /ai/prompt-templates."""

    def test_create_own_template(self, client, test_db):
        user = _make_user(test_db, "aa5-user-a", role="operator")
        token = _login(client, "aa5-user-a")

        resp = client.post(
            "/ai/prompt-templates",
            json={"name": "My template", "body": "List all switches.", "scope": "mine"},
            headers=_auth(token),
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["name"] == "My template"
        assert data["user_id"] is not None

    def test_list_templates_sees_own_and_org(self, client, test_db):
        _make_user(test_db, "aa5-admin-a", role="admin")  # only token used
        _make_user(test_db, "aa5-user-b", role="operator")  # only token used
        admin_token = _login(client, "aa5-admin-a")
        user_token = _login(client, "aa5-user-b")

        # Admin creates an org-wide template.
        client.post(
            "/ai/prompt-templates",
            json={"name": "Org template", "body": "Show devices.", "scope": "org"},
            headers=_auth(admin_token),
        )
        # User creates a personal template.
        client.post(
            "/ai/prompt-templates",
            json={"name": "My own", "body": "Show my switches.", "scope": "mine"},
            headers=_auth(user_token),
        )

        resp = client.get("/ai/prompt-templates", headers=_auth(user_token))
        assert resp.status_code == 200
        data = resp.json()
        names = [t["name"] for t in data]
        assert "Org template" in names
        assert "My own" in names

    def test_create_org_template_requires_admin(self, client, test_db):
        user = _make_user(test_db, "aa5-user-c", role="operator")
        token = _login(client, "aa5-user-c")

        resp = client.post(
            "/ai/prompt-templates",
            json={"name": "Org attempt", "body": "Do stuff.", "scope": "org"},
            headers=_auth(token),
        )
        assert resp.status_code == 403

    def test_update_own_template(self, client, test_db):
        user = _make_user(test_db, "aa5-user-d", role="operator")
        token = _login(client, "aa5-user-d")

        create_resp = client.post(
            "/ai/prompt-templates",
            json={"name": "Editable", "body": "Old body.", "scope": "mine"},
            headers=_auth(token),
        )
        tpl_id = create_resp.json()["id"]

        update_resp = client.put(
            f"/ai/prompt-templates/{tpl_id}",
            json={"body": "New body content."},
            headers=_auth(token),
        )
        assert update_resp.status_code == 200
        assert update_resp.json()["body"] == "New body content."

    def test_user_a_cannot_update_user_b_template(self, client, test_db):
        _make_user(test_db, "aa5-user-e", role="operator")  # only token used
        _make_user(test_db, "aa5-user-f", role="operator")  # only token used
        token_a = _login(client, "aa5-user-e")
        token_b = _login(client, "aa5-user-f")

        create_resp = client.post(
            "/ai/prompt-templates",
            json={"name": "User B template", "body": "B's content.", "scope": "mine"},
            headers=_auth(token_b),
        )
        tpl_id = create_resp.json()["id"]

        resp = client.put(
            f"/ai/prompt-templates/{tpl_id}",
            json={"body": "Hijacked content."},
            headers=_auth(token_a),
        )
        assert resp.status_code == 403

    def test_delete_own_template(self, client, test_db):
        user = _make_user(test_db, "aa5-user-g", role="operator")
        token = _login(client, "aa5-user-g")

        create_resp = client.post(
            "/ai/prompt-templates",
            json={"name": "Deletable", "body": "Will be deleted.", "scope": "mine"},
            headers=_auth(token),
        )
        tpl_id = create_resp.json()["id"]

        del_resp = client.delete(f"/ai/prompt-templates/{tpl_id}", headers=_auth(token))
        assert del_resp.status_code == 204

        # Confirm deletion.
        list_resp = client.get("/ai/prompt-templates", headers=_auth(token))
        ids = [t["id"] for t in list_resp.json()]
        assert tpl_id not in ids

    def test_user_a_cannot_delete_user_b_template(self, client, test_db):
        _make_user(test_db, "aa5-user-h", role="operator")  # only token used
        _make_user(test_db, "aa5-user-i", role="operator")  # only token used
        token_a = _login(client, "aa5-user-h")
        token_b = _login(client, "aa5-user-i")

        create_resp = client.post(
            "/ai/prompt-templates",
            json={"name": "B protected", "body": "Protect me.", "scope": "mine"},
            headers=_auth(token_b),
        )
        tpl_id = create_resp.json()["id"]

        resp = client.delete(f"/ai/prompt-templates/{tpl_id}", headers=_auth(token_a))
        assert resp.status_code == 403

    def test_name_length_validation(self, client, test_db):
        user = _make_user(test_db, "aa5-user-j", role="operator")
        token = _login(client, "aa5-user-j")

        # Name > 100 chars should fail.
        resp = client.post(
            "/ai/prompt-templates",
            json={"name": "x" * 101, "body": "body", "scope": "mine"},
            headers=_auth(token),
        )
        assert resp.status_code == 422

    def test_body_length_validation(self, client, test_db):
        user = _make_user(test_db, "aa5-user-k", role="operator")
        token = _login(client, "aa5-user-k")

        # Body > 4000 chars should fail.
        resp = client.post(
            "/ai/prompt-templates",
            json={"name": "valid", "body": "x" * 4001, "scope": "mine"},
            headers=_auth(token),
        )
        assert resp.status_code == 422

    def test_list_templates_requires_auth(self, client, test_db):
        resp = client.get("/ai/prompt-templates")
        assert resp.status_code == 401

    def test_admin_can_update_org_template(self, client, test_db):
        user = _make_user(test_db, "aa5-admin-b", role="admin")
        token = _login(client, "aa5-admin-b")

        create_resp = client.post(
            "/ai/prompt-templates",
            json={"name": "Org editable", "body": "Org body.", "scope": "org"},
            headers=_auth(token),
        )
        tpl_id = create_resp.json()["id"]

        update_resp = client.put(
            f"/ai/prompt-templates/{tpl_id}",
            json={"body": "Updated org body."},
            headers=_auth(token),
        )
        assert update_resp.status_code == 200
        assert update_resp.json()["body"] == "Updated org body."


# ===========================================================================
# AI response cache (ai_cache module)
# ===========================================================================


@pytest.mark.ai
class TestAiCache:
    """In-memory LRU cache for AI provider responses."""

    def setup_method(self):
        """Reset cache state before each test."""
        from netmapper import ai_cache

        ai_cache.reset_cache()
        # Ensure the disabled env var is cleared.
        os.environ.pop("NETMAPPER_AI_CACHE_DISABLED", None)

    def teardown_method(self):
        """Clean up env var after each test."""
        os.environ.pop("NETMAPPER_AI_CACHE_DISABLED", None)

    @pytest.mark.asyncio
    async def test_identical_prompt_hits_cache(self):
        """Two identical calls -> second one is a cache hit; fetch_fn called once."""
        from netmapper import ai_cache

        call_count = 0

        async def _fetch():
            nonlocal call_count
            call_count += 1
            return {"answer": "cached answer", "tool_calls": [], "iterations": 1}

        payload = {
            "provider": "openai",
            "model": "gpt-4o-mini",
            "user_prompt": "list devices",
            "system_prompt": "read-only",
            "temperature": None,
            "prior_messages": [],
        }

        result1 = await ai_cache.cached_call(payload, _fetch)
        result2 = await ai_cache.cached_call(payload, _fetch)

        assert result1 == result2
        assert call_count == 1, "fetch_fn should only be called once"
        stats = ai_cache.get_stats()
        assert stats["hits"] == 1
        assert stats["misses"] == 1

    @pytest.mark.asyncio
    async def test_different_temperature_different_cache_key(self):
        """Different temperature produces a different cache key (no collision)."""
        from netmapper import ai_cache

        call_count = 0

        async def _fetch():
            nonlocal call_count
            call_count += 1
            return {"answer": f"answer {call_count}", "tool_calls": [], "iterations": 1}

        payload_a = {
            "provider": "openai",
            "model": "gpt-4o-mini",
            "user_prompt": "list switches",
            "system_prompt": "read-only",
            "temperature": 0.0,
            "prior_messages": [],
        }
        payload_b = {**payload_a, "temperature": 0.7}

        await ai_cache.cached_call(payload_a, _fetch)
        await ai_cache.cached_call(payload_b, _fetch)

        assert (
            call_count == 2
        ), "Different temperature must not hit the same cache entry"

    @pytest.mark.asyncio
    async def test_ttl_expiry(self):
        """An entry that is past its TTL is treated as a miss."""
        from netmapper import ai_cache

        call_count = 0

        async def _fetch():
            nonlocal call_count
            call_count += 1
            return {"answer": "fresh", "tool_calls": [], "iterations": 1}

        payload = {
            "provider": "openai",
            "model": "gpt-4o-mini",
            "user_prompt": "check ttl",
            "system_prompt": "read-only",
            "temperature": None,
            "prior_messages": [],
        }

        # Insert at t=0.
        with mock.patch("time.monotonic", return_value=1000.0):
            await ai_cache.cached_call(payload, _fetch)

        # Read back at t=TTL+1 -> expired.
        with mock.patch(
            "time.monotonic",
            return_value=1000.0 + ai_cache.TTL_SECONDS + 1,
        ):
            await ai_cache.cached_call(payload, _fetch)

        assert call_count == 2, "Expired entry should trigger a fresh fetch"

    @pytest.mark.asyncio
    async def test_disabled_env_var_bypasses_cache(self):
        """NETMAPPER_AI_CACHE_DISABLED=1 causes every call to go to fetch_fn."""
        from netmapper import ai_cache

        os.environ["NETMAPPER_AI_CACHE_DISABLED"] = "1"
        call_count = 0

        async def _fetch():
            nonlocal call_count
            call_count += 1
            return {"answer": "uncached", "tool_calls": [], "iterations": 1}

        payload = {
            "provider": "openai",
            "model": "gpt-4o-mini",
            "user_prompt": "same prompt",
            "system_prompt": "read-only",
            "temperature": None,
            "prior_messages": [],
        }

        await ai_cache.cached_call(payload, _fetch)
        await ai_cache.cached_call(payload, _fetch)

        assert call_count == 2, "Disabled cache must call fetch_fn every time"

    def test_reset_cache(self):
        """reset_cache() clears all entries and resets counters."""
        from netmapper import ai_cache

        # Manually inject a fake entry.
        ai_cache._STORE["fake_key"] = (time.monotonic() + 300, {"answer": "x"})
        ai_cache._hits = 5  # type: ignore[assignment]
        ai_cache._misses = 3  # type: ignore[assignment]

        ai_cache.reset_cache()

        assert len(ai_cache._STORE) == 0
        stats = ai_cache.get_stats()
        assert stats["hits"] == 0
        assert stats["misses"] == 0
        assert stats["size"] == 0

    def test_get_stats_shape(self):
        """get_stats() returns the expected keys."""
        from netmapper import ai_cache

        stats = ai_cache.get_stats()
        assert set(stats.keys()) == {
            "hits",
            "misses",
            "size",
            "capacity",
            "ttl_seconds",
        }
        assert stats["capacity"] == ai_cache.CAPACITY
        assert stats["ttl_seconds"] == ai_cache.TTL_SECONDS

    def test_admin_cache_stats_endpoint(self, client, test_db):
        """GET /admin/ai-cache/stats returns the right shape for admins."""
        user = _make_user(test_db, "aa6-admin-a", role="admin")
        token = _login(client, "aa6-admin-a")

        resp = client.get("/admin/ai-cache/stats", headers=_auth(token))
        assert resp.status_code == 200
        data = resp.json()
        assert set(data.keys()) == {"hits", "misses", "size", "capacity", "ttl_seconds"}
        assert isinstance(data["hits"], int)
        assert isinstance(data["size"], int)

    def test_non_admin_cache_stats_endpoint_returns_403(self, client, test_db):
        """Non-admin users get 403 on /admin/ai-cache/stats."""
        user = _make_user(test_db, "aa6-viewer-a", role="viewer")
        token = _login(client, "aa6-viewer-a")

        resp = client.get("/admin/ai-cache/stats", headers=_auth(token))
        assert resp.status_code == 403

    def test_make_cache_key_deterministic(self):
        """Same payload in different key order produces the same hash."""
        from netmapper import ai_cache

        payload_a = {
            "model": "gpt-4o-mini",
            "user_prompt": "hello",
            "system_prompt": "read-only",
            "temperature": None,
            "prior_messages": [],
            "provider": "openai",
        }
        payload_b = {
            "provider": "openai",
            "temperature": None,
            "system_prompt": "read-only",
            "user_prompt": "hello",
            "model": "gpt-4o-mini",
            "prior_messages": [],
        }
        assert ai_cache.make_cache_key(payload_a) == ai_cache.make_cache_key(payload_b)
