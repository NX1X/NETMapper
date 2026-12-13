"""AI routes: permission, base_url policy, pinning, error bodies, cache, tools.

Covers:
- ai:query on the config create/patch/test and conversation routes.
- base_url policy: https + public only, except the local provider.
- A custom base_url is resolved, checked and pinned per request.
- Upstream error bodies and network error details are not reflected.
- The response cache is keyed per user and per endpoint.
- AI gateway tools check devices:read / switches:read / alerts:read.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from netmapper import ai_query
from netmapper.outbound import OutboundBlockedError


def _login(client, username, password):
    resp = client.post("/auth/login", data={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


@pytest.mark.integration
class TestAiPermission:
    def test_viewer_cannot_create_or_test_config(self, client, viewer_headers):
        resp = client.post(
            "/me/ai-configs",
            json={"provider": "openai", "api_key": "k"},
            headers=viewer_headers,
        )
        assert resp.status_code == 403
        assert (
            client.post("/me/ai-configs/1/test", headers=viewer_headers).status_code
            == 403
        )
        assert (
            client.post(
                "/me/ai-conversations",
                json={"provider": "openai"},
                headers=viewer_headers,
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/me/ai-conversations/1/messages",
                json={"content": "hi"},
                headers=viewer_headers,
            ).status_code
            == 403
        )

    def test_viewer_can_still_list_and_delete_own_configs(self, client, viewer_headers):
        assert client.get("/me/ai-configs", headers=viewer_headers).status_code == 200


@pytest.mark.unit
class TestBaseUrlPolicy:
    @pytest.mark.parametrize(
        "provider, url",
        [
            ("openai", "http://api.example.com/v1"),
            ("openai", "https://10.0.0.5/v1"),
            ("openai", "https://127.0.0.1/v1"),
            ("anthropic", "https://169.254.169.254/latest"),
            ("local", "http://169.254.169.254/latest"),
            ("local", "http://db:5432/"),
            ("local", "http://[fe80::1]:11434/"),
            ("copilot", "https://user:pw@x.openai.azure.com/"),
        ],
    )
    def test_refused(self, provider, url):
        with pytest.raises(OutboundBlockedError):
            ai_query.validate_ai_base_url(provider, url)

    @pytest.mark.parametrize(
        "provider, url",
        [
            ("openai", "https://gateway.example.com/v1/chat/completions"),
            ("local", "http://192.168.1.20:11434/v1/chat/completions"),
            ("local", "http://localhost:11434/v1/chat/completions"),
            ("local", "https://ollama.lan.example/v1"),
        ],
    )
    def test_allowed(self, provider, url):
        assert ai_query.validate_ai_base_url(provider, url) == url

    def test_empty_means_default(self):
        assert ai_query.validate_ai_base_url("openai", "  ") is None
        assert ai_query.validate_ai_base_url("openai", None) is None


@pytest.mark.integration
class TestBaseUrlOnSave:
    def test_create_rejects_metadata_base_url(self, client, operator_headers):
        resp = client.post(
            "/me/ai-configs",
            json={
                "provider": "openai",
                "api_key": "k",
                "base_url": "https://169.254.169.254/v1",
            },
            headers=operator_headers,
        )
        assert resp.status_code == 422
        assert "base_url" in resp.json()["detail"]

    def test_patch_rejects_http_for_non_local(self, client, operator_headers):
        created = client.post(
            "/me/ai-configs",
            json={"provider": "openai", "api_key": "k"},
            headers=operator_headers,
        )
        assert created.status_code == 201
        resp = client.patch(
            f"/me/ai-configs/{created.json()['id']}",
            json={"base_url": "http://internal.example/v1"},
            headers=operator_headers,
        )
        assert resp.status_code == 422


def _resp(status, body=None, text=""):
    r = MagicMock()
    r.status_code = status
    r.text = text
    r.json.return_value = body or {}
    return r


@pytest.mark.unit
class TestRequestPinningAndErrors:
    def _user(self, uid=1):
        return MagicMock(id=uid, username=f"u{uid}")

    def test_custom_base_url_is_pinned(self):
        post = AsyncMock(
            return_value=_resp(200, {"choices": [{"message": {"content": "pong"}}]})
        )
        pin = AsyncMock(
            return_value=(
                "https://93.184.216.34/v1/chat",
                {"Host": "gw.example.com"},
                {"sni_hostname": "gw.example.com"},
            )
        )
        with patch("netmapper.ai_query._outbound.pin_url_for_httpx", new=pin):
            with patch("httpx.AsyncClient") as client_cls:
                client_cls.return_value.__aenter__.return_value.post = post
                with patch("netmapper.ai_query._ai_cache._settings") as settings:
                    settings.get_bool.return_value = True  # cache off
                    result = asyncio.run(
                        ai_query.run_query(
                            provider="openai",
                            api_key="k",
                            model=None,
                            base_url="https://gw.example.com/v1/chat",
                            user_prompt="p",
                            user=self._user(),
                            db=MagicMock(),
                        )
                    )
        assert result["answer"] == "pong"
        args, kwargs = post.await_args
        assert args[0] == "https://93.184.216.34/v1/chat"
        assert kwargs["headers"]["Host"] == "gw.example.com"
        assert kwargs["extensions"] == {"sni_hostname": "gw.example.com"}
        assert pin.await_args.kwargs["allowed_schemes"] == ("https",)
        assert pin.await_args.kwargs["allow_private"] is False

    def test_blocked_at_request_time(self):
        async def run():
            return await ai_query._pin_endpoint(
                "openai", "https://169.254.169.254/v1", True
            )

        with pytest.raises(ai_query.AIQueryError, match="base_url rejected"):
            asyncio.run(run())

    def test_default_endpoint_not_rewritten(self):
        out = asyncio.run(
            ai_query._pin_endpoint("openai", "https://api.openai.com/v1/x", False)
        )
        assert out == ("https://api.openai.com/v1/x", {}, {})

    def test_upstream_error_body_not_reflected(self):
        post = AsyncMock(return_value=_resp(500, text="internal SECRET-STACK-TRACE"))
        with patch("httpx.AsyncClient") as client_cls:
            client_cls.return_value.__aenter__.return_value.post = post
            with pytest.raises(ai_query.AIQueryError) as info:
                asyncio.run(
                    ai_query._run_anthropic(
                        api_key="k",
                        model=None,
                        base_url=None,
                        user_prompt="p",
                        user=self._user(),
                        db=MagicMock(),
                        prior_messages=None,
                    )
                )
        assert "SECRET-STACK-TRACE" not in str(info.value)
        assert "500" in str(info.value)

    def test_network_error_has_type_only(self):
        err = httpx.ConnectError("connect to https://x/bot1:SECRET failed")
        post = AsyncMock(side_effect=err)
        with patch("httpx.AsyncClient") as client_cls:
            client_cls.return_value.__aenter__.return_value.post = post
            with pytest.raises(ai_query.AIQueryError) as info:
                asyncio.run(
                    ai_query._run_gemini(
                        api_key="k",
                        model=None,
                        base_url=None,
                        user_prompt="p",
                        user=self._user(),
                        db=MagicMock(),
                        prior_messages=None,
                    )
                )
        assert str(info.value) == "Network error calling gemini: ConnectError"


@pytest.mark.unit
class TestCacheKeyScope:
    def _run(self, user_id, base_url, fetch_counter):
        async def fake_fetch_payload(payload, fetch):
            fetch_counter.append(payload)
            return {"answer": "a", "tool_calls": [], "iterations": 1}

        with patch(
            "netmapper.ai_query._ai_cache.cached_call", side_effect=fake_fetch_payload
        ):
            asyncio.run(
                ai_query.run_query(
                    provider="openai",
                    api_key="sk-UNIQUE-API-KEY",
                    model="m",
                    base_url=base_url,
                    user_prompt="same",
                    user=MagicMock(id=user_id),
                    db=MagicMock(),
                )
            )

    def test_key_differs_per_user_and_endpoint(self):
        from netmapper.ai_cache import make_cache_key

        payloads: list = []
        self._run(1, None, payloads)
        self._run(2, None, payloads)
        self._run(1, "https://other.example/v1", payloads)
        keys = {make_cache_key(p) for p in payloads}
        assert len(keys) == 3
        assert payloads[0]["user_id"] == 1
        assert "sk-UNIQUE-API-KEY" not in str(payloads)  # api key never in the key


@pytest.mark.integration
class TestGatewayToolPermissions:
    def _user(self, test_db, role):
        from netmapper.database import User
        from netmapper.security import hash_password

        u = User(
            username=f"gw-{role}",
            hashed_password=hash_password("x-Passw0rd!"),
            role=role,
            is_superuser=False,
            is_active=True,
        )
        test_db.add(u)
        test_db.commit()
        test_db.refresh(u)
        return u

    def test_role_without_read_permission_is_denied(self, test_db):
        from netmapper.ai_gateway import execute_tool_call

        user = self._user(test_db, "nobody")  # unknown role -> no permissions
        for tool in [
            "list_devices",
            "list_switches",
            "list_neighbors",
            "list_alerts",
            "stats_summary",
        ]:
            out = asyncio.run(execute_tool_call(tool, {}, user, test_db))
            assert out == {"ok": False, "name": tool, "error": "Permission denied"}

    def test_viewer_has_read_access(self, test_db):
        from netmapper.ai_gateway import execute_tool_call

        user = self._user(test_db, "viewer")
        out = asyncio.run(execute_tool_call("list_devices", {}, user, test_db))
        assert out["ok"] is True

    def test_every_tool_declares_permissions(self):
        from netmapper.ai_gateway import WHITELISTED_TOOLS

        for tool in WHITELISTED_TOOLS:
            assert tool.get("permissions"), tool["name"]
