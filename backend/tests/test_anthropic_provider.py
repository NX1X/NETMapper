"""test_anthropic_provider.py - Unit + integration tests for the Anthropic adapter.

Marker: ai

Coverage shape:
  1.  AnthropicProvider.provider_name is "anthropic"
  2.  AnthropicProvider.build_headers returns correct keys
  3.  _run_anthropic returns {answer, tool_calls, iterations} on simple text
  4.  Tool-use loop: model requests list_switches, tool executes, final answer
  5.  401 from provider -> AIQueryError raised
  6.  429 from provider -> AIQueryError raised
  7.  5xx from provider -> AIQueryError raised
  8.  Network error -> AIQueryError raised
  9.  Non-JSON response -> AIQueryError raised
  10. MAX_ITERATIONS cap returns a message without raising
  11. Encrypted config round-trip: api_key read back correctly
  12. _anthropic_tools_from_openai translates schemas correctly
  13. _anthropic_messages_from_openai strips system messages
  14. Empty content blocks handled gracefully
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "ai_responses" / "anthropic"


def _load(name: str) -> Dict[str, Any]:
    return json.loads((FIXTURE_DIR / name).read_text())


def _mock_response(status: int, body: Any) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status
    resp.json.return_value = body
    resp.text = json.dumps(body)
    return resp


# ---------------------------------------------------------------------------
# Helpers / stubs
# ---------------------------------------------------------------------------


class _FakeUser:
    id = 1
    username = "test-user"
    role = "admin"


class _FakeDb:
    pass


# ---------------------------------------------------------------------------
# AnthropicProvider class-level tests
# ---------------------------------------------------------------------------


@pytest.mark.ai
class TestAnthropicProviderMeta:
    def test_provider_name(self):
        from netmapper.ai_providers.anthropic import AnthropicProvider

        assert AnthropicProvider.provider_name == "anthropic"

    def test_build_headers_keys(self):
        from netmapper.ai_providers.anthropic import AnthropicProvider

        hdrs = AnthropicProvider.build_headers("sk-ant-test")
        assert "x-api-key" in hdrs
        assert "anthropic-version" in hdrs
        assert "Content-Type" in hdrs
        assert hdrs["x-api-key"] == "sk-ant-test"

    def test_default_model(self):
        from netmapper.ai_providers.anthropic import AnthropicProvider

        assert AnthropicProvider.default_model == "claude-opus-4-7"

    def test_default_base_url(self):
        from netmapper.ai_providers.anthropic import AnthropicProvider

        assert "anthropic.com" in AnthropicProvider.default_base_url


# ---------------------------------------------------------------------------
# Schema translation helpers
# ---------------------------------------------------------------------------


@pytest.mark.ai
class TestAnthropicHelpers:
    def test_tools_translation(self):
        """_anthropic_tools_from_openai maps OpenAI shape -> Anthropic shape."""
        from netmapper.ai_query import _anthropic_tools_from_openai

        openai_tools = [
            {
                "type": "function",
                "function": {
                    "name": "list_switches",
                    "description": "List switches",
                    "parameters": {"type": "object", "properties": {}},
                },
            }
        ]
        result = _anthropic_tools_from_openai(openai_tools)
        assert len(result) == 1
        t = result[0]
        assert t["name"] == "list_switches"
        assert "description" in t
        assert "input_schema" in t
        assert "function" not in t  # Anthropic does NOT wrap in "function"

    def test_messages_translation_strips_system(self):
        """_anthropic_messages_from_openai drops system-role messages."""
        from netmapper.ai_query import _anthropic_messages_from_openai

        prior = [
            {"role": "system", "content": "You are helpful."},
            {"role": "user", "content": "Hello"},
        ]
        result = _anthropic_messages_from_openai(prior, "What switches?")
        roles = [m["role"] for m in result]
        assert "system" not in roles
        assert roles[-1] == "user"
        assert result[-1]["content"] == "What switches?"

    def test_messages_translation_preserves_user_assistant(self):
        from netmapper.ai_query import _anthropic_messages_from_openai

        prior = [
            {"role": "user", "content": "How many devices?"},
            {"role": "assistant", "content": "There are 10."},
        ]
        result = _anthropic_messages_from_openai(prior, "New prompt")
        assert result[0]["role"] == "user"
        assert result[1]["role"] == "assistant"
        assert result[2]["content"] == "New prompt"


# ---------------------------------------------------------------------------
# _run_anthropic HTTP interaction (httpx mocked)
# ---------------------------------------------------------------------------


@pytest.mark.ai
class TestRunAnthropic:
    @pytest.mark.asyncio
    async def test_simple_text_response(self):
        """Simple non-tool response returns answer + zero tool_calls."""
        from netmapper.ai_query import _run_anthropic

        body = _load("simple_text.json")
        mock_resp = _mock_response(200, body)

        with patch("httpx.AsyncClient") as MockClient:
            MockClient.return_value.__aenter__.return_value.post = AsyncMock(
                return_value=mock_resp
            )
            result = await _run_anthropic(
                api_key="sk-ant-test",
                model=None,
                base_url=None,
                user_prompt="How many switches?",
                user=_FakeUser(),
                db=_FakeDb(),
                prior_messages=None,
            )

        assert "answer" in result
        assert result["answer"] == "There are 3 active switches in your network."
        assert result["tool_calls"] == []
        assert result["iterations"] == 1

    @pytest.mark.asyncio
    async def test_tool_use_loop(self):
        """Tool-use round-trip: model requests list_switches, then final answer."""
        from netmapper.ai_query import _run_anthropic

        tool_req = _load("tool_use_request.json")
        tool_final = _load("tool_use_final.json")
        post_mock = AsyncMock(
            side_effect=[_mock_response(200, tool_req), _mock_response(200, tool_final)]
        )

        with patch("httpx.AsyncClient") as MockClient:
            MockClient.return_value.__aenter__.return_value.post = post_mock
            with patch(
                "netmapper.ai_gateway.execute_tool_call",
                new=AsyncMock(
                    return_value={"ok": True, "name": "list_switches", "result": []}
                ),
            ):
                result = await _run_anthropic(
                    api_key="sk-ant-test",
                    model=None,
                    base_url=None,
                    user_prompt="List the switches",
                    user=_FakeUser(),
                    db=_FakeDb(),
                    prior_messages=None,
                )

        assert len(result["tool_calls"]) == 1
        assert result["tool_calls"][0]["name"] == "list_switches"
        assert result["iterations"] == 2

    @pytest.mark.asyncio
    async def test_401_raises_ai_query_error(self):
        from netmapper.ai_query import AIQueryError, _run_anthropic

        body = _load("error_401.json")
        with patch("httpx.AsyncClient") as MockClient:
            MockClient.return_value.__aenter__.return_value.post = AsyncMock(
                return_value=_mock_response(401, body)
            )
            with pytest.raises(AIQueryError, match="401"):
                await _run_anthropic(
                    api_key="bad-key",
                    model=None,
                    base_url=None,
                    user_prompt="test",
                    user=_FakeUser(),
                    db=_FakeDb(),
                    prior_messages=None,
                )

    @pytest.mark.asyncio
    async def test_429_raises_ai_query_error(self):
        from netmapper.ai_query import AIQueryError, _run_anthropic

        body = _load("error_429.json")
        with patch("httpx.AsyncClient") as MockClient:
            MockClient.return_value.__aenter__.return_value.post = AsyncMock(
                return_value=_mock_response(429, body)
            )
            with pytest.raises(AIQueryError, match="429"):
                await _run_anthropic(
                    api_key="sk-ant-test",
                    model=None,
                    base_url=None,
                    user_prompt="test",
                    user=_FakeUser(),
                    db=_FakeDb(),
                    prior_messages=None,
                )

    @pytest.mark.asyncio
    async def test_5xx_raises_ai_query_error(self):
        from netmapper.ai_query import AIQueryError, _run_anthropic

        with patch("httpx.AsyncClient") as MockClient:
            MockClient.return_value.__aenter__.return_value.post = AsyncMock(
                return_value=_mock_response(503, {"error": "service unavailable"})
            )
            with pytest.raises(AIQueryError, match="503"):
                await _run_anthropic(
                    api_key="sk-ant-test",
                    model=None,
                    base_url=None,
                    user_prompt="test",
                    user=_FakeUser(),
                    db=_FakeDb(),
                    prior_messages=None,
                )

    @pytest.mark.asyncio
    async def test_network_error_raises_ai_query_error(self):
        import httpx
        from netmapper.ai_query import AIQueryError, _run_anthropic

        with patch("httpx.AsyncClient") as MockClient:
            MockClient.return_value.__aenter__.return_value.post = AsyncMock(
                side_effect=httpx.ConnectError("connection refused")
            )
            with pytest.raises(AIQueryError, match="Network error"):
                await _run_anthropic(
                    api_key="sk-ant-test",
                    model=None,
                    base_url=None,
                    user_prompt="test",
                    user=_FakeUser(),
                    db=_FakeDb(),
                    prior_messages=None,
                )

    @pytest.mark.asyncio
    async def test_non_json_response_raises_ai_query_error(self):
        import json as _json
        from netmapper.ai_query import AIQueryError, _run_anthropic

        bad_resp = MagicMock()
        bad_resp.status_code = 200
        bad_resp.json.side_effect = _json.JSONDecodeError("not json", "", 0)
        bad_resp.text = "Internal Server Error"

        with patch("httpx.AsyncClient") as MockClient:
            MockClient.return_value.__aenter__.return_value.post = AsyncMock(
                return_value=bad_resp
            )
            with pytest.raises(AIQueryError):
                await _run_anthropic(
                    api_key="sk-ant-test",
                    model=None,
                    base_url=None,
                    user_prompt="test",
                    user=_FakeUser(),
                    db=_FakeDb(),
                    prior_messages=None,
                )

    @pytest.mark.asyncio
    async def test_iteration_cap_returns_message(self):
        """When MAX_ITERATIONS is exhausted without a final answer, returns a cap message."""
        from netmapper.ai_query import MAX_ITERATIONS, _run_anthropic

        tool_req = _load("tool_use_request.json")
        post_mock = AsyncMock(return_value=_mock_response(200, tool_req))

        with patch("httpx.AsyncClient") as MockClient:
            MockClient.return_value.__aenter__.return_value.post = post_mock
            with patch(
                "netmapper.ai_gateway.execute_tool_call",
                new=AsyncMock(
                    return_value={"ok": True, "name": "list_switches", "result": []}
                ),
            ):
                result = await _run_anthropic(
                    api_key="sk-ant-test",
                    model=None,
                    base_url=None,
                    user_prompt="Keep calling tools",
                    user=_FakeUser(),
                    db=_FakeDb(),
                    prior_messages=None,
                )

        assert (
            "stopped" in result["answer"].lower()
            or "still working" in result["answer"].lower()
        )
        assert result["iterations"] == MAX_ITERATIONS

    @pytest.mark.asyncio
    async def test_empty_content_blocks_graceful(self):
        """Empty content list treated as empty answer, not an exception."""
        from netmapper.ai_query import _run_anthropic

        body = {
            "id": "msg_test_empty",
            "type": "message",
            "role": "assistant",
            "content": [],
            "model": "claude-opus-4-7",
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 10, "output_tokens": 0},
        }
        with patch("httpx.AsyncClient") as MockClient:
            MockClient.return_value.__aenter__.return_value.post = AsyncMock(
                return_value=_mock_response(200, body)
            )
            result = await _run_anthropic(
                api_key="sk-ant-test",
                model=None,
                base_url=None,
                user_prompt="test",
                user=_FakeUser(),
                db=_FakeDb(),
                prior_messages=None,
            )

        assert isinstance(result["answer"], str)
        assert result["tool_calls"] == []


# ---------------------------------------------------------------------------
# Encrypted config round-trip (requires test_db)
# ---------------------------------------------------------------------------


@pytest.mark.ai
class TestAnthropicEncryptedConfig:
    def test_api_key_encrypted_round_trip(self, test_db):
        """UserAIConfig.api_key is encrypted at rest; reading back gives plaintext."""
        from netmapper.database import User, UserAIConfig
        from netmapper.security import hash_password

        user = User(
            username="anthro-test-user",
            hashed_password=hash_password("ValidP@ss123"),
            role="admin",
            is_superuser=True,
            is_active=True,
        )
        test_db.add(user)
        test_db.commit()
        test_db.refresh(user)

        cfg = UserAIConfig(
            user_id=user.id,
            provider="anthropic",
            api_key="sk-ant-plaintext-key",
            scope="read-only",
        )
        test_db.add(cfg)
        test_db.commit()
        test_db.refresh(cfg)

        fresh = test_db.query(UserAIConfig).filter_by(id=cfg.id).first()
        assert fresh.api_key == "sk-ant-plaintext-key"
        assert fresh.provider == "anthropic"
