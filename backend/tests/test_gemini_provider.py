"""test_gemini_provider.py - Unit + integration tests for the Gemini adapter.

Marker: ai

Coverage shape (mirrors Anthropic suite):
  1.  GeminiProvider.provider_name is "gemini"
  2.  GeminiProvider.build_headers returns x-goog-api-key
  3.  GeminiProvider.build_endpoint builds the correct URL
  4.  _run_gemini returns {answer, tool_calls, iterations} on simple text
  5.  Function-call loop: model requests list_switches, tool executes, final answer
  6.  401/403 from provider -> AIQueryError raised
  7.  429 from provider -> AIQueryError raised
  8.  5xx from provider -> AIQueryError raised
  9.  Network error -> AIQueryError raised
  10. Non-JSON response -> AIQueryError raised
  11. MAX_ITERATIONS cap returns a message without raising
  12. Encrypted config round-trip: api_key read back correctly
  13. _gemini_tools_from_openai translates to function_declarations shape
  14. Safety-blocking (no candidates) -> AIQueryError raised
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "ai_responses" / "gemini"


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
# GeminiProvider class-level tests
# ---------------------------------------------------------------------------


@pytest.mark.ai
class TestGeminiProviderMeta:
    def test_provider_name(self):
        from netmapper.ai_providers.gemini import GeminiProvider

        assert GeminiProvider.provider_name == "gemini"

    def test_build_headers_keys(self):
        from netmapper.ai_providers.gemini import GeminiProvider

        hdrs = GeminiProvider.build_headers("gm-key-123")
        assert "x-goog-api-key" in hdrs
        assert "Content-Type" in hdrs
        assert hdrs["x-goog-api-key"] == "gm-key-123"

    def test_build_endpoint(self):
        from netmapper.ai_providers.gemini import GeminiProvider

        url = GeminiProvider.build_endpoint(
            "https://generativelanguage.googleapis.com", "gemini-2.5-pro"
        )
        assert "gemini-2.5-pro" in url
        assert "generateContent" in url

    def test_default_model(self):
        from netmapper.ai_providers.gemini import GeminiProvider

        assert GeminiProvider.default_model == "gemini-2.5-pro"


# ---------------------------------------------------------------------------
# Schema translation helpers
# ---------------------------------------------------------------------------


@pytest.mark.ai
class TestGeminiHelpers:
    def test_tools_translation(self):
        """_gemini_tools_from_openai maps OpenAI shape -> Gemini function_declarations."""
        from netmapper.ai_query import _gemini_tools_from_openai

        openai_tools = [
            {
                "type": "function",
                "function": {
                    "name": "list_devices",
                    "description": "List devices",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "vendor": {"type": "string"},
                        },
                        "additionalProperties": False,
                    },
                },
            }
        ]
        result = _gemini_tools_from_openai(openai_tools)
        assert len(result) == 1
        assert "function_declarations" in result[0]
        decl = result[0]["function_declarations"][0]
        assert decl["name"] == "list_devices"
        # Gemini requires uppercase type values and strips additionalProperties
        assert "additionalProperties" not in json.dumps(result)

    def test_contents_translation_strips_system(self):
        """_gemini_contents_from_openai drops system-role messages."""
        from netmapper.ai_query import _gemini_contents_from_openai

        prior = [
            {"role": "system", "content": "You are helpful."},
            {"role": "user", "content": "Hello"},
        ]
        result = _gemini_contents_from_openai(prior, "What switches?")
        roles = [m["role"] for m in result]
        assert "system" not in roles
        assert roles[-1] == "user"

    def test_contents_maps_assistant_to_model_role(self):
        """Gemini uses 'model' instead of 'assistant'."""
        from netmapper.ai_query import _gemini_contents_from_openai

        prior = [
            {"role": "user", "content": "Hello"},
            {"role": "assistant", "content": "Hi there"},
        ]
        result = _gemini_contents_from_openai(prior, "Next")
        assert result[1]["role"] == "model"

    def test_clean_schema_strips_additional_properties(self):
        from netmapper.ai_query import _gemini_clean_schema

        schema = {
            "type": "object",
            "properties": {"x": {"type": "string"}},
            "additionalProperties": False,
        }
        cleaned = _gemini_clean_schema(schema)
        assert "additionalProperties" not in cleaned
        assert cleaned["type"] == "OBJECT"


# ---------------------------------------------------------------------------
# _run_gemini HTTP interaction (httpx mocked)
# ---------------------------------------------------------------------------


@pytest.mark.ai
class TestRunGemini:
    @pytest.mark.asyncio
    async def test_simple_text_response(self):
        """Simple non-tool response returns answer + zero tool_calls."""
        from netmapper.ai_query import _run_gemini

        body = _load("simple_text.json")
        with patch("httpx.AsyncClient") as MockClient:
            MockClient.return_value.__aenter__.return_value.post = AsyncMock(
                return_value=_mock_response(200, body)
            )
            result = await _run_gemini(
                api_key="gm-test",
                model=None,
                base_url=None,
                user_prompt="How many switches?",
                user=_FakeUser(),
                db=_FakeDb(),
                prior_messages=None,
            )

        assert result["answer"] == "There are 3 active switches in your network."
        assert result["tool_calls"] == []
        assert result["iterations"] == 1

    @pytest.mark.asyncio
    async def test_function_call_loop(self):
        """Function-call round-trip: model requests list_switches, then final answer."""
        from netmapper.ai_query import _run_gemini

        fn_call = _load("function_call.json")
        fn_final = _load("function_call_final.json")
        post_mock = AsyncMock(
            side_effect=[
                _mock_response(200, fn_call),
                _mock_response(200, fn_final),
            ]
        )

        with patch("httpx.AsyncClient") as MockClient:
            MockClient.return_value.__aenter__.return_value.post = post_mock
            with patch(
                "netmapper.ai_gateway.execute_tool_call",
                new=AsyncMock(
                    return_value={"ok": True, "name": "list_switches", "result": []}
                ),
            ):
                result = await _run_gemini(
                    api_key="gm-test",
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
        from netmapper.ai_query import AIQueryError, _run_gemini

        body = _load("error_401.json")
        with patch("httpx.AsyncClient") as MockClient:
            MockClient.return_value.__aenter__.return_value.post = AsyncMock(
                return_value=_mock_response(401, body)
            )
            with pytest.raises(AIQueryError, match="401"):
                await _run_gemini(
                    api_key="bad-key",
                    model=None,
                    base_url=None,
                    user_prompt="test",
                    user=_FakeUser(),
                    db=_FakeDb(),
                    prior_messages=None,
                )

    @pytest.mark.asyncio
    async def test_403_raises_ai_query_error(self):
        from netmapper.ai_query import AIQueryError, _run_gemini

        with patch("httpx.AsyncClient") as MockClient:
            MockClient.return_value.__aenter__.return_value.post = AsyncMock(
                return_value=_mock_response(403, {"error": "forbidden"})
            )
            with pytest.raises(AIQueryError, match="403"):
                await _run_gemini(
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
        from netmapper.ai_query import AIQueryError, _run_gemini

        body = _load("error_429.json")
        with patch("httpx.AsyncClient") as MockClient:
            MockClient.return_value.__aenter__.return_value.post = AsyncMock(
                return_value=_mock_response(429, body)
            )
            with pytest.raises(AIQueryError, match="429"):
                await _run_gemini(
                    api_key="gm-test",
                    model=None,
                    base_url=None,
                    user_prompt="test",
                    user=_FakeUser(),
                    db=_FakeDb(),
                    prior_messages=None,
                )

    @pytest.mark.asyncio
    async def test_5xx_raises_ai_query_error(self):
        from netmapper.ai_query import AIQueryError, _run_gemini

        with patch("httpx.AsyncClient") as MockClient:
            MockClient.return_value.__aenter__.return_value.post = AsyncMock(
                return_value=_mock_response(500, {"error": "internal error"})
            )
            with pytest.raises(AIQueryError, match="500"):
                await _run_gemini(
                    api_key="gm-test",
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
        from netmapper.ai_query import AIQueryError, _run_gemini

        with patch("httpx.AsyncClient") as MockClient:
            MockClient.return_value.__aenter__.return_value.post = AsyncMock(
                side_effect=httpx.ConnectError("connection refused")
            )
            with pytest.raises(AIQueryError, match="Network error"):
                await _run_gemini(
                    api_key="gm-test",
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
        from netmapper.ai_query import AIQueryError, _run_gemini

        bad_resp = MagicMock()
        bad_resp.status_code = 200
        bad_resp.json.side_effect = _json.JSONDecodeError("not json", "", 0)
        bad_resp.text = "Bad Gateway"

        with patch("httpx.AsyncClient") as MockClient:
            MockClient.return_value.__aenter__.return_value.post = AsyncMock(
                return_value=bad_resp
            )
            with pytest.raises(AIQueryError):
                await _run_gemini(
                    api_key="gm-test",
                    model=None,
                    base_url=None,
                    user_prompt="test",
                    user=_FakeUser(),
                    db=_FakeDb(),
                    prior_messages=None,
                )

    @pytest.mark.asyncio
    async def test_safety_blocking_raises_ai_query_error(self):
        """No candidates (safety block) -> AIQueryError."""
        from netmapper.ai_query import AIQueryError, _run_gemini

        body = {
            "candidates": [],
            "promptFeedback": {"blockReason": "SAFETY"},
        }
        with patch("httpx.AsyncClient") as MockClient:
            MockClient.return_value.__aenter__.return_value.post = AsyncMock(
                return_value=_mock_response(200, body)
            )
            with pytest.raises(AIQueryError, match="no candidates"):
                await _run_gemini(
                    api_key="gm-test",
                    model=None,
                    base_url=None,
                    user_prompt="harmful prompt",
                    user=_FakeUser(),
                    db=_FakeDb(),
                    prior_messages=None,
                )

    @pytest.mark.asyncio
    async def test_iteration_cap_returns_message(self):
        """When MAX_ITERATIONS is exhausted without a final answer, returns a cap message."""
        from netmapper.ai_query import MAX_ITERATIONS, _run_gemini

        fn_call = _load("function_call.json")
        post_mock = AsyncMock(return_value=_mock_response(200, fn_call))

        with patch("httpx.AsyncClient") as MockClient:
            MockClient.return_value.__aenter__.return_value.post = post_mock
            with patch(
                "netmapper.ai_gateway.execute_tool_call",
                new=AsyncMock(
                    return_value={"ok": True, "name": "list_switches", "result": []}
                ),
            ):
                result = await _run_gemini(
                    api_key="gm-test",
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


# ---------------------------------------------------------------------------
# Encrypted config round-trip (requires test_db)
# ---------------------------------------------------------------------------


@pytest.mark.ai
class TestGeminiEncryptedConfig:
    def test_api_key_encrypted_round_trip(self, test_db):
        """UserAIConfig.api_key encrypted at rest; reading back gives plaintext."""
        from netmapper.database import User, UserAIConfig
        from netmapper.security import hash_password

        user = User(
            username="gemini-test-user",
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
            provider="gemini",
            api_key="AIzaSy-plaintext-key",
            scope="read-only",
        )
        test_db.add(cfg)
        test_db.commit()
        test_db.refresh(cfg)

        fresh = test_db.query(UserAIConfig).filter_by(id=cfg.id).first()
        assert fresh.api_key == "AIzaSy-plaintext-key"
        assert fresh.provider == "gemini"
