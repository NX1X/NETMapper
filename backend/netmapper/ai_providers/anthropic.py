"""AnthropicProvider - thin adapter over the existing ai_query._run_anthropic.

Wraps the Anthropic Messages API (/v1/messages) with tool-use support.

Config keys (stored encrypted in UserAIConfig):
  api_key  - required
  model    - default "claude-opus-4-7"
  base_url - default "https://api.anthropic.com"

The actual HTTP + tool-loop logic lives in ``ai_query._run_anthropic``.
This module exists so callers can import from a stable package path
(``ai_providers.anthropic.AnthropicProvider``) without depending on
the internal layout of ``ai_query``.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional


class AnthropicProvider:
    """Adapter for the Anthropic Messages API."""

    provider_name = "anthropic"
    default_model = "claude-opus-4-7"
    default_base_url = "https://api.anthropic.com"

    @classmethod
    async def run(
        cls,
        *,
        api_key: str,
        model: Optional[str] = None,
        base_url: Optional[str] = None,
        user_prompt: str,
        user: Any,
        db: Any,
        prior_messages: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Execute the Anthropic chat loop.

        Delegates to ``ai_query._run_anthropic`` which owns the HTTP +
        tool-loop state machine. Returns the canonical
        ``{answer, tool_calls, iterations}`` dict.
        """
        from netmapper import ai_query  # local import to avoid circular dependency

        return await ai_query._run_anthropic(
            api_key=api_key,
            model=model or cls.default_model,
            base_url=base_url or cls.default_base_url,
            user_prompt=user_prompt,
            user=user,
            db=db,
            prior_messages=prior_messages,
        )

    @staticmethod
    def build_headers(api_key: str) -> Dict[str, str]:
        """Return the auth + version headers required by the Anthropic API."""
        return {
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        }
