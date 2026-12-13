"""GeminiProvider - thin adapter over the existing ai_query._run_gemini.

Wraps the Google Gemini Generative Language API
(POST /v1beta/models/{model}:generateContent?key={api_key})
with tool-use (function_declarations) support.

Config keys (stored encrypted in UserAIConfig):
  api_key  - required
  model    - default "gemini-2.5-pro"
  base_url - default "https://generativelanguage.googleapis.com"

The actual HTTP + tool-loop logic lives in ``ai_query._run_gemini``.
This module exists so callers can import from a stable package path
(``ai_providers.gemini.GeminiProvider``) without depending on the
internal layout of ``ai_query``.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional


class GeminiProvider:
    """Adapter for the Google Gemini Generative Language API."""

    provider_name = "gemini"
    default_model = "gemini-2.5-pro"
    default_base_url = "https://generativelanguage.googleapis.com"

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
        """Execute the Gemini generateContent loop.

        Delegates to ``ai_query._run_gemini`` which owns the HTTP +
        tool-loop state machine. Returns the canonical
        ``{answer, tool_calls, iterations}`` dict.
        """
        from netmapper import ai_query  # local import to avoid circular dependency

        return await ai_query._run_gemini(
            api_key=api_key,
            model=model or cls.default_model,
            base_url=base_url or cls.default_base_url,
            user_prompt=user_prompt,
            user=user,
            db=db,
            prior_messages=prior_messages,
        )

    @staticmethod
    def build_endpoint(base_url: str, model: str) -> str:
        """Return the full generateContent endpoint URL for a given model."""
        return f"{base_url.rstrip('/')}/v1beta/models/{model}:generateContent"

    @staticmethod
    def build_headers(api_key: str) -> Dict[str, str]:
        """Return the auth header required by the Gemini API (x-goog-api-key)."""
        return {
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        }
