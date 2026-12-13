"""ai_providers - thin provider adapters for Anthropic + Gemini.

The full query loop (tool-use, history, iteration cap) lives in
``ai_query.py``.  This package exposes a minimal ``PROVIDER_REGISTRY``
that maps provider name -> callable so ``main.py`` and tests can dispatch
without importing ``ai_query`` directly.

Currently registered providers:
  "anthropic"  - Anthropic Messages API (/v1/messages)
  "gemini"     - Google Gemini Generative Language API

OpenAI-compatible providers (openai, openrouter, groq, copilot, local)
are handled by the existing ``ai_query.run_query`` path and are NOT
included here - they do not need a separate adapter class.
"""

from __future__ import annotations

from typing import Any, Callable, Dict

from netmapper.ai_providers.anthropic import AnthropicProvider
from netmapper.ai_providers.gemini import GeminiProvider

# Registry mapping provider_name -> async callable with signature:
#   run(*, api_key, model, base_url, user_prompt, user, db, prior_messages) -> dict
PROVIDER_REGISTRY: Dict[str, Callable[..., Any]] = {
    AnthropicProvider.provider_name: AnthropicProvider.run,
    GeminiProvider.provider_name: GeminiProvider.run,
}
