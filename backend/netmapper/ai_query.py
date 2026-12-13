"""AI query loop.

Wraps the OpenAI-style chat-completion API for the providers NETMapper
currently supports. The user prompt is sent along with the read-only
tool schemas from `ai_gateway.tool_schemas()`. If the model requests
tool calls, we dispatch them via `ai_gateway.execute_tool_call`, feed
results back, and loop until the model produces a final text answer
(bounded by `MAX_ITERATIONS`).

Uses `httpx` (already a project dep) - no new SDK installs.

Coverage by provider:
  - openai       : POST https://api.openai.com/v1/chat/completions  (default)
  - openrouter   : POST https://openrouter.ai/api/v1/chat/completions
  - groq         : POST https://api.groq.com/openai/v1/chat/completions
  - copilot      : POST {azure-endpoint}/openai/deployments/{deployment}/chat/completions?api-version=...
  - local        : POST {base_url}/v1/chat/completions  (Ollama / LM Studio / vLLM)
  - anthropic    : POST https://api.anthropic.com/v1/messages          (DIFFERENT shape)
  - gemini       : POST https://generativelanguage.googleapis.com/...  (DIFFERENT shape)

Anthropic and Gemini follow non-OpenAI message formats; this module
implements all three shapes via per-provider adapters that share the
same tool-loop semantics. Provider dispatch happens in `run_query`.

Provider integration matrix:
  - OpenAI / OpenRouter / Groq / Local / Copilot (Azure OpenAI):
      OpenAI /v1/chat/completions shape. Tools sent as
      `[{type: "function", function: {...}}]`. Tool calls come back
      under `choices[0].message.tool_calls`. Tool results sent as
      `{role: "tool", tool_call_id, name, content}`.
  - Anthropic Messages API (`/v1/messages`):
      Headers: x-api-key + anthropic-version: 2023-06-01.
      Tools sent as `[{name, description, input_schema}]` (NOT under
      "function" wrapper). Assistant reply is a list of content blocks
      `{type: "text" | "tool_use", ...}`. Tool results sent back as a
      user-role message with content blocks
      `[{type: "tool_result", tool_use_id, content}]`.
      Loop terminates when `stop_reason != "tool_use"`.
  - Google Gemini Generative Language API
      (`/v1beta/models/{model}:generateContent`):
      Auth: x-goog-api-key header. Tools sent as
      `[{function_declarations: [...]}]`. The "system" prompt goes in
      `system_instruction` (NOT in messages). User -> "user", assistant
      -> "model". Function calls come back as parts
      `[{functionCall: {name, args}}]`. Function results sent back as
      parts `[{functionResponse: {name, response}}]`.
      Loop terminates when no functionCall part appears in the reply.
"""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Any, Dict, List, Optional, Tuple

import httpx

from netmapper import ai_gateway
from netmapper import ai_cache as _ai_cache
from netmapper import outbound as _outbound

logger = logging.getLogger(__name__)

# Provider whose base_url may point at a self-hosted model server on the LAN
# (Ollama, LM Studio, vLLM). Choosing it is the explicit opt-in for http and
# private (and loopback) addresses.
LOCAL_PROVIDER = "local"


def _base_url_policy(provider: str) -> Dict[str, Any]:
    """Outbound policy for a provider's custom base_url.

    ``local``: http or https, private and loopback addresses allowed.
    Every other provider: https only, public addresses only. Link-local,
    metadata addresses and the stack's compose service names are always
    blocked (see ``outbound``).
    """
    if provider == LOCAL_PROVIDER:
        return {
            "allowed_schemes": ("http", "https"),
            "allow_private": True,
            "allow_loopback": True,
        }
    return {
        "allowed_schemes": ("https",),
        "allow_private": False,
        "allow_loopback": False,
    }


def validate_ai_base_url(provider: str, base_url: Optional[str]) -> Optional[str]:
    """Check a user-supplied base_url against the provider's policy.

    Returns the stripped URL (``None`` for an empty value). Raises
    ``outbound.OutboundBlockedError`` (a ``ValueError``). No DNS lookup:
    each request resolves the host again, checks it and pins the address.
    """
    if base_url is None or not base_url.strip():
        return None
    target = _outbound.validate_url(base_url.strip(), **_base_url_policy(provider))
    return target.url


async def _pin_endpoint(
    provider: str, url: str, custom: bool
) -> Tuple[str, Dict[str, str], Dict[str, str]]:
    """Return ``(url, extra_headers, extensions)`` for one provider request.

    Built-in provider endpoints are fixed public hosts and are used as they
    are. A user-supplied base_url is checked, resolved once and rewritten to
    the checked IP (``outbound.pin_url_for_httpx``) so DNS cannot move the
    request to another host after the check.
    """
    if not custom:
        return url, {}, {}
    try:
        return await _outbound.pin_url_for_httpx(url, **_base_url_policy(provider))
    except _outbound.OutboundBlockedError as exc:
        raise AIQueryError(f"base_url rejected: {exc}") from exc


def _network_error(provider: str, exc: BaseException) -> "AIQueryError":
    """Network failures name the exception type only, never the URL."""
    return AIQueryError(f"Network error calling {provider}: {type(exc).__name__}")


def _http_error(provider: str, status_code: int) -> "AIQueryError":
    """Upstream error bodies are not reflected; the status code is enough."""
    return AIQueryError(f"{provider} returned HTTP {status_code}.")


# Bounds the tool-call recursion. Each iteration is one round-trip to
# the LLM; in practice the model finishes in 1-3 calls.
MAX_ITERATIONS = 5

# Per-provider default endpoints. Users can override via the
# UserAIConfig.base_url column on a per-row basis.
_DEFAULT_ENDPOINTS = {
    "openai": "https://api.openai.com/v1/chat/completions",
    "openrouter": "https://openrouter.ai/api/v1/chat/completions",
    "groq": "https://api.groq.com/openai/v1/chat/completions",
}

# Fallback model when the user didn't specify one. Keep this conservative -
# any over-provisioning is on the user's account.
_DEFAULT_MODELS = {
    "openai": "gpt-4o-mini",
    "openrouter": "openai/gpt-4o-mini",
    "groq": "llama-3.3-70b-versatile",
    "copilot": "gpt-4o-mini",  # user MUST supply deployment via base_url
    "local": "llama3.1",  # whatever the local server has loaded
    "anthropic": "claude-haiku-4-5-20251001",  # cheap default; users pick Opus/Sonnet via UI
    "gemini": "gemini-2.0-flash-exp",
}

# Providers that speak the OpenAI chat-completions shape natively.
_OPENAI_COMPAT = {"openai", "openrouter", "groq", "copilot", "local"}

# Anthropic + Gemini have dedicated endpoints. The user's base_url override
# is still honoured for self-hosted gateways or Azure deployments.
_ANTHROPIC_ENDPOINT = "https://api.anthropic.com/v1/messages"
_ANTHROPIC_VERSION = "2023-06-01"
_GEMINI_BASE = "https://generativelanguage.googleapis.com/v1beta/models"

# Standard system prompt; shared across all providers so the model's
# behaviour is consistent regardless of which adapter we dispatch to.
_SYSTEM_PROMPT_BASE = (
    "You are NETMapper's network assistant. You can call the "
    "provided tools to fetch live information about the user's network "
    "(devices, switches, neighbors, alerts, stats). Be concise and cite "
    "the tool you used."
)

_SYSTEM_PROMPT_READ_ONLY_SUFFIX = " You have NO ability to modify anything."

_SYSTEM_PROMPT_SUGGEST_ACTION_SUFFIX = (
    " You have NO ability to execute changes. However, you MAY recommend "
    "write actions to the operator (e.g. CLI commands, alert rule changes). "
    "NEVER attempt to execute them yourself. When you recommend an action, "
    "format it inside a ```recommendation block so it is clearly distinguished "
    "from your analysis. The operator must copy and apply any recommendation "
    "manually."
)

# Legacy alias kept for any code that imports _SYSTEM_PROMPT directly.
_SYSTEM_PROMPT = _SYSTEM_PROMPT_BASE + _SYSTEM_PROMPT_READ_ONLY_SUFFIX


def build_system_prompt(scope: str = "read-only") -> str:
    """Return the system prompt for the given AI config scope.

    Parameters
    ----------
    scope:
        One of ``"read-only"`` or ``"suggest-action"``.  Unknown values
        fall back to ``"read-only"`` so future tiers do not break older
        code paths.
    """
    if scope == "suggest-action":
        return _SYSTEM_PROMPT_BASE + _SYSTEM_PROMPT_SUGGEST_ACTION_SUFFIX
    return _SYSTEM_PROMPT_BASE + _SYSTEM_PROMPT_READ_ONLY_SUFFIX


class AIQueryError(Exception):
    """Raised by the query loop on a non-recoverable failure.

    The /ai/query endpoint catches this and turns it into a 502/422 so
    the caller sees a clean error instead of a stack trace.
    """


def _resolve_endpoint(provider: str, base_url: Optional[str]) -> str:
    """Pick the chat-completions URL for one provider config row.

    `base_url` from the row wins when set (lets users point at a self-
    hosted gateway, Azure OpenAI deployment, or an OpenRouter mirror).
    Otherwise we use the canonical endpoint per provider.
    """
    if base_url:
        # User-supplied: normalised here, checked and pinned per request by
        # _pin_endpoint (and checked on save by validate_ai_base_url).
        return base_url.rstrip("/")
    if provider in _DEFAULT_ENDPOINTS:
        return _DEFAULT_ENDPOINTS[provider]
    if provider == "copilot":
        raise AIQueryError(
            "Microsoft Copilot / Azure OpenAI requires base_url. Set the "
            "config's base_url to your Azure deployment URL "
            "(e.g. https://YOUR-RESOURCE.openai.azure.com/openai/deployments/YOUR-DEPLOYMENT/chat/completions?api-version=2024-08-01-preview)"
        )
    if provider == "local":
        raise AIQueryError(
            "Local provider requires base_url (e.g. http://localhost:11434/v1/chat/completions for Ollama)."
        )
    raise AIQueryError(f"No endpoint resolver for provider {provider!r}")


def _resolve_model(provider: str, model: Optional[str]) -> str:
    """Pick a model name for one provider config row."""
    if model:
        return model
    if provider in _DEFAULT_MODELS:
        return _DEFAULT_MODELS[provider]
    raise AIQueryError(
        f"No default model for provider {provider!r}; set the config's model field."
    )


def _auth_headers(provider: str, api_key: str) -> Dict[str, str]:
    """Per-provider auth header for the chat-completions call."""
    if provider in {"openai", "openrouter", "groq", "local"}:
        # All speak the standard `Authorization: Bearer ...` header. Local
        # servers usually ignore it but accept it without complaint.
        return {"Authorization": f"Bearer {api_key}"}
    if provider == "copilot":
        # Azure OpenAI uses api-key header, not Bearer.
        return {"api-key": api_key}
    return {"Authorization": f"Bearer {api_key}"}


async def run_query(
    provider: str,
    api_key: str,
    model: Optional[str],
    base_url: Optional[str],
    user_prompt: str,
    user: Any,
    db: Any,
    prior_messages: Optional[List[Dict[str, Any]]] = None,
    scope: str = "read-only",
) -> Dict[str, Any]:
    """Execute the chat-completion query loop.

    Parameters
    ----------
    prior_messages:
        Optional list of previous conversation messages in OpenAI shape
        (``{"role": ..., "content": ...}``). When provided, they are
        inserted between the system prompt and the new user message so the
        model has the conversation history. The caller is responsible for
        keeping this list reasonable in length; the function does not truncate
        it.
    scope:
        The AI scope from the user's config row (``"read-only"`` or
        ``"suggest-action"``). Controls which system-prompt suffix is used.

    Returns
    -------
    {
      "answer": str,                              # the model's final text
      "tool_calls": [{"name": str, "ok": bool}],  # what was invoked
      "iterations": int,                          # round-trips to the model
    }
    """
    system_prompt = build_system_prompt(scope)

    # Build the cache key from the non-secret, deterministic parts of the call.
    # api_key is intentionally excluded (it is secret).
    # prior_messages is included so different conversation contexts don't collide.
    # The user id keeps one user's answers (built from tool results under that
    # user's permissions) away from another user; the endpoint hash keeps two
    # configs with different base_urls apart.
    resolved_model = _resolve_model(provider, model)
    endpoint_hash = hashlib.sha256(
        f"{provider}\n{base_url or ''}\n{resolved_model}".encode("utf-8")
    ).hexdigest()
    cache_key_payload = {
        "user_id": getattr(user, "id", None),
        "endpoint": endpoint_hash,
        "provider": provider,
        "model": resolved_model,
        "user_prompt": user_prompt,
        "system_prompt": system_prompt,
        "temperature": None,  # NETMapper does not expose temperature yet
        "prior_messages": prior_messages or [],
    }

    # Dispatch to the provider's native adapter.
    # Each adapter returns the same {answer, tool_calls, iterations} shape.
    # Each dispatch is wrapped with the LRU cache.
    if provider == "anthropic":

        async def _fetch_anthropic() -> Dict[str, Any]:
            return await _run_anthropic(
                api_key=api_key,
                model=model,
                base_url=base_url,
                user_prompt=user_prompt,
                user=user,
                db=db,
                prior_messages=prior_messages,
                system_prompt=system_prompt,
            )

        return await _ai_cache.cached_call(cache_key_payload, _fetch_anthropic)

    if provider == "gemini":

        async def _fetch_gemini() -> Dict[str, Any]:
            return await _run_gemini(
                api_key=api_key,
                model=model,
                base_url=base_url,
                user_prompt=user_prompt,
                user=user,
                db=db,
                prior_messages=prior_messages,
                system_prompt=system_prompt,
            )

        return await _ai_cache.cached_call(cache_key_payload, _fetch_gemini)

    if provider not in _OPENAI_COMPAT:
        raise AIQueryError(
            f"Unknown AI provider {provider!r}. Supported: openai / "
            "anthropic / gemini / openrouter / groq / copilot / local."
        )

    async def _fetch_openai_compat() -> Dict[str, Any]:
        endpoint, _pin_headers, _extensions = await _pin_endpoint(
            provider, _resolve_endpoint(provider, base_url), bool(base_url)
        )
        _model_name = resolved_model
        _headers = {
            "Content-Type": "application/json",
            **_auth_headers(provider, api_key),
            **_pin_headers,
        }

        _messages: List[Dict[str, Any]] = [{"role": "system", "content": system_prompt}]
        if prior_messages:
            _messages.extend(prior_messages)
        _messages.append({"role": "user", "content": user_prompt})
        _tools = ai_gateway.tool_schemas()

        _invoked: List[Dict[str, Any]] = []
        _final_answer: Optional[str] = None
        _iterations = 0

        async with httpx.AsyncClient(timeout=httpx.Timeout(60.0)) as _client:
            while _iterations < MAX_ITERATIONS:
                _iterations += 1
                _payload = {
                    "model": _model_name,
                    "messages": _messages,
                    "tools": _tools,
                    "tool_choice": "auto",
                }
                try:
                    _resp = await _client.post(
                        endpoint,
                        headers=_headers,
                        json=_payload,
                        extensions=_extensions,
                    )
                except httpx.RequestError as exc:
                    raise _network_error(provider, exc) from exc

                if _resp.status_code == 401:
                    raise AIQueryError(
                        f"{provider} rejected the API key (401). "
                        "Update the credential in /me/ai-configs."
                    )
                if _resp.status_code == 429:
                    raise AIQueryError(
                        f"{provider} rate limit (429). Try again in a moment."
                    )
                if _resp.status_code >= 400:
                    raise _http_error(provider, _resp.status_code)

                try:
                    _data = _resp.json()
                except json.JSONDecodeError as exc:
                    raise AIQueryError(f"{provider} returned non-JSON.") from exc

                _choices = _data.get("choices") or []
                if not _choices:
                    raise AIQueryError(f"{provider} response had no choices.")
                _msg = _choices[0].get("message") or {}
                _tool_calls = _msg.get("tool_calls") or []

                if not _tool_calls:
                    _final_answer = (_msg.get("content") or "").strip()
                    break

                _messages.append(_msg)
                for _call in _tool_calls:
                    _func = _call.get("function") or {}
                    _name = _func.get("name") or ""
                    _raw_args = _func.get("arguments") or "{}"
                    try:
                        _args = (
                            json.loads(_raw_args)
                            if isinstance(_raw_args, str)
                            else _raw_args
                        )
                    except json.JSONDecodeError:
                        _args = {}
                    _result = await ai_gateway.execute_tool_call(_name, _args, user, db)
                    _invoked.append({"name": _name, "ok": bool(_result.get("ok"))})
                    _messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": _call.get("id") or "",
                            "name": _name,
                            "content": json.dumps(_result, default=str),
                        }
                    )

        if _final_answer is None:
            _final_answer = (
                f"(The model was still working after {MAX_ITERATIONS} tool calls; "
                "stopped to avoid runaway. Try a more specific prompt.)"
            )

        return {
            "answer": _final_answer,
            "tool_calls": _invoked,
            "iterations": _iterations,
        }

    return await _ai_cache.cached_call(cache_key_payload, _fetch_openai_compat)


# ---------------------------------------------------------------------------
# Anthropic Messages API adapter
# ---------------------------------------------------------------------------


def _anthropic_tools_from_openai(
    openai_tools: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Translate OpenAI function-calling tool schemas to Anthropic shape.

    OpenAI: {type: "function", function: {name, description, parameters}}
    Anthropic: {name, description, input_schema}
    """
    out: List[Dict[str, Any]] = []
    for tool in openai_tools:
        fn = tool.get("function") or {}
        out.append(
            {
                "name": fn.get("name", ""),
                "description": fn.get("description", ""),
                "input_schema": fn.get("parameters")
                or {"type": "object", "properties": {}},
            }
        )
    return out


def _anthropic_messages_from_openai(
    prior: Optional[List[Dict[str, Any]]],
    user_prompt: str,
) -> List[Dict[str, Any]]:
    """Translate OpenAI-shape prior messages to Anthropic shape.

    Anthropic does NOT accept a "system" role inside messages; that goes
    in the top-level `system` field. We strip "system" messages and rely on
    the caller having passed _SYSTEM_PROMPT separately. "tool" and
    "assistant with tool_calls" entries from a prior OpenAI conversation
    are normalised to assistant-role + user-role tool_result blocks.
    """
    out: List[Dict[str, Any]] = []
    if prior:
        for m in prior:
            role = m.get("role")
            if role == "system":
                # Already handled at the top level.
                continue
            content = m.get("content")
            if role in ("user", "assistant") and isinstance(content, str):
                out.append({"role": role, "content": content})
            # Tool messages and assistant-with-tool_calls from a mixed-
            # provider conversation history are best-effort dropped here;
            # tool round-trips ALWAYS happen inside one provider's loop.
    out.append({"role": "user", "content": user_prompt})
    return out


async def _run_anthropic(
    *,
    api_key: str,
    model: Optional[str],
    base_url: Optional[str],
    user_prompt: str,
    user: Any,
    db: Any,
    prior_messages: Optional[List[Dict[str, Any]]],
    system_prompt: str = _SYSTEM_PROMPT,
) -> Dict[str, Any]:
    """Anthropic Messages API loop with tool_use support."""
    endpoint, pin_headers, extensions = await _pin_endpoint(
        "anthropic", (base_url or _ANTHROPIC_ENDPOINT).rstrip("/"), bool(base_url)
    )
    model_name = _resolve_model("anthropic", model)
    headers = {
        "Content-Type": "application/json",
        "x-api-key": api_key,
        "anthropic-version": _ANTHROPIC_VERSION,
        **pin_headers,
    }

    messages = _anthropic_messages_from_openai(prior_messages, user_prompt)
    tools = _anthropic_tools_from_openai(ai_gateway.tool_schemas())

    invoked: List[Dict[str, Any]] = []
    final_answer: Optional[str] = None
    iterations = 0

    async with httpx.AsyncClient(timeout=httpx.Timeout(60.0)) as client:
        while iterations < MAX_ITERATIONS:
            iterations += 1
            payload = {
                "model": model_name,
                "max_tokens": 4096,
                "system": system_prompt,
                "messages": messages,
                "tools": tools,
            }
            try:
                resp = await client.post(
                    endpoint, headers=headers, json=payload, extensions=extensions
                )
            except httpx.RequestError as exc:
                raise _network_error("anthropic", exc) from exc

            if resp.status_code == 401:
                raise AIQueryError("anthropic rejected the API key (401).")
            if resp.status_code == 429:
                raise AIQueryError("anthropic rate limit (429). Try again in a moment.")
            if resp.status_code >= 400:
                raise _http_error("anthropic", resp.status_code)

            try:
                data = resp.json()
            except json.JSONDecodeError as exc:
                raise AIQueryError("anthropic returned non-JSON.") from exc

            stop_reason = data.get("stop_reason")
            content_blocks: List[Dict[str, Any]] = data.get("content") or []

            if stop_reason != "tool_use":
                # Final answer. Concatenate any text blocks.
                texts = [
                    b.get("text", "") for b in content_blocks if b.get("type") == "text"
                ]
                final_answer = "\n".join(t for t in texts if t).strip()
                break

            # Model asked for tools. Append the assistant turn (entire
            # content list verbatim) then a single user turn containing
            # one tool_result block per tool_use.
            messages.append({"role": "assistant", "content": content_blocks})

            tool_result_blocks: List[Dict[str, Any]] = []
            for block in content_blocks:
                if block.get("type") != "tool_use":
                    continue
                name = block.get("name") or ""
                args = block.get("input") or {}
                tool_use_id = block.get("id") or ""
                result = await ai_gateway.execute_tool_call(name, args, user, db)
                invoked.append({"name": name, "ok": bool(result.get("ok"))})
                tool_result_blocks.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": tool_use_id,
                        # Anthropic accepts either a string or a content
                        # array; a string is simplest and matches what the
                        # OpenAI adapter sends.
                        "content": json.dumps(result, default=str),
                    }
                )
            messages.append({"role": "user", "content": tool_result_blocks})

    if final_answer is None:
        final_answer = (
            f"(The model was still working after {MAX_ITERATIONS} tool calls; "
            "stopped to avoid runaway. Try a more specific prompt.)"
        )

    return {"answer": final_answer, "tool_calls": invoked, "iterations": iterations}


# ---------------------------------------------------------------------------
# Google Gemini Generative Language API adapter
# ---------------------------------------------------------------------------


def _gemini_tools_from_openai(
    openai_tools: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Translate OpenAI function-calling tool schemas to Gemini shape.

    OpenAI: [{type: "function", function: {name, description, parameters}}]
    Gemini: [{function_declarations: [{name, description, parameters}, ...]}]

    Gemini also rejects JSON Schema `additionalProperties` and a few other
    standard keywords; we strip them defensively. The parameters object's
    `type` must be uppercase (`"OBJECT"`) per the Gemini schema enum.
    """
    decls = []
    for tool in openai_tools:
        fn = tool.get("function") or {}
        params = fn.get("parameters") or {"type": "object", "properties": {}}
        cleaned = _gemini_clean_schema(params)
        decls.append(
            {
                "name": fn.get("name", ""),
                "description": fn.get("description", ""),
                "parameters": cleaned,
            }
        )
    return [{"function_declarations": decls}]


def _gemini_clean_schema(schema: Dict[str, Any]) -> Dict[str, Any]:
    """Strip JSON Schema keywords Gemini rejects + uppercase `type` values."""
    if not isinstance(schema, dict):
        return schema
    drop = {"additionalProperties", "$schema", "definitions", "examples"}
    out: Dict[str, Any] = {}
    for k, v in schema.items():
        if k in drop:
            continue
        if k == "type" and isinstance(v, str):
            out[k] = v.upper()
        elif k == "properties" and isinstance(v, dict):
            out[k] = {pname: _gemini_clean_schema(pv) for pname, pv in v.items()}
        elif k == "items" and isinstance(v, dict):
            out[k] = _gemini_clean_schema(v)
        else:
            out[k] = v
    return out


def _gemini_contents_from_openai(
    prior: Optional[List[Dict[str, Any]]],
    user_prompt: str,
) -> List[Dict[str, Any]]:
    """Translate OpenAI-shape prior messages to Gemini contents.

    Gemini accepts only "user" and "model" roles; system goes in a
    separate `system_instruction` field which the caller adds.
    """
    out: List[Dict[str, Any]] = []
    if prior:
        for m in prior:
            role = m.get("role")
            content = m.get("content")
            if role == "system":
                continue
            mapped_role = "user" if role == "user" else "model"
            if isinstance(content, str):
                out.append({"role": mapped_role, "parts": [{"text": content}]})
    out.append({"role": "user", "parts": [{"text": user_prompt}]})
    return out


async def _run_gemini(
    *,
    api_key: str,
    model: Optional[str],
    base_url: Optional[str],
    user_prompt: str,
    user: Any,
    db: Any,
    prior_messages: Optional[List[Dict[str, Any]]],
    system_prompt: str = _SYSTEM_PROMPT,
) -> Dict[str, Any]:
    """Google Gemini generateContent loop with functionCall support."""
    model_name = _resolve_model("gemini", model)
    base = (base_url or _GEMINI_BASE).rstrip("/")
    endpoint, pin_headers, extensions = await _pin_endpoint(
        "gemini", f"{base}/{model_name}:generateContent", bool(base_url)
    )
    headers = {
        "Content-Type": "application/json",
        "x-goog-api-key": api_key,
        **pin_headers,
    }

    contents = _gemini_contents_from_openai(prior_messages, user_prompt)
    tools = _gemini_tools_from_openai(ai_gateway.tool_schemas())

    invoked: List[Dict[str, Any]] = []
    final_answer: Optional[str] = None
    iterations = 0

    async with httpx.AsyncClient(timeout=httpx.Timeout(60.0)) as client:
        while iterations < MAX_ITERATIONS:
            iterations += 1
            payload = {
                "system_instruction": {"parts": [{"text": system_prompt}]},
                "contents": contents,
                "tools": tools,
                "tool_config": {
                    "function_calling_config": {"mode": "AUTO"},
                },
            }
            try:
                resp = await client.post(
                    endpoint, headers=headers, json=payload, extensions=extensions
                )
            except httpx.RequestError as exc:
                raise _network_error("gemini", exc) from exc

            if resp.status_code == 401 or resp.status_code == 403:
                raise AIQueryError(f"gemini rejected the API key ({resp.status_code}).")
            if resp.status_code == 429:
                raise AIQueryError("gemini rate limit (429). Try again in a moment.")
            if resp.status_code >= 400:
                raise _http_error("gemini", resp.status_code)

            try:
                data = resp.json()
            except json.JSONDecodeError as exc:
                raise AIQueryError("gemini returned non-JSON.") from exc

            candidates = data.get("candidates") or []
            if not candidates:
                # Gemini sometimes returns a promptFeedback block with no
                # candidates (safety blocking). Surface only the block reason,
                # a short enum, never the upstream body.
                pf = data.get("promptFeedback") or {}
                reason = pf.get("blockReason") if isinstance(pf, dict) else None
                reason_text = (
                    f" (blockReason={reason})"
                    if isinstance(reason, str) and reason.isidentifier()
                    else ""
                )
                raise AIQueryError(f"gemini returned no candidates{reason_text}.")

            cand = candidates[0]
            cand_content = cand.get("content") or {}
            parts: List[Dict[str, Any]] = cand_content.get("parts") or []

            # Collect any functionCall parts; if none, treat the response as final.
            fn_call_parts = [p for p in parts if "functionCall" in p]
            if not fn_call_parts:
                texts = [p.get("text", "") for p in parts if "text" in p]
                final_answer = "\n".join(t for t in texts if t).strip()
                break

            # Append the model's reply (entire parts list) so context is preserved.
            contents.append({"role": "model", "parts": parts})

            # Execute each tool call and append one user turn carrying all
            # functionResponse parts.
            response_parts: List[Dict[str, Any]] = []
            for p in fn_call_parts:
                fc = p["functionCall"]
                name = fc.get("name") or ""
                args = fc.get("args") or {}
                result = await ai_gateway.execute_tool_call(name, args, user, db)
                invoked.append({"name": name, "ok": bool(result.get("ok"))})
                response_parts.append(
                    {
                        "functionResponse": {
                            "name": name,
                            # Gemini expects an object here.
                            "response": result,
                        }
                    }
                )
            contents.append({"role": "user", "parts": response_parts})

    if final_answer is None:
        final_answer = (
            f"(The model was still working after {MAX_ITERATIONS} tool calls; "
            "stopped to avoid runaway. Try a more specific prompt.)"
        )

    return {"answer": final_answer, "tool_calls": invoked, "iterations": iterations}
