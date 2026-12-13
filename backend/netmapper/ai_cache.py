"""ai_cache.py - In-memory LRU cache for AI provider responses.

Wraps the expensive AI provider HTTP round-trip with a short-lived cache so
that repeated identical prompts within a short window (e.g. browser refresh,
duplicate UI submissions) are served from memory.

Cache key is SHA-256 of the serialised key payload, hex-encoded. Two calls
with different temperature never collide.

The cache is process-wide, so the payload must name everything that makes an
answer private. ``ai_query.run_query`` includes the calling user's id (an
answer is built from tool results under that user's permissions) and a hash
of provider, base_url and model (two configs never share answers), next to
the model, prompts, temperature and prior messages.

Design decisions
----------------
* In-memory only (stdlib ``collections.OrderedDict`` LRU). No Redis dep.
* Capacity: 100 entries (configurable via ``CAPACITY`` module constant).
* TTL: 5 minutes (``TTL_SECONDS`` module constant).
* Eviction: LRU on capacity overflow + lazy TTL expiry on read.
* Thread-safety: CPython GIL is sufficient for the single-worker FastAPI
  model. No explicit lock; dict mutations are atomic at the GIL level.
* Disabled path: ``NETMAPPER_AI_CACHE_DISABLED=1`` short-circuits every
  lookup to the fetch_fn so tests that need deterministic behaviour can
  disable the cache without patching internals.

Public API
----------
``cached_call(key_payload, fetch_fn) -> Any``
    Look up *key_payload* dict in the cache. On hit return the stored value
    and increment the hit counter. On miss call ``await fetch_fn()`` (must be
    an awaitable), store the result, increment the miss counter.

``reset_cache()``
    Clear all entries + reset counters. Test hook.

``get_stats() -> dict``
    Return ``{hits, misses, size, capacity, ttl_seconds}``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from collections import OrderedDict
from typing import Any, Awaitable, Callable, Dict

from netmapper import settings_registry as _settings

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

CAPACITY: int = 100
TTL_SECONDS: int = 300  # 5 minutes


# ---------------------------------------------------------------------------
# Internal state
# ---------------------------------------------------------------------------

# OrderedDict used as an LRU: most-recently-accessed entries are moved to the
# end; the front is evicted when the dict exceeds CAPACITY.
# Value shape: (expire_at_monotonic: float, result: Any)
_STORE: OrderedDict[str, tuple[float, Any]] = OrderedDict()

_hits: int = 0
_misses: int = 0


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def make_cache_key(key_payload: Dict[str, Any]) -> str:
    """Derive a deterministic SHA-256 hex key from *key_payload*.

    The payload is normalised: keys are sorted, the dict is JSON-serialised
    with ``sort_keys=True``, then SHA-256-hashed. This ensures two logically
    equivalent payloads (same keys in different insertion order) hash the same.

    Parameters
    ----------
    key_payload:
        A JSON-serialisable dict containing (at minimum) ``model``,
        ``prompt``, ``system_prompt``, and ``temperature``; AI query callers
        also pass ``user_id`` and ``endpoint`` (see module docs). Unknown keys are
        allowed and included in the hash so callers can add future dimensions
        without changing this function.
    """
    canonical = json.dumps(key_payload, sort_keys=True, ensure_ascii=True)
    return hashlib.sha256(canonical.encode()).hexdigest()


async def cached_call(
    key_payload: Dict[str, Any],
    fetch_fn: Callable[[], Awaitable[Any]],
) -> Any:
    """Return a cached AI response or call *fetch_fn* on a cache miss.

    Parameters
    ----------
    key_payload:
        Dict passed verbatim to :func:`make_cache_key`.
    fetch_fn:
        Zero-argument async callable that performs the actual provider call.
        Called only on a cache miss.

    Returns
    -------
    The provider response (cached or fresh).
    """
    global _hits, _misses  # noqa: PLW0603

    # Bypass when disabled.
    if _settings.get_bool("ai_cache_disabled"):
        return await fetch_fn()

    cache_key = make_cache_key(key_payload)
    now = time.monotonic()

    # --- Cache lookup ---
    entry = _STORE.get(cache_key)
    if entry is not None:
        expire_at, result = entry
        if now < expire_at:
            # Move to end (most recently used).
            _STORE.move_to_end(cache_key)
            _hits += 1
            logger.debug("ai_cache: HIT key=%s...", cache_key[:12])
            return result
        # Expired: evict this entry.
        del _STORE[cache_key]

    # --- Cache miss: call the provider ---
    _misses += 1
    logger.debug("ai_cache: MISS key=%s...", cache_key[:12])
    result = await fetch_fn()

    # --- Store result ---
    _STORE[cache_key] = (now + TTL_SECONDS, result)
    _STORE.move_to_end(cache_key)

    # LRU eviction if over capacity.
    while len(_STORE) > CAPACITY:
        evicted_key, _ = _STORE.popitem(last=False)
        logger.debug("ai_cache: EVICT key=%s...", evicted_key[:12])

    return result


def reset_cache() -> None:
    """Clear all cache entries and reset hit/miss counters. Test hook."""
    global _hits, _misses  # noqa: PLW0603
    _STORE.clear()
    _hits = 0
    _misses = 0
    logger.debug("ai_cache: reset")


def get_stats() -> Dict[str, Any]:
    """Return current cache statistics.

    Returns
    -------
    dict with keys: hits, misses, size, capacity, ttl_seconds.
    """
    return {
        "hits": _hits,
        "misses": _misses,
        "size": len(_STORE),
        "capacity": CAPACITY,
        "ttl_seconds": TTL_SECONDS,
    }
