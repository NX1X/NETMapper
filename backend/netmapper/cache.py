"""cache.py - In-process TTL cache.

Thin wrapper around a dict with monotonic timestamps.  No external
dependencies; stdlib only.

Public API
----------
``cached_with_ttl(seconds)`` - decorator that caches a function's return
    value keyed by (func_qualname, *args, **kwargs-sorted-tuple) for
    ``seconds`` seconds.  Thread-safe only at CPython's GIL level (fine
    for the FastAPI single-process model).

``invalidate_all()`` - clear every in-process cache bucket immediately.
    Called on scan completion and on switch/device mutation so stale
    summaries are never served after a write.

Design notes
------------
- Results are stored as ``{cache_key: (expire_monotonic, value)}``.
- The key includes the function's qualified name so two different
  functions with the same arg signature never collide.
- ``hashable_key`` coerces the call arguments to a nested tuple; if a
  value is not hashable (e.g. a SQLAlchemy Session) the hash falls back
  to ``id(value)``.  In practice the callers in main.py always include
  the user-id int and a query-string hash, both of which are hashable.
- There is no background eviction task; stale entries are reaped lazily
  on the next lookup for the same key.  This is safe at the target
  deployment scale (tens of endpoints, seconds-level TTL, single process).
"""

from __future__ import annotations

import functools
import logging
import time
from typing import Any, Callable, Dict, Tuple

logger = logging.getLogger(__name__)

# Global store: cache_key -> (expire_at_monotonic, value)
_STORE: Dict[Any, Tuple[float, Any]] = {}


def _make_key(func: Callable, args: tuple, kwargs: dict) -> Any:
    """Derive a hashable cache key from (func, args, kwargs)."""

    def _to_hashable(v: Any) -> Any:
        try:
            hash(v)
            return v
        except TypeError:
            return id(v)

    parts: list = [func.__qualname__]
    for a in args:
        parts.append(_to_hashable(a))
    for k in sorted(kwargs):
        parts.append((k, _to_hashable(kwargs[k])))
    return tuple(parts)


def cached_with_ttl(seconds: int) -> Callable:
    """Decorator: cache the wrapped function's return value for ``seconds`` seconds.

    The cache is keyed by (func_qualname, *args, **sorted_kwargs) so
    different call-sites with the same argument shapes do not collide.

    Usage::

        @cached_with_ttl(30)
        def expensive(user_id: int, query_hash: str):
            ...

    The decorator preserves ``__name__``, ``__doc__``, and the original
    function's identity via ``functools.wraps``.
    """

    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            key = _make_key(func, args, kwargs)
            now = time.monotonic()
            entry = _STORE.get(key)
            if entry is not None:
                expire_at, cached_value = entry
                if now < expire_at:
                    logger.debug("cache HIT  key=%s", key)
                    return cached_value
                # Stale entry - fall through to recompute.
                del _STORE[key]

            result = func(*args, **kwargs)
            _STORE[key] = (now + seconds, result)
            logger.debug("cache MISS key=%s ttl=%ds", key, seconds)
            return result

        return wrapper

    return decorator


def invalidate_all() -> int:
    """Clear all cached entries immediately.

    Returns the number of entries that were dropped so the caller can
    log it if desired.

    Called by scan completion and switch/device mutation endpoints in
    main.py so RBAC-scoped list responses never go stale after a write.
    """
    count = len(_STORE)
    _STORE.clear()
    if count:
        logger.debug("cache: invalidated %d entries", count)
    return count


def cache_size() -> int:
    """Return the current number of live entries (for diagnostics)."""
    return len(_STORE)
