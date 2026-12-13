"""Tests for backend/cache.py.

Covers:
* cached_with_ttl - returns cached value inside TTL, recomputes after.
* invalidate_all - clears all cached entries.
* Different functions do not collide.
* Different arg combinations produce separate entries.
"""

from __future__ import annotations

import time

import pytest

from netmapper.cache import cached_with_ttl, invalidate_all, cache_size


@pytest.fixture(autouse=True)
def clear_cache():
    """Ensure the cache is empty before and after each test."""
    invalidate_all()
    yield
    invalidate_all()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_counter_func(ttl: int = 60):
    """Return a (call_count_ref, cached_func) pair."""
    call_count = [0]

    @cached_with_ttl(ttl)
    def _counted(x: int) -> int:
        call_count[0] += 1
        return x * 2

    return call_count, _counted


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestCachedWithTtl:
    def test_result_is_returned(self):
        call_count, func = _make_counter_func()
        result = func(5)
        assert result == 10

    def test_cached_value_returned_second_call(self):
        call_count, func = _make_counter_func()
        func(3)
        func(3)
        assert call_count[0] == 1, "function should only be called once"

    def test_different_args_produce_different_cache_entries(self):
        call_count, func = _make_counter_func()
        r1 = func(1)
        r2 = func(2)
        assert r1 == 2
        assert r2 == 4
        assert call_count[0] == 2

    def test_different_decorated_functions_do_not_collide(self):
        """Two independently-decorated functions with distinct names are separate."""
        count_x = [0]
        count_y = [0]

        @cached_with_ttl(60)
        def func_x(n: int) -> int:
            count_x[0] += 1
            return n + 1

        @cached_with_ttl(60)
        def func_y(n: int) -> int:
            count_y[0] += 1
            return n + 2

        func_x(7)
        func_y(7)
        assert count_x[0] == 1
        assert count_y[0] == 1
        # A second call to func_x should NOT trigger func_y.
        func_x(7)
        assert count_x[0] == 1
        assert count_y[0] == 1

    def test_expired_entry_triggers_recompute(self, monkeypatch):
        call_count, func = _make_counter_func(ttl=1)

        # First call.
        func(9)
        assert call_count[0] == 1

        # Advance monotonic time past TTL.
        original_monotonic = time.monotonic
        monkeypatch.setattr(time, "monotonic", lambda: original_monotonic() + 2.0)

        # Second call after expiry should recompute.
        func(9)
        assert call_count[0] == 2

    def test_preserves_function_name(self):
        @cached_with_ttl(30)
        def my_named_func(x):
            return x

        assert my_named_func.__name__ == "my_named_func"

    def test_cache_size_increases(self):
        _, func = _make_counter_func()
        func(1)
        func(2)
        func(3)
        assert cache_size() >= 3


@pytest.mark.unit
class TestInvalidateAll:
    def test_invalidate_clears_all_entries(self):
        call_count, func = _make_counter_func()
        func(1)
        assert cache_size() >= 1

        invalidate_all()
        assert cache_size() == 0

    def test_invalidate_returns_count(self):
        _, func = _make_counter_func()
        func(1)
        func(2)
        count = invalidate_all()
        assert count >= 2

    def test_function_called_again_after_invalidate(self):
        call_count, func = _make_counter_func()
        func(5)
        assert call_count[0] == 1

        invalidate_all()

        func(5)
        assert call_count[0] == 2

    def test_invalidate_empty_cache_returns_zero(self):
        count = invalidate_all()
        assert count == 0
