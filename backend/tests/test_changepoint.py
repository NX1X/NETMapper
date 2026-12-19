"""Tests for netmapper.changepoint (PELT with the RBF kernel cost).

Parity fixture
--------------
``fixtures/changepoint/pelt_rbf_parity.json`` holds 120 cases: an input
signal, ``pen``, ``min_size``, ``jump`` and the breakpoints (or the error)
that ``ruptures.Pelt(model="rbf", min_size=..., jump=...).fit(signal)
.predict(pen=...)`` returned with ruptures 1.1.10.  The fixtures were made
once, on 2026-12-19, by a throw-away script (kept out of the repository)
that ran ruptures in a venv with the old lock.  The script built seeded
(numpy default_rng) series:

- Poisson count series of 60 days, the shape and length that
  ``anomaly.score_changepoint`` feeds in: steps up, a raised block, ramps,
  noise only, a recent burst, constant series and a single spike, each with
  several penalties around the default of 10;
- Gaussian series with a step, rounded to 4 decimals;
- very short series (n = 1 to 7), including the cases where ruptures
  raises ``BadSegmentationParameters``;
- a grid of ``min_size`` in (1, 3, 5) by ``jump`` in (1, 2, 5);
- longer series (120 and 365 samples) and a 2-D signal.

The test needs no ruptures at run time: it only compares
``pelt_rbf`` with the stored expectations.  A ruptures error is expected
as ``ValueError`` here.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pytest
from hypothesis import given, settings, strategies as st

from netmapper.changepoint import pelt_rbf

pytestmark = [pytest.mark.unit, pytest.mark.anomaly]

FIXTURE = Path(__file__).parent / "fixtures" / "changepoint" / "pelt_rbf_parity.json"
_CASES = json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]


@pytest.mark.parametrize("case", _CASES, ids=[c["name"] for c in _CASES])
def test_parity_with_ruptures_fixture(case):
    kwargs = {"min_size": case["min_size"], "jump": case["jump"]}
    if "expected_error" in case:
        with pytest.raises(ValueError):
            pelt_rbf(case["signal"], case["pen"], **kwargs)
        return
    assert pelt_rbf(case["signal"], case["pen"], **kwargs) == case["expected"]


def test_fixture_covers_anomaly_parameters():
    """The fixture must include the exact call that anomaly.py makes."""
    assert any(
        c["min_size"] == 2
        and c["jump"] == 1
        and c["pen"] == 10.0
        and len(c["signal"]) == 60
        and len(c.get("expected", [])) > 1
        for c in _CASES
    )


def test_clear_step_is_found():
    signal = [0.0] * 30 + [10.0] * 30
    assert pelt_rbf(signal, 10.0, min_size=2, jump=1) == [30, 60]


def test_accepts_column_vector():
    signal = np.array([0.0] * 30 + [10.0] * 30).reshape(-1, 1)
    assert pelt_rbf(signal, 10.0, min_size=2, jump=1) == [30, 60]


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_rejects_non_finite(bad):
    with pytest.raises(ValueError):
        pelt_rbf([1.0, 2.0, bad, 4.0], 10.0, min_size=2, jump=1)


def test_rejects_empty_and_3d():
    with pytest.raises(ValueError):
        pelt_rbf([], 10.0)
    with pytest.raises(ValueError):
        pelt_rbf(np.zeros((4, 2, 2)), 10.0)


def test_rejects_bad_jump():
    with pytest.raises(ValueError):
        pelt_rbf([1.0, 2.0, 3.0], 10.0, jump=0)


def test_rejects_signal_shorter_than_min_size():
    with pytest.raises(ValueError):
        pelt_rbf([1.0, 2.0, 3.0], 10.0, min_size=4, jump=1)


# ---------------------------------------------------------------------------
# Properties
# ---------------------------------------------------------------------------


@st.composite
def _problems(draw):
    min_size = draw(st.integers(min_value=1, max_value=5))
    jump = draw(st.integers(min_value=1, max_value=4))
    n = draw(st.integers(min_value=min_size, max_value=80))
    signal = draw(
        st.lists(
            st.floats(
                min_value=-1e3, max_value=1e3, allow_nan=False, allow_infinity=False
            ),
            min_size=n,
            max_size=n,
        )
    )
    pen = draw(st.floats(min_value=0.1, max_value=100.0))
    return signal, pen, min_size, jump


@settings(max_examples=150, deadline=None)
@given(_problems())
def test_breakpoint_properties(problem):
    signal, pen, min_size, jump = problem
    n = len(signal)
    bkps = pelt_rbf(signal, pen, min_size=min_size, jump=jump)

    assert bkps[-1] == n
    assert bkps == sorted(set(bkps))
    assert all(isinstance(b, int) for b in bkps)
    starts = [0] + bkps[:-1]
    assert all(end - start >= min_size for start, end in zip(starts, bkps))
    # Inner breakpoints lie on the jump grid.
    assert all(b % jump == 0 for b in bkps[:-1])
    # Deterministic.
    assert pelt_rbf(signal, pen, min_size=min_size, jump=jump) == bkps


@settings(max_examples=50, deadline=None)
@given(
    st.integers(min_value=2, max_value=80),
    st.floats(min_value=-1e3, max_value=1e3, allow_nan=False),
)
def test_constant_signal_has_no_change_point(n, value):
    assert pelt_rbf([value] * n, 10.0, min_size=2, jump=1) == [n]
