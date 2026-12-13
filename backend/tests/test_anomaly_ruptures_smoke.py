"""Dependency smoke test for ruptures + numpy + scipy.

Verifies that the three scientific packages installed for the anomaly
scorers are importable and report the expected version
prefix.  If this test fails the venv is missing the lockfile artifacts
and needs to be rebuilt with `bash scripts/lock-deps.sh && pip install`.
"""

from __future__ import annotations

import pytest


@pytest.mark.unit
@pytest.mark.anomaly
def test_ruptures_numpy_scipy_importable() -> None:
    """Import ruptures, numpy, scipy and verify ruptures is 1.1.x."""
    import importlib

    ruptures = importlib.import_module("ruptures")
    numpy = importlib.import_module("numpy")
    scipy = importlib.import_module("scipy")

    # ruptures uses a v-prefixed version string (e.g. "v1.1.10").
    version = ruptures.__version__.lstrip("v")
    assert version.startswith(
        "1.1."
    ), f"Expected ruptures 1.1.x but got {ruptures.__version__!r}"
    # numpy and scipy version checks are intentionally loose - we pin
    # them as transitives of ruptures and the acceptable range shifts
    # with each ruptures release.  The import itself is the real gate.
    assert numpy.__version__, "numpy has no __version__"
    assert scipy.__version__, "scipy has no __version__"
