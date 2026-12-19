"""Dependency smoke test for numpy + scipy.

Verifies that the two scientific packages used by the anomaly scorers
(EWMA, STL residual and the PELT change-point detector in
``netmapper.changepoint``) are importable.  If this test fails the venv is
missing the lockfile artifacts and needs to be rebuilt with
`bash scripts/lock-deps.sh && pip install`.
"""

from __future__ import annotations

import pytest


@pytest.mark.unit
@pytest.mark.anomaly
def test_numpy_scipy_importable() -> None:
    """Import numpy, scipy and the change-point module."""
    import importlib

    numpy = importlib.import_module("numpy")
    scipy = importlib.import_module("scipy")
    importlib.import_module("scipy.spatial.distance")
    importlib.import_module("netmapper.changepoint")

    # Version checks are intentionally loose: the lock file pins the exact
    # versions.  The import itself is the real gate.
    assert numpy.__version__, "numpy has no __version__"
    assert scipy.__version__, "scipy has no __version__"
