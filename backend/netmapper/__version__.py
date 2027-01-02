"""NETMapper's release version: the one place the backend reads it from.

The FastAPI app (``GET /capabilities``, ``GET /admin/system``), the
``/metrics`` build info, the update check and telemetry all import
``__version__`` from here. Do not copy the number into another module.

The image installs the requirements only, not the ``netmapper`` package
itself, so ``importlib.metadata`` has no version to read there. This file
works in the image, in a source checkout and in the tests.

``scripts/check-version.sh`` checks that this value, ``backend/pyproject.toml``,
``frontend/package.json``, ``frontend/package-lock.json`` and the Helm chart
``appVersion`` all carry the release version, and fails on any other
hard-coded copy.
"""

__version__ = "0.5.0-alpha.1"
