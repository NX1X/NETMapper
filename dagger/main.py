"""NETMapper local-CI pipeline (skeleton).

Runs the same gates as `.github/workflows/ci.yml` locally via Dagger,
without consuming GitHub Actions minutes. Useful when the GH Actions
free-tier quota is exhausted or when a developer wants a faster local
feedback loop.

Status: SKELETON v0.1. The pipelines below mirror the existing
`scripts/dev-verify.sh` (ruff + black + pytest + npm lint + npm build
+ vitest) but execute inside container images that match production.
The advantage over `dev-verify.sh` is reproducibility - everyone's
local Python / Node minor version differences disappear.

Install Dagger first, at the pinned version (``DAGGER_VERSION`` below). The
CLI (engine) and the Python SDK must be the same version:

  - CLI: download the ``v0.21.12`` release asset for your platform from
    https://github.com/dagger/dagger/releases/tag/v0.21.12 and check it
    against that release's ``checksums.txt`` before installing it.
  - Python SDK: `pip install dagger-io==0.21.12`

The engine starts from ``DAGGER_ENGINE_IMAGE``, pinned by digest, through
``_EXPERIMENTAL_DAGGER_RUNNER_HOST``. If that variable is already set, it
wins.

To move to a newer Dagger, change ``DAGGER_VERSION``, ``DAGGER_ENGINE_IMAGE``
(tag and digest) and both commands in one commit, after the dependency gate
(latest stable, at least 14 days old, no open CVE).

Then run:

  $ python dagger/main.py
  $ python dagger/main.py backend    # backend gates only
  $ python dagger/main.py frontend   # frontend gates only

This module is intentionally NOT imported by the backend - it's a
developer tool and doesn't ship in the runtime container.
"""

from __future__ import annotations

import asyncio
import os
import sys
from importlib import metadata
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parent.parent

# Pinned Dagger release (CLI, engine and the dagger-io Python SDK).
# v0.21.12 was published 2026-11-17 (GitHub release and PyPI upload); checked
# 2026-12-13: still the latest release, no OSV or GitHub advisories,
# Apache-2.0, published by Dagger Inc. (US).
DAGGER_VERSION = "0.21.12"

# Engine image for DAGGER_VERSION, pinned by digest (multi-arch index digest
# from `docker buildx imagetools inspect registry.dagger.io/engine:v0.21.12`,
# read 2026-12-13). Without this the CLI pulls the engine by tag only.
DAGGER_ENGINE_IMAGE = (
    "registry.dagger.io/engine:v0.21.12"
    "@sha256:b4a1a7b7b663e0da98d7f4c675762d40d78d7e507a5756c4f1015a0e1dd6380a"
)
_RUNNER_HOST_ENV = "_EXPERIMENTAL_DAGGER_RUNNER_HOST"


def _import_dagger() -> ModuleType | None:
    """Import the Dagger SDK, or print how to install it and return None.

    Warns (does not fail) when the installed SDK differs from
    ``DAGGER_VERSION``: a mismatched SDK and engine tends to fail later with
    confusing GraphQL errors, so say it up front.
    """
    try:
        import dagger
    except ModuleNotFoundError:
        print(
            f"dagger-io is not installed. Run `pip install "
            f"dagger-io=={DAGGER_VERSION}` (see the module docstring).",
            file=sys.stderr,
        )
        return None

    try:
        installed = metadata.version("dagger-io")
    except metadata.PackageNotFoundError:
        installed = "unknown"
    if installed != DAGGER_VERSION:
        print(
            f"warning: dagger-io {installed} is installed but this pipeline "
            f"is pinned to {DAGGER_VERSION}. Install the pinned SDK and the "
            f"matching CLI to avoid SDK/engine mismatches.",
            file=sys.stderr,
        )

    # Start the engine from the digest-pinned image unless the developer
    # already chose a runner (for example a remote engine).
    os.environ.setdefault(_RUNNER_HOST_ENV, f"image://{DAGGER_ENGINE_IMAGE}")
    return dagger


async def backend_gates() -> int:
    """Run ruff + black + pytest inside a python:3.13-slim container.

    Returns 0 on success, non-zero on the first failing step. Errors
    are printed inline with the step name so the developer can scroll
    back and see exactly which gate failed.
    """
    dagger = _import_dagger()
    if dagger is None:
        return 2

    async with dagger.Connection() as client:
        src = client.host().directory(
            str(REPO_ROOT / "backend"),
            exclude=[".venv", "__pycache__", "*.pyc", "htmlcov", ".coverage"],
        )

        py = (
            client.container()
            .from_(
                "python:3.13.18-slim@sha256:7249d5587b78209a006dc4a3b5340678f84ea729239193aa559962cd8c1fce50"
            )
            .with_workdir("/app")
            .with_directory("/app", src)
            .with_exec(
                [
                    "pip",
                    "install",
                    "--no-cache-dir",
                    "--require-hashes",
                    "--only-binary",
                    ":all:",
                    "-r",
                    "requirements.txt",
                    "-r",
                    "requirements-dev.txt",
                ]
            )
        )

        steps = [
            ("ruff", ["ruff", "check", "."]),
            ("black", ["black", "--check", "."]),
            ("pytest", ["pytest", "-x", "--tb=short", "-q"]),
        ]

        for name, cmd in steps:
            print(f"\n=== {name} ===")
            try:
                stdout = await py.with_exec(cmd).stdout()
                print(stdout)
            except dagger.QueryError as exc:
                print(f"FAIL ({name}): {exc}")
                return 1

    return 0


async def frontend_gates() -> int:
    """Run eslint + tsc + vite build + vitest inside a node:26 bookworm-slim container."""
    dagger = _import_dagger()
    if dagger is None:
        return 2

    async with dagger.Connection() as client:
        src = client.host().directory(
            str(REPO_ROOT / "frontend"),
            exclude=["node_modules", "dist", ".vite", "coverage"],
        )

        node = (
            client.container()
            .from_(
                "node:26.14.0-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c"
            )
            .with_workdir("/app")
            .with_directory("/app", src)
            .with_exec(["npm", "ci", "--ignore-scripts"])
        )

        steps = [
            ("eslint", ["npm", "run", "lint"]),
            ("vite build", ["npm", "run", "build"]),
            ("vitest", ["npm", "test", "--", "--run"]),
        ]

        for name, cmd in steps:
            print(f"\n=== {name} ===")
            try:
                stdout = await node.with_exec(cmd).stdout()
                print(stdout)
            except dagger.QueryError as exc:
                print(f"FAIL ({name}): {exc}")
                return 1

    return 0


async def main() -> int:
    """Run backend, frontend, or both depending on argv."""
    target = sys.argv[1] if len(sys.argv) > 1 else "all"
    if target == "backend":
        return await backend_gates()
    if target == "frontend":
        return await frontend_gates()
    if target == "all":
        rc = await backend_gates()
        if rc != 0:
            return rc
        return await frontend_gates()
    print(f"Unknown target: {target}. Use one of: backend / frontend / all.")
    return 2


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
