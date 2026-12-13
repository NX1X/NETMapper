# Dagger local-CI

Runs the same gates as `.github/workflows/ci.yml` locally via Dagger, so
a developer does not have to wait on GitHub Actions minutes.

## Status

- Skeleton. Functional but not battle-tested.
- Mirrors `scripts/dev-verify.sh` step-for-step but runs each step
  inside a clean container image, so a developer's local Python /
  Node minor version doesn't affect the result.
- Not wired into CI yet - the GitHub Actions workflows still run on
  their own. Dagger is purely for local fast-feedback.

## Install

The pipeline is pinned to Dagger **v0.21.12** (`DAGGER_VERSION` in
`dagger/main.py`). The CLI and the Python SDK must be the same version;
`main.py` warns when the installed SDK differs.

1. Install the Dagger CLI v0.21.12. Download the asset for your platform from
   the [v0.21.12 release](https://github.com/dagger/dagger/releases/tag/v0.21.12),
   check it against that release's `checksums.txt`, then put `dagger` on your
   `PATH`. Check with `dagger version`.
2. Install the Python SDK at the same version:
   ```bash
   pip install dagger-io==0.21.12
   ```
   Cross-check against `docs/security/COMPROMISED-PACKAGES.md` before
   installing.

v0.21.12 was published on 2026-11-17 (GitHub release and PyPI upload). On
2026-12-13 it was still the latest release, with no OSV or GitHub advisory.
Dagger is made by Dagger Inc. (US) under the Apache-2.0 license.

### Engine image

`main.py` starts the engine from a digest-pinned image, not from the tag the
CLI would pull on its own:

```text
registry.dagger.io/engine:v0.21.12@sha256:b4a1a7b7b663e0da98d7f4c675762d40d78d7e507a5756c4f1015a0e1dd6380a
```

It does this by setting `_EXPERIMENTAL_DAGGER_RUNNER_HOST` to
`image://<that image>` (`DAGGER_ENGINE_IMAGE` in `main.py`). If you already
set `_EXPERIMENTAL_DAGGER_RUNNER_HOST`, for example to use a remote engine,
your value wins. The digest is the multi-arch index digest. Check it with:

```bash
docker buildx imagetools inspect registry.dagger.io/engine:v0.21.12 | grep Digest
```

To move to a newer Dagger, change `DAGGER_VERSION`, `DAGGER_ENGINE_IMAGE`
(tag and digest, read from the registry) and both install steps in one
commit, after the dependency gate: the latest stable release that is at
least 14 days old, with no open CVE.

## Run

```bash
# All gates (backend + frontend)
python dagger/main.py

# Backend only (ruff + black + pytest)
python dagger/main.py backend

# Frontend only (eslint + tsc + vite build + vitest)
python dagger/main.py frontend
```

Each step runs in a fresh container; failing steps print the failure
output and exit non-zero.

## What's not included yet

- Alembic upgrade/downgrade roundtrip step.
- Docker image build + smoke test (the full `dev-verify.sh docker`
  target).
- Security scans (Trivy, Bandit, pip-audit). The `security.yml`,
  `supply-chain.yml` and `dependencies.yml` workflows run them today; they
  can be ported here later.
- Caching between runs - each `python dagger/main.py` rebuilds from
  scratch. Dagger's BuildKit cache will speed this up after the first
  run but a focused cache key per step would help.

## When to use Dagger vs the existing `dev-verify.sh`

| Use case | Tool |
|---|---|
| Quick iteration on backend tests | `pytest -x` direct (fastest) |
| Quick iteration on frontend | `npm test -- --run` direct (fastest) |
| Confidence that "what runs locally matches CI" | Dagger |
| GH Actions quota burned, full-pipeline verify needed | Dagger |
| Reproducing a CI failure that doesn't repro locally | Dagger |
| Pre-commit gate before pushing | `dev-verify.sh` (simpler) |

In short: keep `dev-verify.sh` as the fast path; reach for Dagger
when you need container-isolated reproducibility.
