# Dependency Policy

This is the maintainer- and auditor-facing rulebook for every dependency that
enters NETMapper. It answers three questions per package:

1. Is it allowed at all? (allowlist / blacklist)
2. What proves it is safe to add or bump?
3. Who signs off, and on what schedule?

Companion documents:

- [`COMPROMISED-PACKAGES.md`](./COMPROMISED-PACKAGES.md) - the hard block list
  (compromised versions from real incidents; never install).
- [`../../.github/renovate.json`](../../.github/renovate.json) - the automated
  enforcement of the schedules and gates defined here.
- [`../SUPPLY_CHAIN_SECURITY.md`](../SUPPLY_CHAIN_SECURITY.md) - how the
  lockfiles, the cooldown and the CI gates are wired.
- NX1X LAB's internal OPSEC rule set (not published), which this policy
  inherits from. If the two conflict, the OPSEC rule set wins and this doc
  is updated to match.

---

## 1. Ecosystems in scope

| Ecosystem | Manifest | Lockfile | Enforced by |
|---|---|---|---|
| Python (backend) | `backend/requirements.in`, `backend/requirements-dev.in`, `backend/requirements-test.in` | `backend/requirements.txt`, `backend/requirements-dev.txt`, `backend/requirements-test.txt` (hash-locked via `pip-tools 7.7.0`, cutoff in `backend/lock-cutoff.txt`) | `.github/workflows/supply-chain.yml`, `.github/workflows/lockfile-hygiene.yml` |
| npm (frontend) | `frontend/package.json` | `frontend/package-lock.json` (SHA-integrity, `--ignore-scripts`) | `.github/workflows/supply-chain.yml` (`npm ci --ignore-scripts` + `npm audit`) |
| Docker base images | `docker-compose*.yml`, `frontend/Dockerfile`, `backend/Dockerfile` | Digest pins (`image:tag@sha256:...`) | Renovate `docker:pinDigests` preset |
| GitHub Actions | `.github/workflows/*.yml` | Commit-SHA pins (`uses: org/action@<40-hex>`) | Renovate `helpers:pinGitHubActionDigests` preset; `zizmor` audit in `.github/workflows/security.yml` |

**No other ecosystem is currently allowed.** Adding one (Go modules, cargo,
Ruby gems, etc.) requires a documented decision + this doc updated first.

---

## 2. The four hard rules (never negotiable)

1. **Everything is pinned to an exact version.** No `^`, no `~`, no
   `>=x,<y` in the manifest. Ranges go into the lockfile only, and only
   because the resolver requires them.
2. **Everything in the lockfile has an integrity hash.** Python: SHA256
   via `pip-compile --generate-hashes`. npm: SHA512 via `package-lock.json`
   integrity fields. Docker: SHA256 digest suffix. GitHub Actions: 40-hex
   commit SHA.
3. **Every install is offline-safe with `--ignore-scripts` (npm) or
   `--only-binary :all:` (pip).** Post-install script execution is a
   supply-chain foothold; we do not allow it.
4. **Every new package waits out the OPSEC cooldown before it can enter
   any lockfile.** Renovate waits 21 days for patch and minor bumps and
   30 days for major bumps, and never less than 14 days. Python locks only
   take files uploaded before the cutoff in `backend/lock-cutoff.txt`,
   which must be at least 14 days before the day you lock. Extension
   possible per section 5 below.

---

## 3. Allowlist - families pre-approved for automatic adoption

These families skip the manual security audit (section 7) for **patch and
minor bumps only**, provided the OPSEC cooldown has passed and CI is green.
Major bumps still require sign-off. "Automatic adoption" means Renovate may
open the PR; a maintainer still merges it.

### Python allowlist

- `fastapi`, `starlette`, `pydantic`, `pydantic-core`, `sqlalchemy`,
  `alembic`, `uvicorn` - core web stack; every bump is inspected in
  the PR diff.
- `psycopg`, `psycopg-binary` - Postgres driver.
- `passlib`, `bcrypt`, `PyJWT`, `cryptography` - auth / crypto core.
  These get **extra** scrutiny; see policy 6.
- `pytest*`, `hypothesis`, `black`, `ruff`, `mypy`, `bandit`,
  `pip-audit`, `pip-tools`, `pip`, `setuptools`, `wheel` - dev-only
  tooling; still cooldown-gated.

### npm allowlist

- `react`, `react-dom`, `@mui/material`, `@mui/icons-material`,
  `@mui/x-data-grid`, `@vitejs/plugin-react`, `vite`.
- `@testing-library/*`, `vitest`, `@playwright/test`, `eslint`,
  `typescript-eslint`, `@eslint/js`, `typescript`.
- `reactflow`, `recharts`, `date-fns`, `@emotion/react`,
  `@emotion/styled`.

### Docker allowlist

- `postgres:18`, `redis:8-alpine`, `nginx:1.30-alpine`, `node:26-alpine`,
  `node:26-bookworm-slim`, `certbot/certbot`, `python:3.13-alpine`,
  `mcr.microsoft.com/devcontainers/python:3.13`.
- `postgres:16` only as the PostgreSQL 16 image of the 0.1.x upgrade path:
  `scripts/upgrade.sh` starts `nx1x/netmapper-postgres:0.1.3` (built on
  `postgres:16.16`, pinned by digest) to read the old database once.
- `postgres:18` is also the base of our own database image,
  `nx1x/netmapper-postgres` (`deploy/postgres/Dockerfile`). That image
  removes every Debian package the server does not run. A package that
  comes back with a base bump must be removed again there, not accepted.
  Accepted findings in the packages it keeps are in
  `deploy/postgres/.trivyignore`, each with an expiry date.
- Every image reference in this repository is pinned by digest
  (`name:tag@sha256:...`), including the ones in documentation examples and
  in local developer tooling. Renovate opens the digest-bump PRs.
- The lab images under `dev/lab/` are the exception by necessity: SONiC VS
  (`docker-sonic-vs`) and Arista cEOS are loaded from a vendor tarball with
  `docker load`, so they have no registry digest. They are development-lab
  only and never run in a NETMapper deployment.
- The Terraform modules take `backend_image` and `frontend_image` with no
  default, and reject a reference that carries no digest.

### GitHub Actions allowlist

- `actions/*`, `github/codeql-action/*`, `docker/*`,
  `step-security/harden-runner`, `aquasecurity/trivy-action`,
  `codecov/codecov-action`, `github/actions/*`,
  `ossf/scorecard-action`, `zizmor`, `snyk/actions/*`.

Everything **outside** the allowlist requires the auditor gate every
time it appears in a PR (whether new install or version bump).

---

## 4. Blacklist - hard blocks

These are prohibited outright, so a copy-paste mistake or a compromised PR
must not pull them in.

### Category A: known-compromised (never install)

See [`COMPROMISED-PACKAGES.md`](./COMPROMISED-PACKAGES.md). The 2025-2026
Shai-Hulud worm wave (~150 npm packages plus `mistralai` and
`guardrails-ai` on PyPI) is included there. Reviewers check every
dependency PR against that list.

### Category B: license-incompatible

NETMapper Core is licensed AGPL-3.0-only. The
[Contributor License Agreement](../../CLA.md) also lets NX1X LAB distribute
the same code under other license terms. A dependency under a strong
copyleft license would be fine for the AGPL distribution but would block a
distribution under other terms, so dependency-license discipline stays
strict.
Dependencies must be under one of:

- Apache-2.0, MIT, BSD (2 / 3-Clause), ISC, PSFL, MPL-2.0,
  Unlicense, CC0.

Dependencies under any of these are **rejected**:

- **GPL-3.0**, **AGPL-3.0**, **SSPL** - strong copyleft that cannot be
  combined into a distribution under other license terms. (LGPL components
  used as unmodified libraries, such as Paramiko and psycopg, are fine.)
- **BUSL-1.1**, **Elastic License v2** - source-available but
  non-OSI; each new one requires legal sign-off (currently: no
  BUSL/EL packages in the tree).
- **Custom "for evaluation only"** or **"no commercial use"** licenses.
- **Unknown / no LICENSE file** in the source repo.

The npm `dependency-review-action` in
`.github/workflows/dependencies.yml` enforces this via
`deny-licenses: GPL-3.0, AGPL-3.0` and blocks PRs that would introduce
a banned license.

### Category C: architectural blacklist

Dependencies whose *purpose* conflicts with NETMapper's design. Adding
one of these requires a documented ADR + maintainer sign-off:

- **Any package that requires network egress at import time.** We
  are a network-scanning tool; a dep that phones home on `import` is
  either malicious or so poorly designed it will crash our tests.
- **Any package requiring a runtime kernel module or root
  privileges.** NETMapper containers run unprivileged.
- **Any deep-learning framework** (`torch`, `tensorflow`,
  `transformers`, `sentencepiece`, ...). AI features go through
  external providers (Anthropic, OpenAI, Ollama) via API, not
  embedded inference.
- **Any telemetry / analytics package that phones home by default**
  and can't be disabled at build time. Sentry is our only exception,
  and it is *opt-in* (`NETMAPPER_SENTRY_DSN` env-var-gated). In 0.1.0 the
  backend never starts the Sentry client, so the variable has no effect.
- **Any `os.system` / `shell=True` wrapper** that is not `subprocess`
  itself.
- **Any credential-caching or keyring library** at the backend level
  (secrets provider architecture is authoritative).

If a candidate looks like it fits one of these categories but is
uniquely necessary, open a discussion issue and get maintainer
approval **before** adding to `requirements.in` / `package.json`.

### Section 4D: license elections for dual-licensed dependencies

A dependency offered under a choice of licenses is listed here with the
choice NETMapper relies on. Each entry needs maintainer approval.

| Dependency | Offered under | How NETMapper relies on it | Approved | Why it is here |
|---|---|---|---|---|
| `asyncssh` 2.24.2 (Python, backend) | `EPL-2.0 OR GPL-2.0-or-later` | No single election. It is passed on under its own dual license. The AGPL-3.0-only release relies on the `GPL-2.0-or-later` option. A release of Core under other terms would rely on the `EPL-2.0` option. | 2026-12-26 | The opt-in `legacy` SSH profile for old switches (`backend/netmapper/ssh_legacy.py`). Used unmodified, installed from PyPI, hash-pinned. |

Neither option of this dual license is on the allowlist in section 4B. This
entry is the documented exception for `asyncssh` only. It does not allow
other GPL or EPL dependencies. This is a license reading, not legal advice.

---

## 5. Cooldown schedule

| Update type | Minimum age at merge | Merge policy |
|---|---|---|
| Security patch (vulnerability alert) | Immediate | Auto-merge disabled; a maintainer merges on green CI |
| Non-security patch (x.y.**z**) | 21 days from PyPI/npm upload | Auto-merge disabled; maintainer review of the diff |
| Non-security minor (x.**y**.z) | 21 days | Auto-merge disabled |
| Non-security major (**x**.y.z) | 30 days | Auto-merge disabled; `major-update` label added |
| Python lock refresh (by hand) | Cutoff in `backend/lock-cutoff.txt`, at least 14 days before the lock date | Reviewed PR |
| First-time adoption of a *new* package | 30 days on PyPI/npm since first release | Manual security audit required (section 7) |

`.github/renovate.json` implements the schedule via `minimumReleaseAge`
(14 days globally, raised per update type in `packageRules`). Renovate does
not update the Python locks; `scripts/lock-deps.sh` and the cutoff file do.
Overrides require editing those files with the reason in the PR
description.

The cooldown starts when the **fix version** (or new version) is
uploaded to PyPI / npm. Pre-releases and yanks do not reset it.

Extension triggers - when the auditor may require a longer wait:

- Sole maintainer with no CI/CD; publish account has no 2FA.
- Recent maintainer turnover (< 90 days) or the source repo shows
  ownership transfer.
- A public advisory exists against a nearby version and the
  changelog for the target does not name the fix commit.
- The publish key is not recorded as a Sigstore / npm provenance
  attestation when the maintainer historically has been signing.

---

## 6. Extra scrutiny - auth / crypto core

These packages get read-review of the tagged release notes plus the
tag SHA from the upstream Git repo, even for patch bumps:

- `PyJWT`, `passlib`, `bcrypt`, `cryptography`, `paramiko`,
  `netmiko`, `pynacl`.
- `jsonwebtoken`, `bcryptjs`, `crypto-js` (frontend, if adopted).

The auditor confirms:

1. The version in `requirements.in` / `package.json` matches an
   annotated Git tag on the upstream repo.
2. The tag was pushed by a maintainer whose commit history predates
   the tag by at least six months.
3. The changelog names each CVE fixed, if any, with GHSA / CVE IDs.
4. `pip download --no-deps <pkg>==<ver>` recovers the exact wheel
   hash we intend to pin (i.e., the wheel on PyPI matches Git
   HEAD@tag under CI).

If any of these fail, the PR is closed with the reason; wait for the
next release.

---

## 7. What the auditor checks (adoption of new packages)

Before a reviewer approves a new package for
`requirements.in` / `package.json`, it verifies:

1. Package name is **not** in `COMPROMISED-PACKAGES.md` and does not
   typosquat an installed package (Levenshtein <= 2 against any
   allowlisted family).
2. License is on the allowlist (section 4B).
3. **Provenance / signing.** Prefer PEP 740 / Sigstore attestation
   (PyPI), npm provenance (registry), or a maintainer GPG key with
   a history in the tag signatures.
4. **Author reputation.** Maintainer has at least one other
   well-known package OR the source repo has > 100 stars and >
   3 contributors.
5. **CVE history.** Any *open* CVE = block. Any *closed* CVE from
   the past 12 months means the auditor reads the fix commit.
6. **Transitive expansion.** Adding this package must not add more
   than 10 transitive deps (`pip-compile --dry-run` or
   `npm install --dry-run`). If it does, the auditor evaluates each
   transitive against this policy too.
7. **Runtime surface.** Doesn't fall into blacklist category C
   (section 4C).
8. **Test coverage.** Backend adoption comes with pytest coverage
   >= 80% for the new call sites; frontend adoption comes with
   vitest coverage >= 70%.

The auditor writes the sign-off note into the PR that first adds the
package, with GHSA / CVE IDs, provenance link, and rationale.

---

## 8. Renovate settings that enforce this

Effective from `.github/renovate.json` (excerpt):

```json
{
  "schedule": ["before 4am on monday"],
  "minimumReleaseAge": "14 days",
  "internalChecksFilter": "strict",
  "osvVulnerabilityAlerts": true,
  "vulnerabilityAlerts": {
    "labels": ["security"],
    "automerge": false,
    "minimumReleaseAge": null,
    "schedule": ["at any time"]
  },
  "packageRules": [
    {
      "matchManagers": ["pip_requirements", "pip-compile", "pep621", "poetry", "pip_setup"],
      "enabled": false
    },
    {
      "matchUpdateTypes": ["patch", "minor"],
      "minimumReleaseAge": "21 days",
      "automerge": false
    },
    {
      "matchUpdateTypes": ["major"],
      "minimumReleaseAge": "30 days",
      "automerge": false,
      "addLabels": ["major-update"]
    }
  ]
}
```

Vulnerability alerts (OSV and GitHub) open a PR at any time and skip the
cooldown, but nothing automerges. A maintainer reviews and merges every PR.
Dependabot version updates are not used.

---

## 9. Change management

Changes to this policy require:

1. A commit to this file with the rationale in the message body.
2. If the change relaxes a rule, the PR description must record the
   maintainer decision and the reason.

Historical policy shifts are recorded in the commit log for this
file. Do not remove entries from any allowlist / blacklist without
noting the reason.

---

## Appendix A - Quick-reference for humans

**Adding a new Python dep:**

1. Read allowlist (section 3). If listed, skip to step 4.
2. If not, run the security audit in section 7 for the package. Wait
   for the approval note.
3. Add pinned version to `backend/requirements.in` with a comment
   citing the audit note.
4. Run `scripts/lock-deps.sh` to regenerate the hashed lockfile. It
   uses the cutoff in `backend/lock-cutoff.txt`.
5. Run `pytest --no-cov` locally to confirm no regression.
6. Commit + push; CI will re-verify.

**Bumping an existing dep:**

- npm, images, actions, Terraform: Renovate opens the PR after the
  cooldown. A maintainer reviews the diff and merges manually.
- Vulnerability fix: Renovate opens the PR at once; a maintainer merges
  it on green CI.
- Major: Renovate opens it with the `major-update` label. Read the
  changelog end to end, run the full suite, screenshot the app
  before and after, then merge.
- Python: move the cutoff in `backend/lock-cutoff.txt`, run
  `scripts/lock-deps.sh --upgrade` (or `--upgrade-package NAME`), review
  and commit. `pip-audit` in CI reports Python vulnerabilities.

**Deleting a dep:**

- Remove from `requirements.in` / `package.json`.
- Run `lock-deps.sh` / `npm install --package-lock-only`.
- Grep the codebase for the import; delete or replace.
- If the dep was in the allowlist because we used it, leave it there
  but add a note "removed 2026-YY-MM - see commit `<sha>`".
