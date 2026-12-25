# GitHub Actions workflows

Fourteen workflows. Each file carries a header comment with the detail; this page
is the map.

| Workflow | Triggers | What it gates |
|---|---|---|
| `ci.yml` | push, pull request, manual | ruff, black, mypy, pytest with the coverage gate on SQLite (`test`) and on a PostgreSQL service (`test-postgres`), `tsc`, eslint, vitest, the production Docker build and an import smoke test of `netmapper.main`. The compose smoke run builds the db (`deploy/postgres/Dockerfile`), backend and frontend images from the checkout and starts `docker-compose.yml` on them, so it works before a release publishes `nx1x/netmapper-postgres`. |
| `e2e.yml` | push, pull request (every PR, including docs-only and Renovate: it is a required check) | Playwright end-to-end suite and the axe accessibility audit against a built stack. |
| `code-quality.yml` | push, pull request, manual | Formatting and lint rules that are advisory rather than blocking. |
| `lockfile-hygiene.yml` | push, pull request | `requirements*.txt` stay in sync with `requirements*.in` and keep their hashes. |
| `supply-chain.yml` | push, pull request, manual | Dependency review and the OPSEC rules in `docs/security/DEPENDENCY-POLICY.md`. |
| `dependencies.yml` | pull request, weekly, manual | `pip-audit`, npm audit and a Trivy scan of the built backend and frontend images (production stage) and of the database image (`deploy/postgres/Dockerfile`, with `deploy/postgres/.trivyignore`). HIGH or CRITICAL findings fail the run. |
| `image-scan.yml` | every 6 hours, manual | Gates nothing directly. Trivy scan of the latest release images (`nx1x/netmapper-backend`, `-frontend` and, when `release.env` has `NETMAPPER_POSTGRES_DIGEST` (0.1.3 and later), `-postgres`) and of every third-party image pinned by digest in the compose files. Our images: results go to Security > Code scanning (one category per image repository, for example `image-scan/nx1x_netmapper-backend/` or `image-scan/nx1x_netmapper-postgres/`), and a HIGH or CRITICAL finding fails the run. The ignore files (accepted findings, each with a reason and an `exp:` review date) apply to our images only: `deploy/postgres/.trivyignore` to the database image, `.trivyignore` to the backend and frontend. Third-party images (postgres for the dev stack, nginx, certbot, redis): the HIGH and CRITICAL table goes to the log and the job summary, a finding is only a warning, and nothing goes to code scanning. A red run means a patch release is due. |
| `core-boundary.yml` | push to `main`, pull request, manual | Runs `scripts/check-core-boundary.sh`: the tree holds only Core code (no plugin code or imports, no private key material, no stray secrets or databases, no licensing code, no personal paths) and the AGPL `LICENSE`. Also checks the optional private patterns from the `CORE_LEAK_PATTERNS` secret. Not path-filtered, because it is a required check. |
| `security.yml` | push, pull request, weekly, manual | Bandit, gitleaks and Trivy filesystem scan. |
| `codeql.yml` | push, pull request, weekly, manual | CodeQL for Python and JavaScript/TypeScript. |
| `scorecard.yml` | push, weekly, branch protection change | OpenSSF Scorecard. |
| `release.yml` | push of a `v*.*.*` tag | Builds and pushes the backend, frontend and database (`nx1x/netmapper-postgres`) images to Docker Hub and GHCR, signs them with cosign, attaches SBOMs, publishes the GitHub Release with `release.env`, `SHA256SUMS`, `install.sh` and its signatures, and moves the `stable` tag. |
| `terraform-floci.yml` | push to `main` and pull request on `terraform/**`, `ci/terraform-floci/**`, the script or the workflow; manual | Not a required check. Runs `scripts/terraform-floci.sh` for AWS, Azure, GCP and OCI: init, plan, apply and destroy of each module against a local Floci emulator (mock mode, internal network, throwaway credentials), and PostgreSQL 18 in the plan. See [docs/development/terraform-floci.md](../../docs/development/terraform-floci.md). |
| `badges.yml` | daily 04:17 UTC, manual | Gates nothing. Writes the data for the GHCR pulls and repository views badges to the `badges` branch. See [Count badges](#count-badges). |

## Secrets

| Secret | Needed by | Required? |
|---|---|---|
| `GITHUB_TOKEN` | all | Provided by Actions, nothing to configure. |
| `DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN` | `release.yml` | Yes. A Docker Hub access token with read/write on the `nx1x` namespace. Store them as secrets of the GitHub environment `release`, never as repository secrets. Protect that environment with a required reviewer and allow only `v*` tags to deploy to it. The release job logs in to Docker Hub before it builds, so it fails without them. |
| `CORE_LEAK_PATTERNS` | `core-boundary.yml` | No. Extra `grep -E` patterns, one per line, checked on top of the generic boundary checks. On a hit the script prints only the file and line number, never the pattern. Pull requests from forks get no secrets, so only the generic checks run there, with a notice; the push to `main` after the merge runs them with the secret. |
| `CODECOV_TOKEN` | `ci.yml` | No. Coverage upload only, and the step is `continue-on-error`. The 70% coverage gate runs in pytest regardless. |
| `SNYK_TOKEN` | `dependencies.yml` | No. The Snyk container scan is skipped when the secret is empty. Trivy runs either way and is blocking on CRITICAL and HIGH. |
| `TRAFFIC_TOKEN` | `badges.yml` | No. Without it the views badge is skipped with a notice. Store it as a secret of the GitHub environment `badges` (deployment branches: `main` only), never as a repository secret. See [`TRAFFIC_TOKEN`](#traffic_token). |

Image signing is cosign keyless through GitHub OIDC, so there is no signing
key to store.

## Status badges

```markdown
[![CI](https://github.com/NX1X/NETMapper/actions/workflows/ci.yml/badge.svg)](https://github.com/NX1X/NETMapper/actions/workflows/ci.yml)
[![Security](https://github.com/NX1X/NETMapper/actions/workflows/security.yml/badge.svg)](https://github.com/NX1X/NETMapper/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/NX1X/NETMapper/badge)](https://securityscorecards.dev/viewer/?uri=github.com/NX1X/NETMapper)
```

## Count badges

The top of the main README also shows stars, pull counts and repository
views. All badges render through shields.io. Stars and Docker Hub pulls come
from shields.io directly. GHCR pulls and views come from `badges.yml`:

1. GHCR pulls. GitHub has no API for the "Total downloads" count. The job
   fetches the public package pages
   `https://github.com/users/NX1X/packages/container/package/netmapper-backend`
   and `-frontend`, and reads the number from `<h3 title="N">` after
   "Total downloads". If a page returns 404 (no release published yet), the
   file says `n/a`. If the page exists but the number is missing, the job
   fails and keeps the old file. Then check the page HTML and fix the
   selector.
2. Views. The job reads `GET /repos/NX1X/NETMapper/traffic/views`. GitHub
   keeps only the last 14 days. The job merges the daily rows into
   `views-history.json`, keyed by date, so overlapping windows do not count
   twice. `repo-views.json` holds the sum of all stored days. Unique
   visitors are stored per day but not summed, because a sum of daily
   uniques counts the same person more than once. If the job does not run
   for more than 14 days, the days in the gap are lost.

### The `badges` branch

The job writes these files to the orphan branch `badges` through the
contents API. It does not check out `main`.

- `ghcr-netmapper-backend.json`, `ghcr-netmapper-frontend.json` and
  `repo-views.json`: shields.io endpoint JSON.
- `views-history.json`: the per-day view history.

The job creates the branch on its first run, as an orphan commit with one
`README.md`. A file is committed only when its content changed. Never merge
`badges` into another branch, and do not edit it by hand.

The README badges read
`https://raw.githubusercontent.com/NX1X/NETMapper/badges/<file>.json`. Raw
URLs return 404 while the repository is private, so these badges work only
after go-live.

### `TRAFFIC_TOKEN`

The Traffic API needs the "Administration" repository permission (read).
`GITHUB_TOKEN` has no administration scope, so a personal access token is
needed:

1. Open Settings > Developer settings > Personal access tokens >
   Fine-grained tokens > Generate new token.
2. Set Resource owner to `NX1X`. Set Repository access to "Only select
   repositories" and select `NX1X/NETMapper` only.
3. Under Repository permissions, set Administration to "Read-only". Add
   nothing else. (Metadata read-only is added automatically.)
4. Set an expiry, for example 90 days. Add a calendar reminder to renew it
   before it expires. After expiry the views step fails until you renew it.
5. Open Settings > Environments and create the environment `badges` (if it
   does not exist yet).
6. Under Deployment branches and tags, select "Selected branches and tags"
   and add the branch `main` only.
7. Add the token as the environment secret `TRAFFIC_TOKEN` of `badges`.
   Do not store it as a repository secret. If an older repository secret
   `TRAFFIC_TOKEN` exists, delete it.

The `badges` job runs in the environment `badges`, so only runs on `main`
get the token. A run dispatched on another branch is rejected by the
environment's branch rule. The token is used for the one Traffic API call
only. The writes to the `badges` branch use `GITHUB_TOKEN` with
`contents: write`. `GITHUB_TOKEN` does not come from the environment.

### Caching

GitHub serves README images through its camo proxy, which caches them.
shields.io also caches (stars about 30 minutes, Docker Hub pulls about
6 hours, endpoint badges as set by shields.io). The JSON files change once a
day. So the README badges can lag by up to a day or more.

## Cutting a release

```bash
# Bump the version first, then:
git tag v0.1.0
git push origin v0.1.0
```

The image jobs wait for approval in the `release` environment, which holds
the Docker Hub token. Approve them under the run's summary page.

The images are `nx1x/netmapper-backend`, `nx1x/netmapper-frontend` and
`nx1x/netmapper-postgres` on Docker Hub, and the same names under `ghcr.io/nx1x/`. They are built for
`linux/amd64` only. arm64 waits until every locked dependency has a
prebuilt arm64 wheel, because installs use `--only-binary`.

A tag with a suffix (`v0.1.0-rc1`) publishes a pre-release, does not get the
`latest` image tag and does not move the `stable` tag.

## Running a workflow locally

`.actrc` configures [act](https://github.com/nektos/act) with a digest-pinned
runner image.

```bash
act -W .github/workflows/ci.yml          # the whole workflow
act -W .github/workflows/ci.yml -j test  # one job

# ci.yml job ids: test, alembic-postgres, test-postgres, compose-smoke, build, security-scan
```

act does not reproduce OIDC, so cosign signing and anything else that needs a
token from GitHub will not run locally.

## Conventions

- Every action is pinned to a commit SHA with the version in a trailing
  comment. Renovate (`.github/renovate.json`) bumps both together.
- Renovate does not touch the Python locks. Bump them by hand with
  `scripts/lock-deps.sh` and the cutoff in `backend/lock-cutoff.txt`; the
  lock drift checks recompile with that same cutoff.
- Every job starts with `step-security/harden-runner`.
- `permissions` is declared per job, least privilege, never at workflow level
  beyond `contents: read`. Each job permission above `contents: read` has a
  trailing comment that says why the job needs it (zizmor
  `undocumented-permissions`).
- The version comment after a SHA pin holds only the version (`# v7.0.2`),
  so zizmor and Renovate can read it.
- Every container image is pinned by digest. See
  `docs/security/DEPENDENCY-POLICY.md`.
