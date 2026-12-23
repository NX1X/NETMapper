# Supply-Chain Security

How this repo defends against malicious or compromised dependencies. The
rules below follow NX1X LAB's internal OPSEC policy: committed lockfiles,
installs without lifecycle scripts, a dependency cooldown, and isolated dev
environments.

> This document describes configuration that is in the tree (Renovate, the
> workflows, the Dockerfiles, the lock scripts). It is not a roadmap.

## Python locks

`backend/requirements.txt`, `backend/requirements-dev.txt` and
`backend/requirements-test.txt` are compiled from the `*.in` sources with
`pip-compile --generate-hashes`. Every package, transitive ones included,
carries a `--hash=sha256:` line.

Renovate does not update these locks. Bump them by hand:

1. Move the cutoff date in `backend/lock-cutoff.txt`. Policy: at least 14
   days before the day you lock.
2. Run `./scripts/lock-deps.sh` (Linux/macOS) or
   `powershell -ExecutionPolicy Bypass -File scripts/lock-deps.ps1` (Windows).
   Add `--upgrade` to move every package to the newest release before the
   cutoff.
3. Review the diff and commit it.

The lock scripts pass the cutoff to pip-compile as `--uploaded-prior-to`, so
pip ignores every file uploaded to PyPI after it. The CI drift checks
recompile with the value from the same file, so a lock built with any other
cutoff fails CI. Security fixes for Python packages come from `pip-audit` in
CI, not from Renovate. Run the lock script on Python 3.13, the same version
as the Dockerfile and CI.

## Mapping to the OPSEC rules

| Rule | Implementation |
|---|---|
| **1. Lockfile + hash verification** | Python: `requirements*.in` -> `pip-compile --generate-hashes` -> `requirements*.txt`; installs use `pip install --require-hashes`. npm: committed `package-lock.json`, `npm ci` only, plus `lockfile-lint` (https + integrity). The `Supply Chain` workflow recompiles the locks to detect drift and asserts that hashes are present. That recompile only verifies; it never feeds the build. |
| **2. Disable install scripts** | npm: `ignore-scripts=true` in `frontend/.npmrc` and `npm ci --ignore-scripts` in the Dockerfile and CI. Python: `--only-binary :all:`, so wheels only and no `setup.py` execution. A dependency that needs a build step must be approved and built explicitly. Do not relax the global setting. |
| **3. Cooldown** | Renovate (`.github/renovate.json`) may open pull requests at any time, so an update appears soon after its cooldown ends. It proposes nothing younger than 14 days, with `internalChecksFilter: "strict"`. Patch and minor updates wait 21 days, majors wait 30 days, and nothing automerges. Vulnerability alerts skip the cooldown but still need a manual merge (`automerge: false`). The `image-scan.yml` workflow scans the release images and the third-party images every 6 hours, so new CVEs in them show up within hours. Python locks use the cutoff in `backend/lock-cutoff.txt` instead (see above). |
| **4. Isolated dev environment** | Hardened `.devcontainer/`: non-root `vscode` user, `--cap-drop=ALL` (only `NET_ADMIN` is added back, for the firewall), `--security-opt=no-new-privileges`, and an empty `mounts` list so no host SSH or cloud credentials are exposed. `init-firewall.sh` sets a default-DROP egress allowlist for PyPI, npm and GitHub. CI runs on ephemeral GitHub-hosted runners with `persist-credentials: false`, least-privilege `permissions:` and SHA-pinned actions. |

## CI enforcement

- `supply-chain.yml` (every job blocking): lock drift, hash presence,
  hash-enforced install proof, `pip-audit`, `npm ci`, `lockfile-lint`,
  `npm audit`, Gitleaks.
- `lockfile-hygiene.yml`: lock drift against the `.in` files, and every CI
  install uses `--require-hashes` or `npm ci --ignore-scripts`.
- `codeql.yml`: CodeQL for Python and JavaScript/TypeScript.
- `scorecard.yml`: OpenSSF Scorecard.
- `ci.yml`, `dependencies.yml` and `security.yml`: Bandit, Trivy
  (`exit-code: 1`), and dependency review (`fail-on-severity: high` in
  `dependencies.yml`, `moderate` in `security.yml`).
- `ci.yml`, job "Frontend tests": `npm ci --ignore-scripts`, ESLint, the
  TypeScript type check (`tsc -b`), vitest and the production build.
- `core-boundary.yml`, job "Core boundary": runs
  `scripts/check-core-boundary.sh` on every pull request and every push to
  `main`. See "Core boundary check" below.

### Core boundary check

This repository holds only NETMapper Core. `scripts/check-core-boundary.sh`
proves it and fails on any of these:

- an import of a private extension package or UI module, or the name of a
  private extension package
- an old name of the extension UI hook (the alias or build variable before
  0.2.0)
- a private extension path (`ee/`, the extension UI folder
  `frontend/src/extension-ui/` or its old name `frontend/src/pro/`) or a
  private working file
- private key material, or a `.env`, database, `.pem` or `.key` file
- licensing-server code or a personal filesystem path
- a LICENSE that is not the AGPL

The maintainer can add private patterns in the repository secret
`CORE_LEAK_PATTERNS`, one `grep -E` pattern per line. On a hit, the job
prints only the file and line number, never the pattern. Pull requests from
forks get no secrets, so they run only the checks above. Run the same checks
locally:

```bash
bash scripts/check-core-boundary.sh                      # generic checks
bash scripts/check-core-boundary.sh --patterns my.txt    # plus your patterns
```

Some checks are advisory (`continue-on-error: true`): the Codecov upload in
`ci.yml`, the `zizmor` job in `security.yml`, and a step in
`code-quality.yml`. See
[.github/workflows/README.md](../.github/workflows/README.md) for the full
workflow map.

## Pinning that Renovate maintains

- `docker:pinDigests`: every image is pinned as `name:tag@sha256:<digest>`,
  for example the `python:3.13` alpine, `node:26` alpine and `nginx:1.30`
  alpine base images in the Dockerfiles.
- `helpers:pinGitHubActionDigests`: every `uses:` is pinned to a commit SHA,
  with the version in a trailing comment.

Renovate groups minor, patch and digest updates per area. Python and Node
minor and major updates, and PostgreSQL minor and major updates, wait for
approval on the dependency dashboard. The PostgreSQL rule also covers the
base image of `deploy/postgres/Dockerfile`.

## Database image (nx1x/netmapper-postgres)

From 0.1.3 the release workflow builds a third image next to backend and
frontend: `nx1x/netmapper-postgres`, from `deploy/postgres/Dockerfile`. It
gets the same treatment as the other two: Docker Hub and GHCR, cosign
keyless signatures on both copies, an SPDX SBOM, build provenance
(`mode=max`), and its digest in `release.env` (`NETMAPPER_POSTGRES_DIGEST`).

The image is the official `postgres:18.7` image (`postgres:16.16` in
0.1.x), pinned by digest, with:

- `apt-get upgrade` at build time, so Debian fixes published after the base
  image land in the next build.
- No gosu: the image runs as the `postgres` user (uid 999), so the
  entrypoint never switches users.
- The packages the server never runs removed: perl, gnupg, apt,
  util-linux and its libraries, login and passwd, the PAM modules, ncurses
  tools, systemd, sqlite, the locale sources, the Debian cluster tools and,
  last, dpkg itself.
- The result copied into one layer, so the removed files are not in a lower
  layer either.
- `pg_hba.conf` without `trust`, the NETMapper role scripts and connection
  logging built in, so the container runs with a read-only root file system.

HIGH and CRITICAL findings in packages that postgres or psql links and that
have no fix yet are accepted in `deploy/postgres/.trivyignore`, each with a
reason and an expiry date.

From 0.1.3 the `db` service of `docker-compose.yml` runs this image, pinned
by version and digest like the backend and frontend
(`nx1x/netmapper-postgres:${NETMAPPER_VERSION}@${NETMAPPER_POSTGRES_DIGEST}`),
with a read-only root file system. The dev stack (`docker-compose.dev.yml`)
keeps the official `postgres:18.7` image, pinned to the same digest as the
base of `deploy/postgres/Dockerfile`.

The image is scanned like the other two:

- `dependencies.yml` builds it from `deploy/postgres/Dockerfile` (context
  `deploy/`) on every pull request and weekly, and fails on HIGH or
  CRITICAL findings, with `deploy/postgres/.trivyignore`.
- `image-scan.yml` scans the released image every 6 hours, when
  `release.env` of the latest release has `NETMAPPER_POSTGRES_DIGEST`. Its
  results go to code scanning as `image-scan/nx1x_netmapper-postgres/`.
- The CI compose smoke run (`ci.yml`) builds it from the checkout and starts
  the release stack on it.

`deploy/postgres/.trivyignore` applies to this image only. Its entries go by
CVE ID, so a shared file would also hide them in the backend and frontend
images.

## Dry-running the workflows locally

Validate the gates before you push. This needs Docker and `act`; the
defaults are in `.actrc`.

```
powershell -ExecutionPolicy Bypass -File scripts/ci-local.ps1                # list jobs
powershell -ExecutionPolicy Bypass -File scripts/ci-local.ps1 supply-chain   # run a workflow
./scripts/ci-local.sh codeql                                                 # (Linux/macOS)
```

## Local pre-commit

`pre-commit install` enables Gitleaks, Bandit, ruff, black, large-file and
merge-conflict guards, and a check that the requirements locks still carry
hashes. It catches problems before they reach CI.

## Transport and content are both verified

pip talks to PyPI over verified TLS (no `--trusted-host`, no `pip.conf`
overrides), and every artifact must match a committed sha256
(`--require-hashes`). Behind a corporate proxy that re-signs TLS, install
the proxy's CA certificate into the build environment (`PIP_CERT` or the
system trust store). Do not disable verification.
