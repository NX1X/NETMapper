# scripts/

All scripts run from a checkout of the repository. Docker Compose scripts
expect to be run from the repository root (where the compose files are), with
`.env` filled in. Bare-metal installs place the checkout at
`/opt/netmapper`, so the paths below use that.

## For operators

| Script | What it does | How to run |
|---|---|---|
| `install-baremetal.sh` | Installs NETMapper without Docker on Ubuntu 22.04+, Debian 12+, Rocky / RHEL 9+: system packages, a Python venv, the PostgreSQL client tools, a systemd unit. Bring your own PostgreSQL server. | `sudo bash scripts/install-baremetal.sh` (see docs/install/baremetal.md) |
| `backup.sh` | `pg_dump` of the database. Compose: runs in the `db` container, writes to `./backups`. Host (`DATABASE_URL` set): host `pg_dump`, writes to `/var/lib/netmapper/backups`. `NETMAPPER_BACKUP_DIR` overrides the folder. Keeps the newest `NETMAPPER_BACKUP_RETENTION` files (default 30). | `scripts/backup.sh`; cron: `0 2 * * * /path/to/netmapper/scripts/backup.sh` |
| `restore.sh` | Restores a `.dump.gz` made by `backup.sh`, after a checksum check. Compose: stops the app, restores in the `db` container, starts the app. | `scripts/restore.sh <file.dump.gz>` (`--force` skips the prompt, `--no-start` keeps the app stopped) |
| `upgrade.sh` | Backup plus a copy of `.env` with the previous pins, new pins into `.env`, pull, the one-time copy of a PostgreSQL 16 database into the PostgreSQL 18 volume (0.1.x to 0.2.0; the old volume is kept), migrations, restart, health check. Stops before any change on a database with no users (`--allow-empty` overrides), on a copy that is out of date after a rollback, and when the `db` runs PostgreSQL 16 without the old volume. | `scripts/upgrade.sh <version> <backend-digest> <frontend-digest> <postgres-digest>` (values from the release notes; releases before 0.1.3 have no postgres digest) |
| `rollback.sh` | Stops the app, puts back the previous `.env` pins, restores the pre-upgrade dump, starts the previous images. Prints the row counts of the dump first, and stops on a dump with no users (`--allow-empty` overrides). | `scripts/rollback.sh <pre-upgrade-backup.dump.gz>` |
| `netmapper-lib.sh` | Shared helpers for the four scripts above. Not run on its own. | - |
| `collect-diagnostics.sh` | Builds a redacted `tar.gz` (versions, compose state, recent logs) to attach to a GitHub issue. Review it before posting: it can contain hostnames and IP addresses from your network. | `scripts/collect-diagnostics.sh` |

The four backup and upgrade scripts work with the release `docker-compose.yml`.
They need only Docker on the host, because `pg_dump`, `psql` and the health
check run inside the containers. They find the compose directory in this
order: `NETMAPPER_DIR`, the current directory, the parent of `scripts/`.
For the HTTPS overlay set `COMPOSE_FILE=docker-compose.yml:docker-compose.https.yml`
in `.env` or in the shell. Details: [docs/operations/upgrade.md](../docs/operations/upgrade.md).

## For contributors

| Script | What it does |
|---|---|
| `dev-verify.sh` / `.ps1` | The local quality gate: `lock`, `install`, `test` (SQLite, about 3 min), `test-pg` (Postgres testcontainer), `cov` (70% gate), `docker`, `frontend`, or `all`. Full output lands in `run-logs/`. |
| `lock-deps.sh` / `.ps1` | Regenerates the hash-locked `backend/requirements*.txt` from the `.in` files. Run after editing a `.in` file; needs Python 3.13 and PyPI access. |
| `ci-local.sh` / `.ps1` | Runs a GitHub Actions workflow locally with [act](https://github.com/nektos/act). |
| `run-mutmut.sh` | Mutation testing on the security-critical backend modules. |
| `export-openapi.sh` | Writes Core's OpenAPI schema to `docs/api/openapi.json` (plugins off, sorted keys). Run it with the backend venv active after an API change; `--check` exits 1 when the file is stale. `backend/tests/test_openapi_snapshot.py` fails on drift. |
| `changelog-section.sh` | Prints the `CHANGELOG.md` section of one version (`scripts/changelog-section.sh 0.1.3`); exits 1 if it is missing or empty. The release workflow checks it before building and puts it first in the GitHub Release notes. |

| `terraform-floci.sh` | Runs `terraform init`, `plan`, `apply` and `destroy` for one cloud module (`aws`, `azure`, `gcp`, `oci`) against a local Floci emulator, and checks for PostgreSQL 18 in the plan. Dev and CI only. See [docs/development/terraform-floci.md](../docs/development/terraform-floci.md). |

Lab tooling (containerlab topologies, vendor-default credentials) lives in
`dev/lab/`, not here.
