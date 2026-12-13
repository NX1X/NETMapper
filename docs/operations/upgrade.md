# Operations - upgrade runbook

This runbook covers upgrading NETMapper to a new version. The general
principle is: take a backup, pull the new release, let Alembic run the
migrations, verify. Rollback reverts to the backup if something goes wrong.

---

## Version compatibility

0.1.0 is the first public release, so there is no earlier version to upgrade
from yet. For every later release, read the CHANGELOG entries between your
current version and the target version. Any breaking change, migration
change, or required `alembic downgrade` step is documented there.

---

## Pre-flight

Before upgrading:

1. **Check disk space.** The upgrade pulls new Docker images, or on
   bare-metal reinstalls the virtualenv and rebuilds the frontend. Rule of
   thumb: 2 GB free on the Docker host, 500 MB free on bare-metal.

2. **Take a backup.** This is mandatory before every upgrade.
   `scripts/upgrade.sh` does it for you. By hand:
   ```bash
   # Docker Compose: pg_dump runs in the db container as the owner role,
   # output in ./backups
   scripts/backup.sh

   # bare-metal: the dump runs as the owner role from DATABASE_MIGRATION_URL,
   # output in /var/lib/netmapper/backups
   sudo DATABASE_URL='postgresql+psycopg://netmapper_app:<app password>@127.0.0.1:5432/netmapper' \
     DATABASE_MIGRATION_URL='postgresql+psycopg://netmapper_owner:<owner password>@127.0.0.1:5432/netmapper' \
     /opt/netmapper/scripts/backup.sh
   ```
   Both write a `.dump.gz` that `scripts/restore.sh` restores (see
   [restore.md](restore.md)). The dump runs as the owner role because it
   owns every table.
   Store this backup somewhere you can retrieve it for rollback. Also keep
   a copy of your current `.env` in a safe place: it holds the old version
   and digests, and the encryption key. Without the encryption key, the
   stored credentials in the database cannot be decrypted. Do not store the
   `.env` copy next to the dumps.

3. **Read the CHANGELOG** for the target version. Look for:
   - `Breaking changes` entries - may require manual steps.
   - `Security` entries - may require credential rotation.
   - Migration notes - any `alembic downgrade` warnings.

4. **Verify the current version:**
   ```bash
   curl -fsS http://localhost/capabilities | python3 -m json.tool
   ```
   The `version` field shows the running application version.

---

## Upgrade with scripts/upgrade.sh

The scripts work with the release `docker-compose.yml`. They need only
Docker on the host: `pg_dump`, `psql` and `pg_restore` run inside the `db`
container, and the health check runs inside the `backend` and `frontend`
containers. No database port and no backend port is published.

### Get the scripts

The installer (`install.sh`) and the quickstart zip put the scripts into a
`scripts/` folder next to `docker-compose.yml`. The installer checks each
one against `SHA256SUMS` of the release. Every release also attaches
`netmapper-lib.sh`, `backup.sh`, `restore.sh`, `upgrade.sh` and
`rollback.sh` as release assets, and `SHA256SUMS` lists them.

If your install has no `scripts/` folder, download them by hand:

1. Go to the directory with `docker-compose.yml`. Set the release you run:

   ```bash
   TAG=v0.1.0
   BASE="https://github.com/NX1X/NETMapper/releases/download/$TAG"
   ```

2. Download the scripts and `SHA256SUMS`:

   ```bash
   mkdir -p scripts
   curl -fsSL -o SHA256SUMS "$BASE/SHA256SUMS"
   for f in netmapper-lib.sh backup.sh restore.sh upgrade.sh rollback.sh; do
     curl -fsSL -o "scripts/$f" "$BASE/$f"
   done
   ```

3. Check them. Every line must end in `OK`:

   ```bash
   (cd scripts && grep -E ' (netmapper-lib|backup|restore|upgrade|rollback)\.sh$' ../SHA256SUMS | sha256sum -c -)
   ```

4. Make them executable: `chmod +x scripts/*.sh`.

### Run the upgrade

1. Copy the three values from the GitHub release notes: the version, the
   backend digest and the frontend digest.
2. In the directory with `docker-compose.yml` and `.env`, run:

   ```bash
   scripts/upgrade.sh <version> <backend-digest> <frontend-digest>
   ```

You can also put the three values into `.env` first and run
`scripts/upgrade.sh` without arguments. The stack must then still run the
old release, because the script reads the previous values from the running
containers.

With the HTTPS overlay, set
`COMPOSE_FILE=docker-compose.yml:docker-compose.https.yml` in `.env` (or in
the shell) first.

The script:

1. Takes a backup with `scripts/backup.sh` and prints its path, for example
   `backups/netmapper-<time>.dump.gz`. Next to it, it saves
   `netmapper-<time>.env` (mode 600). That file holds only the PREVIOUS
   `NETMAPPER_VERSION`, `NETMAPPER_BACKEND_DIGEST` and
   `NETMAPPER_FRONTEND_DIGEST`. It holds no secrets.
2. Writes the new version and digests into `.env`.
3. Pulls the new images (`docker compose pull backend frontend`).
4. Runs `alembic upgrade heads` in a one-off container of the new backend
   image. Alembic connects as the owner role (`DATABASE_MIGRATION_URL`).
5. Recreates the backend and frontend containers. With the HTTPS overlay it
   also restarts nginx.
6. Waits for `GET /ready` in the backend and through the frontend, for up
   to 180 seconds (`NETMAPPER_READY_TIMEOUT`).

If any step fails, it prints the step number and the rollback command.

---

## Manual procedure (Docker Compose)

```bash
# 1. Pre-flight backup (see above)

# 2. Edit .env: new NETMAPPER_VERSION and the two digests

# 3. Pull the new images and recreate the containers
docker compose pull
docker compose up -d
```

Migrations run automatically in the backend container entrypoint, as the
owner role (`DATABASE_MIGRATION_URL`). The entrypoint then removes that URL
from the environment and starts the web server, which connects as the
runtime role (`DATABASE_URL`). The backend will not become Ready until the
migrations complete. Check progress:

```bash
docker compose logs -f backend --tail=50
```

You should see `alembic upgrade heads` report the new head revision, followed
by "Application startup complete".

Verify:

```bash
curl -fsS http://localhost/health
curl -fsS http://localhost/ready
```

---

## Manual procedure (bare-metal)

`scripts/upgrade.sh` drives Docker Compose and does not apply here.

```bash
# 1. Pre-flight backup (see above)

# 2. Stop the service
sudo systemctl stop netmapper

# 3. Re-run the install script. It pulls the newest commit into
#    /opt/netmapper/src, reinstalls the hash-locked requirements into
#    /opt/netmapper/venv and rebuilds the frontend into
#    /var/lib/netmapper/static. It keeps /etc/netmapper/.env.
sudo bash /opt/netmapper/src/scripts/install-baremetal.sh

# 4. Start the service. The unit runs `alembic upgrade heads` first.
sudo systemctl start netmapper
curl -fsS http://localhost:8000/ready
```

Without arguments, the install script runs `git pull --ff-only` in
`/opt/netmapper/src`, so it installs the newest commit of that branch. To
install a specific release, clone its tag elsewhere and pass that checkout:

```bash
git clone --branch v<version> https://github.com/NX1X/NETMapper /tmp/netmapper-v<version>
sudo bash /tmp/netmapper-v<version>/scripts/install-baremetal.sh --source-dir /tmp/netmapper-v<version>
```

---

## Rollback

If the upgrade fails and you need to revert:

**Docker Compose:**

Run the command that `upgrade.sh` printed:

```bash
scripts/rollback.sh backups/netmapper-<time>.dump.gz
```

You do not edit `.env` by hand. The script works in this order:

1. Stops backend and frontend. The db keeps running.
2. Saves the current version and digests (no secrets) as
   `.env.before-rollback-<time>`, and keeps only the newest 3 of these
   files. Then it writes the previous version and digests from
   `netmapper-<time>.env` into `.env`. All other `.env` settings stay as
   they are.
3. Restores the database from the dump (`scripts/restore.sh --force
   --no-start`). This comes before the old images start, because an older
   release must not run against the newer schema.
4. Starts the stack on the previous images (`docker compose up -d`).
5. Waits for `GET /ready` in the backend and through the frontend.

Data written after the backup is lost. For a dump made by `backup.sh` alone
(no `netmapper-<time>.env` next to it), first set the previous pins in `.env`
yourself. Then run `scripts/rollback.sh --db-only <dump>`. With `--db-only`
the script keeps `.env` and starts the images it names.

**Bare-metal:**

1. Stop the service: `sudo systemctl stop netmapper`.
2. Restore the pre-upgrade backup. See [docs/operations/restore.md](restore.md)
   for the full procedure.
3. Re-run `install-baremetal.sh` with `--source-dir` pointing at a checkout
   of the previous version tag (see the bare-metal procedure above).
4. Start the service: `sudo systemctl start netmapper`.

The Alembic `downgrade` path is available but is only needed if the migration
applied during the upgrade cannot be run forward again on the restored schema.
In that case:
```bash
# Downgrade to the previous head revision. Alembic must run as the owner
# role, so use DATABASE_MIGRATION_URL.
# Docker Compose (one-off container, like upgrade.sh):
docker compose run --rm --no-deps -T --entrypoint alembic backend downgrade -1
# bare-metal:
cd /opt/netmapper/src/backend
sudo sh -c 'set -a; . /etc/netmapper/.env; set +a; exec /opt/netmapper/venv/bin/alembic downgrade -1'
```

Check the migration file's `downgrade()` function before running this - not
all migrations implement a safe downgrade path.

---

## Zero-downtime upgrade considerations

NETMapper does not currently support zero-downtime rolling upgrades. The
migration step requires exclusive DDL access to the database, and the backend
must be stopped before the migration runs to prevent half-migrated schema
access.

If your deployment cannot tolerate downtime, schedule the upgrade window during
a low-traffic period (typically overnight). A typical upgrade takes 2-5 minutes.

---

## Related

- [docs/operations/restore.md](restore.md) - rollback restore procedure.
- [docs/operations/diagnostics.md](diagnostics.md) - collect diagnostics if
  the upgrade fails.
- [docs/troubleshooting/top-20.md](../troubleshooting/top-20.md) - "Migration
  fails on upgrade", "Frontend shows blank page after upgrade".
