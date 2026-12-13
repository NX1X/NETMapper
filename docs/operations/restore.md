# Operations - restore runbook

This runbook is for ops engineers performing a restore of a NETMapper
deployment. It covers the `scripts/restore.sh` wrapper and the
manual procedure.

For the admin guide with background on the encryption-key requirement, see
[docs/admin/restore-from-backup.md](../admin/restore-from-backup.md).

---

## Pre-flight checklist

Before starting a restore:

- [ ] You have a backup file and know its date. `scripts/backup.sh` writes a
  gzipped custom-format dump (`.dump.gz`). A manual `pg_dump` without `-Fc`
  writes plain SQL (`.sql`).
- [ ] You have the `NETMAPPER_ENCRYPTION_KEY` value that was active when the
  backup was taken. This is REQUIRED. The restore succeeds without it, but
  decryption of switch passwords, notification-channel secrets and AI keys
  fails if the key does not match.
- [ ] You have confirmed that the backup file is not corrupted. For a
  `.dump.gz`, `gunzip -c backup.dump.gz | pg_restore --list` must not report
  errors. For a `.sql` file, `head -5 backup.sql` shows the Postgres header.
- [ ] You have enough disk space. A restore requires roughly 2x the backup
  file size in temp space.
- [ ] The target host's Postgres service is running.

---

## Using scripts/restore.sh

`scripts/restore.sh` restores a `.dump.gz` file made by `scripts/backup.sh`.
For a plain `.sql` dump, use the manual procedure below.

The script has two modes. `DATABASE_URL` decides which one runs.

**Docker Compose (`DATABASE_URL` not set).** Run it in the directory with
`docker-compose.yml`. To get the script, see "Get the scripts" in
[upgrade.md](upgrade.md).

```bash
scripts/restore.sh backups/netmapper-<time>.dump.gz
```

The script needs only Docker on the host. Every database step runs inside
the `db` container as the owner role (`POSTGRES_OWNER_USER`, default
`netmapper_owner`), over the local socket. It:

1. Checks the file. If `<file>.sha256` from `backup.sh` is next to it, it
   checks the checksum too.
2. Asks for confirmation (type `yes`). `--force` skips the prompt.
3. Stops backend and frontend, and starts the db if it is not running.
4. Drops the `public` schema with everything in it and creates it again.
   The database, the roles and their passwords stay as they are.
5. Restores the dump with `pg_restore --no-owner --no-acl --exit-on-error`,
   so every restored object belongs to the owner role.
6. Runs `netmapper-grants.psql` (the copy in the db container at
   `/docker-entrypoint-initdb.d/`, from `docker-compose.yml`), which gives
   the runtime role (`POSTGRES_APP_USER`, default `netmapper_app`) its rights on
   the restored tables again.
7. Starts the stack and waits for `GET /ready`. On start the backend runs
   `alembic upgrade heads`, so a dump from an older release is migrated.
   `--no-start` leaves backend and frontend stopped.

A stack from before the role split has no `POSTGRES_OWNER_USER` in the db
container. The script then works as `POSTGRES_USER` and grants nothing.

**Bare-metal or external database (`DATABASE_URL` set).**

```bash
DATABASE_URL='postgresql+psycopg://netmapper_app:<app password>@<db-host>:5432/netmapper' \
DATABASE_MIGRATION_URL='postgresql+psycopg://netmapper_owner:<owner password>@<db-host>:5432/netmapper' \
  scripts/restore.sh /path/to/backup.dump.gz
```

This mode runs `psql` and `pg_restore` on the host, so the host needs the
PostgreSQL client tools and access to the database. The passwords come from
the URLs (or from `PGPASSWORD`). The steps are the same as above: as the
owner role from `DATABASE_MIGRATION_URL`, it empties the `public` schema,
restores with `--no-owner --no-acl`, and grants the role in `DATABASE_URL`
its rights again. It reads the grants from
`deploy/postgres-init/netmapper-grants.psql` next to `scripts/`, else from
`src/deploy/postgres-init/` next to `scripts/` (the bare-metal layout), or
from `NETMAPPER_GRANTS_FILE`. Without `DATABASE_MIGRATION_URL` it works as
`DATABASE_URL` and grants nothing.

It does not stop or start the service. Stop the service first and start it
afterwards: the systemd unit runs `alembic upgrade heads` on start. If
`alembic` is on `PATH`, the script compares the migration heads and warns
when they differ.

In both modes the script exits non-zero and prints the reason if a step
fails.

---

## Manual procedure (Docker Compose)

These are the steps of `scripts/restore.sh`. Every database command runs
inside the `db` container as the owner role, where compose sets
`POSTGRES_OWNER_USER`, `POSTGRES_APP_USER` and `POSTGRES_DB`. Keep the
single quotes, so the variables expand in the container, not in your shell.

```bash
# 1. Stop backend and frontend, keep Postgres running
docker compose stop backend frontend
docker compose up -d --wait db

# 2. Verify .env has the correct encryption key
grep NETMAPPER_ENCRYPTION_KEY .env

# 3. Empty the database as the owner role
printf 'DROP SCHEMA IF EXISTS public CASCADE;\nCREATE SCHEMA public;\n' | \
  docker compose exec -T db sh -c \
  'exec psql -X -U "$POSTGRES_OWNER_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1'

# 4a. Restore a .dump.gz from scripts/backup.sh
gunzip -c backup.dump.gz | docker compose exec -T db sh -c \
  'exec pg_restore -U "$POSTGRES_OWNER_USER" -d "$POSTGRES_DB" --no-owner --no-acl --exit-on-error'

# 4b. Or restore a plain SQL dump
cat backup.sql | docker compose exec -T db sh -c \
  'exec psql -X -U "$POSTGRES_OWNER_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1'

# 5. Give the runtime role its rights on the restored tables again
docker compose exec -T db sh -c \
  'exec psql -X -U "$POSTGRES_OWNER_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 \
     -v owner="$POSTGRES_OWNER_USER" -v app="$POSTGRES_APP_USER" \
     -f /docker-entrypoint-initdb.d/netmapper-grants.psql'

# 6. Start the stack (the backend runs the migrations as the owner role)
docker compose up -d

# 7. Verify
curl -fsS http://localhost/ready
```

A plain SQL dump made by another role may contain `ALTER ... OWNER TO`
statements for roles that do not exist here. Prefer a `.dump.gz` from
`scripts/backup.sh`: `--no-owner --no-acl` ignores those.

---

## Manual procedure (bare-metal)

```bash
# 1. Stop the service
sudo systemctl stop netmapper

# 2. Verify encryption key
sudo grep NETMAPPER_ENCRYPTION_KEY /etc/netmapper/.env

# 3. Empty the database as the owner role (prompts for its password)
psql -X -h 127.0.0.1 -U netmapper_owner -d netmapper -v ON_ERROR_STOP=1 \
  -c 'DROP SCHEMA IF EXISTS public CASCADE;' -c 'CREATE SCHEMA public;'

# 4. Restore as the owner role. For a .dump.gz from scripts/backup.sh:
gunzip -c backup.dump.gz | pg_restore -h 127.0.0.1 -U netmapper_owner \
  -d netmapper --no-owner --no-acl --exit-on-error
#    Or a plain SQL dump:
#    psql -X -h 127.0.0.1 -U netmapper_owner -d netmapper -v ON_ERROR_STOP=1 < backup.sql

# 5. Give the runtime role its rights on the restored tables again
psql -X -h 127.0.0.1 -U netmapper_owner -d netmapper -v ON_ERROR_STOP=1 \
  -v owner=netmapper_owner -v app=netmapper_app \
  -f /opt/netmapper/src/deploy/postgres-init/netmapper-grants.psql

# 6. Start and verify (the unit runs `alembic upgrade heads` first)
sudo systemctl start netmapper
curl -fsS http://localhost:8000/ready
```

`scripts/restore.sh` in host mode does steps 3 to 5 in one go (see above).

---

## Post-restore verification

Run these checks after every restore:

1. `GET /ready` returns `{"status":"ok","database":"ok"}`.
2. The Switches page (or `GET /switches` as a logged-in user) shows the
   expected switch count.
3. Trigger a manual scan on one switch. If it fails with SSH auth errors, the
   encryption key is wrong.
4. Check `GET /admin/audit-log` to confirm historical rows are present.
5. Confirm the alembic head matches the current codebase:
   ```bash
   # Docker Compose
   docker compose exec backend alembic -c alembic.ini current
   # bare-metal (needs DATABASE_URL from /etc/netmapper/.env)
   cd /opt/netmapper/src/backend
   sudo sh -c 'set -a; . /etc/netmapper/.env; set +a; exec /opt/netmapper/venv/bin/alembic current'
   ```

---

## Restore from a different host or version

When restoring a backup from a different host (disaster recovery):

1. Copy both the backup file and the original host's `NETMAPPER_ENCRYPTION_KEY`
   to the new host.
2. Set the key in `.env` BEFORE starting the backend.
3. Follow the standard restore procedure above.
4. Update any host-specific config (DNS, TLS certificates, `DOMAIN_NAME`,
   `NETMAPPER_HTTP_PORT`) in `.env`.

When restoring a backup from an older version (version mismatch):

- If the backup is from a lower version: the Alembic `upgrade heads` step will
  apply missing migrations automatically. This is the normal path.
- If the backup is from a higher version than the current codebase: stop and
  upgrade the codebase first. Running an older binary against a newer schema
  is unsupported.

---

## Related

- [docs/admin/restore-from-backup.md](../admin/restore-from-backup.md) -
  admin-facing guide with background.
- [docs/operations/upgrade.md](upgrade.md) - upgrade runbook.
- [docs/admin/credentials-rotation.md](../admin/credentials-rotation.md) -
  if the key has changed.
- [docs/troubleshooting/top-20.md](../troubleshooting/top-20.md) - common
  restore and migration errors.
