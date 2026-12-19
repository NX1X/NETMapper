# Admin - restore from backup

This guide covers how to restore a NETMapper database from a `pg_dump` backup.
It also covers the encryption-key requirement that makes or breaks a restore.

For the ops-engineer runbook (including the `scripts/restore.sh` wrapper),
see [docs/operations/restore.md](../operations/restore.md).

---

## What the backup contains

A NETMapper backup produced by `pg_dump` contains:

- All switch rows, including their Fernet-encrypted SSH passwords and keys.
- All user rows, including bcrypt-hashed passwords and encrypted 2FA secrets.
- All notification-channel rows, including their encrypted `config` blobs
  (webhook URLs, Slack tokens, Telegram bot tokens).
- Encrypted AI provider keys and DHCP source passwords.
- All devices, device-observation history, neighbors, scan history.
- All alerts, alert rules, and AlertDelivery audit rows.
- All AuditLog rows.
- The full schema (DDL).

**The backup does NOT contain `NETMAPPER_ENCRYPTION_KEY`.** The key lives in
`.env` on the host, never in the database. This is intentional: if a backup
file is leaked, the encrypted columns are unreadable without the key.

---

## The encryption-key requirement

> **The same `NETMAPPER_ENCRYPTION_KEY` (or `NETMAPPER_ENCRYPTION_PASSPHRASE`)
> that was active when the backup was taken MUST be set in `.env` when you
> start the backend against the restored database.**

If the key has changed since the backup was taken, the encrypted columns
(switch passwords, notification-channel configs, AI provider keys) will be
unreadable. The backend will start and the database schema will be correct,
but every switch scan will fail with an SSH authentication error and every
notification channel will fail to deliver.

There is no way to recover the plaintext from the encrypted columns without
the matching key.

---

## Database roles

The release stack uses three PostgreSQL roles. The scripts in
`deploy/postgres-init/` create them when the database volume is first
created. The db image of `docker-compose.yml` (`nx1x/netmapper-postgres`,
from 0.1.3) has a copy of these scripts built in, at
`/docker-entrypoint-initdb.d/`.

| Role | Name in `.env` and compose | Used for |
|---|---|---|
| superuser | `POSTGRES_USER` (default `postgres`) | Only inside the `db` container, to create the other two roles. |
| owner | `POSTGRES_OWNER_USER` (default `netmapper_owner`) | Owns the schema and every table. Runs the migrations, the dump and the restore. |
| runtime | `POSTGRES_APP_USER` (default `netmapper_app`) | The app connects with it (`DATABASE_URL`). `SELECT`, `INSERT`, `UPDATE` and `DELETE` only. |

A restore therefore runs as the owner role. After it, the runtime role
needs its table rights again, because the restored tables are new objects.
`deploy/postgres-init/netmapper-grants.psql` gives them. The database
itself, the roles and their passwords stay as they are.

---

## Restore procedure (Docker Compose)

Use `scripts/restore.sh`. It does every step below in the right order.

1. Confirm that `.env` contains the SAME `NETMAPPER_ENCRYPTION_KEY` value that
   was active when the backup was taken. If you are restoring to a different
   host, copy the key from the original host's `.env` or password manager
   entry.

2. In the directory with `docker-compose.yml`, run the restore with a
   `.dump.gz` made by `scripts/backup.sh`:
   ```bash
   scripts/restore.sh backups/netmapper-YYYYMMDD-HHMMSS.dump.gz
   ```
   Type `yes` at the prompt, or pass `--force`. The script:
   1. checks the `.sha256` file next to the backup, if there is one, and
      the gzip file;
   2. stops `backend` and `frontend`, and starts `db` if it is not running;
   3. as the owner role, drops the `public` schema with everything in it and
      creates it again;
   4. runs `pg_restore --no-owner --no-acl --exit-on-error` as the owner
      role, so every restored object belongs to the owner role;
   5. runs `netmapper-grants.psql` as the owner role, which gives the
      runtime role its rights on the restored tables;
   6. starts the stack and waits for `/ready`. On start, the backend runs
      `alembic upgrade heads`, so a dump from an older release is migrated
      to the running one.

3. Verify:
   ```bash
   curl -fsS http://localhost/ready
   ```
   Use the address and port from `NETMAPPER_BIND` and `NETMAPPER_HTTP_PORT`
   if you changed them.

To do the same by hand, run these commands in the directory with
`docker-compose.yml`. Each command runs inside the `db` container as the
owner role, over the local socket, so it needs no password.

```bash
docker compose stop backend frontend
docker compose up -d --wait db
printf 'DROP SCHEMA IF EXISTS public CASCADE;\nCREATE SCHEMA public;\n' | \
  docker compose exec -T db sh -c \
  'exec psql -X -U "$POSTGRES_OWNER_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1'
gunzip -c backups/netmapper-YYYYMMDD-HHMMSS.dump.gz | \
  docker compose exec -T db sh -c \
  'exec pg_restore -U "$POSTGRES_OWNER_USER" -d "$POSTGRES_DB" --no-owner --no-acl --exit-on-error'
docker compose exec -T db sh -c \
  'exec psql -X -U "$POSTGRES_OWNER_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 \
     -v owner="$POSTGRES_OWNER_USER" -v app="$POSTGRES_APP_USER" \
     -f /docker-entrypoint-initdb.d/netmapper-grants.psql'
docker compose up -d
```

Keep the single quotes: the variables expand inside the container, where
compose sets them. A plain SQL dump (`pg_dump` without `--format=custom`)
loads with `psql` instead of `pg_restore`. Run the grants step after it too.

---

## Restore procedure (bare-metal)

The bare-metal install uses the same two NETMapper roles, `netmapper_owner`
and `netmapper_app` (see [docs/install/baremetal.md](../install/baremetal.md)).

1. Stop the service:
   ```bash
   sudo systemctl stop netmapper
   ```

2. Confirm `/etc/netmapper/.env` has the correct `NETMAPPER_ENCRYPTION_KEY`.

3. Run the restore with the two URLs from `/etc/netmapper/.env`. In host
   mode the script runs as the owner role (`DATABASE_MIGRATION_URL`). Then it
   gives the role in `DATABASE_URL` its rights again. The passwords come
   from the URLs.
   ```bash
   sudo DATABASE_URL='postgresql+psycopg://netmapper_app:<app password>@127.0.0.1:5432/netmapper' \
     DATABASE_MIGRATION_URL='postgresql+psycopg://netmapper_owner:<owner password>@127.0.0.1:5432/netmapper' \
     /opt/netmapper/scripts/restore.sh /var/lib/netmapper/backups/netmapper-YYYYMMDD-HHMMSS.dump.gz
   ```
   The script finds `netmapper-grants.psql` in
   `/opt/netmapper/src/deploy/postgres-init/`. Set `NETMAPPER_GRANTS_FILE`
   to use another copy. Without `DATABASE_MIGRATION_URL` (a single-role
   setup), the restore runs as `DATABASE_URL` and grants nothing.

4. Start the service. The systemd unit runs `alembic upgrade heads` as the
   owner role before the backend starts:
   ```bash
   sudo systemctl start netmapper
   sudo journalctl -u netmapper -n 20
   ```

---

## Verify after restore

After restore, spot-check the following:

1. `GET /ready` returns 200.
2. Log in with admin credentials - they should still work (bcrypt hashes
   survive the restore intact).
3. The Switches page shows the expected switch list.
4. Run a manual scan on one switch. If it fails with SSH authentication
   errors, the encryption key in `.env` does not match the key that was
   active when the backup was taken.
5. The audit log (`GET /admin/audit-log`) shows historical rows.

---

## Backup rotation

Keep at least three recent backups. `scripts/backup.sh` writes a gzipped
custom-format `pg_dump`. It keeps the newest `NETMAPPER_BACKUP_RETENTION`
files (default 30). `scripts/restore.sh` restores those files.

- **Docker Compose:** both scripts run the PostgreSQL tools inside the `db`
  container, so the host needs only Docker. Backups go to `./backups` next
  to `docker-compose.yml`.
- **Bare-metal:** set `DATABASE_URL`. Both scripts then run the host
  PostgreSQL client tools. Backups go to `/var/lib/netmapper/backups`.

`NETMAPPER_BACKUP_DIR` overrides the folder in both cases. See
[docs/operations/restore.md](../operations/restore.md).

NETMapper itself does not schedule backups. Set up a cron job or a scheduled
task on the interval that fits your RPO. With Docker Compose, for example:

```bash
# Example: daily backup at 02:00
0 2 * * * /opt/netmapper/scripts/backup.sh >> /opt/netmapper/backups/backup.log 2>&1
```

The dump does not contain `NETMAPPER_ENCRYPTION_KEY`. Back up `.env`
separately.

---

## Related

- [docs/operations/restore.md](../operations/restore.md) - ops-engineer
  runbook with the `scripts/restore.sh` wrapper.
- [docs/admin/credentials-rotation.md](credentials-rotation.md) - if the
  encryption key was rotated since the backup was taken.
- [docs/troubleshooting/top-20.md](../troubleshooting/top-20.md) - common
  restore errors.
