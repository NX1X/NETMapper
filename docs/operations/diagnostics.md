# Operations - diagnostics

When you file a support issue or a GitHub bug report, attach the output of
`scripts/collect-diagnostics.sh`. This page explains what the script
collects, what it redacts, and how to collect the same data by hand.

---

## Running the script

Run it from the directory that holds `docker-compose.yml`:

```bash
sh scripts/collect-diagnostics.sh
```

The script creates a new private directory under `$TMPDIR` (default
`/tmp`), for example `/tmp/netmapper-diag.Ab12Cd/`. It writes
`netmapper-diag-<timestamp>.tar.gz` into it and prints
`Diagnostics bundled at <path>` as its last line. Only your user can read
the directory (mode 0700) and the bundle (mode 0600).

**Review the bundle before you post it.** Redaction is pattern based and
can miss a secret. The bundle also contains hostnames and IP addresses from
your network. To review it:

1. Create an empty directory, for example `mkdir ~/diag-review`.
2. Run `tar -xzf <bundle path> -C ~/diag-review`.
3. Read every file. Remove anything you do not want to share.

Attach the bundle to your GitHub issue only after this review.

---

## What the bundle contains

| File | Source | Notes |
|------|--------|-------|
| `compose-ps.txt` | `docker compose ps` | Service status |
| `docker-stats.txt` | `docker stats --no-stream` | CPU and memory per container |
| `container-logs.txt` | `docker compose logs backend frontend db --since 24h` | Last 24 hours, redacted |
| `container-env-redacted.txt` | `docker inspect` of each service's environment | Secrets redacted (see below) |
| `hostlog-*.log` | `/var/log/netmapper/*.log` | Last 200 lines each, if the directory exists, redacted |
| `alembic-state.txt` | `alembic current`, plus a table count through `psql` | Only if `alembic` is on `PATH`, and `psql` with `DATABASE_URL` for the count |
| `system-info.txt` | `uname -a`, `uptime`, `df -h`, `free -h` | Host details |

The bundle does not contain database rows or the audit log.

---

## What is redacted

The script sends every file in the bundle (logs, the environment dump and
command output) through one redaction filter. The filter replaces these
values with `[REDACTED]`:

- The value of every variable whose name contains `PASSWORD`, `PASSWD`,
  `SECRET`, `TOKEN`, `PASSPHRASE`, `DSN` or `CREDENTIAL`, or ends in
  `_KEY`. This covers `NETMAPPER_ENCRYPTION_KEY`,
  `NETMAPPER_ENCRYPTION_PASSPHRASE`, `NETMAPPER_JWT_SECRET`,
  `NETMAPPER_SENTRY_DSN`, `NETMAPPER_TELEMETRY_POSTHOG_KEY` and
  `POSTGRES_PASSWORD`.
- The full value of `DATABASE_URL`, `DATABASE_MIGRATION_URL` and
  `NETMAPPER_SECRETS_FILE`.
- The same names as keys in JSON or Python dictionaries in log lines.
- Credentials in URLs (`scheme://user:password@host`).
- Telegram bot tokens (`bot<id>:<token>`).
- Webhook paths for Slack, Discord, Microsoft Teams and any `/webhook/`
  path, and query parameters such as `sig`, `token` and `key`.
- `Bearer` and `Basic` authorization values, and JSON Web Tokens.
- `PASSWORD '...'` in SQL statements from the database log.

Other values are kept as they are. The filter cannot know every secret
format, so review the bundle before you send it.

---

## Manual collection (if the script is not available)

Run each command and attach the output to your support ticket.

### Container logs

```bash
docker compose logs --since 24h backend > diagnostics-backend.log
docker compose logs --since 24h frontend > diagnostics-frontend.log
```

### Container environment (redact secrets manually before sharing)

```bash
docker compose exec backend env | \
  sed -E 's/^([A-Z0-9_]*(KEY|SECRET|PASSWORD|PASSPHRASE|TOKEN|DSN|DATABASE_URL|DATABASE_MIGRATION_URL|SECRETS_FILE)[A-Z0-9_]*)=.*/\1=[REDACTED]/'
```

### DB schema

```bash
docker compose exec -T db sh -c \
  'exec pg_dump -U "$POSTGRES_OWNER_USER" --schema-only "$POSTGRES_DB"' \
  > diagnostics-schema.sql
```

### Alembic head

```bash
docker compose exec backend alembic -c alembic.ini current
```

### Health and version

```bash
curl -s http://localhost/health
curl -s http://localhost/ready
curl -s http://localhost/capabilities   # includes the version
```

---

## Sharing the bundle

- **GitHub Issue:** attach the `.tar.gz` file directly to the issue. GitHub
  supports attachments up to 25 MB.
- **Private channel:** if the bundle holds data you cannot post publicly,
  ask through <https://nx1xlab.dev/contact> and we will arrange a transfer.

Do not paste raw logs into a public GitHub issue before you review them for
sensitive data. Application logs may contain IP addresses and hostnames,
depending on your log level.

---

## Adjusting log level

If the logs do not contain enough detail, an admin can raise the log level
in the UI. The backend reads it through `GET` and `PATCH /admin/log-settings`.
A level change may need a backend restart to take full effect:

```bash
docker compose restart backend
```

Reproduce the issue, then collect again. Set the level back to `INFO` (the
default) afterwards, so verbose output does not fill the disk.

The backend also reads a `LOG_LEVEL` environment variable (default `INFO`).
The release `docker-compose.yml` passes it from `.env` to the backend. Run
`docker compose up -d backend` after you change it. On bare-metal, add it to
`/etc/netmapper/.env`.
