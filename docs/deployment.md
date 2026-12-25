# Deployment

This is the reference for a single-host Docker Compose deployment of
NETMapper. The stack is PostgreSQL 18, the FastAPI backend and the React
frontend. For the short install path, see
[install/docker-compose.md](install/docker-compose.md).

> The code is the source of truth. This guide follows
> `backend/netmapper/main.py`, `backend/netmapper/crypto.py`,
> `backend/netmapper/security.py`, `backend/docker-entrypoint.sh` and the
> compose files at the repository root. If they disagree with this guide,
> the code wins. Please open an issue.

## Prerequisites

- Docker Engine 24+ with the Compose v2 plugin (`docker compose ...`, not
  the legacy `docker-compose` binary).
- A linux/amd64 host. The release images are amd64 only for now.
- About 2 GB of free RAM for the three containers (Postgres, backend,
  frontend).
- Outbound access to Docker Hub to pull the images.
- A safe place to back up the encryption key out of band. See
  [Secrets and key loss](#secrets-and-key-loss).

## Images

Each release publishes two images, pinned by version and digest:

| Image | Docker Hub | GHCR |
|---|---|---|
| Backend | `nx1x/netmapper-backend:<version>` | `ghcr.io/nx1x/netmapper-backend:<version>` |
| Frontend | `nx1x/netmapper-frontend:<version>` | `ghcr.io/nx1x/netmapper-frontend:<version>` |

`docker-compose.yml` pulls from Docker Hub. The GitHub release notes list
the digests.

## First-time setup

The recommended setup is HTTPS: `docker-compose.yml` plus the
`docker-compose.https.yml` overlay. Plain HTTP sends passwords and session
cookies in clear text, so use it only on a trusted network.

1. Download `docker-compose.yml` into an empty directory. For HTTPS, also
   download `docker-compose.https.yml`. The compose file works on its own:
   it carries the database role scripts inline. The quickstart zip and a
   sparse git clone are the other ways. All commands are in
   [install/docker-compose.md](install/docker-compose.md#1-get-the-files).

2. Fill in the release pins in `.env`. Copy them from the
   [release notes](https://github.com/NX1X/NETMapper/releases):

   ```bash
   NETMAPPER_VERSION=0.1.0
   NETMAPPER_BACKEND_DIGEST=sha256:...
   NETMAPPER_FRONTEND_DIGEST=sha256:...
   ```

   Compose refuses to start while any of the three is empty.

3. Set each required secret in `.env` to a freshly generated value:

   - `POSTGRES_PASSWORD`, `POSTGRES_OWNER_PASSWORD` and
     `POSTGRES_APP_PASSWORD` - one password for each database role: the
     superuser (used only inside the db container), the owner role (owns
     the schema, runs the migrations) and the runtime role (the app; it can
     only read and write rows). Use URL-safe characters:

     ```bash
     python3 -c "import secrets; print(secrets.token_urlsafe(24))"
     ```

   - `NETMAPPER_JWT_SECRET` - HS256 signing secret for issued JWTs. It must
     be at least 32 bytes. The production startup gate refuses anything
     shorter. Generate it with the same command as above.

   - `NETMAPPER_ENCRYPTION_KEY` - urlsafe-base64 Fernet key. It encrypts
     switch passwords, notification-channel secrets and AI keys at rest.

     ```bash
     python3 -c "import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
     ```

     `backend/netmapper/crypto.py` passes this value straight into
     `Fernet(...)`, so any other format fails at first use. The alternative
     `NETMAPPER_ENCRYPTION_PASSPHRASE` accepts any string. The backend then
     derives a Fernet key from it with PBKDF2-HMAC-SHA256. Set exactly one
     of the two. The release compose file passes only
     `NETMAPPER_ENCRYPTION_KEY` to the backend.

   The role names default to `postgres`, `netmapper_owner` and
   `netmapper_app` (`POSTGRES_USER`, `POSTGRES_OWNER_USER`,
   `POSTGRES_APP_USER`); the database is `netmapper` (`POSTGRES_DB`). The
   compose file builds `DATABASE_URL` (runtime role) and
   `DATABASE_MIGRATION_URL` (owner role) from them, so you do not write the
   URLs by hand. Also set `NETMAPPER_BASE_URL` to the public URL of the app;
   while it is empty, password-reset email is disabled.

4. Start the stack. With HTTPS, first follow
   [operations/https.md](operations/https.md) (DNS, `DOMAIN_NAME`,
   `COMPOSE_FILE`), then:

   ```bash
   docker compose up -d
   ```

   On the first start the db container runs `10-netmapper-roles.sh` (an
   inline config of `docker-compose.yml`, from `deploy/postgres-init/` in
   the repository). It creates the owner and
   runtime roles and the runtime grants, with default privileges for the
   tables of later migrations.

   The release compose file sets `NETMAPPER_ENV=production` for the
   backend. This turns on the startup secret gate
   (`backend/netmapper/security.py::enforce_production_secrets`). The
   backend refuses to start without a real `NETMAPPER_JWT_SECRET` (at
   least 32 bytes, not the in-source dev fallback). It also needs a real
   `NETMAPPER_ENCRYPTION_KEY` or `NETMAPPER_ENCRYPTION_PASSPHRASE`.

   On every start, the backend entrypoint (`backend/docker-entrypoint.sh`)
   runs `alembic upgrade heads` with `DATABASE_MIGRATION_URL` (the owner
   role; it falls back to `DATABASE_URL` when unset). Then it removes the
   owner URL from its environment and starts `uvicorn` on port 8000 with
   the runtime role. On a clean volume this creates the full schema. Later
   starts apply only new migrations.

5. Check that the backend is ready (not only alive):

   ```bash
   curl -fsS http://localhost/ready
   ```

   The output is `{"status":"ok","database":"ok"}`. The frontend nginx
   proxies this path to the backend. The compose healthcheck uses the same
   endpoint. Use your `NETMAPPER_HTTP_PORT` if it is not 80.

6. Create the first admin user. At the first start the backend prints a
   one-time setup code:

   ```bash
   docker compose logs backend | grep "SETUP CODE"
   ```

   Open the app and enter the code on the first-setup page.

   Alternative, from the command line:

   ```bash
   docker compose exec backend python -m netmapper.create_admin
   ```

   `create_admin` prompts for the username and the password. It reads the
   password with `getpass`, so the password stays out of your shell
   history and the process list. It stores only a bcrypt hash. You can
   pass `--username` and `--password` for automation, but avoid that on
   shared machines.

Then open `https://<DOMAIN_NAME>/` (HTTPS) or `http://<host>/` (plain
HTTP). The frontend container listens on 8080 inside the stack. Its nginx
serves the app and proxies the API to the backend. The backend port 8000
is not published. See [auth.md](auth.md) for the login flow and the role
model.

With the HTTPS overlay, only its nginx publishes ports (80 and 443). Plain
HTTP publishes `NETMAPPER_BIND:NETMAPPER_HTTP_PORT` (default `0.0.0.0:80`,
every interface) and needs `NETMAPPER_COOKIE_SECURE=false`, because
browsers refuse Secure cookies over `http://`. To reach plain HTTP by a DNS
name, list it in `NETMAPPER_SERVER_NAMES`: the frontend closes the
connection for an unknown Host. See [operations/https.md](operations/https.md).

## Day-2 operations

### Logs

```bash
docker compose logs -f backend db
```

The backend writes structured JSON logs to stdout (see
`backend/netmapper/logging_config.py`). The frontend container logs nginx
request lines.

### Backup

The database lives in the `pg18_data` named volume of the `db` service
(`pg_data` in 0.1.x, PostgreSQL 16; see
[operations/upgrade.md](operations/upgrade.md#020-postgresql-18)).
`scripts/backup.sh` takes a compressed `pg_dump` inside the `db` container,
as the owner role, and writes it to `./backups` (see
[admin/restore-from-backup.md](admin/restore-from-backup.md)). For a
one-off plain SQL dump:

```bash
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_OWNER_USER" "$POSTGRES_DB"' \
  > "backup-$(date +%F).sql"
```

The dump contains everything: switches (with Fernet-encrypted passwords),
users (with bcrypt hashes), notification channels (with encrypted
configs), devices, neighbors, alerts, rules and the audit log. Treat the
file as sensitive. The encryption key protects the credential columns, and
that key is NOT in the dump.

### Restore

See [operations/restore.md](operations/restore.md) for `scripts/restore.sh`.
It empties the database as the owner role, restores the dump without its
owner and privilege entries, and gives the runtime role its rights again.
To restore a plain SQL dump into an empty database by hand, run it as the
owner role, then run the grants file:

```bash
docker compose exec -T db sh -c 'psql -U "$POSTGRES_OWNER_USER" "$POSTGRES_DB"' < backup.sql
docker compose exec -T db sh -c 'psql -U "$POSTGRES_OWNER_USER" -d "$POSTGRES_DB" \
  -v owner="$POSTGRES_OWNER_USER" -v app="$POSTGRES_APP_USER" \
  -f /docker-entrypoint-initdb.d/netmapper-grants.psql'
```

The target database must be empty. A plain `pg_dump` holds CREATE and
INSERT statements, not idempotent upserts. **`.env` must hold the same
`NETMAPPER_ENCRYPTION_KEY` (or `NETMAPPER_ENCRYPTION_PASSPHRASE`) that was
active when you took the dump. Otherwise the encrypted columns become
unreadable.** See [Secrets and key loss](#secrets-and-key-loss).

### Upgrade

Run `scripts/upgrade.sh <version> <backend-digest> <frontend-digest> <postgres-digest>`
with the four values from the release notes (releases before 0.1.3 have no
postgres digest). The script backs up the database
and the previous `.env` pins first. `scripts/rollback.sh` puts both back.
See [operations/upgrade.md](operations/upgrade.md).

The backend entrypoint runs `alembic upgrade heads` on every start. If a
migration fails, the entrypoint exits non-zero before `uvicorn` starts. The
container then restarts in a loop. This is by design: an old binary must
never run against a newer schema.

### Scheduled scans

`POST /scan` starts a manual scan of all active switches. The backend can
also run scans on stored intervals with an in-process APScheduler (no
Celery or Redis).

- `NETMAPPER_SCHEDULER_ENABLED` controls whether stored schedules are
  registered at startup. It is on by default. Set it to `false` in `.env`
  or in **Settings > Advanced** to turn scheduled scans off.
- `NETMAPPER_AUTO_SCAN_ENABLED` in **Settings > Advanced** is a separate
  kill switch for scheduled scans.
- Manage schedules in the UI, or with `GET/POST /scan-schedules`,
  `PUT /scan-schedules/{switch_id}`, `PATCH /scan-schedules/{id}` and
  `DELETE /scan-schedules/{id}`. A schedule has `interval_seconds` and
  either a `switch_id` or `target_all_switches=true`.
- `GET /scan-history` lists past runs, with start and finish times, the
  result and the device count.

Maintenance jobs do not depend on `NETMAPPER_SCHEDULER_ENABLED`. Pruning,
anomaly scoring, the telemetry ping and the vendor database refresh run
either way.

### Audit log

Every privileged and mutating action writes a persistent `AuditLog` row,
in addition to the normal log lines.

- Read it as an admin in the UI, or with `GET /admin/audit-log`. The API
  docs page is off in production; the filters are the query parameters of
  that endpoint in `backend/netmapper/main.py`.
- The writer never copies passwords, encryption keys, JWTs or
  notification-channel secret URLs into the row.
- Retention defaults to 90 days. Change it in **Settings > Logs**, or
  override it with `NETMAPPER_AUDIT_RETENTION_DAYS`. **Settings > Advanced**
  shows the current value and links to the Logs page. A daily
  job prunes older rows at 03:30 server-local time. Admins can also prune
  on demand from the audit log page.
- The table lives in the same Postgres database, so the normal backup
  includes it.

### Health and readiness

- `GET /health` is the liveness probe. It returns 200 while the process
  is up and does not touch the database.
- `GET /ready` is the readiness probe. It runs `SELECT 1` against the
  database. It returns 200 on success and 503 on failure. The compose
  healthcheck uses this endpoint.

## Secrets and key loss

> **If you lose `NETMAPPER_ENCRYPTION_KEY` (or the value of
> `NETMAPPER_ENCRYPTION_PASSPHRASE`), every stored switch password,
> notification-channel secret and AI key becomes permanently
> unrecoverable.**

There is no key escrow, no recovery code and no second key. To rotate the
key, follow [admin/credentials-rotation.md](admin/credentials-rotation.md).

- Back up the key out of band, in a different place from the database
  dump. A password manager or a secret-management system is a good target.
  The same archive as `backup-*.sql` is not.
- Never commit the key to git. `.env` is git-ignored, and `.env.example`
  ships with empty values.
- Never log the key. The backend does not log it.

The same rules apply to `NETMAPPER_JWT_SECRET`, but its loss does much
less damage. Rotating it only invalidates issued tokens, so users log in
again. Stored user passwords are not affected.

## Roles and authentication (brief)

The full reference is in [auth.md](auth.md). In short:

- Endpoints check granular permissions (`require_permission(key)`). There
  are three built-in roles: admin, operator and viewer. Admin passes every
  check. Read endpoints such as `GET /devices` also need a logged-in user
  with the matching read permission.
- The browser session is a JWT in an HttpOnly `access_token` cookie, plus a
  readable `csrf_token` cookie for double-submit CSRF checks.
- Scripts log in with `POST /auth/login/json` (JSON body) or
  `POST /auth/login` (OAuth2 password form). They can also use an API
  token that an admin creates under `/admin/api-tokens`, sent as
  `Authorization: Bearer <token>`. Bearer requests skip the CSRF check.
- Users can turn on TOTP two-factor authentication (`/me/2fa/*`).
- Token lifetime defaults to 60 minutes. Change it with
  `NETMAPPER_JWT_EXPIRE_MINUTES` or in **Settings > Advanced** (5 to 1440
  minutes; applies to new sign-ins only).
- `POST /auth/login` and `POST /auth/login/json` are rate-limited per
  remote IP at `NETMAPPER_LOGIN_RATELIMIT` (default `5/minute`). Over the
  limit, they return 429 with a `Retry-After` header.
