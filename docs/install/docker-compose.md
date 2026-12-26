# Install - Docker Compose

This guide walks through a production-grade Docker Compose deployment of
NETMapper on a single Linux host. It covers PostgreSQL 18, the FastAPI
backend, and the React frontend served by nginx.

The recommended setup is HTTPS: the release `docker-compose.yml` plus the
`docker-compose.https.yml` overlay. Plain HTTP is only for a trusted network,
because passwords and session cookies then cross the network in clear text.

> Ground truth: if this guide and the code disagree, the code wins. File a
> bug at https://github.com/NX1X/NETMapper/issues.

---

## Prerequisites

- Docker Engine 24+ with the Compose v2 plugin (`docker compose`, not the
  legacy `docker-compose` binary), version 2.23.1 or later. The compose
  files use inline `configs`.
- A host with at least 2 GB free RAM. The three containers (Postgres, backend,
  frontend) are modest individually but add up.
- A linux/amd64 host. The release images are amd64 only for now.
- Outbound network access to pull the images from Docker Hub
  (`nx1x/netmapper-backend`, `nx1x/netmapper-frontend` and, from 0.1.3,
  `nx1x/netmapper-postgres`). The same images are also on GHCR under
  `ghcr.io/nx1x/`.
- For HTTPS: a DNS name for the host, and ports 80 and 443 reachable for
  Let's Encrypt.
- A safe place to store the encryption key out of band before you generate it
  (a password manager, a secret-management system). The key cannot be
  recovered after loss.

---

## 1. Get the files

No source checkout is needed. The stack runs the published release images.
`docker-compose.yml` works on its own: the database init scripts are built
into the db image (`nx1x/netmapper-postgres`), so no other file or folder
of the repository is needed. You write `.env` next to it.

Pick one of these four ways:

- the installer, `install.sh`: it downloads the files, writes `.env` and
  starts the stack (see the README);
- the quickstart zip from the release page: the compose files, the
  operations scripts and a `.env.example` with the release pins filled in;
- only the compose file, below;
- a sparse git clone, below.

### Only the compose file

1. Make a folder and go into it:

   ```bash
   mkdir netmapper && cd netmapper
   ```

2. Download the compose file and the checksums of the release:

   ```bash
   TAG=v0.3.0   # the release you want
   BASE=https://github.com/NX1X/NETMapper/releases/download/$TAG
   curl -fsSLO $BASE/docker-compose.yml
   curl -fsSLO $BASE/SHA256SUMS
   ```

3. Check the download:

   ```bash
   grep '  docker-compose.yml$' SHA256SUMS | sha256sum -c -
   ```

4. Optional: for HTTPS, also download the overlay and check it:

   ```bash
   curl -fsSLO $BASE/docker-compose.https.yml
   grep '  docker-compose.https.yml$' SHA256SUMS | sha256sum -c -
   ```

5. Write `.env` as shown in [Minimal .env](#minimal-env).
6. Start the stack: `docker compose up -d`.

The same compose file is at
`https://raw.githubusercontent.com/NX1X/NETMapper/$TAG/docker-compose.yml`.
The release also has `env.example`, the full list of keys with comments.

### Sparse git clone

A sparse clone gets the compose files without the source tree. It needs
Git 2.27 or later (`--sparse`).

1. Clone the release, without file contents and with the top folder only:

   ```bash
   git clone --filter=blob:none --sparse --branch v0.3.0 \
     https://github.com/NX1X/NETMapper.git netmapper
   cd netmapper
   ```

2. Pick the paths. The files of the top folder are always checked out. They
   include `docker-compose.yml`, `docker-compose.https.yml` and
   `.env.example`. Add `scripts` for the backup, restore, upgrade and
   rollback scripts.

   - Compose install (plain HTTP):

     ```bash
     git sparse-checkout set scripts
     ```

   - Compose install with the HTTPS overlay. The overlay is a file of the
     top folder and its nginx configuration is inline, so the path list is
     the same:

     ```bash
     git sparse-checkout set scripts
     ```

   `scripts` is optional. Run `git sparse-checkout set` with no path to get
   the files of the top folder only. Compose still works then.

3. Make `.env` from the template:

   ```bash
   cp .env.example .env
   chmod 600 .env
   ```

4. Fill in `.env` (see [Configure .env](#2-configure-env)).
5. Start the stack: `docker compose up -d`. For HTTPS, first follow
   [Recommended: HTTPS](#recommended-https).

To upgrade a sparse clone later, run `git fetch --tags` and
`git checkout v<new-version>`, then run `scripts/upgrade.sh` as usual.

Contributors who want to build from source use `docker-compose.dev.yml`
from a full git clone instead (see CONTRIBUTING.md).

---

## 2. Configure .env

Edit `.env`. Nine values are required; `docker compose` refuses to start
while any of them is empty. `.env.example` (in a clone) and `env.example`
(a release asset) list every key, with comments.

### Minimal .env

This is the smallest `.env` that starts the stack, for plain HTTP. Write it
in the folder of `docker-compose.yml`.

1. Set the release you want:

   ```bash
   TAG=v0.3.0
   BASE=https://github.com/NX1X/NETMapper/releases/download/$TAG
   ```

2. Download the release pins and check them:

   ```bash
   curl -fsSLO $BASE/release.env
   curl -fsSLO $BASE/SHA256SUMS
   grep '  release.env$' SHA256SUMS | sha256sum -c -
   ```

3. Define the secret generator. It is the same command that `install.sh`
   uses:

   ```bash
   secret() { head -c "$1" /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'; }
   ```

4. Write `.env`:

   ```bash
   umask 077
   cat release.env > .env
   cat >> .env <<EOF
   POSTGRES_PASSWORD=$(secret 24)
   POSTGRES_OWNER_PASSWORD=$(secret 24)
   POSTGRES_APP_PASSWORD=$(secret 24)
   NETMAPPER_JWT_SECRET=$(secret 48)
   NETMAPPER_ENCRYPTION_KEY=$(secret 32)=
   NETMAPPER_COOKIE_SECURE=false
   EOF
   ```

5. Check `.env`. It must look like this, with your own values:

   ```
   NETMAPPER_VERSION=0.3.0
   NETMAPPER_BACKEND_DIGEST=sha256:<64 hex digits>
   NETMAPPER_FRONTEND_DIGEST=sha256:<64 hex digits>
   NETMAPPER_POSTGRES_DIGEST=sha256:<64 hex digits>
   POSTGRES_PASSWORD=<32 characters>
   POSTGRES_OWNER_PASSWORD=<32 characters>
   POSTGRES_APP_PASSWORD=<32 characters>
   NETMAPPER_JWT_SECRET=<64 characters>
   NETMAPPER_ENCRYPTION_KEY=<43 characters>=
   NETMAPPER_COOKIE_SECURE=false
   ```

The first four lines are the release pins. The next five are the
secrets. `NETMAPPER_COOKIE_SECURE=false` is for plain `http://` access
only. For HTTPS, leave that line out (the default is `true`) and add the
keys from [Recommended: HTTPS](#recommended-https).

Back up `.env`: it holds `NETMAPPER_ENCRYPTION_KEY`. The sections below
explain each key.

### Release version and image digests

Open the [latest release](https://github.com/NX1X/NETMapper/releases/latest)
and copy its four `.env` lines:

```
NETMAPPER_VERSION=0.3.0
NETMAPPER_BACKEND_DIGEST=sha256:...
NETMAPPER_FRONTEND_DIGEST=sha256:...
NETMAPPER_POSTGRES_DIGEST=sha256:...
```

The digest is what pins the image: a tag can be repointed upstream, a digest
cannot. Upgrading means replacing these four lines (see
[docs/operations/upgrade.md](../operations/upgrade.md)).

`NETMAPPER_POSTGRES_DIGEST` is the digest of `nx1x/netmapper-postgres`, the
hardened database image that the `db` service runs from 0.1.3. Releases
before 0.1.3 have no such line: their `docker-compose.yml` runs the
official `postgres:16.16` image. From 0.2.0 the image is PostgreSQL 18;
0.1.x ran PostgreSQL 16 (see "Where data lives" below).

### NETMAPPER_ENCRYPTION_KEY

This is a urlsafe-base64 Fernet key. It encrypts every stored switch SSH
password, every notification-channel secret and every AI key at rest.
**Losing this key makes all of them permanently unrecoverable.** There is no
key escrow and no recovery code.

Generate one with the command `install.sh` uses (32 random bytes, URL-safe
base64, ending in one `=`):

```bash
head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'; echo =
```

`python3 -c "import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"`
gives the same format.

Back this value up somewhere independent of the database dump (different
machine, password manager, or secret store). Never commit it to git.

### NETMAPPER_JWT_SECRET

HS256 signing secret for issued access tokens. The production startup gate
refuses to boot if this is shorter than 32 bytes or is left as the dev
placeholder.

```bash
head -c 48 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'; echo
```

Rotating this key invalidates all outstanding tokens and forces every user to
re-login. Switch passwords and notification secrets are unaffected.

### The three database passwords

The stack uses three Postgres roles. Each needs its own password:

| Key | Role (default name) | What it does |
|---|---|---|
| `POSTGRES_PASSWORD` | `POSTGRES_USER` (`postgres`) | Superuser. Used only inside the db container, to create the other two roles on the first start. The backend never gets it. |
| `POSTGRES_OWNER_PASSWORD` | `POSTGRES_OWNER_USER` (`netmapper_owner`) | Owns the database, the schema and every table. The backend runs `alembic upgrade heads` with it (`DATABASE_MIGRATION_URL`), and the backup and restore scripts use it. |
| `POSTGRES_APP_PASSWORD` | `POSTGRES_APP_USER` (`netmapper_app`) | The runtime role. The app connects with it (`DATABASE_URL`). It has `SELECT`, `INSERT`, `UPDATE` and `DELETE` on tables and `USAGE` and `SELECT` on sequences. It cannot create, alter, drop or truncate anything, or create temporary tables. |

Generate each one with:

```bash
head -c 24 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'; echo
```

The passwords go into connection URLs, so use URL-safe characters only
(letters, digits, `-` and `_`), as this command prints. The compose file
builds both URLs from these values; you do not construct them by hand.

The roles are created once, when the `pg18_data` volume is created. To change a
password or a role name later, change `.env`, then run:

```bash
docker compose up -d db
docker compose exec db sh /docker-entrypoint-initdb.d/10-netmapper-roles.sh
docker compose up -d
```

The script runs as the `postgres` user of the container and connects on the
socket inside it, so it needs no password (see the next section).

The script is idempotent. It also adds the roles to a database from before
the role split: set `POSTGRES_USER=netmapper` (the old superuser name) in
`.env` first. It then gives every existing table to the owner role.

### How the database container is locked down

The `db` service in `docker-compose.yml` (from 0.1.3):

- Runs the `nx1x/netmapper-postgres` image (`deploy/postgres/Dockerfile`):
  the official `postgres:18.7` image with the Debian security fixes, no
  `gosu` and none of the packages the server never runs. See
  [docs/SUPPLY_CHAIN_SECURITY.md](../SUPPLY_CHAIN_SECURITY.md). The image
  has the files and settings below built in, so the service mounts no
  configs and sets no `command`.
- Runs as the `postgres` user (`user: "999:999"`), never as root. This is
  the user that owns the data in `pg18_data`. The image has no `gosu`, so it
  cannot start as root.
- Has no Linux capabilities (`cap_drop: [ALL]`) and no way to gain any
  (`no-new-privileges`). A server that starts as uid 999 needs none.
- Has a read-only root file system (`read_only: true`). Postgres writes only
  to `pg18_data`, and to its socket directory and `/tmp`, which are tmpfs.
- Uses its own `pg_hba.conf` and `pg_ident.conf`, built into the image at
  `/etc/netmapper/` (the source is `deploy/postgres/`). They replace the
  `pg_hba.conf` in the data directory, which has `trust` for the socket and
  for 127.0.0.1, as the image entrypoint writes it:
  - Over TCP, only a password (`scram-sha-256`) from 127.0.0.1 and from
    the stack's network (`samenet`). Every other address, and replication,
    is refused.
  - On the socket, which is inside the container only: `peer`. Only the
    operating system user `postgres` (uid 999) may connect, with any role.
    `docker compose exec db ...` runs as that user, so `psql`, the role
    script and the backup and restore scripts need no password.
- Logs every connection and disconnection (`log_connections`,
  `log_disconnections`) to `docker compose logs db`.
- Publishes no port. Only the containers on the stack's network reach it.

`docker compose exec --user root db ...` still works for debugging, but
`psql` then fails on the socket: peer authentication finds the OS user
`root`, not `postgres`.

### NETMAPPER_COOKIE_SECURE

Leave `true` when users reach the app over HTTPS (the
`docker-compose.https.yml` overlay, or your own TLS terminator). Set it to
`false` only for plain `http://` access on a trusted network; browsers refuse
Secure cookies over plain HTTP, so login would fail otherwise.

### NETMAPPER_BASE_URL

The public URL of the app, as users type it, for example
`https://netmapper.example.com`. Password-reset links use it. **While it is
empty, password-reset email is disabled.**

### Network keys

| Key | Default | Meaning |
|---|---|---|
| `NETMAPPER_BIND` | `0.0.0.0` | Host address for the published ports. `0.0.0.0` is every interface, so other machines on the LAN can reach the app. `127.0.0.1` is this host only. |
| `NETMAPPER_HTTP_PORT` | `80` | Host port for plain HTTP. Not published with the HTTPS overlay. |
| `NETMAPPER_SERVER_NAMES` | empty | Plain HTTP only: space-separated DNS names users type, for example `netmapper netmapper.lan`. The frontend closes the connection for any other Host, except `localhost` and IP addresses. With the HTTPS overlay, `DOMAIN_NAME` is accepted without this. |
| `NETMAPPER_SUBNET_PREFIX` | `10.247.53` | First three octets of the private /24 the containers use. Change it only if `10.247.53.0/24` clashes with one of your networks. |

The backend trusts `X-Forwarded-For` only from the frontend nginx, which has
the fixed address `<prefix>.10`. The HTTPS overlay nginx has `<prefix>.11`;
the frontend nginx takes the client address only from it. A client cannot
forge its address in the audit log or the login rate limit.

---

## 3. Bring the stack up

### Recommended: HTTPS

1. Point DNS for your domain at this host. Open ports 80 and 443.
2. Add to `.env`:

   ```bash
   DOMAIN_NAME=netmapper.example.com
   LETSENCRYPT_EMAIL=you@example.com
   NETMAPPER_COOKIE_SECURE=true
   NETMAPPER_BASE_URL=https://netmapper.example.com
   COMPOSE_FILE=docker-compose.yml:docker-compose.https.yml
   ```

3. Run `docker compose up -d`. nginx starts on port 80 only.
4. Run `docker compose run --rm certbot` to get the certificate.
5. Run `docker compose restart nginx`. nginx now serves HTTPS on 443.

Details and renewal: [docs/operations/https.md](../operations/https.md).

### Plain HTTP (trusted network only)

Set `NETMAPPER_COOKIE_SECURE=false` in `.env`, then run:

```bash
docker compose up -d
```

The app is then on `http://<host>:<NETMAPPER_HTTP_PORT>/`, on every
interface unless you set `NETMAPPER_BIND`.

### What happens at the first start

1. The db container creates the database and runs
   `/docker-entrypoint-initdb.d/10-netmapper-roles.sh`: it creates the owner
   and runtime roles and their grants. That script and its three `.psql`
   files are built into the `nx1x/netmapper-postgres` image. Their source
   is `deploy/postgres-init/` in the repository. The db healthcheck uses
   TCP, so it stays unhealthy until this is done.
2. The backend entrypoint (`backend/docker-entrypoint.sh`) runs
   `alembic upgrade heads` with `DATABASE_MIGRATION_URL` (the owner role).
   This creates the schema. Later starts apply only new migrations.
3. The entrypoint removes `DATABASE_MIGRATION_URL` from its environment and
   starts uvicorn, which connects with `DATABASE_URL` (the runtime role).

The release compose file sets `NETMAPPER_ENV=production` for the backend.
This turns on the startup secret gate: the backend refuses to start without
valid `NETMAPPER_JWT_SECRET` and `NETMAPPER_ENCRYPTION_KEY` values.

The runtime connections have server-side limits: 60 s per statement, 30 s
waiting for a lock and 10 minutes idle inside a transaction. Change them with
`DB_STATEMENT_TIMEOUT_MS`, `DB_LOCK_TIMEOUT_MS` and
`DB_IDLE_IN_TX_TIMEOUT_MS` in `.env` (milliseconds, 0 turns one off). The
migrations have no limits.

The Compose healthcheck calls `GET /ready` (a DB-touching readiness probe).
The backend is only marked healthy and receives traffic once the database
round-trips successfully.

---

## 4. Verify

```bash
curl -fsS http://localhost/ready                       # plain HTTP
curl -fsS https://netmapper.example.com/ready          # HTTPS
# expected: {"status":"ok","database":"ok"}
```

If the backend container is in a crash loop, check its log:

```bash
docker compose logs --tail=50 backend
```

The most common causes:

- a missing or invalid `NETMAPPER_ENCRYPTION_KEY` (rejected at the first
  `Fernet(...)` call);
- `password authentication failed for user "netmapper_app"`: the roles in
  the volume do not match `.env`. Run the role script shown in step 2;
- `permission denied for schema public` during `alembic upgrade heads`: the
  migrations ran with the runtime role. Check that `POSTGRES_OWNER_PASSWORD`
  is set and that `docker compose config` shows `DATABASE_MIGRATION_URL`.

---

## 5. Create the first admin user

At the first start the backend prints a one-time setup code. Read it:

```bash
docker compose logs backend | grep "SETUP CODE"
```

Open the app and enter the code on the first-setup page. There you choose
the admin user name and password.

Alternative, from the command line:

```bash
docker compose exec backend python -m netmapper.create_admin
```

`create_admin.py` prompts for username and password interactively via
`getpass` so neither appears in shell history or the process list. The
password is bcrypt-hashed before it is written; the plaintext is never
persisted. For automation (CI, IaC), you can pass `--username` and
`--password` on the command line, but avoid this on shared machines where
`ps` output is visible to other users.

---

## 6. Open the UI

- HTTPS: `https://<DOMAIN_NAME>/`
- Plain HTTP: `http://<host>:<NETMAPPER_HTTP_PORT>/`

The frontend container listens on 8080 inside the stack. With plain HTTP,
`NETMAPPER_HTTP_PORT` (default 80) is the only published port. With the
HTTPS overlay, only nginx publishes 80 and 443. The backend port 8000 and the
database port 5432 are never published.

---

## Where data lives

| What | Container | Volume / path |
|------|-----------|---------------|
| Postgres data | `db` | named volume `pg18_data` at `/var/lib/postgresql`; the data directory is `/var/lib/postgresql/18/docker` |
| IEEE vendor (OUI) tables: downloaded and uploaded | `backend` | named volume `oui_cache` at `/var/lib/netmapper` |
| Application logs | `backend` | stdout (captured by Docker log driver) |
| Frontend static files | `frontend` | built at image-build time; no persistent volume |

The named volume `pg18_data` holds all application state. `oui_cache` saves
a re-download of the vendor tables after a restart, and keeps the tables an
admin uploaded (see
[Vendor lookup](../configuration.md#vendor-lookup-ieee-oui-tables)). Without
it, NETMapper falls back to the snapshot in the image.

The volume has this layout from 0.2.0 (PostgreSQL 18), the same as the
official `postgres:18` image. Releases 0.1.x ran PostgreSQL 16 in the volume
`pg_data`, mounted at `/var/lib/postgresql/data`. PostgreSQL 18 cannot open
that data. `scripts/upgrade.sh` copies it into `pg18_data` and keeps
`pg_data` unchanged (see
[docs/operations/upgrade.md](../operations/upgrade.md#020-postgresql-18)).
`docker-compose.yml` of 0.2.0 does not list `pg_data`, so
`docker compose down -v` does not remove it. Remove it yourself when you no
longer need the way back.

`scripts/backup.sh` takes a compressed `pg_dump` inside the `db` container,
as the owner role, and writes it to `./backups`. `scripts/restore.sh` empties
the database as the owner role, restores the dump without its owner and
privilege entries, and runs `netmapper-grants.psql` again, so the runtime
role gets its rights back. The upgrade and rollback scripts use the same
helpers; see [docs/operations/upgrade.md](../operations/upgrade.md), which
also shows how to download the scripts if you did not clone the repository.
For a one-off plain SQL dump:

```bash
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_OWNER_USER" "$POSTGRES_DB"' \
  > "backup-$(date +%F).sql"
```

The dump does NOT contain the encryption key. Store the dump and the key
separately. See [docs/admin/restore-from-backup.md](../admin/restore-from-backup.md)
for the restore procedure.

---

## Day-2 reference

Full day-2 documentation (logs, upgrade, scheduled scans, audit log, health
and readiness) is in [docs/deployment.md](../deployment.md).

---

## Troubleshooting

Common issues during first install are covered in
[docs/troubleshooting/top-20.md](../troubleshooting/top-20.md). The most
relevant entries:

- "Frontend shows blank page after upgrade" - check that `.env` names the
  new frontend digest and that `docker compose up -d` recreated the container.
- "Migration fails on upgrade" - check `docker compose logs backend` for the
  alembic traceback. A FK violation usually means the migration is being run
  against an already-migrated schema.
- "The browser shows a closed connection" - the Host is not accepted. Add
  the name to `NETMAPPER_SERVER_NAMES` (plain HTTP) or use `DOMAIN_NAME`
  (HTTPS). After changing it, run `docker compose up -d --force-recreate
  frontend` (add `nginx` with the HTTPS overlay): Compose does not always
  recreate a container when only an inline config changed.
- "Can't log in (401)" - check that you created the admin (setup code or
  `create_admin`) and that the password was accepted.
