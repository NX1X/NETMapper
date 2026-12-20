# Install - bare-metal

> Supported: Ubuntu 22.04 LTS or later, Debian 12 or later, Rocky Linux or
> RHEL 9 or later (AlmaLinux 9+ included). Most operators should prefer the
> Docker Compose path at [docs/install/docker-compose.md](docker-compose.md).
> This one exists for hosts that cannot run containers.

The bare-metal install path is for operators who cannot run Docker on the
target host, or who want systemd to manage the process instead of a
container runtime.

---

## Prerequisites

- One of the supported distributions above. Other Linux distributions may
  work but are untested. macOS is not a supported production target.
- Root access (the script must run as root or under `sudo`).
- PostgreSQL 18 server, local or reachable over the network. The release
  images and CI use 18; PostgreSQL 16 still works with 0.2.0. The script
  installs only the PostgreSQL client, not the server.
- Node 26.x for the frontend build. The script installs the distribution's
  `nodejs` and `npm` packages. Check that `node --version` reports 26.x;
  an older Node may fail the build.
- nginx (or another reverse proxy), installed before you run the script if
  you want it to write a sample config.

---

## 1. Run the install script

```bash
git clone https://github.com/NX1X/NETMapper
cd NETMapper
sudo bash scripts/install-baremetal.sh --source-dir "$PWD"
```

Without `--source-dir`, the script clones the repository from GitHub itself.

The script:

1. Installs system packages: Python 3.13 (from the deadsnakes PPA on Ubuntu
   if needed), the PostgreSQL client, OpenSSH client, git, curl, nodejs and
   npm.
2. Creates the `netmapper` system user and the directories `/opt/netmapper`,
   `/var/lib/netmapper`, `/var/log/netmapper` and `/etc/netmapper`.
3. Copies or clones the source to `/opt/netmapper/src`.
4. Creates a virtualenv at `/opt/netmapper/venv` and installs the
   hash-locked `backend/requirements.txt` (`--require-hashes`,
   `--only-binary :all:`).
5. Builds the frontend (`npm ci --ignore-scripts`, `npm run build`) and
   copies it to `/var/lib/netmapper/static`.
6. Copies the operator scripts to `/opt/netmapper/scripts`.
7. Copies `.env.example` to `/etc/netmapper/.env` if that file does not
   exist yet (mode 640, group `netmapper`).
8. Writes the systemd unit `/etc/systemd/system/netmapper.service`.
9. If nginx is installed, writes `/etc/nginx/sites-available/netmapper`,
   links it into `sites-enabled` and reloads nginx.

It does NOT start or enable the service. That happens after you fill in the
secrets. The script is idempotent: a re-run skips steps that are complete.

---

## 2. Configure /etc/netmapper/.env

```bash
sudo editor /etc/netmapper/.env
```

The file starts as a copy of `.env.example`, which is written for Docker
Compose. Ignore its `NETMAPPER_VERSION`, digest and `POSTGRES_*` lines. At
minimum, set:

```bash
DATABASE_URL=postgresql+psycopg://netmapper_app:<app password>@127.0.0.1:5432/netmapper
DATABASE_MIGRATION_URL=postgresql+psycopg://netmapper_owner:<owner password>@127.0.0.1:5432/netmapper
NETMAPPER_JWT_SECRET=<token_urlsafe(48) output>
NETMAPPER_ENCRYPTION_KEY=<urlsafe-base64 32-byte key>
NETMAPPER_BASE_URL=https://netmapper.example.com
```

With PostgreSQL on the same host, the install script already wrote
`DATABASE_URL` and `DATABASE_MIGRATION_URL` (see step 3). Otherwise add them.
`NETMAPPER_BASE_URL` is the public URL for password-reset links; while it is
empty, password-reset email is disabled. Generate the two secrets:

```bash
python3.13 -c "import secrets; print(secrets.token_urlsafe(48))"
python3.13 -c "import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
```

The systemd unit already sets `NETMAPPER_ENV=production`, so the backend
refuses to start without real secrets. A value in `.env` overrides it.

If users reach the app over plain `http://`, also set
`NETMAPPER_COOKIE_SECURE=false`. Browsers refuse Secure cookies over plain
HTTP.

Store the encryption key in a password manager or secret store, apart from
the database host. Loss of this key makes every stored switch password,
notification secret and AI key permanently unrecoverable.

---

## 3. Set up the Postgres database

NETMapper uses two database roles:

| Role | Rights | Used for |
|---|---|---|
| `netmapper_owner` | Owns the database, the `public` schema and every table. Not a superuser. | `alembic upgrade heads` (`DATABASE_MIGRATION_URL`), backup and restore. |
| `netmapper_app` | `SELECT`, `INSERT`, `UPDATE` and `DELETE` on tables, `USAGE` and `SELECT` on sequences. Default privileges cover tables from later migrations. No `CREATE`, `DROP`, `TRUNCATE` or temporary tables. | The running service (`DATABASE_URL`). |

**PostgreSQL on the same host:** the install script creates the database,
both roles with generated passwords and the grants, and writes both URLs into
`/etc/netmapper/.env`. It skips this when `DATABASE_URL` is already set.

**Another PostgreSQL server:** run the two files from
`/opt/netmapper/src/deploy/postgres-init/`. First as a superuser:

```bash
createdb netmapper
psql -d netmapper -v db=netmapper \
  -v owner=netmapper_owner -v owner_password='<owner password>' \
  -v app=netmapper_app     -v app_password='<app password>' \
  -f /opt/netmapper/src/deploy/postgres-init/netmapper-roles.psql
```

Then as the owner role:

```bash
psql -d netmapper -U netmapper_owner -v owner=netmapper_owner -v app=netmapper_app \
  -f /opt/netmapper/src/deploy/postgres-init/netmapper-grants.psql
```

Use URL-safe passwords (letters, digits, `-` and `_`), because they sit in
connection URLs. Both files are idempotent.

Without `DATABASE_MIGRATION_URL`, the migrations use `DATABASE_URL`. That
works only if that role may change the schema (a single-role setup). It is
not recommended: the running service then has rights it does not need.

---

## 4. Enable and start the service

```bash
sudo systemctl enable --now netmapper
sudo systemctl status netmapper
```

The unit runs `alembic upgrade heads` before every start
(`ExecStartPre`), so you do not run migrations by hand. Alembic uses
`DATABASE_MIGRATION_URL` (the owner role). Then the unit starts
`uvicorn netmapper.main:app --host 127.0.0.1 --port 8000 --proxy-headers
--forwarded-allow-ips=127.0.0.1` with one worker, without
`DATABASE_MIGRATION_URL` in its environment. uvicorn trusts
`X-Forwarded-For` only from the local nginx. More workers would run every
scheduled scan and daily job more than once.

Check the logs:

```bash
sudo journalctl -u netmapper -n 50 -f
```

The unit binds the backend to the loopback interface only, so clients reach
it only through nginx. An install made with an older version of the script
bound it to all interfaces: re-run the script, or block port 8000 in your
host firewall.

---

## 5. Create the first admin user

At the first start the backend prints a one-time setup code. Read it:

```bash
sudo journalctl -u netmapper | grep "SETUP CODE"
```

Open the app and enter the code on the first-setup page.

Alternative, from the command line:

```bash
cd /opt/netmapper/src/backend
sudo sh -c 'set -a; . /etc/netmapper/.env; set +a;
  exec runuser -u netmapper -- /opt/netmapper/venv/bin/python -m netmapper.create_admin'
```

`create_admin` needs the same `DATABASE_URL` and encryption settings as the
service. `/etc/netmapper` is readable only by root, so root loads
`/etc/netmapper/.env` and then runs the command as `netmapper`. It prompts
for the username and the password.

---

## 6. Configure nginx as a reverse proxy

The frontend calls the API on the same origin at top-level paths
(`/auth`, `/devices`, `/organization` and so on), not under `/api`. So nginx
must proxy those paths to the backend, not only `/api/`.

If nginx is installed, the install script writes the config for you. It
generates it from `frontend/nginx.conf`, the file the container image uses,
so the route list, the `/metrics` block and the security headers are the
same. Only these lines differ:

| Line | Container image | Bare-metal |
|---|---|---|
| `listen` | `8080` | `80` |
| `root` | `/usr/share/nginx/html` | `/var/lib/netmapper/static` |
| backend | `http://backend:8000` | `http://127.0.0.1:8000` |

The config closes the connection for a Host it does not know. It knows
`localhost`, IP addresses and `frontend`. To reach the app by a DNS name, add
a drop-in file in `/etc/nginx/netmapper.d/` (the installer creates the
folder), for example `/etc/nginx/netmapper.d/server-names.conf`:

```nginx
server_name netmapper.example.com;
```

If a TLS proxy runs in front of this nginx, add its address in a drop-in as
well (`set_real_ip_from <proxy address>;`), so the backend logs the real
client address.

The file is `/etc/nginx/sites-available/netmapper` on Debian and Ubuntu
(linked into `sites-enabled`, and the stock `default` site is disabled), or
`/etc/nginx/conf.d/netmapper.conf` on Rocky and RHEL. Re-run the install
script to regenerate it after an upgrade.

This config serves plain HTTP on port 80. For TLS, put a TLS-terminating
proxy in front, or add a `listen 443 ssl` server with your certificate to
the generated file. The install script overwrites that file, so apply your
change again after each run. With TLS set `NETMAPPER_COOKIE_SECURE=true` (the default).
On plain HTTP set `NETMAPPER_COOKIE_SECURE=false`, or login fails.

Test and reload after a manual change:

```bash
sudo nginx -t
sudo systemctl reload nginx
```

---

## Upgrade

`scripts/upgrade.sh` and `scripts/rollback.sh` drive Docker Compose, so they
do not apply to a bare-metal install. To upgrade:

1. Take a backup: `DATABASE_URL=... DATABASE_MIGRATION_URL=... /opt/netmapper/scripts/backup.sh`.
   The dump runs as the owner role. To restore, run `restore.sh` with the
   same two variables. It empties the database as the owner role, restores,
   and runs `netmapper-grants.psql` from
   `/opt/netmapper/src/deploy/postgres-init/` (or `NETMAPPER_GRANTS_FILE`).
2. Re-run the install script with the new source. It pulls the newest
   commit (or copies `--source-dir`), reinstalls the locked requirements and
   rebuilds the frontend.
3. Restart the service: `sudo systemctl restart netmapper`. The unit runs
   the migrations before it starts.

See [docs/operations/upgrade.md](../operations/upgrade.md) for the pre-flight
checks.

---

## Troubleshooting

If the service fails to start, the most common causes are:

1. `.env` is missing required variables. Check
   `sudo journalctl -u netmapper -n 20`.
2. The database is not reachable. Verify `DATABASE_URL` and that Postgres
   is listening.
3. The `NETMAPPER_ENCRYPTION_KEY` format is invalid. It must be a
   urlsafe-base64 encoding of 32 bytes (a Fernet key), not an arbitrary
   string. For an arbitrary string, use `NETMAPPER_ENCRYPTION_PASSPHRASE`
   instead.

See [docs/troubleshooting/top-20.md](../troubleshooting/top-20.md) for more.
