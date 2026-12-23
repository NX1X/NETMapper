# NETMapper quickstart

This folder is everything needed to run NETMapper. No source code, no build.

Requirements: a linux/amd64 host with Docker and the Compose plugin
(https://docs.docker.com/engine/install/), 2 GB of free RAM, and SSH or SNMP
reachability to your switches. The images (`nx1x/netmapper-backend` and
`nx1x/netmapper-frontend` on Docker Hub) are amd64 only for now.

`docker-compose.yml` works on its own. It carries the scripts that create
the database roles on the first start, so it needs only `.env` next to it.

## Recommended: HTTPS

NETMapper holds switch credentials. Run it with HTTPS, on your management
network, behind a firewall. A zero-trust access proxy (Cloudflare Access,
Tailscale, a VPN) is better still. Do not expose it to the internet directly.

1. Point DNS for your domain at this host. Open ports 80 and 443.
2. Run `cp .env.example .env`. Fill in the five secrets (see "By hand"
   below).
3. Add to `.env`:

   ```bash
   DOMAIN_NAME=netmapper.example.com
   LETSENCRYPT_EMAIL=you@example.com
   NETMAPPER_COOKIE_SECURE=true
   NETMAPPER_BASE_URL=https://netmapper.example.com
   COMPOSE_FILE=docker-compose.yml:docker-compose.https.yml
   ```

4. Run `docker compose up -d`. nginx starts on port 80 only.
5. Run `docker compose run --rm certbot` to get the certificate.
6. Run `docker compose restart nginx`. nginx now serves HTTPS on 443.
7. Create the first admin (see "First admin" below).

See `docs/operations/https.md` in the repository for renewal and your own
certificate.

## Fastest, plain HTTP: the installer

```bash
bash install.sh
```

It fills in `.env` (generates the secrets and sets
`NETMAPPER_COOKIE_SECURE=false` for plain HTTP) and starts the stack. It
then prints the setup code for the first admin and a warning box: the app
is on plain HTTP on every interface. Switch to HTTPS with the steps above.

## By hand

1. Run `cp .env.example .env`. Set the five secrets: `POSTGRES_PASSWORD`,
   `POSTGRES_OWNER_PASSWORD`, `POSTGRES_APP_PASSWORD`,
   `NETMAPPER_JWT_SECRET` and `NETMAPPER_ENCRYPTION_KEY`. The file shows
   the commands to generate them. The release version and image digests
   are already filled in.
2. For plain `http://` access, set `NETMAPPER_COOKIE_SECURE=false`.
   Browsers refuse Secure cookies over plain HTTP, so login fails otherwise.
3. Optional: set `NETMAPPER_BIND=127.0.0.1` to reach the app from this host
   only. The default `0.0.0.0` listens on every interface.
4. Run `docker compose up -d`.
5. Create the first admin (see below).

Back up `.env`: it holds `NETMAPPER_ENCRYPTION_KEY`. Without that key every
stored switch password, notification secret and AI key is unrecoverable.

## First admin

At the first start the backend prints a one-time setup code. Read it:

```bash
docker compose logs backend | grep "SETUP CODE"
```

Open the app and enter the code on the first-setup page.

Alternative, from the command line (prompts for the password):

```bash
docker compose exec backend python -m netmapper.create_admin
```

## Database roles

The stack uses three Postgres roles. The db container creates them on the
first start:

- `POSTGRES_USER` (default `postgres`): the superuser. It is used only
  inside the db container.
- `POSTGRES_OWNER_USER` (default `netmapper_owner`): owns the tables and
  runs the migrations.
- `POSTGRES_APP_USER` (default `netmapper_app`): the app connects with it.
  It can read and write rows, but cannot create, change or drop tables.

## Backups and upgrades

The `scripts/` folder holds `backup.sh`, `restore.sh`, `upgrade.sh` and
`rollback.sh`. They need only Docker. Run them in this folder.

- Back up the database into `./backups`: `scripts/backup.sh`.
- Upgrade: copy the version and the three digests from the new release
  notes, then run:

  ```bash
  scripts/upgrade.sh <version> <backend-digest> <frontend-digest> <postgres-digest>
  ```

  It takes a backup first. If a step fails, it prints the
  `scripts/rollback.sh` command that puts back the previous release and
  database.
- From 0.1.x to 0.2.0 (PostgreSQL 16 to 18): put the `docker-compose.yml`
  and the `scripts/` of 0.2.0 into this folder first, then run
  `upgrade.sh` as above. It copies the database into the new volume
  `pg18_data` and keeps the old volume `pg_data` unchanged. Do not run
  `docker compose up` before it.

See `docs/operations/upgrade.md` in the repository for the details and the
manual steps.

## Help

Docs: https://github.com/NX1X/NETMapper/tree/main/docs
Issues: https://github.com/NX1X/NETMapper/issues
