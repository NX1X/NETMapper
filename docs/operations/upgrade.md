# Operations - upgrade runbook

This runbook covers upgrading NETMapper to a new version. The general
principle is: take a backup, pull the new release, let Alembic run the
migrations, verify. Rollback reverts to the backup if something goes wrong.

---

## Update from the UI

Admins see new releases in the app: **Settings > Updates** (`#/updates`).
When an update exists, the **Update available** chip in the top bar also
opens this page for admins.

The page shows:

- the running version and the latest release, with its date and a link to
  the release on GitHub;
- the status: up to date, update available, check off, or check failed
  with the reason;
- the release notes of the latest release;
- a warning when the release notes have Breaking upgrade notes;
- the versions that you skip, if any. Read the release notes of each one
  before you upgrade;
- the upgrade steps, with the four `release.env` values of the latest
  release (version and three digests) to copy.

**Check now** runs the check again. One manual check per minute is
allowed, and each one is written to the audit log.

The app does not run the upgrade. It has no access to Docker or to a shell
on the host. Run the steps on the server yourself, as described in
[Run the upgrade](#run-the-upgrade). A one-click update is planned for a
later version.

The app reads the release details from GitHub (`api.github.com` and the
release asset of `github.com`), over HTTPS only. It keeps only valid
values: a version such as `0.4.0` and digests of the form `sha256:` and 64
hex digits. When the update check is off for an install, the page shows
**Update check off** and the app makes no request.

---

## Upgrade from 0.1.x to 0.2.0

0.2.0 moves the database from PostgreSQL 16 to PostgreSQL 18.7. The
database must be copied once, and only `scripts/upgrade.sh` of 0.2.0 does
that copy. Do not run `docker compose up` with the new
`docker-compose.yml` before `upgrade.sh`: it starts an empty database.

1. Upgrade to 0.1.3 first if you run 0.1.2 or earlier (see
   [0.1.3: the db image changes](#013-the-db-image-changes)).
2. Get the scripts of 0.2.0 (see [Get the scripts](#get-the-scripts), with
   `TAG=v0.2.0`).
3. Put the `docker-compose.yml` of 0.2.0 in place (re-run `install.sh`, or
   download it and check it against `SHA256SUMS`).
4. Run `upgrade.sh` with the four values from the 0.2.0 release notes. The
   stack must still run on 0.1.x, because the script takes its backup in
   the running `db` container:

   ```bash
   scripts/upgrade.sh <version> <backend-digest> <frontend-digest> <postgres-digest>
   ```

5. Log in and check your switches and history.

The old volume `pg_data` is kept as the way back to 0.1.x. Details, disk
space and rollback: [0.2.0: PostgreSQL 18](#020-postgresql-18).

Other breaking changes in 0.2.0 need no step during the upgrade, but can
change what your scripts and switches see:

- The first scan of each switch trusts the SSH host key it sees. The policy
  `auto-add` is removed. See [0.2.0: SSH host keys](#020-ssh-host-keys).
- API tokens with only the `read` scope get 403 from the `/tools/*` probes.
- The API rate limit (`NETMAPPER_API_RATELIMIT`, default `120/minute`) now
  applies per API token. Above it, a script gets 429 with `Retry-After`.

The 0.2.0 section of [CHANGELOG.md](../../CHANGELOG.md) lists every change.

---

## Version compatibility

For 0.1.x to 0.2.0, read [0.2.0: PostgreSQL 18](#020-postgresql-18)
first: that upgrade needs `scripts/upgrade.sh` of 0.2.0. For every release,
read the CHANGELOG entries between your current version and the target
version. Any breaking change, migration change, or required
`alembic downgrade` step is documented there.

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

1. Go to the directory with `docker-compose.yml`. Set the release you are
   upgrading to:

   ```bash
   TAG=v0.3.0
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

1. Copy the four values from the GitHub release notes: the version, the
   backend digest, the frontend digest and the postgres digest
   (`NETMAPPER_POSTGRES_DIGEST`, the `nx1x/netmapper-postgres` image).
2. In the directory with `docker-compose.yml` and `.env`, run:

   ```bash
   scripts/upgrade.sh <version> <backend-digest> <frontend-digest> <postgres-digest>
   ```

Releases before 0.1.3 have no postgres digest. For an upgrade to such a
release, give only the first three values.

You can also put the values into `.env` first and run
`scripts/upgrade.sh` without arguments. The stack must then still run the
old release, because the script reads the previous values from the running
containers.

When `docker-compose.yml` runs `nx1x/netmapper-postgres` (0.1.3 and later),
`upgrade.sh` stops before the backup if the postgres digest is missing.

`upgrade.sh` also stops before the backup when the `users` table of the
database is empty or missing. A backup of an empty database is no way back,
and in an existing install an empty database usually means that the `db`
started without its data. For a really new, empty database, add
`--allow-empty` before the other arguments.

With the HTTPS overlay, set
`COMPOSE_FILE=docker-compose.yml:docker-compose.https.yml` in `.env` (or in
the shell) first.

The script:

1. Takes a backup with `scripts/backup.sh` and prints its path, for example
   `backups/netmapper-<time>.dump.gz`. Next to it, it saves
   `netmapper-<time>.env` (mode 600). That file holds only the PREVIOUS
   `NETMAPPER_VERSION`, `NETMAPPER_BACKEND_DIGEST`,
   `NETMAPPER_FRONTEND_DIGEST` and `NETMAPPER_POSTGRES_DIGEST` (which can be
   empty). It holds no secrets.
2. Writes the new version and digests into `.env`.
3. Pulls the new images (`docker compose pull db backend frontend`).
4. Only when the PostgreSQL major version changes (0.1.x to 0.2.0 or
   later): copies the database from the PostgreSQL 16 volume into the new
   PostgreSQL 18 volume. See [0.2.0: PostgreSQL 18](#020-postgresql-18).
5. Runs `docker compose up -d --wait db`. This recreates the `db` container
   only if its settings or its image changed, for example after you put a
   newer `docker-compose.yml` in place, and waits until it is healthy. Then
   it runs `alembic upgrade heads` in a one-off container of the new backend
   image. Alembic connects as the owner role (`DATABASE_MIGRATION_URL`).
6. Recreates the backend and frontend containers. With the HTTPS overlay it
   also restarts nginx.
7. Waits for `GET /ready` in the backend and through the frontend, for up
   to 180 seconds (`NETMAPPER_READY_TIMEOUT`).

If any step fails, it prints the step number and the rollback command.

### 0.4.0: strict SSH profile for every switch

**Changed in 0.4.0:** each switch has an SSH profile. Every existing
switch gets the profile `default`, which follows the new setting **Default
SSH profile for switches**. That setting is `strict` unless an admin
changes it, so every existing switch connects with `strict`. Up to 0.3.x,
NETMapper offered the full default algorithm list of its SSH library to
every switch.

Existing strict switches now follow the global default. When an admin
later sets the default to `compat` or `legacy`, these switches change with
it. A switch that needs its own profile keeps it when you set that profile
on the switch.

`strict` no longer offers the CBC ciphers (`aes128-cbc`, `aes192-cbc`,
`aes256-cbc`, `3des-cbc`) or the MACs `hmac-md5`, `hmac-md5-96`,
`hmac-sha1` and `hmac-sha1-96`. A switch that offers only these fails its
next scan. The switch error then says to try the `compat` profile.

If a switch fails after the upgrade:

1. Open **Switches** and edit the switch.
2. Set **SSH profile** to `compat`.
3. Run a scan.

To change many switches, select them in **Switches** and click **Set SSH
profile**. If most of your switches need `compat`, an admin can set the
default to `compat` in **Settings > Advanced** instead.

`compat` offers the same algorithms as 0.3.x. Each change to `compat` is
written to the audit log. Switches that 0.3.x could not reach (only SHA-1
key exchange, `ssh-rsa` or DSA host keys) can use the new `legacy`
profile.

Migration `0062_switch_ssh_profile` adds the column
`switches.ssh_profile`, and migration `0064_ssh_profile_default` changes
`strict` to `default` and makes `default` the column default.
`scripts/upgrade.sh` runs both. A downgrade of 0064 sets `default` back to
`strict` and `legacy` to `compat` (the older code has no `legacy`). No
credential rotation is needed. See
[docs/admin/switch-ssh-settings.md](../admin/switch-ssh-settings.md).

### 0.3.0: a value saved in the UI wins over .env

**Breaking in 0.3.0:** a value saved in the UI or through the API now
wins over the same setting in `.env`. The `.env` value is the start value.
Up to 0.2.x, `.env` won and the UI showed the field read-only.

The new order, highest first:

1. A value saved in **Settings > Advanced**, **Settings > Telemetry** or
   **Settings > Logs** (audit retention).
2. The variable in `.env`.
3. The built-in default.

Who is affected: deployments that set a knob in `.env` and expect it to
override the UI. A value saved in the UI before the variable was added to
`.env` now wins again. Audit retention is the exception: only a value
saved from 0.3.0 on wins over `NETMAPPER_AUDIT_RETENTION_DAYS`.

Before or after the upgrade:

1. Open **Settings > Advanced** and **Settings > Telemetry**.
2. Look for fields that say "Overrides .env value".
3. Click **Use .env value** on each one that `.env` must control.

To keep the old order, set `NETMAPPER_SETTINGS_ENV_LOCK=true` in `.env`
and restart the backend. With the lock on, `.env` wins and the UI shows
those fields read-only, as in 0.2.x.

The JWT secret, the encryption key and the database URL stay in `.env`
only. No credential rotation is needed.

Other points to know for 0.3.0:

- Scheduled scans are on by default. Installs from the release compose
  file or the Helm chart see no change.
- The end of a manual scan now writes the audit action `scan.complete`.
  A filter or script that reads scan results from `scan.trigger` must read
  `scan.complete`.
- A frontend image that you build yourself needs
  `--build-context docs=docs`.
- Terraform modules now create PostgreSQL 18. Back up first: OCI replaces
  an existing PostgreSQL 16 DB system, and its data is lost.
- Alert rules that you created before now fire after each scan. Check
  their channels and throttle first. A script that creates a rule with a
  type outside `GET /alert-rule-types` now gets HTTP 422.
- Migration `0060_scan_history_switch_ids` adds the column
  `scan_history.switch_ids`. `scripts/upgrade.sh` runs it for you.

The 0.3.0 section of [CHANGELOG.md](../../CHANGELOG.md) lists every change.

### 0.2.0: PostgreSQL 18

**Breaking in 0.2.0:** the database is PostgreSQL 18. 0.1.x ran
PostgreSQL 16. PostgreSQL 18 cannot open the data files of PostgreSQL 16,
so an existing install needs a one-time copy of its database. Use
`scripts/upgrade.sh` of 0.2.0 for it. Do not run `docker compose up` with
the new `docker-compose.yml` first: it starts a new, empty database next to
your data.

What changes:

| | 0.1.x | 0.2.0 |
|---|---|---|
| `db` image | `nx1x/netmapper-postgres`, PostgreSQL 16 | `nx1x/netmapper-postgres`, PostgreSQL 18.7 |
| Data volume | `pg_data` at `/var/lib/postgresql/data` | `pg18_data` at `/var/lib/postgresql` |
| Data directory (`PGDATA`) | `/var/lib/postgresql/data` | `/var/lib/postgresql/18/docker` |

The new layout is the one of the official `postgres:18` image. Docker
Compose puts the project name in front of the volume names, for example
`netmapper_pg_data` and `netmapper_pg18_data`.

Before you start:

- Use the scripts of 0.2.0 (see [Get the scripts](#get-the-scripts), with
  `TAG=v0.2.0`). An older `upgrade.sh` does not copy the database.
- The stack must run on 0.1.x, because step 1 takes the backup in the
  running `db` container.
- Disk space: about the size of the old database volume, plus 256 MB, for
  the new volume. In the backup directory (`backups/`, or
  `NETMAPPER_BACKUP_DIR`), up to the size of the old volume again for a
  temporary dump. `upgrade.sh` stops before any change if the free space is
  clearly too small. These are estimates. If both are on one disk, you need
  both amounts.
- From 0.1.2 or earlier: upgrade to 0.1.3 first (see
  [0.1.3: the db image changes](#013-the-db-image-changes)).

Steps:

1. Go to the directory with `docker-compose.yml` and `.env`.
2. Put the `docker-compose.yml` of 0.2.0 in place. Either re-run
   `install.sh` in this directory, or download the file from the release
   and check it against `SHA256SUMS`. `install.sh` keeps `.env` and the
   data. It stops before it starts anything, and prints the `upgrade.sh`
   command for the next step.
3. Run `upgrade.sh` with the four values from the release notes:

   ```bash
   scripts/upgrade.sh <version> <backend-digest> <frontend-digest> <postgres-digest>
   ```

4. Check the app. Log in and look at your switches and history.

If the `docker-compose.yml` of 0.1.x is still in place, `upgrade.sh` stops
before any change and asks for the new file.

What step 4 of `upgrade.sh` does:

1. Stops `backend`, `frontend` and `db`, so the data does not change during
   the copy.
2. Creates the new volume `pg18_data` with the `db` container of the new
   `docker-compose.yml` (not started).
3. Starts two temporary containers with no network: PostgreSQL 16 on the
   old volume (the `nx1x/netmapper-postgres` image of 0.1.3, pinned by
   digest; `NETMAPPER_PG16_IMAGE` overrides it), and a new, empty
   PostgreSQL 18 cluster in the new volume.
4. Dumps the old server with `pg_dumpall` of PostgreSQL 18 (roles with their
   password hashes, and every database), and restores the dump with `psql`.
   The restore stops at the first error.
5. Compares the row count of every table in both databases. Any difference
   stops the upgrade.
6. Collects planner statistics (`vacuumdb --analyze-only`), stops both
   servers and removes the temporary containers and the temporary dump.
7. Writes the done marker in the new volume, with the fingerprint of the
   old volume after the clean stop.

The passwords in `.env` stay the same: the roles keep their password hashes.

Why a dump and restore and not `pg_upgrade`: `pg_upgrade` needs the
programs of PostgreSQL 16 and 18 in one container, and no image has both.
It also rewrites or hard-links the old data directory. A NETMapper database
is small, so a dump and restore takes seconds to minutes. It writes a clean
PostgreSQL 18 cluster and leaves the old volume as it is.

The old volume `pg_data` is not removed, and its data is not changed.
PostgreSQL 16 only starts and stops on it to read it. `docker-compose.yml` of
0.2.0 does not list it, so `docker compose down -v` does not remove it
either. It is your way back to 0.1.x. When 0.2.0 works for you, remove it:

```bash
docker volume ls | grep pg_data       # find the name, for example netmapper_pg_data
docker volume rm netmapper_pg_data
```

Run `upgrade.sh` again and it does not copy again. It keeps two markers in
the root of the new volume (not in the data directory):
`.netmapper-pg-upgrade-running` while the copy runs, and
`.netmapper-pg-upgrade-done` after the check.

- A copy that stopped half way (for example the host restarted) has only
  the first marker. The next run removes that volume and copies again.
- If `pg18_data` exists with no marker and `pg_data` holds PostgreSQL 16
  data, `upgrade.sh` stops and changes nothing. This happens when
  `docker compose up` ran with the new `docker-compose.yml` before
  `upgrade.sh`. The message says how to remove the empty new volume.
- After a rollback to 0.1.x the copy in `pg18_data` is out of date, and
  `upgrade.sh` stops. Remove `pg18_data` (`docker volume rm`), then upgrade
  again. Remove `pg18_data` BEFORE you put the new `docker-compose.yml` in
  place or re-run `install.sh`. Do not run `docker compose down` or
  `docker compose up` between these steps: with the new file and the old
  pins, the old `db` image starts a new, empty database. Guards stop each
  of these mistakes before any change:
  - `install.sh` starts nothing while `pg_data` exists and `.env` holds the
    pins of another release. It prints the `docker volume rm` and the
    `upgrade.sh` commands.
  - The done marker holds a fingerprint of `pg_data` at copy time (from
    `pg_controldata`: system identifier, latest checkpoint, cluster state).
    Every start of PostgreSQL 16 on `pg_data` changes it. When it differs,
    `upgrade.sh` and `install.sh` do not use the copy. They print the steps:
    start the old release again, check your data, remove `pg18_data`, then
    upgrade again.
  - `upgrade.sh` stops when the running `db` is PostgreSQL 16 but does not
    use `pg_data`. That `db` runs an empty database.
  - `upgrade.sh` does not back up a database with no users, and
    `rollback.sh` does not restore a backup with no users (see
    `--allow-empty` above and in [Rollback](#rollback)).

  Removing `pg18_data` also deletes the data written on 0.2.0 before the
  rollback.

**Roll back to 0.1.x after the upgrade:**

1. Put the `docker-compose.yml` of your 0.1.x release back (from its
   release, checked against its `SHA256SUMS`). `rollback.sh` refuses to
   start while the `docker-compose.yml` of 0.2.0 is in place.
2. Run the command that `upgrade.sh` printed:

   ```bash
   scripts/rollback.sh backups/netmapper-<time>.dump.gz
   ```

The `db` container then runs PostgreSQL 16 on the old volume `pg_data`
again, and `rollback.sh` restores the pre-upgrade backup into it. Data
written on 0.2.0 is lost. The `pg18_data` volume stays; remove it before
you upgrade again.

Without `rollback.sh`, the old volume alone is enough. Put the
`docker-compose.yml` of 0.1.x back, put the 0.1.x values for
`NETMAPPER_VERSION` and the three digests into `.env` (they are in
`backups/netmapper-<time>.env`), and run `docker compose up -d`. The
database is then as it was when step 4 stopped the stack.

Tested on 2026-12-20 with a stack of 0.1.3 (PostgreSQL 16, the published
images) and a 0.2.0 database and backend image built locally from this
change: the copy and its check, a second run (no copy), the refusal with
the old `docker-compose.yml`, the rollback to 0.1.3, the refusal after the
rollback, and a new copy after a simulated interrupted one. The HTTPS
overlay and the disk-space refusal were not part of the test.

Tested again on 2026-12-24 with the 0.2.0 code (images built locally) and
the published 0.1.3 images: install, upgrade with the copy, a second run
(no copy), the rollback to 0.1.3, the refusal after the rollback, and a new
copy after removing `pg18_data`. The same test found that a stale copy
could be used after a rollback, and that the printed rollback could then
restore an empty backup. The guards above fix that. With the fixed scripts
the test checked that each guard refuses and changes nothing:

- `install.sh` with the 0.1.3 pins in `.env` after a rollback;
- `install.sh` with the 0.2.0 pins, after PostgreSQL 16 ran on `pg_data`
  again;
- `upgrade.sh` while the 0.1.3 `db` ran an empty database (after
  `docker compose down` and `up -d` with the new file and the old pins);
- `upgrade.sh` with the `db` stopped, after PostgreSQL 16 ran on `pg_data`
  again;
- `upgrade.sh` on a database with no users;
- `rollback.sh` with a backup that has no users.

After the refusals, the printed steps led to a new copy with the data
written after the rollback. The HTTPS overlay was not part of the test.

### 0.2.0: SSH host keys

**Changed in 0.2.0:** switch scans, switch auto-detect and the SSH DHCP
sources check the SSH host key of each device before they log in.

- 0.1.x stored no host keys. With the default policy `accept-new`, the
  first scan of each switch after the upgrade trusts the key it sees. The
  first poll of each SSH DHCP source does the same.
- The policy `auto-add` (accept any key) is removed. If `.env` still sets
  `NETMAPPER_SSH_HOST_KEY_POLICY=auto-add`, NETMapper logs a warning at
  startup and uses `accept-new`. Set `accept-new` or `strict`, or remove
  the variable.
- With `strict`, every SSH connection is refused until an admin trusts the
  key of that endpoint. Plan this before the first scan.
- `NETMAPPER_SSH_KNOWN_HOSTS_FILE` is deprecated. While it is set, its keys
  are imported at each startup.

No credential rotation is needed. See
[docs/admin/ssh-host-keys.md](../admin/ssh-host-keys.md) for the policies,
the first-scan limit of trust on first use, and how to trust a changed key.

### 0.1.3: the db image changes

**Changed in 0.1.3:** the `db` container runs a different image. The data
volume (`pg_data`) stays as it is.

- Before 0.1.3, the `db` service ran the official `postgres:16.16` image.
- From 0.1.3, it runs `nx1x/netmapper-postgres`, the hardened NETMapper
  database image, pinned by `NETMAPPER_VERSION` and
  `NETMAPPER_POSTGRES_DIGEST`. It is PostgreSQL 16 with the same data
  directory, so the existing database starts unchanged. No dump and
  restore is needed.
- The container runs as the `postgres` user (uid 999) with no Linux
  capabilities and a read-only root file system. `pg_hba.conf`,
  `pg_ident.conf`, the role scripts and connection logging are built into
  the image: passwords (`scram-sha-256`) over TCP, `peer` on the socket
  inside the container, no `trust`. See "How the database container is
  locked down" in [docs/install/docker-compose.md](../install/docker-compose.md).
- `docker-compose.yml` of 0.1.3 refuses to start without
  `NETMAPPER_POSTGRES_DIGEST` in `.env`.

`upgrade.sh` does not download a new `docker-compose.yml`. To upgrade from
0.1.2 or earlier:

1. Get the scripts of 0.1.3 (see [Get the scripts](#get-the-scripts), with
   `TAG=v0.1.3`). An `upgrade.sh` from 0.1.2 or earlier accepts only three
   values and does not write `NETMAPPER_POSTGRES_DIGEST` into `.env`.
2. Run `scripts/upgrade.sh` for 0.1.3 with all four values, as above. The
   `db` container keeps the official image for now.
3. Put the `docker-compose.yml` of 0.1.3 in place: re-run `install.sh` in
   the same directory (it keeps `.env` and the data), or download the file
   from the release and check it against `SHA256SUMS`.
4. Run `docker compose up -d`. Docker Compose recreates the `db` container
   with the new image, on the same volume.

If the `docker-compose.yml` of 0.1.3 is already in place before step 2,
step 2 still works: `upgrade.sh` gives the new postgres digest to its own
`docker compose` calls until it has written it into `.env`. Its step 4 then
switches the `db` container to the new image.

The data volume needs no change: the official image already wrote it as
uid 999. Tested on a volume made by the `postgres:16.16` image of 0.1.2,
with a locally built `nx1x/netmapper-postgres` (both orders above): the
rows were all there, the app logged in as its role, and the backend
started and wrote new rows.

To roll back to 0.1.2 after the switch, put the `docker-compose.yml` of
0.1.2 back first (from its release, checked against its `SHA256SUMS`).
Then run `scripts/rollback.sh` as below. `rollback.sh` refuses to start
while the `docker-compose.yml` of 0.1.3 is in place, because the saved
0.1.2 pins have no postgres digest. The `db` container then goes back to
the official image, on the same volume.

---

## Manual procedure (Docker Compose)

Not for the upgrade from 0.1.x to 0.2.0 or later: that one changes the
PostgreSQL major version, and only `scripts/upgrade.sh` copies the database
across (see [0.2.0: PostgreSQL 18](#020-postgresql-18)).

```bash
# 1. Pre-flight backup (see above)

# 2. Edit .env: new NETMAPPER_VERSION and the three digests
#    (NETMAPPER_POSTGRES_DIGEST from 0.1.3 on)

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

You do not edit `.env` by hand. Before it changes anything, the script
reads the row count of every table in the dump and prints it. It stops when
the `users` table of the dump is empty or missing: that dump would replace
your data with an empty database. Look for an older backup. To restore such
a dump anyway, add `--allow-empty`. Then the script works in this order:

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
