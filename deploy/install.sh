#!/usr/bin/env bash
# NETMapper quick installer.
#
#   curl -fsSL https://netmapper.nx1xlab.dev/install.sh | bash
#
# What it does, in order:
#   1. Checks for Docker with the Compose plugin.
#   2. Resolves the release and downloads release.env and SHA256SUMS from it.
#   3. Creates ./netmapper (or $NETMAPPER_DIR), downloads the compose files
#      (docker-compose.yml holds the database role scripts inline) and the
#      backup, restore, upgrade and rollback scripts (into scripts/), and
#      verifies each one against SHA256SUMS. A mismatch aborts.
#   4. Writes .env: the release version, the image digests, fresh secrets
#      (including one password for each of the three database roles).
#   5. Starts the stack and waits until it is healthy.
#   6. Prints the one-time setup code for the first admin user, and a warning
#      that plain HTTP is in use, with the steps for HTTPS.
#
# Re-running in the same directory keeps the existing .env and data.
# Everything it downloads is public; it never sends anything anywhere.
#
# Rather not pipe a script into bash? Verify it first. Every release publishes
# install.sh.sha256 and a cosign signature:
#
#   TAG=v0.1.0   # the release you want
#   BASE=https://github.com/NX1X/NETMapper/releases/download/$TAG
#   curl -fsSLO $BASE/install.sh
#   curl -fsSL  $BASE/install.sh.sha256 | sha256sum -c -
#   cosign verify-blob install.sh \
#     --bundle <(curl -fsSL $BASE/install.sh.cosign.bundle) \
#     --certificate-identity-regexp '^https://github.com/NX1X/NETMapper/' \
#     --certificate-oidc-issuer https://token.actions.githubusercontent.com
#   bash install.sh
set -euo pipefail

REPO="NX1X/NETMapper"
DIR="${NETMAPPER_DIR:-$PWD/netmapper}"
VERSION="${NETMAPPER_VERSION:-}"   # empty = latest release

say()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
fail() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

sha256_of() { # sha256_of FILE : print the hex digest
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    fail "Need sha256sum or shasum to verify the download."
  fi
}

verify() { # verify FILE SUMS_FILE [NAME] : abort unless FILE matches the line for NAME in SUMS_FILE
  # NAME defaults to FILE. It differs for files saved under another path.
  local file="$1" sums="$2" name="${3:-$1}" want have
  want="$(sed -n "s|^\([0-9a-f]\{64\}\)[[:space:]]\{1,\}\*\{0,1\}$name\$|\1|p" "$sums" | head -1)"
  [ -n "$want" ] || fail "SHA256SUMS for $TAG has no entry for $name. Not installing."
  have="$(sha256_of "$file")"
  if [ "$want" != "$have" ]; then
    rm -f "$file"
    fail "$file does not match the checksum published in release $TAG.
  expected $want
  actual   $have
Nothing was started. Please report this at https://github.com/$REPO/issues."
  fi
}

get() { # get URL OUTFILE
  curl -fsSL --proto '=https' --tlsv1.2 "$1" -o "$2" \
    || fail "Could not download $1"
}

set_var() { # set_var KEY VALUE [force] : fill an empty KEY= line, or append
  # With "force", replace a value that is already there.
  # Written without putting VALUE on a command line, so generated secrets never
  # show up in the process list of a shared host.
  local key="$1" val="$2" force="${3:-}" tmp
  if grep -q "^${key}=" .env; then
    if [ "$force" != "force" ] && [ -n "$(sed -n "s/^${key}=//p" .env | head -1)" ]; then
      return 0   # already set by the user or by an earlier run
    fi
    tmp="$(mktemp ./.env.XXXXXXXX)"
    while IFS= read -r line || [ -n "$line" ]; do
      case "$line" in
        "${key}="*) printf '%s=%s\n' "$key" "$val" ;;
        *)          printf '%s\n' "$line" ;;
      esac
    done < .env > "$tmp"
    mv "$tmp" .env
  else
    printf '%s=%s\n' "$key" "$val" >> .env
  fi
  chmod 600 .env
}

secret() { # url-safe random string, no python needed
  head -c "$1" /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'
}

main() {
  # Keep .env, the compose files and the data directory owner-only.
  umask 077

  # --- 1. prerequisites ----------------------------------------------------
  command -v curl >/dev/null || fail "curl is required."
  command -v docker >/dev/null || fail "Docker is required: https://docs.docker.com/engine/install/"
  docker compose version >/dev/null 2>&1 || fail "The Docker Compose plugin is required (docker compose version)."
  docker info >/dev/null 2>&1 || fail "Docker is installed but not running, or your user cannot access it (try: sudo usermod -aG docker \$USER, then log in again)."

  # --- 2. release ----------------------------------------------------------
  say "Looking up the NETMapper release..."
  local api meta
  if [ -z "$VERSION" ]; then
    api="https://api.github.com/repos/$REPO/releases/latest"
  else
    api="https://api.github.com/repos/$REPO/releases/tags/v$VERSION"
  fi
  meta="$(curl -fsSL --proto '=https' --tlsv1.2 -H 'Accept: application/vnd.github+json' "$api")" \
    || fail "Could not read the release from GitHub ($api)."
  TAG="$(printf '%s' "$meta" | sed -n 's/^  *"tag_name": *"\([^"]*\)".*/\1/p' | head -1)"
  [ -n "$TAG" ] || fail "No release found. NETMapper has not published a release yet."
  # TAG goes into download URLs, so accept only a version tag.
  case "$TAG" in
    v[0-9]*.[0-9]*.[0-9]*) ;;
    *) fail "Unexpected release tag '$TAG'. Not installing." ;;
  esac
  VERSION="${TAG#v}"
  say "Installing NETMapper $VERSION into $DIR"

  mkdir -p "$DIR" && cd "$DIR"
  local project
  project="$(basename "$PWD" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-')"
  # A leftover database volume from an earlier attempt still holds the OLD
  # postgres password, so a freshly generated .env would fail to connect.
  # pg18_data is the volume from 0.2.0 (PostgreSQL 18), pg_data the one of
  # 0.1.x (PostgreSQL 16).
  local vol
  for vol in pg18_data pg_data; do
    if [ ! -f .env ] && docker volume inspect "${project}_${vol}" >/dev/null 2>&1; then
      fail "A NETMapper database volume (${project}_${vol}) exists here but .env is gone.
Restore the old .env next to docker-compose.yml, or delete the data and start fresh:
  cd $DIR && docker compose down && docker volume rm ${project}_${vol}"
    fi
  done

  # --- 3. download and verify ----------------------------------------------
  # release.env and SHA256SUMS are release assets, served from github.com. The
  # compose files come from raw.githubusercontent.com at the same tag, so a
  # tampered or corrupted response on one of the two paths is caught here.
  # This is not protection against someone who controls the repository itself.
  # For that, verify the cosign signature on SHA256SUMS: see the install guide.
  local base
  base="https://github.com/$REPO/releases/download/$TAG"
  get "$base/SHA256SUMS" SHA256SUMS
  get "$base/release.env" release.env
  verify release.env SHA256SUMS

  local raw="https://raw.githubusercontent.com/$REPO/$TAG"
  get "$raw/docker-compose.yml"       docker-compose.yml
  get "$raw/docker-compose.https.yml" docker-compose.https.yml
  verify docker-compose.yml       SHA256SUMS
  verify docker-compose.https.yml SHA256SUMS
  # An install from before the database role split: its .env has no owner
  # role password, and its database volume has no roles yet.
  local legacy_db=0
  if [ -f .env ] && [ -z "$(sed -n 's/^POSTGRES_OWNER_PASSWORD=//p' .env | head -1)" ] \
     && docker volume inspect "${project}_pg_data" >/dev/null 2>&1; then
    legacy_db=1
  fi
  local fresh_env=0
  if [ ! -f .env ]; then
    get "$raw/.env.example" .env
    verify .env SHA256SUMS
    fresh_env=1
  fi
  chmod 600 .env

  # No database role scripts to download: they are built into the db image
  # (nx1x/netmapper-postgres). An older install may still have a
  # deploy/postgres-init/ folder here. Nothing reads it now; it is left in
  # place.

  # Backup, restore, upgrade and rollback scripts. SHA256SUMS lists them by
  # base name. A re-run replaces them with the copies of this release.
  mkdir -p scripts
  local f
  for f in netmapper-lib.sh backup.sh restore.sh upgrade.sh rollback.sh; do
    get "$raw/scripts/$f" "scripts/$f"
    verify "scripts/$f" SHA256SUMS "$f"
  done
  chmod 700 scripts/*.sh

  local backend_digest frontend_digest
  backend_digest="$(sed -n 's/^NETMAPPER_BACKEND_DIGEST=\(sha256:[0-9a-f]\{64\}\)$/\1/p'  release.env | head -1)"
  frontend_digest="$(sed -n 's/^NETMAPPER_FRONTEND_DIGEST=\(sha256:[0-9a-f]\{64\}\)$/\1/p' release.env | head -1)"
  [ -n "$backend_digest" ] && [ -n "$frontend_digest" ] \
    || fail "Release $TAG has no image digests in release.env."
  # The hardened database image, from 0.1.3. The db service of
  # docker-compose.yml runs it. Older releases have none, and their
  # docker-compose.yml does not read it.
  local postgres_digest
  postgres_digest="$(sed -n 's/^NETMAPPER_POSTGRES_DIGEST=\(sha256:[0-9a-f]\{64\}\)$/\1/p' release.env | head -1)"

  # --- 4. .env -------------------------------------------------------------
  set_var NETMAPPER_VERSION         "$VERSION"
  set_var NETMAPPER_BACKEND_DIGEST  "$backend_digest"
  set_var NETMAPPER_FRONTEND_DIGEST "$frontend_digest"
  # Only together with the version of this release, so a re-run on an older
  # .env (which keeps its version) never mixes two releases.
  if [ -n "$postgres_digest" ] \
     && [ "$(sed -n 's/^NETMAPPER_VERSION=//p' .env | head -1)" = "$VERSION" ]; then
    set_var NETMAPPER_POSTGRES_DIGEST "$postgres_digest"
  fi
  # A re-run on the .env of an older release keeps that release, but the
  # docker-compose.yml of this one needs the database pin. Stop before
  # anything starts, and name the way that changes the release.
  if grep -q 'NETMAPPER_POSTGRES_DIGEST' docker-compose.yml \
     && [ -z "$(sed -n 's/^NETMAPPER_POSTGRES_DIGEST=//p' .env | head -1)" ]; then
    fail "NETMAPPER_POSTGRES_DIGEST is empty in $DIR/.env, and docker-compose.yml of $TAG needs it. To move this install to $TAG, run: scripts/upgrade.sh $VERSION $backend_digest $frontend_digest ${postgres_digest:-<postgres-digest>} (docs/operations/upgrade.md)."
  fi
  # From 0.2.0 the database is PostgreSQL 18 in the volume pg18_data. An
  # install of 0.1.x has its PostgreSQL 16 data in pg_data. "docker compose
  # up" would start a new, empty database next to it, so stop here: only
  # scripts/upgrade.sh copies the data across. The stack of the old release
  # keeps running; docker-compose.yml and scripts/ are now the new ones,
  # which is what upgrade.sh needs. Nothing starts when:
  #   - pg_data exists and pg18_data does not (an upgrade not done yet);
  #   - pg_data exists and .env holds the pins of another release (after a
  #     rollback, pg18_data holds an old copy). With the new
  #     docker-compose.yml and the old pins, the old db image would start an
  #     EMPTY database;
  #   - both exist, and the copy in pg18_data is not the copy of pg_data as
  #     it is now (no "done" marker of upgrade.sh, or PostgreSQL 16 ran on
  #     pg_data after the copy).
  if ! grep -q '^  pg_data:' docker-compose.yml \
     && docker volume inspect "${project}_pg_data" >/dev/null 2>&1; then
    local upgrade_cmd old_vol new_vol env_version
    upgrade_cmd="scripts/upgrade.sh $VERSION $backend_digest $frontend_digest ${postgres_digest:-<postgres-digest>}"
    old_vol="${project}_pg_data"
    new_vol="${project}_pg18_data"
    env_version="$(sed -n 's/^NETMAPPER_VERSION=//p' .env | head -1)"
    if ! docker volume inspect "$new_vol" >/dev/null 2>&1; then
      fail "This install has a PostgreSQL 16 database (volume $old_vol), and $TAG runs PostgreSQL 18. Nothing was started. Move the data with: cd $DIR && $upgrade_cmd (docs/operations/upgrade.md). It keeps $old_vol as it is."
    fi
    if [ "$env_version" != "$VERSION" ] \
       || [ "$(sed -n 's/^NETMAPPER_BACKEND_DIGEST=//p' .env | head -1)" != "$backend_digest" ] \
       || [ "$(sed -n 's/^NETMAPPER_FRONTEND_DIGEST=//p' .env | head -1)" != "$frontend_digest" ] \
       || [ "$(sed -n 's/^NETMAPPER_POSTGRES_DIGEST=//p' .env | head -1)" != "$postgres_digest" ]; then
      fail "This install runs NETMapper ${env_version:-<unknown>} (the pins in .env), with its data in $old_vol. $new_vol holds a copy from an earlier upgrade, probably before a rollback. Nothing was started.
Do not run docker compose up or down now: with the new docker-compose.yml and the old pins, the db starts an EMPTY database.
If you rolled back, the copy in $new_vol is out of date. To upgrade again:
  cd $DIR
  docker volume rm $new_vol     (also deletes data written on $TAG before the rollback)
  $upgrade_cmd
Else run the upgrade.sh command alone: it checks the copy and says what to do. See docs/operations/upgrade.md."
    fi
    # .env is at this release: the copy must be the copy of pg_data as it
    # is now. The check runs the PostgreSQL 16 image (netmapper-lib.sh).
    # shellcheck source=scripts/netmapper-lib.sh
    . scripts/netmapper-lib.sh
    local copy_state
    copy_state="$(nm_pg_copy_state "$old_vol" "$new_vol" "$(nm_pg16_image)")"
    case "$copy_state" in
      current | no-old) ;;
      no-marker)
        fail "$new_vol has no finished copy made by upgrade.sh, and $old_vol holds PostgreSQL 16 data. Nothing was started. Run: cd $DIR && $upgrade_cmd
It finishes an interrupted copy, or says what to do. See docs/operations/upgrade.md."
        ;;
      stale)
        fail "The copy in $new_vol is out of date: PostgreSQL 16 ran on $old_vol after the copy (for example after a rollback). Nothing was started.
Data written since then is only in $old_vol. To copy it again:
  1. Put the docker-compose.yml of your previous release back, and its pins into .env (they are in backups/netmapper-<time>.env). Run: docker compose up -d
  2. Check that the app shows your current data.
  3. Run: docker volume rm $new_vol     (also deletes data written on $TAG before the rollback)
  4. Re-run this installer. It stops again and prints the upgrade.sh command."
        ;;
      *)
        fail "Cannot compare $old_vol with the copy in $new_vol ($copy_state). Nothing was started."
        ;;
    esac
  fi
  if [ "$legacy_db" -eq 1 ]; then
    # The old default superuser name. The volume was created with it.
    set_var POSTGRES_USER           "netmapper"
  fi
  # Three database roles: the superuser stays inside the db container, the
  # owner role runs the migrations, the runtime role is what the app uses.
  set_var POSTGRES_PASSWORD         "$(secret 24)"
  set_var POSTGRES_OWNER_PASSWORD   "$(secret 24)"
  set_var POSTGRES_APP_PASSWORD     "$(secret 24)"
  set_var NETMAPPER_JWT_SECRET      "$(secret 48)"
  set_var NETMAPPER_ENCRYPTION_KEY  "$(secret 32)="   # Fernet: 32 bytes, url-safe base64 with padding
  # Plain HTTP on port 80 by default; browsers refuse Secure cookies there.
  # .env.example ships "true" (right for HTTPS), so a fresh .env needs the
  # value replaced. A re-run keeps what the operator set.
  if [ "$fresh_env" -eq 1 ]; then
    set_var NETMAPPER_COOKIE_SECURE "false" force
  else
    set_var NETMAPPER_COOKIE_SECURE "false"
  fi

  say "Back up this file somewhere safe: $DIR/.env"
  echo "It holds NETMAPPER_ENCRYPTION_KEY. Losing that key makes every stored switch password unrecoverable."

  # --- 5. start ------------------------------------------------------------
  if [ "$legacy_db" -eq 1 ]; then
    say "Adding the database roles to the existing database..."
    docker compose up -d --wait db
    docker compose exec -T db sh /docker-entrypoint-initdb.d/10-netmapper-roles.sh \
      || fail "Could not create the database roles. Check: docker compose logs db"
  fi
  say "Starting NETMapper (first start pulls the images)..."
  docker compose up -d
  local port bind probe_host
  port="$(sed -n 's/^NETMAPPER_HTTP_PORT=//p' .env | head -1)"; port="${port:-80}"
  bind="$(sed -n 's/^NETMAPPER_BIND=//p' .env | head -1)"; bind="${bind:-0.0.0.0}"
  probe_host="localhost"
  [ "$bind" = "0.0.0.0" ] || probe_host="$bind"
  local _
  for _ in $(seq 1 60); do
    if curl -fsS -m 3 "http://$probe_host:$port/ready" >/dev/null 2>&1; then break; fi
    sleep 3
  done
  curl -fsS -m 3 "http://$probe_host:$port/ready" >/dev/null 2>&1 \
    || fail "The stack did not become ready. Check: docker compose logs backend"

  # --- 6. first admin and next steps ---------------------------------------
  local status
  status="$(curl -fsS -m 5 "http://$probe_host:$port/auth/bootstrap-status" 2>/dev/null || true)"
  if printf '%s' "$status" | grep -q '"needs_bootstrap": *false'; then
    # A re-run on a host that is already set up: no setup code exists.
    say "An admin user already exists"
    echo "There is no setup code to show. Log in with an existing admin account."
  else
    say "Create the first admin user"
    local code
    # Only the code itself: letters, digits, - and _ after the prefix.
    # "|| true": no match is not an error here (set -o pipefail).
    code="$(docker compose logs --no-log-prefix backend 2>/dev/null \
      | grep -o 'NETMAPPER SETUP CODE: [A-Za-z0-9_-]*' | tail -n 1 \
      | sed 's/^NETMAPPER SETUP CODE: //' || true)"
    if [ -n "$code" ]; then
      echo "One-time setup code: $code"
    else
      echo "Read the one-time setup code from the backend log:"
      echo "  cd $DIR && docker compose logs backend | grep \"SETUP CODE\""
      echo "(No code in the log means an admin user already exists.)"
    fi
    echo "Open the app and enter the code on the first-setup page."
    echo "Alternative, from the command line (prompts for a password):"
    echo "  cd $DIR && docker compose exec backend python -m netmapper.create_admin"
  fi

  local host_ip
  host_ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  [ "$bind" = "0.0.0.0" ] || host_ip="$bind"
  say "Done. Open http://${host_ip:-localhost}:$port/"
  cat <<EOF

+----------------------------------------------------------------------+
|  WARNING: NETMapper now runs on PLAIN HTTP.                          |
|                                                                      |
|  It listens on $(printf '%-54s' "${bind}:${port}")|
|  Passwords, session cookies and the inventory of your network cross  |
|  the network unencrypted. Secure cookies are off (they need HTTPS).  |
|                                                                      |
|  Recommended: switch to HTTPS now (steps below).                     |
|  This host only: set NETMAPPER_BIND=127.0.0.1 in .env, then run      |
|  docker compose up -d                                                |
+----------------------------------------------------------------------+

Switch to HTTPS (the recommended setup; needs a DNS name for this host
and ports 80 and 443 reachable for Let's Encrypt):
  1. In $DIR/.env set:
       DOMAIN_NAME=netmapper.example.com
       LETSENCRYPT_EMAIL=you@example.com
       NETMAPPER_COOKIE_SECURE=true
       NETMAPPER_BASE_URL=https://netmapper.example.com
       COMPOSE_FILE=docker-compose.yml:docker-compose.https.yml
  2. Run:
       docker compose up -d && docker compose run --rm certbot && docker compose restart nginx
  Details: https://github.com/$REPO/blob/main/docs/operations/https.md

Useful commands (run in $DIR):
  docker compose logs -f backend      follow the backend log
  docker compose down                 stop (data is kept)
  docker compose up -d                start again
  scripts/backup.sh                   back up the database into ./backups
  scripts/upgrade.sh <version> <backend-digest> <frontend-digest> <postgres-digest>
                                      upgrade, values from the release notes

On the internet? Put NETMapper behind your firewall or zero-trust access
proxy as well.
EOF
}

# Called last on purpose: a download that is cut short defines functions and
# runs nothing, instead of executing half an installer.
main "$@"
