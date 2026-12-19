#!/bin/sh
# upgrade.sh - NETMapper upgrade script for a Docker Compose install.
#
# Usage, either:
#   scripts/upgrade.sh <version> <backend-digest> <frontend-digest> [<postgres-digest>]
#       Takes the values from the release notes. The script writes them
#       into .env itself. <postgres-digest> (NETMAPPER_POSTGRES_DIGEST, the
#       nx1x/netmapper-postgres image) is required when docker-compose.yml
#       runs that image (0.1.3 and later). Releases before 0.1.3 have none.
#   scripts/upgrade.sh
#       Use this form if you already put the new NETMAPPER_VERSION,
#       NETMAPPER_BACKEND_DIGEST and NETMAPPER_FRONTEND_DIGEST (and, if the
#       release has one, NETMAPPER_POSTGRES_DIGEST) into .env.
#       The previous values are then read from the running containers, so
#       the stack must still run on the old release.
#
# Run it in the directory with docker-compose.yml and .env, or set
# NETMAPPER_DIR. For the HTTPS overlay set COMPOSE_FILE (in the shell or in
# .env), for example COMPOSE_FILE=docker-compose.yml:docker-compose.https.yml
#
# Steps performed:
#   1. Database backup with scripts/backup.sh (pg_dump in the db container),
#      plus the PREVIOUS release pins next to it: <backup>.dump.gz and
#      <backup>.env. That file holds only NETMAPPER_VERSION,
#      NETMAPPER_BACKEND_DIGEST, NETMAPPER_FRONTEND_DIGEST and
#      NETMAPPER_POSTGRES_DIGEST, never the secrets of .env. Back up .env
#      (with the encryption key) separately.
#   2. Write the new pins into .env (first form only).
#   3. docker compose pull db backend frontend.
#   4. docker compose up -d --wait db: recreates the db container only when
#      docker-compose.yml or its image changed, then waits until it is
#      healthy. Then alembic upgrade heads in a one-off backend container
#      (new image).
#   5. docker compose up -d --no-deps backend frontend.
#   6. Wait for /ready in the backend and through the frontend.
#
# On any step failure the script prints the step number and the rollback
# command, then exits non-zero. scripts/rollback.sh <backup>.dump.gz puts
# back the previous pins and the database.
#
# Environment variables:
#   NETMAPPER_DIR, COMPOSE_FILE, NETMAPPER_READY_TIMEOUT - see netmapper-lib.sh.
#   NETMAPPER_BACKUP_DIR - forwarded to backup.sh.

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/netmapper-lib.sh
. "$SCRIPT_DIR/netmapper-lib.sh"

if [ -n "${DATABASE_URL:-}" ]; then
  nm_err upgrade.sh "DATABASE_URL is set. upgrade.sh is for a Docker Compose install; unset it first."
  exit 1
fi
nm_cd_compose_dir "$SCRIPT_DIR" || exit 1
if [ ! -f .env ]; then
  nm_err upgrade.sh "No .env in $NM_DIR."
  exit 1
fi

BACKUP_PATH=""
STEP=0

die_at_step() {
  _step="$1"
  shift
  nm_err upgrade.sh "Upgrade FAILED at step $_step: $*"
  if [ -n "$BACKUP_PATH" ]; then
    echo "upgrade.sh: To go back to the previous release and database, run:" >&2
    echo "  ${SCRIPT_DIR}/rollback.sh ${BACKUP_PATH}" >&2
  fi
  exit 1
}

valid_version() {
  printf '%s' "$1" | grep -Eq '^[0-9A-Za-z][0-9A-Za-z._-]*$'
}
valid_digest() {
  printf '%s' "$1" | grep -Eq '^sha256:[0-9a-f]{64}$'
}

# split_ref REF : print "<version> <digest>" from name:version@sha256:...
split_ref() {
  _digest="${1##*@}"
  _name_tag="${1%@*}"
  _version="${_name_tag##*:}"
  echo "$_version $_digest"
}

# --- Work out the new and the previous pins ---------------------------------
# The postgres pin is optional: empty means the release has no
# nx1x/netmapper-postgres image, or the install does not use it yet.
if [ $# -eq 3 ] || [ $# -eq 4 ]; then
  NEW_VERSION="$1"
  NEW_BACKEND="$2"
  NEW_FRONTEND="$3"
  NEW_POSTGRES="${4:-}"
  PREV_VERSION="$(nm_env_get .env NETMAPPER_VERSION)"
  PREV_BACKEND="$(nm_env_get .env NETMAPPER_BACKEND_DIGEST)"
  PREV_FRONTEND="$(nm_env_get .env NETMAPPER_FRONTEND_DIGEST)"
  PREV_POSTGRES="$(nm_env_get .env NETMAPPER_POSTGRES_DIGEST)"
elif [ $# -eq 0 ]; then
  NEW_VERSION="$(nm_env_get .env NETMAPPER_VERSION)"
  NEW_BACKEND="$(nm_env_get .env NETMAPPER_BACKEND_DIGEST)"
  NEW_FRONTEND="$(nm_env_get .env NETMAPPER_FRONTEND_DIGEST)"
  NEW_POSTGRES="$(nm_env_get .env NETMAPPER_POSTGRES_DIGEST)"
  # The previous postgres pin: only when the db runs our own image. With
  # the official postgres image, there was no pin in use.
  PREV_POSTGRES=""
  _d_ref="$(nm_running_image db)" || _d_ref=""
  case "$_d_ref" in
    *netmapper-postgres:*@sha256:*) PREV_POSTGRES="${_d_ref##*@}" ;;
  esac
  _b_ref="$(nm_running_image backend)" || _b_ref=""
  _f_ref="$(nm_running_image frontend)" || _f_ref=""
  if [ -z "$_b_ref" ] || [ -z "$_f_ref" ]; then
    nm_err upgrade.sh "backend or frontend is not running, so the previous release is unknown."
    echo "  Run: $0 <version> <backend-digest> <frontend-digest> [<postgres-digest>]" >&2
    echo "  with .env still holding the current release." >&2
    exit 1
  fi
  # shellcheck disable=SC2046 # word splitting of "<version> <digest>" wanted
  set -- $(split_ref "$_b_ref")
  PREV_VERSION="$1"
  PREV_BACKEND="$2"
  # shellcheck disable=SC2046
  set -- $(split_ref "$_f_ref")
  PREV_FRONTEND="$2"
  if [ "$1" != "$PREV_VERSION" ]; then
    nm_err upgrade.sh "backend runs $PREV_VERSION but frontend runs $1. Fix that first."
    exit 1
  fi
else
  echo "Usage: $0 [<version> <backend-digest> <frontend-digest> [<postgres-digest>]]" >&2
  exit 1
fi

valid_version "$NEW_VERSION" || { nm_err upgrade.sh "Invalid version: '$NEW_VERSION'"; exit 1; }
valid_digest "$NEW_BACKEND" || { nm_err upgrade.sh "Invalid backend digest: '$NEW_BACKEND' (want sha256:<64 hex>)"; exit 1; }
valid_digest "$NEW_FRONTEND" || { nm_err upgrade.sh "Invalid frontend digest: '$NEW_FRONTEND' (want sha256:<64 hex>)"; exit 1; }
if [ -n "$NEW_POSTGRES" ] && ! valid_digest "$NEW_POSTGRES"; then
  nm_err upgrade.sh "Invalid postgres digest: '$NEW_POSTGRES' (want sha256:<64 hex>)"
  exit 1
fi
if [ -n "$PREV_POSTGRES" ] && ! valid_digest "$PREV_POSTGRES"; then
  nm_err upgrade.sh "Invalid NETMAPPER_POSTGRES_DIGEST in .env: '$PREV_POSTGRES'"
  exit 1
fi
if ! { valid_version "$PREV_VERSION" && valid_digest "$PREV_BACKEND" && valid_digest "$PREV_FRONTEND"; }; then
  nm_err upgrade.sh "Cannot read the current release pins (version '$PREV_VERSION')."
  exit 1
fi

nm_log upgrade.sh "From $PREV_VERSION to $NEW_VERSION in $NM_DIR"
if grep -q 'NETMAPPER_POSTGRES_DIGEST' docker-compose.yml 2>/dev/null; then
  # From 0.1.3 the db service runs nx1x/netmapper-postgres, and docker
  # compose refuses to run without its pin.
  if [ -z "$NEW_POSTGRES" ]; then
    nm_err upgrade.sh "docker-compose.yml runs the nx1x/netmapper-postgres image, so the upgrade needs its digest."
    echo "  Run: $0 <version> <backend-digest> <frontend-digest> <postgres-digest>" >&2
    echo "  with the four values from the release notes." >&2
    exit 1
  fi
  # The new docker-compose.yml may already be in place while .env has no
  # database pin yet (an install from before 0.1.3). The backup in step 1
  # runs docker compose too, so give it the new pin until step 2 writes it
  # into .env. A variable from the shell wins over .env.
  if [ -z "$(nm_env_get .env NETMAPPER_POSTGRES_DIGEST)" ]; then
    NETMAPPER_POSTGRES_DIGEST="$NEW_POSTGRES"
    export NETMAPPER_POSTGRES_DIGEST
  fi
elif [ -n "$NEW_POSTGRES" ]; then
  nm_log upgrade.sh "NOTE: this docker-compose.yml does not use NETMAPPER_POSTGRES_DIGEST; the db keeps its current image until the docker-compose.yml of $NEW_VERSION is in place."
fi
if [ "$PREV_BACKEND" = "$NEW_BACKEND" ] && [ "$PREV_FRONTEND" = "$NEW_FRONTEND" ]; then
  nm_log upgrade.sh "NOTE: the new digests equal the running ones. Continuing anyway."
fi

# Step 1: Pre-upgrade backup.
STEP=1
nm_log upgrade.sh "Step $STEP - Pre-upgrade backup ..."
_backup_output="$("${SCRIPT_DIR}/backup.sh" 2>&1)" || die_at_step "$STEP" "backup.sh failed: $_backup_output"
# Extract the path from the "OK: <path> (<size>)" line.
BACKUP_PATH="$(echo "$_backup_output" | grep '^OK:' | awk '{print $2}')"
nm_log upgrade.sh "Backup: $_backup_output"
if [ -z "$BACKUP_PATH" ]; then
  die_at_step "$STEP" "Could not determine backup path from backup.sh output"
fi
# Keep the previous release pins next to the dump, and nothing else from
# .env: a copy of the encryption key next to every dump would turn each
# backup into a full key escrow. Rollback needs only these four values,
# because step 2 below changes only these four keys in .env. backup.sh
# prunes this file together with its dump. Owner-only, like the dump.
# NETMAPPER_POSTGRES_DIGEST may be empty (no own database image in use).
ENV_BACKUP="${BACKUP_PATH%.dump.gz}.env"
(
  umask 077
  {
    echo "# Release pins before the upgrade to $NEW_VERSION. Used by rollback.sh."
    printf 'NETMAPPER_VERSION=%s\n' "$PREV_VERSION"
    printf 'NETMAPPER_BACKEND_DIGEST=%s\n' "$PREV_BACKEND"
    printf 'NETMAPPER_FRONTEND_DIGEST=%s\n' "$PREV_FRONTEND"
    printf 'NETMAPPER_POSTGRES_DIGEST=%s\n' "$PREV_POSTGRES"
  } > "$ENV_BACKUP"
) || die_at_step "$STEP" "Could not write the previous pins to $ENV_BACKUP"
nm_log upgrade.sh "Previous release pins saved: $ENV_BACKUP"

# Step 2: New pins into .env.
STEP=2
nm_log upgrade.sh "Step $STEP - Writing the new release pins into .env ..."
nm_env_set .env NETMAPPER_VERSION "$NEW_VERSION"
nm_env_set .env NETMAPPER_BACKEND_DIGEST "$NEW_BACKEND"
nm_env_set .env NETMAPPER_FRONTEND_DIGEST "$NEW_FRONTEND"
if [ -n "$NEW_POSTGRES" ]; then
  nm_env_set .env NETMAPPER_POSTGRES_DIGEST "$NEW_POSTGRES"
fi

# Step 3: Pull new images.
STEP=3
nm_log upgrade.sh "Step $STEP - Pulling new images ..."
docker compose pull db backend frontend || die_at_step "$STEP" "docker compose pull failed"

# Step 4: Bring the db to the current docker-compose.yml, then apply the
# migrations with the new image. "up" recreates the db container only when
# its settings or image changed (for example after a new docker-compose.yml);
# otherwise it leaves it running. The image entrypoint runs alembic and then
# starts uvicorn with the remaining arguments, so the one-off container
# overrides the entrypoint and runs alembic alone.
STEP=4
nm_log upgrade.sh "Step $STEP - Updating the db container if needed, then applying database migrations ..."
docker compose up -d --wait --no-deps db \
  || die_at_step "$STEP" "the db container did not become healthy. Check: docker compose logs db"
docker compose run --rm --no-deps -T --entrypoint alembic backend upgrade heads \
  || die_at_step "$STEP" "alembic upgrade heads failed"

# Step 5: Restart backend and frontend (the db was handled in step 4).
STEP=5
nm_log upgrade.sh "Step $STEP - Restarting backend and frontend ..."
docker compose up -d --no-deps backend frontend || die_at_step "$STEP" "docker compose up failed"
nm_restart_tls_proxy upgrade.sh || die_at_step "$STEP" "restarting the nginx TLS proxy failed"

# Step 6: Health check.
STEP=6
nm_log upgrade.sh "Step $STEP - Health check ..."
nm_wait_ready upgrade.sh || die_at_step "$STEP" "/ready did not respond in time. Check: docker compose logs backend"

nm_log upgrade.sh "Upgrade OK: now on $NEW_VERSION. Pre-upgrade backup: $BACKUP_PATH"
