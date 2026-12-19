#!/bin/sh
# rollback.sh - NETMapper rollback script for a Docker Compose install.
#
# Usage:
#   scripts/rollback.sh <pre-upgrade-backup.dump.gz>
#   scripts/rollback.sh --db-only <backup.dump.gz>
#
# Arguments:
#   <pre-upgrade-backup.dump.gz>  The backup that upgrade.sh printed. Next
#                                 to it upgrade.sh saved <backup>.env with
#                                 the PREVIOUS release pins
#                                 (NETMAPPER_VERSION and the image
#                                 digests). Only these keys are read from
#                                 it; NETMAPPER_POSTGRES_DIGEST only when
#                                 the file has that line.
#   --db-only                     Restore the database only and keep the
#                                 current .env. Use it for a backup made by
#                                 backup.sh alone, which has no .env copy.
#
# Steps performed, in this order:
#   1. Stop backend and frontend. The db keeps running.
#   2. Save the current release pins as .env.before-rollback-<time> (the
#      pins only, no secrets; the newest 3 such files are kept), then
#      write the previous release pins from <backup>.env into .env. All
#      other .env settings stay as they are.
#   3. Restore the database from the backup (restore.sh --force --no-start).
#      The previous release must not start against the newer schema, so the
#      database is restored before the old images start.
#   4. docker compose up -d: the previous images start.
#   5. Wait for /ready in the backend and through the frontend.
#
# Environment variables:
#   NETMAPPER_DIR, COMPOSE_FILE, NETMAPPER_READY_TIMEOUT - see netmapper-lib.sh.

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/netmapper-lib.sh
. "$SCRIPT_DIR/netmapper-lib.sh"

DB_ONLY=0
BACKUP_FILE=""
for _arg in "$@"; do
  case "$_arg" in
    --db-only) DB_ONLY=1 ;;
    -*)
      nm_err rollback.sh "Unknown option: $_arg"
      exit 1
      ;;
    *) BACKUP_FILE="$_arg" ;;
  esac
done

if [ -z "$BACKUP_FILE" ]; then
  nm_err rollback.sh "No backup file specified."
  echo "Usage: $0 [--db-only] <pre-upgrade-backup.dump.gz>" >&2
  exit 1
fi

if [ ! -f "$BACKUP_FILE" ]; then
  nm_err rollback.sh "Backup file not found: $BACKUP_FILE"
  exit 1
fi
if [ -n "${DATABASE_URL:-}" ]; then
  nm_err rollback.sh "DATABASE_URL is set. rollback.sh is for a Docker Compose install; unset it first."
  exit 1
fi
BACKUP_FILE="$(nm_abspath "$BACKUP_FILE")"
ENV_BACKUP="${BACKUP_FILE%.dump.gz}.env"

if [ "$DB_ONLY" -eq 0 ] && [ ! -f "$ENV_BACKUP" ]; then
  nm_err rollback.sh "No saved release pins next to the backup: $ENV_BACKUP"
  echo "  upgrade.sh saves them. For a plain backup.sh dump, run with --db-only" >&2
  echo "  and set the previous release pins in .env yourself." >&2
  exit 1
fi

PIN_KEYS="NETMAPPER_VERSION NETMAPPER_BACKEND_DIGEST NETMAPPER_FRONTEND_DIGEST"
if [ "$DB_ONLY" -eq 0 ]; then
  # Read and check the three pins before anything stops. Older upgrade.sh
  # versions saved a full .env copy here; only these keys are read from it.
  for _k in $PIN_KEYS; do
    _v="$(nm_env_get "$ENV_BACKUP" "$_k")"
    case "$_k" in
      NETMAPPER_VERSION)
        printf '%s' "$_v" | grep -Eq '^[0-9A-Za-z][0-9A-Za-z._-]*$' ;;
      *)
        printf '%s' "$_v" | grep -Eq '^sha256:[0-9a-f]{64}$' ;;
    esac || {
      nm_err rollback.sh "Missing or invalid $_k in $ENV_BACKUP: '$_v'"
      exit 1
    }
  done
  # NETMAPPER_POSTGRES_DIGEST (the nx1x/netmapper-postgres image) is
  # optional: upgrade.sh from 0.1.3 saves it, possibly empty; older ones do
  # not. When the saved file has the line, it is put back, empty or not.
  if grep -q '^NETMAPPER_POSTGRES_DIGEST=' "$ENV_BACKUP"; then
    _v="$(nm_env_get "$ENV_BACKUP" NETMAPPER_POSTGRES_DIGEST)"
    if [ -n "$_v" ] && ! printf '%s' "$_v" | grep -Eq '^sha256:[0-9a-f]{64}$'; then
      nm_err rollback.sh "Invalid NETMAPPER_POSTGRES_DIGEST in $ENV_BACKUP: '$_v'"
      exit 1
    fi
    PIN_KEYS="$PIN_KEYS NETMAPPER_POSTGRES_DIGEST"
  fi
fi

# Keep only the newest 3 .env.before-rollback-* files in the current
# directory. The names end in a UTC timestamp, so the glob sorts oldest first.
prune_rollback_copies() {
  set -- .env.before-rollback-*
  [ -e "$1" ] || return 0
  while [ "$#" -gt 3 ]; do
    rm -f -- "$1"
    shift
  done
}

nm_cd_compose_dir "$SCRIPT_DIR" || exit 1

# Back to a release before 0.1.3: it ran the official postgres image and
# saved no database pin, but this docker-compose.yml runs
# nx1x/netmapper-postgres and needs one. Its docker-compose.yml must come
# back first. Checked before anything stops.
if [ "$DB_ONLY" -eq 0 ] \
   && grep -q 'NETMAPPER_POSTGRES_DIGEST' docker-compose.yml 2>/dev/null \
   && [ -z "$(nm_env_get "$ENV_BACKUP" NETMAPPER_POSTGRES_DIGEST)" ]; then
  _prev_version="$(nm_env_get "$ENV_BACKUP" NETMAPPER_VERSION)"
  nm_err rollback.sh "$ENV_BACKUP has no NETMAPPER_POSTGRES_DIGEST: release $_prev_version ran the official postgres image."
  echo "  This docker-compose.yml runs nx1x/netmapper-postgres and needs that pin." >&2
  echo "  Put the docker-compose.yml of $_prev_version back in $NM_DIR (from its" >&2
  echo "  GitHub release, checked against its SHA256SUMS), then run this again." >&2
  echo "  The data volume needs no change. See docs/operations/upgrade.md." >&2
  exit 1
fi

nm_log rollback.sh "Starting rollback in $NM_DIR from $BACKUP_FILE ..."

# Step 1: Stop the app. The db stays up for the restore.
nm_log rollback.sh "Step 1 - Stopping backend and frontend ..."
docker compose stop backend frontend || {
  nm_err rollback.sh "docker compose stop failed."
  exit 1
}

# Step 2: Previous release pins.
if [ "$DB_ONLY" -eq 0 ]; then
  _saved=".env.before-rollback-$(date -u +%Y%m%d-%H%M%S)"
  nm_log rollback.sh "Step 2 - Saving the current pins as $_saved and writing the previous pins into .env ..."
  (
    umask 077
    {
      echo "# Release pins before rollback.sh ran. Only the pins, no secrets."
      for _k in $PIN_KEYS; do
        printf '%s=%s\n' "$_k" "$(nm_env_get .env "$_k")"
      done
    } > "$_saved"
  ) || { nm_err rollback.sh "Could not save the current pins."; exit 1; }
  prune_rollback_copies
  for _k in $PIN_KEYS; do
    nm_env_set .env "$_k" "$(nm_env_get "$ENV_BACKUP" "$_k")" \
      || { nm_err rollback.sh "Could not write $_k into .env."; exit 1; }
  done
  nm_log rollback.sh "Now pinned to NETMAPPER_VERSION=$(nm_env_get .env NETMAPPER_VERSION)"
else
  nm_log rollback.sh "Step 2 - Skipped (--db-only): .env is unchanged."
fi

# Step 3: Restore the database while the app is stopped.
nm_log rollback.sh "Step 3 - Restoring database ..."
"${SCRIPT_DIR}/restore.sh" --force --no-start "$BACKUP_FILE" || {
  nm_err rollback.sh "restore.sh failed. The app is stopped."
  exit 1
}

# Step 4: Bring the stack back up on the previous images.
nm_log rollback.sh "Step 4 - Starting the stack ..."
docker compose up -d || {
  nm_err rollback.sh "docker compose up failed."
  exit 1
}
nm_restart_tls_proxy rollback.sh || {
  nm_err rollback.sh "restarting the nginx TLS proxy failed."
  exit 1
}

# Step 5: Health check.
nm_log rollback.sh "Step 5 - Health check ..."
if ! nm_wait_ready rollback.sh; then
  nm_err rollback.sh "/ready did not respond in time after rollback."
  echo "rollback.sh: Check logs with: docker compose logs backend" >&2
  exit 1
fi

nm_log rollback.sh "Rollback OK."
