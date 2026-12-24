#!/bin/sh
# rollback.sh - NETMapper rollback script for a Docker Compose install.
#
# Usage:
#   scripts/rollback.sh <pre-upgrade-backup.dump.gz>
#   scripts/rollback.sh --db-only <backup.dump.gz>
#   scripts/rollback.sh --allow-empty [--db-only] <backup.dump.gz>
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
#   --allow-empty                 Restore a backup with no users. Without
#                                 it, the script stops before any change
#                                 when the users table of the backup is
#                                 empty or missing: that backup would
#                                 replace the data with an empty database.
#
# Before step 1 the script reads the row count of every table in the
# backup (pg_restore --data-only, no server needed) and prints it.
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
ALLOW_EMPTY=0
BACKUP_FILE=""
for _arg in "$@"; do
  case "$_arg" in
    --db-only) DB_ONLY=1 ;;
    --allow-empty) ALLOW_EMPTY=1 ;;
    -*)
      nm_err rollback.sh "Unknown option: $_arg"
      exit 1
      ;;
    *) BACKUP_FILE="$_arg" ;;
  esac
done

if [ -z "$BACKUP_FILE" ]; then
  nm_err rollback.sh "No backup file specified."
  echo "Usage: $0 [--allow-empty] [--db-only] <pre-upgrade-backup.dump.gz>" >&2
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

# Back across a PostgreSQL major version (0.2.0 runs PostgreSQL 18 in the
# volume pg18_data, 0.1.x ran PostgreSQL 16 in pg_data). The previous db
# image cannot run on this docker-compose.yml, so its docker-compose.yml
# must come back first. upgrade.sh kept the old volume unchanged. Checked
# before anything stops.
if [ "$DB_ONLY" -eq 0 ] && [ -n "$(nm_env_get "$ENV_BACKUP" NETMAPPER_POSTGRES_DIGEST)" ]; then
  _prev_version="$(nm_env_get "$ENV_BACKUP" NETMAPPER_VERSION)"
  _prev_img="nx1x/netmapper-postgres:${_prev_version}@$(nm_env_get "$ENV_BACKUP" NETMAPPER_POSTGRES_DIGEST)"
  # The major version this docker-compose.yml is for: its volume
  # pg<major>_data, or none (the layout of 0.1.x, PostgreSQL 16).
  _compose_pg="$(docker compose config --volumes 2>/dev/null | sed -n 's/^pg\([0-9][0-9]*\)_data$/\1/p' | head -1)"
  _compose_pg="${_compose_pg:-16}"
  if ! docker image inspect "$_prev_img" >/dev/null 2>&1; then
    docker pull -q "$_prev_img" >/dev/null 2>&1 || true
  fi
  _prev_pg="$(docker image inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$_prev_img" 2>/dev/null | sed -n 's/^PG_MAJOR=//p' | head -1)"
  if [ -z "$_prev_pg" ]; then
    nm_err rollback.sh "Cannot read the PostgreSQL version of $_prev_img (not on this host, and the pull failed)."
    exit 1
  fi
  if [ "$_prev_pg" != "$_compose_pg" ]; then
    nm_err rollback.sh "Release $_prev_version runs PostgreSQL $_prev_pg, but this docker-compose.yml is for PostgreSQL $_compose_pg."
    echo "  Put the docker-compose.yml of $_prev_version back in $NM_DIR (from its" >&2
    echo "  GitHub release, checked against its SHA256SUMS), then run this again." >&2
    echo "  Its data volume is still there: upgrade.sh kept it unchanged." >&2
    echo "  Nothing was changed. See docs/operations/upgrade.md." >&2
    exit 1
  fi
fi

# Row counts of the backup, before anything stops. pg_restore --data-only
# writes the data as COPY blocks, one line per row (a row never spans two
# lines), so counting needs no server. pg_restore runs in the running db
# container, else in a throwaway container with no network: of the previous
# db image, or of the stopped db container. Prints "schema.table|rows".
backup_counts() {
  _bc_id="$(docker compose ps -q --status running db 2>/dev/null | head -1)"
  if [ -n "$_bc_id" ]; then
    gunzip -c "$BACKUP_FILE" | docker exec -i "$_bc_id" pg_restore --data-only -f - 2>/dev/null | count_copy_rows
    return 0
  fi
  _bc_img=""
  if [ "$DB_ONLY" -eq 0 ] && [ -n "$(nm_env_get "$ENV_BACKUP" NETMAPPER_POSTGRES_DIGEST)" ]; then
    _bc_img="nx1x/netmapper-postgres:$(nm_env_get "$ENV_BACKUP" NETMAPPER_VERSION)@$(nm_env_get "$ENV_BACKUP" NETMAPPER_POSTGRES_DIGEST)"
  else
    _bc_id="$(docker compose ps -a -q db 2>/dev/null | head -1)"
    if [ -n "$_bc_id" ]; then
      _bc_img="$(docker inspect -f '{{.Config.Image}}' "$_bc_id" 2>/dev/null)" || _bc_img=""
    fi
  fi
  [ -n "$_bc_img" ] || return 0
  gunzip -c "$BACKUP_FILE" | docker run --rm -i --network none --user 999:999 \
    --entrypoint pg_restore "$_bc_img" --data-only -f - 2>/dev/null | count_copy_rows
}
count_copy_rows() {
  awk '
    /^COPY .* FROM stdin;$/ { t = $2; n = 0; inb = 1; next }
    inb && $0 == "\\." { print t "|" n; inb = 0; next }
    inb { n++ }'
}

_counts="$(backup_counts)" || _counts=""
if [ -z "$_counts" ]; then
  if [ "$ALLOW_EMPTY" -eq 0 ]; then
    nm_err rollback.sh "Cannot read the tables of $BACKUP_FILE with pg_restore."
    echo "  Start the db service first (docker compose up -d db), or check the file." >&2
    echo "  To restore it without this check, run this again with --allow-empty." >&2
    echo "  Nothing was changed." >&2
    exit 1
  fi
  nm_log rollback.sh "WARNING: cannot read the row counts of the backup (--allow-empty: going on)."
else
  _tables="$(printf '%s\n' "$_counts" | wc -l | tr -d ' ')"
  _rows="$(printf '%s\n' "$_counts" | awk -F'|' '{ s += $2 } END { print s + 0 }')"
  _users="$(printf '%s\n' "$_counts" | sed -n 's/^public\.users|//p' | head -1)"
  _switches="$(printf '%s\n' "$_counts" | sed -n 's/^public\.switches|//p' | head -1)"
  nm_log rollback.sh "The backup holds $_tables tables, $_rows rows: users ${_users:-none}, switches ${_switches:-none}."
  nm_log rollback.sh "Tables with rows: $(printf '%s\n' "$_counts" | awk -F'|' '$2 > 0 { sub(/^public\./, "", $1); printf "%s%s %s", sep, $1, $2; sep = ", " }')"
  if [ "${_users:-0}" = "0" ]; then
    if [ "$ALLOW_EMPTY" -eq 0 ]; then
      nm_err rollback.sh "The backup has no users. Restoring it would replace the data with an empty database."
      echo "  It may be a backup of an empty database that ran by mistake. Look for" >&2
      echo "  an older backup in $(dirname "$BACKUP_FILE"), and check its row counts first." >&2
      echo "  To restore this backup anyway, run this again with --allow-empty." >&2
      echo "  Nothing was changed." >&2
      exit 1
    fi
    nm_log rollback.sh "WARNING: the backup has no users (--allow-empty: going on)."
  fi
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
