#!/bin/sh
# restore.sh - NETMapper database restore script.
#
# Usage:
#   scripts/restore.sh [--force] [--no-start] <backup-file.dump.gz>
#
# Arguments:
#   <backup-file.dump.gz>  Path to a .dump.gz file created by backup.sh.
#   --force                Skip the interactive confirmation prompt.
#                          Required for unattended / scripted restores
#                          (e.g. from rollback.sh).
#   --no-start             Compose mode: leave backend and frontend stopped
#                          after the restore (rollback.sh uses this).
#
# Two modes, chosen the same way as in backup.sh:
#   - Compose (DATABASE_URL not set): stops backend and frontend, runs psql
#     and pg_restore inside the db container, then starts the stack again
#     and waits for /ready. On start the backend runs `alembic upgrade
#     heads`, so a dump from an older release is migrated to the running one.
#   - Host (DATABASE_URL set): runs the host psql and pg_restore. Stop the
#     NETMapper service first. Afterwards, if alembic is on PATH, the script
#     compares the migration heads; if they differ, run `alembic upgrade
#     heads` from the backend directory before starting the application.
#
# Both modes work as the owner role (see deploy/postgres-init/):
#   1. drop the public schema with everything in it, and create it again;
#   2. pg_restore with --no-owner --no-acl, so every object belongs to the
#      owner role, whatever role names the dump came from;
#   3. run netmapper-grants.psql, which gives the runtime role its rights
#      on the restored tables again.
# The database itself, its roles and their passwords stay as they are.
#
# Environment variables:
#   NETMAPPER_DIR           - Compose mode: directory with docker-compose.yml.
#   DATABASE_URL            - Host mode: the runtime role URL. Its user name
#                             is the role that gets the grants.
#   DATABASE_MIGRATION_URL  - Host mode: the owner role URL; the restore runs
#                             as this role. Unset: a single-role setup, the
#                             restore runs as DATABASE_URL and grants nothing.
#   NETMAPPER_GRANTS_FILE   - Host mode: path of netmapper-grants.psql.
#                             Default: deploy/postgres-init/ next to scripts/,
#                             else src/deploy/postgres-init/ next to scripts/
#                             (the bare-metal layout under /opt/netmapper).
#   PGPASSWORD              - Host mode: passed through to psql/pg_restore.
#
# WARNING: This script DROPS every table in the target database. All data
# in the current database will be permanently lost. Always verify the
# backup file is intact before proceeding. If a <file>.sha256 from
# backup.sh is next to the backup, the script checks it first.

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/netmapper-lib.sh
. "$SCRIPT_DIR/netmapper-lib.sh"

FORCE=0
START=1
BACKUP_FILE=""

# Parse arguments.
for _arg in "$@"; do
  case "$_arg" in
    --force) FORCE=1 ;;
    --no-start) START=0 ;;
    -*)
      nm_err restore.sh "Unknown option: $_arg"
      exit 1
      ;;
    *) BACKUP_FILE="$_arg" ;;
  esac
done

if [ -z "$BACKUP_FILE" ]; then
  nm_err restore.sh "No backup file specified."
  echo "Usage: $0 [--force] [--no-start] <backup-file.dump.gz>" >&2
  exit 1
fi

if [ ! -f "$BACKUP_FILE" ]; then
  nm_err restore.sh "Backup file not found: $BACKUP_FILE"
  exit 1
fi
# Resolve before a later cd into the compose directory.
BACKUP_FILE="$(nm_abspath "$BACKUP_FILE")"

# Check the checksum that backup.sh wrote, when it is there.
if [ -f "${BACKUP_FILE}.sha256" ]; then
  _want="$(cut -d' ' -f1 < "${BACKUP_FILE}.sha256")"
  if command -v sha256sum >/dev/null 2>&1; then
    _have="$(sha256sum "$BACKUP_FILE" | cut -d' ' -f1)"
  else
    _have="$(shasum -a 256 "$BACKUP_FILE" | cut -d' ' -f1)"
  fi
  if [ "$_want" != "$_have" ]; then
    nm_err restore.sh "Checksum mismatch for $BACKUP_FILE. Not restoring."
    exit 1
  fi
  nm_log restore.sh "Checksum OK."
fi
if ! gzip -t "$BACKUP_FILE" 2>/dev/null; then
  nm_err restore.sh "$BACKUP_FILE is not a valid gzip file. Not restoring."
  exit 1
fi

confirm() { # confirm WHAT
  if [ "$FORCE" -eq 0 ]; then
    printf "Restore will DROP every table in %s. Continue? (yes/no): " "$1"
    read -r _answer
    if [ "$_answer" != "yes" ]; then
      echo "restore.sh: Aborted."
      exit 1
    fi
  fi
}

# SQL that empties the database: run as the owner role, which owns the
# public schema.
RESET_SQL='SET client_min_messages = warning;
DROP SCHEMA IF EXISTS public CASCADE;
CREATE SCHEMA public;'

# ---------------------------------------------------------------------------
# Host mode
# ---------------------------------------------------------------------------
if [ -n "${DATABASE_URL:-}" ]; then
  if ! nm_parse_pg_url "$DATABASE_URL"; then
    nm_err restore.sh "Could not parse host or database from DATABASE_URL."
    exit 1
  fi
  APP_ROLE="$NM_PG_USER"
  if ! nm_pg_env_from_url "${DATABASE_MIGRATION_URL:-$DATABASE_URL}"; then
    nm_err restore.sh "Could not parse host or database from DATABASE_MIGRATION_URL."
    exit 1
  fi
  PG_USER="$NM_PG_USER"
  PG_HOST="$NM_PG_HOST"
  PG_PORT="$NM_PG_PORT"
  PG_DB="$NM_PG_DB"

  GRANTS_FILE=""
  if [ "$PG_USER" != "$APP_ROLE" ]; then
    GRANTS_FILE="${NETMAPPER_GRANTS_FILE:-}"
    if [ -z "$GRANTS_FILE" ]; then
      GRANTS_FILE="$SCRIPT_DIR/../deploy/postgres-init/netmapper-grants.psql"
      # install-baremetal.sh copies scripts/ to /opt/netmapper/scripts and
      # keeps the source tree in /opt/netmapper/src.
      _src_grants="$SCRIPT_DIR/../src/deploy/postgres-init/netmapper-grants.psql"
      if [ ! -f "$GRANTS_FILE" ] && [ -f "$_src_grants" ]; then
        GRANTS_FILE="$_src_grants"
      fi
    fi
    if [ ! -f "$GRANTS_FILE" ]; then
      nm_err restore.sh "Grants file not found: $GRANTS_FILE. Set NETMAPPER_GRANTS_FILE."
      exit 1
    fi
  fi

  confirm "'$PG_DB' on $PG_HOST:$PG_PORT"

  nm_log restore.sh "Emptying database '$PG_DB' on $PG_HOST:$PG_PORT as $PG_USER ..."
  printf '%s\n' "$RESET_SQL" | psql -X -q -h "$PG_HOST" -p "$PG_PORT" -U "$PG_USER" \
    -d "$PG_DB" --no-password -v ON_ERROR_STOP=1

  nm_log restore.sh "Restoring from $BACKUP_FILE ..."
  # Decompress and restore. pg_restore reads from stdin.
  if ! gunzip -c "$BACKUP_FILE" | pg_restore \
      -h "$PG_HOST" \
      -p "$PG_PORT" \
      -U "$PG_USER" \
      -d "$PG_DB" \
      --no-password \
      --no-owner \
      --no-acl \
      --exit-on-error; then
    nm_err restore.sh "pg_restore failed."
    exit 1
  fi

  if [ -n "$GRANTS_FILE" ]; then
    nm_log restore.sh "Granting the runtime role $APP_ROLE its rights again ..."
    psql -X -q -h "$PG_HOST" -p "$PG_PORT" -U "$PG_USER" -d "$PG_DB" \
      --no-password -v ON_ERROR_STOP=1 \
      -v owner="$PG_USER" -v app="$APP_ROLE" -f "$GRANTS_FILE"
  else
    nm_log restore.sh "Single-role setup (no DATABASE_MIGRATION_URL): no grants to apply."
  fi

  nm_log restore.sh "Restore complete."

  # Optional: compare the restored alembic revision against the codebase head.
  if command -v alembic >/dev/null 2>&1; then
    nm_log restore.sh "Checking alembic migration state ..."
    _db_head="$(alembic current 2>/dev/null || echo '(unknown)')"
    _code_head="$(alembic heads 2>/dev/null || echo '(unknown)')"
    nm_log restore.sh "DB current : $_db_head"
    nm_log restore.sh "Code heads : $_code_head"
    if [ "$_db_head" != "$_code_head" ]; then
      echo "restore.sh: WARNING: Migration heads differ. Run 'alembic upgrade heads' if needed."
    else
      nm_log restore.sh "Migration head matches code."
    fi
  else
    echo "restore.sh: NOTE: alembic not in PATH; skipping migration check."
    echo "  Run 'alembic upgrade heads' from the backend directory if needed."
  fi
  exit 0
fi

# ---------------------------------------------------------------------------
# Compose mode
# ---------------------------------------------------------------------------
nm_cd_compose_dir "$SCRIPT_DIR" || exit 1

confirm "the db container of $NM_DIR"

# The database must run; the app must not, so nothing writes during the
# restore and no connection holds a lock.
nm_log restore.sh "Stopping backend and frontend ..."
docker compose stop backend frontend
nm_log restore.sh "Starting the db service (if it is not running) ..."
docker compose up -d --wait db

# Everything below runs as the owner role over the container's local socket
# (trusted, no password). A stack from before the role split has no
# POSTGRES_OWNER_USER; it falls back to POSTGRES_USER and grants nothing.
nm_log restore.sh "Emptying the database ..."
# shellcheck disable=SC2016 # expanded by the shell in the container
printf '%s\n' "$RESET_SQL" | docker compose exec -T db sh -c \
  'exec psql -X -q -U "${POSTGRES_OWNER_USER:-$POSTGRES_USER}" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1'

nm_log restore.sh "Restoring from $BACKUP_FILE ..."
# shellcheck disable=SC2016 # expanded by the shell in the container
if ! gunzip -c "$BACKUP_FILE" | docker compose exec -T db sh -c \
    'exec pg_restore -U "${POSTGRES_OWNER_USER:-$POSTGRES_USER}" -d "$POSTGRES_DB" --no-owner --no-acl --exit-on-error'; then
  nm_err restore.sh "pg_restore failed. The app is stopped. Fix the cause and run restore.sh again."
  exit 1
fi

nm_log restore.sh "Granting the runtime role its rights again ..."
# shellcheck disable=SC2016 # expanded by the shell in the container
docker compose exec -T db sh -c '
  if [ -n "${POSTGRES_OWNER_USER:-}" ] && [ -n "${POSTGRES_APP_USER:-}" ]; then
    exec psql -X -q -U "$POSTGRES_OWNER_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 \
      -v owner="$POSTGRES_OWNER_USER" -v app="$POSTGRES_APP_USER" \
      -f /docker-entrypoint-initdb.d/netmapper-grants.psql
  else
    echo "restore.sh: no POSTGRES_OWNER_USER/POSTGRES_APP_USER in the db container: no grants to apply."
  fi'
nm_log restore.sh "Restore complete."

if [ "$START" -eq 0 ]; then
  nm_log restore.sh "Backend and frontend stay stopped (--no-start)."
  exit 0
fi

nm_log restore.sh "Starting the stack ..."
docker compose up -d
if ! nm_wait_ready restore.sh; then
  nm_err restore.sh "The stack did not become ready. Check: docker compose logs backend"
  exit 1
fi
nm_log restore.sh "Restore OK."
