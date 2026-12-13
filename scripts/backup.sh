#!/bin/sh
# backup.sh - NETMapper database backup script.
#
# Usage (Docker Compose install, the default):
#   cd /path/to/netmapper && scripts/backup.sh
#
# Recommended cron entry (runs daily at 02:00):
#   0 2 * * * /path/to/netmapper/scripts/backup.sh >> /path/to/netmapper/backups/backup.log 2>&1
#
# Two modes:
#   - Compose (DATABASE_URL not set): runs pg_dump inside the db container
#     with `docker compose exec`. The release docker-compose.yml publishes no
#     database port, so this is the mode for a Compose install. The db
#     service must be running.
#   - Host (DATABASE_URL set): runs the host pg_dump against DATABASE_URL.
#     This is the mode for a bare-metal install or an external database.
#
# Environment variables:
#   NETMAPPER_DIR           - Compose mode: directory with docker-compose.yml.
#                             See scripts/netmapper-lib.sh.
#   DATABASE_URL            - Host mode only. Format:
#                             postgresql://user:pass@host:port/db
#   DATABASE_MIGRATION_URL  - Host mode: the owner role URL. When set, the
#                             dump runs as this role instead of DATABASE_URL.
#   NETMAPPER_BACKUP_DIR    - Directory to write backups into. Default:
#                             <compose dir>/backups in Compose mode,
#                             /var/lib/netmapper/backups in host mode.
#   NETMAPPER_BACKUP_RETENTION - Number of most-recent .dump.gz files to keep.
#                             Default: 30
#   PGPASSWORD              - Host mode: passed through to pg_dump.
#
# The dump does not contain NETMAPPER_ENCRYPTION_KEY. Back up .env
# separately: without that key the stored switch passwords cannot be read.
#
# On success prints: OK: <path> (<size>)
# On failure prints to stderr and exits non-zero.

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/netmapper-lib.sh
. "$SCRIPT_DIR/netmapper-lib.sh"

RETENTION="${NETMAPPER_BACKUP_RETENTION:-30}"
# Dumps hold the whole inventory. Keep them owner-only.
umask 077

if [ -n "${DATABASE_URL:-}" ]; then
  MODE="host"
  BACKUP_DIR="${NETMAPPER_BACKUP_DIR:-/var/lib/netmapper/backups}"

  # Dump as the owner role: it owns every table. The runtime role may lack
  # rights on a table it does not use.
  _dump_url="${DATABASE_MIGRATION_URL:-$DATABASE_URL}"
  if ! nm_pg_env_from_url "$_dump_url"; then
    nm_err backup.sh "Could not parse host or database from DATABASE_MIGRATION_URL or DATABASE_URL."
    exit 1
  fi
  PG_USER="$NM_PG_USER"
  PG_HOST="$NM_PG_HOST"
  PG_PORT="$NM_PG_PORT"
  PG_DB="$NM_PG_DB"
else
  MODE="compose"
  nm_cd_compose_dir "$SCRIPT_DIR" || exit 1
  BACKUP_DIR="${NETMAPPER_BACKUP_DIR:-$NM_DIR/backups}"
  if ! nm_service_running db; then
    nm_err backup.sh "The db service is not running. Start it with: docker compose up -d db"
    exit 1
  fi
fi

# Create backup directory if needed.
mkdir -p "$BACKUP_DIR" || { nm_err backup.sh "Cannot create $BACKUP_DIR."; exit 1; }
BACKUP_DIR="$(cd "$BACKUP_DIR" && pwd)"

TIMESTAMP="$(date -u +%Y%m%d-%H%M%S)"
DUMP_FILE="$BACKUP_DIR/netmapper-${TIMESTAMP}.dump"
GZ_FILE="${DUMP_FILE}.gz"
SHA_FILE="${GZ_FILE}.sha256"

# Run pg_dump in custom format.
if [ "$MODE" = "host" ]; then
  if ! pg_dump \
      -h "$PG_HOST" \
      -p "$PG_PORT" \
      -U "$PG_USER" \
      -d "$PG_DB" \
      --format=custom \
      --no-password \
      --file="$DUMP_FILE"; then
    nm_err backup.sh "pg_dump failed."
    rm -f "$DUMP_FILE"
    exit 1
  fi
else
  # The role names are read inside the container, so the script needs no
  # credentials. The postgres image trusts local socket connections in its
  # own container. The dump runs as the owner role (POSTGRES_OWNER_USER);
  # a stack from before the role split has none, so fall back to
  # POSTGRES_USER.
  # shellcheck disable=SC2016 # expanded by the shell in the container
  if ! docker compose exec -T db sh -c \
      'exec pg_dump -U "${POSTGRES_OWNER_USER:-$POSTGRES_USER}" -d "$POSTGRES_DB" --format=custom' \
      > "$DUMP_FILE"; then
    nm_err backup.sh "pg_dump in the db container failed."
    rm -f "$DUMP_FILE"
    exit 1
  fi
  if [ ! -s "$DUMP_FILE" ]; then
    nm_err backup.sh "pg_dump wrote an empty file."
    rm -f "$DUMP_FILE"
    exit 1
  fi
fi

# Compress the dump.
if ! gzip --best "$DUMP_FILE"; then
  nm_err backup.sh "gzip compression failed."
  rm -f "$DUMP_FILE"
  exit 1
fi

# Write sha256 checksum file alongside.
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$GZ_FILE" > "$SHA_FILE"
elif command -v shasum >/dev/null 2>&1; then
  shasum -a 256 "$GZ_FILE" > "$SHA_FILE"
else
  echo "backup.sh: WARNING: sha256sum and shasum not found; skipping checksum." >&2
fi

# Prune old backups: keep only the most recent $RETENTION .dump.gz files.
# find -maxdepth 1 lists only direct children; sort -r gives newest-first
# (ISO timestamps are lexicographically ordered). We count and drop the tail.
# The .env copy that upgrade.sh keeps next to a dump goes with it.
_count=0
while IFS= read -r _f; do
  [ -n "$_f" ] || continue
  _count=$(( _count + 1 ))
  if [ "$_count" -gt "$RETENTION" ]; then
    rm -f "$_f" "${_f}.sha256" "${_f%.dump.gz}.env"
  fi
done <<EOF
$(find "$BACKUP_DIR" -maxdepth 1 -name 'netmapper-*.dump.gz' | sort -r)
EOF

# Report size and path.
if command -v du >/dev/null 2>&1; then
  _size="$(du -sh "$GZ_FILE" 2>/dev/null | cut -f1)"
else
  _size="unknown"
fi

echo "OK: ${GZ_FILE} (${_size})"
