#!/bin/sh
# 10-netmapper-roles.sh - create the NETMapper database roles in the
# postgres container.
#
# docker-compose.yml holds an inline copy of this file and of the three
# .psql files (the netmapper_init_* configs), and puts them in
# /docker-entrypoint-initdb.d. The files in deploy/postgres-init/ are the
# source. After a change here, run scripts/check-compose-init.sh --fix.
# The postgres image runs this script once, when the database volume is
# first created, as the postgres OS user, with a temporary server that
# listens on the local socket only.
#
# It is idempotent. To add the roles to an existing volume (an install from
# before the role split), or to apply changed role passwords from .env:
#   docker compose exec db sh /docker-entrypoint-initdb.d/10-netmapper-roles.sh
#
# Reads from the container environment (set by docker-compose.yml):
#   POSTGRES_USER            superuser, used only here
#   POSTGRES_DB              database name
#   POSTGRES_OWNER_USER      owner role (schema owner, runs migrations)
#   POSTGRES_OWNER_PASSWORD
#   POSTGRES_APP_USER        runtime role (the app connects with it)
#   POSTGRES_APP_PASSWORD
#
# No "exit" on success: the postgres image sources this file when it is not
# executable, and an exit would end its entrypoint.

# Only -e: when sourced, a -u here would leak into the image entrypoint.
set -e

_nm_dir="$(dirname "$0")"
# When sourced, $0 is the entrypoint, not this file.
[ -f "$_nm_dir/netmapper-roles.psql" ] || _nm_dir=/docker-entrypoint-initdb.d

: "${POSTGRES_OWNER_USER:?POSTGRES_OWNER_USER is not set}"
: "${POSTGRES_OWNER_PASSWORD:?POSTGRES_OWNER_PASSWORD is not set}"
: "${POSTGRES_APP_USER:?POSTGRES_APP_USER is not set}"
: "${POSTGRES_APP_PASSWORD:?POSTGRES_APP_PASSWORD is not set}"

if [ "$POSTGRES_OWNER_USER" = "$POSTGRES_APP_USER" ] \
  || [ "$POSTGRES_OWNER_USER" = "$POSTGRES_USER" ] \
  || [ "$POSTGRES_APP_USER" = "$POSTGRES_USER" ]; then
  echo "netmapper-roles: POSTGRES_USER, POSTGRES_OWNER_USER and POSTGRES_APP_USER must be three different names." >&2
  exit 1
fi

echo "netmapper-roles: creating roles $POSTGRES_OWNER_USER (owner) and $POSTGRES_APP_USER (runtime) in $POSTGRES_DB"

# Local socket, so the superuser needs no password inside the container.
# The role passwords are not on the command line (where any process could
# read them): netmapper-roles.psql reads POSTGRES_OWNER_PASSWORD and
# POSTGRES_APP_PASSWORD from the environment with \getenv.
POSTGRES_OWNER_PASSWORD="$POSTGRES_OWNER_PASSWORD" \
POSTGRES_APP_PASSWORD="$POSTGRES_APP_PASSWORD" \
psql -X -q -v ON_ERROR_STOP=1 \
  -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -v db="$POSTGRES_DB" \
  -v owner="$POSTGRES_OWNER_USER" -v app="$POSTGRES_APP_USER" \
  -f "$_nm_dir/netmapper-roles.psql"

# Grants run as the owner, so the default privileges are FOR ROLE owner.
psql -X -q -v ON_ERROR_STOP=1 \
  -U "$POSTGRES_OWNER_USER" -d "$POSTGRES_DB" \
  -v owner="$POSTGRES_OWNER_USER" -v app="$POSTGRES_APP_USER" \
  -f "$_nm_dir/netmapper-grants.psql"

echo "netmapper-roles: done"
