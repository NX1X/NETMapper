#!/bin/sh
# NETMapper backend container entrypoint. POSIX sh: the production image has
# no bash.
#
# Runs `alembic upgrade heads`, then execs uvicorn. This is the ONLY supported
# way to bring up the backend against Postgres - never call
# `Base.metadata.create_all` in a production container; that path is
# SQLite-test-only.
#
# Database roles:
#   DATABASE_URL            runtime role. The app connects with it. It has
#                           SELECT, INSERT, UPDATE and DELETE only.
#   DATABASE_MIGRATION_URL  owner role. Used only for the migrations here.
#                           Unset: the migrations use DATABASE_URL (bare metal
#                           or a single-role setup). Removed from the
#                           environment before uvicorn starts.
#   NETMAPPER_SKIP_MIGRATIONS=true  skip the migrations (a separate job, such
#                           as the Helm hook, runs them).
#
# Proxy headers:
#   NETMAPPER_FORWARDED_ALLOW_IPS  comma-separated IPs or CIDRs that uvicorn
#                           trusts to set X-Forwarded-For and
#                           X-Forwarded-Proto. Default 127.0.0.1. Too wide
#                           an entry is refused, because any client could
#                           then forge its IP: "*", 0.0.0.0, ::, an IPv4
#                           prefix shorter than /8 or an IPv6 prefix
#                           shorter than /16.
#
# Compose's healthcheck must target `/ready` (DB-touching), NOT `/health`
# (liveness only).
#
# The Dockerfile sets this script as the image ENTRYPOINT. To run it
# explicitly:
#   docker run --rm -e DATABASE_URL=... \
#       --entrypoint /app/docker-entrypoint.sh netmapper-backend

# No pipefail: the script has no pipeline whose failure must stop it (the two
# `printf | tr` uses feed a variable that is checked right after).
set -eu

if [ -z "${DATABASE_URL:-}" ]; then
  echo "[entrypoint] ERROR: DATABASE_URL is not set." >&2
  echo "[entrypoint] Compose must export it (postgresql+psycopg://...)." >&2
  exit 1
fi

# --- nm_check_trusted_ips (begin) ---
# nm_check_trusted_ips LIST: check a comma-separated list of IPs or CIDRs
# that a server trusts for X-Forwarded-For. Returns 1 and sets NM_BAD_ENTRY
# to the first entry that trusts too wide a range: "*", 0.0.0.0 or :: (with
# any prefix), an IPv4 prefix shorter than /8, an IPv6 prefix shorter than
# /16, or a prefix that is not a number. Returns 0 otherwise. POSIX sh.
# The same function is in frontend/docker-entrypoint.d/10-netmapper-check-real-ip.sh.
nm_check_trusted_ips() {
  NM_BAD_ENTRY=""
  _nm_old_ifs=$IFS
  set -f
  IFS=','
  for _nm_entry in $1; do
    _nm_e=$(printf '%s' "$_nm_entry" | tr -d '[:space:]')
    [ -n "$_nm_e" ] || continue
    case "$_nm_e" in *'*'*) NM_BAD_ENTRY=$_nm_e; break ;; esac
    _nm_addr=${_nm_e%%/*}
    _nm_len=""
    [ "$_nm_addr" = "$_nm_e" ] || _nm_len=${_nm_e#*/}
    case "$_nm_addr" in
      *:*) _nm_min=16; _nm_rest=$(printf '%s' "$_nm_addr" | tr -d '0:') ;;
      *) _nm_min=8; _nm_rest=$(printf '%s' "$_nm_addr" | tr -d '0.') ;;
    esac
    if [ -z "$_nm_rest" ]; then NM_BAD_ENTRY=$_nm_e; break; fi
    if [ -n "$_nm_len" ] || [ "$_nm_addr" != "$_nm_e" ]; then
      case "$_nm_len" in ''|*[!0-9]*) NM_BAD_ENTRY=$_nm_e; break ;; esac
      if [ "$_nm_len" -lt "$_nm_min" ]; then NM_BAD_ENTRY=$_nm_e; break; fi
    fi
  done
  IFS=$_nm_old_ifs
  set +f
  [ -z "$NM_BAD_ENTRY" ]
}
# --- nm_check_trusted_ips (end) ---

FORWARDED_ALLOW_IPS="${NETMAPPER_FORWARDED_ALLOW_IPS:-127.0.0.1}"
if ! nm_check_trusted_ips "$FORWARDED_ALLOW_IPS"; then
  echo "[entrypoint] ERROR: NETMAPPER_FORWARDED_ALLOW_IPS entry '$NM_BAD_ENTRY' trusts too many addresses." >&2
  echo "[entrypoint] Not allowed: '*', 0.0.0.0, ::, an IPv4 prefix shorter than /8, an IPv6 prefix shorter than /16." >&2
  echo "[entrypoint] List the reverse proxy addresses instead." >&2
  exit 1
fi

# Run alembic from the directory holding alembic.ini (=/app in the image).
cd /app

if [ "${NETMAPPER_SKIP_MIGRATIONS:-false}" = "true" ]; then
  echo "[entrypoint] NETMAPPER_SKIP_MIGRATIONS=true: not running migrations."
else
  if [ -n "${DATABASE_MIGRATION_URL:-}" ]; then
    echo "[entrypoint] Running alembic upgrade heads with DATABASE_MIGRATION_URL (owner role)..."
  else
    echo "[entrypoint] Running alembic upgrade heads with DATABASE_URL (no DATABASE_MIGRATION_URL set)..."
  fi
  # alembic/env.py reads DATABASE_MIGRATION_URL first, then DATABASE_URL.
  # 'heads' rather than 'head': an edition plugin may add its own migration branch.
  alembic upgrade heads
fi

# The web server never needs the owner credentials.
unset DATABASE_MIGRATION_URL

echo "[entrypoint] Starting uvicorn on 0.0.0.0:8000 (trusting proxy headers from: $FORWARDED_ALLOW_IPS)"
exec uvicorn netmapper.main:app --host 0.0.0.0 --port 8000 \
  --proxy-headers --forwarded-allow-ips="$FORWARDED_ALLOW_IPS" "$@"
