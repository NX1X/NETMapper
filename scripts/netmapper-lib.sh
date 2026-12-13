# shellcheck shell=sh
# netmapper-lib.sh - shared helpers for backup.sh, restore.sh, upgrade.sh
# and rollback.sh. Sourced, not run. POSIX sh.
#
# The scripts work against the release docker-compose.yml. That file
# publishes no database port and no backend port, so everything runs inside
# the containers with `docker compose exec`:
#   - pg_dump, psql and pg_restore run in the db container, as the owner
#     role (POSTGRES_OWNER_USER, see deploy/postgres-init/);
#   - the health check calls /ready in the backend container and through the
#     frontend nginx, so it works with and without the HTTPS overlay.
#
# Environment variables (all optional):
#   NETMAPPER_DIR            Directory that holds docker-compose.yml and .env.
#                            Default: the current directory if it has
#                            docker-compose.yml, else the parent of scripts/.
#   COMPOSE_FILE             Compose files to use, as docker compose reads it
#                            (for example docker-compose.yml:docker-compose.https.yml).
#                            docker compose also reads it from .env.
#   NETMAPPER_READY_TIMEOUT  Seconds to wait for the stack. Default: 180.

# nm_log PREFIX MESSAGE... : print a line on stdout.
nm_log() {
  _p="$1"
  shift
  echo "$_p: $*"
}

# nm_err PREFIX MESSAGE... : print a line on stderr.
nm_err() {
  _p="$1"
  shift
  echo "$_p: ERROR: $*" >&2
}

# nm_abspath PATH : print PATH as an absolute path (the file must exist).
nm_abspath() {
  _d="$(cd "$(dirname "$1")" && pwd)" || return 1
  echo "$_d/$(basename "$1")"
}

# nm_cd_compose_dir SCRIPT_DIR : cd into the compose directory, set NM_DIR.
nm_cd_compose_dir() {
  if [ -n "${NETMAPPER_DIR:-}" ]; then
    NM_DIR="$NETMAPPER_DIR"
  elif [ -f ./docker-compose.yml ]; then
    NM_DIR="$PWD"
  elif [ -f "$1/../docker-compose.yml" ]; then
    NM_DIR="$(cd "$1/.." && pwd)"
  else
    echo "No docker-compose.yml found. Run the script in the NETMapper directory or set NETMAPPER_DIR." >&2
    return 1
  fi
  cd "$NM_DIR" || return 1
  if [ ! -f docker-compose.yml ] && [ -z "${COMPOSE_FILE:-}" ]; then
    echo "No docker-compose.yml in $NM_DIR." >&2
    return 1
  fi
}

# nm_service_running SERVICE : true if the service has a running container.
nm_service_running() {
  [ -n "$(docker compose ps --status running -q "$1" 2>/dev/null)" ]
}

# nm_env_get FILE KEY : print the value of KEY= in FILE (first match).
nm_env_get() {
  sed -n "s/^$2=//p" "$1" | head -1
}

# nm_env_set FILE KEY VALUE : set KEY=VALUE in FILE, replace or append.
# Keeps the file mode. VALUE must not contain a newline.
nm_env_set() {
  _f="$1"
  _k="$2"
  _v="$3"
  _tmp="$(mktemp "$(dirname "$_f")/.env.tmp.XXXXXXXX")" || return 1
  _found=0
  while IFS= read -r _line || [ -n "$_line" ]; do
    case "$_line" in
      "${_k}="*)
        if [ "$_found" -eq 0 ]; then
          printf '%s=%s\n' "$_k" "$_v"
          _found=1
        fi
        ;;
      *) printf '%s\n' "$_line" ;;
    esac
  done < "$_f" > "$_tmp"
  if [ "$_found" -eq 0 ]; then
    printf '%s=%s\n' "$_k" "$_v" >> "$_tmp"
  fi
  chmod 600 "$_tmp"
  mv "$_tmp" "$_f"
}

# nm_running_image SERVICE : print the image reference of the running
# container, for example nx1x/netmapper-backend:0.1.0@sha256:....
nm_running_image() {
  _id="$(docker compose ps --status running -q "$1" 2>/dev/null | head -1)"
  [ -n "$_id" ] || return 1
  docker inspect -f '{{.Config.Image}}' "$_id"
}

# nm_restart_tls_proxy PREFIX : restart the nginx service of the HTTPS
# overlay, if it runs. nginx resolves the frontend address at start, so it
# must restart after the frontend container was recreated.
nm_restart_tls_proxy() {
  if nm_service_running nginx; then
    nm_log "$1" "Restarting the nginx TLS proxy ..."
    docker compose restart nginx
  fi
}

# nm_parse_pg_url URL : split a PostgreSQL URL into NM_PG_USER, NM_PG_PASS,
# NM_PG_HOST, NM_PG_PORT (default 5432), NM_PG_DB and NM_PG_SSLMODE (from a
# ?sslmode= parameter, else empty). Accepts postgresql://, postgres://,
# postgresql+psycopg:// and postgresql+psycopg2://. The password must be
# URL-safe (no percent-encoding is undone). Returns non-zero when the host
# or the database name is missing.
# shellcheck disable=SC2034 # the NM_PG_* results are read by the callers
nm_parse_pg_url() {
  _url="$1"
  _url="${_url#postgresql+psycopg2://}"
  _url="${_url#postgresql+psycopg://}"
  _url="${_url#postgresql://}"
  _url="${_url#postgres://}"
  NM_PG_SSLMODE=""
  case "$_url" in
    *\?*)
      _query="${_url#*\?}"
      _url="${_url%%\?*}"
      case "&$_query" in
        *"&sslmode="*)
          NM_PG_SSLMODE="${_query#*sslmode=}"
          NM_PG_SSLMODE="${NM_PG_SSLMODE%%&*}"
          ;;
      esac
      ;;
  esac
  case "$_url" in
    *@*)
      _userinfo="${_url%%@*}"
      _hostportdb="${_url#*@}"
      ;;
    *)
      _userinfo=""
      _hostportdb="$_url"
      ;;
  esac
  NM_PG_USER="${_userinfo%%:*}"
  case "$_userinfo" in
    *:*) NM_PG_PASS="${_userinfo#*:}" ;;
    *) NM_PG_PASS="" ;;
  esac
  _hostport="${_hostportdb%%/*}"
  NM_PG_HOST="${_hostport%%:*}"
  case "$_hostport" in
    *:*) NM_PG_PORT="${_hostport#*:}" ;;
    *) NM_PG_PORT="5432" ;;
  esac
  case "$_hostportdb" in
    */*) NM_PG_DB="${_hostportdb#*/}" ;;
    *) NM_PG_DB="" ;;
  esac
  [ -n "$NM_PG_HOST" ] && [ -n "$NM_PG_DB" ]
}

# nm_pg_env_from_url URL : parse URL with nm_parse_pg_url and export
# PGPASSWORD (unless the caller set it) and PGSSLMODE (when the URL has one)
# for the host pg_dump, pg_restore and psql.
nm_pg_env_from_url() {
  nm_parse_pg_url "$1" || return 1
  if [ -z "${PGPASSWORD:-}" ] && [ -n "$NM_PG_PASS" ]; then
    PGPASSWORD="$NM_PG_PASS"
    export PGPASSWORD
  fi
  if [ -n "$NM_PG_SSLMODE" ]; then
    PGSSLMODE="$NM_PG_SSLMODE"
    export PGSSLMODE
  fi
}

# nm_wait_ready PREFIX : wait until /ready answers in the backend container
# and through the frontend nginx. Returns non-zero on timeout.
nm_wait_ready() {
  _prefix="$1"
  _deadline="${NETMAPPER_READY_TIMEOUT:-180}"
  _elapsed=0
  nm_log "$_prefix" "Waiting for /ready (up to ${_deadline} seconds) ..."
  while [ "$_elapsed" -lt "$_deadline" ]; do
    if docker compose exec -T backend python -c "import sys, urllib.request
try:
    sys.exit(0 if urllib.request.urlopen('http://localhost:8000/ready', timeout=3).status == 200 else 1)
except Exception:
    sys.exit(1)" >/dev/null 2>&1 \
      && docker compose exec -T frontend wget -q -T 3 -O /dev/null http://127.0.0.1:8080/ready >/dev/null 2>&1; then
      nm_log "$_prefix" "Ready after ${_elapsed}s (backend and frontend)."
      return 0
    fi
    sleep 3
    _elapsed=$(( _elapsed + 3 ))
  done
  return 1
}
