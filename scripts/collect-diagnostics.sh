#!/bin/sh
# collect-diagnostics.sh - NETMapper diagnostic bundle collector.
#
# Usage (from the directory that holds docker-compose.yml):
#   sh scripts/collect-diagnostics.sh
#
# Output:
#   Writes netmapper-diag-<timestamp>.tar.gz into a new private directory
#   under ${TMPDIR:-/tmp} (mode 0700; the bundle is mode 0600).
#   Prints "Diagnostics bundled at <path>" as the final line.
#
# Every collected file goes through redact_secrets (below). It replaces
# with [REDACTED]:
#   - values of variables whose name contains PASSWORD, PASSWD, SECRET,
#     TOKEN, PASSPHRASE, DSN, CREDENTIAL or ends in _KEY, plus
#     DATABASE_URL, DATABASE_MIGRATION_URL and NETMAPPER_SECRETS_FILE
#     (this covers NETMAPPER_ENCRYPTION_KEY, NETMAPPER_ENCRYPTION_PASSPHRASE,
#     NETMAPPER_JWT_SECRET, NETMAPPER_SENTRY_DSN,
#     NETMAPPER_TELEMETRY_POSTHOG_KEY and POSTGRES_PASSWORD),
#   - the same names as JSON or Python dict keys,
#   - credentials in URLs (scheme://user:password@host),
#   - Telegram bot tokens (bot<id>:<token>),
#   - webhook paths (Slack, Discord, Microsoft Teams, any /webhook/ path)
#     and secret-looking query parameters,
#   - Bearer and Basic authorization values, and JWTs,
#   - the first-admin setup code (SETUP CODE: <code>).
#
# Redaction is pattern based and cannot catch everything. Read the bundle
# before you post it anywhere: it also holds hostnames and IP addresses of
# your network.

set -eu

# Every file this script creates is readable by the current user only.
umask 077

TIMESTAMP="$(date -u +%Y%m%d-%H%M%S)"
LOG_DIR="/var/log/netmapper"

# A new private directory for the bundle. mktemp -d creates it with mode 0700
# and a name nobody can predict, so another local user cannot plant a file or
# a symlink there first.
OUT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/netmapper-diag.XXXXXX")"
BUNDLE_NAME="netmapper-diag-${TIMESTAMP}"
BUNDLE_DIR="$OUT_DIR/$BUNDLE_NAME"
BUNDLE_TAR="$OUT_DIR/$BUNDLE_NAME.tar.gz"
mkdir "$BUNDLE_DIR"

# Remove the unpacked copy on any exit. The tarball stays.
trap 'rm -rf "$BUNDLE_DIR"' EXIT

echo "collect-diagnostics.sh: Gathering diagnostics ..."

# Redact secrets from a text stream (stdin to stdout). Portable sed -E: no
# case-insensitive flag, so lowercase and uppercase names are both listed.
SECRET_NAME='[A-Za-z0-9_]*(PASSWORD|PASSWD|SECRET|TOKEN|PASSPHRASE|DSN|CREDENTIAL|password|passwd|secret|token|passphrase|dsn|credential)[A-Za-z0-9_]*|[A-Za-z0-9_]*(_KEY|_key)|DATABASE_URL|DATABASE_MIGRATION_URL|database_url|NETMAPPER_SECRETS_FILE'
redact_secrets() {
  # The first rule takes the whole line for VAR=value lines (the env dump),
  # so a value with spaces is not cut short. The second catches the same
  # names inside a log line, up to the next space or quote.
  sed -E \
    -e "s#^(${SECRET_NAME})=.*#\\1=[REDACTED]#" \
    -e "s#(^|[^A-Za-z0-9_])(${SECRET_NAME})=[^[:space:]\"',;]*#\\1\\2=[REDACTED]#g" \
    -e "s#(\"(${SECRET_NAME})\"[[:space:]]*:[[:space:]]*)\"[^\"]*\"#\\1\"[REDACTED]\"#g" \
    -e "s#('(${SECRET_NAME})'[[:space:]]*:[[:space:]]*)'[^']*'#\\1'[REDACTED]'#g" \
    -e "s#([A-Za-z][A-Za-z0-9+.-]*://)[^/[:space:]@\"']+@#\\1[REDACTED]@#g" \
    -e "s#bot[0-9]+:[A-Za-z0-9_-]+#bot[REDACTED]#g" \
    -e "s#(hooks\\.slack\\.com/(services|workflows|triggers)/)[^[:space:]\"'?]+#\\1[REDACTED]#g" \
    -e "s#(discord(app)?\\.com/api/webhooks/)[^[:space:]\"'?]+#\\1[REDACTED]#g" \
    -e "s#(webhook\\.office\\.com/)[^[:space:]\"'?]+#\\1[REDACTED]#g" \
    -e "s#(/webhooks?/)[^[:space:]\"'?]+#\\1[REDACTED]#g" \
    -e "s#([?&](sig|signature|token|access_token|key|api_key|apikey|secret|code|password)=)[^&[:space:]\"']+#\\1[REDACTED]#g" \
    -e "s#((Bearer|bearer|Basic|basic)[[:space:]]+)[A-Za-z0-9._~+/=-]+#\\1[REDACTED]#g" \
    -e "s#eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+#[REDACTED-JWT]#g" \
    -e "s#((PASSWORD|password)[[:space:]]+)'[^']*'#\\1'[REDACTED]'#g" \
    -e "s#([Ss][Ee][Tt][Uu][Pp] [Cc][Oo][Dd][Ee]:[[:space:]]*)[A-Za-z0-9_-]+#\\1[REDACTED]#g"
}

# 1. Docker Compose service status.
if command -v docker >/dev/null 2>&1; then
  echo "collect-diagnostics.sh: docker compose ps ..."
  { docker compose ps 2>&1 || echo "(docker compose ps failed)"; } \
    | redact_secrets > "$BUNDLE_DIR/compose-ps.txt"

  echo "collect-diagnostics.sh: docker stats --no-stream ..."
  { docker stats --no-stream 2>&1 || echo "(docker stats failed)"; } \
    | redact_secrets > "$BUNDLE_DIR/docker-stats.txt"

  echo "collect-diagnostics.sh: Container logs (last 24h, redacted) ..."
  { docker compose logs --no-color backend frontend db --since 24h 2>&1 \
      || echo "(container log collection failed)"; } \
    | redact_secrets > "$BUNDLE_DIR/container-logs.txt"

  echo "collect-diagnostics.sh: Container environment (redacted) ..."
  {
    for _svc in backend frontend db; do
      _cid="$(docker compose ps -q "$_svc" 2>/dev/null || true)"
      if [ -n "$_cid" ]; then
        echo "=== Service: $_svc (container $_cid) ==="
        docker inspect --format '{{range .Config.Env}}{{.}}{{println}}{{end}}' "$_cid" 2>/dev/null || true
      fi
    done
  } 2>&1 | redact_secrets > "$BUNDLE_DIR/container-env-redacted.txt"
else
  echo "(docker not available)" > "$BUNDLE_DIR/compose-ps.txt"
fi

# 2. Host system logs from /var/log/netmapper/*.log (last 200 lines each).
if [ -d "$LOG_DIR" ]; then
  echo "collect-diagnostics.sh: Host logs from $LOG_DIR (redacted) ..."
  for _logfile in "$LOG_DIR"/*.log; do
    [ -f "$_logfile" ] || continue
    _basename="$(basename "$_logfile")"
    { tail -n 200 "$_logfile" 2>/dev/null || true; } \
      | redact_secrets > "$BUNDLE_DIR/hostlog-${_basename}"
  done
else
  echo "(no $LOG_DIR directory)" > "$BUNDLE_DIR/hostlog-none.txt"
fi

# 3. DB schema info via alembic (if available).
echo "collect-diagnostics.sh: DB schema info ..."
{
  if command -v alembic >/dev/null 2>&1; then
    echo "=== alembic current ==="
    alembic current 2>&1 || echo "(alembic current failed)"
  else
    echo "(alembic not in PATH)"
  fi
  # Table count via psql (if DATABASE_URL is available and psql is in PATH).
  if [ -n "${DATABASE_URL:-}" ] && command -v psql >/dev/null 2>&1; then
    echo "=== Table count ==="
    psql "$DATABASE_URL" -tAc \
      "SELECT count(*) FROM information_schema.tables WHERE table_schema='public';" \
      2>/dev/null || echo "(psql query failed)"
  fi
} | redact_secrets > "$BUNDLE_DIR/alembic-state.txt"

# 4. System info.
echo "collect-diagnostics.sh: System info ..."
{
  echo "=== uname ==="
  uname -a 2>/dev/null || true
  echo "=== uptime ==="
  uptime 2>/dev/null || true
  echo "=== df -h ==="
  df -h 2>/dev/null || true
  echo "=== free -h ==="
  free -h 2>/dev/null || true
} | redact_secrets > "$BUNDLE_DIR/system-info.txt"

# 5. Create the tarball (mode 0600 through the umask; chmod makes it explicit).
echo "collect-diagnostics.sh: Creating bundle $BUNDLE_TAR ..."
tar -czf "$BUNDLE_TAR" -C "$OUT_DIR" "$BUNDLE_NAME"
chmod 600 "$BUNDLE_TAR"

echo ""
echo "collect-diagnostics.sh: REVIEW THE BUNDLE BEFORE YOU POST IT."
echo "  Redaction is pattern based and can miss a secret. The bundle also"
echo "  holds hostnames and IP addresses of your network. To read it:"
echo "    tar -xzf $BUNDLE_TAR -C <empty directory>"
echo "Diagnostics bundled at $BUNDLE_TAR"
