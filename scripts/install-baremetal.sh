#!/bin/sh
# install-baremetal.sh - NETMapper bare-metal installation script.
#
# Supported target distributions:
#   - Ubuntu 22.04 LTS or later
#   - Debian 12 (Bookworm) or later
#   - Rocky Linux 9 / RHEL 9 or later (and compatible AlmaLinux 9+)
#
# Usage (must be run as root or via sudo):
#   sudo /path/to/install-baremetal.sh
#   sudo /path/to/install-baremetal.sh --source-dir /path/to/local-checkout
#
# Options:
#   --source-dir <path>   Use an existing local checkout instead of cloning
#                         from GitHub.
#
# After installation:
#   1. Edit /etc/netmapper/.env (copy from /opt/netmapper/.env.example).
#   2. Run: systemctl enable --now netmapper
#
# This script is idempotent: re-running it skips steps that are already
# complete (existing user, existing venv, etc.).
#
# NOTE: Do NOT call this script with 'sudo' internally - it requires the
# caller to invoke it under sudo or as root.

set -eu

REPO_URL="${NETMAPPER_REPO_URL:-https://github.com/NX1X/NETMapper.git}"
INSTALL_DIR="/opt/netmapper"
DATA_DIR="/var/lib/netmapper"
LOG_DIR="/var/log/netmapper"
CONF_DIR="/etc/netmapper"
STATIC_DIR="$DATA_DIR/static"
VENV_DIR="$INSTALL_DIR/venv"
SERVICE_USER="netmapper"
SOURCE_DIR=""
DISTRO_FAMILY=""

# Parse arguments.
while [ $# -gt 0 ]; do
  case "$1" in
    --source-dir)
      shift
      SOURCE_DIR="$1"
      ;;
    *)
      echo "install-baremetal.sh: Unknown argument: $1" >&2
      exit 1
      ;;
  esac
  shift
done

# Detect distribution family.
detect_distro() {
  if [ -f /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    case "$ID" in
      ubuntu|debian) DISTRO_FAMILY="debian" ;;
      rhel|centos|rocky|almalinux|fedora) DISTRO_FAMILY="rhel" ;;
      *)
        case "${ID_LIKE:-}" in
          *debian*) DISTRO_FAMILY="debian" ;;
          *rhel*|*fedora*) DISTRO_FAMILY="rhel" ;;
          *)
            echo "install-baremetal.sh: ERROR: Unsupported distribution: $ID" >&2
            echo "  Supported: Ubuntu 22.04+, Debian 12+, Rocky/RHEL 9+" >&2
            exit 1
            ;;
        esac
        ;;
    esac
    echo "install-baremetal.sh: Detected distro family: $DISTRO_FAMILY (ID=$ID)"
  else
    echo "install-baremetal.sh: ERROR: /etc/os-release not found." >&2
    exit 1
  fi
}

install_system_deps() {
  echo "install-baremetal.sh: Installing system dependencies ..."
  if [ "$DISTRO_FAMILY" = "debian" ]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    # python3.13 requires the deadsnakes PPA on Ubuntu 22.04; on 24.04+
    # it may be in the main archive. On Debian 12 add backports if needed.
    if ! apt-get install -y --no-install-recommends \
        python3.13 python3.13-venv python3.13-dev \
        postgresql-client openssh-client \
        curl git nodejs npm 2>/dev/null; then
      echo "install-baremetal.sh: NOTE: python3.13 not in default repos; trying deadsnakes PPA ..."
      apt-get install -y --no-install-recommends software-properties-common
      add-apt-repository -y ppa:deadsnakes/ppa
      apt-get update -qq
      apt-get install -y --no-install-recommends \
        python3.13 python3.13-venv python3.13-dev \
        postgresql-client openssh-client \
        curl git nodejs npm
    fi
  elif [ "$DISTRO_FAMILY" = "rhel" ]; then
    dnf install -y epel-release || true
    dnf install -y python3.13 python3.13-devel \
      postgresql openssh-clients \
      curl git nodejs npm
  fi
  echo "install-baremetal.sh: System dependencies installed."
}

create_user_and_dirs() {
  echo "install-baremetal.sh: Setting up user and directories ..."

  # Create service user (idempotent).
  if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
    echo "install-baremetal.sh: Created user $SERVICE_USER."
  else
    echo "install-baremetal.sh: User $SERVICE_USER already exists; skipping."
  fi

  # Create directories.
  for _dir in "$INSTALL_DIR" "$DATA_DIR" "$LOG_DIR" "$CONF_DIR" "$STATIC_DIR" \
              "$DATA_DIR/backups" "$INSTALL_DIR/scripts"; do
    mkdir -p "$_dir"
  done

  # Set ownership.
  chown -R "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR" "$LOG_DIR"
  chown root:root "$INSTALL_DIR" "$CONF_DIR"
  chmod 755 "$INSTALL_DIR" "$DATA_DIR" "$LOG_DIR"
  chmod 750 "$CONF_DIR"
  echo "install-baremetal.sh: Directories ready."
}

clone_or_copy_source() {
  if [ -n "$SOURCE_DIR" ]; then
    echo "install-baremetal.sh: Using local source from $SOURCE_DIR ..."
    if [ ! -d "$SOURCE_DIR" ]; then
      echo "install-baremetal.sh: ERROR: --source-dir $SOURCE_DIR does not exist." >&2
      exit 1
    fi
    # Copy source, skipping git objects, node_modules, __pycache__, .venv*.
    rsync -a --exclude='.git' --exclude='node_modules' \
              --exclude='__pycache__' --exclude='.venv*' \
              --exclude='*.pyc' \
              "$SOURCE_DIR/" "$INSTALL_DIR/src/"
  else
    if [ -d "$INSTALL_DIR/src/.git" ]; then
      echo "install-baremetal.sh: Source already cloned; pulling latest ..."
      git -C "$INSTALL_DIR/src" pull --ff-only
    else
      echo "install-baremetal.sh: Cloning from $REPO_URL ..."
      git clone "$REPO_URL" "$INSTALL_DIR/src"
    fi
  fi
  echo "install-baremetal.sh: Source ready at $INSTALL_DIR/src."
}

setup_python_venv() {
  echo "install-baremetal.sh: Setting up Python venv at $VENV_DIR ..."
  if [ ! -x "$VENV_DIR/bin/python" ]; then
    python3.13 -m venv "$VENV_DIR"
  else
    echo "install-baremetal.sh: Venv already exists; skipping creation."
  fi

  # Move pip to the version locked in backend/requirements-dev.txt, with hash
  # checking like every other install. The pip entry (its line and the
  # --hash lines after it) is copied into a one-package requirements file.
  _pip_req="$(mktemp)"
  awk '/^pip==/ { p = 1 } p { print } p && !/\\$/ { exit }' \
    "$INSTALL_DIR/src/backend/requirements-dev.txt" > "$_pip_req"
  if grep -q '^pip==' "$_pip_req" && grep -q -- '--hash=sha256:' "$_pip_req"; then
    "$VENV_DIR/bin/pip" install --require-hashes --only-binary :all: \
      -r "$_pip_req" --quiet
  else
    echo "install-baremetal.sh: NOTE: no hash-locked pip in requirements-dev.txt; keeping the venv's pip."
  fi
  rm -f "$_pip_req"

  # Install backend dependencies using the hash-pinned lockfile.
  "$VENV_DIR/bin/pip" install \
    --require-hashes \
    --only-binary :all: \
    --ignore-installed \
    -r "$INSTALL_DIR/src/backend/requirements.txt"

  echo "install-baremetal.sh: Python venv ready."
}

build_frontend() {
  echo "install-baremetal.sh: Building frontend ..."
  _frontend="$INSTALL_DIR/src/frontend"

  if [ ! -d "$_frontend" ]; then
    echo "install-baremetal.sh: ERROR: frontend directory not found at $_frontend" >&2
    exit 1
  fi

  cd "$_frontend"
  # --ignore-scripts: no install-time code execution (OPSEC).
  npm ci --ignore-scripts
  npm run build

  echo "install-baremetal.sh: Copying frontend dist to $STATIC_DIR ..."
  cp -r "$_frontend/dist/." "$STATIC_DIR/"
  chown -R "$SERVICE_USER:$SERVICE_USER" "$STATIC_DIR"
  cd /
  echo "install-baremetal.sh: Frontend built and copied."
}

install_systemd_unit() {
  echo "install-baremetal.sh: Installing systemd unit ..."
  cat > /etc/systemd/system/netmapper.service <<UNIT
[Unit]
Description=NETMapper network mapping service
After=network.target postgresql.service
Wants=postgresql.service

[Service]
Type=simple
User=${SERVICE_USER}
WorkingDirectory=${INSTALL_DIR}/src/backend
# Secure by default: refuse to start without real NETMAPPER_JWT_SECRET and
# encryption secrets. A value in the .env below overrides this one.
Environment=NETMAPPER_ENV=production
EnvironmentFile=${CONF_DIR}/.env
# Migrations run as the owner role: alembic reads DATABASE_MIGRATION_URL
# first, then DATABASE_URL.
ExecStartPre=${VENV_DIR}/bin/alembic upgrade heads
# One worker: Core starts the scheduler in every worker process, so more
# workers would run every scheduled scan and daily job more than once.
# Loopback only: nginx serves the app and proxies the API, as in the
# container setup. Users never reach port 8000 directly. uvicorn trusts
# X-Forwarded-For only from that local nginx. The web server runs without
# the owner role URL (env -u), with the runtime role in DATABASE_URL only.
ExecStart=/usr/bin/env -u DATABASE_MIGRATION_URL ${VENV_DIR}/bin/uvicorn netmapper.main:app --host 127.0.0.1 --port 8000 --proxy-headers --forwarded-allow-ips=127.0.0.1
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal
SyslogIdentifier=netmapper

# Least-privilege hardening.
PrivateTmp=true
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${DATA_DIR} ${LOG_DIR}

[Install]
WantedBy=multi-user.target
UNIT

  systemctl daemon-reload
  echo "install-baremetal.sh: systemd unit installed."
}

install_nginx_config() {
  if ! command -v nginx >/dev/null 2>&1; then
    echo "install-baremetal.sh: nginx not installed; skipping nginx config."
    return 0
  fi

  echo "install-baremetal.sh: Installing nginx config ..."
  # The config is generated from frontend/nginx.conf, the file the frontend
  # image uses. The SPA calls the backend paths without an /api prefix
  # (/auth, /devices, /organization, ...), so a config that proxies only
  # /api/ breaks login and every page. Generating it keeps the route list,
  # the /metrics block and the security headers the same as in the image.
  # Only the port, the web root and the backend address differ. Extra host
  # names (server_name) and trusted proxies (set_real_ip_from) go into drop-in
  # files in /etc/nginx/netmapper.d/, which the config includes.
  _src="$INSTALL_DIR/src/frontend/nginx.conf"
  if [ -d /etc/nginx/sites-available ]; then
    _conf=/etc/nginx/sites-available/netmapper
  else
    _conf=/etc/nginx/conf.d/netmapper.conf
  fi
  mkdir -p /etc/nginx/netmapper.d
  _tmp="$(mktemp)"
  {
    echo "# NETMapper nginx config, generated by install-baremetal.sh from"
    echo "# $_src. Re-run the installer to regenerate it."
    sed -e 's|^\( *\)listen 8080 default_server;|\1listen 80 default_server;|' \
        -e 's|^\( *\)listen 8080;|\1listen 80;|' \
        -e "s|^\( *\)root /usr/share/nginx/html;|\1root $STATIC_DIR;|" \
        -e 's|http://backend:8000|http://127.0.0.1:8000|g' \
        "$_src"
  } > "$_tmp"
  # Refuse a half-converted file (for example after a change to the source).
  if grep -q -e 'listen 8080' -e 'backend:8000' -e '/usr/share/nginx/html' "$_tmp" \
     || ! grep -q 'listen 80' "$_tmp"; then
    rm -f "$_tmp"
    echo "install-baremetal.sh: WARNING: could not convert $_src; nginx config not installed." >&2
    return 0
  fi
  mv "$_tmp" "$_conf"
  chmod 644 "$_conf"

  if [ -d /etc/nginx/sites-enabled ]; then
    if [ ! -L /etc/nginx/sites-enabled/netmapper ]; then
      ln -s /etc/nginx/sites-available/netmapper /etc/nginx/sites-enabled/netmapper
    fi
    # The Debian/Ubuntu welcome site is also a default server on port 80.
    if [ -L /etc/nginx/sites-enabled/default ]; then
      rm -f /etc/nginx/sites-enabled/default
      echo "install-baremetal.sh: Disabled the default nginx site (sites-enabled/default)."
    fi
  fi
  if nginx -t; then
    systemctl reload nginx || systemctl restart nginx \
      || echo "install-baremetal.sh: WARNING: nginx reload failed; check config manually."
  else
    echo "install-baremetal.sh: WARNING: nginx -t failed; check $_conf manually."
  fi
  echo "install-baremetal.sh: nginx config installed: $_conf"
}

copy_scripts() {
  echo "install-baremetal.sh: Installing management scripts ..."
  cp "$INSTALL_DIR/src/scripts/"*.sh "$INSTALL_DIR/scripts/"
  chmod +x "$INSTALL_DIR/scripts/"*.sh
}

setup_env_template() {
  if [ ! -f "$CONF_DIR/.env" ]; then
    if [ -f "$INSTALL_DIR/src/.env.example" ]; then
      cp "$INSTALL_DIR/src/.env.example" "$CONF_DIR/.env"
      chmod 640 "$CONF_DIR/.env"
      chown root:"$SERVICE_USER" "$CONF_DIR/.env"
      echo "install-baremetal.sh: Copied .env.example to $CONF_DIR/.env - EDIT THIS FILE."
    else
      echo "install-baremetal.sh: WARNING: .env.example not found; create $CONF_DIR/.env manually."
    fi
  else
    echo "install-baremetal.sh: $CONF_DIR/.env already exists; not overwriting."
  fi
}

# env_has_value KEY : true if $CONF_DIR/.env has a non-empty KEY= line.
env_has_value() {
  [ -n "$(sed -n "s/^$1=//p" "$CONF_DIR/.env" 2>/dev/null | head -1)" ]
}

# env_put KEY VALUE : set KEY=VALUE in $CONF_DIR/.env, replacing an empty or
# existing line, else appending. VALUE stays off every command line.
env_put() {
  _k="$1"
  _v="$2"
  _tmp="$(mktemp "$CONF_DIR/.env.XXXXXXXX")"
  _found=0
  while IFS= read -r _line || [ -n "$_line" ]; do
    case "$_line" in
      "${_k}="*)
        if [ "$_found" -eq 0 ]; then printf '%s=%s\n' "$_k" "$_v"; _found=1; fi
        ;;
      *) printf '%s\n' "$_line" ;;
    esac
  done < "$CONF_DIR/.env" > "$_tmp"
  [ "$_found" -eq 1 ] || printf '%s=%s\n' "$_k" "$_v" >> "$_tmp"
  chmod 640 "$_tmp"
  chown root:"$SERVICE_USER" "$_tmp"
  mv "$_tmp" "$CONF_DIR/.env"
}

# Two database roles (see deploy/postgres-init/):
#   netmapper_owner  owns the schema; alembic runs as it (DATABASE_MIGRATION_URL)
#   netmapper_app    the runtime role; the service connects with it
#                    (DATABASE_URL). SELECT, INSERT, UPDATE and DELETE only.
# Done automatically only for a PostgreSQL server on this host, reachable as
# the postgres OS user. Otherwise the installer prints the commands.
setup_database() {
  _init="$INSTALL_DIR/src/deploy/postgres-init"
  if env_has_value DATABASE_URL; then
    echo "install-baremetal.sh: DATABASE_URL is already set in $CONF_DIR/.env; not creating database roles."
    return 0
  fi
  if ! id postgres >/dev/null 2>&1 \
     || ! runuser -u postgres -- psql -XtAc 'SELECT 1' >/dev/null 2>&1; then
    cat <<EOF
install-baremetal.sh: No local PostgreSQL server found; database roles not created.
  Create the database and the two roles on your server (as a superuser):
    createdb netmapper
    psql -d netmapper -v db=netmapper \\
      -v owner=netmapper_owner -v owner_password='<owner password>' \\
      -v app=netmapper_app -v app_password='<app password>' \\
      -f $_init/netmapper-roles.psql
    psql -d netmapper -U netmapper_owner -v owner=netmapper_owner -v app=netmapper_app \\
      -f $_init/netmapper-grants.psql
  Then set in $CONF_DIR/.env:
    DATABASE_URL=postgresql+psycopg://netmapper_app:<app password>@<host>:5432/netmapper
    DATABASE_MIGRATION_URL=postgresql+psycopg://netmapper_owner:<owner password>@<host>:5432/netmapper
EOF
    return 0
  fi

  echo "install-baremetal.sh: Creating database netmapper and roles netmapper_owner, netmapper_app ..."
  if ! runuser -u postgres -- psql -XtAc "SELECT 1 FROM pg_database WHERE datname = 'netmapper'" | grep -q 1; then
    runuser -u postgres -- createdb netmapper
  fi
  _owner_pw="$(head -c 24 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')"
  _app_pw="$(head -c 24 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')"
  # The passwords go in on stdin (\set), not as arguments, so they never
  # show in the process list. They are URL-safe, so \set takes them as is.
  {
    printf '\\set owner_password %s\n\\set app_password %s\n' "$_owner_pw" "$_app_pw"
    cat "$_init/netmapper-roles.psql"
  } | runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -d netmapper \
        -v db=netmapper -v owner=netmapper_owner -v app=netmapper_app
  # Grants as the owner role, so the default privileges are FOR ROLE owner.
  {
    echo 'SET ROLE netmapper_owner;'
    cat "$_init/netmapper-grants.psql"
  } | runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -d netmapper \
        -v owner=netmapper_owner -v app=netmapper_app
  env_put DATABASE_URL "postgresql+psycopg://netmapper_app:${_app_pw}@127.0.0.1:5432/netmapper"
  env_put DATABASE_MIGRATION_URL "postgresql+psycopg://netmapper_owner:${_owner_pw}@127.0.0.1:5432/netmapper"
  echo "install-baremetal.sh: Database roles ready; DATABASE_URL and DATABASE_MIGRATION_URL written to $CONF_DIR/.env."
}

# Main installation sequence.
detect_distro
install_system_deps
create_user_and_dirs
clone_or_copy_source
setup_python_venv
build_frontend
copy_scripts
setup_env_template
setup_database
install_systemd_unit
install_nginx_config

echo ""
echo "=================================================="
echo "Done. Configure ${CONF_DIR}/.env then:"
echo "  systemctl enable --now netmapper"
echo ""
echo "First admin: read the one-time setup code from the log and enter it on"
echo "the first-setup page:"
echo "  journalctl -u netmapper | grep 'SETUP CODE'"
echo "Plain HTTP on port 80. Put TLS in front before users log in from other"
echo "machines (docs/install/baremetal.md)."
echo "=================================================="
