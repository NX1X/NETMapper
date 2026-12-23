#!/bin/bash
# NETMapper VM bootstrap, run once by cloud-init (runcmd).
#
# Keep this file identical in terraform/hetzner/ and terraform/nutanix/.
#
# cloud-init has already written, before this script runs:
#   /opt/netmapper/.env                    the stack settings and secrets
#   /opt/netmapper/docker-compose*.yml     the compose files of the release
#   /opt/netmapper/bootstrap.conf          the settings for this script
#
# The database role setup is built into the NETMapper database image.
#
# Steps:
#   1. Install Docker Engine and the Compose plugin from the official Docker
#      apt repository. The signing key is checked against its fingerprint.
#   2. Optional: mount the data volume for PostgreSQL.
#   3. Pull the images and start the stack.
#   4. With HTTPS: try to get the first certificate once, and turn on the
#      daily renewal timer.
#
# Log: /var/log/netmapper-bootstrap.log (and the cloud-init output log).

set -euo pipefail

exec > >(tee -a /var/log/netmapper-bootstrap.log) 2>&1

say() { printf 'netmapper-bootstrap: %s\n' "$*"; }

# Docker's release signing key (download.docker.com/linux/<distro>/gpg).
DOCKER_KEY_FPR="9DC858229FC7DD38854AE2D88D81803C0EBFCD88"

DIR=/opt/netmapper
PG_MOUNT=/mnt/netmapper-pgdata

# Settings written by Terraform. Defaults keep "set -u" happy.
NETMAPPER_PG_DEVICE=""
NETMAPPER_HTTPS="false"
# shellcheck source=/dev/null
. "$DIR/bootstrap.conf"

export DEBIAN_FRONTEND=noninteractive

# --- 1. Docker from the official apt repository -----------------------------

ID=""
VERSION_CODENAME=""
# shellcheck source=/dev/null
. /etc/os-release
case "${ID}" in
  debian | ubuntu) ;;
  *)
    say "unsupported distribution '${ID:-unknown}': use a Debian or Ubuntu image."
    exit 1
    ;;
esac

apt-get update -q
apt-get install -y -q ca-certificates curl gnupg

install -d -m 0755 /etc/apt/keyrings
key=/etc/apt/keyrings/docker.asc
curl -fsSL "https://download.docker.com/linux/${ID}/gpg" -o "$key.tmp"
fpr="$(gpg --show-keys --with-colons "$key.tmp" | awk -F: '/^fpr:/ { print $10; exit }')"
if [ "$fpr" != "$DOCKER_KEY_FPR" ]; then
  say "the Docker signing key has fingerprint '$fpr', expected $DOCKER_KEY_FPR. Stopping."
  rm -f "$key.tmp"
  exit 1
fi
mv "$key.tmp" "$key"
chmod 0644 "$key"

if [ -z "${VERSION_CODENAME}" ]; then
  say "/etc/os-release has no VERSION_CODENAME. Stopping."
  exit 1
fi
arch="$(dpkg --print-architecture)"
cat > /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/${ID}
Suites: ${VERSION_CODENAME}
Components: stable
Architectures: ${arch}
Signed-By: ${key}
EOF

apt-get update -q
apt-get install -y -q docker-ce docker-ce-cli containerd.io docker-compose-plugin
systemctl enable --now docker

# --- 2. Optional data volume for PostgreSQL ---------------------------------

if [ -n "$NETMAPPER_PG_DEVICE" ]; then
  say "waiting for the data volume $NETMAPPER_PG_DEVICE"
  for _ in $(seq 1 60); do
    [ -b "$NETMAPPER_PG_DEVICE" ] && break
    sleep 5
  done
  if [ ! -b "$NETMAPPER_PG_DEVICE" ]; then
    say "the data volume $NETMAPPER_PG_DEVICE did not appear within 5 minutes. Stopping."
    exit 1
  fi
  install -d -m 0700 "$PG_MOUNT"
  if ! grep -q " $PG_MOUNT " /etc/fstab; then
    echo "$NETMAPPER_PG_DEVICE $PG_MOUNT ext4 defaults,nofail,x-systemd.device-timeout=60s 0 2" >> /etc/fstab
  fi
  systemctl daemon-reload
  mountpoint -q "$PG_MOUNT" || mount "$PG_MOUNT"
  # A sub-directory: PostgreSQL refuses a data directory that is not empty,
  # and the file system root holds lost+found. Owned by uid 999: the
  # database container runs only as 999:999 (docker-compose.yml).
  install -d -m 0700 -o 999 -g 999 "$PG_MOUNT/data"
fi

# --- 3. Start the stack ------------------------------------------------------

chmod 0700 "$DIR"
chmod 0600 "$DIR/.env"
cd "$DIR"
docker compose pull --quiet
docker compose up -d

# --- 4. HTTPS: first certificate and renewal --------------------------------

if [ "$NETMAPPER_HTTPS" = "true" ]; then
  systemctl daemon-reload
  systemctl enable --now netmapper-certbot-renew.timer
  # Needs DNS for DOMAIN_NAME pointing at this host and port 80 reachable
  # from the internet. When that is not true yet, follow the HTTPS steps in
  # the module README.
  if docker compose run --rm certbot; then
    docker compose restart nginx
    say "certificate issued, nginx serves HTTPS on 443."
  else
    say "no certificate yet. See the HTTPS steps in the module README."
  fi
fi

say "done. Setup code: cd $DIR && docker compose logs backend | grep 'SETUP CODE'"
