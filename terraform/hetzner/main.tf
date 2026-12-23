# -----------------------------------------------------------------------------
# NETMapper - Hetzner Cloud starter Terraform module (BETA, from 0.2.0)
# Provider: hetznercloud/hcloud 1.70.2
# STARTER TEMPLATE - review and harden before production use.
# -----------------------------------------------------------------------------
#
# What this module provisions:
#   - one hcloud_server (Debian or Ubuntu image from Hetzner) that runs the
#     release Docker Compose stack: PostgreSQL 16, backend, frontend, and
#     with domain_name the HTTPS overlay (nginx + certbot);
#   - one hcloud_firewall: SSH (22) from var.admin_cidrs, HTTP and HTTPS
#     (80, 443) from var.client_cidrs. Nothing else inbound: the backend
#     (8000) and PostgreSQL (5432) are not published on the host anyway;
#   - optional: an hcloud_ssh_key, an IPv4 primary IP, and a volume for the
#     PostgreSQL data.
#
# cloud-init (cloud-init.yaml.tftpl) writes the files below to /opt/netmapper
# and runs bootstrap.sh, which installs Docker from the official Docker apt
# repository and starts the stack:
#   - docker-compose.yml and docker-compose.https.yml from this repository
#     (the module needs a checkout of the full repository). The stack is the
#     same as a Docker Compose install: NETMAPPER_ENV=production, frontend
#     nginx on container port 8080, and the NETMapper database image, which
#     creates the owner and runtime database roles itself;
#   - .env with the release version, the three image digests and the secrets.
#
# The server ignores later changes to user_data (lifecycle below): changing a
# secret or the image version in Terraform does not replace the server and
# its data. Change them in /opt/netmapper/.env on the server (README.md).
# -----------------------------------------------------------------------------

locals {
  # Image references are "<repository>:<tag>@sha256:<digest>". Split on the
  # last ":" before "@": docker-compose.yml takes the version and the three
  # digests separately (NETMAPPER_VERSION, NETMAPPER_*_DIGEST).
  image_regex          = "^(.+):([^:@/]+)@(sha256:[0-9a-f]{64})$"
  backend_image_parts  = regex(local.image_regex, var.backend_image)
  frontend_image_parts = regex(local.image_regex, var.frontend_image)
  postgres_image_parts = regex(local.image_regex, var.postgres_image)

  https     = var.domain_name != ""
  pg_volume = var.postgres_volume_size_gb > 0
  base_url  = var.base_url != "" ? var.base_url : (local.https ? "https://${var.domain_name}" : "")

  compose_files = concat(
    ["docker-compose.yml"],
    local.https ? ["docker-compose.https.yml"] : [],
    local.pg_volume ? ["docker-compose.pgdata.yml"] : [],
  )

  # /opt/netmapper/.env. NETMAPPER_ENV=production, DATABASE_URL,
  # DATABASE_MIGRATION_URL and NETMAPPER_FORWARDED_ALLOW_IPS are set in
  # docker-compose.yml itself, from the values below.
  env_file = join("\n", concat(
    [
      "# Written by the NETMapper Terraform module (cloud-init). Edit here, then:",
      "#   cd /opt/netmapper && docker compose up -d",
      "COMPOSE_PROJECT_NAME=netmapper",
      "COMPOSE_FILE=${join(":", local.compose_files)}",
      "NETMAPPER_VERSION=${local.backend_image_parts[1]}",
      "NETMAPPER_BACKEND_DIGEST=${local.backend_image_parts[2]}",
      "NETMAPPER_FRONTEND_DIGEST=${local.frontend_image_parts[2]}",
      "NETMAPPER_POSTGRES_DIGEST=${local.postgres_image_parts[2]}",
      "POSTGRES_PASSWORD=${var.postgres_superuser_password}",
      "POSTGRES_OWNER_PASSWORD=${var.postgres_owner_password}",
      "POSTGRES_APP_PASSWORD=${var.postgres_app_password}",
      "NETMAPPER_JWT_SECRET=${var.netmapper_jwt_secret}",
      "NETMAPPER_ENCRYPTION_KEY=${var.netmapper_encryption_key}",
      "NETMAPPER_COOKIE_SECURE=${var.cookie_secure}",
      "NETMAPPER_BASE_URL=${local.base_url}",
      "NETMAPPER_SERVER_NAMES='${var.server_names}'",
      "NETMAPPER_TRUSTED_PROXY=${var.trusted_proxy}",
    ],
    local.https ? [
      "DOMAIN_NAME=${var.domain_name}",
      "LETSENCRYPT_EMAIL=${var.letsencrypt_email}",
    ] : [],
    [""],
  ))

  bootstrap_conf = <<-EOT
    NETMAPPER_PG_DEVICE=${local.pg_volume ? hcloud_volume.pgdata[0].linux_device : ""}
    NETMAPPER_HTTPS=${local.https}
  EOT

  # Puts the named volume pg18_data of docker-compose.yml on the Hetzner
  # volume. From 0.2.0 the database uses pg18_data (PostgreSQL 18, mounted at
  # /var/lib/postgresql); the 0.1.x volume pg_data is no longer in the compose
  # file, so an overlay for pg_data would leave the data on the root disk.
  pgdata_compose = <<-EOT
    # Written by the NETMapper Hetzner Terraform module: the PostgreSQL data
    # lives on the Hetzner volume mounted at /mnt/netmapper-pgdata.
    volumes:
      pg18_data:
        driver: local
        driver_opts:
          type: none
          o: bind
          device: /mnt/netmapper-pgdata/data
  EOT

  certbot_service = <<-EOT
    [Unit]
    Description=Renew the NETMapper TLS certificate
    After=docker.service
    Requires=docker.service

    [Service]
    Type=oneshot
    WorkingDirectory=/opt/netmapper
    ExecStart=/bin/sh -c 'docker compose run --rm certbot renew --quiet && docker compose exec -T nginx nginx -s reload'
  EOT

  certbot_timer = <<-EOT
    [Unit]
    Description=Daily renewal of the NETMapper TLS certificate

    [Timer]
    OnCalendar=daily
    RandomizedDelaySec=1h
    Persistent=true

    [Install]
    WantedBy=timers.target
  EOT

  repo_root = "${path.module}/../.."

  # The database role scripts are built into the NETMapper database image,
  # so only the compose files come from the repository.
  cloud_init_files = concat(
    [
      { path = "/opt/netmapper/.env", permissions = "0600", content = local.env_file },
      { path = "/opt/netmapper/bootstrap.conf", permissions = "0600", content = local.bootstrap_conf },
      { path = "/opt/netmapper/bootstrap.sh", permissions = "0700", content = file("${path.module}/bootstrap.sh") },
      { path = "/opt/netmapper/docker-compose.yml", permissions = "0644", content = file("${local.repo_root}/docker-compose.yml") },
    ],
    local.https ? [
      { path = "/opt/netmapper/docker-compose.https.yml", permissions = "0644", content = file("${local.repo_root}/docker-compose.https.yml") },
      { path = "/etc/systemd/system/netmapper-certbot-renew.service", permissions = "0644", content = local.certbot_service },
      { path = "/etc/systemd/system/netmapper-certbot-renew.timer", permissions = "0644", content = local.certbot_timer },
    ] : [],
    local.pg_volume ? [
      { path = "/opt/netmapper/docker-compose.pgdata.yml", permissions = "0644", content = local.pgdata_compose },
    ] : [],
  )

  user_data = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    hostname = var.name
    # Root's keys come from the Hetzner SSH keys (ssh_keys on the server).
    ssh_authorized_keys = []
    files = [for f in local.cloud_init_files : {
      path        = f.path
      permissions = f.permissions
      content     = base64gzip(f.content)
    }]
  })

  ssh_key_ids = concat(
    var.ssh_public_key != "" ? [hcloud_ssh_key.admin[0].id] : [],
    var.ssh_key_ids,
  )
}

# --- Optional SSH key --------------------------------------------------------

resource "hcloud_ssh_key" "admin" {
  count      = var.ssh_public_key != "" ? 1 : 0
  name       = "${var.name}-admin"
  public_key = var.ssh_public_key
  labels     = var.labels
}

# --- Optional IPv4 primary IP ------------------------------------------------

resource "hcloud_primary_ip" "ipv4" {
  count             = var.create_primary_ip ? 1 : 0
  name              = "${var.name}-ipv4"
  type              = "ipv4"
  location          = var.location
  auto_delete       = false
  delete_protection = var.delete_protection
  labels            = var.labels
}

# --- Optional volume for the PostgreSQL data ---------------------------------

resource "hcloud_volume" "pgdata" {
  count             = local.pg_volume ? 1 : 0
  name              = "${var.name}-pgdata"
  size              = var.postgres_volume_size_gb
  location          = var.location
  format            = "ext4"
  delete_protection = var.delete_protection
  labels            = var.labels
}

# --- Firewall ----------------------------------------------------------------

resource "hcloud_firewall" "main" {
  name   = var.name
  labels = var.labels

  rule {
    description = "SSH from admin"
    direction   = "in"
    protocol    = "tcp"
    port        = "22"
    source_ips  = var.admin_cidrs
  }

  rule {
    description = "HTTP: the app, or the ACME challenge and the redirect to HTTPS"
    direction   = "in"
    protocol    = "tcp"
    port        = "80"
    source_ips  = var.client_cidrs
  }

  rule {
    description = "HTTPS (docker-compose.https.yml)"
    direction   = "in"
    protocol    = "tcp"
    port        = "443"
    source_ips  = var.client_cidrs
  }
}

# --- Server ------------------------------------------------------------------

resource "hcloud_server" "main" {
  name               = var.name
  server_type        = var.server_type
  image              = var.image
  location           = var.location
  ssh_keys           = local.ssh_key_ids
  firewall_ids       = [hcloud_firewall.main.id]
  user_data          = local.user_data
  delete_protection  = var.delete_protection
  rebuild_protection = var.delete_protection
  labels             = var.labels

  public_net {
    ipv4_enabled = true
    ipv4         = var.create_primary_ip ? hcloud_primary_ip.ipv4[0].id : null
    ipv6_enabled = true
  }

  lifecycle {
    # user_data holds the secrets and the image version. Without this, a
    # changed secret or version replaces the server (and its local data).
    # Change them in /opt/netmapper/.env instead (README.md).
    ignore_changes = [user_data, image, ssh_keys]

    precondition {
      condition     = length(local.ssh_key_ids) > 0
      error_message = "Set ssh_public_key or ssh_key_ids: without an SSH key, Hetzner emails a root password instead."
    }

    precondition {
      condition     = length(local.user_data) <= 32768
      error_message = "The rendered cloud-init user_data is larger than 32 KiB, the Hetzner limit."
    }
  }
}

resource "hcloud_volume_attachment" "pgdata" {
  count     = local.pg_volume ? 1 : 0
  volume_id = hcloud_volume.pgdata[0].id
  server_id = hcloud_server.main.id
  # bootstrap.sh mounts the volume itself, before the stack starts.
  automount = false
}
