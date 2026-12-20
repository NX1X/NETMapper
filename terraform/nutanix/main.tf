# -----------------------------------------------------------------------------
# NETMapper - Nutanix AHV starter Terraform module (BETA, from 0.2.0)
# Provider: nutanix/nutanix 2.5.1, through Prism Central
# STARTER TEMPLATE - review and harden before production use.
# -----------------------------------------------------------------------------
#
# What this module provisions:
#   - one nutanix_virtual_machine, cloned from a Debian or Ubuntu cloud image
#     that you uploaded to Prism Central. It runs the release Docker Compose
#     stack: PostgreSQL 16, backend, frontend, and with domain_name the HTTPS
#     overlay (nginx + certbot).
#
# No firewall resource: Nutanix Flow microsegmentation needs categories and
# a security policy that depend on your Flow setup. README.md lists the
# network rules to put in place (Flow, or the firewall in front of the
# subnet).
#
# Guest customization (cloud-init, cloud-init.yaml.tftpl) writes the files
# below to /opt/netmapper and runs bootstrap.sh, which installs Docker from
# the official Docker apt repository and starts the stack:
#   - docker-compose.yml and docker-compose.https.yml from this repository
#     (the module needs a checkout of the full repository). The stack is the
#     same as a Docker Compose install: NETMAPPER_ENV=production, frontend
#     nginx on container port 8080, and the NETMapper database image, which
#     creates the owner and runtime database roles itself;
#   - .env with the release version, the three image digests and the secrets.
#
# The VM ignores later changes to the cloud-init data (lifecycle below):
# changing a secret or the image version in Terraform does not touch the VM.
# Change them in /opt/netmapper/.env on the VM (README.md).
# -----------------------------------------------------------------------------

locals {
  # Image references are "<repository>:<tag>@sha256:<digest>". Split on the
  # last ":" before "@": docker-compose.yml takes the version and the three
  # digests separately (NETMAPPER_VERSION, NETMAPPER_*_DIGEST).
  image_regex          = "^(.+):([^:@/]+)@(sha256:[0-9a-f]{64})$"
  backend_image_parts  = regex(local.image_regex, var.backend_image)
  frontend_image_parts = regex(local.image_regex, var.frontend_image)
  postgres_image_parts = regex(local.image_regex, var.postgres_image)

  https    = var.domain_name != ""
  base_url = var.base_url != "" ? var.base_url : (local.https ? "https://${var.domain_name}" : "")

  compose_files = concat(
    ["docker-compose.yml"],
    local.https ? ["docker-compose.https.yml"] : [],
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

  # No separate data volume on Nutanix: the PostgreSQL data stays on the
  # system disk (disk_size_gb).
  bootstrap_conf = <<-EOT
    NETMAPPER_PG_DEVICE=
    NETMAPPER_HTTPS=${local.https}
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
  )

  user_data = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    hostname            = var.name
    ssh_authorized_keys = var.ssh_authorized_keys
    files = [for f in local.cloud_init_files : {
      path        = f.path
      permissions = f.permissions
      content     = base64gzip(f.content)
    }]
  })

  vm_ip = try(nutanix_virtual_machine.main.nic_list_status[0].ip_endpoint_list[0].ip, "")
}

resource "nutanix_virtual_machine" "main" {
  name         = var.name
  description  = "NETMapper (Terraform, terraform/nutanix)"
  cluster_uuid = var.cluster_uuid

  num_sockets          = var.num_sockets
  num_vcpus_per_socket = var.num_vcpus_per_socket
  memory_size_mib      = var.memory_mib
  power_state          = "ON"

  # System disk: a clone of the cloud image, grown to disk_size_gb.
  disk_list {
    data_source_reference = {
      kind = "image"
      uuid = var.image_uuid
    }
    disk_size_mib = var.disk_size_gb * 1024

    device_properties {
      device_type = "DISK"
      disk_address = {
        adapter_type = "SCSI"
        device_index = "0"
      }
    }
  }

  nic_list {
    subnet_uuid = var.subnet_uuid

    dynamic "ip_endpoint_list" {
      for_each = var.static_ip != "" ? [var.static_ip] : []
      content {
        ip   = ip_endpoint_list.value
        type = "ASSIGNED"
      }
    }
  }

  # The provider attaches the cloud-init data as a CD-ROM (config drive).
  guest_customization_cloud_init_user_data = base64encode(local.user_data)

  lifecycle {
    # The cloud-init data holds the secrets and the image version. Changes
    # after the first apply are ignored; change /opt/netmapper/.env on the VM
    # instead (README.md).
    ignore_changes = [guest_customization_cloud_init_user_data]
  }
}
