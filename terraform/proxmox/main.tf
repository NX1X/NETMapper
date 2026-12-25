# -----------------------------------------------------------------------------
# NETMapper - Proxmox VE starter Terraform module
# Provider: bpg/proxmox ~> 0.50 (community fork, actively maintained)
# STARTER TEMPLATE - review and harden before production use.
# Cost: $0 (self-hosted).
# -----------------------------------------------------------------------------
#
# Prerequisites:
# - Proxmox VE 8.x with the bpg/proxmox API user configured.
# - Debian 12 LXC template downloaded to Proxmox local storage
#   (see README for download command).
# - SSH agent running with a key trusted by var.proxmox_ssh_user.
#
# Architecture:
# - Container 200 (backend):  FastAPI + Uvicorn. Docker pulls
#                             nx1x/netmapper-backend from Docker Hub.
# - Container 201 (frontend): nginx-unprivileged serving the React SPA on
#                             container port 8080, published as port 80.
#                             Docker pulls nx1x/netmapper-frontend.
# - Container 202 (postgres): PostgreSQL 18 from the PGDG apt repository
#                             (Debian 12 itself ships PostgreSQL 15), the
#                             same major version as Compose and Helm.
#
# All three containers are on the same bridge (var.network_bridge) and
# communicate over their static IPs. The frontend image proxies the API
# paths to the host name `backend` on port 8000; the frontend container gets
# `--add-host backend:<backend IP>` so that name resolves. The frontend LXC
# container's IP is the entry point for users; put a TLS reverse proxy /
# firewall in front of it.
# -----------------------------------------------------------------------------

locals {
  # Addresses without the CIDR prefix length.
  backend_host  = split("/", var.backend_ip)[0]
  frontend_host = split("/", var.frontend_ip)[0]
  postgres_host = split("/", var.postgres_ip)[0]

  # Two database roles, no superuser for the app:
  #   - netmapper_owner owns the database and the schema and runs the
  #     migrations (DATABASE_MIGRATION_URL).
  #   - netmapper_app is the runtime role (DATABASE_URL): SELECT, INSERT,
  #     UPDATE and DELETE on tables, USAGE and SELECT on sequences, through
  #     default privileges. No CREATE, no DROP.
  # The SQL in postgres_startup follows deploy/postgres-init/ (same role
  # design). Passwords are URL-encoded so special characters do not break
  # the URL. sslmode=require: the PostgreSQL container gets a self-signed
  # certificate, so the traffic is encrypted (the certificate is not
  # verified).
  database_url           = "postgresql+psycopg://netmapper_app:${urlencode(var.postgres_app_password)}@${local.postgres_host}:5432/netmapper?sslmode=require"
  database_migration_url = "postgresql+psycopg://netmapper_owner:${urlencode(var.postgres_owner_password)}@${local.postgres_host}:5432/netmapper?sslmode=require"

  # The same passwords as SQL string literals (single quotes doubled).
  owner_password_sql = replace(var.postgres_owner_password, "'", "''")
  app_password_sql   = replace(var.postgres_app_password, "'", "''")

  # Comma-separated source lists for the Proxmox firewall rules.
  admin_sources  = join(",", var.admin_cidrs)
  client_sources = join(",", var.client_cidrs)

  # Optional Docker Hub login (the Core images are public).
  docker_login = var.dockerhub_username != "" ? "printf '%s' '${var.dockerhub_token}' | docker login -u '${var.dockerhub_username}' --password-stdin" : "true"

  # Startup scripts, run over SSH by the remote-exec provisioners below.
  # Heredocs inside the scripts are quoted ('EOF', 'SQL'), so the shell
  # does not expand "$" in secrets.
  backend_startup = <<-SCRIPT
    #!/bin/bash
    set -euo pipefail
    apt-get update -qq
    apt-get install -y -qq docker.io curl
    systemctl enable docker && systemctl start docker
    ${local.docker_login}
    docker pull "${var.backend_image}"
    install -m 0600 /dev/null /etc/netmapper-backend.env
    cat > /etc/netmapper-backend.env <<'EOF'
    NETMAPPER_ENV=production
    NETMAPPER_COOKIE_SECURE=${var.cookie_secure}
    DATABASE_URL=${local.database_url}
    DATABASE_MIGRATION_URL=${local.database_migration_url}
    NETMAPPER_ENCRYPTION_KEY=${var.netmapper_encryption_key}
    NETMAPPER_JWT_SECRET=${var.netmapper_jwt_secret}
    NETMAPPER_BASE_URL=${var.base_url}
    NETMAPPER_FORWARDED_ALLOW_IPS=${local.frontend_host}
    EOF
    # Port 8000 is published on the container address only. The Proxmox
    # firewall rules below let only the frontend container reach it.
    docker run -d \
      --name netmapper-backend \
      --restart unless-stopped \
      --env-file /etc/netmapper-backend.env \
      -p ${local.backend_host}:8000:8000 \
      "${var.backend_image}"
  SCRIPT

  frontend_startup = <<-SCRIPT
    #!/bin/bash
    set -euo pipefail
    apt-get update -qq
    apt-get install -y -qq docker.io
    systemctl enable docker && systemctl start docker
    ${local.docker_login}
    docker pull "${var.frontend_image}"
    docker run -d \
      --name netmapper-frontend \
      --restart unless-stopped \
      --add-host "backend:${local.backend_host}" \
      -p 80:8080 \
      "${var.frontend_image}"
  SCRIPT

  postgres_startup = <<-SCRIPT
    #!/bin/bash
    set -euo pipefail
    apt-get update -qq
    apt-get install -y -qq curl ca-certificates
    install -d /usr/share/postgresql-common/pgdg
    curl -fsSL -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc \
      https://www.postgresql.org/media/keys/ACCC4CF8.asc
    echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt bookworm-pgdg main" \
      > /etc/apt/sources.list.d/pgdg.list
    apt-get update -qq
    apt-get install -y -qq postgresql-18 openssl
    systemctl enable postgresql && systemctl start postgresql
    # The two roles and the grants (see the comment on database_url above).
    su - postgres -c 'psql -v ON_ERROR_STOP=1' <<'SQL'
    CREATE ROLE netmapper_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '${local.owner_password_sql}';
    CREATE ROLE netmapper_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '${local.app_password_sql}';
    CREATE DATABASE netmapper OWNER netmapper_owner;
    REVOKE ALL ON DATABASE netmapper FROM PUBLIC;
    GRANT CONNECT ON DATABASE netmapper TO netmapper_app;
    \connect netmapper
    ALTER SCHEMA public OWNER TO netmapper_owner;
    REVOKE CREATE ON SCHEMA public FROM PUBLIC;
    GRANT USAGE ON SCHEMA public TO netmapper_app;
    SET ROLE netmapper_owner;
    ALTER DEFAULT PRIVILEGES FOR ROLE netmapper_owner IN SCHEMA public
      GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO netmapper_app;
    ALTER DEFAULT PRIVILEGES FOR ROLE netmapper_owner IN SCHEMA public
      GRANT USAGE, SELECT ON SEQUENCES TO netmapper_app;
    RESET ROLE;
    SQL
    # TLS with a self-signed certificate, so the backend can connect with
    # sslmode=require.
    tls=/etc/postgresql/18/main/tls
    install -d -m 0700 -o postgres -g postgres "$tls"
    openssl req -x509 -newkey rsa:3072 -nodes -days 3650 \
      -subj "/CN=netmapper-postgres" \
      -keyout "$tls/server.key" -out "$tls/server.crt" 2>/dev/null
    chown postgres:postgres "$tls/server.key" "$tls/server.crt"
    chmod 0600 "$tls/server.key"
    cat >> /etc/postgresql/18/main/postgresql.conf <<EOF
    listen_addresses = '${local.postgres_host}'
    ssl = on
    ssl_cert_file = '$tls/server.crt'
    ssl_key_file = '$tls/server.key'
    EOF
    # Only the two NETMapper roles, only from the backend container, only
    # over TLS.
    echo "hostssl netmapper netmapper_owner,netmapper_app ${local.backend_host}/32 scram-sha-256" \
      >> /etc/postgresql/18/main/pg_hba.conf
    systemctl restart postgresql
  SCRIPT
}

# --- PostgreSQL LXC container ------------------------------------------------

resource "proxmox_virtual_environment_container" "postgres" {
  node_name = var.proxmox_node
  vm_id     = var.postgres_vmid

  description = "NETMapper - PostgreSQL 18 database server"

  unprivileged = var.lxc_unprivileged
  started      = true

  cpu {
    cores = var.postgres_cores
  }

  memory {
    dedicated = var.postgres_memory_mb
  }

  operating_system {
    template_file_id = var.lxc_template_file_id
    type             = "debian"
  }

  disk {
    datastore_id = var.storage_pool
    size         = 8 # GB; enough for PostgreSQL data at typical NETMapper scale
  }

  network_interface {
    name     = "eth0"
    bridge   = var.network_bridge
    firewall = true # rules: "Proxmox firewall" section below
  }

  initialization {
    hostname = "netmapper-postgres"

    ip_config {
      ipv4 {
        address = var.postgres_ip
        gateway = var.gateway
      }
    }

    dns {
      servers = var.dns_servers
    }

    user_account {
      # Root SSH keys. The remote-exec provisioners below log in as root
      # with these keys (through your SSH agent) to run the startup scripts.
      keys = var.ssh_public_keys
    }
  }

  tags = ["netmapper", "postgres", "terraform"]
}

# --- Proxmox firewall ---------------------------------------------------------
#
# Inbound policy DROP on every container, then only:
#   - SSH (22) from var.admin_cidrs, for the provisioners and for you;
#   - PostgreSQL (5432) from the backend container only;
#   - the backend API (8000) from the frontend container only;
#   - the app (80) on the frontend container from var.client_cidrs.
# Outbound stays open (apt and Docker Hub pulls).
#
# WARNING: Proxmox applies these rules only when the firewall is also on at
# the datacenter level (Datacenter > Firewall > Options > Firewall: Yes).
# It is off by default. This module does not turn it on, because that
# changes the whole cluster. Without it, every port above is open to the
# bridge. See README.md.

# One options and one rules resource per container, so each provisioner
# below waits only for the SSH rule of its own container.

resource "proxmox_virtual_environment_firewall_options" "postgres" {
  node_name     = var.proxmox_node
  container_id  = proxmox_virtual_environment_container.postgres.vm_id
  enabled       = true
  input_policy  = "DROP"
  output_policy = "ACCEPT"
}

resource "proxmox_virtual_environment_firewall_rules" "postgres" {
  node_name    = var.proxmox_node
  container_id = proxmox_virtual_environment_container.postgres.vm_id

  rule {
    type    = "in"
    action  = "ACCEPT"
    proto   = "tcp"
    dport   = "22"
    source  = local.admin_sources
    comment = "SSH from admin"
  }

  rule {
    type    = "in"
    action  = "ACCEPT"
    proto   = "tcp"
    dport   = "5432"
    source  = local.backend_host
    comment = "PostgreSQL from the NETMapper backend only"
  }

  depends_on = [proxmox_virtual_environment_firewall_options.postgres]
}

resource "null_resource" "postgres_init" {
  triggers = {
    container_id = proxmox_virtual_environment_container.postgres.id
  }

  provisioner "remote-exec" {
    inline = [local.postgres_startup]

    connection {
      type    = "ssh"
      host    = local.postgres_host
      user    = "root"
      agent   = true
      timeout = "5m"
    }
  }

  depends_on = [
    proxmox_virtual_environment_container.postgres,
    proxmox_virtual_environment_firewall_rules.postgres,
  ]
}

# --- Backend LXC container ---------------------------------------------------

resource "proxmox_virtual_environment_container" "backend" {
  node_name = var.proxmox_node
  vm_id     = var.backend_vmid

  description = "NETMapper - FastAPI backend"

  unprivileged = false # Docker-in-LXC requires privileged or nested mode; operator may switch to true with nesting enabled.
  started      = true

  features {
    nesting = true # Required for Docker-in-LXC
  }

  cpu {
    cores = var.backend_cores
  }

  memory {
    dedicated = var.backend_memory_mb
  }

  operating_system {
    template_file_id = var.lxc_template_file_id
    type             = "debian"
  }

  disk {
    datastore_id = var.storage_pool
    size         = 8 # GB
  }

  network_interface {
    name     = "eth0"
    bridge   = var.network_bridge
    firewall = true # rules: "Proxmox firewall" section below
  }

  initialization {
    hostname = "netmapper-backend"

    ip_config {
      ipv4 {
        address = var.backend_ip
        gateway = var.gateway
      }
    }

    dns {
      servers = var.dns_servers
    }

    user_account {
      keys = var.ssh_public_keys
    }
  }

  tags = ["netmapper", "backend", "terraform"]

  depends_on = [null_resource.postgres_init]
}

resource "proxmox_virtual_environment_firewall_options" "backend" {
  node_name     = var.proxmox_node
  container_id  = proxmox_virtual_environment_container.backend.vm_id
  enabled       = true
  input_policy  = "DROP"
  output_policy = "ACCEPT"
}

resource "proxmox_virtual_environment_firewall_rules" "backend" {
  node_name    = var.proxmox_node
  container_id = proxmox_virtual_environment_container.backend.vm_id

  rule {
    type    = "in"
    action  = "ACCEPT"
    proto   = "tcp"
    dport   = "22"
    source  = local.admin_sources
    comment = "SSH from admin"
  }

  rule {
    type    = "in"
    action  = "ACCEPT"
    proto   = "tcp"
    dport   = "8000"
    source  = local.frontend_host
    comment = "Backend API from the NETMapper frontend only"
  }

  depends_on = [proxmox_virtual_environment_firewall_options.backend]
}

resource "null_resource" "backend_init" {
  triggers = {
    container_id = proxmox_virtual_environment_container.backend.id
  }

  provisioner "remote-exec" {
    inline = [local.backend_startup]

    connection {
      type    = "ssh"
      host    = local.backend_host
      user    = "root"
      agent   = true
      timeout = "10m"
    }
  }

  depends_on = [
    proxmox_virtual_environment_container.backend,
    proxmox_virtual_environment_firewall_rules.backend,
  ]
}

# --- Frontend LXC container --------------------------------------------------

resource "proxmox_virtual_environment_container" "frontend" {
  node_name = var.proxmox_node
  vm_id     = var.frontend_vmid

  description = "NETMapper - React frontend (nginx-unprivileged, port 8080 published as 80)"

  unprivileged = false # Docker-in-LXC; see note on backend container above.
  started      = true

  features {
    nesting = true
  }

  cpu {
    cores = var.frontend_cores
  }

  memory {
    dedicated = var.frontend_memory_mb
  }

  operating_system {
    template_file_id = var.lxc_template_file_id
    type             = "debian"
  }

  disk {
    datastore_id = var.storage_pool
    size         = 4 # GB
  }

  network_interface {
    name     = "eth0"
    bridge   = var.network_bridge
    firewall = true # rules: "Proxmox firewall" section below
  }

  initialization {
    hostname = "netmapper-frontend"

    ip_config {
      ipv4 {
        address = var.frontend_ip
        gateway = var.gateway
      }
    }

    dns {
      servers = var.dns_servers
    }

    user_account {
      keys = var.ssh_public_keys
    }
  }

  tags = ["netmapper", "frontend", "terraform"]

  depends_on = [null_resource.backend_init]
}

resource "proxmox_virtual_environment_firewall_options" "frontend" {
  node_name     = var.proxmox_node
  container_id  = proxmox_virtual_environment_container.frontend.vm_id
  enabled       = true
  input_policy  = "DROP"
  output_policy = "ACCEPT"
}

resource "proxmox_virtual_environment_firewall_rules" "frontend" {
  node_name    = var.proxmox_node
  container_id = proxmox_virtual_environment_container.frontend.vm_id

  rule {
    type    = "in"
    action  = "ACCEPT"
    proto   = "tcp"
    dport   = "22"
    source  = local.admin_sources
    comment = "SSH from admin"
  }

  rule {
    type    = "in"
    action  = "ACCEPT"
    proto   = "tcp"
    dport   = "80"
    source  = local.client_sources
    comment = "NETMapper app from clients"
  }

  depends_on = [proxmox_virtual_environment_firewall_options.frontend]
}

resource "null_resource" "frontend_init" {
  triggers = {
    container_id = proxmox_virtual_environment_container.frontend.id
  }

  provisioner "remote-exec" {
    inline = [local.frontend_startup]

    connection {
      type    = "ssh"
      host    = local.frontend_host
      user    = "root"
      agent   = true
      timeout = "10m"
    }
  }

  depends_on = [
    proxmox_virtual_environment_container.frontend,
    proxmox_virtual_environment_firewall_rules.frontend,
  ]
}
