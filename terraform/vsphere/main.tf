# NETMapper - VMware vSphere starter module
#
# STARTER TEMPLATE - not a VMware Validated Design or VCF deployment.
# Production deployments should harden this configuration as noted in
# the "Production hardening" section of README.md.
#
# What this module provisions:
#   3 VMs cloned from a Debian 12 cloud-init template:
#     - netmapper-backend  (Docker; a systemd unit runs the backend image on
#                           port 8000 with NETMAPPER_ENV=production)
#     - netmapper-frontend (Docker; a systemd unit runs the frontend image,
#                           container port 8080 published as port 80, with
#                           `--add-host backend:<backend VM IP>`)
#     - netmapper-postgres (PostgreSQL 18 from the PGDG apt repo; creates the
#                           netmapper DB, an owner role for the migrations
#                           and a runtime role for the app; TLS on)
#
#   The frontend image proxies the API paths to the host name `backend` on
#   port 8000. The VM IPs come from DHCP, so they are not known when the
#   cloud-init data is rendered: the post_apply_checklist output fills them
#   in after apply.
#
# Prerequisites:
#   - vSphere 7+ vCenter accessible from the Terraform host
#   - A pre-built Debian 12 cloud-init-compatible VM template in the vCenter inventory
#     (see README for how to build this from the Debian generic cloud image)
#   - A network port group with DHCP or assignable static IPs
#   - Datastore with >= 120 GB free (3 x 40 GB OS disks)
#
# NOTE: This module does NOT provision a managed PostgreSQL service.
#   The operator is responsible for backup, replication, and upgrades
#   of the postgres VM. See README for guidance.

locals {
  prefix = var.app_name
}

# ---------------------------------------------------------------------------
# Data sources
# ---------------------------------------------------------------------------

data "vsphere_datacenter" "main" {
  name = var.vsphere_datacenter
}

data "vsphere_compute_cluster" "main" {
  name          = var.vsphere_cluster
  datacenter_id = data.vsphere_datacenter.main.id
}

data "vsphere_datastore" "main" {
  name          = var.vsphere_datastore
  datacenter_id = data.vsphere_datacenter.main.id
}

data "vsphere_network" "main" {
  name          = var.vsphere_network
  datacenter_id = data.vsphere_datacenter.main.id
}

data "vsphere_virtual_machine" "template" {
  name          = var.vm_template_name
  datacenter_id = data.vsphere_datacenter.main.id
}

# ---------------------------------------------------------------------------
# cloud-init user_data templates
# ---------------------------------------------------------------------------

locals {
  # Two database roles, no superuser for the app (the same design as
  # deploy/postgres-init/ for Docker Compose):
  #   - netmapper_owner owns the database and the schema and runs the
  #     migrations (DATABASE_MIGRATION_URL).
  #   - netmapper_app is the runtime role (DATABASE_URL): SELECT, INSERT,
  #     UPDATE and DELETE on tables, USAGE and SELECT on sequences, through
  #     default privileges. No CREATE, no DROP.
  # Passwords are URL-encoded in the URLs, and their single quotes are
  # doubled for the SQL literals.
  owner_password_url = urlencode(var.postgres_owner_password)
  owner_password_sql = replace(var.postgres_owner_password, "'", "''")
  app_password_url   = urlencode(var.postgres_app_password)
  app_password_sql   = replace(var.postgres_app_password, "'", "''")

  # cloud-init for the backend VM.
  # Docker runs the image directly from a systemd unit (Debian 12 has no
  # docker-compose-plugin package). POSTGRES_IP_PLACEHOLDER is replaced
  # after apply (see the post_apply_checklist output).
  backend_userdata = <<-CLOUDINIT
    #cloud-config
    package_update: true
    package_upgrade: false
    packages:
      - docker.io
      - curl

    users:
      - name: netmapper
        sudo: "ALL=(ALL) NOPASSWD:ALL"
        shell: /bin/bash
        ssh_authorized_keys:
          - ${var.ssh_public_key}

    write_files:
      - path: /etc/netmapper/backend.env
        permissions: "0600"
        content: |
          NETMAPPER_ENV=production
          NETMAPPER_COOKIE_SECURE=${var.cookie_secure}
          NETMAPPER_SECRETS_PROVIDER=env
          DATABASE_URL=postgresql+psycopg://netmapper_app:${local.app_password_url}@POSTGRES_IP_PLACEHOLDER:5432/netmapper?sslmode=require
          DATABASE_MIGRATION_URL=postgresql+psycopg://netmapper_owner:${local.owner_password_url}@POSTGRES_IP_PLACEHOLDER:5432/netmapper?sslmode=require
          NETMAPPER_ENCRYPTION_KEY=${var.netmapper_encryption_key}
          NETMAPPER_JWT_SECRET=${var.netmapper_jwt_secret}
          NETMAPPER_BASE_URL=${var.base_url}
          NETMAPPER_FORWARDED_ALLOW_IPS=FRONTEND_IP_PLACEHOLDER

      - path: /etc/systemd/system/netmapper-backend.service
        content: |
          [Unit]
          Description=NETMapper Backend
          After=docker.service network-online.target
          Requires=docker.service

          [Service]
          ExecStartPre=-/usr/bin/docker rm -f netmapper-backend
          ExecStart=/usr/bin/docker run --rm --name netmapper-backend --env-file /etc/netmapper/backend.env -p 8000:8000 ${var.backend_image}
          ExecStop=/usr/bin/docker stop netmapper-backend
          Restart=always
          RestartSec=10

          [Install]
          WantedBy=multi-user.target

    runcmd:
      - systemctl enable --now docker
      - systemctl daemon-reload
      - systemctl enable --now netmapper-backend
  CLOUDINIT

  # cloud-init for the frontend VM.
  # The frontend image runs nginx-unprivileged on container port 8080 and
  # proxies the API paths to `backend:8000`. `--add-host` maps that name
  # to the backend VM IP. BACKEND_IP_PLACEHOLDER is replaced after apply
  # (see the post_apply_checklist output). "$${BACKEND_IP}" is escaped so
  # that systemd, not Terraform, expands it.
  frontend_userdata = <<-CLOUDINIT
    #cloud-config
    package_update: true
    package_upgrade: false
    packages:
      - docker.io
      - curl

    users:
      - name: netmapper
        sudo: "ALL=(ALL) NOPASSWD:ALL"
        shell: /bin/bash
        ssh_authorized_keys:
          - ${var.ssh_public_key}

    write_files:
      - path: /etc/netmapper/frontend.env
        permissions: "0644"
        content: |
          BACKEND_IP=BACKEND_IP_PLACEHOLDER

      - path: /etc/systemd/system/netmapper-frontend.service
        content: |
          [Unit]
          Description=NETMapper Frontend
          After=docker.service network-online.target
          Requires=docker.service

          [Service]
          EnvironmentFile=/etc/netmapper/frontend.env
          ExecStartPre=-/usr/bin/docker rm -f netmapper-frontend
          ExecStart=/usr/bin/docker run --rm --name netmapper-frontend --add-host backend:$${BACKEND_IP} -p 80:8080 ${var.frontend_image}
          ExecStop=/usr/bin/docker stop netmapper-frontend
          Restart=always
          RestartSec=10

          [Install]
          WantedBy=multi-user.target

    runcmd:
      - systemctl enable --now docker
      - systemctl daemon-reload
      - systemctl enable netmapper-frontend
  CLOUDINIT

  # cloud-init for the postgres VM
  postgres_userdata = <<-CLOUDINIT
    #cloud-config
    package_update: true
    package_upgrade: false

    users:
      - name: netmapper
        sudo: "ALL=(ALL) NOPASSWD:ALL"
        shell: /bin/bash
        ssh_authorized_keys:
          - ${var.ssh_public_key}

    write_files:
      - path: /root/netmapper-init.sql
        permissions: "0600"
        content: |
          \set ON_ERROR_STOP on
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
          ALTER DEFAULT PRIVILEGES FOR ROLE netmapper_owner IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO netmapper_app;
          ALTER DEFAULT PRIVILEGES FOR ROLE netmapper_owner IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO netmapper_app;
          RESET ROLE;

    # Install PostgreSQL 18, the major version of Compose and Helm, from
    # the official PGDG apt repo (Debian 12 itself ships PostgreSQL 15).
    runcmd:
      - apt-get install -y curl ca-certificates
      - install -d /usr/share/postgresql-common/pgdg
      - curl -fsSL -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc https://www.postgresql.org/media/keys/ACCC4CF8.asc
      - echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt bookworm-pgdg main" > /etc/apt/sources.list.d/pgdg.list
      - apt-get update -q
      - apt-get install -y postgresql-18 openssl
      - systemctl enable --now postgresql
      - su - postgres -c psql < /root/netmapper-init.sql
      - rm -f /root/netmapper-init.sql
      - |
        # TLS with a self-signed certificate, so the backend connects with
        # sslmode=require (encrypted; the certificate is not verified).
        tls=/etc/postgresql/18/main/tls
        install -d -m 0700 -o postgres -g postgres "$tls"
        openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=netmapper-postgres" -keyout "$tls/server.key" -out "$tls/server.crt" 2>/dev/null
        chown postgres:postgres "$tls/server.key" "$tls/server.crt"
        chmod 0600 "$tls/server.key"
        # listen_addresses is '*' because the VM IP comes from DHCP and is
        # not known here. pg_hba.conf limits who may log in: only the two
        # NETMapper roles, only from var.postgres_allowed_cidr, only over TLS.
        # Restrict port 5432 further with a firewall (see README.md).
        echo "hostssl netmapper netmapper_owner,netmapper_app ${var.postgres_allowed_cidr} scram-sha-256" >> /etc/postgresql/18/main/pg_hba.conf
        {
          echo "listen_addresses = '*'"
          echo "ssl = on"
          echo "ssl_cert_file = '$tls/server.crt'"
          echo "ssl_key_file = '$tls/server.key'"
        } >> /etc/postgresql/18/main/postgresql.conf
        systemctl restart postgresql
  CLOUDINIT
}

# ---------------------------------------------------------------------------
# backend VM
# ---------------------------------------------------------------------------

resource "vsphere_virtual_machine" "backend" {
  name             = "${local.prefix}-backend"
  resource_pool_id = data.vsphere_compute_cluster.main.resource_pool_id
  datastore_id     = data.vsphere_datastore.main.id

  num_cpus = var.backend_vm_cpu
  memory   = var.backend_vm_memory_mb
  guest_id = data.vsphere_virtual_machine.template.guest_id

  network_interface {
    network_id = data.vsphere_network.main.id
  }

  disk {
    label            = "disk0"
    size             = var.vm_disk_gb
    eagerly_scrub    = false
    thin_provisioned = true
  }

  clone {
    template_uuid = data.vsphere_virtual_machine.template.id

    customize {
      linux_options {
        host_name = "${local.prefix}-backend"
        domain    = "local"
      }

      network_interface {}
    }
  }

  extra_config = {
    "guestinfo.userdata"          = base64encode(local.backend_userdata)
    "guestinfo.userdata.encoding" = "base64"
    "guestinfo.metadata"          = base64encode(jsonencode({ "local-hostname" = "${local.prefix}-backend" }))
    "guestinfo.metadata.encoding" = "base64"
  }
}

# ---------------------------------------------------------------------------
# frontend VM
# ---------------------------------------------------------------------------

resource "vsphere_virtual_machine" "frontend" {
  name             = "${local.prefix}-frontend"
  resource_pool_id = data.vsphere_compute_cluster.main.resource_pool_id
  datastore_id     = data.vsphere_datastore.main.id

  num_cpus = var.frontend_vm_cpu
  memory   = var.frontend_vm_memory_mb
  guest_id = data.vsphere_virtual_machine.template.guest_id

  network_interface {
    network_id = data.vsphere_network.main.id
  }

  disk {
    label            = "disk0"
    size             = var.vm_disk_gb
    eagerly_scrub    = false
    thin_provisioned = true
  }

  clone {
    template_uuid = data.vsphere_virtual_machine.template.id

    customize {
      linux_options {
        host_name = "${local.prefix}-frontend"
        domain    = "local"
      }

      network_interface {}
    }
  }

  extra_config = {
    "guestinfo.userdata"          = base64encode(local.frontend_userdata)
    "guestinfo.userdata.encoding" = "base64"
    "guestinfo.metadata"          = base64encode(jsonencode({ "local-hostname" = "${local.prefix}-frontend" }))
    "guestinfo.metadata.encoding" = "base64"
  }
}

# ---------------------------------------------------------------------------
# postgres VM
# ---------------------------------------------------------------------------

resource "vsphere_virtual_machine" "postgres" {
  name             = "${local.prefix}-postgres"
  resource_pool_id = data.vsphere_compute_cluster.main.resource_pool_id
  datastore_id     = data.vsphere_datastore.main.id

  num_cpus = var.postgres_vm_cpu
  memory   = var.postgres_vm_memory_mb
  guest_id = data.vsphere_virtual_machine.template.guest_id

  network_interface {
    network_id = data.vsphere_network.main.id
  }

  disk {
    label            = "disk0"
    size             = var.vm_disk_gb
    eagerly_scrub    = false
    thin_provisioned = true
  }

  clone {
    template_uuid = data.vsphere_virtual_machine.template.id

    customize {
      linux_options {
        host_name = "${local.prefix}-postgres"
        domain    = "local"
      }

      network_interface {}
    }
  }

  extra_config = {
    "guestinfo.userdata"          = base64encode(local.postgres_userdata)
    "guestinfo.userdata.encoding" = "base64"
    "guestinfo.metadata"          = base64encode(jsonencode({ "local-hostname" = "${local.prefix}-postgres" }))
    "guestinfo.metadata.encoding" = "base64"
  }
}
