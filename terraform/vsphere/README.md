# NETMapper - VMware vSphere starter Terraform module

> **STARTER TEMPLATE - not a VMware Validated Design or VCF deployment.**
> This module provisions three VMs on customer-owned vSphere infrastructure:
> a backend VM, a frontend VM, and a PostgreSQL VM. It is the most
> hands-on of the NETMapper Terraform modules. VMware vSphere does not
> have a managed-PostgreSQL equivalent, so backup, replication, and
> upgrades of the database VM are entirely the operator's responsibility.

## What this module provisions

| Resource | Notes |
|---|---|
| `netmapper-backend` VM | Cloned from Debian 12 template; Docker; a systemd unit runs the backend image on port 8000 with `NETMAPPER_ENV=production` |
| `netmapper-frontend` VM | Cloned from Debian 12 template; Docker; a systemd unit runs the frontend image, container port 8080 published as port 80 |
| `netmapper-postgres` VM | Cloned from Debian 12 template; PostgreSQL 18 (the major version of Compose and Helm) from the PGDG apt repo via cloud-init (Debian 12 ships PostgreSQL 15) |

**Cost: $0 on customer-owned hardware.** Compute cost depends on the
operator's existing vSphere licensing and hardware amortization.

## Architecture

```
                   Port 80 (HTTP)
Internet ---------> frontend VM
                    (Docker: frontend image, nginx-unprivileged
                     on container port 8080)
                         |
                    Port 8000 (host name `backend`)
                    backend VM
                    (Docker: backend image)
                         |
                    Port 5432
                    postgres VM
                    (PostgreSQL 18)
```

The frontend image proxies the API paths to the host name `backend` on
port 8000. The frontend unit starts the container with
`--add-host backend:<backend VM IP>`, so that name resolves to the backend
VM. The module serves plain HTTP. See "TLS termination" below.

## Prerequisites

### vSphere requirements

1. vSphere 7+ vCenter with at least one cluster or host.
2. Datastore with >= 120 GB free (3 x 40 GB OS disks; add more for
   PostgreSQL data if using the same datastore).
3. A network port group with DHCP or assignable static IPs reachable
   from the Terraform host.
4. A pre-built Debian 12 cloud-init-compatible VM template (see below).

### Building the Debian 12 cloud-init template

1. Download the Debian 12 generic cloud image (supports cloud-init):
   ```
   https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-generic-amd64.qcow2
   ```

2. Convert to VMDK (requires `qemu-img`):
   ```bash
   qemu-img convert -f qcow2 -O vmdk debian-12-generic-amd64.qcow2 debian-12.vmdk
   ```

3. Create a new VM in vCenter:
   - Guest OS: Debian GNU/Linux 12 (64-bit)
   - Firmware: EFI or BIOS (match the cloud image)
   - Delete the default disk; attach the converted VMDK.
   - Enable VMware Tools (or install `open-vm-tools` in the OS).
   - Set the disk to "Thin provision".
   - Do NOT power on yet.

4. Convert the VM to a template in vCenter.

5. Note the template name and set it as `vm_template_name`.

> If your vCenter already has an OVA-based Debian or Ubuntu cloud-init
> template, use that; adjust `vm_template_name` accordingly.

### Terraform 1.x, 1.15 or later

```bash
terraform --version
```

## Usage

1. Clone the repository and change into this directory:
   ```bash
   cd terraform/vsphere
   ```

2. Create a `terraform.tfvars` file (git-ignored in this repo):
   ```hcl
   vsphere_server     = "vcsa.example.com"
   vsphere_user       = "administrator@vsphere.local"
   vsphere_password   = "ChangeMe!Password1"
   vsphere_datacenter = "dc1"
   vsphere_cluster    = "cluster1"
   vsphere_datastore  = "datastore1"
   vsphere_network    = "VM Network"
   vm_template_name   = "debian-12-cloud-init"

   backend_vm_cpu        = 2
   backend_vm_memory_mb  = 4096
   frontend_vm_cpu       = 1
   frontend_vm_memory_mb = 2048
   postgres_vm_cpu       = 2
   postgres_vm_memory_mb = 4096
   vm_disk_gb            = 40

   backend_image  = "nx1x/netmapper-backend:0.1.0@sha256:<digest from the release notes>"
   frontend_image = "nx1x/netmapper-frontend:0.1.0@sha256:<digest from the release notes>"

   # Database roles. Generate each, for example:
   #   python3 -c "import secrets; print(secrets.token_urlsafe(32))"
   postgres_owner_password  = "<owner password>"
   postgres_app_password    = "<app password>"
   netmapper_encryption_key = "<base64-fernet-key>"
   netmapper_jwt_secret     = "<long-random-string>"
   ssh_public_key           = "ssh-ed25519 AAAA..."

   # Required. Who may log in to PostgreSQL (pg_hba.conf, TLS only).
   # /16 or narrower; best the backend VM address as /32.
   postgres_allowed_cidr    = "10.20.30.0/24"
   # Optional. Public URL for password-reset links. Empty: reset email is off.
   base_url                 = "https://netmapper.example.com"
   # Optional. Keep true behind TLS; false only on a trusted lab network
   # over plain HTTP (login fails over plain HTTP otherwise).
   cookie_secure            = true
   ```

3. Generate the secrets before applying:
   ```bash
   # Fernet key
   python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   # JWT secret
   openssl rand -hex 32
   ```

   **WARNING:** if you lose `netmapper_encryption_key`, all stored switch
   passwords become unrecoverable. Store this value in a password manager
   before first use.

4. Initialise and apply:
   ```bash
   terraform init
   terraform plan -out=tfplan
   terraform apply tfplan
   ```

5. After apply, follow the post-apply checklist printed in the outputs:
   ```bash
   terraform output post_apply_checklist
   ```

## cloud-init details

Each VM receives a `guestinfo.userdata` property (base64-encoded) that
cloud-init reads on first boot. The `netmapper` user is created with
your SSH public key. cloud-init takes approximately 3-5 minutes to
complete.

Check completion status:
```bash
ssh netmapper@<vm-ip> 'sudo cloud-init status --wait'
```

Check cloud-init logs if a VM misbehaves:
```bash
ssh netmapper@<vm-ip> 'sudo cat /var/log/cloud-init-output.log'
```

## Post-apply IP wiring

cloud-init writes the placeholder strings `POSTGRES_IP_PLACEHOLDER` and
`FRONTEND_IP_PLACEHOLDER` (in `/etc/netmapper/backend.env`) and
`BACKEND_IP_PLACEHOLDER` (in
`/etc/netmapper/frontend.env`), because the IP addresses are only known
after the VMs boot. The output `post_apply_checklist` contains the `sed`
commands that put in the actual IPs. Until then, the backend unit restarts
every 10 seconds, and the frontend unit is enabled but not started.

If your network uses static IPs, set them in your DHCP reservation or
in the cloud-init `network` section before apply (advanced; out of scope
for this starter).

## Secrets management

The backend VM stores `NETMAPPER_ENCRYPTION_KEY`,
`NETMAPPER_JWT_SECRET`, `DATABASE_URL` and `DATABASE_MIGRATION_URL` in the env file
`/etc/netmapper/backend.env` (permissions `0600`, owner `root`). The
secrets are also in the VM's `guestinfo.userdata` property, which vCenter
users with access to the VM configuration can read.

For production, keep the secrets out of the env file. Core can read
them from a `0600` JSON file with `NETMAPPER_SECRETS_PROVIDER=file`; see
`backend/netmapper/secrets_provider.py`.

The published images are linux/amd64 only for now.

## Database operations (operator responsibility)

This module does NOT provision a managed PostgreSQL service. The
operator is responsible for:

- **Backups**: set up `pg_dump` or WAL archiving (pg_basebackup) on a
  cron schedule. Minimum: daily `pg_dump` to a network share or object
  store.
- **Replication**: configure streaming replication to a standby VM for HA.
- **Upgrades**: PostgreSQL major-version upgrades (e.g. 16 -> 18) require
  `pg_upgrade` or dump + restore. Test on a clone first.
- **PostgreSQL 16 from an older module**: older versions of this module
  installed PostgreSQL 16. cloud-init installs PostgreSQL only on the first
  boot, so do not expect an apply to upgrade an existing VM. To move to 18,
  back up the database, recreate the VM with
  `terraform apply -replace=vsphere_virtual_machine.postgres`, and restore
  the backup. The replace destroys the old VM and its data. See
  [docs/operations/restore.md](../../docs/operations/restore.md) and the
  PostgreSQL 18 part of
  [docs/operations/upgrade.md](../../docs/operations/upgrade.md#020-postgresql-18).
- **Monitoring**: `pg_stat_activity`, connection limits, disk space.
- **pg_hba.conf**: the cloud-init script allows `postgres_allowed_cidr`
  (required, /16 or narrower) for the two NETMapper roles, over TLS only.
  Tighten it to the exact backend VM IP after deploy.

### Database roles

The app never connects as the PostgreSQL superuser. cloud-init creates two
roles, the same design as `deploy/postgres-init/` for Docker Compose:

- `netmapper_owner` owns the `netmapper` database and its schema. Only the
  migrations (`alembic upgrade heads`) use it, through
  `DATABASE_MIGRATION_URL`.
- `netmapper_app` is the runtime role (`DATABASE_URL`). It has SELECT,
  INSERT, UPDATE and DELETE on the tables and USAGE and SELECT on the
  sequences. Default privileges cover tables that later migrations add. It
  cannot CREATE or DROP.

Both URLs use `sslmode=require`. PostgreSQL gets a self-signed certificate,
so the traffic is encrypted, but the certificate is not verified.

> **WARNING: PostgreSQL listens on all addresses of its VM**
> (`listen_addresses = '*'`), because the VM IP comes from DHCP. The
> backend port 8000 is also open on the backend VM. This module adds no
> host firewall. Put the backend and postgres VMs on a private port group,
> or add firewall rules: 5432 only from the backend VM, 8000 only from the
> frontend VM.

## TLS termination

The frontend VM serves plain HTTP on port 80 (container port 8080).
Session cookies are `Secure` by default, so login over plain HTTP fails
unless `cookie_secure = false`. To add TLS (strongly recommended for any
non-lab deployment):

1. Obtain a certificate (Let's Encrypt / certbot or internal CA).
2. Choose where TLS ends:
   - A TLS reverse proxy or load balancer in front of the frontend VM,
     forwarding to port 80. Or:
   - A reverse proxy (nginx or Caddy) on the frontend VM. Change the
     frontend unit to publish `-p 127.0.0.1:8080:8080`, and let the proxy
     listen on 443 and forward to `http://127.0.0.1:8080`.
3. Keep `cookie_secure = true`.

## Production hardening

The following items are out of scope for this starter module but are
required for a security-hardened production deployment:

- **TLS everywhere** - HTTPS in front of the frontend. Backend to postgres
  already uses `sslmode=require` with a self-signed certificate; use a
  certificate from your internal CA and `sslmode=verify-full`.
- **VM snapshots** before PostgreSQL upgrades (or cloud-init re-runs).
- **Dedicated data disk** for PostgreSQL (`/var/lib/postgresql`) separate
  from the OS disk. Add a second `disk {}` block on the postgres VM.
- **Network segmentation** - separate port groups for frontend (public)
  vs backend/postgres (private); firewall rules between segments.
- **vSphere VM Encryption** for disks-at-rest (requires vSphere
  Enterprise Plus + KMS integration).
- **A secrets provider** (`NETMAPPER_SECRETS_PROVIDER=file`) instead of
  secrets in the env file.
- **Monitoring** - install Node Exporter on each VM + Prometheus/Grafana.
- **Backup automation** - cron job on postgres VM + off-site copy.
- **`allow_unverified_ssl = false`** in `versions.tf` (the default) -
  ensure your vCenter certificate is trusted by the Terraform host. For
  a self-signed cert, add the CA to the system trust store; do NOT set
  `allow_unverified_ssl = true` in production.
- **Least-privilege vCenter role** for the Terraform service account.
  The module needs: `Virtual machine: Create`, `Clone`, `Power on`,
  `Customize guest`, `Edit configuration`. It does NOT need Global
  Administrator.

## Destroying the deployment

```bash
terraform destroy
```

This powers off and deletes all three VMs. PostgreSQL data on the OS
disk is lost. Ensure backups are taken before destroying.

## License

This Terraform module is part of NETMapper Core and is licensed under the
AGPL-3.0-only license. See `LICENSE` in the repository root.
