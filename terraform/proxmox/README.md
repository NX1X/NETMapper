# NETMapper - Proxmox VE starter Terraform module

> **STARTER TEMPLATE - not an official Proxmox-verified module.**
> This module provisions a working NETMapper deployment on Proxmox VE using
> three LXC containers (backend, frontend, PostgreSQL). It is a starting
> point for homelab and on-premises deployments. Review and harden before
> exposing to untrusted networks.

> **WARNING: turn on the datacenter firewall.** The module enables the
> Proxmox firewall on each container (inbound policy DROP, then only the
> ports below). Proxmox applies those rules only when the firewall is also
> on at the datacenter level: Datacenter > Firewall > Options > Firewall:
> Yes. It is off by default, and this module does not change it, because
> that setting covers the whole cluster. Check your host and cluster rules
> first, so you do not lock yourself out of the web UI (port 8006) or SSH.
> While it is off, PostgreSQL (5432) and the backend API (8000) are open to
> anything on the bridge.

## Provider

Uses the **`bpg/proxmox`** community Terraform provider (`~> 0.50`).

The legacy `Telmate/proxmox` provider is no longer actively maintained and
has known compatibility issues with Proxmox VE 8.x. `bpg/proxmox` is the
recommended provider as of mid-2026.

## What this module provisions

| Container | VMID (default) | Role | RAM | CPU |
|---|---|---|---|---|
| `netmapper-postgres` | 202 | PostgreSQL 18 database | 1 GB | 2 cores |
| `netmapper-backend` | 200 | FastAPI + Uvicorn API | 1 GB | 2 cores |
| `netmapper-frontend` | 201 | Nginx + React SPA | 512 MB | 1 core |

All three containers run Debian 12 and are placed on the same Proxmox
network bridge (`vmbr0` by default). Static IPs are assigned at LXC
creation time.

The backend and frontend containers run Docker inside LXC (nesting
enabled). PostgreSQL 18 runs directly in its container, the same major
version as Compose and Helm. It comes from the PostgreSQL PGDG apt
repository, because Debian 12 ships PostgreSQL 15. The `bookworm-pgdg`
repository has `postgresql-18` (18.7 on 2026-12-25).

**Warning:** a container created on PostgreSQL 16 by an older version of
this module keeps PostgreSQL 16. The install script runs only when the
container is created. To move it to 18, back up the database, recreate the
container with
`terraform apply -replace=proxmox_virtual_environment_container.postgres`,
and restore the backup. The replace destroys the old container and its data.
See [docs/operations/restore.md](../../docs/operations/restore.md) and the
PostgreSQL 18 part of
[docs/operations/upgrade.md](../../docs/operations/upgrade.md#020-postgresql-18).

How the containers connect:

- The backend container runs the backend image on port 8000 with
  `NETMAPPER_ENV=production`. The firewall lets only the frontend container
  reach that port.
- PostgreSQL has two NETMapper roles, and the app never uses the
  superuser. `netmapper_owner` owns the database and the schema and runs the
  migrations (`DATABASE_MIGRATION_URL`). `netmapper_app` is the runtime role
  (`DATABASE_URL`): SELECT, INSERT, UPDATE and DELETE on tables, USAGE and
  SELECT on sequences, through default privileges. It cannot CREATE or
  DROP. This is the same design as `deploy/postgres-init/` for Docker
  Compose.
- The backend connects with `sslmode=require`. The PostgreSQL container
  gets a self-signed certificate, so the traffic is encrypted, but the
  certificate is not verified. `pg_hba.conf` accepts the two roles only
  from the backend container, only over TLS (`hostssl`).
- The firewall lets only the backend container reach PostgreSQL (5432).
- The frontend image runs nginx-unprivileged on port 8080. The module
  publishes it as port 80 (`-p 80:8080`).
- The frontend nginx proxies the API paths to the host name `backend` on
  port 8000. The module starts the frontend with
  `--add-host backend:<backend IP>`, so that name resolves. The backend
  trusts X-Forwarded-For only from the frontend container
  (`NETMAPPER_FORWARDED_ALLOW_IPS`), so the audit log shows the real client
  IP.
- The frontend serves port 80 only to `client_cidrs`. SSH (22) on all three
  containers is open only to `admin_cidrs`.

## Cost estimate

**$0 (self-hosted).** You pay only for the Proxmox host hardware and
electricity. At the default sizes the total RAM footprint is ~2.5 GB and the
disk footprint is ~20 GB.

## Prerequisites

### 1. Proxmox API user and token

The `bpg/proxmox` provider authenticates via an API token. Create a
dedicated user with the `Administrator` role:

```bash
# On the Proxmox host (as root)
pveum user add terraform@pve --comment "Terraform service account"
pveum role add TerraformAdmin --privs "Datastore.AllocateSpace Datastore.Audit Pool.Allocate Sys.Audit Sys.Console Sys.Modify VM.Allocate VM.Audit VM.Clone VM.Config.CDROM VM.Config.Cloudinit VM.Config.CPU VM.Config.Disk VM.Config.HWType VM.Config.Memory VM.Config.Network VM.Config.Options VM.Migrate VM.Monitor VM.PowerMgmt SDN.Use"
pveum aclmod / -user terraform@pve -role TerraformAdmin
pveum user token add terraform@pve terraform --expire 0 --privsep 0
# Copy the token UUID from the output: terraform@pve!terraform=<UUID>
```

Set in `terraform.tfvars`:
```hcl
proxmox_api_token = "terraform@pve!terraform=<UUID>"
```

### 2. Debian 12 LXC template

Download the Debian 12 standard template to Proxmox local storage:

```bash
# On the Proxmox host (as root)
pveam update
pveam download local debian-12-standard_12.7-1_amd64.tar.zst
```

The module uses the template in `lxc_template_file_id` (default
`local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst`). If `pveam`
offers a newer Debian 12 template, download it and set the variable to the
volume ID that `pveam list local` shows.

### 3. SSH agent

The `bpg/proxmox` provider and the `remote-exec` provisioners both need SSH
access to the Proxmox host and to the LXC containers. Start an SSH agent
and add your key before running Terraform:

```bash
eval $(ssh-agent)
ssh-add ~/.ssh/id_ed25519
```

The SSH key must be trusted by `var.proxmox_ssh_user` (default `root`) on
the Proxmox host. The module also puts the public keys from
`ssh_public_keys` into `root` inside each LXC container
(`initialization.user_account`). The provisioners log in with the matching
private key from your agent. The Debian template must run an SSH server.

### 4. Docker Hub credentials

The Core images `nx1x/netmapper-backend` and `nx1x/netmapper-frontend`
on Docker Hub are public; pin them by version and digest from the release
notes. No registry credentials are needed, so leave `dockerhub_username`
and `dockerhub_token` unset. The images are linux/amd64 only for now.

### 5. HTTPS and session cookies

The frontend container serves plain HTTP on port 80. Session cookies are
`Secure` by default (`cookie_secure = true`), so login over plain HTTP
fails.

1. Put a TLS reverse proxy in front of the frontend and keep
   `cookie_secure = true`.
2. On a trusted lab network without TLS only, set `cookie_secure = false`.

## Usage

### 1. Create a tfvars file

```hcl
# terraform.tfvars  (NEVER commit this file - add it to .gitignore)
proxmox_api_url          = "https://pve.example.com:8006/api2/json"
proxmox_api_token        = "terraform@pve!terraform=REDACTED"
netmapper_encryption_key = "FERNET_KEY_REDACTED"
netmapper_jwt_secret     = "JWT_SECRET_REDACTED"
# Database roles. Generate each, for example:
#   python3 -c "import secrets; print(secrets.token_urlsafe(32))"
postgres_owner_password  = "OWNER_PASSWORD_REDACTED"
postgres_app_password    = "APP_PASSWORD_REDACTED"

# Required: firewall sources. admin_cidrs must include the host that runs
# Terraform (the provisioners use SSH). 0.0.0.0/0 is refused for admin_cidrs.
admin_cidrs  = ["192.168.10.5/32"]
client_cidrs = ["192.168.10.0/24"]

# Optional. Public URL for password-reset links. Empty: reset email is off.
base_url = "https://netmapper.example.com"

# Required, no default. Version and digest from the release notes.
backend_image            = "nx1x/netmapper-backend:<version>@sha256:<digest from the release notes>"
frontend_image           = "nx1x/netmapper-frontend:<version>@sha256:<digest from the release notes>"

# Required: root SSH keys for the LXC containers (see prerequisite 3).
ssh_public_keys          = ["ssh-ed25519 AAAA... you@workstation"]

# Optional overrides (example addresses; the defaults are 192.168.1.10-12)
backend_ip  = "192.168.10.10/24"
frontend_ip = "192.168.10.11/24"
postgres_ip = "192.168.10.12/24"
gateway     = "192.168.10.1"
```

### 2. Generate a Fernet key (one-time)

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

> Warning: losing this key makes all stored switch passwords unrecoverable.
> Store it in a password manager.

### 3. Apply

```bash
terraform init
terraform plan
terraform apply
```

Apply typically takes 5-10 minutes. The `null_resource` provisioners run
the startup scripts over SSH inside each container; PostgreSQL initialization
runs first, then backend, then frontend.

### 4. Bootstrap the NETMapper admin user

On first start the backend prints a one-time setup code. Read it and
enter it on the first-setup page of the app:

```bash
ssh root@<backend_ip>
docker logs netmapper-backend 2>&1 | grep "SETUP CODE"
```

Alternatively, create the admin on the command line:

```bash
docker exec -it netmapper-backend python -m netmapper.create_admin
```

### 5. Access the application

Open `http://<frontend_ip>` in your browser (or your TLS proxy URL). For
HTTPS, place an nginx or Caddy reverse proxy in front with a TLS
certificate from Let's Encrypt or your internal PKI. See prerequisite 5
for `cookie_secure`.

## Outputs table

| Output | Description |
|---|---|
| `frontend_ip` | IP of the frontend LXC container (port 80, mapped to container port 8080). |
| `backend_ip` | IP of the backend LXC container (port 8000). |
| `postgres_ip` | IP of the PostgreSQL LXC container (port 5432, internal only). |
| `frontend_url` | HTTP URL of the frontend. |
| `backend_url` | HTTP URL of the backend API. |
| `backend_vmid` | Proxmox VMID of the backend container. |
| `frontend_vmid` | Proxmox VMID of the frontend container. |
| `postgres_vmid` | Proxmox VMID of the PostgreSQL container. |

## Docker-in-LXC note

The backend and frontend containers use Docker to run the NETMapper images.
Running Docker inside an LXC container requires:

- `features { nesting = true }` in the container config (already set in
  `main.tf`).
- The container must be **privileged** (`unprivileged = false`) OR the
  Proxmox host must have AppArmor / cgroup v2 configured to allow
  unprivileged nesting (advanced; out of scope for this starter).

`main.tf` defaults to `unprivileged = false` for the backend and frontend
containers and `unprivileged = true` for the PostgreSQL container (which
does not run Docker).

## Production hardening checklist

- [ ] Place a TLS-terminating reverse proxy (nginx, Caddy, HAProxy) in front of the frontend container on port 443.
- [ ] Turn on the datacenter firewall (see the warning at the top). Without it, the per-container rules from this module do nothing.
- [ ] Replace the self-signed PostgreSQL certificate with one from your internal PKI and use `sslmode=verify-full` in `DATABASE_URL` and `DATABASE_MIGRATION_URL`.
- [ ] Keep `NETMAPPER_ENCRYPTION_KEY` out of the container env file, for example in a file read through `NETMAPPER_SECRETS_PROVIDER` (see `backend/netmapper/secrets_provider.py`).
- [ ] Enable Proxmox Backup Server (PBS) scheduled backups for all three containers.
- [ ] Set `proxmox_tls_insecure = false` and configure a valid TLS certificate on the Proxmox VE web UI.
- [ ] Use a least-privilege Proxmox API role instead of `Administrator` (the `TerraformAdmin` custom role above already scopes permissions but review against your policy).
- [ ] Pin the Debian 12 template version. The Docker images are already pinned by digest (`backend_image` and `frontend_image` reject a reference without one).
