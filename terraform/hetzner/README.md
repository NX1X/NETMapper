# NETMapper - Hetzner Cloud starter Terraform module

> **Beta, from NETMapper 0.2.0.** This module has passed `terraform validate`
> and a render test of its cloud-init data. It has not yet run against a real
> Hetzner Cloud project. Review it before you use it, and report problems as
> GitHub issues.

The module creates one Hetzner Cloud server that runs the release Docker
Compose stack: PostgreSQL 18, the backend and the frontend. With a domain
name, it also runs the HTTPS overlay (nginx and certbot). The stack is the
same as a [Docker Compose install](../../docs/install/docker-compose.md).
The database is the `nx1x/netmapper-postgres` image in `postgres_image`,
PostgreSQL 18 from 0.2.0 on, pinned by version and digest like Compose.

A server that runs a 0.1.x stack has PostgreSQL 16 data. Back it up and
follow the PostgreSQL 18 part of
[docs/operations/upgrade.md](../../docs/operations/upgrade.md#020-postgresql-18)
before you set 0.2.0 or later images. See also
[docs/operations/restore.md](../../docs/operations/restore.md).

## Provider

| Provider | Version | Released | Maintainer |
|---|---|---|---|
| [`hetznercloud/hcloud`](https://registry.terraform.io/providers/hetznercloud/hcloud/1.70.2) | `1.70.2` (exact pin) | 2026-10-26 | Hetzner Online GmbH, Gunzenhausen, Germany. MPL-2.0. |

1.70.2 fixes GHSA-jx87-47g9-rmx3 (a DNS zone TSIG key shown in plan output).
This module uses no DNS zone resources.

## What this module provisions

| Resource | Type | Notes |
|---|---|---|
| Server | `hcloud_server` | `cx23` and `ubuntu-24.04` by default. Debian or Ubuntu images from Hetzner only. cloud-init installs Docker and starts the stack. |
| Firewall | `hcloud_firewall` | Inbound: SSH (22) from `admin_cidrs`, HTTP (80) and HTTPS (443) from `client_cidrs`. Nothing else. |
| SSH key | `hcloud_ssh_key` | Optional: only when you set `ssh_public_key`. |
| Primary IP | `hcloud_primary_ip` | Optional (`create_primary_ip`). An IPv4 address that survives a server replacement. |
| Volume | `hcloud_volume` + `hcloud_volume_attachment` | Optional (`postgres_volume_size_gb`). ext4, mounted at `/mnt/netmapper-pgdata`, holds the PostgreSQL data. |

What runs on the server, in `/opt/netmapper`:

- `docker-compose.yml` and `docker-compose.https.yml`, copied from this
  repository. So `NETMAPPER_ENV=production`, the frontend nginx on container
  port 8080, and the NETMapper database image. That image creates the two
  database roles: `netmapper_owner` owns the schema and runs the migrations
  (`DATABASE_MIGRATION_URL`), and `netmapper_app` is the runtime role
  (`DATABASE_URL`).
- `.env`, written by Terraform: the release version, the three image digests,
  the secrets and the settings below. Mode `0600`, owner root.
- `bootstrap.sh`, run once by cloud-init. It installs Docker Engine and the
  Compose plugin from the official Docker apt repository
  (`download.docker.com`). It stops if the repository signing key does not
  have the expected fingerprint. Then it pulls the images and runs
  `docker compose up -d`. Log: `/var/log/netmapper-bootstrap.log`.

The backend port (8000) and PostgreSQL (5432) are not published on the
host, and the firewall does not open them.

## Costs

The server, the primary IP, the volume and the traffic are billed by Hetzner.
This README gives no prices because they change. Check the
[Hetzner Cloud pricing page](https://www.hetzner.com/cloud/) for your
location and server type before you apply.

## Prerequisites

1. [Terraform 1.15 or later](https://developer.hashicorp.com/terraform/install)
   (`required_version = "~> 1.15"`).
2. A Hetzner Cloud project and an API token with read and write rights
   (Cloud Console > your project > Security > API tokens). Put it in the
   environment, never in a tfvars file that git tracks:

   ```bash
   export HCLOUD_TOKEN="..."
   ```

3. An SSH key: a public key for `ssh_public_key`, or the name or ID of a key
   that is already in the project (`ssh_key_ids`). Without a key, the module
   refuses to apply (Hetzner would email a root password).
4. The NETMapper image references, pinned by version and digest, from the
   release notes.
5. A checkout of the full repository. The module reads
   `../../docker-compose.yml` and `../../docker-compose.https.yml`.

## Usage

### 1. Generate the secrets

```bash
# Database passwords and the JWT secret: URL-safe characters only.
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
# Fernet key for NETMAPPER_ENCRYPTION_KEY. Back it up: without it, the
# stored switch credentials cannot be decrypted.
python3 -c "import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
```

Pass them as environment variables, so they are not in a file:

```bash
export TF_VAR_postgres_superuser_password="..."
export TF_VAR_postgres_owner_password="..."
export TF_VAR_postgres_app_password="..."
export TF_VAR_netmapper_jwt_secret="..."
export TF_VAR_netmapper_encryption_key="..."
```

### 2. Create a tfvars file

```hcl
# terraform.tfvars  (NEVER commit this file; the repository .gitignore
# already ignores terraform/**/terraform.tfvars)
admin_cidrs  = ["203.0.113.7/32"]          # your workstation; /0 is refused
client_cidrs = ["0.0.0.0/0", "::/0"]       # who may reach 80 and 443
ssh_public_key = "ssh-ed25519 AAAA... you@example.com"

# Required, no default. Version and digest from the release notes. All
# three images must have the same version.
backend_image  = "nx1x/netmapper-backend:0.2.0@sha256:<64 hex chars>"
frontend_image = "nx1x/netmapper-frontend:0.2.0@sha256:<64 hex chars>"
postgres_image = "nx1x/netmapper-postgres:0.2.0@sha256:<64 hex chars>"

# HTTPS (recommended). Empty domain_name: plain HTTP on port 80.
domain_name       = "netmapper.example.com"
letsencrypt_email = "you@example.com"

# Optional
location                = "nbg1"
server_type             = "cx23"
create_primary_ip       = true
postgres_volume_size_gb = 20
```

### 3. Apply

```bash
cd terraform/hetzner
terraform init
terraform plan
terraform apply
```

The repository does not commit `.terraform.lock.hcl` files (see the root
`.gitignore`). `terraform init` writes one. Keep it next to your tfvars
file, so later runs use the same provider checksums.

### 4. Get the setup code

cloud-init needs a few minutes. Then, on the server:

```bash
ssh root@<server_ipv4>
cloud-init status --wait
cd /opt/netmapper && docker compose logs backend | grep "SETUP CODE"
```

Open the `url` output and enter the code on the first-setup page.

## HTTPS

With `domain_name` set, the stack runs the `docker-compose.https.yml`
overlay. nginx owns ports 80 and 443. The full guide is
[docs/operations/https.md](../../docs/operations/https.md).

Let's Encrypt checks the domain over port 80 (HTTP-01). This needs two things
before the first certificate:

- a DNS A record for `domain_name` that points at `server_ipv4`;
- port 80 open to the internet: `client_cidrs` must include `0.0.0.0/0`.

`bootstrap.sh` tries to get the certificate once, at the end of the first
boot. When DNS is not ready yet, that try fails and nginx serves only the
challenge path on port 80. Then:

1. Point the DNS A record at `server_ipv4`. With `create_primary_ip = true`,
   the address stays the same when the server is replaced.
2. Log in: `ssh root@<server_ipv4>`.
3. Run `cd /opt/netmapper`.
4. Run `docker compose run --rm certbot`.
5. Run `docker compose restart nginx`.
6. Open `https://<domain_name>/`.

A systemd timer (`netmapper-certbot-renew.timer`) renews the certificate
daily and reloads nginx.

With a narrow `client_cidrs`, Let's Encrypt cannot reach port 80. Use your
own certificate instead: see "Your own certificate" in
[docs/operations/https.md](../../docs/operations/https.md).

Without `domain_name`, the app is plain HTTP on port 80. Login over plain
HTTP works only with `cookie_secure = false`. Use that only on a trusted
network: passwords and session cookies then cross the network in clear text.

## Variables

| Name | Default | Notes |
|---|---|---|
| `admin_cidrs` | required | CIDRs for SSH. `0.0.0.0/0` and `::/0` are refused. |
| `client_cidrs` | required | CIDRs for ports 80 and 443. |
| `backend_image`, `frontend_image`, `postgres_image` | required | `nx1x/netmapper-<name>:<version>@sha256:<digest>`. Same version for all three. |
| `postgres_superuser_password`, `postgres_owner_password`, `postgres_app_password` | required, sensitive | At least 16 URL-safe characters. |
| `netmapper_encryption_key` | required, sensitive | Fernet key. |
| `netmapper_jwt_secret` | required, sensitive | At least 32 URL-safe characters. |
| `ssh_public_key`, `ssh_key_ids` | empty | At least one key in total. |
| `name` | `netmapper` | Server name and prefix for the other resources. |
| `location`, `server_type`, `image` | `nbg1`, `cx23`, `ubuntu-24.04` | `image` must be a Debian or Ubuntu image from Hetzner. |
| `create_primary_ip` | `false` | |
| `postgres_volume_size_gb` | `0` (no volume) | At least 10 when set. |
| `delete_protection` | `false` | Hetzner delete and rebuild protection. |
| `labels` | `{}` | Labels on every resource. |
| `domain_name`, `letsencrypt_email` | empty | See HTTPS above. |
| `base_url` | empty | `NETMAPPER_BASE_URL`, for password-reset links. Empty: `https://<domain_name>` when that is set. |
| `cookie_secure` | `true` | `NETMAPPER_COOKIE_SECURE`. |
| `server_names` | empty | `NETMAPPER_SERVER_NAMES`, for plain HTTP by DNS name. |
| `trusted_proxy` | empty | `NETMAPPER_TRUSTED_PROXY`: one address or CIDR of your own reverse proxy. `*`, `0.0.0.0`, `::`, an IPv4 prefix shorter than /8 and an IPv6 prefix shorter than /16 are refused. |

## Outputs

| Name | Notes |
|---|---|
| `server_ipv4`, `server_ipv6` | Public addresses of the server. |
| `url` | `https://<domain_name>`, or `http://<server_ipv4>`. |
| `ssh_command` | `ssh root@<server_ipv4>`. |
| `setup_code_command` | Prints the one-time setup code. |
| `server_id` | Hetzner ID of the server. |

## Changing settings and upgrading

The server ignores later changes to `user_data` (and to `image` and
`ssh_keys`). So a changed secret or image version in Terraform does not
replace the server and its data. Make such changes on the server:

1. Log in: `ssh root@<server_ipv4>`.
2. Edit `/opt/netmapper/.env`.
3. Run `cd /opt/netmapper && docker compose up -d`.

For a new release, change `NETMAPPER_VERSION` and the three digests in `.env`
in the same way. Follow [docs/operations/upgrade.md](../../docs/operations/upgrade.md)
for the backup first. The scripts in `scripts/` are not copied to the
server; copy them from the release if you want to use them.

A changed database password in `.env` does not change the role in an
existing database. Run this after the change:

```bash
docker compose up -d db && docker compose exec db sh /docker-entrypoint-initdb.d/10-netmapper-roles.sh
```

To rebuild the server from the current Terraform values, run
`terraform apply -replace=hcloud_server.main`. Without the volume, this
deletes the database.

## Security notes

- The secrets are in the server's `user_data`. Any process on the server
  can read it from the Hetzner metadata service (`169.254.169.254`). The
  same is true for every cloud-init secret on most clouds.
- The Terraform state holds the secrets too. Keep it in an encrypted,
  access-controlled backend.
- Back up `NETMAPPER_ENCRYPTION_KEY` separately from the database.
- Docker Engine comes from the official Docker apt repository, not pinned
  to a version. `package_upgrade: true` installs the OS updates at first
  boot. Plan regular OS updates after that.
- Prefer a VPN or a zero-trust access proxy over an open `client_cidrs`.

## Destroying the deployment

```bash
terraform destroy
```

This deletes the server, the firewall, the primary IP and the volume, with
the database. Take a backup first. With `delete_protection = true`, set it
to `false` and apply before you destroy.

## License

AGPL-3.0, the same as the rest of NETMapper. The `hetznercloud/hcloud`
provider is MPL-2.0 and runs as a separate program.
