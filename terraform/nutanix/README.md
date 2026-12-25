# NETMapper - Nutanix AHV starter Terraform module

> **Beta, from NETMapper 0.2.0.** This module has passed `terraform validate`
> and a render test of its cloud-init data. It has not yet run against a real
> Prism Central. Review it before you use it, and report problems as GitHub
> issues.

The module creates one VM on Nutanix AHV, through Prism Central. The VM
runs the release Docker Compose stack: PostgreSQL 18, the backend and the
frontend. With a domain name, it also runs the HTTPS overlay (nginx and
certbot). The stack is the same as a
[Docker Compose install](../../docs/install/docker-compose.md).
The database is the `nx1x/netmapper-postgres` image in `postgres_image`,
PostgreSQL 18 from 0.2.0 on, pinned by version and digest like Compose.

A VM that runs a 0.1.x stack has PostgreSQL 16 data. Back it up and
follow the PostgreSQL 18 part of
[docs/operations/upgrade.md](../../docs/operations/upgrade.md#020-postgresql-18)
before you set 0.2.0 or later images. See also
[docs/operations/restore.md](../../docs/operations/restore.md).

## Provider

| Provider | Version | Released | Maintainer |
|---|---|---|---|
| [`nutanix/nutanix`](https://registry.terraform.io/providers/nutanix/nutanix/2.5.1) | `2.5.1` (exact pin) | 2026-11-12 | Nutanix, Inc., San Jose, California, US. MPL-2.0. |

The module uses the `nutanix_virtual_machine` resource (Prism Central v3
API).

## What this module provisions

| Resource | Type | Notes |
|---|---|---|
| VM | `nutanix_virtual_machine` | 2 vCPUs, 4096 MiB and a 40 GB disk by default. The disk is a clone of your Debian or Ubuntu cloud image. Guest customization (cloud-init) installs Docker and starts the stack. |

No firewall resource. Flow microsegmentation needs categories and a security
policy that depend on your Flow setup, so this module leaves it to you. See
"Network rules" below.

What runs on the VM, in `/opt/netmapper`:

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

The VM needs outbound HTTPS to `download.docker.com`, the distribution
mirrors and Docker Hub. With the HTTPS overlay, Let's Encrypt must also reach
the VM on port 80.

## Costs

The module creates no paid cloud service. The VM uses capacity on your own
cluster, and your Nutanix licenses apply. This README gives no prices.

## Prerequisites

1. [Terraform 1.15 or later](https://developer.hashicorp.com/terraform/install)
   (`required_version = "~> 1.15"`).
2. Prism Central, and a user that may create VMs on the target cluster and
   subnet. Put the connection in the environment, never in a tfvars file that
   git tracks:

   ```bash
   export NUTANIX_ENDPOINT="prism-central.example.com"
   export NUTANIX_USERNAME="..."
   export NUTANIX_PASSWORD="..."
   export NUTANIX_PORT="9440"        # the default
   export NUTANIX_INSECURE="false"   # true only for a lab with a self-signed certificate
   ```

3. A Debian or Ubuntu cloud image with cloud-init, uploaded to Prism Central
   as a disk image. For example the Debian 12 `generic` cloud image
   (`debian-12-generic-amd64.qcow2` from `cloud.debian.org`) or the Ubuntu
   24.04 cloud image (`noble-server-cloudimg-amd64.img` from
   `cloud-images.ubuntu.com`). Note its UUID. Other distributions are
   refused by `bootstrap.sh`.
4. The UUIDs of the cluster and the subnet (Prism Central, or the
   `nutanix_clusters` and `nutanix_subnets` data sources).
5. The NETMapper image references, pinned by version and digest, from the
   release notes.
6. A checkout of the full repository. The module reads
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
cluster_uuid = "00000000-0000-0000-0000-000000000000"
subnet_uuid  = "00000000-0000-0000-0000-000000000000"
image_uuid   = "00000000-0000-0000-0000-000000000000"
ssh_authorized_keys = ["ssh-ed25519 AAAA... you@example.com"]

# Required, no default. Version and digest from the release notes. All
# three images must have the same version.
backend_image  = "nx1x/netmapper-backend:0.2.0@sha256:<64 hex chars>"
frontend_image = "nx1x/netmapper-frontend:0.2.0@sha256:<64 hex chars>"
postgres_image = "nx1x/netmapper-postgres:0.2.0@sha256:<64 hex chars>"

# Optional
num_sockets  = 2
memory_mib   = 8192
disk_size_gb = 60
static_ip    = "192.0.2.40"    # only on a subnet with IPAM
domain_name  = ""               # see HTTPS below
```

### 3. Apply

```bash
cd terraform/nutanix
terraform init
terraform plan
terraform apply
```

The repository does not commit `.terraform.lock.hcl` files (see the root
`.gitignore`). `terraform init` writes one. Keep it next to your tfvars
file, so later runs use the same provider checksums.

### 4. Get the setup code

cloud-init needs a few minutes. Log in as the default user of the image
(`debian` or `ubuntu`), then:

```bash
sudo cloud-init status --wait
sudo sh -c 'cd /opt/netmapper && docker compose logs backend' | grep "SETUP CODE"
```

Open the `url` output and enter the code on the first-setup page. When the
subnet has no IPAM, `vm_ip` can be empty right after apply. Read the
address in Prism Central, or run `terraform refresh` later.

## Network rules

Put these rules in place with Flow microsegmentation, or with the firewall in
front of the subnet:

| Direction | Port | Source or destination | Why |
|---|---|---|---|
| Inbound | TCP 22 | Your admin addresses only | SSH |
| Inbound | TCP 80 | Your users. With Let's Encrypt: the internet. | The app over plain HTTP, or the ACME challenge and the redirect to HTTPS |
| Inbound | TCP 443 | Your users | HTTPS (with `domain_name`) |
| Inbound | anything else | - | Deny. Never open 8000 or 5432. They are not published on the VM anyway. |
| Outbound | TCP 443 | `download.docker.com`, the distribution mirrors, Docker Hub, Let's Encrypt | Install and image pulls |
| Outbound | TCP 22, 23, 161 and others | Your switches | NETMapper scans them over SSH, Telnet or SNMP |

## HTTPS

With `domain_name` set, the stack runs the `docker-compose.https.yml`
overlay. nginx owns ports 80 and 443. The full guide is
[docs/operations/https.md](../../docs/operations/https.md).

Let's Encrypt (HTTP-01) needs a public DNS A record for `domain_name` that
reaches the VM on port 80 from the internet. On a private network that is
often not possible. Then use your own certificate: see "Your own
certificate" in [docs/operations/https.md](../../docs/operations/https.md).

When Let's Encrypt can reach the VM: `bootstrap.sh` tries to get the
certificate once, at the end of the first boot. When that try fails:

1. Point the DNS A record at the VM.
2. Log in to the VM.
3. Run `sudo -i`, then `cd /opt/netmapper`.
4. Run `docker compose run --rm certbot`.
5. Run `docker compose restart nginx`.
6. Open `https://<domain_name>/`.

A systemd timer (`netmapper-certbot-renew.timer`) renews the certificate
daily and reloads nginx.

Without `domain_name`, the app is plain HTTP on port 80. Login over plain
HTTP works only with `cookie_secure = false`. Use that only on a trusted
network: passwords and session cookies then cross the network in clear text.
You can also put your own TLS reverse proxy in front: set `trusted_proxy` to
its address.

## Variables

| Name | Default | Notes |
|---|---|---|
| `cluster_uuid`, `subnet_uuid`, `image_uuid` | required | UUIDs from Prism Central. |
| `ssh_authorized_keys` | required | Keys for the default user of the image. Password login over SSH is off. |
| `backend_image`, `frontend_image`, `postgres_image` | required | `nx1x/netmapper-<name>:<version>@sha256:<digest>`. Same version for all three. |
| `postgres_superuser_password`, `postgres_owner_password`, `postgres_app_password` | required, sensitive | At least 16 URL-safe characters. |
| `netmapper_encryption_key` | required, sensitive | Fernet key. |
| `netmapper_jwt_secret` | required, sensitive | At least 32 URL-safe characters. |
| `name` | `netmapper` | VM name and host name. |
| `num_sockets`, `num_vcpus_per_socket` | `2`, `1` | At least 2 vCPUs in total. |
| `memory_mib` | `4096` | At least 4096. |
| `disk_size_gb` | `40` | At least 20. Holds the PostgreSQL data too. |
| `static_ip` | empty | Only on a subnet with IPAM. |
| `domain_name`, `letsencrypt_email` | empty | See HTTPS above. |
| `base_url` | empty | `NETMAPPER_BASE_URL`, for password-reset links. Empty: `https://<domain_name>` when that is set. |
| `cookie_secure` | `true` | `NETMAPPER_COOKIE_SECURE`. |
| `server_names` | empty | `NETMAPPER_SERVER_NAMES`, for plain HTTP by DNS name. |
| `trusted_proxy` | empty | `NETMAPPER_TRUSTED_PROXY`: one address or CIDR of your own reverse proxy. `*`, `0.0.0.0`, `::`, an IPv4 prefix shorter than /8 and an IPv6 prefix shorter than /16 are refused. |

## Outputs

| Name | Notes |
|---|---|
| `vm_ip` | IPv4 address as Prism Central reports it. Can be empty without IPAM. |
| `url` | `https://<domain_name>`, or `http://<vm_ip>`. |
| `setup_code_command` | Prints the one-time setup code. |
| `vm_uuid` | UUID of the VM. |

## Changing settings and upgrading

The VM ignores later changes to the cloud-init data. So a changed secret or
image version in Terraform does not touch the VM. Make such changes on the
VM:

1. Log in, and run `sudo -i`.
2. Edit `/opt/netmapper/.env`.
3. Run `cd /opt/netmapper && docker compose up -d`.

For a new release, change `NETMAPPER_VERSION` and the three digests in `.env`
in the same way. Follow [docs/operations/upgrade.md](../../docs/operations/upgrade.md)
for the backup first. The scripts in `scripts/` are not copied to the VM;
copy them from the release if you want to use them.

A changed database password in `.env` does not change the role in an
existing database. Run this after the change:

```bash
docker compose up -d db && docker compose exec db sh /docker-entrypoint-initdb.d/10-netmapper-roles.sh
```

## Security notes

- The secrets are in the cloud-init data. The provider attaches it to the
  VM as a CD-ROM (config drive), so anyone with access to the VM, or to the
  VM's configuration in Prism, can read it. Restrict Prism roles for this VM.
- The Terraform state holds the secrets too. Keep it in an encrypted,
  access-controlled backend.
- Back up `NETMAPPER_ENCRYPTION_KEY` separately from the database. Back up
  the VM, or the database (docs/operations), on a schedule: the PostgreSQL
  data is on the system disk.
- Docker Engine comes from the official Docker apt repository, not pinned
  to a version. `package_upgrade: true` installs the OS updates at first
  boot. Plan regular OS updates after that.

## Destroying the deployment

```bash
terraform destroy
```

This deletes the VM and its disk, with the database. Take a backup first.

## License

AGPL-3.0, the same as the rest of NETMapper. The `nutanix/nutanix` provider
is MPL-2.0 and runs as a separate program.
