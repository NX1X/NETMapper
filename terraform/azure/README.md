# NETMapper - Azure starter Terraform module

> **STARTER TEMPLATE - not an Azure-Verified Module.**
> This module deploys the NETMapper backend on Azure App Service, with
> PostgreSQL Flexible Server and Key Vault. It does not deploy the frontend
> (see "Frontend: not deployed by this module"). It is a starting point.
> Production deployments must harden the configuration as noted in the
> "Production hardening" section below.

## What this module provisions

| Resource | Type | Notes |
|---|---|---|
| Resource Group | `azurerm_resource_group` | All resources land here. |
| Virtual Network | `azurerm_virtual_network` | `10.0.0.0/16` |
| PostgreSQL subnet | `azurerm_subnet` | `10.0.1.0/24`; delegated to PostgreSQL Flexible Server. |
| App Service subnet | `azurerm_subnet` | `10.0.2.0/24`; delegated to App Service for VNet integration. |
| Network Security Group | `azurerm_network_security_group` | On the PostgreSQL subnet. Inbound TCP 80 + 443 from Internet; egress unrestricted. |
| Private DNS Zone | `azurerm_private_dns_zone` | Required for PostgreSQL VNet integration. |
| PostgreSQL Flexible Server 18 | `azurerm_postgresql_flexible_server` | B_Standard_B2s (Burstable); 32 GB storage; VNet-integrated (no public access). |
| PostgreSQL database | `azurerm_postgresql_flexible_server_database` | Named `netmapper`. |
| Key Vault (standard) | `azurerm_key_vault` | Stores the encryption key, JWT secret and Postgres password. Docker Hub credentials only if you set them. |
| App Service Plan (Linux P1v2) | `azurerm_service_plan` | Runs the backend. |
| Backend App Service | `azurerm_linux_web_app` | Runs the image in `backend_image` (pinned by digest) on port 8000. VNet-integrated. Sets `NETMAPPER_ENV=production`. System-assigned managed identity for Key Vault. |

## PostgreSQL 18

The module creates PostgreSQL Flexible Server 18, the version that the
Compose file and the Helm chart run. Azure lists 18 as generally available
for new servers
([January 2026 release notes](https://learn.microsoft.com/en-us/azure/postgresql/release-notes-maintenance/2026-january)),
with standard support until 2030-11-14
([version policy](https://learn.microsoft.com/en-us/azure/postgresql/configure-maintain/concepts-version-policy),
checked on 2026-12-25).

**Warning:** a server created on PostgreSQL 16 by an older version of this
module gets an in-place major version upgrade on the next apply. Back up
the database first. See [docs/operations/restore.md](../../docs/operations/restore.md)
and the PostgreSQL 18 part of
[docs/operations/upgrade.md](../../docs/operations/upgrade.md#020-postgresql-18).

## Frontend: not deployed by this module

The frontend image runs nginx-unprivileged on port 8080. Its nginx proxies
the API paths to the fixed host name `backend` on port 8000. Two App
Services cannot reach each other under that name, so a frontend App Service
fails to start. `VITE_API_URL` does not help: Vite reads it only at build
time.

To get the web UI, run the frontend where the backend is reachable as
`backend:8000`. Two options:

1. Run the Compose stack from the repository on a VM.
2. Run both containers on AKS, with a Kubernetes Service named `backend` on
   port 8000 in the same namespace (see the Helm chart in
   [helm/netmapper](../../helm/netmapper)).

This module gives you the backend API at `backend_url`.

## Prerequisites

1. [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli)
   installed and logged in:
   ```bash
   az login
   az account set --subscription <subscription-id>
   ```

2. [Terraform 1.x, 1.15 or later](https://developer.hashicorp.com/terraform/install)
   on your PATH.

3. The following Azure resource providers registered in the target
   subscription:
   ```bash
   az provider register --namespace Microsoft.Web
   az provider register --namespace Microsoft.DBforPostgreSQL
   az provider register --namespace Microsoft.KeyVault
   az provider register --namespace Microsoft.Network
   az provider register --namespace Microsoft.ManagedIdentity
   ```

4. The NETMapper backend image reference, pinned by version and digest (see
   the release notes). The Core images on Docker Hub are public; no
   registry credentials are needed.

5. Your NETMapper secrets ready:
   - `NETMAPPER_ENCRYPTION_KEY` - Fernet key. Generate with:
     ```bash
     python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
     ```
     **WARNING:** if you lose this key, all stored switch passwords become
     unrecoverable. Back it up before first use.
   - `NETMAPPER_JWT_SECRET` - a long random string (at least 32 bytes).
     Changing it invalidates all active user sessions.

## Usage

1. Clone the repository and change into this directory:
   ```bash
   cd terraform/azure
   ```

2. Create a `terraform.tfvars` file (this file is git-ignored in the
   NETMapper repository because it contains secrets):
   ```hcl
   subscription_id          = "00000000-0000-0000-0000-000000000000"
   location                 = "eastus"
   resource_group_name      = "netmapper-rg"
   app_name                 = "netmapper"
   environment              = "prod"

   postgres_admin_password  = "ChangeMe!SecurePassword1"
   netmapper_encryption_key = "<base64-fernet-key>"
   netmapper_jwt_secret     = "<long-random-string>"

   # Database roles for the app (see "Database roles" below). Generate each:
   #   python3 -c "import secrets; print(secrets.token_urlsafe(32))"
   postgres_owner_password  = "<owner password>"
   postgres_app_password    = "<app password>"

   # Optional. Public URL for password-reset links. Empty: reset email is off.
   base_url                 = "https://netmapper.example.com"

   # Required, no default. Version and digest from the release notes.
   backend_image            = "nx1x/netmapper-backend:<version>@sha256:<digest from the release notes>"
   ```

   Leave `dockerhub_username` and `dockerhub_token` unset: the Core images
   are public. The images are linux/amd64 only for now.

3. Initialise and apply:
   ```bash
   terraform init
   terraform plan -out=tfplan
   terraform apply tfplan
   ```

4. After apply, note the outputs:
   ```bash
   terraform output
   ```
   You will see the backend URL, Postgres FQDN, and Key Vault URI.

5. Create the database roles once (next section). The backend cannot start
   before that.

6. Check the backend:
   ```bash
   curl "$(terraform output -raw backend_url)/health"
   ```

The backend runs `alembic upgrade heads` on start as the owner role, then
serves on port 8000 as the runtime role.

## Database roles

NETMapper never connects as the server admin user. It uses two roles:

- `netmapper_owner` owns the `netmapper` database and its schema. Only the
  migrations use it (`DATABASE_MIGRATION_URL`).
- `netmapper_app` is the runtime role (`DATABASE_URL`). It has SELECT,
  INSERT, UPDATE and DELETE on the tables and USAGE and SELECT on the
  sequences. Default privileges cover tables that later migrations add. It
  cannot CREATE or DROP.

The module puts both connection URLs in Key Vault (`netmapper-database-url`
and `netmapper-database-migration-url`) and passes them to the App Service
as Key Vault references. The azurerm provider cannot create roles inside
PostgreSQL. Create them once with the SQL files in `deploy/postgres-init/`:

1. Use a machine that can reach the server inside the VNet, for example a
   short-lived VM in the VNet. The server has no public access.
2. As the admin user, create the roles and give the database to the owner.
   Use the passwords from `terraform.tfvars`:
   ```bash
   PGPASSWORD='<admin password>' psql \
     "host=<postgres_fqdn> port=5432 dbname=netmapper user=netmapperadmin sslmode=require" \
     -v ON_ERROR_STOP=1 -v db=netmapper \
     -v owner=netmapper_owner -v owner_password='<owner password>' \
     -v app=netmapper_app -v app_password='<app password>' \
     -f deploy/postgres-init/netmapper-roles.psql
   ```
3. As the owner role, grant the runtime privileges:
   ```bash
   PGPASSWORD='<owner password>' psql \
     "host=<postgres_fqdn> port=5432 dbname=netmapper user=netmapper_owner sslmode=require" \
     -v ON_ERROR_STOP=1 -v owner=netmapper_owner -v app=netmapper_app \
     -f deploy/postgres-init/netmapper-grants.psql
   ```
4. Restart the backend App Service.

The admin user is a member of `azure_pg_admin`, not a real superuser. If
step 2 fails with "must be able to SET ROLE", run
`GRANT netmapper_owner TO netmapperadmin;` as the admin user and repeat it.
I did not test these steps against a real Azure server.

`NETMAPPER_FORWARDED_ALLOW_IPS` (variable `forwarded_allow_ips`) lists the
addresses that uvicorn trusts for X-Forwarded-For. The default `127.0.0.1`
trusts no proxy, so the audit log shows the address of the App Service
front end. I did not verify which address range App Service uses for it.
Never set `*`.

## Secrets in the backend App Service

The backend App Service app settings use
`@Microsoft.KeyVault(SecretUri=...)` references. Azure resolves these
at runtime using the app's system-assigned managed identity, so secret
values are never visible in plaintext in the Azure portal. This includes
`DATABASE_URL` and `DATABASE_MIGRATION_URL`.

**Alternative: secrets from files**

Core reads secrets from environment variables or files; see
`backend/netmapper/secrets_provider.py`.

## Outputs

| Name | Description |
|---|---|
| `backend_url` | HTTPS URL of the NETMapper backend (API only). |
| `postgres_fqdn` | PostgreSQL Flexible Server FQDN. |
| `key_vault_uri` | Key Vault URI. |
| `resource_group_name` | Resource group containing all resources. |
| `vnet_id` | Virtual network resource ID. |

## Production hardening (must-do before customer-facing deployments)

The following items are intentionally out of scope for this starter
module but are required for a security-hardened production deployment:

- **Private endpoints** for Key Vault. Set
  `network_acls.default_action = "Deny"` on the Key Vault so it is not
  reachable from the public internet.
- **Customer-managed keys (CMK)** for storage encryption. The starter
  uses platform-managed keys (Microsoft manages the key lifecycle).
- **Azure Application Gateway with WAF policy** in front of the App
  Service. The starter exposes the App Service directly; a WAF absorbs
  DDoS and OWASP Top 10 at the edge.
- **Azure Monitor diagnostic settings** on all resources. Enable and
  route logs to a Log Analytics workspace.
- **Azure Defender for PostgreSQL** (Microsoft Defender for Cloud).
- **Terraform remote state** in Azure Blob Storage with state locking
  via a storage account lock lease. The starter uses local state.
- **Purge protection** on Key Vault (`purge_protection_enabled = true`).
  The starter sets this to false to allow `terraform destroy` during
  evaluation.
- **Stricter NSG rules** on each subnet.

## Destroying the deployment

```bash
terraform destroy
```

Note: if you have enabled purge protection on Key Vault, soft-deleted
vaults must be manually purged before a name can be reused.

## License

This Terraform module is part of NETMapper Core and is licensed under the
AGPL-3.0-only license. See `LICENSE` in the repository root.
