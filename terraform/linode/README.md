# NETMapper - Linode (Akamai Cloud) starter Terraform module

> **STARTER TEMPLATE - not an official Linode-verified module.**
> This module deploys NETMapper on Linode Kubernetes Engine (LKE) with
> Linode Managed PostgreSQL, a NodeBalancer, and Linode Object Storage. It
> is a starting point. Production deployments must harden the
> configuration as noted in the "Production hardening" section below.

## What this module provisions

| Resource | Type | Notes |
|---|---|---|
| LKE cluster | `linode_lke_cluster` | `g6-standard-2` nodes x 2 by default. |
| Managed PostgreSQL 18 | `linode_database_postgresql_v2` | `g6-nanode-1` by default; 1 node. |
| Object Storage bucket | `linode_object_storage_bucket` | Private; used for SBOM artifact storage. |
| Docker Hub pull secret | `kubernetes_secret_v1` | Only when you set Docker Hub credentials. Not needed for the public Core images. |
| Database Secret | `kubernetes_secret_v1` | `netmapper-db`. Key `database-url` is the runtime role `netmapper_app` (`DATABASE_URL`). Key `database-migration-url` is the owner role `netmapper_owner` (`DATABASE_MIGRATION_URL`). Passwords URL-encoded, `sslmode=require`. The root user is never used by the app. |
| App Secret | `kubernetes_secret_v1` | `netmapper-secrets`, keys `encryption-key`, `jwt-secret` and `metrics-token` (bearer token for `/metrics`; the chart requires it). |
| Backend | `helm_release` | The repository chart [helm/netmapper](../../helm/netmapper). Service `backend` on port 8000. Sets `NETMAPPER_ENV=production`. |
| Frontend | `kubernetes_deployment_v1` | The frontend image, container port 8080. |
| NodeBalancer | `kubernetes_service_v1` | Type `LoadBalancer`. Public port 80 to container port 8080. The LKE cloud-controller-manager creates the NodeBalancer. |

How the parts connect:

- The frontend image runs nginx-unprivileged on port 8080.
- Its nginx proxies the API paths to the host name `backend` on port 8000.
- The backend chart is released with `fullnameOverride=backend` and
  `service.port=8000`, so that name resolves in the `default` namespace.

The Linode provider cannot create a database or a user inside the
PostgreSQL cluster. You create the database and two roles once after apply
(step 5):

- `netmapper_owner` owns the database and its schema. Only the migrations
  (`alembic upgrade heads`) use it.
- `netmapper_app` is the runtime role that the backend connects as. It has
  SELECT, INSERT, UPDATE and DELETE on the tables and USAGE and SELECT on the
  sequences. Default privileges cover tables that later migrations add. It
  cannot CREATE or DROP.

You choose both passwords (`postgres_owner_password`, `postgres_app_password`).

> **`postgres_allow_list` is required.** It has no default, and `0.0.0.0/0`
> is refused. List your workstation IP for the bootstrap, and the LKE node
> IPs for the backend (see step 5).

## PostgreSQL 18

The module creates Managed PostgreSQL 18 (`engine_id = "postgresql/18"`),
the version that the Compose file and the Helm chart run. The engines API
(`GET https://api.linode.com/v4/databases/engines`) lists `postgresql/18`,
and [Database engines and plans](https://techdocs.akamai.com/cloud-computing/docs/database-engines-plans)
lists versions 15 to 18 (both checked on 2026-12-25).

**Warning:** a cluster created on PostgreSQL 16 by an older version of this
module gets an in-place major version upgrade on the next apply. Back up
the database first. See [docs/operations/restore.md](../../docs/operations/restore.md)
and the PostgreSQL 18 part of
[docs/operations/upgrade.md](../../docs/operations/upgrade.md#020-postgresql-18).

## Cost estimate (default sizes, us-east region, 2026-06 pricing)

| Resource | Monthly cost |
|---|---|
| LKE cluster (2 x `g6-standard-2`, 4 GB RAM each) | ~$24 (2 x $12) |
| Managed PostgreSQL `g6-nanode-1` | ~$15 |
| Linode NodeBalancer | ~$10 |
| Object Storage (first 250 GB) | ~$2.50 |
| **Total** | **~$51/mo** |

> Estimate rounds up to approximately **$48-60/mo** depending on egress.
> See the [Linode pricing page](https://www.linode.com/pricing/) for current
> rates. Enabling high-availability Postgres (`cluster_size = 3`) adds ~$30/mo.

## Prerequisites

1. [Terraform 1.x, 1.15 or later](https://developer.hashicorp.com/terraform/install) on
   your PATH.
2. A Linode personal access token with read/write scopes for:
   - Linodes, LKE, Managed Databases, NodeBalancers, Object Storage.
   Create one at [cloud.linode.com/profile/tokens](https://cloud.linode.com/profile/tokens).
3. [linode-cli](https://www.linode.com/docs/products/tools/cli/guides/install/)
   installed (used for the kubeconfig retrieval command in the outputs).
4. `psql` on your workstation, for the database bootstrap step.
5. The NETMapper image references, pinned by version and digest (see the
   release notes). The Core images on Docker Hub are public; no registry
   credentials are needed.
6. A checkout of the full repository. The module reads the Helm chart from
   `../../helm/netmapper`.

## Usage

### 1. Create a tfvars file

```hcl
# terraform.tfvars  (NEVER commit this file - add it to .gitignore)
linode_token             = "LINODE_TOKEN_REDACTED"
netmapper_encryption_key = "FERNET_KEY_REDACTED"
netmapper_jwt_secret     = "JWT_SECRET_REDACTED"
# Bearer token for /metrics, at least 24 characters, for example:
#   python3 -c "import secrets; print(secrets.token_urlsafe(32))"
netmapper_metrics_token  = "METRICS_TOKEN_REDACTED"

# Required, no default. Version and digest from the release notes.
# Format: <repository>:<version>@sha256:<digest>
backend_image  = "nx1x/netmapper-backend:<version>@sha256:<digest from the release notes>"
frontend_image = "nx1x/netmapper-frontend:<version>@sha256:<digest from the release notes>"

# Required. Database roles. Generate each password, for example:
#   python3 -c "import secrets; print(secrets.token_urlsafe(32))"
postgres_owner_password = "OWNER_PASSWORD_REDACTED"
postgres_app_password   = "APP_PASSWORD_REDACTED"

# Required. Who may reach the database. First apply: your workstation only.
# After the first apply, add the LKE node IPs (step 5).
postgres_allow_list = ["203.0.113.10/32"]

# Optional. Public URL for password-reset links. Empty: reset email is off.
base_url = "https://netmapper.example.com"
# Optional. Trust X-Forwarded-For only from the frontend Pods (the LKE Pod
# CIDR, 10.2.0.0/16 by default).
forwarded_allow_ips = "10.2.0.0/16"
```

Leave `dockerhub_username` and `dockerhub_token` unset: the Core images are
public. The images are linux/amd64 only for now.

The module splits `backend_image` into `image.repository`, `image.tag` and
`image.digest` for the Helm chart. The frontend Deployment uses the full
reference.

### 2. Generate a Fernet key (one-time)

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

> Warning: losing this key makes all stored switch passwords unrecoverable.
> Store it in a password manager or secrets vault.

### 3. Decide on HTTPS

The NodeBalancer serves plain HTTP on port 80. Session cookies are `Secure`
by default (`cookie_secure = true`), so login over plain HTTP fails.

1. For production, put TLS in front (see the hardening checklist) and keep
   `cookie_secure = true`.
2. For a short test over plain HTTP only, set `cookie_secure = false`.

### 4. Apply

```bash
terraform init
terraform plan
terraform apply
```

Apply typically takes 10-15 minutes (LKE cluster provisioning + Managed
Database initialization are the slowest steps). The module does not wait
for the backend to become ready, because the database does not exist yet.

### 5. Create the database and the roles

Run these steps from your workstation. Its IP must be in
`postgres_allow_list`. The role SQL is in `deploy/postgres-init/` at the
repository root.

1. Read the connection details:
   ```bash
   export PGHOST=$(terraform output -raw postgres_host)
   export PGPORT=$(terraform output -raw postgres_port)
   export PGUSER=$(terraform output -raw postgres_root_username)
   export PGPASSWORD=$(terraform output -raw postgres_root_password)
   ```
2. Create the database. Connect to the default database that Cloud Manager
   shows for the cluster (for example `defaultdb`):
   ```bash
   psql "sslmode=require dbname=defaultdb" -c 'CREATE DATABASE netmapper;'
   ```
3. Create the two roles and give the database to the owner role. Use the
   same passwords as in `terraform.tfvars`:
   ```bash
   psql "sslmode=require dbname=netmapper" -v ON_ERROR_STOP=1 \
     -v db=netmapper \
     -v owner=netmapper_owner -v owner_password='OWNER_PASSWORD' \
     -v app=netmapper_app -v app_password='APP_PASSWORD' \
     -f ../../deploy/postgres-init/netmapper-roles.psql
   ```
   The root user may not be a real superuser. If this step fails with
   "must be able to SET ROLE", run
   `psql "sslmode=require dbname=netmapper" -c 'GRANT netmapper_owner TO CURRENT_USER;'`
   and repeat it.
4. Grant the runtime privileges, connected as the owner role:
   ```bash
   PGUSER=netmapper_owner PGPASSWORD='OWNER_PASSWORD' \
     psql "sslmode=require dbname=netmapper" -v ON_ERROR_STOP=1 \
       -v owner=netmapper_owner -v app=netmapper_app \
       -f ../../deploy/postgres-init/netmapper-grants.psql
   ```
5. Add the LKE node IPs to `postgres_allow_list` and apply again. List them
   with `kubectl get nodes -o wide` (column EXTERNAL-IP). A recycled node
   gets a new IP: update the list then too.
6. Restart the backend. It runs `alembic upgrade heads` on start, as the
   owner role:
   ```bash
   kubectl rollout restart deployment/backend -n default
   ```

I did not test these steps against a real Linode cluster.

### 6. Configure kubectl

```bash
linode-cli lke kubeconfig-view <cluster_id> --json \
  | jq -r '.[].kubeconfig' \
  | base64 -d > ~/.kube/netmapper-linode.yaml
export KUBECONFIG=~/.kube/netmapper-linode.yaml
kubectl get pods -n default
```

## Outputs table

| Output | Description |
|---|---|
| `cluster_api_endpoint` | LKE Kubernetes API server HTTPS endpoint. |
| `kubeconfig_command` | Shell command to retrieve and configure the kubeconfig. |
| `postgres_host` | Primary PostgreSQL hostname. |
| `postgres_port` | PostgreSQL port. |
| `postgres_root_username` | Root username (sensitive). |
| `postgres_root_password` | Root password (sensitive). |
| `load_balancer_ip` | Public IP of the Linode NodeBalancer. |
| `object_storage_bucket` | Object Storage bucket label. |
| `object_storage_hostname` | S3-compatible hostname of the bucket. |

## Production hardening checklist

- [ ] Enable LKE auto-scaling (`autoscaler` block on the node pool).
- [ ] Enable Managed PostgreSQL high availability (`cluster_size = 3` in the database resource).
- [ ] Remove your workstation IP from `postgres_allow_list` after the bootstrap. Keep only the LKE node IPs.
- [ ] Store `NETMAPPER_ENCRYPTION_KEY` and `NETMAPPER_JWT_SECRET` in the Kubernetes Secrets Store CSI driver instead of a plain Kubernetes Secret.
- [ ] Configure Terraform remote state (e.g. using the Linode Object Storage S3 backend) so state is not local-only.
- [ ] Enable Object Storage bucket versioning for SBOM artifact integrity.
- [ ] Point a custom domain at the `load_balancer_ip` output and terminate TLS (for example cert-manager + Let's Encrypt with an Ingress). Keep `cookie_secure = true`.
- [ ] Pin the LKE Kubernetes version (`k8s_version`) and test upgrades before applying them in production.
