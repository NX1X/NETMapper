# NETMapper - GCP starter Terraform module

> **STARTER TEMPLATE - not a Google Cloud Blueprint or Assured Workloads
> configuration.**
> This module provisions the infrastructure for NETMapper on GCP: GKE,
> Cloud SQL PostgreSQL, a static IP for the load balancer, Secret Manager,
> and Artifact Registry. It does not deploy the NETMapper workloads.
> Deploy them after apply (see "Deploying NETMapper on GKE"). It is a
> starting point. Production deployments must harden the configuration as
> noted in the "Production hardening" section below.

## What this module provisions

| Resource | Notes |
|---|---|
| VPC + 1 subnet (10.0.0.0/16) | Secondary ranges for GKE pods + services |
| Private Services Access peering | Required for Cloud SQL private IP |
| GKE Autopilot cluster (default) | Or GKE Standard 2-node e2-medium pool |
| Cloud SQL PostgreSQL 18 | Private IP only; zonal (flip to REGIONAL for HA) |
| Global static IP | Reserved for the HTTPS load balancer that the GKE Ingress creates |
| Secret Manager (x2) | NETMAPPER_ENCRYPTION_KEY + NETMAPPER_JWT_SECRET |
| Artifact Registry repos (x2) | `netmapper-backend` + `netmapper-frontend` |
| Google Service Account | Workload Identity binding for Secret Manager access |

## PostgreSQL 18

The module creates Cloud SQL PostgreSQL 18, the version that the Compose
file and the Helm chart run. Cloud SQL lists 18 as its default version
([database versions](https://docs.cloud.google.com/sql/docs/postgres/db-versions),
checked on 2026-12-25). It is generally available from 2025-11-20
([release notes](https://docs.cloud.google.com/sql/docs/postgres/release-notes)).
The versions page does not say whether the shared-core default tier
(`db-f1-micro`) works with 18. This module was not tested with it, so check
it before you apply.

**Warning:** an instance created on PostgreSQL 16 by an older version of
this module gets an in-place major version upgrade on the next apply. Back
up the database first. See [docs/operations/restore.md](../../docs/operations/restore.md)
and the PostgreSQL 18 part of
[docs/operations/upgrade.md](../../docs/operations/upgrade.md#020-postgresql-18).

## Cost estimate

At default settings in `us-central1` (Autopilot pricing is per-pod resource):

| Item | Monthly cost |
|---|---|
| GKE Autopilot (idle cluster) | ~$74 (control plane only when no pods run) |
| GKE Autopilot pods (varies) | ~$30-100 depending on resource requests |
| Cloud SQL db-f1-micro (zonal) | ~$25 |
| HTTPS Load Balancer | ~$20 |
| Artifact Registry storage | ~$1 |
| Secret Manager | ~$1 |
| **Total (approximate)** | **~$150-220/mo** |

Switch to GKE Standard with 2x e2-medium nodes for a more predictable
~$70 node cost at the expense of autopilot convenience.

## Prerequisites

### 1. Enable APIs

Run this once in the target project before `terraform apply`:

```bash
gcloud config set project <your-project-id>

gcloud services enable \
  container.googleapis.com \
  sqladmin.googleapis.com \
  secretmanager.googleapis.com \
  artifactregistry.googleapis.com \
  servicenetworking.googleapis.com \
  compute.googleapis.com
```

### 2. Authenticate

```bash
gcloud auth application-default login
# or: export GOOGLE_APPLICATION_CREDENTIALS=/path/to/service-account-key.json
```

### 3. Terraform 1.x, 1.15 or later

```bash
terraform --version
```

## Usage

1. Clone the repository and change into this directory:
   ```bash
   cd terraform/gcp
   ```

2. Create a `terraform.tfvars` file (git-ignored in this repo):
   ```hcl
   project_id       = "my-gcp-project-123"
   region           = "us-central1"
   cluster_name     = "netmapper-gke"
   app_name         = "netmapper"
   enable_autopilot = true
   postgres_password = "ChangeMe!SecurePassword1"
   postgres_tier    = "db-f1-micro"
   ```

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

## DNS setup (operator step)

A Google-managed certificate needs a DNS A record before Google can
provision it. After `terraform apply`:

1. Get the reserved static IP:
   ```bash
   terraform output lb_ip
   ```

2. Create a DNS A record at your domain registrar or Cloud DNS:
   - Name: your domain, for example `netmapper.example.com`
   - Type: A
   - Value: `<lb_ip>`

3. Create the Ingress and the `ManagedCertificate` (see "Deploying
   NETMapper on GKE"). Google takes approximately 20 minutes to provision
   the managed certificate once DNS propagates.

## Populating secrets after apply

The module creates placeholder Secret Manager versions. Populate them
before starting the workload:

```bash
# Generate Fernet key
FERNET_KEY=$(python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")
echo -n "$FERNET_KEY" | gcloud secrets versions add netmapper-encryption-key \
  --project <project-id> --data-file=-

# Generate JWT secret
JWT_SECRET=$(openssl rand -hex 32)
echo -n "$JWT_SECRET" | gcloud secrets versions add netmapper-jwt-secret \
  --project <project-id> --data-file=-
```

**WARNING:** if you lose `NETMAPPER_ENCRYPTION_KEY`, all stored switch
passwords become unrecoverable. Back it up before first use.

Terraform writes the placeholder `OPERATOR_MUST_SET_THIS_VALUE` only once.
The secret versions ignore later changes to `secret_data`, so a later
`terraform apply` does not overwrite the value you set.

## Mirroring Docker Hub images to Artifact Registry

```bash
# Authenticate
gcloud auth configure-docker us-central1-docker.pkg.dev

# Mirror backend
docker pull "nx1x/netmapper-backend:${NETMAPPER_VERSION}@${NETMAPPER_BACKEND_DIGEST}"
docker tag "nx1x/netmapper-backend:${NETMAPPER_VERSION}@${NETMAPPER_BACKEND_DIGEST}" \
  us-central1-docker.pkg.dev/<project-id>/netmapper-backend/netmapper-backend:${NETMAPPER_VERSION}
docker push us-central1-docker.pkg.dev/<project-id>/netmapper-backend/netmapper-backend:${NETMAPPER_VERSION}

# Mirror frontend
docker pull "nx1x/netmapper-frontend:${NETMAPPER_VERSION}@${NETMAPPER_FRONTEND_DIGEST}"
docker tag "nx1x/netmapper-frontend:${NETMAPPER_VERSION}@${NETMAPPER_FRONTEND_DIGEST}" \
  us-central1-docker.pkg.dev/<project-id>/netmapper-frontend/netmapper-frontend:${NETMAPPER_VERSION}
docker push us-central1-docker.pkg.dev/<project-id>/netmapper-frontend/netmapper-frontend:${NETMAPPER_VERSION}
```

The published images are linux/amd64 only for now. After the push, read
the digest back from your own registry. Deploy by that digest.

```bash
docker buildx imagetools inspect <your-registry>/netmapper-backend:$NETMAPPER_VERSION | grep Digest
```

## Deploying NETMapper on GKE

This module does not deploy the workloads. Two facts shape the deployment:

- The frontend image listens on port 8080 (nginx-unprivileged, not root).
- The frontend nginx proxies the API paths to the host name `backend` on
  port 8000. So the backend Service must be named `backend`, in the same
  namespace, on port 8000.

NETMapper never connects as the `netmapper` Cloud SQL user. Cloud SQL makes
every built-in user a member of `cloudsqlsuperuser`, so this module keeps
`netmapper` as the admin user only. The app uses two roles that you create
with SQL:

- `netmapper_owner` owns the database and its schema. Only the migrations
  (`alembic upgrade heads`) use it.
- `netmapper_app` is the runtime role. It has SELECT, INSERT, UPDATE and
  DELETE on the tables and USAGE and SELECT on the sequences. Default
  privileges cover tables that later migrations add. It cannot CREATE or DROP.

Do not create these two with `google_sql_user` or the console: that would
make them members of `cloudsqlsuperuser` as well.

Deploy in this order:

1. Create the database roles. Generate two passwords, for example with
   `python3 -c "import secrets; print(secrets.token_urlsafe(32))"`. Cloud SQL
   has a private IP only, so run psql in a Pod inside the cluster. The image
   is the pinned official `postgres` image that CI uses. Its psql (18)
   matches the PostgreSQL 18 server that this module creates.
   ```bash
   IMG='postgres:18.7@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579'
   CONN="host=$(terraform output -raw cloudsql_private_ip) port=5432 dbname=netmapper sslmode=require"

   # As the admin user: create the roles, give the database to the owner.
   kubectl run netmapper-db-roles -i --rm --restart=Never --image="$IMG" \
     --env="PGPASSWORD=<postgres_password>" -- \
     psql "$CONN user=netmapper" -v ON_ERROR_STOP=1 -v db=netmapper \
       -v owner=netmapper_owner -v owner_password='<owner password>' \
       -v app=netmapper_app -v app_password='<app password>' \
       -f - < ../../deploy/postgres-init/netmapper-roles.psql

   # As the owner role: grant the runtime privileges.
   kubectl run netmapper-db-grants -i --rm --restart=Never --image="$IMG" \
     --env="PGPASSWORD=<owner password>" -- \
     psql "$CONN user=netmapper_owner" -v ON_ERROR_STOP=1 \
       -v owner=netmapper_owner -v app=netmapper_app \
       -f - < ../../deploy/postgres-init/netmapper-grants.psql
   ```
   `cloudsqlsuperuser` is not a real superuser. If the first command fails
   with "must be able to SET ROLE", run `GRANT netmapper_owner TO netmapper;`
   as `netmapper` and repeat it. If Cloud SQL refuses `sslmode=require`
   without a server certificate setup, check the instance SSL mode. The
   passwords are in the Pod arguments while it runs; the Pod is deleted when
   the command ends.
2. Create the two Secrets that the Helm chart
   ([helm/netmapper](../../helm/netmapper)) expects. Use the Cloud SQL
   private IP (`terraform output -raw cloudsql_private_ip`). URL-encode the
   passwords if they have special characters. `database-url` is the runtime
   role (`DATABASE_URL`). `database-migration-url` is the owner role
   (`DATABASE_MIGRATION_URL`).
   ```bash
   kubectl create secret generic netmapper-db \
     --from-literal=database-url='postgresql+psycopg://netmapper_app:<app password>@<cloudsql_private_ip>:5432/netmapper' \
     --from-literal=database-migration-url='postgresql+psycopg://netmapper_owner:<owner password>@<cloudsql_private_ip>:5432/netmapper'
   kubectl create secret generic netmapper-secrets \
     --from-literal=encryption-key='<fernet key>' \
     --from-literal=jwt-secret='<jwt secret>' \
     --from-literal=metrics-token='<metrics token>'
   ```
   The chart requires `metrics-token`, the bearer token for `/metrics`.
   Generate it like the passwords above.
3. Install the backend chart. Name the Service `backend` and set its port
   to 8000. The chart sets `NETMAPPER_ENV=production`.
   ```bash
   helm install netmapper ../../helm/netmapper \
     --set fullnameOverride=backend \
     --set service.port=8000 \
     --set image.repository=<region>-docker.pkg.dev/<project-id>/netmapper-backend/netmapper-backend \
     --set image.tag=<version> \
     --set image.digest=sha256:<digest from your registry> \
     --set externalDatabase.existingSecret=netmapper-db \
     --set secrets.existingSecret=netmapper-secrets \
     --set baseUrl=https://<your domain> \
     --set forwardedAllowIps=<Pod CIDR of the cluster>
   ```
   `baseUrl` (`NETMAPPER_BASE_URL`) is the public URL used in
   password-reset links. Empty: the reset email is disabled.
   `forwardedAllowIps` (`NETMAPPER_FORWARDED_ALLOW_IPS`, comma-separated)
   lists the addresses that uvicorn trusts for X-Forwarded-For (the
   frontend Pods). Never use `*`.
4. Deploy the frontend as a Deployment and a Service with
   `targetPort: 8080`. Pin the image by digest.
5. Create a `ManagedCertificate` for your domain and an Ingress that sends
   all paths to the frontend Service. Add these Ingress annotations:
   - `kubernetes.io/ingress.global-static-ip-name: <terraform output -raw lb_ip_name>`
   - `networking.gke.io/managed-certificates: <ManagedCertificate name>`

   The GKE Ingress controller then creates the HTTPS load balancer on the
   reserved IP.

Session cookies are `Secure` by default. Serve NETMapper over HTTPS. Over
plain HTTP, login fails unless you set `NETMAPPER_COOKIE_SECURE=false` on
the backend. Use that only for a short test.

## Connecting kubectl to the cluster

```bash
$(terraform output -raw kubeconfig_command)
kubectl get nodes
```

## Workload Identity

The module creates a Google Service Account bound to the Kubernetes
ServiceAccount `default/netmapper`. Annotate your Kubernetes
ServiceAccount before deploying:

```bash
kubectl annotate serviceaccount netmapper \
  iam.gke.io/gcp-service-account=$(terraform output -raw workload_identity_sa_email)
```

The pod can then fetch secrets from Secret Manager without needing
to mount a JSON key file.

## Secrets management

Secret Manager stores `NETMAPPER_ENCRYPTION_KEY` and
`NETMAPPER_JWT_SECRET`. Access them from the pod via the Secret Manager
API (using the Workload Identity SA) or via the GCP Secret Manager CSI
driver / External Secrets Operator.

**Alternative: secrets from files**

Core reads secrets from environment variables or files; see
`backend/netmapper/secrets_provider.py`.

## Production hardening

The following items are out of scope for this starter module but are
required for a security-hardened production deployment:

- **Regional Cloud SQL** (`availability_type = "REGIONAL"`) for HA
  with automatic failover.
- **Private GKE cluster** (`enable_private_nodes = true`) with no
  public node IPs and a Cloud NAT for egress.
- **Customer-managed encryption keys (CMEK)** for Cloud SQL and
  Secret Manager via Cloud KMS.
- **Cloud Armor WAF policy** attached to the load balancer backend
  service (OWASP rule set).
- **VPC Service Controls** perimeter around Cloud SQL, Secret Manager,
  and Artifact Registry to prevent data exfiltration.
- **Cloud Monitoring + Cloud Logging** dashboards and alerting policies.
- **Binary Authorization** on GKE to enforce signed container images.
- **Terraform remote state** in a GCS bucket with versioning and
  object lock.
- **Least-privilege IAM** - scope the Terraform SA and the workload SA
  down to the minimum required.

## Destroying the deployment

```bash
terraform destroy
```

Note: Cloud SQL `deletion_protection` is `false` in the starter to
allow `terraform destroy`. Set it to `true` for production.

## License

This Terraform module is part of NETMapper Core and is licensed under the
AGPL-3.0-only license. See `LICENSE` in the repository root.
