# NETMapper - Oracle Cloud Infrastructure (OCI) starter Terraform module

> **STARTER TEMPLATE - not an OCI Landing Zone or CIS Benchmark baseline.**
> This module provisions the infrastructure for NETMapper on OCI: Oracle
> Kubernetes Engine (OKE), OCI Database with PostgreSQL 18, OCI Vault, and
> OCI Container Registry (OCIR). It does not deploy the NETMapper workloads.
> Deploy them after apply (see "Deploying NETMapper on OKE"). It is a
> starting point. Production deployments must harden the configuration as
> noted in the "Production hardening" section below.

## What this module provisions

| Resource | Notes |
|---|---|
| VCN (10.0.0.0/16) | Internet Gateway + NAT Gateway |
| Public subnet (10.0.1.0/24) | Kubernetes API endpoint, and the load balancers that OKE creates for `LoadBalancer` Services |
| Private subnet (10.0.2.0/24) | OKE nodes + PostgreSQL |
| OKE cluster (Kubernetes v1.31.1) | Public API endpoint; nodes in private subnet |
| OKE node pool | `var.node_count` nodes of `var.node_shape` (default VM.Standard.E4.Flex) |
| OCI Database with PostgreSQL | Major version `var.postgres_major_version` (default 18), `var.postgres_shape`, 1 instance, private endpoint on `var.postgres_private_ip` (default 10.0.2.10) |
| OCI Vault + master key | AES-256 key in a DEFAULT vault |
| Vault secrets (x2) | NETMAPPER_ENCRYPTION_KEY + NETMAPPER_JWT_SECRET (placeholders) |
| OCIR repos (x2) | `netmapper-backend` + `netmapper-frontend` (private) |

The module does not create a load balancer itself. A load balancer made in
Terraform would have no backends. The OKE cloud-controller-manager creates
one, with live backends, when you deploy the frontend Service of type
`LoadBalancer`.

## Cost estimate

Approximate, on-demand. Check the OCI price list for your region.

| Item | Monthly cost |
|---|---|
| OKE control plane (basic cluster) | $0 (pay for nodes only) |
| 2x VM.Standard.E4.Flex (1 OCPU, 16 GB) | ~$30 |
| OCI Database with PostgreSQL (2 OCPU, 32 GB) | paid; no Always Free tier |
| OCI Load Balancer (created by OKE, flexible) | ~$10 |
| OCI Vault (DEFAULT type) | $0 (first vault free) |
| OCIR storage (first 500 MB free/month) | ~$0-1 |

## OCI Auth prerequisites

### Option A: User principal (local workstation)

```bash
oci setup config
# Prompts for tenancy OCID, user OCID, region, key file path.
# Creates ~/.oci/config with the user_principal auth.
```

### Option B: Instance principal (recommended on OCI compute)

```bash
export OCI_CLI_AUTH=instance_principal
```

No key file needed when Terraform runs on an OCI VM with an instance
principal IAM policy granting the required permissions.

### Option C: Resource principal (OCI Functions / OKE pods)

Not needed for the Terraform apply itself, but use this from inside
OKE pods to access Vault secrets without storing credentials.

## Prerequisites

1. OCI CLI installed: https://docs.oracle.com/en-us/iaas/Content/API/SDKDocs/cliinstall.htm
2. Terraform 1.x, 1.15 or later, on your PATH.
3. Your tenancy OCID + compartment OCID ready.
4. OCI Database with PostgreSQL available in your region, with service
   limits for the shape in `postgres_shape`.

## Usage

1. Clone the repository and change into this directory:
   ```bash
   cd terraform/oci
   ```

2. Create a `terraform.tfvars` file (git-ignored in this repo):
   ```hcl
   tenancy_ocid            = "ocid1.tenancy.oc1..aaaa..."
   compartment_ocid        = "ocid1.compartment.oc1..aaaa..."
   region                  = "us-ashburn-1"
   cluster_name            = "netmapper-oke"
   app_name                = "netmapper"
   node_shape              = "VM.Standard.E4.Flex"
   node_ocpus              = 1
   node_memory_gb          = 16
   node_count              = 2
   postgres_admin_username = "netmapper"
   postgres_admin_password = "ChangeMe!SecurePassword1"
   postgres_major_version  = "18"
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

## PostgreSQL major version

`postgres_major_version` selects the PostgreSQL major version of the DB
system. The default is `"18"`, the version that the Compose file and the
Helm chart run. The variable accepts the versions that OCI Database with
PostgreSQL offers: `"14"`, `"15"`, `"16"`, `"17"` and `"18"`. Source: the
[OCI Database with PostgreSQL release notes](https://docs.oracle.com/en-us/iaas/releasenotes/services/postgresql/),
checked on 2026-12-25. PostgreSQL 18 is selectable from 2026-10-15.

**Changing the version of a live DB system destroys the database.** In
the pinned OCI provider (8.29.0), `db_version` forces a new resource.
Terraform destroys the DB system with its data and creates a new, empty
one. `terraform plan` shows this as "must be replaced". To change the
version:

1. Back up the `netmapper` database with `pg_dump` from a Pod in the
   cluster, as in the bootstrap step below.
2. Change `postgres_major_version` and apply.
3. Repeat the bootstrap step below on the new DB system.
4. Restore the dump. See [docs/operations/restore.md](../../docs/operations/restore.md)
   and the PostgreSQL 18 notes in
   [docs/operations/upgrade.md](../../docs/operations/upgrade.md#020-postgresql-18).

**Upgrading from an older version of this module.** Older versions of
this module always created PostgreSQL 16. Before you plan with this
version, set `postgres_major_version = "16"` in `terraform.tfvars`. Without
it, the new default of 18 replaces your DB system.

OCI also offers in-place major version upgrades from 2026-10-20 (same
release notes). This module does not use them: the pinned provider has no
setting for them.

## Populating secrets after apply

The module creates placeholder Vault secret versions. Populate them
before starting the workload:

```bash
# Generate Fernet key
FERNET_KEY=$(python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")

# Update encryption key secret
oci vault secret update-base64 \
  --secret-id $(terraform output -json vault_secret_ocids | jq -r '.encryption_key') \
  --secret-content-content $(echo -n "$FERNET_KEY" | base64)

# Update JWT secret
JWT_SECRET=$(openssl rand -hex 32)
oci vault secret update-base64 \
  --secret-id $(terraform output -json vault_secret_ocids | jq -r '.jwt_secret') \
  --secret-content-content $(echo -n "$JWT_SECRET" | base64)
```

**WARNING:** if you lose `NETMAPPER_ENCRYPTION_KEY`, all stored switch
passwords become unrecoverable. Back it up before first use.

Terraform writes the placeholder `OPERATOR_MUST_SET_THIS_VALUE` only once.
The secrets ignore later changes to `secret_content`, so a later
`terraform apply` does not overwrite the value you set.

## Connecting kubectl to the cluster

```bash
$(terraform output -raw kubeconfig_command)
kubectl get nodes
```

## Pushing images to OCIR

Get your tenancy namespace:
```bash
oci os ns get
```

Then tag and push:
```bash
# Log in to OCIR
docker login <region>.ocir.io \
  --username "<tenancy-namespace>/oracleidentitycloudservice/<your-email>"

# Mirror backend
docker pull "nx1x/netmapper-backend:${NETMAPPER_VERSION}@${NETMAPPER_BACKEND_DIGEST}"
docker tag "nx1x/netmapper-backend:${NETMAPPER_VERSION}@${NETMAPPER_BACKEND_DIGEST}" \
  us-ashburn-1.ocir.io/<namespace>/netmapper-backend:${NETMAPPER_VERSION}
docker push us-ashburn-1.ocir.io/<namespace>/netmapper-backend:${NETMAPPER_VERSION}

# Mirror frontend
docker pull "nx1x/netmapper-frontend:${NETMAPPER_VERSION}@${NETMAPPER_FRONTEND_DIGEST}"
docker tag "nx1x/netmapper-frontend:${NETMAPPER_VERSION}@${NETMAPPER_FRONTEND_DIGEST}" \
  us-ashburn-1.ocir.io/<namespace>/netmapper-frontend:${NETMAPPER_VERSION}
docker push us-ashburn-1.ocir.io/<namespace>/netmapper-frontend:${NETMAPPER_VERSION}
```

The published images are linux/amd64 only for now, so keep amd64 node
shapes (the default `VM.Standard.E4.Flex` is amd64). After the push, read
the digest back from your own registry. Deploy by that digest.

```bash
docker buildx imagetools inspect <your-registry>/netmapper-backend:$NETMAPPER_VERSION | grep Digest
```

## Deploying NETMapper on OKE

This module does not deploy the workloads. Two facts shape the deployment:

- The frontend image listens on port 8080 (nginx-unprivileged, not root).
- The frontend nginx proxies the API paths to the host name `backend` on
  port 8000. So the backend Service must be named `backend`, in the same
  namespace, on port 8000.

NETMapper never connects as the DB system admin user. It uses two roles:

- `netmapper_owner` owns the database and its schema. Only the migrations
  (`alembic upgrade heads`) use it.
- `netmapper_app` is the runtime role. It has SELECT, INSERT, UPDATE and
  DELETE on the tables and USAGE and SELECT on the sequences. Default
  privileges cover tables that later migrations add. It cannot CREATE or DROP.

The OCI provider cannot create roles inside PostgreSQL, so step 1 creates
them once with the SQL files in `deploy/postgres-init/`.

Deploy in this order:

1. Create the database and the roles. Generate two passwords, for example
   with `python3 -c "import secrets; print(secrets.token_urlsafe(32))"`.
   PostgreSQL has only a private endpoint, so run `psql` in a Pod inside
   the cluster. The image is the pinned official `postgres` image that CI
   uses. Its psql (18) matches the default PostgreSQL 18 server. It also
   works with an older server if you set `postgres_major_version` lower.
   ```bash
   IMG='postgres:18.7@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579'
   CONN="host=10.0.2.10 port=5432 sslmode=require"

   # As the admin user: create the database.
   kubectl run netmapper-db-create -i --rm --restart=Never --image="$IMG" \
     --env="PGPASSWORD=<admin password>" -- \
     psql "$CONN user=netmapper dbname=postgres" -c 'CREATE DATABASE netmapper;'

   # As the admin user: create the roles, give the database to the owner.
   kubectl run netmapper-db-roles -i --rm --restart=Never --image="$IMG" \
     --env="PGPASSWORD=<admin password>" -- \
     psql "$CONN user=netmapper dbname=netmapper" -v ON_ERROR_STOP=1 -v db=netmapper \
       -v owner=netmapper_owner -v owner_password='<owner password>' \
       -v app=netmapper_app -v app_password='<app password>' \
       -f - < ../../deploy/postgres-init/netmapper-roles.psql

   # As the owner role: grant the runtime privileges.
   kubectl run netmapper-db-grants -i --rm --restart=Never --image="$IMG" \
     --env="PGPASSWORD=<owner password>" -- \
     psql "$CONN user=netmapper_owner dbname=netmapper" -v ON_ERROR_STOP=1 \
       -v owner=netmapper_owner -v app=netmapper_app \
       -f - < ../../deploy/postgres-init/netmapper-grants.psql
   ```
   The admin user may not be a real superuser. If the roles command fails
   with "must be able to SET ROLE", run `GRANT netmapper_owner TO netmapper;`
   as the admin user and repeat it. The passwords are in the Pod arguments
   while it runs; the Pod is deleted when the command ends.
2. Create the two Secrets that the Helm chart
   ([helm/netmapper](../../helm/netmapper)) expects. Take the URLs from
   `terraform output -raw database_url_template` (runtime role,
   `DATABASE_URL`) and `terraform output -raw database_migration_url_template`
   (owner role, `DATABASE_MIGRATION_URL`). Put in the URL-encoded passwords.
   ```bash
   kubectl create secret generic netmapper-db \
     --from-literal=database-url='postgresql+psycopg://netmapper_app:<app password>@10.0.2.10:5432/netmapper?sslmode=require' \
     --from-literal=database-migration-url='postgresql+psycopg://netmapper_owner:<owner password>@10.0.2.10:5432/netmapper?sslmode=require'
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
     --set image.repository=<region>.ocir.io/<namespace>/netmapper-backend \
     --set image.tag=<version> \
     --set image.digest=sha256:<digest from your registry> \
     --set externalDatabase.existingSecret=netmapper-db \
     --set secrets.existingSecret=netmapper-secrets \
     --set baseUrl=https://<your domain> \
     --set forwardedAllowIps=<Pod CIDR of the cluster>
   ```
   OCIR repositories are private. Add an image pull secret with
   `--set 'image.pullSecrets[0].name=<secret>'`.
   `baseUrl` (`NETMAPPER_BASE_URL`) is the public URL used in
   password-reset links. Empty: the reset email is disabled.
   `forwardedAllowIps` (`NETMAPPER_FORWARDED_ALLOW_IPS`, comma-separated)
   lists the addresses that uvicorn trusts for X-Forwarded-For (the
   frontend Pods). Never use `*`.
4. Deploy the frontend as a Deployment, pinned by digest, and a Service of
   type `LoadBalancer` with `port: 80` and `targetPort: 8080`. OKE creates
   the OCI load balancer in the public subnet.

Session cookies are `Secure` by default. Serve NETMapper over HTTPS (for
example a TLS listener on the OCI load balancer). Over plain HTTP, login
fails unless you set `NETMAPPER_COOKIE_SECURE=false` on the backend. Use
that only for a short test.

## Secrets management

OCI Vault stores `NETMAPPER_ENCRYPTION_KEY` and `NETMAPPER_JWT_SECRET`.
Sync them into the `netmapper-secrets` Kubernetes Secret, for example with
External Secrets Operator. Core reads secrets from environment variables or
files only.

**Alternative: secrets from files**

Core reads secrets from environment variables or files; see
`backend/netmapper/secrets_provider.py`.

## Production hardening

The following items are out of scope for this starter module but are
required for a security-hardened production deployment:

- **OKE private cluster** with no public API endpoint; access via Bastion
  or OCI Bastion service.
- **PostgreSQL high availability**: more than one DB system instance.
- **A dedicated database user** instead of the admin user.
- **OCI WAF policy** attached to the load balancer.
- **Network Security Groups (NSGs)** replacing security lists for finer-
  grained control.
- **Customer-managed encryption keys** (Vault Master Encryption Key) for
  database encryption at rest.
- **OCI Logging Analytics** for log aggregation + alerting.
- **Terraform remote state** in OCI Object Storage with versioning and
  state lock via a DynamoDB-equivalent (e.g. OCI NoSQL).
- **Least-privilege IAM policies** scoped to the minimum required actions.
- **Private OCI Container Registry** with OCI Scanning enabled.

## Destroying the deployment

Delete the frontend `LoadBalancer` Service first, so OKE removes its load
balancer. Then run:

```bash
terraform destroy
```

Note: Vault secrets have a retention period after deletion. The Vault
itself must have `lifecycle.prevent_destroy = false` (set in this starter)
to be deletable via `terraform destroy`.

## License

This Terraform module is part of NETMapper Core and is licensed under the
AGPL-3.0-only license. See `LICENSE` in the repository root.
