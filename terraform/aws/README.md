# NETMapper - AWS starter Terraform module

> **STARTER TEMPLATE - not an AWS Well-Architected or AWS Verified Module.**
> This module provisions the infrastructure for NETMapper on AWS: EKS,
> RDS PostgreSQL, an Application Load Balancer and ECR repositories.
> It does not deploy the NETMapper workloads. Deploy them after apply (see
> "Deploying NETMapper on EKS"). It is a starting point. Production
> deployments must harden the configuration as noted in the "Production
> hardening" section below.

## What this module provisions

| Resource | Notes |
|---|---|
| VPC (10.0.0.0/16) | 3 public + 3 private subnets across 3 AZs |
| Internet Gateway | Attached to the VPC |
| NAT Gateways (x3) | One per AZ; reduce to 1 in non-prod to save ~$65/mo |
| EKS 1.31 cluster | Public + private endpoint; managed node group |
| EKS managed node group | `var.node_count` nodes of `var.node_size` (default 2x t3.medium) |
| RDS PostgreSQL 18 | Single-AZ starter; private subnets only; gp3 encrypted storage |
| AWS Secrets Manager | Placeholder secrets for NETMAPPER_ENCRYPTION_KEY + NETMAPPER_JWT_SECRET |
| Application Load Balancer | Public subnets; HTTP listener; optional HTTPS + ACM cert; one target group for the frontend Pods on port 8080 |
| ECR repos (x2) | `netmapper-backend` + `netmapper-frontend`; scan on push enabled |
| IAM OIDC provider | Registers the EKS OIDC issuer, so IRSA works |
| IAM role (IRSA) | Lets the `netmapper` Kubernetes ServiceAccount read Secrets Manager |

## PostgreSQL 18

The module creates RDS PostgreSQL 18, the version that the Compose file and
the Helm chart run. RDS offers 18 from 2025-11-14
([release calendar](https://docs.aws.amazon.com/AmazonRDS/latest/PostgreSQLReleaseNotes/postgresql-release-calendar.html),
checked on 2026-12-25).

**Warning:** an instance created on PostgreSQL 16 by an older version of
this module gets a major version upgrade on the next apply
(`allow_major_version_upgrade = true`). RDS applies it in the next
maintenance window, unless you set `apply_immediately = true` on
`aws_db_instance.main`. Back up the
database first. See [docs/operations/restore.md](../../docs/operations/restore.md)
and the PostgreSQL 18 part of
[docs/operations/upgrade.md](../../docs/operations/upgrade.md#020-postgresql-18).

## Cost estimate

At default settings in `us-east-1` (on-demand pricing, approximate):

| Item | Monthly cost |
|---|---|
| EKS control plane | $73 |
| 2x t3.medium worker nodes | $61 |
| RDS db.t3.small (single-AZ) | $32 |
| Application Load Balancer | $22 |
| 3x NAT gateways (+ data transfer) | ~$130 |
| ECR storage (first 500 MB free) | ~$0-2 |
| Secrets Manager | ~$1 |
| **Total** | **~$320/mo** |

Reduce to ~$190/mo by using a single NAT gateway (`aws_nat_gateway` count = 1).
Switch RDS to Multi-AZ for production (adds ~$32/mo).

## Prerequisites

1. [AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/install-cliv2.html)
   configured with credentials:
   ```bash
   aws configure
   # or: export AWS_PROFILE=<profile-name>
   ```

2. [Terraform 1.x, 1.15 or later](https://developer.hashicorp.com/terraform/install) on your PATH.

3. IAM permissions required by the Terraform principal:
   - `AmazonEKSFullAccess`, `AmazonRDSFullAccess`, `AmazonVPCFullAccess`,
     `AmazonEC2FullAccess`, `IAMFullAccess`, `SecretsManagerReadWrite`,
     `AmazonECR_FullAccess`, `ElasticLoadBalancingFullAccess`.
   - For production, scope these down to the minimum needed.

## Usage

1. Clone the repository and change into this directory:
   ```bash
   cd terraform/aws
   ```

2. Create a `terraform.tfvars` file (git-ignored in this repo):
   ```hcl
   region            = "us-east-1"
   cluster_name      = "netmapper-eks"
   app_name          = "netmapper"
   environment       = "prod"
   node_count        = 2
   node_size         = "t3.medium"
   postgres_username = "netmapper"
   postgres_password = "ChangeMe!SecurePassword1"
   postgres_size     = "db.t3.small"
   enable_acm        = true
   domain_name       = "netmapper.example.com"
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

## Populating secrets after apply

The module creates placeholder Secrets Manager entries. Populate them
before starting the workload:

```bash
aws secretsmanager put-secret-value \
  --secret-id $(terraform output -raw secrets_manager_arns | jq -r '.encryption_key') \
  --secret-string "$(python3 -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"

aws secretsmanager put-secret-value \
  --secret-id $(terraform output -raw secrets_manager_arns | jq -r '.jwt_secret') \
  --secret-string "$(openssl rand -hex 32)"
```

**WARNING:** if you lose `NETMAPPER_ENCRYPTION_KEY`, all stored switch
passwords become unrecoverable. Back it up before first use.

Terraform writes the placeholder `OPERATOR_MUST_SET_THIS_VALUE` only once.
The secret versions ignore later changes to `secret_string` and
`version_stages`, so a later `terraform apply` does not overwrite the value
you set. To replace a secret, use `put-secret-value` again.

## Mirroring Docker Hub images to ECR

The EKS cluster pulls from ECR; no direct Docker Hub access is needed
from worker nodes. Mirror the images with:

```bash
# Authenticate ECR
aws ecr get-login-password --region us-east-1 | \
  docker login --username AWS --password-stdin \
  $(terraform output -raw ecr_backend_uri | cut -d/ -f1)

# Take NETMAPPER_VERSION and the two digests from the release notes, so the
# mirror holds the exact images that release published.
docker pull "nx1x/netmapper-backend:${NETMAPPER_VERSION}@${NETMAPPER_BACKEND_DIGEST}"
docker tag "nx1x/netmapper-backend:${NETMAPPER_VERSION}@${NETMAPPER_BACKEND_DIGEST}" $(terraform output -raw ecr_backend_uri):${NETMAPPER_VERSION}
docker push $(terraform output -raw ecr_backend_uri):${NETMAPPER_VERSION}

docker pull "nx1x/netmapper-frontend:${NETMAPPER_VERSION}@${NETMAPPER_FRONTEND_DIGEST}"
docker tag "nx1x/netmapper-frontend:${NETMAPPER_VERSION}@${NETMAPPER_FRONTEND_DIGEST}" $(terraform output -raw ecr_frontend_uri):${NETMAPPER_VERSION}
docker push $(terraform output -raw ecr_frontend_uri):${NETMAPPER_VERSION}
```

The published images are linux/amd64 only for now, so keep amd64 worker
nodes. After the push, read the digest back from your own registry. Deploy
by that digest, for example in the Helm chart's `image.repository` and
`image.digest` values. This module does not deploy the workload itself.

```bash
docker buildx imagetools inspect <your-registry>/netmapper-backend:$NETMAPPER_VERSION | grep Digest
```

Automate this in your CI pipeline or as a periodic sync cron.

## Connecting kubectl to the cluster

```bash
$(terraform output -raw kubeconfig_command)
kubectl get nodes
```

## Deploying NETMapper on EKS

This module does not deploy the workloads. Two facts shape the deployment:

- The frontend image listens on port 8080 (nginx-unprivileged, not root).
- The frontend nginx proxies the API paths to the host name `backend` on
  port 8000. So the backend Service must be named `backend`, in the same
  namespace, on port 8000.

NETMapper never connects as the RDS master user. It uses two roles:

- `netmapper_owner` owns the database and its schema. Only the migrations
  (`alembic upgrade heads`) use it.
- `netmapper_app` is the runtime role. It has SELECT, INSERT, UPDATE and
  DELETE on the tables and USAGE and SELECT on the sequences. Default
  privileges cover tables that later migrations add. It cannot CREATE or DROP.

The AWS provider cannot create roles inside PostgreSQL, so step 1 below
creates them once with the SQL files in `deploy/postgres-init/`.

Deploy in this order:

1. Create the database roles. Generate two passwords, for example with
   `python3 -c "import secrets; print(secrets.token_urlsafe(32))"`. RDS is
   private, so run psql in a Pod inside the cluster. The image is the
   pinned official `postgres` image that CI uses. Its psql (18) matches
   the PostgreSQL 18 server that this module creates.
   ```bash
   IMG='postgres:18.7@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579'
   CONN="host=<rds_endpoint host> port=5432 dbname=netmapper sslmode=require"

   # As the master user: create the roles, give the database to the owner.
   kubectl run netmapper-db-roles -i --rm --restart=Never --image="$IMG" \
     --env="PGPASSWORD=<master password>" -- \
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
   The RDS master user is not a real superuser. If the first command fails
   with "must be able to SET ROLE", run `GRANT netmapper_owner TO netmapper;`
   as the master user and repeat it. The passwords are in the Pod arguments
   while it runs; the Pod is deleted when the command ends.
2. Create the two Secrets that the Helm chart
   ([helm/netmapper](../../helm/netmapper)) expects. URL-encode the
   passwords if they have special characters. `database-url` is the runtime
   role (`DATABASE_URL`). `database-migration-url` is the owner role
   (`DATABASE_MIGRATION_URL`).
   ```bash
   kubectl create secret generic netmapper-db \
     --from-literal=database-url='postgresql+psycopg://netmapper_app:<app password>@<rds_endpoint>/netmapper?sslmode=require' \
     --from-literal=database-migration-url='postgresql+psycopg://netmapper_owner:<owner password>@<rds_endpoint>/netmapper?sslmode=require'
   kubectl create secret generic netmapper-secrets \
     --from-literal=encryption-key='<fernet key>' \
     --from-literal=jwt-secret='<jwt secret>' \
     --from-literal=metrics-token='<metrics token>'
   ```
   The chart requires `metrics-token`, the bearer token for `/metrics`.
   Generate it like the passwords above.
   To sync the values from Secrets Manager instead, use the AWS Secrets
   Manager CSI driver or External Secrets Operator. The IRSA role ARN is in
   `terraform output iam_sa_role_arn`.
3. Install the backend chart. Name the Service `backend` and set its port
   to 8000. The chart sets `NETMAPPER_ENV=production`.
   ```bash
   helm install netmapper ../../helm/netmapper \
     --set fullnameOverride=backend \
     --set service.port=8000 \
     --set image.repository=<your-registry>/netmapper-backend \
     --set image.tag=<version> \
     --set image.digest=sha256:<digest from your registry> \
     --set externalDatabase.existingSecret=netmapper-db \
     --set secrets.existingSecret=netmapper-secrets \
     --set baseUrl=https://<your domain> \
     --set forwardedAllowIps=<CIDRs of the frontend Pods, comma-separated>
   ```
   `baseUrl` (`NETMAPPER_BASE_URL`) is the public URL used in
   password-reset links. Empty: the reset email is disabled.
   `forwardedAllowIps` (`NETMAPPER_FORWARDED_ALLOW_IPS`) lists the addresses
   that uvicorn trusts for X-Forwarded-For. With the VPC CNI the Pods get
   addresses from the private subnets. Never use `*`.
4. Deploy the frontend as a Deployment and a Service with
   `targetPort: 8080`. Pin the image by digest.
5. Bind the frontend Service to the ALB target group with the AWS Load
   Balancer Controller (a `TargetGroupBinding` with
   `targetGroupARN` = `terraform output -raw frontend_target_group_arn` and
   `targetType: ip`). The module does not install the controller. The module
   opens port 8080 from the ALB to the Pods.

Session cookies are `Secure` by default. Serve NETMapper over HTTPS
(`enable_acm = true`). Over plain HTTP, login fails unless you set
`NETMAPPER_COOKIE_SECURE=false` on the backend (for example
`--set env.NETMAPPER_COOKIE_SECURE=false`). Use that only for a short test.

## Secrets management

AWS Secrets Manager stores `NETMAPPER_ENCRYPTION_KEY` and
`NETMAPPER_JWT_SECRET`. The IAM role created by this module
(`iam_sa_role_arn`) grants the `netmapper` Kubernetes ServiceAccount
read access via IRSA (IAM Roles for Service Accounts).

**Alternative: secrets from files**

Core reads secrets from environment variables or files; see
`backend/netmapper/secrets_provider.py`.

## ACM / TLS

When `enable_acm = true` and `domain_name` is set, the module:

1. Creates an ACM certificate (DNS validation).
2. Creates an HTTPS listener on port 443 with
   `ELBSecurityPolicy-TLS13-1-2-2021-06`.
3. Redirects HTTP -> HTTPS on the port 80 listener.

After apply, create a DNS CNAME (or Route 53 alias) record:
- Name: `var.domain_name`
- Value: `terraform output -raw alb_dns_name`

Then add the ACM DNS validation CNAME (printed in `aws_acm_certificate.main`
resource) to your DNS provider. ACM provisioning takes up to 5 minutes
after the validation record propagates.

## Production hardening

The following items are out of scope for this starter module but are
required for a security-hardened production deployment:

- **Multi-AZ RDS** (`multi_az = true`) for database HA.
- **Cluster autoscaler** or Karpenter for node-group scaling.
- **Private EKS endpoint only** (`endpoint_public_access = false`) with
  a bastion or VPN for kubectl access.
- **VPC Flow Logs** to S3 or CloudWatch Logs.
- **AWS WAF** in front of the ALB (OWASP Core Rule Set managed rule group).
- **AWS Shield Standard** is automatic; consider Shield Advanced for DDoS
  response SLA.
- **Customer-managed KMS keys** for RDS encryption and Secrets Manager.
- **AWS Backup** plan for RDS automated backups across regions.
- **Terraform remote state** in S3 + DynamoDB state lock.
- **Least-privilege IAM** - scope the Terraform principal and the IRSA
  role down to the minimum required.
- **Network segmentation** - dedicated security groups per service;
  no `0.0.0.0/0` ingress on worker node security groups.
- **EKS add-ons**: VPC CNI, CoreDNS, kube-proxy, EBS CSI driver -
  manage these explicitly via `aws_eks_addon` resources.

## Destroying the deployment

```bash
terraform destroy
```

Note: ECR repositories are not deleted if they contain images. Either
empty them first or set `force_delete = true` on the `aws_ecr_repository`
resources before destroying.

## License

This Terraform module is part of NETMapper Core and is licensed under the
AGPL-3.0-only license. See `LICENSE` in the repository root.
