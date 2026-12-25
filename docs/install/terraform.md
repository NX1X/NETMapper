# Install - Terraform

> **Beta.** The Terraform modules under `terraform/` are starter templates.
> They have not yet been exercised against every platform or in CI. Review a
> module before you use it, and report problems as GitHub issues.

Each module is standalone: `cd terraform/<module>`, then `terraform init`,
`terraform plan` and `terraform apply`. Every module needs Terraform 1.15 or
later, and takes the NETMapper images pinned by version and digest (from
the release notes). Each module's README lists its prerequisites,
variables and outputs.

| Module | Platform | What it creates | Since |
|---|---|---|---|
| [`terraform/aws`](../../terraform/aws/README.md) | AWS | EKS, RDS PostgreSQL, an Application Load Balancer and ECR repositories | 0.1.0, beta |
| [`terraform/azure`](../../terraform/azure/README.md) | Azure | The backend on App Service, PostgreSQL Flexible Server and Key Vault | 0.1.0, beta |
| [`terraform/gcp`](../../terraform/gcp/README.md) | Google Cloud | GKE, Cloud SQL PostgreSQL, a static IP and Secret Manager | 0.1.0, beta |
| [`terraform/oci`](../../terraform/oci/README.md) | Oracle Cloud | OKE, OCI Database with PostgreSQL (18 by default) and OCI Vault | 0.1.0, beta |
| [`terraform/digitalocean`](../../terraform/digitalocean/README.md) | DigitalOcean | DOKS, Managed PostgreSQL and a Load Balancer | 0.1.0, beta |
| [`terraform/linode`](../../terraform/linode/README.md) | Linode (Akamai Cloud) | LKE, Managed PostgreSQL, a NodeBalancer and Object Storage | 0.1.0, beta |
| [`terraform/proxmox`](../../terraform/proxmox/README.md) | Proxmox VE | Three LXC containers: backend, frontend and PostgreSQL | 0.1.0, beta |
| [`terraform/vsphere`](../../terraform/vsphere/README.md) | VMware vSphere | Three VMs: backend, frontend and PostgreSQL | 0.1.0, beta |
| [`terraform/hetzner`](../../terraform/hetzner/README.md) | Hetzner Cloud | One server with the Docker Compose stack, a firewall, and optionally a primary IP and a volume for the database | beta, from 0.2.0 |
| [`terraform/nutanix`](../../terraform/nutanix/README.md) | Nutanix AHV (Prism Central) | One VM with the Docker Compose stack | beta, from 0.2.0 |

The Hetzner and Nutanix modules run the same stack as a
[Docker Compose install](docker-compose.md), with all three NETMapper images
(backend, frontend and database). They copy `docker-compose.yml` and
`docker-compose.https.yml` from your checkout of the repository to the VM.
So run them from a full checkout.

Never commit a `terraform.tfvars` file or a state file: both hold secrets.
The repository `.gitignore` ignores them under `terraform/`.
