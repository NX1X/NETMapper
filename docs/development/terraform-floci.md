# Terraform against local cloud emulators

A dev and CI check for the AWS, Azure, GCP and OCI Terraform modules. It runs
`terraform init`, `validate`, `plan`, `apply` and `destroy` against the Floci
cloud emulators on the local machine. No cloud account is used.

Nothing here ships. The script, the overrides and the workflow are not part of
any product image or of the shipped compose files.

| Part | Path |
|---|---|
| Script | `scripts/terraform-floci.sh <aws\|azure\|gcp\|oci>` |
| Provider overrides and fake values | `ci/terraform-floci/<cloud>/` |
| Workflow | `.github/workflows/terraform-floci.yml` |

## What it checks

For each cloud, the script:

1. Starts the pinned emulator in mock mode.
2. Copies `terraform/<cloud>` to a scratch folder. It adds a provider override
   (`versions_override.tf`), the emulator variable (`floci_ci.tf`) and fake
   values (`floci.tfvars`). The module in the repository is never changed.
3. Runs `init`, `validate` and `plan` for the whole module.
4. Reads the plan JSON (`terraform show -json`). It fails unless the
   PostgreSQL resource asks for version 18.
5. Applies the resources the emulator supports, then checks the PostgreSQL
   version in the state when the database was applied.
6. Runs `destroy` and fails if anything is left in the state.
7. Stops and removes the emulator and its network.

## What each cloud's job covers

Results of the local run on 2026-12-25, with the image versions below.

| Cloud | Plan (whole module) | Applied and destroyed | Plan only, and why |
|---|---|---|---|
| AWS | 51 resources | All 51, including RDS PostgreSQL (`engine_version = 18` in plan and state), EKS, ALB, IAM, Secrets Manager | None. The 2 ECR repositories are created, then dropped from the state before destroy: Floci deletes a repository through a registry container, which needs Docker. |
| Azure | 19 resources | 11: resource group, VNet, subnets, NSG, private DNS zone and link, PostgreSQL Flexible Server (`version = 18` in plan and state) and its database, App Service plan | Key Vault, its secrets and access policy, and the Linux web app. The provider calls the vault at `https://<vault>.vault.azure.net` on port 443, which does not reach the emulator without hosts entries and root. |
| GCP | 19 resources | 11: VPC, subnet, load balancer address, Secret Manager secrets and versions, service account, IAM members | Cloud SQL instance, database and user (`database_version = POSTGRES_18` in the plan only): the instance depends on the private services connection, and floci-gcp has no Service Networking API. Artifact Registry: not emulated. GKE: the provider default `deletion_protection = true` blocks the destroy. |
| OCI | 18 resources | 17: VCN, gateways, route tables, security lists, subnets, OKE cluster and node pool, Vault, key, secrets, container repositories | The PostgreSQL DB system (`db_version = 18` in the plan only): floci-oci 0.9.0 accepts majors 14 to 17 and refuses 18. |

The plan check runs for all four clouds. The PostgreSQL 18 state check runs
for AWS and Azure only.

One finding from the first run: the Azure module default
`postgres_sku = "Standard_B2s"` fails the azurerm 4.81.0 plan check ("is not a
valid sku name"). The provider wants the tier prefix (`B_Standard_B2s`).
`ci/terraform-floci/azure/floci.tfvars` sets the prefixed name until the
module default is fixed.

## What it does NOT prove

The emulators copy the cloud APIs. They are not the clouds. A green run does
not prove:

- That the real cloud offers PostgreSQL 18 for the module's settings. The
  module READMEs name the sources for that.
- That the parameter families, engine options, SKUs, tiers or shapes exist in
  the real cloud. The emulators accept most values.
- Regional availability, quotas or prices.
- That IAM, network rules or private endpoints work. The emulators store them
  but do not enforce them.
- Anything about the plan-only resources in the table above, beyond the plan.

## Security conditions

The check was approved on 2026-12-25 with these conditions. All are
mandatory.

1. **Images pinned by tag and digest.** See [Images](#images). Never `latest`
   or `nightly*`.
2. **Mock mode only.** The script sets `FLOCI_SERVICES_RDS_MOCK=true`,
   `FLOCI_GCP_SERVICES_CLOUDSQL_MOCK=true`,
   `FLOCI_AZ_SERVICES_POSTGRES_MOCKED=true` and
   `FLOCI_OCI_SERVICES_PSQL_MOCK=true`, plus mock mode for the other services
   that would start containers (EKS, EC2, ELB, GKE, OKE and others). The
   Docker socket is never mounted.
3. **No port on a public interface.** By default no port is published at all
   (see the next point). In `FLOCI_NET_MODE=loopback` the port is published on
   `127.0.0.1` only. The AWS console is off (`FLOCI_SERVICES_UI_ENABLED=false`,
   and `FLOCI_SERVICES_UI_BIND_ADDRESS=127.0.0.1`), and so is the Azure one
   (`FLOCI_AZ_UI_ENABLED=false`).
4. **No outbound network for the emulator.** The container runs on an
   internal Docker network (`docker network create --internal`), which has no
   route out. The host reaches it by its container address. The container
   also runs as the image's unprivileged user (uid 1001) with all
   capabilities dropped, `no-new-privileges`, and memory and process limits.
5. **Throwaway credentials only.** AWS uses `test`/`test`. Azure uses the
   emulator's public development tenant and client. GCP uses a fake access
   token. OCI uses a fake user and fingerprint with an RSA key that the script
   generates for each run. The script also generates every password, key and
   secret the modules ask for. It unsets the usual cloud credential variables
   (`ARM_*`, `GOOGLE_*`, `OCI_CLI_AUTH`). State is local, in the scratch
   folder. The script refuses a module with a `backend` or `cloud` block.
6. **Dev and CI only.** Nothing in product images or the shipped compose.
7. **GitHub Actions.** Every action is pinned to a full commit SHA (the same
   SHAs as the other workflows). `permissions: contents: read`. No secrets.
   Triggers: `pull_request` and `push` on `terraform/**`,
   `ci/terraform-floci/**`, the script and the workflow file, plus
   `workflow_dispatch`. Not a required check.

Two more guards:

- After `terraform init`, the script points `HTTP_PROXY` and `HTTPS_PROXY` at
  `127.0.0.1:9`, where nothing listens, and exempts only the emulator address
  (`NO_PROXY`). A provider call that misses its endpoint override then fails
  at once instead of reaching the real cloud with the fake credentials. This
  caught a real gap during development: `google_service_account` uses the IAM
  beta endpoint, not the IAM one, and went to `iam.googleapis.com` until the
  override set `iam_beta_custom_endpoint`.
- At the end of a run on the internal network, the script lists emulator log
  lines that look like a failed outbound connection (DNS failure, no route,
  connect timeout). They do not fail the run. Read them when you bump an
  image.

### Telemetry check

The first local run of each emulator (2026-12-25) was on the internal network,
with no route out. No emulator failed to start, and none logged a failed
outbound connection. The warnings in the logs are about Docker (the daemon is
unreachable, a volume could not be removed), which is expected without the
socket, and a CORS notice from floci-az. This is a check of one run per
image, not a code audit.

### Origin notes (unverified points)

Floci is MIT licensed and developed in the `floci-io` GitHub organization. The
security gate recorded these points as not verified:

- Floci names IceGuard and Softmax as sponsors. Where these companies are
  incorporated was not verified.
- The locations of the contributors were not verified.
- One person owns all release channels (GitHub releases and the Docker Hub
  images).

## Run it locally

You need Linux with Docker, Terraform 1.15 or later, `jq`, `openssl` and
`curl`. The script runs one cloud at a time. Run the clouds one after the
other, not in parallel, on a small machine.

```bash
scripts/terraform-floci.sh aws
scripts/terraform-floci.sh azure
scripts/terraform-floci.sh gcp
scripts/terraform-floci.sh oci
```

Each run takes about 2 to 8 minutes. The scratch folder is
`~/.cache/netmapper-terraform-floci/<cloud>` (in CI: `$RUNNER_TEMP`). The
script keeps it, with the logs (`plan.log`, `apply.log`, `destroy.log`,
`emulator.log`) and the plan JSON, when a run fails. Set `FLOCI_KEEP=1` to keep
it after a passing run too. The script removes the container and its network
in both cases.

On Docker Desktop (macOS, Windows) the host cannot reach container addresses.
Set `FLOCI_NET_MODE=loopback` there. The port is then published on
`127.0.0.1`, and the emulator has outbound network.

## Images

| Cloud | Image | Port |
|---|---|---|
| AWS | `docker.io/floci/floci:2.7.0@sha256:a1e100040c3930a17ac3cf475a26688bd9c11b87ddfed37a3064259312338687` | 4566 |
| Azure | `docker.io/floci/floci-az:0.20.0@sha256:8e1a114d6c322691e48880dfb8f52b42b62808d86366b962621f948b0aa637f3` | 4577 |
| GCP | `docker.io/floci/floci-gcp:0.16.0@sha256:0c739d6decbd18119713e3945c313a1b5bb409ff8aa872a5c11162912e63a921` | 4588 |
| OCI | `docker.io/floci/floci-oci:0.9.0@sha256:6bed7e141f4b73452509df9d7f3531f7800619aa70c6e23eb6c2c342b409c6ae` | 4599 |

The digests are index digests, checked with `docker buildx imagetools
inspect`.

### Bump an image

1. Pick a release that is past the dependency cooldown. Never `latest` or
   `nightly*`.
2. Read its changelog, and the Terraform docs of that release (README and
   `docs/` in the `floci-io` repository).
3. Read the digest from the registry:

   ```bash
   docker buildx imagetools inspect docker.io/floci/floci-oci:<tag> | grep Digest
   ```

4. Change the tag and the digest together in `scripts/terraform-floci.sh` and
   in the table above.
5. Run the script for that cloud. Read the outbound check at the end.
6. Update the coverage table if the emulator now supports more (for example
   PostgreSQL 18 in floci-oci).
7. Commit with a message that says why.

A new emulator image is a new dependency: it goes through the security gate
first.

### Bump Terraform in CI

The runner image has no Terraform. The workflow downloads the release zip from
`releases.hashicorp.com` and checks it against a pinned SHA-256. To bump:

1. Download `terraform_<version>_SHA256SUMS` and its `.sig`.
2. Check the signature with the HashiCorp release key (fingerprint
   `C874 011F 0AB4 0511 0D02 1055 3436 5D94 72D7 468F`).
3. Copy the `linux_amd64.zip` line into `TF_VERSION` and `TF_SHA256` in the
   workflow, in one commit.
