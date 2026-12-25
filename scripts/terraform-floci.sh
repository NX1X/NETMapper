#!/usr/bin/env bash
# terraform-floci.sh - run a cloud Terraform module against a local emulator.
#
# Usage:
#   scripts/terraform-floci.sh <aws|azure|gcp|oci>
#
# Dev and CI only. Nothing here ships in a product image or in the shipped
# compose files. Details: docs/development/terraform-floci.md.
#
# What it does, for one cloud:
#   1. Starts the pinned Floci emulator for that cloud (tag and digest) in
#      mock mode. By default the container sits on an internal Docker
#      network: no route out, no published port. The host reaches it by
#      its container address.
#   2. Copies terraform/<cloud> to a scratch folder and adds the files from
#      ci/terraform-floci/<cloud>: a provider override that points every
#      service at the emulator, and fake variable values. The module in the
#      repository is never changed.
#   3. Runs terraform init, validate and plan for the whole module, and
#      checks that the PostgreSQL resource in the plan JSON asks for
#      version 18.
#   4. Runs terraform apply for the resources the emulator supports (the
#      APPLY_TARGETS list below), then destroy, and checks that the state
#      is empty afterwards.
#   5. Stops and removes the emulator and its network.
#
# Environment:
#   FLOCI_WORK_DIR   scratch root. Default: $RUNNER_TEMP/terraform-floci in
#                    GitHub Actions, else ~/.cache/netmapper-terraform-floci.
#   FLOCI_NET_MODE   internal (default) or loopback. loopback publishes the
#                    emulator port on 127.0.0.1 only, for Docker setups where
#                    the host cannot reach container addresses (Docker
#                    Desktop). The emulator then has outbound network.
#   FLOCI_KEEP       1 keeps the scratch folder after a successful run.
#
# Credentials: throwaway values only. The script generates the passwords,
# keys and the OCI API key at run time. State is local, in the scratch
# folder. The script refuses a module that declares a remote backend.
set -euo pipefail

usage() {
  echo "usage: $0 <aws|azure|gcp|oci>" >&2
  exit 2
}
[ "$#" -eq 1 ] || usage
CLOUD="$1"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NET_MODE="${FLOCI_NET_MODE:-internal}"
if [ -n "${RUNNER_TEMP:-}" ]; then
  WORK_ROOT="${FLOCI_WORK_DIR:-$RUNNER_TEMP/terraform-floci}"
else
  WORK_ROOT="${FLOCI_WORK_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/netmapper-terraform-floci}"
fi

# ---------------------------------------------------------------------------
# Per-cloud settings
#
# IMAGE         pinned by tag and digest. Bump both together (see the doc).
# PORT          the emulator's API port.
# EMU_ENV       mock mode for every Docker-backed service, console off.
#               The container never gets the Docker socket, so a service
#               that is not mocked cannot start containers anyway.
# PG_ADDR       the PostgreSQL resource in the module.
# PG_ATTR       its version attribute; PG_WANT is the value the plan must
#               show, PG_STATE_RE the pattern the state must match.
# APPLY_TARGETS resources to apply (with their dependencies). Empty means
#               the whole module. The rest of the module is plan only.
# STATE_FORGET  applied resources that the emulator cannot delete. They are
#               dropped from the state before destroy.
# ---------------------------------------------------------------------------
EMU_ENV=()
APPLY_TARGETS=()
STATE_FORGET=()
case "$CLOUD" in
  aws)
    IMAGE="docker.io/floci/floci:2.7.0@sha256:a1e100040c3930a17ac3cf475a26688bd9c11b87ddfed37a3064259312338687"
    PORT=4566
    EMU_ENV=(
      FLOCI_SERVICES_RDS_MOCK=true
      FLOCI_SERVICES_EKS_MOCK=true
      FLOCI_SERVICES_EC2_MOCK=true
      FLOCI_SERVICES_ELBV2_MOCK=true
      FLOCI_SERVICES_ECS_MOCK=true
      FLOCI_SERVICES_UI_ENABLED=false
      FLOCI_SERVICES_UI_BIND_ADDRESS=127.0.0.1
    )
    PG_ADDR="aws_db_instance.main"
    PG_ATTR="engine_version"
    PG_WANT="18"
    PG_STATE_RE='^18(\.|$)'
    APPLY_TARGETS=()
    # Floci deletes an ECR repository through its registry sidecar, which
    # needs Docker. Without the socket DeleteRepository never succeeds, so
    # the repositories are created and checked, then dropped from the state
    # before destroy (the emulator is thrown away anyway).
    STATE_FORGET=(aws_ecr_repository.backend aws_ecr_repository.frontend)
    ;;
  azure)
    IMAGE="docker.io/floci/floci-az:0.20.0@sha256:8e1a114d6c322691e48880dfb8f52b42b62808d86366b962621f948b0aa637f3"
    PORT=4577
    EMU_ENV=(
      FLOCI_AZ_SERVICES_POSTGRES_MOCKED=true
      FLOCI_AZ_SERVICES_APP_SERVICE_MOCKED=true
      FLOCI_AZ_UI_ENABLED=false
      FLOCI_AZ_TLS_ENABLED=true
      FLOCI_AZ_TLS_HTTPS_PORT=0
    )
    PG_ADDR="azurerm_postgresql_flexible_server.main"
    PG_ATTR="version"
    PG_WANT="18"
    PG_STATE_RE='^18(\.|$)'
    # Key Vault calls its data plane at https://<vault>.vault.azure.net on
    # port 443, which does not reach the emulator without hosts entries and
    # root. So the vault, its secrets and access policy, and the web app
    # that reads them are plan only.
    APPLY_TARGETS=(
      azurerm_postgresql_flexible_server_database.netmapper
      azurerm_subnet_network_security_group_association.main
      azurerm_subnet.app
      azurerm_service_plan.main
    )
    ;;
  gcp)
    IMAGE="docker.io/floci/floci-gcp:0.16.0@sha256:0c739d6decbd18119713e3945c313a1b5bb409ff8aa872a5c11162912e63a921"
    PORT=4588
    EMU_ENV=(
      FLOCI_GCP_SERVICES_CLOUDSQL_MOCK=true
      FLOCI_GCP_SERVICES_GKE_MOCK=true
      FLOCI_GCP_SERVICES_CLOUDRUN_MOCK=true
      FLOCI_GCP_SERVICES_COMPUTE_MOCK=true
      FLOCI_GCP_DEFAULT_PROJECT_ID=netmapper-ci
    )
    PG_ADDR="google_sql_database_instance.main"
    PG_ATTR="database_version"
    PG_WANT="POSTGRES_18"
    PG_STATE_RE='^POSTGRES_18$'
    # Plan only:
    # - Cloud SQL and its database and user: the instance depends on the
    #   private services connection. floci-gcp has no Service Networking
    #   API and refuses the VPC_PEERING address ("Invalid scope").
    # - Artifact Registry: not emulated (404).
    # - GKE: created fine, but the provider default deletion_protection =
    #   true blocks the destroy.
    APPLY_TARGETS=(
      google_compute_subnetwork.main
      google_compute_global_address.lb
      google_secret_manager_secret_version.encryption_key
      google_secret_manager_secret_version.jwt_secret
      google_service_account.netmapper_workload
      google_secret_manager_secret_iam_member.encryption_key_accessor
      google_secret_manager_secret_iam_member.jwt_secret_accessor
      google_service_account_iam_member.workload_identity_binding
    )
    ;;
  oci)
    IMAGE="docker.io/floci/floci-oci:0.9.0@sha256:6bed7e141f4b73452509df9d7f3531f7800619aa70c6e23eb6c2c342b409c6ae"
    PORT=4599
    EMU_ENV=(
      FLOCI_OCI_SERVICES_PSQL_MOCK=true
      FLOCI_OCI_SERVICES_OKE_MOCK=true
      FLOCI_OCI_SERVICES_ARTIFACTS_MOCK=true
      FLOCI_OCI_SERVICES_COMPUTE_MOCK=true
      FLOCI_OCI_SERVICES_STREAMING_MOCK=true
      FLOCI_OCI_SERVICES_FUNCTIONS_MOCK=true
      FLOCI_OCI_SERVICES_LOADBALANCER_MOCK=true
    )
    PG_ADDR="oci_psql_db_system.main"
    PG_ATTR="db_version"
    PG_WANT="18"
    PG_STATE_RE='^18(\.|$)'
    # Plan only: the PostgreSQL DB system. floci-oci 0.9.0 accepts majors
    # 14 to 17 and refuses 18 ("Unsupported dbVersion: 18").
    APPLY_TARGETS=(
      oci_containerengine_node_pool.main
      oci_vault_secret.encryption_key
      oci_vault_secret.jwt_secret
      oci_artifacts_container_repository.backend
      oci_artifacts_container_repository.frontend
      oci_core_subnet.private
      oci_core_subnet.public
    )
    ;;
  *)
    usage
    ;;
esac

for tool in docker terraform jq openssl curl; do
  command -v "$tool" >/dev/null 2>&1 || { echo "ERROR: $tool is not on PATH" >&2; exit 1; }
done

NAME="netmapper-floci-$CLOUD"
NET="$NAME-net"
RUN_DIR="$WORK_ROOT/$CLOUD"
TF_DIR="$RUN_DIR/module"
LOG="$RUN_DIR/emulator.log"

log() { printf '\n==> [%s] %s\n' "$CLOUD" "$*"; }

cleanup() {
  local rc=$?
  if docker container inspect "$NAME" >/dev/null 2>&1; then
    docker logs "$NAME" >"$LOG" 2>&1 || true
    if [ "$rc" -ne 0 ]; then
      echo "---- last 60 lines of the emulator log ($LOG) ----" >&2
      tail -n 60 "$LOG" >&2 || true
    fi
    docker rm -f "$NAME" >/dev/null 2>&1 || true
  fi
  docker network rm "$NET" >/dev/null 2>&1 || true
  if [ "$rc" -eq 0 ] && [ "${FLOCI_KEEP:-0}" != "1" ]; then
    rm -rf "$TF_DIR"
  elif [ "$rc" -ne 0 ]; then
    echo "Scratch folder kept for debugging: $RUN_DIR" >&2
  fi
  exit "$rc"
}
trap cleanup EXIT

# Leftovers from an interrupted run.
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker network rm "$NET" >/dev/null 2>&1 || true
rm -rf "$RUN_DIR"
mkdir -p "$TF_DIR"

# ---------------------------------------------------------------------------
# Start the emulator
# ---------------------------------------------------------------------------
log "Starting $IMAGE ($NET_MODE network)"
# --user: start as the image's unprivileged floci user (uid 1001). The
# entrypoint then skips its root-only step (it reads the group of a mounted
# Docker socket, and there is none here), so no capability is needed.
run_args=(
  --detach
  --name "$NAME"
  --user 1001:0
  --cap-drop ALL
  --security-opt no-new-privileges
  --memory 1536m
  --pids-limit 1024
)
for kv in "${EMU_ENV[@]}"; do
  run_args+=(--env "$kv")
done
case "$NET_MODE" in
  internal)
    # --internal: the network has no route out of the host.
    docker network create --internal "$NET" >/dev/null
    # A fixed address in the network's subnet (x.y.z.10), known before the
    # start: floci-az must put it in its TLS certificate.
    subnet="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$NET")"
    EMU_HOST="$(printf '%s' "${subnet%/*}" | cut -d. -f1-3).10"
    run_args+=(--network "$NET" --ip "$EMU_HOST")
    ;;
  loopback)
    EMU_HOST=127.0.0.1
    run_args+=(--publish "127.0.0.1:$PORT:$PORT")
    ;;
  *)
    echo "ERROR: FLOCI_NET_MODE must be internal or loopback" >&2
    exit 2
    ;;
esac
if [ "$CLOUD" = azure ]; then
  # The address Terraform uses must be in floci-az's TLS certificate.
  run_args+=(--env "FLOCI_AZ_HOSTNAME=$EMU_HOST")
fi
if [ "$CLOUD" = oci ]; then
  # The vault's management endpoint, which the provider calls for keys,
  # is built from the base URL (default http://localhost:4599).
  run_args+=(--env "FLOCI_OCI_BASE_URL=http://$EMU_HOST:$PORT")
fi
docker run "${run_args[@]}" "$IMAGE" >/dev/null

ENDPOINT="http://$EMU_HOST:$PORT"

log "Waiting for $ENDPOINT/_floci/health"
for i in $(seq 1 90); do
  if curl -fsS --max-time 2 "$ENDPOINT/_floci/health" >/dev/null 2>&1; then
    break
  fi
  if [ "$i" -eq 90 ]; then
    echo "ERROR: the emulator did not become healthy in 90 s" >&2
    exit 1
  fi
  sleep 1
done
curl -fsS --max-time 5 "$ENDPOINT/_floci/health" | jq -c '{status, cloud, version}' || true

# ---------------------------------------------------------------------------
# Scratch copy of the module, with the overrides
# ---------------------------------------------------------------------------
cp "$ROOT/terraform/$CLOUD"/*.tf "$TF_DIR/"
cp "$ROOT/ci/terraform-floci/$CLOUD"/*.tf "$ROOT/ci/terraform-floci/$CLOUD/floci.tfvars" "$TF_DIR/"
if grep -En '^[[:space:]]*(backend|cloud)[[:space:]]+("|\{)' "$TF_DIR"/*.tf; then
  echo "ERROR: the module declares a remote backend or cloud block. This check runs on local state only." >&2
  exit 1
fi

# Throwaway secrets, new for every run.
fake_password() { printf 'Ci%s!9' "$(openssl rand -hex 12)"; }
export TF_IN_AUTOMATION=1 TF_INPUT=0
export TF_PLUGIN_CACHE_DIR="$WORK_ROOT/plugin-cache"
mkdir -p "$TF_PLUGIN_CACHE_DIR"

case "$CLOUD" in
  aws)
    export TF_VAR_floci_endpoint="$ENDPOINT"
    TF_VAR_postgres_password="$(fake_password)"
    export TF_VAR_postgres_password
    ;;
  azure)
    # azurerm reads the cloud metadata over HTTPS, so floci-az runs with
    # TLS on. Trust its CA for this run only, through SSL_CERT_FILE: the
    # bundle holds the system roots (terraform init needs them) plus the
    # emulator CA. The host trust store is not touched.
    curl -fsS --max-time 10 "$ENDPOINT/_floci/tls-cert" -o "$RUN_DIR/floci-az.crt"
    sys_bundle=""
    for f in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/cert.pem; do
      if [ -f "$f" ]; then sys_bundle="$f"; break; fi
    done
    [ -n "$sys_bundle" ] || { echo "ERROR: no system CA bundle found" >&2; exit 1; }
    cat "$sys_bundle" "$RUN_DIR/floci-az.crt" >"$RUN_DIR/ca-bundle.pem"
    export SSL_CERT_FILE="$RUN_DIR/ca-bundle.pem"
    export TF_VAR_floci_metadata_host="$EMU_HOST:$PORT"
    # Make sure no real Azure login from the environment is picked up.
    unset ARM_CLIENT_ID ARM_CLIENT_SECRET ARM_TENANT_ID ARM_SUBSCRIPTION_ID ARM_USE_OIDC ARM_USE_MSI ARM_ACCESS_KEY || true
    TF_VAR_postgres_admin_password="$(fake_password)"
    TF_VAR_postgres_owner_password="$(fake_password)"
    TF_VAR_postgres_app_password="$(fake_password)"
    TF_VAR_netmapper_encryption_key="$(openssl rand -base64 32 | tr '+/' '-_')"
    TF_VAR_netmapper_jwt_secret="$(openssl rand -hex 32)"
    export TF_VAR_postgres_admin_password TF_VAR_postgres_owner_password TF_VAR_postgres_app_password \
      TF_VAR_netmapper_encryption_key TF_VAR_netmapper_jwt_secret
    ;;
  gcp)
    export TF_VAR_floci_endpoint="$ENDPOINT"
    unset GOOGLE_APPLICATION_CREDENTIALS GOOGLE_CREDENTIALS GOOGLE_OAUTH_ACCESS_TOKEN || true
    TF_VAR_postgres_password="$(fake_password)"
    export TF_VAR_postgres_password
    ;;
  oci)
    # floci-oci never checks the request signature: any RSA key works.
    openssl genrsa -out "$RUN_DIR/floci-oci-key.pem" 2048 2>/dev/null
    chmod 600 "$RUN_DIR/floci-oci-key.pem"
    export TF_VAR_floci_private_key_path="$RUN_DIR/floci-oci-key.pem"
    unset OCI_CLI_AUTH OCI_CONFIG_FILE || true
    # Every SDK client the module uses goes to the emulator.
    overrides=""
    for c in \
      oci_core.VirtualNetworkClient oci_core.ComputeClient oci_core.BlockstorageClient \
      oci_identity.IdentityClient oci_containerengine.ContainerEngineClient \
      oci_psql.PostgresqlClient oci_kms.KmsVaultClient oci_vault.VaultsClient \
      oci_secrets.SecretsClient oci_artifacts.ArtifactsClient; do
      overrides="${overrides:+$overrides;}$c=$ENDPOINT"
    done
    export TF_VAR_CLIENT_HOST_OVERRIDES="$overrides"
    TF_VAR_postgres_admin_password="$(fake_password)"
    export TF_VAR_postgres_admin_password
    ;;
esac

cd "$TF_DIR"
VARS=(-var-file=floci.tfvars)

# ---------------------------------------------------------------------------
# init, validate, plan of the whole module, PostgreSQL 18 check
# ---------------------------------------------------------------------------
log "terraform init"
terraform init -input=false -no-color >"$RUN_DIR/init.log" 2>&1 || { cat "$RUN_DIR/init.log"; exit 1; }
tail -n 3 "$RUN_DIR/init.log"

# From here on Terraform needs only the emulator. Send every other request
# to a proxy address where nothing listens, so a provider call that misses
# its endpoint override fails at once instead of reaching the real cloud
# with the fake credentials. The emulator address bypasses the proxy.
DEAD_PROXY="http://127.0.0.1:9"
export HTTP_PROXY="$DEAD_PROXY" HTTPS_PROXY="$DEAD_PROXY" http_proxy="$DEAD_PROXY" https_proxy="$DEAD_PROXY"
export NO_PROXY="$EMU_HOST" no_proxy="$EMU_HOST"

log "terraform validate"
terraform validate -no-color

log "terraform plan (whole module)"
terraform plan -input=false -no-color "${VARS[@]}" -out=full.tfplan >"$RUN_DIR/plan.log" 2>&1 || { cat "$RUN_DIR/plan.log"; exit 1; }
grep -E '^Plan:' "$RUN_DIR/plan.log" || true
terraform show -json full.tfplan >"$RUN_DIR/plan.json"

got="$(jq -r --arg a "$PG_ADDR" --arg k "$PG_ATTR" \
  '.resource_changes[] | select(.address == $a) | .change.after[$k]' "$RUN_DIR/plan.json")"
if [ "$got" != "$PG_WANT" ]; then
  echo "FAIL: plan has $PG_ADDR.$PG_ATTR = '$got', want '$PG_WANT'" >&2
  exit 1
fi
echo "OK: plan has $PG_ADDR.$PG_ATTR = $got"

# ---------------------------------------------------------------------------
# apply (targets, or the whole module), then destroy
# ---------------------------------------------------------------------------
target_args=()
for t in "${APPLY_TARGETS[@]}"; do
  target_args+=("-target=$t")
done
if [ "${#target_args[@]}" -eq 0 ]; then
  log "terraform apply (whole module)"
  apply_plan=full.tfplan
else
  log "terraform apply (targets: ${APPLY_TARGETS[*]})"
  terraform plan -input=false -no-color "${VARS[@]}" "${target_args[@]}" -out=apply.tfplan >"$RUN_DIR/plan-apply.log" 2>&1 \
    || { cat "$RUN_DIR/plan-apply.log"; exit 1; }
  apply_plan=apply.tfplan
fi
apply_rc=0
terraform apply -input=false -no-color -auto-approve "$apply_plan" >"$RUN_DIR/apply.log" 2>&1 || apply_rc=$?
grep -E '^(Apply complete|Error:)' "$RUN_DIR/apply.log" || true

echo "Resources in state after apply:"
terraform state list | sed 's/^/  /'

state_rc=0
if [ "$apply_rc" -eq 0 ]; then
  in_state="$(terraform show -json | jq -r --arg a "$PG_ADDR" --arg k "$PG_ATTR" \
    '[.values.root_module.resources[]? | select(.address == $a) | .values[$k]] | first // empty')"
  if [ -z "$in_state" ]; then
    echo "NOTE: $PG_ADDR is not in the state (not applied in this run)."
  elif [[ "$in_state" =~ $PG_STATE_RE ]]; then
    echo "OK: state has $PG_ADDR.$PG_ATTR = $in_state"
  else
    echo "FAIL: state has $PG_ADDR.$PG_ATTR = '$in_state', want $PG_WANT" >&2
    state_rc=1
  fi
else
  echo "FAIL: terraform apply failed. Errors:" >&2
  grep -A12 -E '^Error:' "$RUN_DIR/apply.log" >&2 || tail -n 40 "$RUN_DIR/apply.log" >&2
fi

# Resources the emulator can create but not delete (see STATE_FORGET).
for r in "${STATE_FORGET[@]}"; do
  if terraform state list "$r" 2>/dev/null | grep -q .; then
    echo "Dropping $r from the state before destroy (the emulator cannot delete it)."
    terraform state rm "$r" >/dev/null
  fi
done

# Destroy whatever is in the state, also after a failed apply.
log "terraform destroy"
destroy_rc=0
terraform destroy -input=false -no-color -auto-approve "${VARS[@]}" >"$RUN_DIR/destroy.log" 2>&1 || destroy_rc=$?
grep -E '^(Destroy complete|Error:)' "$RUN_DIR/destroy.log" || true
if [ "$destroy_rc" -ne 0 ]; then
  grep -A12 -E '^Error:' "$RUN_DIR/destroy.log" >&2 || tail -n 40 "$RUN_DIR/destroy.log" >&2
fi
left="$(terraform state list | wc -l)"
if [ "$left" -ne 0 ]; then
  echo "FAIL: $left resources left in the state after destroy" >&2
  destroy_rc=1
fi

# ---------------------------------------------------------------------------
# Outbound check: on the internal network any attempt to reach the
# internet fails. List log lines that look like such a failure. They do
# not fail the run; read them when you bump an image.
# ---------------------------------------------------------------------------
if [ "$NET_MODE" = internal ]; then
  docker logs "$NAME" >"$LOG" 2>&1 || true
  outbound="$(grep -iE 'UnknownHost|Name or service not known|Temporary failure in name resolution|Network is unreachable|No route to host|ConnectTimeout|connect timed out' "$LOG" \
    | grep -viE 'docker|/var/run' || true)"
  if [ -n "$outbound" ]; then
    echo "NOTE: emulator log lines that suggest an outbound connection attempt:"
    printf '%s\n' "$outbound" | head -n 20 | sed 's/^/  /'
  else
    echo "Outbound check: no failed outbound connection in the emulator log."
  fi
fi

if [ "$apply_rc" -ne 0 ] || [ "$state_rc" -ne 0 ] || [ "$destroy_rc" -ne 0 ]; then
  exit 1
fi
log "PASS"
