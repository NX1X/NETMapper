#!/usr/bin/env bash
# lab-setup.sh - bring the NETMapper containerlab to a known-good state.
#
# Drives `containerlab` against `dev/lab/netmapper-lab.yml`, then verifies
# that each of the three nodes responds on TCP/22. Idempotent: safe to
# run repeatedly. On failure, prints the offending command + log tail
# and exits non-zero so CI / a wrapper script can pick up the signal.
#
# After this script returns 0, all three lab switches accept SSH:
#   nokia-switch  172.20.20.2:22  admin / NokiaSrl1!  (vendor default)
#   frr-switch    172.20.20.3:22  admin / admin
#   sonic-switch  172.20.20.4:22  admin / admin
#
# Usage (from the repo root):
#   sudo bash dev/lab/lab-setup.sh           # destroy-then-deploy + verify
#   sudo bash dev/lab/lab-setup.sh --redeploy  # alias for the default
#   sudo bash dev/lab/lab-setup.sh --verify-only  # skip clab, just verify
#
# The script requires sudo because containerlab needs raw-network and
# sysctl privileges to wire the veth pairs between containers.

set -uo pipefail

MODE="${1:-redeploy}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TOPO="$REPO_ROOT/dev/lab/netmapper-lab.yml"
NODES=(
  "172.20.20.2:nokia-switch"
  "172.20.20.3:frr-switch"
  "172.20.20.4:sonic-switch"
)

if [ ! -f "$TOPO" ]; then
  echo "ERROR: topology file not found: $TOPO" >&2
  exit 2
fi

if ! command -v containerlab >/dev/null 2>&1; then
  echo "ERROR: containerlab not found in PATH" >&2
  echo "       install it from https://containerlab.dev/install/" >&2
  exit 2
fi

step() {
  echo ""
  echo "==================== $1 ===================="
}

# --- deploy ----------------------------------------------------------------

case "$MODE" in
  redeploy|"")
    step "destroying any existing lab (clean slate)"
    # `containerlab destroy` is idempotent: returns success even if no lab
    # of that name exists, so it's safe as the first step on a clean host.
    containerlab destroy --topo "$TOPO" 2>&1 | grep -E "INFO|ERRO|WARN" || true

    step "deploying lab from $TOPO"
    if ! containerlab deploy --topo "$TOPO"; then
      echo "ERROR: containerlab deploy failed" >&2
      exit 1
    fi
    ;;
  --verify-only|verify-only)
    step "skipping containerlab; verify-only mode"
    ;;
  *)
    echo "Usage: $0 [redeploy|--verify-only]" >&2
    exit 2
    ;;
esac

# --- verify SSH on every node ---------------------------------------------

step "waiting for SSH to come up on all three nodes"

# The exec blocks in netmapper-lab.yml start sshd asynchronously; give them
# up to 60 seconds total. Each iteration probes all three nodes; the loop
# exits as soon as all three accept TCP/22.
verify_node() {
  local addr="$1"
  local timeout="${2:-2}"
  # bash /dev/tcp opens a TCP socket without needing nc/ncat in the image.
  # exec opens fd 9 to the socket; if connection fails the exec errors.
  if timeout "$timeout" bash -c "exec 9<>/dev/tcp/${addr/:/\/}" 2>/dev/null; then
    exec 9<&- 2>/dev/null
    exec 9>&- 2>/dev/null
    return 0
  fi
  return 1
}

deadline=$(( $(date +%s) + 60 ))
all_up=0
while [ "$(date +%s)" -lt "$deadline" ]; do
  all_up=1
  for entry in "${NODES[@]}"; do
    ip="${entry%%:*}"
    name="${entry##*:}"
    if ! verify_node "${ip}:22"; then
      all_up=0
      break
    fi
  done
  if [ "$all_up" -eq 1 ]; then
    break
  fi
  sleep 2
done

if [ "$all_up" -ne 1 ]; then
  step "FAILED: at least one node did not open TCP/22 within 60s"
  echo ""
  echo "Per-node status:"
  for entry in "${NODES[@]}"; do
    ip="${entry%%:*}"
    name="${entry##*:}"
    if verify_node "${ip}:22"; then
      echo "  $name ($ip):22 - OK"
    else
      echo "  $name ($ip):22 - NOT LISTENING"
      echo "    last 10 lines of $name container log:"
      docker logs "clab-netmapper-lab-$name" 2>&1 | tail -10 | sed 's/^/      /'
    fi
  done
  exit 1
fi

# --- A5: enable LLDP on Nokia SR Linux ------------------------------------

step "enabling LLDP on Nokia SR Linux (A5)"

# Nokia SR Linux ships with LLDP admin-state=disable by default. Without
# enabling it, NETMapper's scanner pulls `info from state system lldp
# interface * neighbor` and gets zero rows -> Topology page has no edges
# between switches. Enable it system-wide AND on the two data-plane links
# (e1-1 to sonic, e1-2 to frr). Idempotent: re-running this script after
# LLDP is already on does nothing harmful, just re-applies the same set.
#
# `enter candidate` puts the CLI in config mode; `commit save` saves to
# startup so the config survives a container restart. `quit` exits the
# session cleanly.
if docker exec -i clab-netmapper-lab-nokia-switch sr_cli <<'SRL'
enter candidate
set / system lldp admin-state enable
set / interface ethernet-1/1 admin-state enable
set / interface ethernet-1/2 admin-state enable
commit save
quit
SRL
then
  echo "  Nokia LLDP: enabled"
else
  echo "  Nokia LLDP: enable command failed (non-fatal; scan still works)"
fi

# --- summary ---------------------------------------------------------------

step "lab is up and SSH-ready"
cat <<EOF

  nokia-switch  172.20.20.2:22  admin / NokiaSrl1!   (vendor default)
  frr-switch    172.20.20.3:22  admin / admin
  sonic-switch  172.20.20.4:22  admin / admin

Host-published ports for ad-hoc ssh from your laptop:
  ssh -p 50022 admin@localhost   # nokia
  ssh -p 50023 admin@localhost   # frr
  ssh -p 50024 admin@localhost   # sonic

In NETMapper Add-Switch, use the 172.20.20.x IPs and port 22 - the
netmapper-backend container has a route to the netmapper-mgmt docker
network containerlab creates.

EOF
exit 0
