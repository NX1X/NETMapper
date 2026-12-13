#!/usr/bin/env bash
# Default-deny egress allowlist for the dev container (OPSEC-RULES rule 4:
# "restrict outbound network access ... to required registries and services").
#
# Best-effort: package CDNs rotate IPs, so the allowlist is resolved at
# container-create time. Re-run this script if a registry stops resolving.
# It is intentionally narrow - a malicious post-install script that somehow
# runs cannot exfiltrate to an arbitrary host.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "init-firewall.sh must run as root (it is invoked via sudo)." >&2
  exit 1
fi

ALLOWED_DOMAINS=(
  pypi.org
  files.pythonhosted.org
  registry.npmjs.org
  github.com
  api.github.com
  codeload.github.com
  objects.githubusercontent.com
  ghcr.io
  pkg-containers.githubusercontent.com
)

echo "==> Building IP allowlist set"
ipset destroy allowed-egress 2>/dev/null || true
ipset create allowed-egress hash:ip

for d in "${ALLOWED_DOMAINS[@]}"; do
  for ip in $(getent ahostsv4 "$d" | awk '{print $1}' | sort -u); do
    ipset add allowed-egress "$ip" 2>/dev/null || true
  done
done

echo "==> Applying iptables policy (default DROP egress)"
iptables -F OUTPUT

# Loopback + established/related (so responses to allowed traffic return).
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

# DNS is required to resolve the allowlist in the first place.
iptables -A OUTPUT -p udp --dport 53 -j ACCEPT
iptables -A OUTPUT -p tcp --dport 53 -j ACCEPT

# Allow HTTPS/SSH only to the resolved allowlist.
iptables -A OUTPUT -p tcp --dport 443 -m set --match-set allowed-egress dst -j ACCEPT
iptables -A OUTPUT -p tcp --dport 22  -m set --match-set allowed-egress dst -j ACCEPT

# Everything else outbound is dropped and logged.
iptables -A OUTPUT -j LOG --log-prefix "EGRESS-DROP " --log-level 4
iptables -P OUTPUT DROP

echo "==> Egress allowlist active for: ${ALLOWED_DOMAINS[*]}"
