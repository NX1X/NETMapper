# Hardened dev container (OPSEC-RULES rule 4).
#
# Base tag is Renovate-managed (docker:pinDigests pins it to @sha256:...).
FROM mcr.microsoft.com/devcontainers/python:3.3.4-3.13@sha256:5bbf05ac5b550e812a3f7fb3c35c5e99131567f24fdb3e2d29525e5e1c6972a2

# Node 20 for the frontend, plus iptables/ipset for the egress allowlist.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        iptables ipset dnsutils ca-certificates \
    && curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

# Egress allowlist installer (run from postCreateCommand as root via sudo).
COPY init-firewall.sh /usr/local/bin/init-firewall.sh
RUN chmod +x /usr/local/bin/init-firewall.sh \
    && echo 'vscode ALL=(root) NOPASSWD: /usr/local/bin/init-firewall.sh' \
        > /etc/sudoers.d/init-firewall \
    && chmod 0440 /etc/sudoers.d/init-firewall

USER vscode
