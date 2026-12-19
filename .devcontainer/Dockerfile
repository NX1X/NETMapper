# Hardened dev container (OPSEC-RULES rule 4).
#
# Base tags are Renovate-managed (docker:pinDigests pins them to @sha256:...).
#
# Node for the frontend comes from the official node image, pinned by tag
# and digest, the same Node 26 line as CI and frontend/Dockerfile. No setup
# script is downloaded and piped into a shell.
FROM node:26.14.0-bookworm-slim@sha256:c54438ba7af5c051f986abcbd084d07111a0c442343f3c27941806a4dddcb57c AS node

FROM mcr.microsoft.com/devcontainers/python:3.3.4-3.13@sha256:5bbf05ac5b550e812a3f7fb3c35c5e99131567f24fdb3e2d29525e5e1c6972a2

COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && node --version && npm --version

# iptables/ipset for the egress allowlist.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        iptables ipset dnsutils ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Egress allowlist installer (run from postCreateCommand as root via sudo).
COPY init-firewall.sh /usr/local/bin/init-firewall.sh
RUN chmod +x /usr/local/bin/init-firewall.sh \
    && echo 'vscode ALL=(root) NOPASSWD: /usr/local/bin/init-firewall.sh' \
        > /etc/sudoers.d/init-firewall \
    && chmod 0440 /etc/sudoers.d/init-firewall

USER vscode
