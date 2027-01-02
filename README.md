> [!NOTE]
> Pre-1.0 and under active development. Expect breaking changes between minor versions.

<p align="center"><img src="frontend/public/logo.svg" width="128"/></p>

# NETMapper

**Self-hosted network discovery and AI assistant for homelabs, small businesses and enterprise edges.**
Website and docs: <https://netmapper.nx1xlab.dev>.

NETMapper SSHes into your switches, reads MAC/ARP tables and LLDP/CDP neighbors,
and builds a live inventory of every connected device. It watches for changes and
fires alerts via email, Slack, Teams, webhooks, or Telegram. An AI assistant
(read-only, tool-use gated) answers questions about your inventory using the same
data the dashboard shows. Aimed at network engineers, SOC analysts, and homelab
operators who want a lightweight, self-hosted alternative to bulkier DCIM or
monitoring suites - no cloud, no per-seat licensing, no telco-scale complexity.

NETMapper Core is free software under the [AGPL-3.0](LICENSE). Use it only on
networks you own or are explicitly authorized to assess.

NETMapper Core is complete on its own. Optional extensions may come later.

> **Status: experimental.** NETMapper is pre-1.0 and is not yet tested on
> enough real networks. Many features are tested with mock switches and
> test servers only, not on real hardware. Try it on a lab or a small
> network first, and please
> [report what breaks](https://github.com/NX1X/NETMapper/issues).

[![CI](https://github.com/NX1X/NETMapper/actions/workflows/ci.yml/badge.svg)](https://github.com/NX1X/NETMapper/actions/workflows/ci.yml)
[![CodeQL](https://github.com/NX1X/NETMapper/actions/workflows/codeql.yml/badge.svg)](https://github.com/NX1X/NETMapper/actions/workflows/codeql.yml)
[![License: AGPL-3.0-only](https://img.shields.io/badge/License-AGPL--3.0--only-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.13-blue.svg)](https://www.python.org/)
[![Node](https://img.shields.io/badge/node-26.x-green.svg)](https://nodejs.org/)
[![Release](https://img.shields.io/badge/release-v0.4.0-orange.svg)](CHANGELOG.md)
[![GitHub stars](https://img.shields.io/github/stars/NX1X/NETMapper?label=stars)](https://github.com/NX1X/NETMapper/stargazers)
[![Docker Hub pulls: backend](https://img.shields.io/docker/pulls/nx1x/netmapper-backend?label=backend%20pulls)](https://hub.docker.com/r/nx1x/netmapper-backend)
[![Docker Hub pulls: frontend](https://img.shields.io/docker/pulls/nx1x/netmapper-frontend?label=frontend%20pulls)](https://hub.docker.com/r/nx1x/netmapper-frontend)
[![GHCR pulls: backend](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2FNX1X%2FNETMapper%2Fbadges%2Fghcr-netmapper-backend.json)](https://github.com/users/NX1X/packages/container/package/netmapper-backend)
[![GHCR pulls: frontend](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2FNX1X%2FNETMapper%2Fbadges%2Fghcr-netmapper-frontend.json)](https://github.com/users/NX1X/packages/container/package/netmapper-frontend)
[![Repository views](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2FNX1X%2FNETMapper%2Fbadges%2Frepo-views.json)](https://github.com/NX1X/NETMapper)

---

## Install

Docker is the only requirement. One command downloads the compose files for
the latest release, fills in `.env` with fresh secrets and starts the stack:

```bash
curl -fsSL https://netmapper.nx1xlab.dev/install.sh | bash
```

It prints the one-time setup code for the first admin user. Enter it on the
first-setup page. To read it again, run
`docker compose logs backend | grep "SETUP CODE"`.

**Run it with HTTPS.** NETMapper holds your switch credentials, and plain
HTTP sends passwords and session cookies in clear text. Run it on the
management network, behind a firewall, and do not expose it to the internet
directly. The installer prints the steps to switch to HTTPS; the full steps
are in [docs/operations/https.md](docs/operations/https.md).

Other ways to install:

- The release asset `netmapper-quickstart-<version>.zip`, or only
  `docker-compose.yml` plus a `.env`, or a sparse git clone:
  [docs/install/docker-compose.md](docs/install/docker-compose.md).
- Helm chart (beta): [docs/install/helm.md](docs/install/helm.md).
- Terraform modules (beta): [docs/install/terraform.md](docs/install/terraform.md).
- Bare-metal: [docs/install/baremetal.md](docs/install/baremetal.md).

Each release publishes the same three images, with the same digests, to
Docker Hub and to GHCR. Pull from either one. They are `linux/amd64` only
for now.

| Image | Docker Hub | GHCR |
|---|---|---|
| backend | [`nx1x/netmapper-backend`](https://hub.docker.com/r/nx1x/netmapper-backend) | [`ghcr.io/nx1x/netmapper-backend`](https://github.com/users/NX1X/packages/container/package/netmapper-backend) |
| frontend | [`nx1x/netmapper-frontend`](https://hub.docker.com/r/nx1x/netmapper-frontend) | [`ghcr.io/nx1x/netmapper-frontend`](https://github.com/users/NX1X/packages/container/package/netmapper-frontend) |
| database (from 0.1.3) | [`nx1x/netmapper-postgres`](https://hub.docker.com/r/nx1x/netmapper-postgres) | [`ghcr.io/nx1x/netmapper-postgres`](https://github.com/users/NX1X/packages/container/package/netmapper-postgres) |

`docker-compose.yml` pulls from Docker Hub. To use GHCR, put `ghcr.io/` in
front of the three `image:` names in it; the digests in `.env` stay the same.

---

## Screenshots

Captured against the mock scanners that ship with Core: a mock lab, not
anyone's network. [docs/screenshots/README.md](docs/screenshots/README.md)
explains how to reproduce them.

![Dashboard in light mode: first-run guide progress, device and switch counts, last scan, device mix by OS family, top vendors and OS families charts](docs/screenshots/dashboard.webp)
![Devices: searchable table with status, MAC and IP address, vendor and OS, hostname, switch port, VLAN and last seen](docs/screenshots/devices.webp)
![Switches: six mock switches, all online, with IP address, device type, last scan and credential rotation status](docs/screenshots/switches.webp)
![Topology: LLDP/CDP map of a core switch, two distribution switches and three access switches, with port labels on each link](docs/screenshots/topology.webp)
![Settings > Advanced: scanning settings such as manual scan cooldown and scheduled scans, with the environment variable for each](docs/screenshots/settings-advanced.webp)

---

## Features

- **Inventory** - MAC, ARP, hostname, vendor, VLAN and port for every device
  on every switch, with first and last seen times.
- **Topology** - LLDP/CDP neighbors on an interactive map.
- **Scheduled scans** and **DHCP lease correlation** (Kea, ISC dhcpd,
  MikroTik, Windows DHCP, pfSense, OPNsense).
- **Alerts** - rules for new, missing or changed devices, sent by email,
  Slack, Teams, webhook, Telegram, Discord, Mattermost, PagerDuty or OpsGenie.
- **AI assistant** - read-only, with any OpenAI-compatible provider or a
  local model.
- **Security** - role-based access, TOTP 2FA, HttpOnly cookie auth with
  CSRF protection, credentials encrypted at rest, and an audit log.
- **Operations** - Prometheus metrics, anomaly detection, a PWA shell, and
  backup, upgrade and rollback scripts.

Full list: [docs/features.md](docs/features.md). How it compares with
LibreNMS, Observium, NetBox and PRTG:
[docs/why-netmapper.md](docs/why-netmapper.md).

---

## Supported vendors and scanners

All scanners live under `backend/netmapper/scanners/` and register automatically with
`ScannerFactory`.

| Vendor | Scanner module | Expected to work with | LLDP neighbors | Notes |
|---|---|---|---|---|
| HPE Comware | `hp_comware` | A5120, 5900, 5130 | `display lldp neighbor-information` | H3C silicon |
| HPE ProCurve | `hp_procurve` | 2510, 2610, 2910, 3400, 5300 | `show lldp info remote-device` | Legacy ProCurve/Aruba |
| Cisco IOS / IOS-XE | `cisco_ios` | Catalyst 2960, 3750, 3850, 9300 | `show lldp neighbors detail` | |
| Cisco NX-OS | `cisco_nxos` | Nexus 3k/5k/7k/9k | `show lldp neighbors detail` | Data center |
| Aruba AOS-CX | `aruba_aoscx` | CX 6xxx/8xxx/10xxx | `show lldp neighbor-info detail` | Newer Aruba |
| Aruba AOS-Switch | `aruba_aos` | 2530, 2920, 2930, 3810, 5400 | `show lldp info remote-device` | Legacy HP/Aruba |
| Juniper Junos | `juniper_junos` | EX series, QFX series | `show lldp neighbors` | |
| Dell OS10 | `dell_os10` | S3000, S4100, S5200, Z9100 | `show lldp neighbors detail` | |
| Extreme EXOS | `extreme_exos` | X440, X450, X460, X670, X870 | `show lldp neighbors detailed` | |
| Nokia SR Linux | `nokia_srl` | SR Linux via containerlab | `show system lldp neighbor` | Verified in lab |
| SONiC | `sonic` | SONiC VS via containerlab | `lldpcli show neighbors` | Verified in lab |
| Any SNMP agent | `snmpv1`, `snmp` (v2c), `snmpv3` | Switches with IF-MIB, BRIDGE-MIB and Q-BRIDGE-MIB | LLDP-MIB | VLANs from Q-BRIDGE-MIB; v1 and v2c send the community in clear text. See [SNMP](docs/admin/snmp.md) |

Every scanner above collects LLDP neighbors. The LLDP parsers of the SSH
scanners without "Verified in lab" are expected to work with the listed
models. They are tested with sample output in the documented vendor
formats, not on real switches yet. CDP is not read.

FRR/Linux acts as an LLDP peer in the containerlab topology but does not have
a dedicated scanner module yet.

---

## Security and privacy

- Deploy on a trusted, isolated management network.
- [SECURITY.md](SECURITY.md) has the security posture, the known
  limitations of this release and how to report a vulnerability.
- Anonymous usage statistics are built in, but nothing is sent in this
  release: no destination is configured. Turn them off with
  `NETMAPPER_TELEMETRY_ENABLED=false`. Details in [PRIVACY.md](PRIVACY.md).

---

## Documentation

| Area | Link |
|------|------|
| Install - Docker Compose | [docs/install/docker-compose.md](docs/install/docker-compose.md) |
| Install - Helm (beta) | [docs/install/helm.md](docs/install/helm.md) |
| Install - Terraform (beta) | [docs/install/terraform.md](docs/install/terraform.md) |
| Install - bare-metal | [docs/install/baremetal.md](docs/install/baremetal.md) |
| Configuration | [docs/configuration.md](docs/configuration.md) |
| Features | [docs/features.md](docs/features.md) |
| Admin - first-time setup | [docs/admin/first-time-setup.md](docs/admin/first-time-setup.md) |
| Admin - credentials rotation | [docs/admin/credentials-rotation.md](docs/admin/credentials-rotation.md) |
| Admin - restore from backup | [docs/admin/restore-from-backup.md](docs/admin/restore-from-backup.md) |
| Admin - SSH host keys | [docs/admin/ssh-host-keys.md](docs/admin/ssh-host-keys.md) |
| Admin - SSH settings per switch | [docs/admin/switch-ssh-settings.md](docs/admin/switch-ssh-settings.md) |
| Admin - SNMP switches | [docs/admin/snmp.md](docs/admin/snmp.md) |
| Admin - extensions (from 0.5.0) | [docs/extensions/admin.md](docs/extensions/admin.md) |
| API - getting started | [docs/api/getting-started.md](docs/api/getting-started.md) |
| API - reference | [docs/api/reference.md](docs/api/reference.md) |
| Operations - HTTPS | [docs/operations/https.md](docs/operations/https.md) |
| Operations - upgrade | [docs/operations/upgrade.md](docs/operations/upgrade.md) |
| Operations - restore | [docs/operations/restore.md](docs/operations/restore.md) |
| Operations - diagnostics | [docs/operations/diagnostics.md](docs/operations/diagnostics.md) |
| Troubleshooting | [docs/troubleshooting/top-20.md](docs/troubleshooting/top-20.md) |
| Versioning and support | [docs/release/versioning.md](docs/release/versioning.md) |
| Auth model | [docs/auth.md](docs/auth.md) |
| Deployment (full reference) | [docs/deployment.md](docs/deployment.md) |
| Architecture | [docs/architecture.md](docs/architecture.md) |
| Why NETMapper | [docs/why-netmapper.md](docs/why-netmapper.md) |
| Security policy | [SECURITY.md](SECURITY.md) |
| Supply-chain security | [docs/SUPPLY_CHAIN_SECURITY.md](docs/SUPPLY_CHAIN_SECURITY.md) |
| Local development | [CONTRIBUTING.md](CONTRIBUTING.md#development-environment-setup) |

---

## Roadmap

See [ROADMAP.md](ROADMAP.md) for what is planned for each version, and
[CHANGELOG.md](CHANGELOG.md) for what has shipped.

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
Closing open security gaps and adding vendor scanners are the highest-value
contributions right now.

---

## Support

- **GitHub Issues:** [github.com/NX1X/NETMapper/issues/new/choose](https://github.com/NX1X/NETMapper/issues/new/choose)
- **Contact form:** [nx1xlab.dev/contact](https://nx1xlab.dev/contact)
- **Documentation:** [docs/ in the repository](https://github.com/NX1X/NETMapper/tree/main/docs)
- **Security vulnerabilities:** see [SECURITY.md](SECURITY.md) - do NOT open a
  public issue for security reports.

---

## Acknowledgements

Thanks to the friends who shared ideas and feedback in conversations
during NETMapper's early days: Pini Albilia and
[Alex Yegudayev](https://www.linkedin.com/in/alex-yegudayev/) from Ben
Gurion University.

They helped with ideas only. They did not write code, documentation or
other material for this project, so they are not contributors and hold
no copyright or other rights in it. NETMapper is written and maintained
by NX1X LAB (see NOTICE and LICENSE).

Like all AGPL-3.0 software, NETMapper comes with no warranty. Anyone who
uses it, including the people named here, does so at their own risk (see
sections 15 and 16 of the LICENSE).

---

## License

NETMapper Core is licensed under the **GNU Affero General Public License v3.0
only** (AGPL-3.0-only). See [LICENSE](LICENSE). In short: you may use, modify
and self-host it freely, including commercially. If you modify it and offer
it to others over a network, you must make your modified source available to
those users under the same license.

Copyright (c) 2026 NX1X LAB and the NETMapper contributors. Contributions are
accepted under the [Contributor License Agreement](CLA.md).

Third-party runtime components remain governed by their own upstream
licenses. See [NOTICE](NOTICE) and
[docs/security/DEPENDENCY-POLICY.md](docs/security/DEPENDENCY-POLICY.md).
