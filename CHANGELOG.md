# Changelog

All notable changes to NETMapper Core are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and versions follow [Semantic Versioning](https://semver.org/). Releases
before `1.0.0` are pre-stable and can contain breaking changes. Entries
that break something start with **Breaking:**. See
[docs/release/versioning.md](docs/release/versioning.md) for what each
version number means and how deprecations work.

## [Unreleased]

## [0.1.2] - 2026-12-18

Security release: new HIGH vulnerabilities were published for packages in
the 0.1.1 images after 0.1.1 shipped. The 0.1.2 images carry no known HIGH
or CRITICAL vulnerabilities at release time, except one accepted finding in
`.trivyignore` (see below).

### Security

- **Frontend image:** rebuilt on a newer `nginx:1.30.9-alpine` build
  (same tag, new digest). busybox, busybox-binsh and ssl_client go from
  1.37.0-r32 to 1.37.0-r35 (CVE-2026-38754, CVE-2026-124747).
- **Backend image:** rebuilt with `apt-get upgrade`. login.defs goes to
  1:4.17.5-0+deb13u1 (CVE-2026-150246). The production image now also
  removes dpkg itself, as the last build step, so dpkg's CVE-2026-91094
  (no fix yet) is not in the image. Nothing in the container installs or
  queries packages at runtime.
- **Accepted finding:** CVE-2026-146838 in libc6 (no fixed Debian package
  yet). It affects only the CP1255 character set of the yi_US locale; the
  image has only the C.UTF-8 locale. The `.trivyignore` entry expires on
  2027-01-18.
- **HTTPS overlay:** the same newer `nginx:1.30.9-alpine` build.
- **Frontend dev dependencies:** minimatch 11.0.10 (cross-spawn stays at
  7.1.1). Neither is in the image.
- **CI:** `image-scan.yml` uploads to Security > Code scanning only for our
  own images, one category per image repository without the version, so
  alerts close when a fixed release ships. A HIGH or CRITICAL finding in
  our images fails the run. Third-party images (postgres, nginx, certbot,
  redis) are still scanned, but their findings are warnings in the log and
  the job summary. The run fails in a separate job, after the upload.
- **Log injection:** user-controlled values (device names, addresses,
  request fields) are escaped before they reach a log line, so CR, LF and
  other control characters cannot forge or hide log entries (CodeQL
  py/log-injection). Values CodeQL flagged as sensitive are no longer
  logged.
- **SSH DHCP sources:** new opt-in host key checking with
  `NETMAPPER_SSH_HOST_KEY_POLICY` (`accept-new` or `strict`) and
  `NETMAPPER_SSH_KNOWN_HOSTS_FILE`. Empty keeps today's behaviour (any key
  accepted), so no existing scan breaks.

### Added

- **CI:** two new checks on GitHub. "Core boundary" runs
  `scripts/check-core-boundary.sh` on every pull request and push to `main`.
  It fails if code from outside Core, key material, stray secrets or
  licensing code is in the tree. "Frontend tests" runs ESLint, the type
  check, vitest and the production build.

### Changed

- **Docs:** shorter edition wording in the README, NOTICE, ROADMAP,
  CONTRIBUTING and the versioning and dependency policy docs. The login
  footer now says AGPL-3.0.

### Removed

- The GitHub sponsor button (`.github/FUNDING.yml`) and the sponsor line in
  the README. NETMapper asks for no support or donations.

### Fixed

- **Tests:** vitest gives each test 20 s in CI (`CI` set) instead of 5 s.
  Render tests timed out on slow shared runners with no bug behind them.
- **Code quality:** unused imports and variables removed, empty `except`
  blocks log at debug level or say why they are empty, `exit()` replaced
  with `SystemExit` (CodeQL notes).

## [0.1.1] - 2026-12-13

Security release: the images carry no known HIGH or CRITICAL
vulnerabilities at release time. The 0.1.0 images had 26 (backend) and 27
(frontend, 5 of them CRITICAL), all published after 0.1.0 was built.

### Security

- **Backend image:** a newer `python:3.13.18-slim` base, and
  `apt-get upgrade` in the build, so Debian security fixes are always in.
  The production image now leaves out what the app never runs:
  `openssh-client` (all SSH goes through paramiko), pip (with its bundled
  urllib3, msgpack and setuptools), bash, perl, util-linux, mount, login,
  ncurses, sqlite, sed, tar, apt and the PAM modules. A build check fails
  if the app no longer imports or a removed package comes back.
- **Frontend image:** built on the official `nginx:1.30.9-alpine` (was
  `nginxinc/nginx-unprivileged:1.30.6-alpine`, which lags weeks behind),
  with `apk upgrade`, and without the unused nginx modules and curl. It
  still runs as uid 101 on port 8080.
- **HTTPS overlay:** `nginx:1.30.9-alpine` and `certbot/certbot:v5.11.0`.
  The dev stack uses `redis:8.8.5-alpine`.
- **CI:** the image scan now scans the production stage (it scanned the
  development stage before) and the frontend image too. A new workflow,
  `image-scan.yml`, scans the latest release images and every third-party
  image in the compose files every 6 hours and reports to Security > Code
  scanning.

### Changed

- **Backend image:** the entrypoint runs under `/bin/sh` (POSIX), because
  the image has no bash. Inside the backend container, `bash`, `cp`, `mv`,
  `sed` and `tar` are not available. `docker compose exec backend sh`
  still works, and so do `python -m netmapper.create_admin` and the other
  documented commands.
- **Renovate** may open pull requests at any time, not only on Monday
  mornings. The cooldowns stay the same; security updates skip them.
- **Docs:** the README is shorter. The full feature list, the
  configuration reference and the API route table moved to
  `docs/features.md`, `docs/configuration.md` and `docs/api/reference.md`.

## [0.1.0] - 2026-12-13

First public release of NETMapper Core: self-hosted network discovery and
inventory with an AI assistant.

### Added

- **Discovery:** scanners that read MAC and ARP tables and LLDP/CDP
  neighbors over SSH, for 11 switch vendors: HP Comware, HP ProCurve, Cisco
  IOS/IOS-XE, Cisco NX-OS, Aruba AOS-CX, Aruba AOS-Switch, Juniper Junos,
  Dell OS10, Extreme EXOS, Nokia SR Linux and SONiC. An SNMP scanner
  (SNMPv2c and SNMPv3) and mock scanners for evaluation are also included.
- **Discovery:** manual scans and scheduled scans, per switch or for all
  switches.
- **Discovery:** ARP data from Check Point, Fortinet and Palo Alto
  firewalls, and DHCP lease correlation for Kea, ISC dhcpd, MikroTik
  RouterOS, Windows DHCP (SSH and WinRM), pfSense and OPNsense, among others.
- **Inventory:** MAC address, IP address, hostname, vendor (IEEE OUI), VLAN,
  port and first and last seen time for every device. Device change history
  and CSV export.
- **Inventory:** daily anomaly scoring for device churn, IP churn, VLAN
  outliers and unknown devices.
- **Topology:** an interactive LLDP/CDP map with zoom, pan, export, a
  "Follow MAC" mode and saved views.
- **Alerts and channels:** alert rules for a new device, a missing device,
  vendor, VLAN or custom field conditions.
- **Alerts and channels:** delivery by email (SMTP), Slack, Microsoft Teams,
  generic webhook (HMAC-signed), Telegram, Discord, Mattermost, PagerDuty and
  OpsGenie. Per-rule throttling, per-channel quiet hours and a delivery
  record for each attempt.
- **AI assistant:** a read-only chat about your inventory through an
  OpenAI-compatible provider (for example OpenAI, Anthropic, Google, Groq,
  OpenRouter, Azure or a local Ollama). It can use only five read-only
  tools. AI keys are encrypted at rest. Conversations export as Markdown or
  JSON.
- **RBAC:** a catalog of 25 permissions in 13 categories and three built-in
  roles: admin, operator and viewer.
- **API tokens:** tokens with the `read` or `write` scope. A token acts with
  its creator's permissions. A `read` token can call only GET, HEAD and
  OPTIONS.
- **2FA:** TOTP two-factor authentication with backup codes.
- **Security:** login with an HttpOnly cookie and a CSRF token, bcrypt
  password hashes, a Have I Been Pwned check (k-anonymity) when a password
  is set, and login rate limits. Switch credentials, channel settings and AI
  keys are encrypted at rest.
- **Audit log:** a persistent record of every privileged and changing
  action. Retention is 90 days by default and can be changed.
- **Backups:** `scripts/backup.sh`, `scripts/restore.sh`,
  `scripts/upgrade.sh` and `scripts/rollback.sh` for Docker Compose
  installs. They need only Docker on the host. `upgrade.sh` takes a backup
  first and prints the rollback command if a step fails.
- **Install methods:** a one-command installer that checks every download
  against `SHA256SUMS`, a quickstart zip, Docker Compose with an optional
  HTTPS overlay (Let's Encrypt), a bare-metal installer with a systemd unit,
  and a Helm chart and Terraform modules (both beta). Images for `linux/amd64` on
  Docker Hub and GHCR, pinned by digest and signed with cosign.
- **Install methods:** `docker-compose.yml` works on its own, with only a
  `.env` next to it. It carries the database role scripts inline, and it is
  a release asset listed in `SHA256SUMS`. A sparse git clone is documented
  too.
- **Operations:** Prometheus metrics, a Settings > Advanced page for
  operational settings, policy documents that users must accept, and an
  installable web app (PWA).
- **Privacy:** an anonymous daily usage ping that sends nothing in this
  release, because no destination is configured. See [PRIVACY.md](PRIVACY.md).
- **Extensions:** a plugin interface (`netmapper.extensions`, entry point
  group `netmapper.plugins`) with plugin API version `1`. A plugin must
  declare the same plugin API version in `plugin_api`. If the value differs
  or is missing, the backend logs both values and refuses to start. A
  plugin can ship its own Alembic migration branch.
  `GET /capabilities` lists the version of each loaded plugin in
  `plugin_versions`.

## How to upgrade

1. Copy the new release's version and its two image digests from its GitHub
   release notes.
2. In the directory that holds `docker-compose.yml` and `.env`, run:

   ```bash
   scripts/upgrade.sh <version> <backend-digest> <frontend-digest>
   ```

   It backs up, pulls, migrates, recreates and checks readiness. If a step
   fails, it prints the rollback command.

The installer and the quickstart zip put the `scripts/` folder next to
`docker-compose.yml`. Details: [docs/operations/upgrade.md](docs/operations/upgrade.md).

## Support

- Contact: <https://nx1xlab.dev/contact>
- Product: [netmapper.nx1xlab.dev](https://netmapper.nx1xlab.dev)

<sub>Pre-1.0 software. Always test in a non-production environment first.</sub>

[Unreleased]: https://github.com/NX1X/NETMapper/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/NX1X/NETMapper/releases/tag/v0.1.2
[0.1.1]: https://github.com/NX1X/NETMapper/releases/tag/v0.1.1
[0.1.0]: https://github.com/NX1X/NETMapper/releases/tag/v0.1.0
