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

[![CI](https://github.com/NX1X/NETMapper/actions/workflows/ci.yml/badge.svg)](https://github.com/NX1X/NETMapper/actions/workflows/ci.yml)
[![CodeQL](https://github.com/NX1X/NETMapper/actions/workflows/codeql.yml/badge.svg)](https://github.com/NX1X/NETMapper/actions/workflows/codeql.yml)
[![License: AGPL-3.0-only](https://img.shields.io/badge/License-AGPL--3.0--only-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.13-blue.svg)](https://www.python.org/)
[![Node](https://img.shields.io/badge/node-24.x-green.svg)](https://nodejs.org/)
[![Release](https://img.shields.io/badge/release-v0.1.0-orange.svg)](CHANGELOG.md)
[![GitHub stars](https://img.shields.io/github/stars/NX1X/NETMapper?label=stars)](https://github.com/NX1X/NETMapper/stargazers)
[![Docker Hub pulls: backend](https://img.shields.io/docker/pulls/nx1x/netmapper-backend?label=backend%20pulls)](https://hub.docker.com/r/nx1x/netmapper-backend)
[![Docker Hub pulls: frontend](https://img.shields.io/docker/pulls/nx1x/netmapper-frontend?label=frontend%20pulls)](https://hub.docker.com/r/nx1x/netmapper-frontend)
[![GHCR pulls: backend](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2FNX1X%2FNETMapper%2Fbadges%2Fghcr-netmapper-backend.json)](https://github.com/users/NX1X/packages/container/package/netmapper-backend)
[![GHCR pulls: frontend](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2FNX1X%2FNETMapper%2Fbadges%2Fghcr-netmapper-frontend.json)](https://github.com/users/NX1X/packages/container/package/netmapper-frontend)
[![Repository views](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2FNX1X%2FNETMapper%2Fbadges%2Frepo-views.json)](https://github.com/NX1X/NETMapper)

---

## Install

Docker is the only requirement. **Run it with HTTPS** (steps below):
NETMapper holds your switch credentials, and plain HTTP sends passwords and
session cookies in clear text.

One command downloads the compose files for the latest release, fills in
`.env` with fresh secrets and starts the stack on plain HTTP:

```bash
curl -fsSL https://netmapper.nx1xlab.dev/install.sh | bash
```

It then prints a warning box and the steps to switch to HTTPS, and the
one-time setup code for the first admin user. Read the code again at any
time with `docker compose logs backend | grep "SETUP CODE"`, and enter it on
the first-setup page. `docker compose exec backend python -m
netmapper.create_admin` is the command-line alternative.

Prefer to read before you run? Every release also ships
`netmapper-quickstart-<version>.zip` (the compose files, a pre-filled
`.env` template, the operations scripts and the same installer), and the
manual steps are in [docs/install/docker-compose.md](docs/install/docker-compose.md).

`docker-compose.yml` works on its own. It carries the database role
scripts inline, so you need only that file and a `.env` next to it:

1. Download `docker-compose.yml` from the release (a release asset, listed
   in `SHA256SUMS`).
2. Write `.env` with the eight required keys. The
   [minimal .env](docs/install/docker-compose.md#minimal-env) shows how to
   generate each secret.
3. Run `docker compose up -d`.

Or take only the compose files from git, with a sparse clone:

```bash
git clone --filter=blob:none --sparse --branch v0.1.0 https://github.com/NX1X/NETMapper.git netmapper
cd netmapper
git sparse-checkout set scripts   # the backup and upgrade scripts; optional
cp .env.example .env              # then fill in the required keys
docker compose up -d
```

The same path list works with the HTTPS overlay. Details:
[docs/install/docker-compose.md](docs/install/docker-compose.md#sparse-git-clone).

The stack is PostgreSQL 16 plus the backend and frontend images, pinned by
digest. The app connects to PostgreSQL with a runtime role that can only
read and write rows; a separate owner role runs the schema migrations.

The images are `nx1x/netmapper-backend` and `nx1x/netmapper-frontend` on
Docker Hub. The same images are on GHCR as `ghcr.io/nx1x/netmapper-backend`
and `ghcr.io/nx1x/netmapper-frontend`. They are built for `linux/amd64` only
for now. Each release lists the version and the two image digests that go
into `.env` (`NETMAPPER_VERSION`, `NETMAPPER_BACKEND_DIGEST`,
`NETMAPPER_FRONTEND_DIGEST`).

### Where to run it

NETMapper holds your switch credentials. Run it on the management network,
behind a firewall, ideally behind a zero-trust access proxy (Cloudflare
Access, Tailscale, a VPN). Do not expose it to the internet directly.

The plain HTTP default listens on every interface (`NETMAPPER_BIND=0.0.0.0`),
so other machines on the LAN can reach it. Set `NETMAPPER_BIND=127.0.0.1`
in `.env` for this host only. Recommended: HTTPS with automatic Let's
Encrypt certificates:

1. Point DNS at the host and open ports 80 and 443.
2. Add `DOMAIN_NAME`, `LETSENCRYPT_EMAIL`, `NETMAPPER_COOKIE_SECURE=true`,
   `NETMAPPER_BASE_URL=https://<your domain>` (used in password-reset
   links) and `COMPOSE_FILE=docker-compose.yml:docker-compose.https.yml` to
   `.env`.
3. Start nginx (port 80 only until the certificate exists), get the
   certificate, then restart nginx to serve HTTPS:

   ```bash
   docker compose up -d
   docker compose run --rm certbot
   docker compose restart nginx
   ```

See [docs/operations/https.md](docs/operations/https.md) for DNS, renewal and
bringing your own certificate.

Backups, upgrades and rollbacks: `scripts/backup.sh`, `scripts/upgrade.sh`
and `scripts/rollback.sh` work with the release compose file and need only
Docker. The installer and the quickstart zip put them in a `scripts/`
folder next to `docker-compose.yml`. See
[docs/operations/upgrade.md](docs/operations/upgrade.md).

### The three compose files

| File | Who | What |
|---|---|---|
| `docker-compose.yml` | everyone | Runs a release from the published images. |
| `docker-compose.https.yml` | everyone with a DNS name (recommended) | Adds nginx with TLS on 443 and Let's Encrypt. Still keep a firewall and ideally a zero-trust proxy in front. |
| `docker-compose.dev.yml` | contributors | Builds from source with hot reload (`docker compose -f docker-compose.dev.yml up -d --build`, app on `127.0.0.1:5173`). |

Full install guide: [docs/install/docker-compose.md](docs/install/docker-compose.md).
Helm chart (beta): [docs/install/helm.md](docs/install/helm.md).
Bare-metal: [docs/install/baremetal.md](docs/install/baremetal.md).

---

## Screenshots

Captured against the mock scanners that ship with Core: a mock lab, not
anyone's network. [docs/screenshots/README.md](docs/screenshots/README.md)
explains how to reproduce them.

![Dashboard](docs/screenshots/dashboard.webp)
![Devices](docs/screenshots/devices.webp)
![Switches](docs/screenshots/switches.webp)
![Topology](docs/screenshots/topology.webp)
![Settings > Advanced](docs/screenshots/settings-advanced.webp)

---

## Documentation

| Area | Link |
|------|------|
| Install - Docker Compose | [docs/install/docker-compose.md](docs/install/docker-compose.md) |
| Install - Helm (beta) | [docs/install/helm.md](docs/install/helm.md) |
| Install - bare-metal | [docs/install/baremetal.md](docs/install/baremetal.md) |
| Admin - first-time setup | [docs/admin/first-time-setup.md](docs/admin/first-time-setup.md) |
| Admin - credentials rotation | [docs/admin/credentials-rotation.md](docs/admin/credentials-rotation.md) |
| Admin - restore from backup | [docs/admin/restore-from-backup.md](docs/admin/restore-from-backup.md) |
| API - getting started | [docs/api/getting-started.md](docs/api/getting-started.md) |
| Troubleshooting | [docs/troubleshooting/top-20.md](docs/troubleshooting/top-20.md) |
| Operations - upgrade | [docs/operations/upgrade.md](docs/operations/upgrade.md) |
| Versioning and support | [docs/release/versioning.md](docs/release/versioning.md) |
| Operations - restore | [docs/operations/restore.md](docs/operations/restore.md) |
| Operations - diagnostics | [docs/operations/diagnostics.md](docs/operations/diagnostics.md) |
| Auth model | [docs/auth.md](docs/auth.md) |
| Deployment (full reference) | [docs/deployment.md](docs/deployment.md) |
| Architecture | [docs/architecture.md](docs/architecture.md) |
| Why NETMapper | [docs/why-netmapper.md](docs/why-netmapper.md) |
| Security policy | [SECURITY.md](SECURITY.md) |
| Supply-chain security | [docs/SUPPLY_CHAIN_SECURITY.md](docs/SUPPLY_CHAIN_SECURITY.md) |

---

## Features

### Discovery + inventory
- **Network inventory** - MAC table, ARP table, hostname, vendor OUI, VLAN,
  port, and first/last-seen timestamps for every device on every switch.
- **LLDP/CDP topology** - neighbor edges from SSH output; interactive
  react-flow canvas with zoom, pan, export, "Follow MAC" mode, and bookmarked
  views persisted server-side.
- **Scheduled scans** - per-switch or scan-all-switches intervals via
  APScheduler; manual `POST /scan` always available.
- **DHCP integration** - lease correlation via Kea, ISC dhcpd, MikroTik
  RouterOS, Windows DHCP (SSH and WinRM), pfSense, and OPNsense.
- **Statistical anomaly detection** - daily batch scorer for
  device churn, IP churn, VLAN outliers, and unknown-device flags. Pure
  stdlib, no ML dependencies. Output visible in the AnomalyResults page.

### Alerting + audit
- **Alert rules** - flexible rule engine fires on new device, device missing,
  vendor, VLAN, or custom field conditions.
- **Multi-channel alerting** - email (SMTP), Slack, Teams, generic webhook
  (HMAC-signed), Telegram, Discord, Mattermost, PagerDuty, and OpsGenie.
  Per-rule throttling, per-channel quiet hours,
  per-attempt `AlertDelivery` audit row.
- **Audit log + configurable retention** - every privileged and mutating
  action writes a persistent `AuditLog` row. Retention defaults to 90 days;
  change it in Settings > Logs or override it with
  `NETMAPPER_AUDIT_RETENTION_DAYS`. Daily prune job runs at
  03:30 local time; admins can prune on demand from the audit log UI.

### AI assistant
- **AI assistant (read-only)** - chat-completion loop via any
  OpenAI-compatible provider (OpenAI, Anthropic, Google, Groq, OpenRouter,
  Azure/Copilot, Ollama, local). Tool-use gated to `list_devices`,
  `list_switches`, `list_neighbors`, `list_alerts`, `stats_summary`. AI keys
  encrypted at rest. Conversations export as Markdown or JSON.
- **Cmd+K command palette** - navigate to any page, run a scan, toggle
  theme, log out. Typing `?` or `ai:` routes the query straight into the
  AI Chat as a natural-language search.

### Security + access control
- **Role-based access control** - 25-permission catalog across 13
  categories with three built-in roles (admin, operator, viewer). Routes that
  change shared data need a granular permission (`require_permission(key)`)
  or the admin role; the admin role holds every permission. Self-service
  routes under `/me/` need only a signed-in user. The network tools need
  `tools:run` (admin and operator), and the web app hides them from users
  without it.
- **Two-factor auth** - TOTP 2FA with backup codes.
- **HttpOnly + CSRF cookie auth** - JWT in an HttpOnly, `SameSite=Strict`
  cookie, plus a CSRF double-submit token on cookie-authenticated
  mutations. [SECURITY.md](SECURITY.md) lists the exceptions.
- **Encryption at rest** - switch credentials, notification-channel configs,
  and AI keys all sealed with a Fernet
  `EncryptedString` / `EncryptedJSON` TypeDecorator backed by
  `NETMAPPER_ENCRYPTION_KEY`.

### Policy acknowledgement
- **Legal docs** - administrators can publish their own documents (acceptable
  use policy, terms, privacy notice). Per-version acceptance is tracked per
  user; bumping a version re-prompts every user on next login. The gate is
  inert until a document is published, and acceptances never leave your
  deployment.

### Operational surfaces
- **PWA installable shell** - app manifest + hand-rolled service worker
  (cache-first static assets, network-first backend routes) + offline
  fallback page. "Install app" button surfaces when the browser fires
  `beforeinstallprompt`.
- **Server-side user view preferences** - topology bookmarks, device
  tags, and dashboard widget order persist server-side via
  `/me/preferences/{kind}`. Migrate seamlessly from per-browser
  localStorage on first server-side hit.
- **Dashboard widget reordering** - drag/drop widget order with a Reset
  Layout button; persists per user.
- **Drag-and-drop print stylesheet** - print preview hides chrome,
  forces a clean DataGrid, and pages cleanly for management reviews.
- **Prometheus metrics** - `/metrics` endpoint for scraping.
- **Helm chart (beta)** - `helm/netmapper/` chart for Kubernetes deployments.
  Single replica; not yet exercised in CI.
- **Bare-metal install** - `scripts/install-baremetal.sh` + systemd unit.

### Supported gear
- **11 vendor scanners** - HP Comware, HP ProCurve, Cisco IOS/IOS-XE, Cisco
  NX-OS, Aruba AOS-CX, Aruba AOS-Switch, Juniper Junos, Dell OS10, Extreme
  EXOS, Nokia SR Linux, SONiC.

---

## Editions

NETMapper Pro is a separate commercial edition from NX1X LAB. See
<https://netmapper.nx1xlab.dev> for what it adds. Core is complete on its
own and stays AGPL.

---

## Supported vendors and scanners

All scanners live under `backend/netmapper/scanners/` and register automatically with
`ScannerFactory`.

| Vendor | Scanner module | Expected to work with | Notes |
|---|---|---|---|
| HPE Comware | `hp_comware` | A5120, 5900, 5130 | H3C silicon |
| HPE ProCurve | `hp_procurve` | 2510, 2610, 2910, 3400, 5300 | Legacy ProCurve/Aruba |
| Cisco IOS / IOS-XE | `cisco_ios` | Catalyst 2960, 3750, 3850, 9300 | |
| Cisco NX-OS | `cisco_nxos` | Nexus 3k/5k/7k/9k | Data center |
| Aruba AOS-CX | `aruba_aoscx` | CX 6xxx/8xxx/10xxx | Newer Aruba |
| Aruba AOS-Switch | `aruba_aos` | 2530, 2920, 2930, 3810, 5400 | Legacy HP/Aruba |
| Juniper Junos | `juniper_junos` | EX series, QFX series | |
| Dell OS10 | `dell_os10` | S3000, S4100, S5200, Z9100 | |
| Extreme EXOS | `extreme_exos` | X440, X450, X460, X670, X870 | |
| Nokia SR Linux | `nokia_srl` | SR Linux via containerlab | Verified in lab |
| SONiC | `sonic` | SONiC VS via containerlab | Verified in lab |

FRR/Linux acts as an LLDP peer in the containerlab topology but does not have
a dedicated scanner module yet.

---

## How it compares

See [docs/why-netmapper.md](docs/why-netmapper.md) for the full comparison.

| Feature | NETMapper | LibreNMS | Observium | NetBox | PRTG |
|---|---|---|---|---|---|
| License | AGPL-3.0 (Core) | GPL-3.0 | Proprietary | Apache-2.0 | Proprietary |
| Hosted SaaS | No | No | No | No | Yes |
| Self-hosted | Yes | Yes | Yes | Yes | Yes |
| SSH-driven discovery | Yes | Partial | Partial | No | No |
| LLDP/CDP topology | Yes | Yes | Yes | No | Partial |
| DHCP integration | Yes | No | No | No | No |
| AI assistant | Yes | No | No | No | No |
| Audit log | Yes | Partial | No | Yes | No |
| Multi-tenant | No | Yes | Yes | Yes | Yes |
| Active maintenance | Yes | Yes | Slow | Yes | Yes |

---

## Security posture

- **HttpOnly + CSRF cookie auth** - the access token rides in an HttpOnly
  cookie, never in localStorage. Both auth cookies are `SameSite=Strict`,
  the main CSRF defense. As a second layer, mutating routes compare the
  `X-CSRF-Token` header with the readable `csrf_token` cookie. The check is
  skipped for `Authorization: Bearer` requests, for requests without a
  `csrf_token` cookie, and for the login, setup, logout and password
  routes; [SECURITY.md](SECURITY.md) has the full list.
- **bcrypt passwords + HIBP k-anonymity check** - passwords are hashed with
  bcrypt; on set/change the hash prefix is checked against the Have I Been
  Pwned API (k-anonymity, no full hash leaves the server).
- **Switch credentials encrypted at rest** - `Switch.password` is encrypted
  with Fernet via the `EncryptedString` TypeDecorator (`backend/netmapper/crypto.py`).
  Losing `NETMAPPER_ENCRYPTION_KEY` permanently destroys access to stored
  credentials - back it up out of band.
- **Per-endpoint auth + audit log** - every mutating route needs a signed-in
  user, except the login, setup, logout and password-reset routes. Routes
  that change shared data need a granular RBAC permission or the admin role;
  self-service routes under `/me/` change only the caller's own data. Every
  privileged action writes a persistent `AuditLog` row queryable via
  `GET /admin/audit-log`.
- **First admin needs a setup code** - on first start the backend prints a
  one-time `NETMAPPER SETUP CODE:` line to its log. The first admin can be
  created only with that code, or with `python -m netmapper.create_admin`
  inside the backend container.
- **Login rate-limited** - the login routes are limited per client IP via
  slowapi (default `5/minute`), and repeated failures for one username lock
  that username for a growing delay (per-account back-off). The client IP is
  the TCP peer, or `X-Forwarded-For` only from a proxy listed in
  `NETMAPPER_FORWARDED_ALLOW_IPS`; the bundled nginx overwrites that header.

- **TLS** - `docker-compose.https.yml` terminates TLS in nginx with
  automatic Let's Encrypt certificates, or bring your own certificate. See
  [docs/operations/https.md](docs/operations/https.md).

- **Anonymous usage statistics: built in, nothing sent in this release** -
  NETMapper Core has an anonymous daily ping (random install id, version,
  Python version, OS family, bucketed counts, scanner and AI provider kinds).
  It is sent only when a destination is configured: a PostHog key and host
  (`NETMAPPER_TELEMETRY_POSTHOG_KEY` and `NETMAPPER_TELEMETRY_POSTHOG_HOST`),
  or `NETMAPPER_TELEMETRY_URL`. This release ships with none of them, so no
  request is made and nothing leaves your installation. The ping
  never carries anything about your network: no IPs, MACs, hostnames, switch
  names, credentials or scan output. Turn it off in Settings > Telemetry as
  admin, or set `NETMAPPER_TELEMETRY_ENABLED=false` in `.env`. Crash
  reporting (Sentry) is not active in 0.1.0: `NETMAPPER_SENTRY_DSN` has no
  effect. Full field list in [PRIVACY.md](PRIVACY.md).

Other API routes share a default limit per user or per client IP
(`NETMAPPER_API_RATELIMIT`, default `120/minute`). Rate-limit counters live
in memory per process, with no Redis-backed storage yet. Core API tokens act
with their creator's permissions. A `read` token may call only GET, HEAD and
OPTIONS; a `write` token may call every method. Deploy on a trusted,
isolated management network.

See [SECURITY.md](SECURITY.md) for the vulnerability disclosure policy and
the known limitations of this release.

---

## Architecture

FastAPI + SQLAlchemy 2.0 + PostgreSQL 16/SQLite + Alembic; React 19 + Vite +
MUI 9; on-demand and scheduled scans via APScheduler; vendor-scanner plugin
factory (`ScannerFactory`). Full diagram and component walkthrough:
[docs/architecture.md](docs/architecture.md).

---

## API reference

The interactive API docs are available in development mode only. With
`NETMAPPER_ENV=development` (the dev compose file and the bare backend
default), the backend serves Swagger UI at `/docs`, ReDoc at `/redoc` and
the schema at `/openapi.json` on port 8000; the doc pages load their
scripts from cdn.jsdelivr.net. The release images set
`NETMAPPER_ENV=production`, and there these three paths return 404. API
token guide: [docs/api/getting-started.md](docs/api/getting-started.md).

The Auth column names the RBAC permission a route needs. "user" means any
signed-in user, and "admin" means the admin role. The built-in admin role
holds every permission.

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/health` | none | Liveness check |
| GET | `/ready` | none | Readiness check (DB ping) |
| POST | `/auth/login` | none | OAuth2 password form login |
| POST | `/auth/login/json` | none | JSON-body login |
| GET | `/auth/me` | user | Current authenticated user |
| GET | `/switches` | `switches:read` | List switches |
| POST | `/switches` | `switches:write` | Add a switch |
| PUT | `/switches/{id}` | `switches:write` | Update a switch |
| DELETE | `/switches/{id}` | `switches:write` | Delete a switch |
| POST | `/scan` | `scan:trigger` | Scan all active switches (async, 202) |
| GET | `/scans/{id}` | user | Poll scan job status |
| GET | `/devices` | `devices:read` | List discovered devices |
| GET | `/devices/{id}` | `devices:read` | Device detail |
| DELETE | `/devices/{id}` | `devices:write` | Delete a device |
| GET | `/devices.csv` | `devices:read` | Export devices as CSV |
| GET | `/history` | `devices:read` | Device change-event history |
| GET | `/neighbors` | `switches:read` | LLDP/CDP neighbors |
| GET | `/switches/{id}/neighbors` | `switches:read` | Neighbors for one switch |
| GET | `/admin/audit-log` | admin | Persistent audit trail |
| GET | `/notification-channels` | `notifications:read` | List notification channels |
| POST | `/notification-channels` | `notifications:manage` | Create a channel |
| PUT | `/notification-channels/{id}` | `notifications:manage` | Update a channel |
| DELETE | `/notification-channels/{id}` | `notifications:manage` | Delete a channel |
| POST | `/notification-channels/{id}/test` | `notifications:manage` | Send a test notification (10 per minute per client IP) |
| GET | `/alert-rules` | `alert_rules:read` | List alert rules |
| POST | `/alert-rules` | `alert_rules:write` | Create a rule |
| PUT | `/alert-rules/{id}` | `alert_rules:write` | Update a rule |
| DELETE | `/alert-rules/{id}` | `alert_rules:write` | Delete a rule |
| GET | `/alerts` | `alerts:read` | List alerts |
| POST | `/alerts/{id}/acknowledge` | `alerts:acknowledge` | Acknowledge an alert |
| DELETE | `/alerts/{id}` | `alerts:write` | Delete an alert |
| GET | `/scan-schedules` | `schedules:read` | List scan schedules |
| POST | `/scan-schedules` | `schedules:manage` | Create a scan schedule |
| PATCH | `/scan-schedules/{id}` | `schedules:manage` | Partial-update a schedule |
| GET | `/scan-history` | `devices:read` | Scan run history |
| POST | `/ai/query` | `ai:query` | AI chat-completion query |
| GET | `/ai/tools` | user | List AI tool whitelist |
| `*` | `/tools/*` | `tools:run` | Network tools: DNS, ping, traceroute, port scan, MTU |
| GET | `/metrics` | see [Prometheus guide](docs/integrations/prometheus-grafana.md) | Prometheus metrics |
| `*` | `/admin/api-tokens` | admin | Create, list, rotate and revoke API tokens |
| `*` | `/me/2fa/*` | user | Set up, verify and disable TOTP 2FA |

---

## Configuration

All settings come from environment variables. See [`.env.example`](.env.example)
for the full list. Key variables:

- `DATABASE_URL` - SQLAlchemy URL the app runs with, for example
  `postgresql+psycopg://netmapper_app:pass@host:5432/netmapper`. Compose sets
  it to the runtime role `netmapper_app`, which can only read and write rows.
  When it is unset, the backend uses the file `sqlite:///./netmapper.db`,
  which is for local evaluation and development only. An in-memory SQLite URL
  is refused unless `NETMAPPER_ALLOW_SQLITE=true` (the test suite sets it).
- `DATABASE_MIGRATION_URL` - URL of the owner role `netmapper_owner`, used
  only by the container entrypoint to run the schema migrations. The web
  server never sees it. When it is unset, migrations use `DATABASE_URL`.
- `NETMAPPER_JWT_SECRET` - required in production; HS256 signing key.
- `NETMAPPER_ENCRYPTION_KEY` - required in production; Fernet key for
  switch-credential encryption at rest.
- `NETMAPPER_ENV` - set to `production` to enable the startup secret gate
  and to turn off the API docs (`/docs`, `/redoc`, `/openapi.json`).
  The release `docker-compose.yml` sets it to `production`. The application
  default, when the variable is unset, is `development`.
- `NETMAPPER_BASE_URL` - public URL of the app, for example
  `https://netmapper.example.com`. Password-reset emails are sent only when
  it is set, and the link is built from it.
- `NETMAPPER_SERVER_NAMES` - plain HTTP only: space-separated DNS names
  users type to reach the app. The bundled nginx closes the connection for
  any other `Host` header, except `localhost` and IP addresses. With the
  HTTPS overlay, `DOMAIN_NAME` is accepted without it.
- `NETMAPPER_FORWARDED_ALLOW_IPS` - proxy addresses whose
  `X-Forwarded-For` header the backend trusts. The release compose file sets
  it to the frontend container's fixed address.
- Most operational knobs below are also editable in **Settings > Advanced**
  as an admin, so you do not have to edit `.env` to change them. A value set
  in `.env` wins and is shown read-only in the UI; remove it and restart to
  manage it there. `GET /admin/settings` lists every one with its current
  value and where that value came from.
- `NETMAPPER_SCHEDULER_ENABLED` - whether persisted scan schedules are
  registered at startup. The release compose file sets it to `true`. It does
  not gate maintenance jobs: pruning, anomaly scoring, the telemetry ping and
  the vendor database refresh run either way.
- `NETMAPPER_LOGIN_RATELIMIT` - defaults to `5/minute`.
- `NETMAPPER_JWT_EXPIRE_MINUTES` - session lifetime in minutes; defaults to
  `60`, range 5 to 1440. Also in **Settings > Advanced**. A change applies to
  new sign-ins only. A value outside the range is clamped to it.
- `NETMAPPER_METRICS_TOKEN` - bearer token for `GET /metrics`; empty means
  no token. You can also set it in **Settings > Advanced**, where it is
  write-only (the UI shows only "set" or "not set") and stored encrypted with
  `NETMAPPER_ENCRYPTION_KEY`. The `.env` value wins over the stored one.
- `NETMAPPER_AUDIT_RETENTION_DAYS` - audit log retention in days; defaults to
  `90`. Edit it in **Settings > Logs**. **Settings > Advanced** shows the
  current value and links there.
- `NETMAPPER_TELEMETRY_ENABLED` - anonymous usage statistics; defaults to
  `true`. Set to `false` to opt out (overrides the Settings > Telemetry switch).
- `NETMAPPER_TELEMETRY_POSTHOG_KEY` - PostHog project write key the daily ping
  is sent with. Empty by default, and an empty key means no ping is sent.
- `NETMAPPER_TELEMETRY_POSTHOG_HOST` - PostHog host, required together with
  the key. No default: an empty host means no ping is sent. Use
  `https://us.i.posthog.com` for the US region or `https://eu.i.posthog.com`
  for the EU region.
- `NETMAPPER_TELEMETRY_URL` - escape hatch for a self-hosted collector. When
  set it wins over PostHog and the raw JSON payload is POSTed there instead.
- `NETMAPPER_OUI_CACHE_DIR` - where the IEEE OUI vendor database is cached.
  Defaults to the `data` directory inside the installed package. Point it at a
  writable volume when that directory is read-only. NETMapper downloads the
  database on a background thread 30 seconds after startup and then weekly;
  with no outbound access, vendor shows "Unknown" and you can drop
  `oui.txt` from <https://standards-oui.ieee.org/oui/oui.txt> into that
  directory by hand instead.
- `VITE_API_URL` - build-time base URL the React SPA uses to call the API.
  Empty by default, which means the same origin (the bundled nginx proxies
  the API paths to the backend).

---

## Local development

```bash
# Backend (Python 3.13)
cd backend
python -m venv .venv
. .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt -r requirements-dev.txt
uvicorn netmapper.main:app --reload   # http://localhost:8000

# Frontend (separate terminal)
cd frontend
npm ci --ignore-scripts
npm run dev                 # http://localhost:3000
```

The Vite dev server proxies only part of the API paths to port 8000
(`frontend/vite.config.ts`). For the full app, use the contributor stack:
`docker compose -f docker-compose.dev.yml up -d --build` serves it on
`http://localhost:5173`.

Quality gates:

```bash
cd backend && pytest                # enforces >= 70% coverage
cd backend && ruff check . && black --check .
cd frontend && npm run lint && npm run build
```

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
- **Sponsor:** if NETMapper is useful to you, you can
  [sponsor the project](https://github.com/sponsors/NX1X).

---

## Acknowledgements

Thanks to the friends who shared ideas and feedback in conversations
during NETMapper's early days: Pini Albilia and
[Alex Yegudayev](https://www.linkedin.com/in/alex-yegudayev/).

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
