# Features

The full feature list of NETMapper Core. The README has a short summary.

## Discovery + inventory
- **Network inventory** - MAC table, ARP table, hostname, vendor OUI, VLAN,
  port, and first/last-seen timestamps for every device on every switch.
- **LLDP/CDP topology** - neighbor edges from SSH output; interactive
  react-flow canvas with zoom, pan, export, "Follow MAC" mode, and bookmarked
  views persisted server-side.
- **Firmware and OS versions** - switch model and firmware from the vendor's
  version command over SSH, or parsed from SNMP sysDescr (raw text kept);
  the software version LLDP neighbors advertise; end-device OS version from
  LLDP-MED inventory only (passive, no probes).
- **Scheduled scans** - per-switch or scan-all-switches intervals via
  APScheduler; manual `POST /scan` always available.
- **DHCP integration** - lease correlation via Kea, ISC dhcpd, MikroTik
  RouterOS, Windows DHCP (SSH and WinRM), pfSense, and OPNsense.
- **Statistical anomaly detection** - daily batch scorer for
  device churn, IP churn, VLAN outliers, and unknown-device flags. Pure
  stdlib, no ML dependencies. Output visible in the AnomalyResults page.

## Alerting + audit
- **Alert rules** - flexible rule engine fires on new device, device missing,
  vendor, VLAN, or custom field conditions.
- **Multi-channel alerting** - email (SMTP), Slack, Teams, generic webhook
  (HMAC-signed), Telegram, Discord, Mattermost, PagerDuty, and OpsGenie.
  Per-rule throttling, per-channel quiet hours,
  per-attempt `AlertDelivery` audit row.
- **Why an alert fired** - every alert stores a plain-language reason: rule,
  condition, threshold, observed value, time window, target and start
  time, plus the model's expected range for anomalies. Shown on the Alerts
  page and as one "Why" line in notifications. See [Alerts](alerts.md).
- **New since your last visit** - the Dashboard counts new devices, new
  and resolved alerts, changed switches and finished scans since your
  previous visit. New rows carry a "New" mark. See [Alerts](alerts.md).
- **Audit log + configurable retention** - every privileged and mutating
  action writes a persistent `AuditLog` row. Retention defaults to 90 days;
  change it in Settings > Logs or override it with
  `NETMAPPER_AUDIT_RETENTION_DAYS`. Daily prune job runs at
  03:30 local time; admins can prune on demand from the audit log UI.

## AI assistant
- **AI assistant (read-only)** - chat-completion loop via any
  OpenAI-compatible provider (OpenAI, Anthropic, Google, Groq, OpenRouter,
  Azure/Copilot, Ollama, local). Tool-use gated to `list_devices`,
  `list_switches`, `list_neighbors`, `list_alerts`, `stats_summary`. AI keys
  encrypted at rest. Conversations export as Markdown or JSON.
- **Cmd+K command palette** - navigate to any page, run a scan, toggle
  theme, log out. Typing `?` or `ai:` routes the query straight into the
  AI Chat as a natural-language search.

## Security + access control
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
  mutations. [SECURITY.md](../SECURITY.md) lists the exceptions.
- **Encryption at rest** - switch credentials, notification-channel configs,
  and AI keys all sealed with a Fernet
  `EncryptedString` / `EncryptedJSON` TypeDecorator backed by
  `NETMAPPER_ENCRYPTION_KEY`.

## Policy acknowledgement
- **Legal docs** - administrators can publish their own documents (acceptable
  use policy, terms, privacy notice). Per-version acceptance is tracked per
  user; bumping a version re-prompts every user on next login. The gate is
  inert until a document is published, and acceptances never leave your
  deployment.

## Operational surfaces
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
- **Print views and an inventory report** - see [Print and PDF](user-guide.md#print-and-pdf) in the user guide.
- **Phone layout for the Dashboard and Alerts** - at 360 to 430 px wide,
  the KPI tiles sit in two columns and each chart becomes a short list
  with counts. Alerts show as cards with the severity word and icon,
  title, object, time and the "why" line. Actions are buttons with
  44 px targets. Desktop is unchanged.
- **Prometheus metrics** - `/metrics` endpoint for scraping.
- **Helm chart (beta)** - `helm/netmapper/` chart for Kubernetes deployments.
  Single replica; not yet exercised in CI.
- **Terraform modules (beta)** - starter modules under `terraform/`: AWS,
  Azure, GCP, OCI, DigitalOcean, Linode, Proxmox VE and vSphere. Beta, from
  0.2.0: Hetzner Cloud (`terraform/hetzner`) and Nutanix AHV
  (`terraform/nutanix`). See [install/terraform.md](install/terraform.md).
- **Bare-metal install** - `scripts/install-baremetal.sh` + systemd unit.

## Supported gear
- **11 vendor scanners** - HP Comware, HP ProCurve, Cisco IOS/IOS-XE, Cisco
  NX-OS, Aruba AOS-CX, Aruba AOS-Switch, Juniper Junos, Dell OS10, Extreme
  EXOS, Nokia SR Linux, SONiC. The README has the table with the models
  each scanner is expected to work with.

## Architecture

FastAPI + SQLAlchemy 2.0 + PostgreSQL 18/SQLite + Alembic; React 19 + Vite +
MUI 9; on-demand and scheduled scans via APScheduler; vendor-scanner plugin
factory (`ScannerFactory`). Full diagram and component walkthrough:
[architecture.md](architecture.md).
