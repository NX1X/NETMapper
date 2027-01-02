# NETMapper Architecture

This is the public architecture overview of NETMapper Core.

## At a glance

NETMapper is a self-hosted network-discovery and inventory tool. A
single-process FastAPI backend talks to switches over SSH, persists
device + neighbour state in PostgreSQL, and serves a React SPA that polls
the API every few seconds.

```
                 +-----------------+
                 |    Web SPA      |   React 19 + Vite + MUI 9
                 |  (nginx, :8080) |   x-data-grid, react-flow
                 +--------+--------+
                          | HTTP(S), cookies; nginx proxies the API
                          v
                 +-----------------+
                 |  FastAPI API    |   uvicorn + SQLAlchemy 2.0
                 |  (single proc)  |   Pydantic v2
                 +--+---+---+---+--+
                    |   |   |   |
        SSH         |   |   |   |   PostgreSQL 18
   +----------------+   |   |   +-------> [pg18_data volume]
   |                    |   |
   v                    |   |   DHCP sources, firewalls, webhooks
+----------+            |   +---> external HTTP / SSH
| Switches |            |
+----------+  APScheduler (in-process; scheduled scans, maintenance jobs)
                        |
                        +--> Docker Hub tags API (notify-only update check)
```

## Process model

One uvicorn worker process serves both the API and the in-process
APScheduler. Core runs as a single replica: the throttle and quiet-hours
state is in memory and per process, and the scheduler is not shared.
`NETMAPPER_SCHEDULER_ENABLED` (on by default) controls whether persisted
scan schedules are registered at startup. Core does not support active-active replicas.

Background work:

- **Async scan worker**: `POST /scan` returns HTTP 202 at once and
  dispatches via `fastapi.BackgroundTasks`. The worker opens its own
  `SessionLocal()`, because the request session is closed by the time it
  runs.
- **APScheduler jobs**: scheduled scans (per switch or for all
  switches), the Kea DHCP lease refresh (every 300 seconds by default,
  `DHCP_KEA_REFRESH_INTERVAL_SECONDS`, only when Kea is configured and the
  scheduler is enabled), the daily audit-log and tool-run prune, daily
  anomaly scoring, the daily telemetry ping, the weekly OUI database
  refresh, and the daily update check.
- **Notification delivery**: `dispatch_alert()` is the single entry
  point. It walks throttle check -> quiet-hours check -> per-channel
  send, and writes an `AlertDelivery` row per attempt.

## Data layer

- **Models** in `backend/netmapper/database.py` (one file). Highlights:
  - `User`, `Switch`, `Device`, `Neighbor`, `ScanHistory`,
    `NotificationChannel`, `AlertRule`, `Alert`, `AlertDelivery`,
    `AuditLog`, `LogSetting`, `UserAIConfig`, `DhcpLease`.
  - `EncryptedString` and `EncryptedJSON` TypeDecorators apply Fernet
    encryption transparently. The key comes from
    `NETMAPPER_ENCRYPTION_KEY`. If you lose the key, all stored secrets
    are unrecoverable.
- **Migrations** via Alembic in `backend/netmapper/alembic/versions/`.
  Create one with `alembic revision --autogenerate -m "descriptive name"`.
- **PostgreSQL in production.** The engine comes from `DATABASE_URL`.
  When it is unset, the backend falls back to a local SQLite file for
  evaluation and development. The test suite runs on SQLite by default and
  on PostgreSQL with `NETMAPPER_TEST_DB=postgres`.

## Auth + security boundary

- **Cookie-based auth**: HttpOnly `access_token` cookie + readable
  `csrf_token` cookie. Mutating endpoints depend on an authenticated user
  and `require_csrf` (double-submit pattern). The backend also accepts an
  `Authorization: Bearer` header, which API tokens use.
- **RBAC**: granular `require_permission(key)` checks with three built-in
  roles (admin, operator, viewer).
- **TOTP 2FA** with backup codes, per user.
- **bcrypt** password hashing.
- **HIBP k-anonymity** breach check on password set: only the first 5 hex
  characters of the SHA-1 leave the process.
- **Force-rotation** flow: an admin sets `must_change_password=True`
  and revokes existing tokens; the user lands on a full-screen
  `ChangePassword` page on next auth.
- **slowapi** `Limiter` on the auth login endpoints.
- **CORS**: allowed origins come from `NETMAPPER_CORS_ORIGINS`. In
  production an unset value allows no cross-origin requests. In
  development the default is `http://localhost:5173`.
- **Audit log**: every privileged endpoint calls `write_audit()` in the
  same transaction as the action it records. If the wrapping endpoint
  rolls back, the audit row goes with it (no orphan rows).

## Scanner factory

`backend/netmapper/scanners/scanner_factory.py` maps a `device_type`
string to a concrete scanner subclass. Vendors today: HPE Comware, HPE
ProCurve, Cisco IOS / IOS-XE, Cisco NX-OS, Aruba AOS-CX, Aruba
AOS-Switch, Juniper Junos, Dell OS10, Extreme EXOS, Nokia SR Linux and
SONiC. There is also an SNMP scanner (SNMPv1, v2c and v3; MAC tables
with VLANs from Q-BRIDGE-MIB, see [SNMP](admin/snmp.md)), and mock
scanners for offline tests and demo mode.

Each SSH scanner subclasses `BaseScanner`, which:

1. Opens a Netmiko SSH connection. SSH key auth is supported when
   `Switch.auth_method == "ssh_key"` (writes the PEM to a
   NamedTemporaryFile for Netmiko, then cleans up).
2. Runs the vendor-specific commands (`show mac address-table`,
   `show ip arp`, `show lldp neighbors`, `show interfaces`, ...).
3. Parses with a vendor-specific helper.
4. Caches results on `self._last_*` for the worker to persist.

Firewall ARP sources live in `backend/netmapper/firewall_scanners/`, and
DHCP sources in `backend/netmapper/dhcp_providers/`.

OS / device-vendor classification runs at the end of each scan: OUI
lookup + hostname regex + TTL fingerprint feed `classify_device()`, which
sets `Device.os_family`, `Device.os_label`, `Device.vendor_label` and
`Device.classified_at`.

## Frontend

- React 19 + Vite + MUI 9 + react-flow + x-data-grid.
- **Hash-routing** via `frontend/src/hooks/useHashRoute.ts`. Page state
  survives Ctrl+R. No `react-router-dom` dep.
- **`services/api.ts`** is the only API client. `request<T>()` attaches
  the CSRF header on mutations, forwards an optional `AbortSignal`,
  surfaces non-2xx as `ApiError`, fires `notifyAuthChanged` on 401 and
  `notifyPermissionError` on 403.
- **`hooks/usePolling.ts`** is the standard polling primitive. It uses a
  per-tick `AbortController`; cleanup aborts the in-flight request and
  clears the interval.
- **`hooks/useStartScan.ts`** is the singleton scan-trigger hook,
  lifted to `App.tsx`. The AppBar shows the progress chip.
- The build uses Rollup's default chunking.
- A Content-Security-Policy is set both as a meta tag in `index.html` and
  as a header in `frontend/nginx.conf`. `script-src 'self'` is strict;
  `style-src 'unsafe-inline'` stays for emotion / MUI.
- The Sienna accessibility widget is a vendored static file
  (`public/vendor/sienna/`), loaded by a deferred script tag in
  `index.html`. It is not part of the bundle. See [sienna.md](sienna.md).

## Deployment

- **Docker stack for users** (`docker-compose.yml`): the published
  backend and frontend images pinned by digest, plus PostgreSQL 18. The
  frontend's nginx listens on 8080 in the container, is published on
  `NETMAPPER_HTTP_PORT` (default 80) and proxies the API.
  `docker-compose.https.yml` adds a TLS-terminating nginx with Let's
  Encrypt for internet-facing hosts.
- **Development stack** (`docker-compose.dev.yml`): builds both images
  from source; the backend uses the multi-stage Dockerfile's
  `development` target (adds pytest, ruff, mypy) and bind-mounts the
  source tree for hot reload.
- **Migrations** apply on container start via
  `backend/docker-entrypoint.sh` (runs `alembic upgrade heads` before
  `exec uvicorn`).
- **Health** endpoints: `/health` (liveness, no DB touch) and `/ready`
  (DB-touching readiness). The compose healthcheck hits `/ready`.

## Where things live

| What | Where |
|---|---|
| HTTP endpoints | `backend/netmapper/main.py`, `backend/netmapper/auth.py` |
| ORM models | `backend/netmapper/database.py` |
| Migrations | `backend/netmapper/alembic/versions/` |
| Auth helpers | `backend/netmapper/auth.py`, `backend/netmapper/security.py` |
| RBAC | `backend/netmapper/permissions.py` |
| Audit | `backend/netmapper/audit.py` |
| Notification delivery | `backend/netmapper/notifications.py` |
| Scheduler | `backend/netmapper/scheduler.py` |
| Scanners | `backend/netmapper/scanner.py`, `backend/netmapper/scanners/*.py` |
| OS / vendor classification | `backend/netmapper/classification.py` |
| Network tools | `backend/netmapper/network_tools.py` |
| DHCP integration | `backend/netmapper/dhcp_kea.py`, `backend/netmapper/dhcp_providers/` |
| Auto-update check | `backend/netmapper/update_check.py` |
| Extension hooks | `backend/netmapper/extensions.py` (interface "2", for 0.5.0: [interface](extensions/interface.md), [administrator guide](extensions/admin.md)) |
| Design decisions | `docs/decisions/` |
| Pages | `frontend/src/pages/*.tsx` |
| API client | `frontend/src/services/api.ts` |
| Hooks | `frontend/src/hooks/*.ts` |
| Layout + AppBar | `frontend/src/components/Layout.tsx` |
| Public docs | `docs/` (this file lives here) |
| Security policies | `SECURITY.md`, `docs/security/` |
| Plans | `ROADMAP.md` |
| Change history | `CHANGELOG.md` |
