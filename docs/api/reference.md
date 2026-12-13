# API reference

The main REST routes of NETMapper Core. For API tokens and example
requests, see [getting-started.md](getting-started.md).

## Interactive API docs

The interactive API docs are available in development mode only. With
`NETMAPPER_ENV=development` (the dev compose file and the bare backend
default), the backend serves Swagger UI at `/docs`, ReDoc at `/redoc` and
the schema at `/openapi.json` on port 8000; the doc pages load their
scripts from cdn.jsdelivr.net. The release images set
`NETMAPPER_ENV=production`, and there these three paths return 404.

## Routes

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
| GET | `/metrics` | see [Prometheus guide](../integrations/prometheus-grafana.md) | Prometheus metrics |
| `*` | `/admin/api-tokens` | admin | Create, list, rotate and revoke API tokens |
| `*` | `/me/2fa/*` | user | Set up, verify and disable TOTP 2FA |

## Tokens and rate limits

Core API tokens act with their creator's permissions. A `read` token may
call only GET, HEAD and OPTIONS; a `write` token may call every method.
API routes share a default limit per user or per client IP
(`NETMAPPER_API_RATELIMIT`, default `120/minute`). Rate-limit counters live
in memory per process, with no Redis-backed storage yet.
