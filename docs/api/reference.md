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

## OpenAPI snapshot

[`openapi.json`](openapi.json) in this folder is the OpenAPI schema of
NETMapper Core, checked in. Clients outside this repository can test against
it without a running server. Example: a future CLI in its own repository
runs contract tests against it.

- It holds Core routes only. The exporter disables edition plugins.
- It is the schema that `/openapi.json` serves in development.
- It is deterministic: sorted keys, two-space indent, ASCII only.
- `info.version` holds the `api_version` (see below), not the release
  version. A release alone does not change the file.

To update the snapshot after an API change:

1. Activate the backend virtual environment.
2. Run `scripts/export-openapi.sh` from the repository root.
3. Commit the changed `docs/api/openapi.json`.

`scripts/export-openapi.sh --check` exits 1 when the file is out of date.
The backend test `tests/test_openapi_snapshot.py` runs the same export and
fails with "Run scripts/export-openapi.sh to update it" when the file
differs.

## API version

`GET /capabilities` returns an integer `api_version`, for example:

```json
{
  "edition": "core",
  "version": "0.1.2",
  "api_version": 1,
  "plugin_versions": {},
  "features": []
}
```

`version` is the release version. `api_version` is the version of the HTTP
API contract. It starts at 1 and goes up by one on every breaking API
change: a removed or renamed route, field or parameter, a changed type or
meaning, or a new required input. Additive changes (a new route, a new
optional field) keep the same `api_version`. A client compares it with the
`api_version` it was built for. The value is defined once, as
`API_VERSION` in `backend/netmapper/main.py`.

## Routes

The Auth column names the RBAC permission a route needs. "user" means any
signed-in user, and "admin" means the admin role. The built-in admin role
holds every permission.

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/health` | none | Liveness check |
| GET | `/ready` | none | Readiness check (DB ping) |
| GET | `/capabilities` | none | Edition, release version, `api_version`, plugin versions and feature flags |
| POST | `/auth/login` | none | OAuth2 password form login |
| POST | `/auth/login/json` | none | JSON-body login |
| GET | `/auth/me` | user | Current authenticated user and how the request authenticated (see below) |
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
| `*` | `/tools/*` | `tools:run` | Network tools: DNS, ping, traceroute, port scan, MTU. An API token needs the `write` scope for the five probes, also on GET |
| GET | `/metrics` | see [Prometheus guide](../integrations/prometheus-grafana.md) | Prometheus metrics |
| `*` | `/admin/api-tokens` | admin | Create, list, rotate and revoke API tokens (your own and those of service users) |
| POST | `/admin/service-users` | admin | Create a service user: no password, cannot sign in, owns API tokens |
| POST | `/admin/users/{id}/api-tokens` | admin | Create an API token that acts as a service user |
| `*` | `/me/2fa/*` | user | Set up, verify and disable TOTP 2FA |

## Switch responses

`GET /switches`, `POST /switches` and `PUT /switches/{id}` return the same
switch object. It includes the login `username` and the `port`, so every
user with `switches:read` sees the login name of each switch. For an SNMPv3
switch, `username` is the SNMPv3 user. `port` is `null` on older rows that
have no stored port.

A switch object never contains a secret: no password, no SNMP community,
no SSH private key and no key passphrase. `has_ssh_key` (true or false)
shows if a key is stored. On `PUT /switches/{id}`, leave a secret out (or
send an empty string) to keep the stored value.

## Tokens and rate limits

Core API tokens act with the permissions of their owner: the admin who
created the token, or the service user it was created for. A `read` token
may call only GET, HEAD and OPTIONS, and not the `/tools/*` probes; a
`write` token may call every method.

`GET /auth/me` tells a client how its request authenticated, so a script can
check what it may do before it tries. `auth_method` is `"session"` for a
login session (the cookie or the JWT bearer from `/auth/login`). It is
`"api_token"` for an API token. Only with an API token are `token_scopes`
(sorted), `token_id`, `token_name` and `token_expires_at` set.
`token_expires_at` is null for a token that never expires. For a session,
all four are null. `is_service_account` is true when the token belongs to a
service user. The response never contains the token value or its hash.
Example with a token:

```json
{
  "id": 1,
  "username": "admin",
  "role": "admin",
  "is_active": true,
  "is_superuser": true,
  "must_change_password": false,
  "is_service_account": false,
  "permissions": ["devices:read", "..."],
  "auth_method": "api_token",
  "token_scopes": ["read"],
  "token_id": 7,
  "token_name": "ci-agent",
  "token_expires_at": "2027-01-18T12:00:00Z"
}
```

Requests with an API token have a limit for each token
(`NETMAPPER_API_RATELIMIT`, default `120/minute`); web sessions are not
limited by it. See
[getting-started.md](getting-started.md#rate-limits). Rate-limit counters
live in memory per process, with no Redis-backed storage yet.
