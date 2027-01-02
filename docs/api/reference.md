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

## Errors

Every error response has a JSON body with two keys:

```json
{"detail": "Device not found", "code": "not_found"}
```

- `detail` is the text (or, for some routes, an object) that clients read
  before codes existed. It does not change.
- `code` is a stable machine code in snake_case. Switch on `code`, not on
  the `detail` text.
- A 422 keeps FastAPI's list of field errors in `detail`, and adds
  `"code": "validation_error"`.
- A rate-limit 429 also keeps its older `"error": "rate_limit_exceeded"` key.

Every 429 has a `Retry-After` header with the number of seconds to wait.
For a rate limit, it is the time until the limit window resets (at most the
window length). For `tool_busy`, it is 5 seconds. A cross-origin client can
read `Retry-After` (and `X-Next-Cursor`) because the CORS setup exposes them.

## Error codes

The codes come from the HTTP status unless a route sets a more specific
one. The list is `ERROR_CODES` in `backend/netmapper/api_errors.py`.

| Code | Meaning |
|---|---|
| `bad_request` | The request is not valid (400). |
| `auth_required` | Not signed in, or the session or token is not valid (401). |
| `forbidden` | Signed in, but not allowed to do this (403). |
| `not_found` | The route or the object does not exist (404). |
| `extension_off` | The extension of this route is off or not installed (404). |
| `method_not_allowed` | The route does not accept this HTTP method (405). |
| `not_acceptable` | The server cannot produce the requested format (406). |
| `request_timeout` | The request took too long (408). |
| `conflict` | The request conflicts with the current state (409). |
| `gone` | The object existed but is gone, for example an expired link (410). |
| `payload_too_large` | The request body is too large (413). |
| `unsupported_media_type` | The body has a content type the route does not accept (415). |
| `validation_error` | A field or parameter failed validation (422). |
| `locked` | The object is locked (423). |
| `rate_limited` | Too many requests. Wait for the `Retry-After` seconds (429). |
| `internal_error` | Unexpected server error (500). |
| `not_implemented` | The feature is not available here (501). |
| `bad_gateway` | An upstream service or device failed (502). |
| `service_unavailable` | A dependency is down or not configured (503). |
| `gateway_timeout` | An upstream service or device did not answer in time (504). |
| `csrf_failed` | The `X-CSRF-Token` header is missing or does not match the cookie (403). |
| `password_change_required` | The user must change the password first (403). |
| `insufficient_scope` | The API token scope does not allow this call (403). |
| `session_required` | This route needs a signed-in session cookie, not a token (403). |
| `invalid_cursor` | The pagination cursor is not valid (400). |
| `scan_in_progress` | Another scan is pending or running (409). |
| `tool_busy` | No free network tool slot. Wait for the `Retry-After` seconds (429). |
| `extension_not_found` | No installed or known extension has this id (404). |
| `extension_enable_refused` | The extension cannot be turned on now. `detail` says why (409). |
| `extension_disable_refused` | The extension cannot be turned off now. `detail` says why (409). |
| `device_connection_failed` | The connection to a device failed (502). |
| `device_unreachable` | A device did not answer (502). |
| `device_auth_failed` | A device refused the stored credentials (502). |
| `ssh_error` | The SSH session to a device failed (502). |
| `scanner_error` | A device scan failed (502). |
| `unsupported_device` | The device type is not supported (400). |
| `database_error` | A database operation failed (500). |
| `configuration_error` | The server configuration is not valid (500). |
| `ssh_host_key_changed` | The device offered a key that differs from the trusted one. |
| `ssh_host_key_unknown` | The device has no trusted SSH host key yet. |
| `ssh_host_key_store_unavailable` | The SSH host key store could not be read. |
| `ssh_host_key_pending_changed` | The pending key changed since it was shown (409). |

The four `ssh_host_key_*` codes are also inside the `detail` object of
those errors, as before.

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
| POST | `/scan` | `scan:trigger` | Scan all active switches, or the ones in `switch_ids` (async, 202; see [Scans](#scans)) |
| GET | `/scans/{id}` | user | Poll scan job status |
| GET | `/devices` | `devices:read` | List discovered devices. Optional `q` search, `limit` and `cursor` paging (see [Device list](#device-list)) |
| GET | `/devices/{id}` | `devices:read` | Device detail |
| DELETE | `/devices/{id}` | `devices:write` | Delete a device |
| GET | `/devices.csv` | `devices:read` | Export devices as CSV |
| GET | `/history` | `devices:read` | Device change-event history |
| GET | `/search?q=` | user | Search switches, devices, ports, VLANs and alerts. A group needs its own read permission and is left out without it. `q` is 2 to 100 characters, `limit` is 1 to 10 per group (default 5). 120 per minute per client IP |
| GET | `/neighbors` | `switches:read` | LLDP/CDP neighbors |
| GET | `/switches/{id}/neighbors` | `switches:read` | Neighbors for one switch |
| GET | `/switches/{id}/ssh-host-key` | `switches:read` | SSH host key state of a switch (see [SSH host keys](#ssh-host-keys)) |
| POST | `/switches/{id}/ssh-host-key/probe` | `ssh_host_keys:manage` | Fetch the switch's SSH host key without logging in |
| GET | `/dhcp/sources/{id}/ssh-host-key` | admin | SSH host key state of an SSH DHCP source |
| POST | `/dhcp/sources/{id}/ssh-host-key/probe` | `ssh_host_keys:manage` | Fetch the source's SSH host key without logging in |
| GET | `/ssh-host-keys` | `ssh_host_keys:manage` | List stored SSH host keys (filters `status`, `host`) |
| POST | `/ssh-host-keys/{id}/trust` | `ssh_host_keys:manage` | Trust the pending key of an endpoint |
| DELETE | `/ssh-host-keys/{id}` | `ssh_host_keys:manage` | Forget the trusted and pending key of an endpoint |
| GET | `/admin/audit-log` | admin | Persistent audit trail |
| GET | `/extensions` | user | Ids and versions of the extensions that are on (see [Extensions](#extensions)) |
| GET | `/admin/extensions` | admin | Installed and known extensions with their state |
| GET | `/admin/extensions/{ext_id}` | admin | One extension |
| POST | `/admin/extensions/{ext_id}/enable` | admin | Turn an extension on. Web session and CSRF token only |
| POST | `/admin/extensions/{ext_id}/disable` | admin | Turn an extension off. Web session and CSRF token only |
| GET | `/system/oui-stats` | user | Vendor lookup tables: source, date and entry count of MA-L, MA-M and MA-S (`oui_database.tables`) |
| POST | `/system/oui/upload` | admin | Upload an IEEE file (`oui.txt`, `mam.txt`, `oui36.txt` or a CSV version) as multipart field `file`. Max 10 MB; 422 when the strict parse fails (see [Vendor lookup](../configuration.md#vendor-lookup-ieee-oui-tables)) |
| DELETE | `/system/oui/upload/{registry}` | admin | Remove the uploaded `MA-L`, `MA-M` or `MA-S` table |
| POST | `/system/oui/refresh` | admin | Download the three tables from the IEEE now; reports each one. 409 while another update runs |
| GET | `/notification-channels` | `notifications:read` | List notification channels |
| POST | `/notification-channels` | `notifications:manage` | Create a channel |
| PUT | `/notification-channels/{id}` | `notifications:manage` | Update a channel |
| DELETE | `/notification-channels/{id}` | `notifications:manage` | Delete a channel |
| POST | `/notification-channels/{id}/test` | `notifications:manage` | Send a test notification (10 per minute per client IP) |
| GET | `/alert-rules` | `alert_rules:read` | List alert rules |
| POST | `/alert-rules` | `alert_rules:write` | Create a rule |
| PUT | `/alert-rules/{id}` | `alert_rules:write` | Update a rule |
| DELETE | `/alert-rules/{id}` | `alert_rules:write` | Delete a rule |
| GET | `/alerts` | `alerts:read` | List alerts (each with a `why` object, see [Alert why](#alert-why)) |
| GET | `/alerts/{id}` | `alerts:read` | One alert |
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
| POST | `/me/visit` | user | Record a visit and get counts of what is new since the previous one (see [Last visit](#last-visit)) |
| POST | `/me/visit/mark-seen` | user | Mark everything as seen |

This table shows the main routes. `GET /admin/permissions` (admin) lists
every route:

- `route_permissions`: `"METHOD /path"` to the permission the route needs,
  or `admin`, `user` (any signed-in user) or `public`.
- `route_token_scopes`: `"METHOD /path"` to what an API token needs. The
  value is `read`, `write`, `session` (no API token accepted, use a
  session cookie) or `none` (public route).
- `permission_to_roles`: each permission to the built-in roles that hold
  it.
- `permissions`: the permission catalog, as `GET /admin/rbac/permissions`
  returns it. Each entry has `key`, `description`, `category` and
  `extension`.
- `route_extensions`: `"METHOD /path"` to the extension id, for the routes
  of extensions.

`extension` is the id of the extension that adds the permission, or null
for a Core permission. The `category` of an extension permission is the
extension id. Routes and permissions of an extension are listed only while
it is on. Only `admin` holds an extension permission among the built-in
roles.

## Extensions

See [the extension interface](../extensions/interface.md) for what an
extension is.

`GET /extensions` returns the extensions that are on and loaded. Any
signed-in user and any API token can call it:

```json
{"extensions": [{"id": "demo-export", "version": "1.0.0"}]}
```

`GET /admin/extensions` returns `{"extensions": [...]}`. One item, and the
answer of the other three admin routes, has these fields:

| Field | Meaning |
|---|---|
| `id`, `name`, `summary`, `version`, `interface` | From the manifest |
| `installed` | False if the extension is removed or not allowlisted. Then `name` is the id, and `version` and `interface` are the last ones seen |
| `enabled` | The stored state |
| `killed` | `NETMAPPER_EXTENSIONS_DISABLED` names it |
| `loaded` | The worker that answered imported it |
| `restart_needed` | A restart would load it, or stop loading it |
| `requires`, `critical` | From the manifest |
| `data` | `reads` and `sends`, in plain words. Null if not installed |
| `provides` | Route prefixes, permissions, token scopes, channel kinds, audit formats, secrets providers, scheduler coordinator, jobs and UI. Null if not installed |
| `first_seen_at`, `last_seen_at`, `changed_at` | UTC. `changed_at` is the last change by an admin |

Enable and disable take no body. A call that changes nothing also returns
200. Core refuses with 409 when:

- a required extension is off, or the extension is not installed (on),
- another extension that is on requires it (off),
- `NETMAPPER_SECRETS_PROVIDER` names its secrets provider, or
  `NETMAPPER_ACTIVE_ACTIVE_ENABLED` is true and it is the scheduler
  coordinator (off).

Each call writes the audit action `extension.enabled`,
`extension.disabled`, `extension.enable_refused` or
`extension.disable_refused`.

## Device list

`GET /devices` takes these optional query parameters:

- `active_only`: `true` returns only active devices.
- `switch_id`: only devices on this switch.
- `q`: text search in MAC address, IP address, hostname and vendor. It is
  case-insensitive and matches part of the value. At most 100 characters.
- `limit`: page size, 1 to 1000.
- `cursor`: the `X-Next-Cursor` value of the previous page.

Without `limit` and `cursor`, the response is the full list, newest
`last_seen` first. This is the behaviour of older releases.

With `limit` (or `cursor`), the devices come in id order. The body is the
same JSON list. When more devices follow, the response has an
`X-Next-Cursor` header. Send its value as `cursor` to get the next page.
The last page has no `X-Next-Cursor` header. The cursor is opaque: do not
build or change it. A cursor that is not valid answers 400 with
`"code": "invalid_cursor"`. A device added while you page has a higher id,
so it does not move the devices on the pages that follow.

```bash
curl -s -D - -H "Authorization: Bearer <token>" \
  "https://your-host/api/devices?limit=500&q=printer"
```

## Alert why

Every alert object has a `why` field: why the alert fired, in plain words.
It is `null` for alerts with no recorded details, for example alerts
created before this field existed. The same object is stored in the
alert's `context.why`. Every field except `summary` may be `null`.

```json
{
  "version": 1,
  "summary": "EWMA drift on switch core-1: expected 7 to 13 devices, saw 22 (score 3.4).",
  "source": "anomaly_scoring",
  "rule": null,
  "condition": "The number of devices on the switch moved away from its exponentially weighted average",
  "threshold": 2.0,
  "observed": 3.4,
  "unit": "standard deviations",
  "window": "last 30 days",
  "target": {"type": "switch", "id": 4, "name": "core-1", "port": null},
  "started_at": "2026-12-21T07:00:00+00:00",
  "model": {
    "name": "ewma",
    "label": "EWMA drift",
    "reason": "expected 7 to 13 devices, saw 22 (score 3.4).",
    "score": 3.4,
    "expected": 10.0,
    "expected_low": 7.0,
    "expected_high": 13.0,
    "actual": 22.0,
    "unit": "devices"
  }
}
```

- `source`: `anomaly_scoring`, `anomaly_detector`, `alert_rule` or
  `rule_test`.
- `rule`: `{id, name}` of the rule or detector. `id` is `null` for a
  detector.
- `threshold` and `observed`: a number, or a string for a categorical
  value (for example a MAC vendor prefix). `unit` applies to both.
- `target.type`: `device`, `switch`, `port` or `network`.
- `model`: only for statistical anomalies. `expected_low` and
  `expected_high` give the expected range, `actual` the value seen.

## Last visit

`POST /me/visit` records that the caller is here and returns:

```json
{
  "previous_visit_at": "2026-12-20T08:00:00Z",
  "last_seen_at": "2026-12-21T08:00:00Z",
  "new_visit": true,
  "summary": {
    "since": "2026-12-20T08:00:00Z",
    "devices_new": 3,
    "alerts_new": 1,
    "alerts_resolved": 2,
    "switches_changed": 0,
    "switch_ids_changed": [],
    "scans_finished": 4
  }
}
```

- The server writes `last_seen_at` at most once per 5 minutes per user.
- After 30 minutes or more without a call, the next call starts a new
  visit: `previous_visit_at` becomes the old `last_seen_at` and
  `new_visit` is `true`.
- `previous_visit_at` and `summary.since` are `null` on the first visit.
- A count is `null` when the caller lacks the permission to read it:
  `devices:read` for `devices_new` and `scans_finished`, `alerts:read` for
  the alert counts, `switches:read` for the switch counts.
- `alerts_resolved` counts alerts acknowledged since the previous visit.
- `switch_ids_changed` lists at most 200 switch ids.

`POST /me/visit/mark-seen` sets `previous_visit_at` to now and returns the
same shape. Both routes need CSRF in a browser session. Neither is
written to the audit log.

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

`GET /switches` also returns `ssh_host_key_status` for each switch (see
the next section). The other switch responses return it as `null`.

## SSH host keys

NETMapper checks the SSH host key of each switch and each SSH DHCP source
before it logs in. It stores one record per endpoint: host and SSH port.
Two switches or sources with the same host and port share one record.
The policy is the setting `ssh_host_key_policy` (`accept-new` or
`strict`).

Each record has a `status`:

| Status | Meaning |
|---|---|
| `none` | No key is stored. Under `accept-new`, the next connection trusts the key it sees. |
| `trusted` | A key is trusted and no other key waits. |
| `changed` | A key is trusted, and the device offered a different key. Connections are refused until an admin trusts the new key or forgets the record. |
| `unknown` | No key is trusted, and one key waits (policy `strict`, or a probe). |
| `not_applicable` | Only for a switch that NETMapper polls without SSH (SNMP or mock types). |

`GET /switches/{id}/ssh-host-key`, `GET /dhcp/sources/{id}/ssh-host-key`
and each item of `GET /ssh-host-keys` return this object:

```json
{
  "id": 4,
  "host": "10.20.0.7",
  "port": 22,
  "status": "changed",
  "key_type": "ssh-ed25519",
  "fingerprint_sha256": "SHA256:EP73ZidA0VZVUiPVlFgUfXCafVYWnBjGHFPtoxa/rOo",
  "public_key_openssh": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5...",
  "trust_source": "first_use",
  "trusted_at": "2026-12-20T09:12:03Z",
  "trusted_by": null,
  "first_seen_at": "2026-12-20T09:12:03Z",
  "last_seen_at": "2026-12-23T07:00:11Z",
  "pending": {
    "key_type": "ssh-ed25519",
    "fingerprint_sha256": "SHA256:aGK2MxUkgo0M/TfG+1zjchNrf5y2iwE9zl3aIkfjQBc",
    "reason": "changed",
    "first_seen_at": "2026-12-23T07:00:11Z",
    "last_seen_at": "2026-12-23T07:00:11Z",
    "seen_count": 1,
    "public_key_openssh": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5..."
  }
}
```

- The trusted key fields (`key_type`, `fingerprint_sha256`,
  `public_key_openssh`, `trust_source`, `trusted_at`, `trusted_by`) are
  `null` when no key is trusted. `trust_source` is `first_use`, `admin` or
  `import`.
- `pending` is `null` when no key waits. `reason` is `changed` or
  `unknown`.
- `id` is `null` when nothing is stored (`none` or `not_applicable`).
- A switch uses its IP address and `port` (22 when `port` is null).
- `GET /dhcp/sources/{id}/ssh-host-key` answers 422 for a source that
  does not connect over SSH. The source object has `uses_ssh` (true or
  false). A Windows source uses SSH only with transport `ssh`.

`GET /ssh-host-keys` takes the optional filters `status` (`trusted`,
`changed` or `unknown`) and `host` (exact match after normalising, for
example lower case). It returns the records ordered by host and port.

`POST /ssh-host-keys/{id}/trust` makes the pending key the trusted key.
Send the pending fingerprint that you checked:

```json
{"fingerprint_sha256": "SHA256:aGK2MxUkgo0M/TfG+1zjchNrf5y2iwE9zl3aIkfjQBc"}
```

It answers 200 with the record. It answers 422 when no key is pending,
and 409 when the pending key is not the one in the body (the device
offered another key after you checked). The 409 `detail` has `code`
`ssh_host_key_pending_changed` and `pending_fingerprint`.

`DELETE /ssh-host-keys/{id}` deletes the trusted and the pending key of
the endpoint and answers 204. Under `accept-new` the next connection
trusts the key it sees. Under `strict` it is refused until an admin
trusts a key.

`POST /switches/{id}/ssh-host-key/probe` and
`POST /dhcp/sources/{id}/ssh-host-key/probe` connect to the device and run
only the SSH key exchange. NETMapper sends no user name, password or key.
The routes work only for an existing switch or source, not for a free
host. A key that is not trusted is stored as pending, also under
`accept-new`, so an admin must confirm it with trust. The response:

```json
{
  "result": "pending",
  "key_type": "ssh-ed25519",
  "fingerprint_sha256": "SHA256:aGK2MxUkgo0M/TfG+1zjchNrf5y2iwE9zl3aIkfjQBc",
  "host_key": {"id": 4, "status": "changed", "...": "..."}
}
```

`result` is `matched` when the device offered the trusted key, and
`pending` otherwise. A probe answers 422 for a switch or source without
SSH. It answers 504 when one step (TCP connect, SSH banner or key
exchange) takes more than 10 seconds, and 502 when the connection is
refused or fails.

Trust, forget and probe need `ssh_host_keys:manage` and, for a cookie
session, the CSRF header. Only the admin role has this permission by
default; a custom role can get it. A read-only API token gets 403. Each
call writes an audit row (`ssh_host_key.trusted`,
`ssh_host_key.forgotten`, `ssh_host_key.probed`) in the same transaction
as the change.

## Scans

`POST /scan` starts a scan in the background and answers 202 with
`{"scan_id": 1735123456789, "status": "queued"}`. Poll
`GET /scans/{scan_id}` for the progress.

Without a body, the scan covers all active switches. To scan some
switches only, send their ids:

```json
{"switch_ids": [3, 7]}
```

- A missing body, `null` or an empty list scans all active switches.
- Duplicate ids are removed.
- An id with no switch answers 404 (`Switch not found: 9`).
- A disabled switch answers 400.
- An id below 1 or more than 1000 ids answers 422.

None of these errors starts a scan or writes an audit row.

`scan:trigger` covers every switch. There is no permission for each
switch. A scan of some switches counts like a full scan: it takes the same
lock (409 while another scan is pending or running), and it counts against
the cooldown and the hourly scan limit of the user (429 with
`Retry-After`).

`GET /scans/{scan_id}` and `GET /scan-history` return `switch_ids`: the
sorted ids in scope, or `null` for a scan of all active switches. A
scheduled scan of one switch shows that one id.

Each scan writes audit rows with the same `scan_id` and `switch_ids`:

- `scan.trigger`: written by `POST /scan` when the user asks for a scan.
  The cooldown and the hourly scan limit count only these rows, so each
  manual scan counts once.
- `scan.complete`: written when a manual scan ends, with the device count
  and the result.
- `scheduled_scan.run`: written when a scheduled scan ends.

A scan of some switches tells NETMapper nothing about the other switches:

- Only devices last seen on a switch that was scanned successfully can go
  offline. Devices on the other switches keep their state, and no
  `device.offline` alert fires for them.
- A device with no switch (an old row) can go offline only in a scan of
  all active switches in which no switch failed.
- `arp.growth` compares only with an earlier scan of the same switches.
- The `consecutive_missed_scans` anomaly check counts only scans that
  included the switch.
- `GET /scans/{a}/diff/{b}` does not list a device as added or removed
  when it was seen on a switch outside the scope of the other scan.
  `out_of_scope_count` counts these devices, and `scan_a.switch_ids` and
  `scan_b.switch_ids` show each scope (`null` means all active switches).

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
