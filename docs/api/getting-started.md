# API - getting started

NETMapper exposes a REST API. In the release Docker stack, the frontend's
nginx proxies the API on the same origin as the web app: under `/api/`,
and also at the top-level paths the web app uses (`/devices`, `/switches`,
`/scan` and so on). The examples below use `https://your-host/api/...`.

A development backend (`NETMAPPER_ENV=development`) also serves
interactive documentation on its own port 8000:

- **Swagger UI:** `/docs`
- **ReDoc:** `/redoc`
- **OpenAPI JSON:** `/openapi.json`

These three paths are off when `NETMAPPER_ENV=production`, which the
release images set. The frontend nginx does not proxy them. To browse the
docs, run a development stack (`docker-compose.dev.yml`) and open port
8000 directly.

---

## Authentication

The web app uses the HttpOnly cookie issued by `POST /auth/login/json`.
For scripts and integrations, use an API token. See
[../auth.md](../auth.md) for the full model.

### API tokens

An admin creates a token with the API. The Core web app has no page for
tokens.

```bash
curl -b cookies.txt -X POST https://your-host/api/admin/api-tokens \
  -H "X-CSRF-Token: $CSRF" \
  -H "Content-Type: application/json" \
  -d '{"name": "grafana", "scope": "read", "expires_in_days": 90}'
```

- `scope` is a space-separated list. Core accepts `read` and `write`.
- `expires_in_days` is optional, from 1 to 3650. Omit it for a token that
  never expires.
- The response carries `plaintext_token`. It is shown once; copy it then.

#### Token format

Tokens created or rotated in 0.2.0 and later have 42 characters:

| Part | Length | Content |
|---|---|---|
| Marker | 4 | `nmt_` |
| Body | 32 | Random base62 characters (`0-9`, `A-Z`, `a-z`) |
| Checksum | 6 | CRC32 of the body, in base62, padded with `0` on the left |

The checksum is not a secret. It lets NETMapper reject a mistyped token
before any database lookup. It also lets secret scanners find leaked
tokens with few false positives. The list response shows `token_prefix`:
`nmt_` plus the first 8 body characters.

Use this regular expression to find NETMapper tokens:

```text
\bnmt_[0-9A-Za-z]{38}\b
```

- gitleaks: the repository's `.gitleaks.toml` has this rule
  (`netmapper-api-token`). Copy the rule into your own gitleaks
  configuration to scan your repositories.
- GitHub secret scanning: add a custom pattern with the same regular
  expression (the part without `\b`, `nmt_[0-9A-Za-z]{38}`).

Tokens created before 0.2.0 have 32 characters and no marker. They keep
working, but scanners cannot detect them. Rotate such a token to get the
new format.

Use the token in the `Authorization` header:

```bash
curl -H "Authorization: Bearer <token>" https://your-host/api/devices
```

Core enforces the scope on every request:

- A `read` token may call only `GET`, `HEAD` and `OPTIONS`. Any other
  method returns 403 with a message that the token has read-only scope.
- A `write` token may call every method.
- Both scopes act with the permissions of the user who created the token,
  never more. A route still returns 403 when that user lacks its
  permission.

Use a `read` token for dashboards and exports. Use a `write` token only
for scripts that change data or start scans. Core has no finer scopes
for each resource.

Manage tokens with:

| Method | Path | Purpose |
|---|---|---|
| GET | `/admin/api-tokens` | List tokens (never shows the secret) |
| POST | `/admin/api-tokens/{id}/rotate` | Issue a new secret for a token |
| DELETE | `/admin/api-tokens/{id}` | Revoke a token |

All `/admin/api-tokens` routes need the cookie session from
`POST /auth/login/json` (see the next section), plus the `X-CSRF-Token`
header on `POST` and `DELETE`. An API token cannot create, list, rotate or
revoke tokens: such a request gets 403. A login token sent as an
`Authorization: Bearer` header also gets 403 on these routes. This stops a
leaked token from minting a new one.

The same rule applies to every route that grants credentials or
privileges:

- `POST /admin/users`, `PATCH /admin/users/{id}` and
  `DELETE /admin/users/{id}`
- `POST /admin/users/{id}/reset-password`, `/role`, `/unlock` and
  `/force-password-rotation`
- `POST /me/2fa/setup`, `/me/2fa/verify`, `/me/2fa/disable` and
  `/me/2fa/regenerate-backup-codes`
- custom role changes in editions that have them (`/admin/rbac/roles`)

A token keeps read access: `GET /admin/users`, `/admin/roles`,
`/admin/permissions`, `/admin/rbac/permissions`, `/admin/rbac/roles` and
`/me/2fa/status` work with a token that has read access.

On other routes, requests with an `Authorization: Bearer` header do not
need the CSRF header.

### Cookie-based (from a script)

```bash
# Log in and capture the cookies
curl -c cookies.txt -X POST https://your-host/api/auth/login/json \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": "your-password"}'

# Later requests pass the cookie
curl -b cookies.txt https://your-host/api/devices
```

Mutating requests (POST/PUT/DELETE/PATCH) with the cookie also require the
`X-CSRF-Token` header. Its value comes from the readable `csrf_token`
cookie set at login:

```bash
CSRF=$(grep csrf_token cookies.txt | awk '{print $NF}')

curl -b cookies.txt -X POST https://your-host/api/scan \
  -H "X-CSRF-Token: $CSRF"
```

A user with 2FA on gets `{"login_state": "totp_required", ...}` from the
login call and must complete `POST /auth/login/totp`. Use an API token for
automation instead.

---

## Example requests

### List devices

```bash
curl -H "Authorization: Bearer <token>" \
  "https://your-host/api/devices?active_only=true"
```

`GET /devices` accepts `active_only` and `switch_id`. It returns every
matching device, newest `last_seen` first; it has no pagination.

### Get neighbors for a switch

```bash
curl -H "Authorization: Bearer <token>" \
  "https://your-host/api/switches/1/neighbors"
```

### Trigger a scan

This call needs a token with the `write` scope.

```bash
curl -X POST \
  -H "Authorization: Bearer <token>" \
  "https://your-host/api/scan"
# Returns HTTP 202 {"scan_id": 123, "status": "queued"}
```

### Poll scan progress

```bash
curl -H "Authorization: Bearer <token>" \
  "https://your-host/api/scans/<scan_id>"
```

### Query the AI assistant

```bash
curl -X POST \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"prompt": "How many Cisco devices are online?"}' \
  "https://your-host/api/ai/query"
```

The user needs an AI provider configured under their profile. This is a
`POST`, so it needs a token with the `write` scope.

---

## Error responses

Errors use the FastAPI envelope:

```json
{
  "detail": "Human-readable error message"
}
```

Common status codes:

| Code | Meaning |
|------|---------|
| 400 | Bad request - check the request body |
| 401 | Not authenticated - missing, expired or revoked token/cookie |
| 403 | Forbidden - the user lacks the required permission, or a `read` token sent a method other than GET, HEAD or OPTIONS |
| 409 | Conflict - e.g., a scan is already running |
| 422 | Validation error - the request body failed Pydantic validation |
| 429 | Rate limited - wait for the `Retry-After` interval |
| 503 | Service unavailable - backend is starting up or database is unreachable |

---

## Rate limits

- `POST /auth/login` and `POST /auth/login/json`: `NETMAPPER_LOGIN_RATELIMIT`
  (default `5/minute`) per client IP, plus a limit per account. The client
  IP comes from `X-Forwarded-For` only when the request arrives from a
  trusted proxy (`NETMAPPER_FORWARDED_ALLOW_IPS`); see
  [../auth.md](../auth.md#configuration).
- Other API requests: `NETMAPPER_API_RATELIMIT` (default `120/minute`).
  Requests that carry a session JWT as a bearer header count per user. All
  others, API-token and cookie requests included, count per client IP.

Hitting a limit returns 429. Both limits are editable as an admin in
**Settings > Advanced**.

---

## Versioning

The API does not use URL versioning (`/v1/...`) yet. Breaking changes are
documented in CHANGELOG.md. Check the changelog before upgrading. The
[versioning policy](../release/versioning.md) explains what each release
may change.
