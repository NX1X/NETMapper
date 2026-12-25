# Authentication and Authorization

NETMapper authenticates users with a JWT that the browser carries in an
HttpOnly cookie. It authorizes routes with a granular RBAC permission, the
admin role, or (for your own `/me/` data) a signed-in user. Scripts and
integrations use API tokens as a bearer token.
This document describes the login and token flow, the role model, and the
settings that govern them.

> Source files: `backend/netmapper/auth.py`, `backend/netmapper/security.py`,
> `backend/netmapper/permissions.py`, `backend/netmapper/create_admin.py`,
> `backend/netmapper/database.py` (`User` model).

## Role model

Every user has one role. Three roles are built in: **admin**, **operator**
and **viewer**. Each role holds a set of permission keys, for example
`switches:read`, `switches:write`, `scan:trigger` or `devices:read`.
Core has no custom roles.

The dependencies live in `backend/netmapper/auth.py`:

- `get_current_user` - returns the authenticated user, or raises 401.
- `require_permission(key)` - requires the named permission. Most routes
  use this.
- `require_admin` - requires the admin role. A user is admin when
  `role == "admin"` or `is_superuser` is true. Admins pass every
  permission check.

The [API reference](api/reference.md) lists the permission of each main
route. Not every mutating route has
its own permission:

- Routes that change shared data (switches, scans, alert rules,
  notification channels, users, settings) need a granular permission or
  the admin role.
- Self-service routes under `/me/` (profile, preferences, dashboard
  layout, your own 2FA, your own AI settings and conversations) need only
  a signed-in user. They read and change only that user's data.
- The network tools need the tools permission.

Only a few routes need no authentication: health and readiness probes,
`/capabilities`, login, logout, first-admin setup (it needs the setup
code instead, see [First-run setup](#first-run-setup)), password reset,
the switch import CSV template, the organization logo and `/metrics`
(which has its own token, see the Prometheus guide). The test
`backend/tests/test_route_auth_coverage.py` fails when a route outside
that allowlist has no auth dependency.

Error semantics:

- `401 Unauthorized` - missing, malformed, expired or revoked token. The
  response includes `WWW-Authenticate: Bearer`.
- `403 Forbidden` - valid token, but the user lacks the required
  permission or role, or an API token with `read` scope sent a method
  other than GET, HEAD or OPTIONS.

## Endpoints

| Method | Path | Body | Purpose |
|---|---|---|---|
| POST | `/auth/login` | `application/x-www-form-urlencoded` (OAuth2 password) | Sign in. Used by the **Authorize** button of the API docs, which are off in production. |
| POST | `/auth/login/json` | `application/json` (`{username, password}`) | JSON-body variant. The web app uses this one. |
| POST | `/auth/login/totp` | `application/json` (`{totp_token, code}`) | Second step when the user has 2FA on. |
| GET | `/auth/me` | (none) | Return the current authenticated user. |
| POST | `/auth/logout` | (none) | Revoke the current token and clear the cookies. |
| POST | `/auth/change-password` | `application/json` | Change your own password. |

A successful login sets two cookies and also returns the token in the
body:

```json
{
  "access_token": "<jwt>",
  "token_type": "bearer"
}
```

- `access_token` - HttpOnly, so page scripts cannot read the JWT.
- `csrf_token` - readable by the page. The web app sends its value in the
  `X-CSRF-Token` header on every mutating request (double-submit). See
  [CSRF](#csrf) for the routes that check it.

Both cookies carry `SameSite=Strict` and the `Secure` flag. Set
`NETMAPPER_COOKIE_SECURE=false` only when users reach the app over plain
`http://`; browsers refuse Secure cookies there, so login would fail.

When the user has 2FA on, the first login step does not sign them in. It
returns `{"login_state": "totp_required", "totp_token": "<jwt>"}`. The
`totp_token` is valid for 5 minutes. Post it with the 6-digit TOTP code,
or a backup code, to `POST /auth/login/totp`. After 5 failed attempts in
5 minutes, that endpoint returns 429.

The JWT is signed with HS256 and carries the claims `sub`, `role`, `iat`,
`exp` and `jti`. `POST /auth/logout` stores the `jti` in the revoked-token
table, so the token stops working at once.

A failed login returns `401` with one generic message
(`Incorrect username or password`). The response is the same for an
unknown user, a wrong password and an inactive account. The server takes
about the same time in each case, so the response time does not show
whether a username exists.

## CSRF

The auth cookies are `SameSite=Strict`, so a browser does not send them
with a request that another site starts. This is the main CSRF defense.

As a second layer, mutating routes use the `require_csrf` check. It
compares the `X-CSRF-Token` header with the `csrf_token` cookie, in
constant time, and returns `403` when they differ. The check is skipped:

- when the request has an `Authorization: Bearer` header (scripts and API
  tokens). A cross-site form cannot set that header.
- when the request has no `csrf_token` cookie. Without a session cookie
  there is no session to abuse, and the auth check returns `401`.

These mutating routes do not use the check:

- `POST /auth/login`, `POST /auth/login/json` and `POST /auth/login/totp`
  (no session exists yet).
- `POST /auth/bootstrap`, the first-admin setup (it needs the setup code).
- `POST /auth/logout`.
- `POST /auth/change-password` (it needs the current password).
- `POST /auth/forgot-password` and `POST /auth/reset-password` (they need
  no session; the reset needs the emailed token).
- `POST /alert-rules/{id}/dry-run` (it evaluates a rule and changes
  nothing).

The CSRF token does not protect against XSS: a script that runs on the
page can read the `csrf_token` cookie.

## First-run setup

The API ships with no users. You can create the first admin in two ways.

**In the web app.** At its first start, the backend prints a one-time code
to its log:

```text
NETMAPPER SETUP CODE: <code>
```

Read it with `docker compose logs backend | grep "SETUP CODE"`. Open the
web app, enter the code, and choose the admin username and password. The
setup route works only while no user exists, and only with that code.

**From the command line.** Run this in the backend container (or your
local venv):

```bash
docker compose exec backend python -m netmapper.create_admin
```

The script prompts for the username and the password. You can also pass
`--username` and `--password`, but avoid `--password` on shared machines.
`--role` defaults to `admin`. By default the user must change the password
at first login; `--no-must-change` turns that off. The password must meet
the password policy, and `--force` bypasses it for development and tests
only.

`create_admin.py` initializes the schema if it is empty, bcrypt-hashes
the password, and stores it on a `User` row. If the user already exists,
its password and role are updated, and every existing session of the
user ends. The plaintext password is never stored.

An admin who lost the authenticator app can run the script with
`--reset-2fa`. It sets the password and turns off two-factor
authentication for the user: the TOTP secret, any pending enrolment and
the backup codes are cleared.

## Account lockout

After 5 failed sign-ins for one username within 15 minutes, that username
is locked for 30 seconds. Each further failure doubles the lock, up to
15 minutes. A successful sign-in clears the count. The count is kept per
exact username, as typed: `ADMIN` and `admin ` do not count against
`admin`.

Trade-off: anyone who can reach the sign-in page and knows a username can
keep that account locked by sending wrong passwords. The lock state is in
the memory of the backend process, so a backend restart clears it. To
clear one account, an admin calls `POST /admin/users/{user_id}/unlock`.

## Changing two-factor authentication

Turning 2FA off (`POST /me/2fa/disable`) and making new backup codes
(`POST /me/2fa/regenerate-backup-codes`) need the current password and,
while 2FA is on, a current code from the authenticator app or an unused
backup code. A wrong password returns 401; a missing or wrong code returns
400. A backup code used here is spent.

## Password reset

`POST /auth/forgot-password` emails a reset link, but only when
`NETMAPPER_BASE_URL` is set to the public URL of the app, for example
`https://netmapper.example.com`. Without it, no reset email is sent. The
link has the form `{NETMAPPER_BASE_URL}/#/auth/reset-password?token=<token>`.
The backend never builds it from the request's `Host` header.

## Calling the API from scripts

Use an API token. An admin creates one with `POST /admin/api-tokens` (it
acts as that admin). For an agent or integration, create a service user
with the smallest role it needs (`POST /admin/service-users`, or **Admin >
Users > Add service user** in the web app) and a token for it
(`POST /admin/users/{id}/api-tokens`). A service user cannot sign in by any
path; its token acts with its role, not with an admin's. The
`/admin/api-tokens` routes need an
admin cookie session: an API token or a bearer header gets 403 there, so a
token cannot mint another token. The same applies to the routes that create
or change users, reset passwords, assign roles, change custom roles or
change 2FA. Read routes still accept a token. See
[api/getting-started.md](api/getting-started.md) for the list. Send the
token as a bearer header:

```bash
curl -H "Authorization: Bearer $NETMAPPER_TOKEN" https://netmapper.example.com/api/devices
```

Requests with an `Authorization: Bearer` header skip the CSRF check,
because a bearer header cannot be sent by a cross-site form. See
[api/getting-started.md](api/getting-started.md) for scopes, rotation
and revocation.

## Configuration

- `NETMAPPER_JWT_SECRET` - **required in production.** HS256 signing
  secret, at least 32 bytes. With `NETMAPPER_ENV=production` (the release
  `docker-compose.yml` sets it) the backend refuses to start when the
  secret is missing, too short, or equal to the in-repo development value.
  Outside production an insecure development secret is used, and tokens
  issued under it are forgeable by anyone with the repository.
- `NETMAPPER_JWT_EXPIRE_MINUTES` - optional, defaults to `60`. Lifetime
  of newly issued access tokens in minutes, from 5 to 1440. You can also
  set it as an admin in **Settings > Advanced**; the environment value
  wins. A change applies only to tokens issued after it. A value outside
  the range is clamped to it.
- `NETMAPPER_LOGIN_RATELIMIT` - limit for `POST /auth/login` and
  `POST /auth/login/json`, per client IP. Default `5/minute`. Failed
  logins are also limited per account. A 429 response includes
  `Retry-After`.
- `NETMAPPER_API_RATELIMIT` - limit for requests with an API token.
  Default `120/minute`. Each verified token has its own budget; the first
  request of a token after a start, and any bearer value that is not a
  valid token, count per client IP. Web sessions are not limited by it. A
  change takes effect on restart.
- `NETMAPPER_FORWARDED_ALLOW_IPS` - the proxy addresses whose
  `X-Forwarded-For` header the backend trusts (uvicorn proxy headers). For
  a request from any other peer, the client IP is the TCP peer address,
  and `X-Forwarded-For` is ignored. The bundled frontend nginx replaces the
  client's `X-Forwarded-For` with the address it sees. Never add an address
  that clients can reach the backend from directly.
- `NETMAPPER_BASE_URL` - public URL of the app. Needed for password-reset
  emails (see [Password reset](#password-reset)).
- `NETMAPPER_COOKIE_SECURE` - see above. Default `true`.

Both rate limits can also be changed as an admin in
**Settings > Advanced**. A value saved there wins over the environment,
unless `NETMAPPER_SETTINGS_ENV_LOCK` is on (see
[configuration.md](configuration.md)).

Rotation: setting a new `NETMAPPER_JWT_SECRET` invalidates every
previously issued session token. Existing user passwords are unaffected.

## Limits of this layer

- No refresh tokens. Session tokens expire after
  `NETMAPPER_JWT_EXPIRE_MINUTES`, and users sign in again.
- Rate-limit counters are kept in memory per process.
- The organization settings for session idle and absolute timeouts,
  password maximum age and password history are stored but not enforced
  in 0.1.0. The web app does not show them.

## Audit trail

Successful and failed logins, and every privileged action, write a persistent
`AuditLog` row, readable by admins in the UI or with
`GET /admin/audit-log`. See [deployment.md](deployment.md#audit-log) for
retention and the operator view.
