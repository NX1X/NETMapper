# Security Policy

NETMapper is a network admin tool. This document describes how to report
vulnerabilities, what is in scope, and the coordinated disclosure process.

---

## Supported versions

NETMapper is pre-1.0. Only the latest release is supported. Fixes go into
the next release; there are no backports to earlier releases.

---

## Reporting a vulnerability

Do NOT open a public GitHub Issue for security reports. Public issues expose
vulnerability details before a fix is available.

**Preferred channel:** GitHub Security Advisories.
Open a private advisory at:
<https://github.com/NX1X/NETMapper/security/advisories/new>

**Alternative:** the contact form at <https://nx1xlab.dev/contact>, mentioning
"security" so it is routed to the maintainers.

You will receive an acknowledgment within **72 hours**. If the report is
confirmed, a coordinated fix will be prepared and released within **90 days**
of acknowledgment. You will be credited in the CHANGELOG Security entry
unless you prefer to remain anonymous.

---

## Response SLA

| Stage | Target |
|---|---|
| Initial acknowledgment | 72 hours |
| Triage and severity assessment | 7 days |
| Fix available or mitigation guidance | 90 days from acknowledgment |
| Public disclosure | After fix is shipped or at 90 days, whichever comes first |

---

## Coordinated disclosure window

The coordinated disclosure window is **90 days from acknowledgment**. If
exceptional circumstances require more time, we will communicate that to the
reporter before the window closes.

If a fix cannot be delivered within 90 days we will publish a mitigation
advisory on the original acknowledgment date, credit the reporter, and track
the open issue publicly.

---

## Scope

**In scope:**

- `backend/` - FastAPI application, Alembic migrations, scanner modules,
  auth/security/crypto modules, notification delivery.
- `frontend/` - React SPA, API client, all pages and components.
- The published Docker images: `nx1x/netmapper-backend` and
  `nx1x/netmapper-frontend` on Docker Hub, and the same images under
  `ghcr.io/nx1x/`.
- The `docker-compose.yml`, `docker-compose.https.yml` and
  `docker-compose.dev.yml` deployment configuration.

**Out of scope:**

- Customer-supplied switch SSH credentials or private keys (the operator
  is responsible for credential hygiene on their switches).
- Customer network topology, switch inventory, or scan results - these are
  the operator's data.
- Third-party dependencies (file those upstream with the respective
  maintainer; we track the finding and update our lockfiles promptly).
- Vulnerabilities that require physical access to the server hosting
  NETMapper.
- Social engineering of the NETMapper maintainers.

---

## Do not test against systems you do not own

Security research must be conducted only on NETMapper instances you own and
control, or in a local lab you have set up for that purpose. Do not run
scanners, exploit code, or probes against production deployments belonging
to others, and do not attempt to extract data from switches you are not
authorized to access.

---

## Current security posture

Key protections in the current code:

- **HttpOnly cookie auth with SameSite=Strict and a CSRF token.** The
  access token is in an HttpOnly cookie, so page scripts cannot read it.
  Both auth cookies are `SameSite=Strict`, which is the main CSRF defense.
  As a second layer, mutating routes check that the `X-CSRF-Token` header
  equals the readable `csrf_token` cookie (double submit). The check is
  skipped for requests with an `Authorization: Bearer` header (scripts and
  API tokens; a cross-site form cannot set that header) and for requests
  without a `csrf_token` cookie (no session to abuse). These routes do not
  use the check: login, TOTP login, first-admin setup, logout,
  change password, forgot password, reset password and the alert rule dry
  run (it changes nothing). A CSRF token does not protect against XSS.
  [docs/auth.md](docs/auth.md#csrf) has the details.
- **bcrypt passwords + HIBP k-anonymity check.** Passwords are hashed with
  bcrypt. On set or change, the hash prefix is checked against the Have I
  Been Pwned API (k-anonymity - no full hash leaves the server).
- **Uniform login failures.** A failed login returns the same message for
  an unknown user, a wrong password and an inactive account. The server
  takes about the same time for each case, so the timing does not show
  whether a username exists.
- **First admin needs a setup code.** On first start, the backend prints a
  one-time code to its log as `NETMAPPER SETUP CODE: <code>`. The first
  admin account can be created only with that code, or with
  `python -m netmapper.create_admin` inside the backend container.
- **Switch credentials and notification-channel secrets encrypted at rest.**
  Fernet AES-128-CBC + HMAC-SHA256 via `EncryptedString` / `EncryptedJSON`
  TypeDecorators. Loss of `NETMAPPER_ENCRYPTION_KEY` permanently destroys
  access to stored secrets - back it up out of band.
- **Authorization and audit log.** Every mutating route needs a signed-in
  user, except the login, setup, logout and password-reset routes. Routes
  that change shared data need a granular permission (for example
  `switches:write`) or the admin role. Self-service routes under `/me/`
  (profile, preferences, your own 2FA, your own AI settings and
  conversations) need only a signed-in user and change only that user's
  data. The network tools need the tools permission. Every privileged
  action writes an `AuditLog` row that admins can read with
  `GET /admin/audit-log`.
- **Rate limits.** The login routes are limited per client IP (default
  `5/minute`) and per account. The client IP is the TCP peer, or the
  `X-Forwarded-For` value only when the peer is a trusted proxy listed in
  `NETMAPPER_FORWARDED_ALLOW_IPS`. The bundled frontend nginx replaces any
  `X-Forwarded-For` header from the client with the address it sees, so a
  client cannot pick its own rate-limit bucket. Other API requests are
  limited per user or per client IP (default `120/minute`).
- **Host header check.** The bundled nginx closes the connection for
  unknown `Host` values. It accepts IP addresses, `localhost` and names the
  operator adds, which blocks DNS rebinding.
- **Password reset links.** Reset emails are sent only when
  `NETMAPPER_BASE_URL` is set, and the link is built from that value, never
  from the request's `Host` header.
- **No API docs in production.** `/docs`, `/redoc` and `/openapi.json` are
  off when `NETMAPPER_ENV=production` (the release images set it).
- **Supply chain.** Python deps are hash-locked via pip-compile
  `--generate-hashes`; npm uses `npm ci --ignore-scripts` against a
  committed `package-lock.json` (sha512 integrity). CI runs Bandit, Trivy,
  CodeQL, pip-audit, npm audit, and Gitleaks. Each workflow header lists
  its triggers; see [.github/workflows/README.md](.github/workflows/README.md).

Deploy on a trusted, isolated management network. The next section lists
the gaps that are still open in this release.

---

## Known limitations in 0.1.0

These are open in this release. Each one is tracked for a later release.

- **Sentry is inactive.** The backend never starts the Sentry client, so
  `NETMAPPER_SENTRY_DSN` has no effect and no crash report is sent. The web
  app does not offer a crash-report option in this release.
- **Some organization settings are stored but not enforced.** The session
  idle and absolute timeouts, password maximum age, password history and
  the discovery subnet allowlist and blocklist are not applied. The web app
  hides them. Sessions end when the token expires
  (`NETMAPPER_JWT_EXPIRE_MINUTES`, or Settings > Advanced).
- **Rate-limit state is in memory.** The per-IP and per-user request
  limits (slowapi) keep their counters in the backend process. They reset
  on restart and are not shared between processes or replicas.
- **Some guards are per process.** The backend runs one uvicorn worker
  today, so one process sees every request. These guards keep their state
  in that process and would not be shared if you ran more workers or
  replicas:
  - the per-account login back-off (it also resets on restart);
  - the network tool budget (at most 2 tool calls at a time, 1 per user);
  - the first-admin setup code: each process writes a new code at startup,
    so with several processes only the last code printed works.
- **Account lockout can be used to lock out a user.** After 5 failed
  sign-ins for one username within 15 minutes, the username is locked for
  30 seconds, doubling with each further failure up to 15 minutes. Anyone
  who knows a username can keep that account locked this way. A backend
  restart clears every lock; an admin can clear one account with
  `POST /admin/users/{user_id}/unlock`.
- **The channel test rate limit is per client IP.**
  `POST /notification-channels/{id}/test` allows 10 calls a minute per
  client IP, across all channels. It is not counted per user.
- **SMTP DNS-rebinding window.** Before it sends an email, the backend
  resolves the SMTP host and checks every address against the outbound
  policy. The SMTP client then resolves the name again to connect. A DNS
  answer that changes between the two lookups is not caught. Webhook
  channels connect only to the checked address and do not have this gap.
- **SMTP STARTTLS does not verify the server certificate.** With "Use TLS"
  on, the connection is encrypted, but the backend does not check the
  certificate or the host name (Python `smtplib` default). An attacker on
  the path to the SMTP server can read the mail and the SMTP password.
  Use an SMTP relay on a trusted network.
- **Helm chart and Terraform modules are beta.** They are not tested on
  real clusters or clouds yet, and CI does not exercise them. Docker
  Compose is the supported install.
- **No refresh tokens.** Users sign in again when the session token
  expires.

---

## Supply chain

See [docs/SUPPLY_CHAIN_SECURITY.md](docs/SUPPLY_CHAIN_SECURITY.md) for the
full model. In brief: hash-locked lockfiles, `--ignore-scripts` installs,
digest-pinned Docker base images and GitHub Actions, and a release cooldown
on new dependency versions. Renovate (`.github/renovate.json`) waits at
least 14 days before it proposes an update: 21 days for patch and minor
updates and 30 days for majors. The Python locks are not updated by
Renovate. They are bumped by hand with `scripts/lock-deps.sh` and the
cutoff date in `backend/lock-cutoff.txt`, which must be at least 14 days
before the day you lock.
