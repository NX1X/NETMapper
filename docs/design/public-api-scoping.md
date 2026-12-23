# Public API Scoping

**Status: discussion document for the versioned public API planned for
v1.0 (see [ROADMAP.md](../../ROADMAP.md)).**

This document was written before API tokens existed. Since then, Core has
shipped part of it:

- Option C (hybrid): the web app uses the cookie session, and scripts use
  API tokens as `Authorization: Bearer` on the same routes
  (`/admin/api-tokens`). See [../api/getting-started.md](../api/getting-started.md).
- Core tokens carry a coarse `read` or `write` scope. A `read` token may
  call only GET, HEAD and OPTIONS. A `write` token may call every method.
  Core has no finer scopes for each endpoint.
- An API rate limit (`NETMAPPER_API_RATELIMIT`, `120/minute`) covers
  requests with an API token, per token. Web sessions are not limited by
  it.
- A `read` token cannot run the `/tools/*` probes, and service users let a
  token act with a non-admin role (0.2.0).

The versioning, stability and deprecation questions below are still open.
They are for the maintainer to answer before the public API is declared
stable. Sections that describe the "current" state reflect the time of
writing.

---

## Who is the public API for?

Before deciding what to expose, decide who is asking:

| Audience | What they want |
|---|---|
| Operator scripting | Pull device/switch inventory into Ansible, Salt, Netbox, or a custom CMDB via cron or event-driven scripts. Read-only is usually enough. |
| Inventory pull tools | A stable, paginatable `GET /devices` and `GET /switches` endpoint with predictable fields and cursor-based pagination. |
| SOC / SIEM integration | Push: NETMapper already pushes via notification channels. Pull: the SOC wants to query open alerts, recent scan history, or device history on demand. |
| OSS contributors | They hit the same endpoints the SPA uses. A public API is mostly about stability guarantees and auth tokens rather than new endpoints. |

The current SPA already calls every endpoint the operator would want to
script. The question is not "what new endpoints to add" but rather "which
existing endpoints get a stability guarantee and a convenient auth path."

---

## Surface area decision matrix

For each endpoint, answer: stable enough to publish? (Y = yes, candidate for
v1 public surface; N = internal, may change; ? = needs review)

| Endpoint | Description | Publish candidate |
|---|---|---|
| `GET /switches` | List all switches with pagination | Y |
| `GET /switches/{id}` | Single switch detail | Y |
| `GET /devices` | List devices (paginated, filterable) | Y |
| `GET /devices/{id}` | Single device detail | Y |
| `GET /devices/{id}/history` | Device change-event history | Y |
| `GET /scans` / `GET /scans/{id}` | Scan list and detail | Y |
| `POST /scan` | Trigger a manual scan | Y (with rate-limit caveat) |
| `GET /alerts` | Open alert list | Y |
| `GET /alerts/{id}` | Single alert detail | Y |
| `GET /notification-channels` | Channel list | ? (leaks config) |
| `POST /notification-channels/{id}/test` | Send test notification | N (operator action) |
| `GET /scan-schedules` | Schedule list | Y |
| `POST/PUT/DELETE /switches` | Switch CRUD | Y (write scopes) |
| `GET /topology` | Topology graph data | ? (format may change) |
| `GET /history` | Global device history feed | Y |
| `/admin/**` | User management, RBAC, audit log | N (admin only, keep internal) |
| `GET /metrics` | Prometheus exposition format | Y (separate scrape token) |

The items marked `?` need discussion. Notification channel config leaks
encrypted-at-rest secrets in plaintext after decryption; listing channels
in a public API either strips sensitive fields or requires careful scoping.
The topology endpoint format is driven by react-flow and may change.

---

## Token model

### Option A - Extend the existing cookie/JWT session

The SPA today uses an HttpOnly `access_token` cookie. Scripts can log in
via `POST /auth/login/json` to get a JWT, then pass it as a cookie on
subsequent requests. This works today with no code change.

Downsides:
- JWTs expire (default 60 minutes, configurable). Scripts must re-authenticate.
- The token is scoped to the full logged-in user permissions; no fine-grained
  scope per token.
- Sharing a user session credential between a human operator and a script is
  bad hygiene.

### Option B - Long-lived API tokens with scopes

A new `api_tokens` table (one already exists at `backend/netmapper/api_tokens.py`).
Each token has a set of scopes (e.g. `devices:read`, `switches:read`,
`scan:trigger`). The bearer presents `Authorization: Bearer <token>`.

Upsides:
- Tokens do not expire on a short interval; the operator rotates on demand.
- Each script gets the minimum scope it needs.
- Audit log rows can attribute actions to the token name/description rather
  than the operator's personal account.
- Revocation is per-token (no need to rotate the operator's password).

Downsides:
- Requires `api_tokens.py` to be promoted from its current state to a
  production-ready surface (token hashing, admin CRUD endpoints, scope
  enforcement middleware).
- The existing `api_tokens.py` module needs a review before relying on it
  for a public surface.

### Option C - Hybrid (session for SPA, tokens for scripts)

Keep cookie auth for the SPA; add bearer token auth accepted on the same
routes. Middleware checks cookie first, then `Authorization: Bearer`.

This is the most operator-friendly path because neither path is deprecated,
but it adds code surface.

**Recommendation for discussion:** Option B (long-lived scoped tokens) is the
right direction for a scriptable public API. Option A is available today for
operators who accept its limitations. Option C is the likely landing point
if both are needed.

---

## Rate-limit model

Two questions:

1. **Per-token vs per-user?** Per-token is more useful: a single operator can
   have multiple tokens with different limits (a low-rate CMDB-sync token vs
   a higher-rate alerting bridge). Per-user is simpler to implement.

2. **What limits?** The current slowapi rate limiter is only on login
   endpoints. Read endpoints are unthrottled. A public API needs explicit
   rate limits to protect the backend during inventory pulls.

Suggested starting point for discussion:
- Read endpoints: 300 req/min per token.
- Write endpoints (`POST /scan`, switch mutations): 60 req/min per token.
- Prometheus scrape (`GET /metrics`): separate scrape token, unthrottled.

These numbers are placeholders. The maintainer should decide based on the
expected script frequency and switch count.

---

## Versioning

### Option A - Path namespace `/api/v1/...`

All public endpoints are duplicated (or proxied) under `/api/v1/`. The
unversioned paths remain and serve the SPA. When a breaking change is made,
`/api/v2/` is added and `/api/v1/` is deprecated with a sunset header.

Upside: clear, widely understood.
Downside: doubles the routing table; changes to shared business logic must
be mirrored or refactored.

### Option B - Single namespace, stability declaration

No path change. All current paths (`/switches`, `/devices`, etc.) are the
public surface. Stability is declared via a documented "stable" list (this
document). Breaking changes require a deprecation notice and a grace period.

Upside: no routing duplication; the SPA and scripts use the same paths.
Downside: harder to make breaking changes; requires discipline on schema
evolution.

### Option C - Response versioning via `Accept` header

`Accept: application/vnd.netmapper.v1+json`. No path change. Different
versions return different response shapes for the same resource.

Downside: complex to implement and test; few API clients actually use it
in practice.

**Recommendation for discussion:** Option B for v1 (single namespace, stable
list declared). If a breaking change is needed before v2.0.0, use a sunset
header and a 90-day deprecation window. Revisit versioned paths at v2.

---

## Deprecation policy template

When an endpoint or field is scheduled for removal:

1. Add a `Deprecation: true` and `Sunset: <RFC7231 date>` header to the
   response.
2. Update this document and `CHANGELOG.md` with the deprecation notice.
3. Keep the endpoint alive for the full grace period (see below).
4. Remove after the sunset date; bump the major version if removing a
   previously-stable endpoint.

---

## Stability windows

| Stability level | Minimum notice before breaking change |
|---|---|
| Stable (listed in public docs) | 1 year |
| Beta (marked in docs as beta) | 90 days |
| Internal (not documented) | No notice required |

A "breaking change" for this purposes is:
- Removing a field from a response body.
- Changing a field's type.
- Removing an endpoint.
- Changing an endpoint's required parameters.

Adding optional fields, adding new endpoints, and relaxing validation are
not breaking changes.

---

## Questions for the maintainer to answer

The following questions must be answered before any public API code is written:

1. **Who is the primary consumer?** Operator scripts only, or will third
   parties (integrators, customers) consume the API? The answer changes the
   stability commitment significantly.

2. **Token model choice?** Option A (existing JWT, expire-and-reauth), B
   (long-lived scoped tokens), or C (hybrid)?

3. **Scope granularity?** The current RBAC permission keys
   (`devices:read`, `switches:write`, etc.) are a natural scope set. Is
   that granularity sufficient, or do you need finer (e.g. per-VLAN scoping)?

4. **Versioning choice?** Option A (path namespace), B (single namespace
   with stability list), or C (content negotiation)?

5. **Stability window?** 90-day beta window before committing to a 1-year
   stability guarantee, or commit to 1 year from day one?

6. **Rate limits?** Confirm or revise the suggested per-token limits above.

7. **Notification channel listing in the public surface?** If yes, decide
   which config fields are stripped from the response (webhook URLs, secrets,
   API keys should not be readable via a `devices:read` token).

8. **Is `api_tokens.py` production-ready?** The module exists but needs a
   full review (token hashing, admin CRUD, test coverage) before it can back
   a public token auth path. Assign that review before committing to Option B.
