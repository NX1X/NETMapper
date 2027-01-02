# Contributing to NETMapper

Thanks for your interest in contributing. NETMapper is a full-stack web app:
a **FastAPI + SQLAlchemy 2.0 (PostgreSQL prod, SQLite tests)** backend and a
**React 19 + Vite + MUI 9** frontend. Python 3.13.

**Licensing:** NETMapper Core is free software under the
[AGPL-3.0-only](LICENSE). Before your first pull request can be merged you
sign the [Contributor License Agreement](CLA.md) - a bot comments on the pull
request with a one-click link, and you sign once for all future
contributions. You keep the copyright on your work. The CLA lets NX1X LAB
ship your contribution under the AGPL and also under other license terms.

**Where Core ends:** plugins hook into Core through
`backend/netmapper/extensions.py` and the frontend `src/extensions/`
manifest. Do not import any plugin package into Core. Core must run, and
pass its whole test suite, with no plugin installed. Feature requests that
fit Core are welcome; we will not move an existing Core feature into a
plugin.

This guide covers everything an external contributor needs: dev environment
setup, the quality gate, dependency rules, security expectations, and how to
open an issue or PR.

---

## Project reality (read this first)

NETMapper is pre-1.0 (`v0.1.0` is the first public release). Current state:

**What works:**

- HttpOnly cookie + CSRF double-submit auth on every mutating endpoint. JWT
  is no longer reachable from XSS. bcrypt + HIBP k-anonymity password check
  + force-rotation flow.
- Switch SSH credentials encrypted at rest via Fernet `EncryptedString`.
  Notification-channel configs (including webhook HMAC secrets and AI
  provider keys) encrypted at rest too. Loss of `NETMAPPER_ENCRYPTION_KEY`
  makes every stored secret unrecoverable; back it up alongside `pg_dump`.
- Async scan (`POST /scan` returns HTTP 202; `BackgroundTasks` worker walks
  switches; `GET /scans/{id}` polls progress; 409 concurrency lock).
- APScheduler scheduled scans.
- Multi-vendor SSH scanner factory (11 vendor scanners + an SNMP scanner +
  mocks); LLDP/CDP edge discovery; per-vendor interface details.
- Notification suite: email (SMTP), Slack, Teams, generic webhook (with
  HMAC signing), Telegram, Discord, Mattermost, PagerDuty and OpsGenie.
  Per-rule throttling + per-channel quiet hours + per-attempt
  `AlertDelivery` audit row.
- API tokens, TOTP 2FA, a Prometheus `/metrics` endpoint, and audit-log
  retention with a daily prune.
- Admin console (Users / Roles / Permissions / Audit Log / System tabs),
  role-gated.
- Network tools (DNS / Ping / Traceroute / Port Scan / MTU) with async
  persistent run history.
- DHCP visibility via a plugin factory (Kea, ISC dhcpd, MikroTik, Windows
  DHCP over SSH or WinRM).
- AI provider credential store (encrypted at rest) + chat-completion query
  loop via `POST /ai/query` (OpenAI-compatible providers, plus native
  Anthropic and Gemini adapters).
- Notify-only update check against the Docker Hub tags of the published
  backend image.
- slowapi rate limiting on auth login endpoints.
- Statistics page with inventory churn, vendor/OS breakdowns, and alert MTTR.

**Known gaps (do NOT claim these as shipped):**

- CORS allows no cross-origin requests in production unless you list the
  origins in `NETMAPPER_CORS_ORIGINS`. The release compose file does not
  pass that variable, so the stack is same-origin only.
- No Redis (planned - rate-limit storage and caching).
- No Celery (intentional - background work uses BackgroundTasks +
  APScheduler).
- No multi-tenant (single-tenant assumption throughout).
- The Helm chart and the Terraform modules are beta: not yet exercised on
  a real cluster or cloud account.
- The Playwright E2E suite (`frontend/e2e/`) has not yet run green in
  public CI.

ROADMAP.md and CHANGELOG.md are the canonical sources of truth.
Contributions that close known gaps are especially welcome.

---

## Development environment setup

```bash
git clone https://github.com/NX1X/NETMapper.git
cd NETMapper

# Lock check, hash-verified install and the backend tests (recommended first step)
bash scripts/dev-verify.sh
```

With no argument, `dev-verify.sh` runs `all`: it regenerates the Python
locks (needs PyPI access), installs them into a venv with
`--require-hashes`, and runs pytest on SQLite without the coverage gate.
Other modes: `test`, `test-pg` (Postgres testcontainer), `cov` (70%
coverage gate), `docker` and `frontend` (lint + build). See
`scripts/README.md`. The full output lands in `run-logs/`.

**Manual setup if you prefer step-by-step:**

```bash
# Backend (Python 3.13)
cd backend
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt -r requirements-dev.txt
uvicorn netmapper.main:app --reload     # http://localhost:8000

# Frontend (separate terminal)
cd frontend
npm ci --ignore-scripts
npm run dev                   # http://localhost:5173
                              # set VITE_API_URL=http://localhost:8000

# Or the whole stack from source via Docker Compose (app on port 5173)
docker compose -f docker-compose.dev.yml up -d --build
```

---

## The verify gate

Before opening a PR, run these checks and make them pass:

```
ruff check .          # Python lint (from backend/)
black --check .       # Python format check (from backend/)
pytest                # enforces >= 84% coverage
npm run lint          # ESLint (from frontend/)
npm run build         # tsc -b must pass (from frontend/)
npm test -- --run     # vitest (from frontend/)
```

CI runs these checks and more (mypy, security scans, CodeQL). A PR that
fails CI will not be merged.

---

## Scope of a change

Keep changes small and reviewable:

- **Disjoint ownership.** Each PR should touch a clear, bounded set of
  files. Avoid "while I was in there" edits to files outside your PR's
  stated scope.
- **Additive, not destructive.** Add or modify within scope. Do not
  reformat, rewrite, or mass-delete code outside your change. Removing
  behavior requires explicit justification in the PR description.
- **Shared files are serialized.** `backend/netmapper/main.py`, `backend/netmapper/database.py`,
  `frontend/src/services/api.ts`, `frontend/src/App.tsx`,
  `frontend/src/components/Layout.tsx`, `CHANGELOG.md`, and `ROADMAP.md`
  are high-contention files. Keep changes to them minimal and clearly
  motivated.

---

## Quality checks

**Backend:**

```bash
cd backend
ruff check .
black --check .
pytest                        # pytest.ini enforces >= 84% coverage
```

**Frontend:**

```bash
cd frontend
npm run lint
npm run build                 # tsc -b must pass
npm test -- --run             # vitest
```

All CI checks (tests, lint, security scans, CodeQL) must pass before merge.

---

## Code standards

- **Backend:** Python 3.13 (locked under cp313). Type hints on new public
  functions. Black + Ruff. Pydantic v2 (`model_config = ConfigDict(...)`,
  not `class Config:`). `backend/pytest.ini` promotes
  `PydanticDeprecatedSince20` from `main`/`auth` to errors.
- **Frontend:** TypeScript strict. ESLint clean. No `any` in new code.
  Vitest + @testing-library/react. MUI 9 with x-data-grid 9 +
  react-flow. Hash-routing via `useHashRoute` (no router dep).
- **Tests:** Required for new features and bug fixes. The backend
  coverage gate is 84% (`backend/pytest.ini`). The gate only goes up:
  each PR that adds coverage raises it to just below the new total. A
  feature without tests will not be merged.
- **Adding a switch vendor:** new module under `backend/netmapper/scanners/`
  subclassing `BaseScanner`, registered with `ScannerFactory`. Mirror an
  existing scanner (e.g. `cisco_ios.py`) and add a mock scanner for
  offline tests. See `dev/lab/gns3-multivendor.md` for the proposed
  process to verify a scanner in a virtual lab.
- **Adding a frontend page:** new file in `frontend/src/pages/`, add to
  `useHashRoute.ts` `VALID_PAGES`, add to `App.tsx` `renderPage()` switch,
  add a nav entry in `Layout.tsx` (role-gated if admin-only). Always wrap
  primary action buttons in MUI `<Tooltip>` - tests query buttons by
  tooltip text via `getByRole('button', { name: /tooltip-title/i })`.

---

## Dependency hygiene (security-critical)

Every new dependency must pass the dependency audit in
[docs/security/DEPENDENCY-POLICY.md](docs/security/DEPENDENCY-POLICY.md)
before it is added to `requirements.in` or `package.json`:

1. Identify the latest stable version.
2. Verify no open CVE against that version (pip-audit / npm audit / OSV).
3. Check the license is on the allowlist in the policy (MIT, Apache-2.0,
   BSD and similar). GPL-3.0, AGPL-3.0 and SSPL dependencies are rejected.
4. Confirm the release is old enough for the cooldown. For Python, the
   lock only takes files uploaded before the cutoff in
   `backend/lock-cutoff.txt` (at least 14 days before the lock date).
   Renovate waits 21 days for patch and minor npm updates and 30 days
   for majors.
5. Regenerate the lockfile (`scripts/lock-deps.sh` or
   `npm install --package-lock-only --ignore-scripts`) and commit it.

**Hard block list:** `docs/security/COMPROMISED-PACKAGES.md` lists every
package known to be compromised (Shai-Hulud worm wave: ~150 npm + 2 PyPI).
Cross-check every install against this file before adding a dependency.

**Frontend security rules:**

- No `localStorage` / `sessionStorage` for tokens, passwords, API keys,
  or PII.
- No `dangerouslySetInnerHTML` from user or backend input without a vetted
  sanitiser.
- No global `window.X` exports.
- No `eval` / `new Function(string)`.
- Every polling `useEffect` MUST clean up the interval AND abort the
  in-flight fetch.

---

## CHANGELOG discipline

Every code change that modifies behavior must update `CHANGELOG.md` under
`[Unreleased]` before the PR is merged.

- Follow [Keep a Changelog](https://keepachangelog.com/en/1.0.0/) format.
- Use the correct category: Added, Changed, Deprecated, Removed, Fixed,
  Security.
- Security entries must note user impact and whether credential rotation or
  a forced re-deploy is required.
- CHANGELOG is append-only - never rewrite or delete an existing entry.

---

## Commit message style

Use [Conventional Commits](https://www.conventionalcommits.org/):

```
feat: add Cisco SG300 scanner
fix: correct ARP parsing for Comware 7
docs: rewrite deployment guide
ci: pin actions to commit SHAs
chore: bump dev dependencies
refactor: extract scanner base class helpers
test: add Nokia SRL recording fixture
```

Keep the subject line under 72 characters. Use the body for context when
the reason for the change is not self-evident.

---

## Opening an issue

Use the GitHub Issue Forms at
<https://github.com/NX1X/NETMapper/issues/new/choose>:

- **Bug report** - structured form; include the NETMapper version from
  `GET /capabilities` (`/api/capabilities` through the web app), your
  deployment mode, reproduction steps, and what you
  expected vs what happened.
- **Feature request** - describe the underlying problem first, then the
  solution you have in mind.

Please search existing issues before filing a new one.

---

## Reporting a security vulnerability

**Do NOT open a public issue for security reports.** See
[SECURITY.md](SECURITY.md) for the responsible-disclosure process.

In short: use GitHub Security Advisories at
<https://github.com/NX1X/NETMapper/security/advisories/new> or the contact
form at <https://nx1xlab.dev/contact>. You will receive
an acknowledgment within 72 hours.

---

## Pull request checklist

Before marking a PR ready for review:

- [ ] The checks in "The verify gate" pass locally.
- [ ] New behavior has tests (backend pytest and/or frontend vitest).
- [ ] Any new dependency has passed the dependency audit.
- [ ] New dependencies respect the cooldown.
- [ ] `CHANGELOG.md` has an entry under `[Unreleased]`.
- [ ] The PR description explains what changed and why.
- [ ] Breaking changes (API shape, env var, DB schema) are called out
  explicitly.
