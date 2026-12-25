# NETMapper E2E suite (Playwright)

Browser tests for NETMapper Core, run with `@playwright/test` (Chromium
only) against a live stack: the frontend at `PW_BASE_URL` and the backend it
proxies to. Every spec drives the real UI and, where it needs fixtures,
seeds and cleans them up through the REST API so the suite is re-runnable
against the same database.

## Prerequisites

- Node 26 (nvm) and the frontend dependencies:
  `cd frontend && npm ci --ignore-scripts`.
- The Chromium browser for Playwright: `npx playwright install chromium`
  (add `--with-deps` on a fresh Linux box).
- Docker Compose for the stack.

## Bring up the stack locally

From the repository root:

The suite runs against the contributor stack in `docker-compose.dev.yml`,
as `.github/workflows/e2e.yml` does. It builds from source and publishes the
frontend on port 5173 and the backend on port 8000.

```sh
# 1. Compose needs these interpolated; copy .env.example and fill them in,
#    or generate throwaway values the way .github/workflows/e2e.yml does.
cp .env.example .env            # POSTGRES_PASSWORD, NETMAPPER_JWT_SECRET,
                                # NETMAPPER_ENCRYPTION_KEY, ...
docker compose -f docker-compose.dev.yml up -d --build --wait

# 2. Wait for the backend.
curl -sf http://localhost:8000/ready

# 3. Read the one-time setup code. The backend prints it at startup while
#    no user exists, and prints a new one after each restart.
SETUP_CODE=$(docker compose -f docker-compose.dev.yml logs --no-log-prefix backend \
  | grep -o 'NETMAPPER SETUP CODE: [A-Za-z0-9_-]*' | tail -n 1 | awk '{print $4}')

# 4. Seed the first admin through the public bootstrap endpoint (409 if a
#    user already exists, so this is safe to re-run).
curl -sf -X POST http://localhost:8000/auth/bootstrap \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"ChangeMe-E2E-Bootstrap-2026!\",\"setup_code\":\"${SETUP_CODE}\"}"
```

The bootstrap password must satisfy the password policy (12+ characters,
not a common password). The value above is the one CI uses.

Three backend settings matter for the suite:

- `NETMAPPER_COOKIE_SECURE=false` when the frontend is served over plain
  `http://localhost` (the auth cookies are `Secure` otherwise).
- `NETMAPPER_LOGIN_RATELIMIT`: each test logs in through the UI and the
  backend sees every login from the proxy's address, so a tight limit such
  as `5/minute` will start returning 429 mid-suite. Use something like
  `100/minute` for the E2E stack.
- `NETMAPPER_SCAN_COOLDOWN_SECONDS=0` and `NETMAPPER_SCAN_USER_HOURLY_LIMIT=1000`:
  the scan specs trigger several manual scans in a row; the defaults
  (30 seconds, 30 per hour) answer 429 on the second one.

## Run

From `frontend/`:

```sh
export PW_BASE_URL=http://localhost:5173
export PW_TEST_USER=admin
export PW_TEST_PASSWORD='ChangeMe-E2E-Bootstrap-2026!'

npx playwright test                                   # whole suite
npx playwright test e2e/30-scan.spec.ts               # one file
npx playwright test --workers=1 --retries=0 --reporter=line
npx playwright test --headed --debug e2e/30-scan.spec.ts
npx playwright show-report                            # HTML report after a run
```

`--workers=1` is what CI uses and is the safest choice locally too: several
specs mutate shared state (switches, devices, users, the admin password).

### Environment variables

| Variable | Default | Purpose |
|----------|---------|---------|
| `PW_BASE_URL` | `http://localhost:5173` | Frontend origin. API calls in the specs go through it too, because the dev server and the nginx image proxy every API prefix to the backend (same-origin cookies). |
| `PW_TEST_USER` | `admin` | Login for the UI and for the API fixtures. Must be an admin. |
| `PW_TEST_PASSWORD` | `ChangeMe-E2E-Bootstrap-2026!` | Its password. `60-change-password` rotates it and rotates it back. |
| `ANTHROPIC_API_KEY` | unset | When set, `04-ai-chat.spec.ts` runs instead of being skipped. |
| `CI` | unset | Enables 2 retries and forces 1 worker (see `playwright.config.ts`). |

These are the names `.github/workflows/e2e.yml` exports; the same names work
locally.

## How login and overlays are handled

- `playwright.config.ts` points `globalSetup` at `e2e/global-setup.ts`.
  It logs in through the API once and calls `POST /me/welcome-seen`, so the
  first-run guide dialog does not open by itself and never covers the
  Dashboard. The guide's progress card on the Dashboard stays; it is not an
  overlay.
- `use.storageState` is `e2e/.auth/storage-state.json`. It carries no
  cookies (every spec exercises the real login form) but presets the
  localStorage flags that dismiss the per-page tours
  (`netmapper.tour_seen.<page>`).
  When a new page gains a tour, add its `netmapper.tour_seen.<page>` key
  there.
- `helpers/auth.ts` has the shared UI login (`loginAsAdmin`,
  `loginAndGoto`) and the field locators. The password field is anchored on
  `input[autocomplete="current-password"]` because the "Show password"
  toggle's accessible name also matches `/password/i`.
- `helpers/api.ts` is a small REST client for fixtures: cookie login plus
  the `X-CSRF-Token` double-submit header, mock-switch create/delete, scan
  start-and-wait, device listing.

## Selector conventions

- Navigate by hash (`/#/switches`, `/#/admin`, ...). The sidebar buttons'
  accessible names are their tooltip descriptions, not the visible label.
- Toolbar buttons wrapped in `Tooltip` take the tooltip text as their name
  ("Add a new switch to the inventory", "Add a new notification channel").
  When the tooltip wraps a `<span>` the button keeps its label
  ("Start Scan", "New schedule").
- Required MUI fields render the label as `Name *`, so match on a prefix
  (`getByLabel(/^name/i)`), never `/^name$/`.
- MUI `Select` is a `combobox`; open it and click a `role=option`.
  `selectOption()` only works on native `<select>`.
- DataGrid rows are `role=row` and their accessible name is the joined cell
  text, so `getByRole('row', { name: /switch-name/ })` scopes a row.
- Mock switch drivers (`device_type: "mock"`) never open SSH and produce
  fake devices per scan. All fixtures use them.

## Spec index

| File | Scenario |
|------|----------|
| `00-smoke.spec.ts` | `/` renders the login page; valid login reaches the Dashboard |
| `04-ai-chat.spec.ts` | AI settings Test Connection; chat reply with tool badge (skipped without `ANTHROPIC_API_KEY`) |
| `05-2fa-setup.spec.ts` | Enable 2FA shows provisioning URI + 10 backup codes; wrong code rejected; setup cancelled |
| `06-topology.spec.ts` | Canvas renders; `?q=` and `?vlan=` hash filters; Export menu + SVG download |
| `07-golden-path.spec.ts` | Day-1 walkthrough: login, Ctrl+K, add switch, detail page, scan, delete, logout |
| `10-login.spec.ts` | Form renders; bad credentials; good credentials; weak password rejected on Add User |
| `20-add-switch.spec.ts` | Add Switch dialog: opens, required-field validation, successful submit |
| `30-scan.spec.ts` | Start Scan -> 202 -> progress -> "Scan complete" -> Devices has rows |
| `40-devices-bulk-delete.spec.ts` | Select-all bulk bar; bulk delete removes rows; observation history survives (API) |
| `50-schedule-create.spec.ts` | Create a per-switch schedule; snackbar + row |
| `60-change-password.spec.ts` | Account menu; common password rejected; real rotation and restore |
| `65-credential-rotation.spec.ts` | Bulk "Mark rotated" flips the Cred. Rotation chip |
| `66-maintenance-window.spec.ts` | Create an active window (Alerts suppressed), listed by `/active`, delete |
| `67-audit-export-filters.spec.ts` | Action filter + "Download as CSV" yields only matching rows |
| `70-send-test-notification.spec.ts` | Channel types in the dialog; webhook channel + Send test round trip |
| `80-admin-console.spec.ts` | All 7 tabs render; create, disable, delete a user |
| `90-tools.spec.ts` | DNS / Ping / Traceroute / Port Scan / MTU kick off a run and settle |
| `95-visual-snapshots.spec.ts` | Full-page screenshots of 10 screens in light and dark, plus docs screenshots of a mock lab; no pixel assertions |
| `axe-a11y.spec.ts` | axe-core on the login screen and 11 routes, in light and dark; fails on critical/serious violations |

## Light and dark mode

`helpers/theme.ts` has `forceThemeMode(page, mode)`. It sets
`localStorage['theme-mode']` in an init script, before any page script
runs, so the app starts in that mode on every load in the test. The axe
spec and the visual snapshot spec run each screen once per mode.

## Visual snapshots

`95-visual-snapshots.spec.ts` writes one PNG per screen and mode to
`test-results/visual/<mode>-<page>.png` at a 1600x1000 viewport. The pages
are login, dashboard, devices, switches, switch-detail, topology,
statistics, alerts, settings and admin. Clocks, dates and relative times
("5 minutes ago") are masked.

The "docs screenshots" group writes `test-results/visual/docs-<name>.png`
for `docs/screenshots/`. It builds a mock lab of six switches, scans it and
fires one test alert, then captures the viewport with no masks. The screens
are dashboard (light and dark), devices, switches, topology, alerts,
Settings > Advanced, the first-run guide, the alert Why panel, the Ctrl+K
palette, a feature hint card, the inventory report and the Dashboard on a
390x844 phone. It removes the lab, the alert rule and the channel
afterwards.

The spec does not compare pixels. It fails only when a screen does not
render. CI uploads the folder as the `visual-snapshots` artifact (kept 14
days), so a theme change can be checked by eye. To make them locally:

```sh
npx playwright test e2e/95-visual-snapshots.spec.ts --workers=1
ls test-results/visual/
```

Switch detail has no hash URL. The spec opens it from the Switches grid
and uses an existing mock switch, or creates one and deletes it afterwards.

Removed specs: `01-login`, `02-add-switch` and `03-trigger-scan` were older
duplicates of `10-login`, `20-add-switch` and `30-scan` and were merged into
them. `08-license-flow` covered the license page, which does not exist in
Core.

## Writing a new spec

```sh
npx playwright codegen http://localhost:5173
```

Then replace the generated selectors with role/label based ones following
the conventions above, log in with `loginAsAdmin` / `loginAndGoto`, create
any fixtures through `helpers/api.ts`, and remove them in `afterAll`.
