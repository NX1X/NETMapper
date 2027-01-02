# Extensions: administrator guide

> For 0.5.0.

This page is for administrators of an install that has extensions. NETMapper
Core has no extensions of its own, and runs fully without them. If you write
an extension, read [the extension interface](interface.md).

## What an extension is

An extension is a Python package that you install next to Core. It adds
features, for example routes, scheduled jobs or notification channel kinds.
It does not replace Core features.

An extension runs inside the Core process. Core checks what it registers,
but these checks are not a sandbox. Install only extensions that you trust.

Core does not download extensions. Install one as its own documentation
says. Install a built wheel, not an editable install.

Each extension has an id, for example `demo-export`. The examples on this
page use that id. It is not a real package.

## Settings

| Variable | Value | Effect |
|---|---|---|
| `NETMAPPER_EXTENSION_ALLOWLIST` | Distribution (package) names | Only these packages can load. |
| `NETMAPPER_PLUGIN_ALLOWLIST` | Distribution names | The older name. Core reads both lists. |
| `NETMAPPER_EXTENSIONS_ENABLED` | Extension ids | These start on when Core sees them for the first time. |
| `NETMAPPER_EXTENSIONS_DISABLED` | Extension ids | The [kill switch](#the-kill-switch). |

Separate the values with commas. Core reads these variables from the
environment only.

The allowlist takes **distribution names**. The other two variables take
**extension ids**. The two can differ.

The allowlist is empty by default, so Core loads nothing. Core never imports
a package that is not on the list. It logs a warning that names it. Remove a
package from the list and Core no longer loads it.

### Docker Compose

The release `docker-compose.yml` passes the three variables from `.env` to
the backend.

1. Set the values in `.env`.
2. Run `docker compose up -d` to apply the values.

A plain `docker compose restart` does not apply a changed value.

For other install types, set the variables in the environment of the backend
process. If a separate job runs the migrations, give it the same values.

## The first start

Core stores an on or off state for each extension in its database. It sets
that state when it first sees the extension. It sees only extensions that are
installed and on the allowlist.

| Your install | Starting state |
|---|---|
| Fresh install | Off. |
| Upgraded install, extensions present at the first start after the upgrade | On. |
| Upgraded install, extensions that you add later | Off. |

A fresh install is one with no users when the database migration runs. An
upgraded install already has users.

Two things turn an extension on at first sight:

- Its manifest sets `default_enabled = true`.
- `NETMAPPER_EXTENSIONS_ENABLED` names its id.

`NETMAPPER_EXTENSIONS_ENABLED` has no effect after the first sight. After
that, the stored state counts.

The first start after an upgrade counts once, also if Core finds no
extension then.

A fresh install can need a secrets provider from an extension. In that case,
set `NETMAPPER_EXTENSIONS_ENABLED` before the first start.

## The kill switch

`NETMAPPER_EXTENSIONS_DISABLED` stops Core from importing the named
extensions. Use it when an extension breaks startup.

1. Set `NETMAPPER_EXTENSIONS_DISABLED=demo-export`.
2. Apply the value and restart the backend.

- Core also skips every extension that requires a named one.
- The kill switch does not change the stored state.
- The database migrations of the extension still run.
- Core writes the audit action `extension.killed_by_env`.
- The switch needs the id from the manifest. If Core cannot read the id,
  remove the package from the allowlist instead.

The kill switch does not check [critical extensions](#critical-extensions).
If you disable a secrets provider in use, Core logs a warning and uses the
`env` provider. If you disable a scheduler coordinator with active-active on,
every replica runs the scheduled jobs.

## Turn an extension on or off

You need the admin role, a web session and a CSRF token. API tokens cannot
turn an extension on or off, not even admin tokens.

**On** acts at the next restart. **Off** [acts at once](#what-off-means).

### In the web app

Only admins see this page.

1. Open **Settings > Admin > Extensions**.
2. Find the extension in the table. It shows the version, the state, what
   the extension adds and when it last changed.
3. Click the switch in its row.
4. Read the dialog. It says what happens to the extension's pages, jobs
   and data.
5. Click the button in the dialog to confirm.

If Core refuses, the page shows Core's reason. A "Restart needed" chip
shows that the change takes full effect at the next restart. Click the
details button (the "i" icon) in a row to see the manifest and the last
audit log entries of the extension.

### With the routes

1. Sign in and save the cookies:

   ```bash
   curl -c cookies.txt -X POST https://your-host/api/auth/login/json \
     -H "Content-Type: application/json" \
     -d '{"username": "admin", "password": "your-password"}'
   ```

2. If your account has 2FA on, complete the
   [second login step](../auth.md).
3. Read the CSRF token:

   ```bash
   CSRF=$(grep csrf_token cookies.txt | awk '{print $NF}')
   ```

4. Turn the extension off:

   ```bash
   curl -b cookies.txt -H "X-CSRF-Token: $CSRF" -X POST \
     https://your-host/api/admin/extensions/demo-export/disable
   ```

To turn it on, use `/enable` instead of `/disable`. Then restart the backend,
for example with `docker compose restart backend`.

Core never restarts itself.

### Dependencies

An extension can require other extensions. Core refuses with status 409
when:

- you turn on an extension while a required one is off,
- you turn on an extension that is not installed,
- you turn off an extension that another enabled extension requires, or
- you turn off a [critical extension](#critical-extensions) that is in use.

The response says what to change first.

### Audit actions

Each enable or disable call that reaches a known extension writes one row,
also when Core refuses it.

| Action | When |
|---|---|
| `extension.first_seen` | Core sees an extension for the first time. |
| `extension.enabled` | An admin turns an extension on. |
| `extension.disabled` | An admin turns an extension off. |
| `extension.enable_refused` | Core refuses "on". |
| `extension.disable_refused` | Core refuses "off". |
| `extension.killed_by_env` | The kill switch names an extension, at startup. |

## What "off" means

"Off" acts at once in the worker that served the change. Other workers follow
within about 30 seconds. At the next restart, Core no longer imports the
code of the extension.

| Area | Effect of "off" | Needs a restart |
|---|---|---|
| Routes | Paths under `/ext/<id>/` and `/admin/ext/<id>/` return 404 with code `extension_off`. | No. A restart also unmounts the routes. |
| Scheduled jobs | Runs are skipped, and Core removes the jobs. | No. Removed jobs come back only at a restart after "on". |
| Notification channels | Channels of its kinds stay in the database. Core skips their deliveries and logs the reason. Alert deliveries record `extension_off`. You cannot create a new one. | No. |
| Audit export formats | Core no longer offers its formats. | No. |
| API token scopes | Its scopes no longer count. The token keeps its other scopes. With none left, it can only read. | No. |
| Permissions | The keys stay in the roles, but no route checks them. | No. |
| Web app | Its pages, menu entries and other parts are hidden. Users see this after a reload or a new sign-in. | No. |
| Data | Core keeps its tables and data. Its database migrations still run. | No. |
| Secrets provider, scheduler coordinator | Core refuses "off" while the configuration uses it. | Yes. |

The backend guards are the real control. The web app only hides.

## Critical extensions

A critical extension is a secrets provider or a scheduler coordinator. It
cannot change while the app runs. Core refuses "off" while the configuration
uses it:

- `NETMAPPER_SECRETS_PROVIDER` names its secrets provider, or
- `NETMAPPER_ACTIVE_ACTIVE_ENABLED` is true and it is the scheduler
  coordinator.

To turn one off:

1. Change the named variable.
2. Restart the backend.
3. Turn the extension off.

## Check the state

Call `GET /admin/extensions` as an admin. A read API token is enough:

```bash
curl -H "Authorization: Bearer <token>" \
  https://your-host/api/admin/extensions
```

| Field | Meaning |
|---|---|
| `installed` | The package is installed and on the allowlist. |
| `enabled` | The stored state. |
| `loaded` | The worker that answered imported it. |
| `killed` | The kill switch names it. |
| `restart_needed` | A restart changes what is loaded, or brings back removed jobs. |

The [API reference](../api/reference.md#extensions) lists all fields.

To see who changed a state, open the **Audit Log** tab of the Admin page.
The backend log also names each extension that it loads or skips.

## Troubleshooting

### Startup stops with a database error

Core logs `The extension state could not be read`. Extensions are installed,
and the database returned an error. Core stops so that it does not start
without an extension that is on.

1. Check the database.
2. Restart the backend.

If the `extension_modules` table does not exist yet, Core starts without
extensions and logs a warning. Run the migrations, then restart Core.

### The allowlist was wrong at the first 0.5.0 start

An upgraded install turns on only what Core finds at that first start. If the
allowlist was missing or wrong, your extensions start off.

1. Correct `NETMAPPER_EXTENSION_ALLOWLIST`.
2. Set `NETMAPPER_EXTENSIONS_ENABLED` to the ids that must be on.
3. Apply the values and restart the backend.

This works for extensions that Core has not seen yet. For one that
`GET /admin/extensions` already lists, [turn it on](#turn-an-extension-on-or-off).

### An extension stops startup

An extension that is allowlisted, on and not disabled must load. Otherwise
Core does not start. The log names the extension and the reason.

- The log says that the distribution has no `netmapper-extension.toml`.
  You probably have an editable install. Install a built wheel.
- The extension uses another interface version. Install a build for your
  Core release.
- A required extension is not installed or not on the allowlist. Install it
  and add it to the allowlist.

To start Core without the extension, use the [kill switch](#the-kill-switch).
