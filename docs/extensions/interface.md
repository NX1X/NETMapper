# Extension interface version "2"

> **Status: built for 0.5.0.**
> The interface itself is in `backend/netmapper/extensions.py`: names,
> manifest, context, loading order, kill switch and route checks. The on/off
> state is in `backend/netmapper/extension_state.py`. The admin routes and
> `GET /extensions` are in `backend/netmapper/extension_admin.py`. The
> "off" guards are in `extensions.py`, `notifications.py`, `scheduler.py`
> and `api_tokens.py`. Extension permissions are in the permission catalog
> and in `GET /admin/permissions`. The web UI seam is in
> `frontend/src/extensions/`. The test helper is in
> `backend/netmapper/testing.py`. The admin page is
> `frontend/src/pages/ExtensionsAdmin.tsx` (Settings > Admin > Extensions).
> Names, fields and behaviour can still change before the 0.5.0 release.

This page is for people who write first-party extensions for NETMapper
Core. It describes the Python interface, the manifest, how Core loads an
extension, and what "on" and "off" mean. Administrators: see the
[administrator guide](admin.md).

Why first-party extensions run in process, and outside tools run in their
own container: see
[ADR 0001](../decisions/0001-extensions-in-process-outside-tools-in-container.md).

The manifest schema is in [manifest.schema.json](manifest.schema.json).
The version rules are in [Versioning and support](../release/versioning.md#the-extension-interface).

---

## Rules that do not change

- **Extensions add, never replace.** A registry refuses a name that Core
  already provides.
- **Security stays in Core.** Sign-in, permissions, the audit log and
  encryption belong to Core. An extension uses them. It does not replace
  them.
- **Deny by default.** Core loads only allowlisted distributions. The
  allowlist is empty by default.
- **Fail closed.** An enabled extension that fails to load stops startup.
  An extension that is off does not.

---

## Names

Interface version "2" renames the plugin names. The old names stay as
aliases for the 0.5.x releases only.

| New name | Old name (alias in 0.5.x) |
|---|---|
| Entry point group `netmapper.extensions` | `netmapper.plugins` |
| Base class `Extension` | `Plugin` |
| `EXTENSION_API_VERSION` | `PLUGIN_API_VERSION` |
| `NETMAPPER_EXTENSION_ALLOWLIST` | `NETMAPPER_PLUGIN_ALLOWLIST` |

- Core reads both entry point groups in 0.5.x. An entry point in
  `netmapper.plugins` logs a deprecation warning.
- Core accepts both allowlist variables. Both take distribution names,
  comma-separated.
- Either way, Core loads only extensions for interface "2". An extension
  for interface "1" stops startup, as a wrong version does today.
- `Extension` has no `edition` attribute. Interface "1" had one. It is
  removed.

---

## The Extension class

An extension package advertises one object in the `netmapper.extensions`
entry point group:

```toml
[project.entry-points."netmapper.extensions"]
demo-export = "demo_export.extension:extension"
```

That object subclasses `netmapper.extensions.Extension`. Every hook is
optional. Each hook gets one context object, `ctx`, instead of the raw
`app` and `scheduler` that interface "1" passed.

| Hook | When Core calls it |
|---|---|
| `register(ctx)` | At load, in `requires` order. Register channel kinds, formats, permissions and other items here. |
| `setup_app(ctx)` | After all extensions are registered. Add routers here. |
| `on_startup(ctx)` | When the app starts. Add scheduled jobs here. |
| `on_shutdown(ctx)` | When the app stops. |

Core calls `setup_app`, `on_startup` and `on_shutdown` only for extensions
that are loaded.

### The context object

| Member | What it does |
|---|---|
| `ctx.include_router(router)` | Adds a FastAPI router. Core checks that every route is under the extension's route prefix and has a declared permission. |
| `ctx.add_job(func, id, **trigger)` | Adds a job to Core's scheduler. Core names it `ext.<id>.<job>` and wraps it, so it runs only while the extension is on. |
| `ctx.audit(db, action, ...)` | Writes an audit row through Core's `write_audit`. Core adds the prefix `ext.<id>.` to the action. |
| `ctx.register_*` | The Core registries, for example notification channel kinds, audit export formats, token scopes, permissions, secrets providers and the scheduler coordinator. An extension may register only what its manifest declares. |

An undeclared registration is refused, and the extension does not load.

The `ctx.register_*` members are `register_notification_channel`,
`register_audit_export_format`, `register_token_scopes`,
`register_permissions`, `register_secrets_provider` and
`register_legal_acceptance_hook`. `ctx.set_scheduler_coordinator` and
`ctx.disable_update_check` follow the same rule.

These checks catch mistakes and keep the contract. They are not a sandbox:
an extension runs in Core's process.

### Core modules an extension may import

An extension may import only these Core modules and names:

- `netmapper.extensions`
- `netmapper.database`: `Base`, `get_db`, `EncryptedString`,
  `EncryptedJSON`, and the models `User`, `Role`, `RolePermission`,
  `AuditLog`, `LegalDocument` and `LegalAcceptance`
- `netmapper.auth`: the `require_*` dependencies
- `netmapper.audit`
- `netmapper.outbound`
- `netmapper.redaction`

Other Core modules are internal. They can change in any release.

### Middleware

Core refuses `app.add_middleware` from an extension. An extension that needs
to act on its own requests uses router dependencies. Core also refuses
routes, exception handlers and dependency overrides that an extension adds to
the app without `ctx.include_router`. An extension therefore cannot gate,
block or change Core routes.

---

## The manifest

Each extension ships a file `netmapper-extension.toml` in its wheel. Core
reads it from the installed distribution's file list with
`importlib.metadata`. Core does not import the package to read it. An
extension that is off therefore never runs code after a restart.

The JSON Schema is [manifest.schema.json](manifest.schema.json). It
describes the TOML file after parsing.

Example:

```toml
id = "demo-export"
name = "Demo export"
summary = "Exports the audit log in a demo format."
version = "1.0.0"
interface = "2"
requires = []
critical = false
default_enabled = false
min_core_revision = "0066_extension_modules"

[provides]
route_prefixes = ["/admin/ext/demo-export/"]
permissions = [
  { key = "demo-export:run", description = "Run a demo export" },
]
audit_formats = ["demo"]
jobs = ["nightly"]
table_prefix = "ext_demo_export_"
ui = false

[data]
reads = "The audit log."
sends = "Nothing. Files are written for download only."
```

### Fields

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | Lower case letters, digits and single hyphens, starting with a letter, at most 39 characters. Used in routes, job ids, audit actions and the table prefix. |
| `name` | yes | Short name for the admin page. |
| `summary` | no | One line for the admin page. |
| `version` | yes | The extension's own version, for example `1.0.0`. |
| `interface` | yes | The extension interface version. Must be `"2"`. |
| `requires` | no | Ids of the extensions this one needs. Sets the load order and the on/off dependencies. Default: none. |
| `critical` | no | `true` for a secrets provider or a scheduler coordinator. See [Critical extensions](#critical-extensions). Default: `false`. |
| `default_enabled` | no | `true` if the extension also starts on when a fresh install first sees it. See [First sight](#first-sight). Default: `false`. |
| `min_core_revision` | only with migrations | The oldest Core Alembic revision the extension's migrations need. Core checks it before it runs them. |
| `migrations` | only with migrations | The Alembic `versions` directory, relative to the install location, for example `demo_export/migrations/versions`. Needs `min_core_revision` and `provides.table_prefix`. Do not override `migration_paths()`. |
| `provides.route_prefixes` | no | Must be `/admin/ext/<id>/`, `/ext/<id>/` or both. |
| `provides.permissions` | no | A list of `{key, description}`. Each key starts with `<id>:`. |
| `provides.token_scopes` | no | Token scope names the extension adds. |
| `provides.channel_kinds` | no | Notification channel kinds the extension adds. |
| `provides.audit_formats` | no | Audit export formats the extension adds. |
| `provides.secrets_providers` | no | Secrets provider names the extension adds. Needs `critical = true`. |
| `provides.scheduler_coordinator` | no | `true` if the extension sets the scheduler coordinator. Needs `critical = true`. |
| `provides.legal_acceptance_hook` | no | `true` if the extension adds a legal acceptance hook. Default: `false`. |
| `provides.disable_update_check` | no | `true` if the extension turns off Core's update check. Default: `false`. |
| `provides.jobs` | no | Short names of the scheduled jobs. Core names them `ext.<id>.<job>`. |
| `provides.table_prefix` | only with tables | `ext_<id with underscores>_`. Every table of the extension starts with it. |
| `provides.ui` | no | `true` if the extension ships UI pages. Default: `false`. |
| `data.reads` | no | What data the extension reads, in plain words. Shown on the admin page. |
| `data.sends` | no | Where the extension sends data, in plain words. Shown on the admin page. |

The `[data]` text prepares the consent screen planned for outside tools
in 0.6.0. Core never sends it in telemetry.

Route permissions are not in the manifest. Each extension declares them in
Python, with the same shape as Core's `ROUTE_PERMISSIONS`. See
[Routes](#routes).

---

## Loading order

1. Core lists the entry points and keeps only allowlisted distributions.
2. Core reads each manifest. It checks `interface`, `id` and the other
   fields.
3. Core skips every extension named in `NETMAPPER_EXTENSIONS_DISABLED`
   (comma-separated ids), and every extension that requires a skipped one.
   See [Kill switch](#kill-switch). A `requires` cycle or a missing required
   extension among the rest is an error.
4. Core reads the on/off state from its `extension_modules` table. If the
   database is not ready, Core imports no extension. See
   [When the database is not ready](#when-the-database-is-not-ready).
5. Core imports the extensions that are on, in `requires` order, and calls
   `register(ctx)`. It checks every registration against the manifest. An
   extension that is on but requires one that is off is not imported, and
   Core logs a warning.
6. Core calls `setup_app`, `on_startup` and `on_shutdown` for the loaded
   extensions only.

### When the database is not ready

- **No `extension_modules` table** (the migrations have not run): Core logs
  a warning and starts without extensions. Restart Core after the
  migrations.
- **Any other database error:** Core imports no extension. The app startup
  then stops with an error, so that a passing error cannot start Core without
  an extension that is on. A restart reads the state again.
- **The Alembic environment** never imports an extension to migrate it. It
  reads the manifests only.

### Kill switch

`NETMAPPER_EXTENSIONS_DISABLED=<id>,<id>` works in production. The
extensions it names are not imported, not registered and get no routes.
They do not stop startup. Their migrations still run (from the manifest's
`migrations` directory). Core writes the audit action
`extension.killed_by_env`. An extension whose manifest has no readable `id`
cannot be named here; remove its distribution from the allowlist instead.

The old `NETMAPPER_DISABLE_PLUGINS` stays a test-only switch. It works only
with `NETMAPPER_TESTING=1`.

### First sight

The first time Core sees an extension, it stores a state for it:

- **Fresh install** (the `users` table was empty when the Core migration
  ran): the extension starts off, unless its `default_enabled` is `true`.
- **Upgraded install** (the `users` table had rows): the extensions that
  Core finds at its first start after the upgrade start on. Core then treats
  the install like a fresh one. An extension that you add later starts off,
  unless its `default_enabled` is `true`. That first start counts also if it
  finds no extension.
- `NETMAPPER_EXTENSIONS_ENABLED=<id>,<id>` turns extensions on, on first
  sight only. After that, the stored state counts.

At each start, Core also records the version, interface and manifest hash of
every installed, allowlisted extension, killed ones too.

---

## Turning an extension on or off

- **Off acts at once**, through guards in Core. At the next restart, Core
  no longer imports the extension's code.
- **On acts at the next restart.** A running app cannot add routers and
  registrations safely in every worker.
- The admin routes return `restart_needed` for the worker that answers. The
  admin page, which is in progress, is to show it.
- Core never restarts itself. It never uses the Docker socket.
- Only an admin with a web session and a valid CSRF token can turn an
  extension on or off. API tokens cannot, not even admin tokens. A leaked
  token must not turn on code that can reach credentials.

### What "off" means

| Area | Effect of "off" |
|---|---|
| Routes | A Core guard on `/ext/<id>/` and `/admin/ext/<id>/` returns 404 with code `extension_off` at once. After a restart, the routes are not mounted. |
| Tables | Kept, with their data. Migrations still run, so turning the extension on later needs no schema step. Core does not read them. |
| Scheduled jobs | The job wrapper skips runs at once. Core removes the `ext.<id>.*` jobs from the scheduler. At restart they are not added. |
| Registries | Core skips the channel kinds, formats and other items of extensions that are off. Existing channels of such a kind stay in the database. Deliveries are skipped with a logged reason, and alert deliveries record `extension_off`. A new channel of such a kind is refused as an unknown kind. |
| Permissions | The keys stay in the role assignments, but no route checks them. |
| Token scopes | Scopes of an extension that is off are dropped from a token's effective scopes, so the token fails safe to read-only. |
| UI | Core hides pages, navigation items, settings tabs and other UI parts of extensions that are off. The backend guards are the real control. The UI only hides. |

With several workers, each worker caches the state for up to 30 seconds.
The worker that served the change clears its cache at once. So "off"
reaches every worker within about 30 seconds.

### Critical extensions

A secrets provider or a scheduler coordinator cannot change while the app
runs. Core refuses "off" while the configuration uses it. Examples:
`NETMAPPER_SECRETS_PROVIDER` names the extension's provider, or
`NETMAPPER_ACTIVE_ACTIVE_ENABLED` is true for the coordinator. The refusal
says what to change first.

A scheduler coordinator decides where scheduled jobs run, not what runs.
Core still owns scan scheduling.

### Dependencies

- Core refuses to turn off an extension that another enabled extension
  requires.
- Core refuses to turn on an extension whose required extensions are off.

---

## Routes

- Admin routes live under `/admin/ext/<id>/`. The admin IP allowlist
  already covers `/admin`.
- Routes for other signed-in users live under `/ext/<id>/`. A route that
  needs admin must use `/admin/ext/<id>/`, not `/ext/<id>/`.
- Each extension declares its route permissions in Python, with the same
  shape as Core's `ROUTE_PERMISSIONS`, in the `route_permissions` attribute
  of its class. A value is a permission key, `admin` or `user`.
  `ctx.include_router` refuses a route that is not declared, or whose
  dependencies check something else.
- A permission key must be one of the extension's own or a Core key.
- Public routes (no sign-in) and WebSocket routes are refused for
  extensions.
- Every `POST`, `PUT`, `PATCH` and `DELETE` route needs
  `Depends(require_csrf)`, as Core routes do.
- `GET /admin/permissions` lists the routes of extensions that are on next
  to Core routes. `route_extensions` gives the extension id of each.
- The web frontend's reverse proxy forwards `/ext/` to the backend.
  `/admin/ext/` is covered by `/admin`.

To check these rules in your own tests, see
[Testing your extension](#testing-your-extension).

### Core routes for extensions

The fields and refusals are in the
[API reference](../api/reference.md#extensions).

| Route | Who | Token | Audit |
|---|---|---|---|
| `GET /admin/extensions` | admin | read token allowed | none |
| `GET /admin/extensions/{ext_id}` | admin | read token allowed | none |
| `POST /admin/extensions/{ext_id}/enable` | admin, CSRF | web session only | `extension.enabled` or `extension.enable_refused` |
| `POST /admin/extensions/{ext_id}/disable` | admin, CSRF | web session only | `extension.disabled` or `extension.disable_refused` |
| `GET /extensions` | signed-in user | read | none. Returns the enabled ids and versions for the UI. |

---

## Web UI

The frontend build decides which UI parts exist. The server decides which of
them are on.

- A build adds `frontend/src/extension-ui/index.tsx`. Its default export is an
  `ExtensionUiManifest[]`. Without that file, the list is empty.
- The `id` of each manifest equals the backend extension id.
- A manifest holds `features`, `pages`, `navItems`, `settingsTabs`,
  `headerWidgets`, `gates`, `commands`, `aboutRows` and
  `aboutDialogSections`. The types are in `frontend/src/extensions/types.ts`.
- Core code reads the parts only through the `useExtensions()` hook. It
  returns the merged parts, `status` and `hasFeature(name)`.
- The hook returns a part only while `GET /extensions` lists its `id`.
- It fails closed. While the request is pending, or after it fails, it
  returns no parts.
- The hook asks once per signed-in session. A user sees a change after a
  reload or a new sign-in.

The UI only hides. The backend guards are the real control.

---

## Testing your extension

Call `netmapper.testing.assert_extension_routes` from your own test suite.
It applies the [route rules](#routes). It also reports a `route_permissions`
entry that has no route. It needs no database. Your tests may import
`netmapper.testing` and `netmapper.extension_manifest.parse_manifest`.

```python
from pathlib import Path

from netmapper.extension_manifest import parse_manifest
from netmapper.testing import assert_extension_routes

from demo_export.extension import extension


def test_routes():
    manifest = Path("demo_export/netmapper-extension.toml").read_bytes()
    assert_extension_routes(extension, parse_manifest(manifest))
```

The function runs `setup_app()` only, on a copy of the object, and collects
the routers. It does not call `register()`, so it does not check your
registrations. It raises `AssertionError` with a list of all problems.

---

## Permissions and audit

Permissions and the audit log stay in Core.

- An extension registers its permissions with `ctx.register_permissions`.
  Each key starts with `<id>:`. While the extension is on, Core adds the
  keys to the catalog that the role editor reads
  (`GET /admin/rbac/permissions`). Admin has every key, as for Core keys.
- A role keeps the keys of an extension that is off or removed. Code that
  saves a role cannot add such a key.
- An extension writes audit rows through `ctx.audit`. The action is
  `ext.<id>.<verb>`. The row lands in the caller's transaction, as with
  Core's `write_audit`.
- Core never audits event payloads or secrets.

Core writes these audit actions itself:

| Action | When |
|---|---|
| `extension.first_seen` | Core sees an extension for the first time. |
| `extension.enabled` | An admin turns an extension on. |
| `extension.disabled` | An admin turns an extension off. |
| `extension.enable_refused` | Core refuses "on", for example because a required extension is off. |
| `extension.disable_refused` | Core refuses "off", for example for a critical extension in use. |
| `extension.killed_by_env` | `NETMAPPER_EXTENSIONS_DISABLED` names the extension. |

System actions use the actor name `system`.

---

## Migrations

Each extension keeps its own Alembic history, with its own base revision.
Alembic stores the extension's migration state in its own version table,
`alembic_version_ext_<id>` (the id with underscores in place of hyphens).

1. Core upgrades its own schema to its head first.
2. Core checks `min_core_revision` for each installed extension.
3. Core then upgrades each installed extension's history, with its own
   version table.

Why a separate version table: if an install removes an extension, Core's
own `alembic_version` table must not hold a revision that Alembic can no
longer find. Otherwise Core would refuse to start. With separate tables,
an install can remove an extension and add it back later.

- Every table of an extension starts with its `table_prefix`
  (`ext_<id with underscores>_`).
- The database self-check skips `ext_` tables and the
  `alembic_version_ext_*` tables.
- Core runs the migrations of installed extensions even when they are off.

---

## `/capabilities`

`GET /capabilities` stays public and keeps API version 1.

- `edition` is always `"core"`. **It is deprecated** and goes away at the
  next API version change. Do not use it to detect features.
- `plugin_versions` lists the enabled extensions only.
- `features` stays as it is.

To see which extensions are on, use `GET /extensions`.
