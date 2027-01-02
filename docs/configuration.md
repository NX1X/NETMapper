# Configuration

All settings come from environment variables. See
[`.env.example`](../.env.example) for the full list. For the keys a new
install needs, see the
[minimal .env](install/docker-compose.md#minimal-env).

Most operational knobs below are also editable in **Settings > Advanced**
as an admin, so you do not have to edit `.env` to change them.
`GET /admin/settings` lists every one with its current value and where that
value came from.

From 0.3.0 the order is, highest first:

1. A value saved in the UI or through the API.
2. The variable in `.env`. It is the start value.
3. The built-in default.

The UI marks a field that `.env` sets. **Use .env value** deletes the saved
value, so the `.env` value applies again. The same order holds for the
telemetry switch and for audit log retention.

- `NETMAPPER_SETTINGS_ENV_LOCK` - defaults to off. Set it to `true` (or `1`,
  `yes`, `on`) to restore the order of 0.2.x: the `.env` value wins, and the
  UI shows that field read-only and refuses a change. Use it when
  configuration management owns these values. It is read from the
  environment only, never from the database. Restart the backend to apply
  a change.

The JWT secret, the encryption key and the database URL are never editable
in the UI.

## Database

- `DATABASE_URL` - SQLAlchemy URL the app runs with, for example
  `postgresql+psycopg://netmapper_app:pass@host:5432/netmapper`. Compose sets
  it to the runtime role `netmapper_app`, which can only read and write rows.
  When it is unset, the backend uses the file `sqlite:///./netmapper.db`,
  which is for local evaluation and development only. An in-memory SQLite URL
  is refused unless `NETMAPPER_ALLOW_SQLITE=true` (the test suite sets it).
- `DATABASE_MIGRATION_URL` - URL of the owner role `netmapper_owner`, used
  only by the container entrypoint to run the schema migrations. The web
  server never sees it. When it is unset, migrations use `DATABASE_URL`.

## Secrets and environment

- `NETMAPPER_JWT_SECRET` - required in production; HS256 signing key.
- `NETMAPPER_ENCRYPTION_KEY` - required in production; Fernet key for
  switch-credential encryption at rest. Losing it permanently destroys
  access to stored credentials; back it up out of band.
- `NETMAPPER_ENV` - set to `production` to enable the startup secret gate
  and to turn off the API docs (`/docs`, `/redoc`, `/openapi.json`).
  The release `docker-compose.yml` sets it to `production`. The application
  default, when the variable is unset, is `development`.
- `NETMAPPER_EXTENSION_ALLOWLIST` - distribution (package) names that may
  load as extensions, comma-separated. The older name
  `NETMAPPER_PLUGIN_ALLOWLIST` works too; Core reads both. The default is
  empty: unset or empty means Core loads no extension (deny by default). If
  you install extensions, set the variable to their distribution names. Core
  never imports an extension that is not on the list and logs a warning that
  names it. Core alone has no extensions, so most deployments leave it unset.
- `NETMAPPER_EXTENSIONS_DISABLED` - extension ids, comma-separated, that Core
  must not import. It does not stop startup. See
  [the kill switch](extensions/interface.md#kill-switch).
- `NETMAPPER_EXTENSIONS_ENABLED` - extension ids, comma-separated, that start
  on when Core sees them for the first time. It has no effect after that. On
  an upgraded install, the extensions present at the first start after the
  upgrade start on; ones that you add later need this variable or
  `default_enabled`. See [first sight](extensions/interface.md#first-sight).
- The release `docker-compose.yml` passes the three extension variables
  from `.env` to the backend. See the
  [extension administrator guide](extensions/admin.md#docker-compose).

## Network

- `NETMAPPER_BIND` - the address the plain HTTP stack listens on. The
  default `0.0.0.0` listens on every interface, so other machines on the
  LAN can reach it. Set `127.0.0.1` for this host only.
- `NETMAPPER_BASE_URL` - public URL of the app, for example
  `https://netmapper.example.com`. Password-reset emails are sent only when
  it is set, and the link is built from it.
- `NETMAPPER_SERVER_NAMES` - plain HTTP only: space-separated DNS names
  users type to reach the app. The bundled nginx closes the connection for
  any other `Host` header, except `localhost` and IP addresses. With the
  HTTPS overlay, `DOMAIN_NAME` is accepted without it.
- `NETMAPPER_FORWARDED_ALLOW_IPS` - proxy addresses whose
  `X-Forwarded-For` header the backend trusts. The release compose file sets
  it to the frontend container's fixed address.
- `VITE_API_URL` - build-time base URL the React SPA uses to call the API.
  Empty by default, which means the same origin (the bundled nginx proxies
  the API paths to the backend).

## Operations

- `NETMAPPER_SCHEDULER_ENABLED` - whether persisted scan schedules are
  registered at startup; defaults to `true`. Set it to `false` to turn
  scheduled scans off. Also in **Settings > Advanced**. It does
  not gate maintenance jobs: pruning, anomaly scoring, the telemetry ping and
  the vendor database refresh run either way.
- `NETMAPPER_LOGIN_RATELIMIT` - defaults to `5/minute`.
- `NETMAPPER_API_RATELIMIT` - limit for requests with an API token, per
  token; defaults to `120/minute`. Web sessions are not limited by it.
- `NETMAPPER_JWT_EXPIRE_MINUTES` - session lifetime in minutes; defaults to
  `60`, range 5 to 1440. Also in **Settings > Advanced**. A change applies to
  new sign-ins only. A value outside the range is clamped to it.
- `NETMAPPER_METRICS_TOKEN` - bearer token for `GET /metrics`; empty means
  no token. You can also set it in **Settings > Advanced**, where it is
  write-only (the UI shows only "set" or "not set") and stored encrypted with
  `NETMAPPER_ENCRYPTION_KEY`. The stored one wins over the `.env` value, so
  you can replace a leaked `.env` token from the UI. If the stored token
  cannot be read or decrypted, `/metrics` refuses every request, even when
  `.env` sets a token.
- `NETMAPPER_AUDIT_RETENTION_DAYS` - audit log retention in days; defaults to
  `90`. Edit it in **Settings > Logs**, where a saved value wins over the
  `.env` value. **Settings > Advanced** shows the current value and links
  there.
- `NETMAPPER_OUI_CACHE_DIR` - where the downloaded and uploaded IEEE vendor
  tables are kept. Defaults to the `data` directory inside the installed
  package. Point it at a writable volume when that directory is read-only.
  The Docker image sets `/var/lib/netmapper/oui`. See
  [Vendor lookup](#vendor-lookup-ieee-oui-tables).
- `NETMAPPER_OUI_BUNDLED_DIR` - where the vendor snapshot that ships with
  NETMapper is read from. Defaults to `oui_data` inside the installed
  package. You do not normally set it.

## Vendor lookup (IEEE OUI tables)

NETMapper names the vendor of each MAC address from the three IEEE
registries:

| Registry | Prefix | IEEE file | CSV version |
|---|---|---|---|
| MA-L | 24 bits | <https://standards-oui.ieee.org/oui/oui.txt> | `oui/oui.csv` |
| MA-M | 28 bits | <https://standards-oui.ieee.org/oui28/mam.txt> | `oui28/mam.csv` |
| MA-S | 36 bits | <https://standards-oui.ieee.org/oui36/oui36.txt> | `oui36/oui36.csv` |

The longest match wins: MA-S first, then MA-M, then MA-L. Many camera and
IoT makers have only an MA-M or MA-S block. Without those two tables, their
devices show "IEEE Registration Authority" (the MA-L owner of the block) or
"Unknown".

Each table comes from the first of these sources that has data:

1. **Uploaded**: a file an admin uploaded in **Settings > Advanced**.
2. **Downloaded**: the IEEE file. NETMapper downloads the three files on a
   background thread 15 seconds after startup when a file is missing or
   older than 30 days, and also each Sunday at 04:30 when the scheduler runs.
3. **Bundled**: the snapshot that ships with NETMapper. Its date is shown in
   **Settings > Advanced** and recorded in the CHANGELOG.

The downloads go only to `standards-oui.ieee.org` over HTTPS, with a
30-second timeout and a 32 MB limit for each file. A download that does not
parse as the expected registry, or has far fewer entries than a complete
table, does not replace the current table.

### Hosts with no internet

Vendor lookup works without internet access from the bundled snapshot. To
get newer tables:

1. Download `oui.txt`, `mam.txt` and `oui36.txt` (or the CSV versions) on a
   machine with internet access.
2. Open **Settings > Advanced > Vendor lookup tables** as an admin.
3. Select **Upload IEEE file** and pick one file. Repeat for each file.

NETMapper reads the registry from the file content. The check is strict:
one malformed record, a mix of registries, or fewer entries than a complete
IEEE file rejects the whole file. The limit is 10 MB for each file. Each
upload writes the audit action `oui_table.upload`.

An uploaded table wins over later downloads. Select **Remove upload** to go
back to the downloaded table or the snapshot (audit action
`oui_table.upload_remove`). **Refresh from IEEE** downloads all three files
now (audit action `oui_table.refresh`).

The uploaded tables are stored in `NETMAPPER_OUI_CACHE_DIR/uploaded/`. In
the Docker stack that is the `oui_cache` volume, so they stay after a
restart or an upgrade.

## SSH host keys

Switch scans, switch auto-detect and the SSH DHCP sources check the SSH
host key of each device before they log in. NETMapper keeps one key per
host and port in its database. When it refuses a key, it sends no password
or SSH key to that device, and the scan or poll fails with a code:

- `ssh_host_key_changed` - the device offered a key that differs from the
  trusted one.
- `ssh_host_key_unknown` - the policy is `strict` and no key is trusted for
  the device yet.
- `ssh_host_key_store_unavailable` - the key store could not be read or
  written, so NETMapper did not connect.

Settings:

- `NETMAPPER_SSH_HOST_KEY_POLICY` - `accept-new` (default) or `strict`. Also
  in **Settings > Advanced**.
  - `accept-new` trusts the first key of a device (trust on first use) and
    refuses a changed key later.
  - `strict` connects only to devices whose key an admin has trusted.
  - `auto-add` (accept any key) was removed in 0.2.0. If `.env` still sets
    it, NETMapper logs a warning at startup and uses `accept-new`. Any other
    unknown value means `strict`.
- `NETMAPPER_SSH_KNOWN_HOSTS_FILE` - deprecated in 0.2.0, removed in 0.3.0.
  While it is set, the keys in this OpenSSH known-hosts file are imported
  at each startup (keys already stored are skipped). An imported key never replaces a trusted key that
  differs. Hashed host names cannot be imported.

After an upgrade to 0.2.0, the first scan of each switch trusts the key it
sees (with `accept-new`). For sensitive sites, use `strict` and compare
each fingerprint with the device before you trust it.

To check, trust or forget a key, see
[admin/ssh-host-keys.md](admin/ssh-host-keys.md).

## Anonymous usage statistics

NETMapper Core has an anonymous daily ping (random install id, version,
Python version, OS family, bucketed counts, scanner and AI provider kinds).
It is sent only when a destination is configured. This release ships with
none, so no request is made and nothing leaves your installation. The ping
never carries anything about your network: no IPs, MACs, hostnames, switch
names, credentials or scan output. Crash reporting (Sentry) is not active
in 0.1.0: `NETMAPPER_SENTRY_DSN` has no effect. Full field list in
[PRIVACY.md](../PRIVACY.md).

- `NETMAPPER_TELEMETRY_ENABLED` - defaults to `true`. Set to `false` to opt
  out. It is the start value: a value saved with the Settings > Telemetry
  switch wins over it, unless `NETMAPPER_SETTINGS_ENV_LOCK` is on.
- `NETMAPPER_TELEMETRY_POSTHOG_KEY` - PostHog project write key the daily ping
  is sent with. Empty by default, and an empty key means no ping is sent.
- `NETMAPPER_TELEMETRY_POSTHOG_HOST` - PostHog host, required together with
  the key. No default: an empty host means no ping is sent. Use
  `https://us.i.posthog.com` for the US region or `https://eu.i.posthog.com`
  for the EU region.
- `NETMAPPER_TELEMETRY_URL` - escape hatch for a self-hosted collector. When
  set it wins over PostHog and the raw JSON payload is POSTed there instead.
