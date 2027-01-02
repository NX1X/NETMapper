# Changelog

All notable changes to NETMapper Core are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and versions follow [Semantic Versioning](https://semver.org/). Releases
before `1.0.0` are pre-stable and can contain breaking changes. Entries
that break something start with **Breaking:**. See
[docs/release/versioning.md](docs/release/versioning.md) for what each
version number means and how deprecations work.

## [Unreleased]

## [0.5.0-alpha.1] - 2027-01-02

0.5.0-alpha.1 is a pre-release for testing, not for production. It brings
the extension interface version "2": Core reads each extension's manifest
without importing it, stores whether each extension is on or off, and
admins switch extensions in **Settings > Admin > Extensions**. Turning an
extension off acts at once in the running app. Installs without extensions
work as before. It also brings LLDP neighbors from seven more SSH scanners,
neighbor software versions, and scans of selected switches. To upgrade, run
`scripts/upgrade.sh` with the four values of this release. No credential
rotation is needed.

NETMapper is experimental. This alpha is tested with unit tests, mocks and
test servers only. Try it on a lab or a small network first, and take a
backup before the upgrade.

**Upgrade notes (Breaking):**

- **Extension authors:** Core loads only extension interface "2". An
  extension built for interface "1" stops startup. Update it before you
  upgrade. See [docs/extensions/interface.md](docs/extensions/interface.md).
- **Installs with extensions:** the extensions present at the first start
  after the upgrade start on. Make sure the allowlist is right at that
  start. If it is not, set `NETMAPPER_EXTENSIONS_ENABLED` for the next
  start. Extensions added later start off. See
  [docs/extensions/admin.md](docs/extensions/admin.md).
- An unknown page address in the web app now shows "Page not found"
  instead of the Dashboard.
- `plugin_versions` in `GET /capabilities` is keyed by extension id.
- Migrations `0065_license_tables_cleanup` and `0066_extension_modules`
  run with the upgrade. 0065 drops two unused, empty tables; it keeps them
  if they hold rows.
- The in-app update check ignores pre-releases, and it treats this alpha
  as 0.5.0. So it does not announce the final 0.5.0. Watch the GitHub
  releases page instead.

### Added
- **Settings > Admin > Extensions.** Admins see the installed and known
  extensions and turn them on or off, with a confirm dialog that says what
  happens to the extension's pages, jobs and data. When Core refuses, the
  page shows Core's reason. A "Restart needed" chip shows changes that take
  full effect at the next restart. A detail view shows the manifest fields
  and recent audit log entries. The role editor tags permissions that an
  extension adds. With no extension installed, the page says so and links
  to the administrator guide.
- **Administrator guide for extensions** (`docs/extensions/admin.md`): the
  allowlist, the first start, the kill switch, turning an extension on or
  off, and troubleshooting. `docs/extensions/interface.md` now also covers
  the web UI parts and route tests. The release `docker-compose.yml` now
  passes `NETMAPPER_EXTENSION_ALLOWLIST`, `NETMAPPER_EXTENSIONS_ENABLED`
  and `NETMAPPER_EXTENSIONS_DISABLED` from `.env` to the backend; before,
  a value in `.env` did not reach it. Empty values change nothing.
- **Extension permissions and routes in the admin views.**
  `GET /admin/rbac/permissions` includes the permissions of extensions
  that are on, with a new `extension` field (null for Core keys).
  `GET /admin/permissions` now also returns the permission catalog
  (`permissions`) and the routes of extensions that are on
  (`route_extensions`). For extension authors:
  `netmapper.testing.assert_extension_routes` checks an extension's routes
  the way Core checks its own, for use in the extension's test suite.
- **Admin routes for extensions.** `GET /admin/extensions` and
  `GET /admin/extensions/{ext_id}` list the installed extensions and their
  state. `POST /admin/extensions/{ext_id}/enable` and `.../disable` turn
  one on or off. Enable and disable need an admin web session and a CSRF
  token (API tokens are refused), check the dependencies between
  extensions, and write an audit row for every call. Turning an extension
  on acts at the next restart. `GET /extensions` returns the ids and
  versions of the enabled, loaded extensions to any signed-in user. The
  web server forwards `/extensions` and `/ext/` to the backend. No
  credential rotation or forced redeploy is needed.
- **Core stores whether each extension is on or off** (table
  `extension_modules`, migration `0066_extension_modules`) and imports only
  the extensions that are on. `NETMAPPER_EXTENSIONS_ENABLED=<ids>` turns
  extensions on when Core first sees them.
- **Extension kill switch and new allowlist name.**
  `NETMAPPER_EXTENSIONS_DISABLED=<id>,<id>` turns named extensions off
  without importing them. Extensions that require a disabled one are
  skipped too. Their database migrations still run.
  `NETMAPPER_EXTENSION_ALLOWLIST` is the new allowlist name.
  `NETMAPPER_PLUGIN_ALLOWLIST` still works, and Core reads both.
- **Docs for the extension interface version "2"**:
  `docs/extensions/interface.md`, a JSON Schema for
  the extension manifest (`docs/extensions/manifest.schema.json`), and
  ADR 0001 (first-party extensions run in process, outside tools run in
  their own container). `docs/release/versioning.md` now has the rules for
  interface "2": a breaking change, the old plugin names as aliases in
  0.5.x only, and pre-release tags `vX.Y.Z-alpha.N` for testing.
- **Neighbor platform and software version from SNMP and Comware scans.**
  SNMP scans now read the LLDP system description of each neighbor
  (LLDP-MIB `lldpRemSysDesc`, lldpRemTable column 10, part of the table walk
  the scan already does). HPE Comware scans now read the detail blocks of
  `display lldp neighbor-information`, including the system description,
  the management address and the enabled capabilities. Before this, the
  Comware parser only read the one-line table form and turned detail lines
  into wrong neighbor rows. For both, the platform (model) and software
  version are parsed from the description on a best-effort basis; when no
  model can be read, the platform shows the description text. The SNMP
  mock reports a neighbor description, so demo mode shows a version. No
  migration, no credential rotation and no re-deploy are needed.
- **LLDP neighbors from seven more SSH scanners.** Cisco IOS / IOS-XE,
  Cisco NX-OS, Juniper Junos, Aruba AOS-CX, Aruba AOS-Switch and HP
  ProCurve (one shared parser), Dell OS10 and Extreme EXOS scans now read
  LLDP neighbors. Before this, these scanners collected no neighbors, so
  the Topology page saw their links only from the far side. Each neighbor
  gets the local port, the remote name (or chassis ID), the remote port,
  the management IPv4 address, the capabilities, and the platform and
  software version parsed from the system description (best effort, as for
  SNMP and Comware). Most vendors need one command per scan. Junos reads the
  detail of each port with a neighbor (at most 64 ports), and AOS-Switch and
  ProCurve read the detail in groups of 16 ports. Local port names have the
  same form as in the MAC table. LLDP reads wait up to 60 seconds, also
  over the `legacy` and `telnet` profiles. The parsers are tested with
  sample output in the documented vendor formats, not on real switches
  yet. No migration, no credential rotation and no re-deploy are needed.
- **Scan selected switches.** The selection bar of the Switches grid has
  **Scan selected**: it sends the selected active switches as `switch_ids`
  to `POST /scan`, and the progress chip in the top bar shows the scan.
  Disabled switches in the selection are skipped. The button needs
  `scan:trigger`, and the grid check boxes need `switches:write`.
  `GET /scans/{a}/diff/{b}` returns `switch_ids` for each scan and a new
  `out_of_scope_count`.
- **Compare Scans shows the switches of each scan.** A **Switches covered**
  line names the switches that Scan A and Scan B looked at, or shows **All
  switches** for a full scan. A note counts the devices on switches outside
  one of the scans, which the comparison leaves out (`out_of_scope_count`).

### Changed
- **The web UI shows an extension's pages, menu entries and other parts
  only while that extension is on** (from `GET /extensions`). If the list
  cannot be loaded, no extension UI is shown, and Core pages work as
  usual. An unknown page address now shows "Page not found" instead of the
  Dashboard. For extension authors: UI modules now export a list of
  manifests (`ExtensionUiManifest[]`), each with the backend extension
  `id`; the `edition` field is removed, and the static lists are replaced
  by the `useExtensions()` hook.
- **Turning an extension off acts in the running app**, at once in the
  worker that served the change and within about 30 seconds on every other
  worker. Its routes answer 404 with code `extension_off`, and its
  scheduled jobs stop. Its channel kinds, audit export formats and token
  scopes are no longer offered. Alert deliveries to its channels are
  recorded as skipped with reason `extension_off`. `GET /capabilities`
  lists only extensions that are on. Secrets providers and the scheduler
  coordinator change only at a restart, and Core refuses "off" while the
  configuration uses them. Removed jobs come back at the next restart;
  the admin list shows `restart_needed` until then.
- **An allowlisted extension is no longer always imported.** Upgrade
  impact: on an install that already has users, the extensions present at
  the first start after the upgrade start on. Extensions added later, and
  all extensions on a fresh install, start off unless the manifest sets
  `default_enabled = true` or `NETMAPPER_EXTENSIONS_ENABLED` names them.
  If the allowlist is missing or wrong at that first start, the
  extensions start off later too; set `NETMAPPER_EXTENSIONS_ENABLED` for
  the next start to turn them on. If Core cannot read the extension state
  because of a database error while extensions are installed, startup
  stops. Installs without extensions see no change. Run the database
  migrations (the container does this at start). No credential rotation
  is needed.
- **Breaking for extension authors: Core loads only extension interface
  "2".** An extension built for interface "1" stops startup, so update
  your extensions before you upgrade. Each extension now ships a
  `netmapper-extension.toml` manifest, which Core reads without importing
  the package (install a built wheel; an editable install is not found).
  The hooks receive a context object, and `Plugin.edition` is removed.
  `netmapper.plugins`, `Plugin` and `PLUGIN_API_VERSION` are renamed to
  `netmapper.extensions`, `Extension` and `EXTENSION_API_VERSION`; the old
  names work through 0.5.x. `plugin_versions` in `GET /capabilities` is
  now keyed by extension id. See `docs/extensions/interface.md`.
  Installations without extensions are not affected.
- **Backend coverage gate raised from 70% to 84%** (`backend/pytest.ini`).
  CI measured 85.4% to 87.2% on the latest runs. The gate only goes up:
  each PR that adds coverage raises it to just below the new total.
- **Each plugin's database migrations have their own history and version
  table** (`alembic_version_ext_<id>`). Core migrates first, so removing a
  plugin no longer stops Core from starting. Plugin tables must start with
  `ext_<id>_`, and the startup schema check ignores them. The runtime role
  gets SELECT only on the plugin version tables, also after a restore
  (`deploy/postgres-init/netmapper-grants.psql`). Installations without
  plugins are not affected.
- **Roadmap after 0.4.0.** 0.8.0 is now Speed. Stabilization moves to
  0.9.x, a long phase with many tests that lasts until NETMapper is very
  stable. A documented API for other tools joins 0.6.0, usage statistics
  and error reports with a way to turn them off join 0.5.0, and the CLI,
  MCP support, the SDK and the catalog become separate tools that can ship
  before 1.0. See [ROADMAP.md](ROADMAP.md) and
  [docs/release/versioning.md](docs/release/versioning.md).
- **One source for the app version.** The backend reads its version from
  `backend/netmapper/__version__.py`: the API (`/capabilities`,
  `/admin/system`), `/metrics`, the update check, telemetry and the
  extension loader no longer keep their own copy. The frontend reads the
  build version from one module. `scripts/check-version.sh` now also checks
  `__version__.py` and `frontend/package-lock.json`, and fails on any other
  hard-coded version in `backend/netmapper` or `frontend/src`. A backend
  test runs the check on every pull request.
- **Topology: the mini-map moved to the top-right corner.** In the
  bottom-right corner it covered the last node of the bottom row and the
  heatmap legend. Fitting the view (first load, Reset layout, the Fit view
  button) leaves more space around the graph.

### Deprecated
- The `netmapper.plugins` entry point group, and `edition` in
  `GET /capabilities` (always `"core"`). Both go away after 0.5.x.

### Removed
- **The unused `license:manage` permission and two unused database tables**,
  `license_records` and `license_check_attempts`. No route checked the
  permission, and Core never read or wrote the tables. Upgrade impact:
  migration `0065_license_tables_cleanup` runs with the normal upgrade. It
  drops the two tables only when both are empty. If either holds a row,
  both are kept and the migration log says so. It removes
  `license:manage` from all roles, including custom roles. A downgrade
  recreates the tables empty, but does not give the permission back to any
  role. An API client that still sends `license:manage` when it saves a
  role should remove it. No credential rotation or forced redeploy is
  needed.

### Fixed
- **`GET /auth/me` lists the permissions of extensions that are on**, not
  only Core's. A UI that hides controls by this list now sees extension
  permissions too, also for admins.
- **The development server forwards `/extensions` and `/ext/` to the
  backend**, as the production web server does.
- **No `device.new` flood after a scoped first scan or a new switch.** The
  rule skipped only the very first successful scan. When that scan covered
  some switches, or when a switch was added later, the next scan of the
  other switch reported every device on it as new (up to 50 alerts per rule
  plus a summary). Now the first successful scan that covers a switch is
  its baseline, and devices found on it in that scan do not fire. A new
  device on a switch with an earlier successful scan still fires. No
  credential rotation or re-deploy is needed.
- **A scan of some switches no longer counts as news about the others.**
  A scan with `switch_ids` set devices with no switch (old rows) offline,
  because they were not in the scanned MAC tables. Now only a scan of all
  active switches with no failed switch judges them. The
  `consecutive_missed_scans` anomaly check counted every failed scan for
  every switch, so two failed scans of one switch flagged all switches. It
  now counts only scans that included the switch. Compare Scans
  (`GET /scans/{a}/diff/{b}`) listed devices on switches outside a partial
  scan as removed or added. They are now left out and counted in
  `out_of_scope_count`. Devices on scanned switches still go offline as
  before. No credential rotation or re-deploy is needed.
- **Telemetry and the diagnostics report show the real version.**
  Telemetry and error reports sent version 0.1.0, whatever the installed
  release. The "Send diagnostics" report also showed 0.1.0 when it could
  not read the server version; it now shows the version of the UI build.
- **Topology: the canvas fits the window.** At 1600 x 1000 the bottom of the
  canvas, with the zoom controls, was below the window edge.

### Security
- **API token scopes of an extension that is off no longer count.** The
  token keeps its other scopes, and can only read if none are left. No
  credential rotation or forced redeploy is needed.
- **Extensions may register only what their manifest declares.** Core
  refuses extension routes that are public, outside the extension's own
  prefix (`/ext/<id>/` or `/admin/ext/<id>/`), or that change data without
  the CSRF check. It also refuses middleware and other direct changes to
  the app. These checks are not a sandbox: an extension still runs inside
  the Core process. Installations without extensions are not affected. No
  credential rotation or forced redeploy is needed.
- **minimatch 11.0.25 in the frontend dev tools.** Fixes GHSA-p9q2-3w37-w9wr
  (medium, CPU denial of service on crafted patterns), GHSA-2mvf-44v5-7m6v
  and GHSA-49wm-jrhm-7jr8 (low, cache poisoning). minimatch comes in through
  ESLint and typescript-eslint, which run only in development and CI, so
  the production images and running installs are not affected. Its
  dependencies move to brace-expansion 5.1.6 and
  @isaacs/nonrecursive-glob-match 1.1.13, the lowest versions that
  minimatch 11.0.25 accepts. No credential rotation or re-deploy is needed.

## [0.4.0] - 2026-12-26

0.4.0 widens discovery. SNMP switches can use SNMPv1, and their MAC tables
now carry VLANs (Q-BRIDGE-MIB). Each switch has an SSH profile: `strict` by
default, `compat` for older switches, `legacy` for switches that need SHA-1
key exchange or DSA host keys, and `telnet`. Admins can set one default
profile for all switches. Scans read firmware and OS versions, and vendor
lookup uses all three IEEE tables, also offline. Admins see new releases in
**Settings > Updates**. To upgrade, run `scripts/upgrade.sh` with the four
values of this release. No credential rotation is needed.

NETMapper is experimental. The new discovery code (SNMPv1, Q-BRIDGE, the
firmware parsers, `telnet` and `legacy`) is tested with mocks and test
servers only, not on real switches yet. Try it on a lab or a small network
first.

**Upgrade notes (Breaking):**

- Every switch now follows the new **Default SSH profile for switches**,
  which is `strict`. `strict` no longer offers CBC ciphers or the MD5 and
  SHA-1 MACs, so a switch that offers only these fails its next scan. Set
  `compat` on that switch, on many switches at once with **Set SSH
  profile**, or as the default. See
  [docs/operations/upgrade.md](docs/operations/upgrade.md).
- Scans of SNMP switches now use the community, SNMPv3 user and port
  stored on the switch. Before, they always used v2c, the community
  `public` and port 22. Check the SNMP settings of your SNMP switches.
- `GET /admin/permissions` now lists every route, and its
  `route_permissions` keys use the real path templates (for example
  `PUT /switches/{switch_id}`).
- Error responses carry `{"detail": ..., "code": ...}`, and an unexpected
  server error answers with JSON instead of plain text.
- Migrations `0062_switch_ssh_profile`, `0063_firmware_versions` and
  `0064_ssh_profile_default` change the `switches` and `neighbors` tables,
  and `scripts/upgrade.sh` runs them for you. A downgrade of 0064 sets
  `legacy` switches to `compat`.

### Added
- **Firmware and OS versions for switches, neighbors and devices.** Switches
  show their model and firmware under the device type in the switch list and
  on the switch detail page. SSH scans read them with the vendor's version
  command: new parsers for Cisco IOS and IOS-XE, NX-OS, Junos, AOS-S,
  ProCurve, AOS-CX, EXOS and Dell OS10; better Comware (newer models, release
  number kept) and SR Linux (`show version`) parsers. Before this, the scan
  asked for these values before it opened the SSH session, so SSH switches
  never got a model or a version. SNMP scans read sysDescr and parse model
  and firmware from it on a best-effort basis; the raw text is kept in the
  new `sys_descr` field (`SwitchResponse.sys_descr`). A value the scan cannot
  read keeps the stored value. LLDP neighbors keep the software version they
  advertise (`NeighborResponse.neighbor_software_version`), shown in a new
  **Software** column on the Neighbors page, in the topology side panel and
  in the node tooltip. Today the SONiC scanner fills it (from the LLDP
  system description or LLDP-MED); the other scanners do not read these
  LLDP fields yet. The end-device `os_version` field is now filled from the
  LLDP-MED software revision that a device sends to its switch (SONiC
  switches for now); the Devices grid has an **OS Version** column, hidden
  by default. All of this is passive: no SNMP, nmap or other probes go to
  end devices. Migration `0063_firmware_versions` adds `switches.sys_descr`
  and `neighbors.neighbor_software_version` (both NULL until the next scan).
  No credential rotation or re-deploy is needed.
- **SSH settings per switch (SSH profile).** Each switch has an SSH
  profile: `strict` (default), `compat` or `telnet`. `strict` offers only
  AES-CTR/GCM ciphers and SHA2 MACs. `compat` offers the full default list
  of the SSH library, for older switches that only do CBC or `hmac-sha1`.
  `telnet` uses the netmiko Telnet driver for HP Comware, HP ProCurve,
  Aruba AOS, Cisco IOS, Cisco NX-OS, Juniper JunOS and Extreme EXOS; other
  device types get HTTP 422. Telnet sends the password and all data in
  clear text and has no host key check, and the port defaults to 23. The
  Add/Edit switch form has an **SSH profile** select, and the switch list
  shows a warning chip for `compat` and `telnet`. `POST /switches`,
  `PUT /switches/{id}` and `GET /switches` carry `ssh_profile`. A change to
  `compat` or `telnet` writes the audit action `switch.ssh_profile_change`
  with the old and new value. A user who is not an admin must enter the
  password again to switch to `telnet`. When the strict profile fails on
  algorithm negotiation, the scan error says to try `compat`. Switches that
  need SHA1 key exchange, `ssh-rsa` (SHA1) or DSA host keys use the
  `legacy` profile (next entry). See
  [docs/admin/switch-ssh-settings.md](docs/admin/switch-ssh-settings.md).
- **Legacy SSH profile, a default SSH profile for all switches, and a bulk
  change.**
  - `legacy`: a per-switch profile for very old switches. NETMapper then
    connects with asyncssh instead of netmiko and paramiko, and adds SHA-1
    key exchange (`diffie-hellman-group1-sha1`, `group14-sha1`,
    `group-exchange-sha1`), `ssh-rsa` (SHA-1) and `ssh-dss` host keys, the
    CBC ciphers and `hmac-sha1` for that one connection. The vendor
    scanners run unchanged on it. Supported device types: HP ProCurve,
    Aruba AOS-Switch, HP Comware, Cisco IOS, Extreme EXOS and Juniper
    JunOS; other device types and a missing device type get HTTP 422. The
    host key check uses the same store and policy as every SSH connection,
    and "Fetch host key" uses the legacy algorithms for such a switch.
    When `compat` fails on algorithm negotiation, the scan error now says
    to try `legacy`.
  - **Default SSH profile for switches** (setting `ssh_profile_default`,
    env `NETMAPPER_SSH_PROFILE_DEFAULT`): `strict` (default), `compat` or
    `legacy`, in **Settings > Advanced** (admin only). A switch with the
    new profile `default` follows it; new switches get `default`. With
    `legacy`, a switch whose device type has no legacy support uses
    `compat`. Telnet stays per switch. Saving `compat` or `legacy` asks for
    a confirm with the risk and writes the audit action
    `settings.ssh_profile_default_change`. `GET /switches/ssh-profile`
    returns the value in force; `GET /switches` adds
    `ssh_profile_effective`. The form shows labels such as "Default
    (strict)", and the warning chip follows the effective profile.
  - Bulk change: select switches and click **Set SSH profile**, or
    `POST /switches/ssh-profile` with `switch_ids` and `ssh_profile`
    (`switches:write`, at most 1000 ids). All or nothing for `legacy` on an
    unsupported device type. Telnet is refused in bulk (HTTP 422). One
    `switch.ssh_profile_change` audit row per changed switch, with
    `bulk: true`.
  - New dependency `asyncssh` 2.24.2 (no extras), hash-pinned.
- **More complete vendor lookup, also offline.** Vendor lookup now uses all
  three IEEE registries: MA-L (24-bit), MA-M (28-bit) and MA-S (36-bit),
  with the longest match first. Devices from makers that have only an MA-M
  or MA-S block (many cameras and IoT devices) showed "IEEE Registration
  Authority" or "Unknown" before. Each table comes from an uploaded file,
  else the IEEE download, else a snapshot that now ships in the image
  (IEEE data of 2026-12-26: 40,787 MA-L, 6,761 MA-M and 7,371 MA-S entries,
  about 560 KB gzip). A host with no internet gets vendor names from the
  snapshot. Admins can upload `oui.txt`, `mam.txt`, `oui36.txt` or their
  CSV versions in **Settings > Advanced > Vendor lookup tables**
  (`POST /system/oui/upload`, max 10 MB, strict parse), remove an upload
  (`DELETE /system/oui/upload/{registry}`) and download all three now
  (**Refresh from IEEE**, `POST /system/oui/refresh`). The card shows the
  source, date and size of each table. The three routes are admin only,
  CSRF protected and write the audit actions `oui_table.upload`,
  `oui_table.upload_remove` and `oui_table.refresh`. Downloads go only to
  `standards-oui.ieee.org`, now with a 32 MB limit for each file.
  `GET /system/oui-stats` adds a `tables` list. See
  [docs/configuration.md](docs/configuration.md#vendor-lookup-ieee-oui-tables).
  No migration, credential rotation or re-deploy is needed.
- **SNMPv1 and VLAN-aware MAC tables for SNMP switches.** The new device
  type `snmpv1` polls with SNMPv1 (GETNEXT walks, since v1 has no GETBULK),
  next to `snmp` (v2c) and `snmpv3`. The Add Switch form now lists SNMP v1,
  v2c and v3 and the `snmp_mock` demo type, and warns that v1 and v2c send
  the community in clear text. The SNMP scanner now reads the MAC table from
  Q-BRIDGE-MIB `dot1qTpFdbTable` first and maps each FdbId to its VLAN via
  `dot1qVlanFdbId` (or uses the FdbId as the VLAN id when the switch has no
  such table). It falls back to BRIDGE-MIB `dot1dTpFdbTable`, without VLANs,
  when Q-BRIDGE-MIB returns no entries. Devices, VLAN filters and alert
  rules now get VLANs from SNMP switches. The `snmp_mock` type also returns
  its demo data, with VLANs, in the production image. Expected to work with
  switches that implement IF-MIB, BRIDGE-MIB and Q-BRIDGE-MIB. See
  [docs/admin/snmp.md](docs/admin/snmp.md). No migration, credential
  rotation or re-deploy is needed.
- **Updates page for admins (Settings > Updates, `#/updates`).** It shows
  the running and the latest version, the status (up to date, update
  available, check off, or check failed with the reason), the release date,
  a link to the release and its release notes. A warning appears when the
  notes have Breaking upgrade notes, and skipped versions are listed. The
  upgrade steps show the four `release.env` values (version and three
  digests) to copy for `scripts/upgrade.sh`, with links to the upgrade
  guide. The app never runs the upgrade itself; a one-click update is
  planned. **Check now** (`POST /update-check/refresh`) runs the check
  again: admin only, CSRF protected, once per minute, written to the audit
  log as `update_check.refresh`. `GET /update-check` gives these details to
  admins only; other users get the same fields as before. The release
  details come from the GitHub releases API over HTTPS, with one list
  request and one `release.env` download; redirects must stay on GitHub
  hosts, and only a valid version and `sha256:` digests are kept. For admins
  the "Update available" chip now opens this page. No credential rotation
  or re-deploy is needed.
- **ARP table growth alert rule (`arp.growth`).** The rule fires when the
  ARP table grew by more than `growth_pct` percent (default 10) since the
  previous successful scan of the same switches. The
  `arp-table-growth` template is now supported, and the rule form lists
  the type. Every scan stores its ARP entry count in the new column
  `scan_history.arp_entry_count` (migration `0061_scan_history_arp_count`;
  `scripts/upgrade.sh` runs it). A scan where a switch failed stores no
  count and is not compared. See [docs/alerts.md](docs/alerts.md).

- Every API error response now has a stable machine `code` next to
  `detail`, for example `not_found`, `validation_error`, `csrf_failed`,
  `insufficient_scope`, `scan_in_progress` and `tool_busy`. `detail` keeps
  its old value, and a 422 keeps its list of field errors. The web app's
  `ApiError` exposes the value as `.code`. The codes are listed in
  `docs/api/reference.md` under "Error codes".
- `GET /devices` takes optional `q` (search in MAC, IP, hostname and
  vendor), `limit` (1 to 1000) and `cursor`. With `limit`, devices come in
  id order and the `X-Next-Cursor` response header holds the cursor of the
  next page. Without `limit` and `cursor` the response is the full list, as
  before.
- `GET /admin/permissions` returns `route_token_scopes`: for each route,
  whether an API token needs the `read` or `write` scope, needs a session
  instead (`session`), or nothing (`none`).
- Tests that fail when a GET route depends on the CSRF check or writes an
  audit row, and when a route is missing from the permissions map.

### Changed
- **CI: the frontend test files are type-checked.** The "Frontend tests"
  job runs `tsc -p tsconfig.test.json`, with the same strict options as the
  app code. The 62 type errors in the test files (unused imports, fixtures
  that did not match their types) are fixed. One fixture now uses string
  VLAN ids, as the type says.
- **CI: the migration check is named "Alembic on Postgres 18".** The job
  already ran on PostgreSQL 18; only its old name said 16.
- **One "and N more" summary per outage.** The once-a-minute
  `minutes_offline` check still creates at most 50 alerts per rule per
  run. Before, with more than 50 devices offline, every minute added
  another summary alert. Now only the first check of an outage adds the
  summary; the next checks send the alerts of the other devices without a
  new one. A new summary comes for a new outage, or after you acknowledge
  the open one.
- **OS families chart legend.** The OS families pie on the Dashboard and
  on Statistics now has a legend next to the pie: each family with its
  colour, device count and share. It reads in light and dark mode. The
  slice labels, which overlapped on small slices, are gone.
- The backend start page at `/`, the AI conversation HTML export and the
  update command box use the app fonts (Source Sans 3 and IBM Plex Mono),
  with system fonts as fallbacks where the font files do not load.
- The "finished scans" link on the Dashboard card "New since your last
  visit" opens Compare Scans instead of Switches.
- Docs screenshots: dark captures of Devices, Switches, Topology and
  Settings (Advanced) join the dark Dashboard, and the light captures are
  refreshed with the new Dashboard legend and Topology layout.

### Fixed
- **Scans of SNMP switches use the stored credentials.** The scan
  ignored the SNMP settings of the switch: it always polled with SNMPv2c,
  community `public`, on the stored port (22 by default). It now uses the
  version of the device type, the community (v1, v2c) or the user and auth
  key (v3) from the switch, and UDP 161 when the stored port is 22, as the
  port detail view already did. No credential rotation or re-deploy is
  needed.
- **The "Update available" chip appears again.** The web app read the
  `GET /update-check` answer as the result itself instead of its `result`
  field, so the chip never showed.
- `#/advanced-settings` opens **Settings > Advanced**. Before, the address
  went to the Dashboard.
- **Topology draws a tree when the links load late.** The switch list and
  the LLDP/CDP links come from two separate requests. When the switches
  arrived first, the map drew them in one flat row and kept that row after
  the links arrived. Now only switches that you dragged keep their place;
  the others move into the tree. The tree layout also no longer depends on
  the order in which the API returns switches and links.

- Every 429 response has a `Retry-After` header. The "tool busy" 429 of
  `/tools/*` now sends 5 seconds. A rate-limit 429 sends the seconds until
  its limit window resets, instead of always 60.
- An unexpected server error now answers with a JSON body
  (`{"detail": "Internal Server Error", "code": "internal_error"}`)
  instead of plain text. A NETMapper error that reaches a route without
  its own handling now gets its own status (for example 502
  `device_unreachable` or 409 `conflict`) instead of 500. A database error
  stays 500 and does not show its message.
- **Breaking:** `GET /admin/permissions` now lists every route (about 200,
  before about 50). `route_permissions` keys use the real path templates,
  for example `PUT /switches/{switch_id}` instead of `PUT /switches/{id}`.
  The values are the permissions the routes really check, or `admin`,
  `user` or `public`. `permission_to_roles` now comes from the built-in
  role permissions that the RBAC check uses. A script that reads these
  keys or values must use the new ones.
- Cross-origin clients can read the `X-Next-Cursor` and `Retry-After`
  response headers (CORS `expose_headers`).
- **HP ProCurve scans return MAC and ARP entries again.** The ProCurve
  table parsers used regular expressions that were escaped twice, so they
  matched no line and every ProCurve scan stored empty MAC and ARP tables.
  No credential rotation or re-deploy is needed.

### Security
- **The strict SSH profile removes CBC ciphers and MD5/SHA1 MACs by
  default.** Every existing switch gets `default`, which follows the global
  default SSH profile, `strict` unless an admin changes it (migrations
  `0062_switch_ssh_profile` and `0064_ssh_profile_default`;
  `scripts/upgrade.sh` runs them). `strict` no
  longer offers `aes128-cbc`, `aes192-cbc`, `aes256-cbc`, `3des-cbc`,
  `hmac-md5`, `hmac-md5-96`, `hmac-sha1` or `hmac-sha1-96`. User impact: a
  switch that offers only these fails its next scan, and the switch error
  says to try `compat`. If a switch fails after the upgrade, set its SSH
  profile to `compat`. No credential rotation or forced re-deploy is
  needed. See
  [docs/operations/upgrade.md](docs/operations/upgrade.md#040-strict-ssh-profile-for-every-switch).
- **The legacy SSH profile re-enables weak algorithms, only by admin
  choice.** `legacy` allows SHA-1 key exchange, `ssh-rsa` (SHA-1) and DSA
  (`ssh-dss`) host keys and CBC ciphers, per switch or, when an admin sets
  the default SSH profile to `legacy`, for every switch on `default`. User
  impact: it weakens the protection of the switch password against an
  attacker on the network path. It is off by default; nothing changes
  until an admin picks it. Host key checking stays on, and every
  connection has connect, login and command timeouts. No credential
  rotation or forced re-deploy is needed. The new dependency `asyncssh`
  2.24.2 (never below 2.24.0, CVE-2026-62949) is offered under
  `EPL-2.0 OR GPL-2.0-or-later` and passed on under that dual license;
  the AGPL-3.0-only release relies on `GPL-2.0-or-later` (see
  [docs/security/DEPENDENCY-POLICY.md](docs/security/DEPENDENCY-POLICY.md)
  and `NOTICE`).

## [0.3.0] - 2026-12-25

0.3.0 gives the whole web app a new look: new colours, fonts, buttons,
tables, charts and Topology. A first-run guide leads new users through
the first steps. Ctrl+K searches switches, devices, ports, VLANs and
alerts. Pages print cleanly, and each new alert says why it fired.
Alert rules now fire after each scan and send to their own channels. To
upgrade, run `scripts/upgrade.sh` with the four values of this release.
No credential rotation is needed.

**Upgrade notes (Breaking):**

- A value saved in Settings now wins over `.env`. To keep the old order,
  set `NETMAPPER_SETTINGS_ENV_LOCK=true` and restart the backend. After
  the upgrade, look for "Overrides .env value" in **Settings > Advanced**
  and **Settings > Telemetry**.
- Scheduled scans are on by default; installs from the release compose
  file or the Helm chart see no change.
- The end of a manual scan now writes the audit action `scan.complete`,
  so a filter or script that reads scan results from `scan.trigger` must
  read `scan.complete`.
- A frontend image that you build yourself now needs `docs/` as a build
  context: `docker build --build-context docs=docs -f frontend/Dockerfile frontend`.
- Terraform modules now create PostgreSQL 18, so back up first: OCI
  replaces an existing PostgreSQL 16 DB system, and its data is lost.
- Alert rules that you created before now fire after each scan, so check
  their channels and throttle first. A script that creates a rule with a
  type outside `GET /alert-rule-types` now gets HTTP 422.
- Migration `0060_scan_history_switch_ids` adds the column
  `scan_history.switch_ids`, and `scripts/upgrade.sh` runs it for you.

### Changed

- **Docs screenshots show the 0.3.0 look.** The five README screenshots
  now show the new theme, captured against a mock lab. Seven new captures
  join them in `docs/screenshots/`: the first-run guide, the alert Why
  panel, the Ctrl+K palette, a feature hint card, the inventory report,
  the Dashboard in dark mode and the Dashboard on a phone. The E2E visual
  snapshot spec makes them: it builds six mock switches, scans them and
  writes `docs-<name>.png` with no masks, so the next theme change can
  refresh them from the CI artifact.
- **Viewers see only the actions they can run.** The web UI now hides
  buttons, menu entries and pages that the signed-in user's permissions
  do not allow. Before, a viewer saw them and got a 403 on click. The
  server still checks every request; this changes only what is shown.
  - **Start Scan** (Dashboard, Switches, switch detail, command palette)
    needs `scan:trigger`.
  - **Add Switch, Import switches, Edit and Delete** need
    `switches:write`. **Delete device, bulk actions, tagging and
    re-classify** need `devices:write`.
  - **New schedule** and the schedule row actions need
    `schedules:manage`. **Add Channel, Send test, Edit and Delete** on
    notification channels need `notifications:manage`. **Add Rule, Use
    template and Delete rule** need `alert_rules:write`.
  - **Acknowledge** and **Delete** on alerts need `alerts:acknowledge` and
    `alerts:write`. The **Deliveries** column shows only to admins.
  - **AI Chat**, **AI settings** and the AI tab in Settings need
    `ai:query`. **Retired Assets** and **Anomaly Results** show only to
    admins.
  - The setup checklist and the first-run wizard show only the steps the
    user can do. A viewer who has no switches yet sees "Ask an
    administrator to add a switch" instead. The welcome dialog and empty
    pages no longer tell a viewer to add a switch or run a scan.
  - A bookmark to AI Chat, Retired Assets or Anomaly Results opens a short
    notice for a user who may not use the page.
- **Terraform: PostgreSQL 18 in every module.** All Terraform modules now
  use PostgreSQL 18, the same major version as Compose and Helm. Before,
  they used PostgreSQL 16.
  - Managed services: AWS RDS, Azure Flexible Server, Google Cloud SQL,
    OCI Database with PostgreSQL, DigitalOcean and Linode all offer 18
    today. Each module README names its source.
  - Proxmox and vSphere install `postgresql-18` from the PGDG apt
    repository. Hetzner and Nutanix run the `nx1x/netmapper-postgres`
    image, PostgreSQL 18 from 0.2.0 on.
  - **Back up first.** A database that an older module created on
    PostgreSQL 16 changes on the next apply:
    - OCI replaces the DB system, and its data is lost.
    - AWS, Azure, Google Cloud, DigitalOcean and Linode run an in-place
      major version upgrade.
    - Proxmox and vSphere keep PostgreSQL 16 until you recreate the
      database container or VM, which destroys its data.
    - See each module README, `docs/operations/restore.md` and the
      PostgreSQL 18 part of `docs/operations/upgrade.md`.
  - The DigitalOcean and Linode modules no longer set
    `NETMAPPER_SCHEDULER_ENABLED`, because scheduled scans are on by default.
- **Breaking:** a value saved in Settings now wins over `.env`. The `.env`
  value is the start value. The order is: the saved value, then `.env`,
  then the default. This holds for every setting in **Settings >
  Advanced**, the telemetry switch and audit log retention.
  - Who is affected: deployments that set a knob in `.env` and expect it to
    override the UI. A value saved in the UI before the variable was added
    to `.env` now wins again. Check **Settings > Advanced** and **Settings >
    Telemetry** after the upgrade.
  - A field that `.env` sets stays editable. It says "Set in .env as
    NETMAPPER_X. A value saved here wins." **Use .env value** deletes the
    saved value. The API takes `null` for the same thing.
  - To keep the old behaviour, set `NETMAPPER_SETTINGS_ENV_LOCK=true` and
    restart the backend. `.env` then wins, and those fields are read-only.
  - Audit retention: only a value saved from this release on wins over
    `NETMAPPER_AUDIT_RETENTION_DAYS`. The seeded value of older installs
    does not, so the upgrade does not shorten retention.
  - The metrics token: a saved token wins over `NETMAPPER_METRICS_TOKEN`,
    so you can replace a leaked `.env` token from the UI. A saved token
    that cannot be read still refuses every request.
  - Saving the `.env` value itself deletes the saved value. With `.env` at
    72, you can still save the default of 24.
  - The audit row of each change records the value that was in force
    before and after, and which saved values were cleared.
  - The JWT secret, the encryption key and the database URL stay
    `.env`-only. No credential rotation is needed. See
    [docs/operations/upgrade.md](docs/operations/upgrade.md).

- **New look for buttons, cards, tables and forms.** Buttons are pills with
  no shadow, 40px tall (44px on touch screens); secondary buttons have a
  raised fill and a strong edge. Cards, panels, the top bar and the side
  menu are flat with a 1px border. Menus, dialogs and tooltips float on one
  soft shadow. The active page in the side menu has navy text, bold, and a
  2px accent bar; the active tab has a 2px accent line. Status chips and
  alerts use the status fill with the status colour for text or the 4px
  left edge. Inputs have a strong outline and a 2px navy outline on focus.
  Tables and data grids have a header band, row lines, a band on hover, and
  a navy bar on selected rows. Every control shows the same 2px navy focus
  ring (pale navy in dark mode), never the accent colour. Button ripples are
  off. KPI numbers on the Dashboard and Admin tiles are now in the body text
  colour; the tile colour stays on the icon.
- **New look across the pages: status marks, KPI tiles, mono data and
  headings.** Every status mark (online, offline, warning, port up and
  down, SSH host key state, scan diff panels) uses the theme status colours
  and also has a word and an icon of its own shape. Online and offline have
  about the same luminance, so colour is never the only cue. KPI tiles on
  the Dashboard, Statistics and Admin pages show the number in the serif KPI
  font in the body text colour. MAC and IP addresses, port names, tokens
  and SSH host key fingerprints use IBM Plex Mono from the theme. Page
  titles use one heading style. Leftover fixed colours that broke dark
  mode are gone: the import preview rows, the maintenance window error box
  and the page tour highlight.
- **New palette and fonts, the same as the website.** The web app uses the
  Field Notebook colours: navy (`#1f3a5f`, pale navy `#a9c1e0` in dark
  mode) on a warm paper ground (`#f7f4ee`, ink `#14181e` in dark mode), and
  earthy status colours for online, warning and offline. Text is Source
  Sans 3, page titles are Source Serif 4, and data can use IBM Plex Mono.
  The three font files are vendored unmodified from Adobe and IBM (SIL OFL
  1.1) in `frontend/public/fonts/`, with their licences and checksums; see
  `docs/fonts.md`. No font CDN, so air-gapped installs keep working. Corners
  are rounder (12px) and only menus and dialogs keep a shadow. The global
  focus ring is now 2px in navy (pale navy in dark mode).
- **The organization accent colour now only marks things.** In
  **Settings > Organization**, "Accent colour" marks the active page and
  items that need attention. It no longer replaces the navy of buttons,
  links and the top bar. The default is amber (`#c77700`, `#e29a2f` in dark
  mode). A stored `#1565c0` or `#1976d2`, the old default blue, counts as
  "not set". A colour with less than 3:1 contrast on the page ground is
  darkened (light mode) or lightened (dark mode) until it reaches 3:1; the
  settings page says when that happens.
- **New look for the Topology and the charts.** Every chart takes its
  colours from one place (`frontend/src/theme/dataviz.ts`): navy first,
  then the subtle ink, then eight earthy colours. Status colours appear only
  where they mean status, and the churn lines also differ by dash. Grid
  lines, axes and legends use the theme colours in light and dark mode.
  On the Topology, a switch's ring shows scan freshness by line style
  (solid under 1 hour, dashed under 24 hours, dotted for older or never)
  and by an icon with a text label, not by colour alone. A legend above the
  canvas explains them. Links no longer animate; a traced path is a thick
  accent line. A link line gets wider when two switches share more than one
  link. Heatmaps use a navy ramp, and edge heatmaps also scale the line
  width. The VLAN heatmap writes the dominant VLAN and its share on each
  node. The VLAN edge colours are a new palette of eight earthy colours.
  Each clears 3:1 on the page in both modes and avoids the status hues.
  Each pair stays apart with simulated colour blindness (tested in
  `frontend/src/theme/dataviz.test.ts`). The canvas, zoom controls,
  mini-map and legends follow dark mode.

- **Scheduled scans are on by default.** The default of
  `NETMAPPER_SCHEDULER_ENABLED` is now `true`, so saved scan schedules run
  after a restart without extra setup.
  - The release `docker-compose.yml` and the Helm chart no longer set the
    variable. Compose passes it through empty, so the default or the value
    saved in Settings applies.
  - Installs that ran the release compose file or the Helm chart see no
    change: both set it to `true` before.
  - Bare-metal installs and the dev compose file did not set it, so their
    scheduled scans were off. They now run after the upgrade.
  - To turn scheduled scans off, change it in **Settings > Advanced**, or set
    `NETMAPPER_SCHEDULER_ENABLED=false` in `.env`. Restart the backend.

- **New look for the sign-in screens and the brand mark.** The sign-in,
  forgot password and reset password screens use an outlined card. Its hero
  is navy in light mode and the band colour in dark mode, and every text
  pair in it meets AA contrast. The NETMapper mark takes its colours from
  the theme: navy rings (pale navy in dark mode) and the brand amber sweep,
  even when an admin picks another accent. The favicon and app icons were
  already the website's icons and stay as they are. The browser bar follows
  the top bar colour of each mode. After the upgrade, the service worker
  renews its cache once (`netmapper-v3`), so installed apps drop the old
  look.
- **New look for the first-admin setup step and the Welcome dialog, with
  corrected steps and links.** The setup step on the sign-in card has a
  serif title, a short note on where the one-time setup code is (the
  `install.sh` output or the backend log line `NETMAPPER SETUP CODE:`), the
  password rules under the password field, and an outlined error next to
  the button. The Welcome dialog has a serif title and three numbered steps.
  The steps now match the app: **Start Scan** is at the top of the
  Dashboard and Switches pages (there is no scan icon in the top bar), and
  schedules are in **Settings > Schedules**. Each step links to its guide in
  `docs/`. `docs/admin/first-time-setup.md` describes the web setup step
  and uses the same button and menu names.

- **Consistent empty states.** Every list, table and chart that can be empty
  now shows the same placeholder: a small line drawing, one plain sentence,
  and the one next action when the user may do it. This covers Devices,
  Switches, Neighbors, Topology, Alerts, Schedules, notification channels,
  alert rules, DHCP sources, Compare Scans and the Dashboard and Statistics
  charts.
  - The action is a real button or link, for example **Add your first
    switch**, **Start Scan** or **Review alert rules**. Users without the
    permission get the "Ask an administrator" sentence and no button.
  - Schedules showed two empty messages at once; it now shows one.
  - A filter that hides every row now says so, instead of "No switches
    configured".

- **"Scan now" after Trust scans only that switch, and it is also offered
  after Forget.** In the **SSH host key** panel of a switch, **Scan now**
  used to scan all active switches. It now scans that one switch, through
  the same scan flow and progress chip. After **Forget key**, the panel
  also offers **Scan now**, so the next connection pins a key at once
  (`accept-new`) or stores it as pending (`strict`). If a scan already
  runs, the panel joins that scan, which may not include the switch. The
  DHCP source dialog has no **Scan now**, as before.

- **"Run port scan" on the switch page scans only that switch.** It used
  to scan all active switches, although its tooltip said "against this
  switch".

### Added

- **Alert rules fire.** Before this change, alert rules were stored and
  shown, but they never fired by themselves: only anomaly detection
  created alerts. Now NETMapper checks every active rule after each scan.
  It creates one alert per match, with a plain-language why, and sends it
  only to the rule's own active channels. The rule throttle applies.
  - Supported types: `device.new`, `device.offline`, `device.online`,
    `device.moved` (other switch), `device.moved_port` (same switch, other
    port), `device.ip_changed`, `scan.failed`, `switch.unreachable` and
    `credential.decrypt_failed`. Older names such as `new_device` and
    `device_offline` still work. `GET /alert-rule-types` lists them.
  - Conditions: `vlans`, `switch_ids`, `vendor` (`null` means unknown
    vendor only), `minutes_offline` and `include_partial`. NETMapper checks
    `minutes_offline` rules once a minute and fires once per offline period.
  - Safety limits: no `device.new` alerts on the first successful scan, and
    at most 50 alerts per rule per scan plus one summary alert.
  - The API now refuses a new rule with an unsupported type (HTTP 422).
    Older rules with other types still load and save. The rule response has
    a new `supported` field, and the Alerting settings page marks such rules
    **Never fires**. The alert type field is now a list of the supported
    types.
  - The first-run starter rules now use supported types. "Device count
    spike" is replaced by "New device with unknown vendor"; anomaly
    detection still reports a device count spike.
- **Why an alert fired.** Every new alert stores a plain-language reason:
  the rule or detector, the condition and threshold, the observed value,
  the time window, the device, switch or port it concerns, and when it
  started. Statistical anomalies (EWMA, STL, change-point and the others)
  also store the model's reason and the expected range against the actual
  value.
  - On the Alerts page, **Why** on a row opens the details, with links to
    the alert rules and to the affected devices.
  - Alerts created before this release show "No details recorded for this
    alert".
  - Notifications add one line `Why: <summary>` to the message. PagerDuty
    sends only the title, so it gets no line.
  - The generic webhook gets a new top-level `why` field. Its other fields
    are unchanged, so existing receivers keep working.
  - `GET /alerts` and `GET /alerts/{id}` return a new `why` field. The data
    lives in the existing `context` column (`context.why`); there is no
    migration. See `docs/alerts.md`.
- **New since your last visit.** The Dashboard shows a small card with the
  new devices, new and resolved alerts, switches that changed state and
  finished scans since your previous visit. Each count links to a filtered
  list. Devices and Alerts mark new rows with **New**. **Mark all as seen**
  clears the marks.
  - The last visit is per user and kept on the server, in the existing
    user preferences table; there is no migration. The server writes it at
    most once per 5 minutes. A gap of 30 minutes or more starts a new
    visit.
  - New routes: `POST /me/visit` and `POST /me/visit/mark-seen`. Counts
    follow the user's permissions. Neither route writes an audit row.

- **First-run guide.** One guided path for a new user after the first
  login. It replaces the Welcome dialog, the first-run wizard and the
  Dashboard setup checklist.
  - Five steps: add a switch, run the first scan, look at Devices and
    Topology, set a scan schedule, and add an alert channel (optional).
    Each step links to its page and its guide. **Start Scan** and **Add
    starter alert rules** work from the guide.
  - Steps are marked done by themselves from real data: switches, scan
    history, schedules and notification channels. The Devices and Topology
    step is done when the user opens one of them after a scan.
  - The guide shows "N of M steps done" and the next step. A Dashboard card
    shows the same progress until the required steps are done.
  - **Close** hides it until the next login. **Don't show again** stops it.
    The account menu entry **First-run guide** opens it at any time.
  - The state is kept per user on the server (view preference
    `first_run_guide`). No secrets are stored.
  - A user whose role cannot do a step sees where to look instead, as the
    Welcome dialog did for viewers.

- **Ctrl+K search.** The command palette now searches switches (name, IP),
  devices (MAC, IP, hostname, vendor), ports, VLANs and alerts, next to
  pages, settings and actions such as "Run scan now" and "Add switch".
  Ctrl+K or Cmd+K opens it on every page, and so does "/" when the focus
  is not in a text field. Results are grouped by type, with MAC and IP
  addresses in the mono face. Before you type, it shows your recent
  items (kept per user in the browser). Arrow keys move, Enter opens and
  Escape closes and returns the focus. The palette uses the ARIA combobox
  and listbox pattern. Entries and result groups you have no permission
  for are hidden. A switch or port opens the switch page, a VLAN opens the
  topology map filtered to it, and a device opens its timeline. The data
  comes from the new read-only `GET /search?q=` route. It needs a
  signed-in user, and each group needs the read permission of its own
  list route. `q` is 2 to 100 characters, at most 10 rows per group, and
  the route allows 120 requests per minute per client IP. The palette
  waits 250 ms after the last key and cancels older requests. Reverse
  proxy users: the frontend nginx config now also forwards `/search`.
- **Table density: Comfortable or Compact.** The account menu has a
  "Table density" choice, and the palette has a command for it. Compact
  shows more rows: DataGrid compact rows, small table cells and dense
  lists. On touch screens Compact keeps rows and list items at least
  44 px tall. Colours do not change, so contrast stays the same in light
  and dark mode. The choice is saved per user in the browser, like the
  theme mode. A table that sets its own density keeps it.

- **Dev and CI: Terraform check against local cloud emulators.** The new
  `scripts/terraform-floci.sh` runs `terraform init`, `plan`, `apply` and
  `destroy` for the AWS, Azure, GCP and OCI modules against the Floci
  emulators, with no cloud account. It checks that each module plans and
  that its PostgreSQL resource asks for version 18. The emulators run in
  mock mode, pinned by digest, on an internal Docker network with no route
  out. All credentials are throwaway values. The new workflow
  `terraform-floci.yml` runs it for each cloud on changes under
  `terraform/`. It is not a required check. Some resources are plan only
  because the emulators do not support them, for example the OCI database
  on PostgreSQL 18. See `docs/development/terraform-floci.md` for what each
  cloud covers and what the check does not prove. Nothing changes in the
  product images or the shipped compose files.

- **Scan some switches only: `switch_ids` on `POST /scan`.** The optional
  body `{"switch_ids": [3, 7]}` limits a manual scan to these switches.
  No body or an empty list scans all active switches, as before.
  Duplicates are removed. An unknown id answers 404 and a disabled switch
  400, before any scan starts. A scoped scan takes the same lock and
  counts against the same cooldown and hourly limit as a full scan. The
  new `scan_history.switch_ids` column (migration
  `0060_scan_history_switch_ids`, reversible) stores the scope. The
  `scan.trigger`, `scan.complete` and `scheduled_scan.run` audit rows,
  `GET /scans/{id}` and `GET /scan-history` show it (`null` means all
  active switches).

- **The accessibility widget in the app, and a back to top button.** Every
  screen, including sign-in, loads the Sienna accessibility widget (bottom
  left). Users can change text size, spacing, contrast and the font, among
  other settings. It is the same widget as on the website: release
  `v2.1.0-nx1x.2`, MIT, vendored unmodified in
  `frontend/public/vendor/sienna/` with the OpenDyslexic font (SIL OFL
  1.1). It is self-hosted and loads nothing from another host, so the
  Content-Security-Policy stays as it was and air-gapped installs keep
  working. A "back to top" button (bottom right) appears after you scroll
  down 400 px. It moves focus to the main content and does not animate
  when you prefer reduced motion. See `docs/sienna.md`.

- **E2E: accessibility checks in dark mode, and visual snapshots.** The axe
  check (`frontend/e2e/axe-a11y.spec.ts`) now runs every route in the light
  and the dark theme. It also covers Statistics, DHCP Sources, Admin and the
  login screen. Critical and serious findings still fail the job. The new
  `frontend/e2e/95-visual-snapshots.spec.ts` takes full-page screenshots of
  ten screens in both themes. The E2E workflow uploads them as the
  `visual-snapshots` artifact for 14 days. The screenshots are for review
  by eye; no pixel comparison fails the job. The chart tooltips on
  Statistics and the Dashboard now use the theme's text and paper colours:
  the series colours on a white panel failed the text contrast check, and
  in dark mode the label was light text on white.
- **Print views and an inventory report.** The Dashboard, Switches, a
  switch's detail page, Devices and Alerts now print cleanly, or save as a
  PDF from the browser's print dialog. Paper is black on white, also in
  dark mode, without the side menu, top bar, buttons, accessibility widget
  or back-to-top button. Switches, Devices and Alerts print every row of
  the current filter as a plain table (at most 2,000 rows, with a note if
  rows are left out), not one page of the grid. Table headers repeat on
  each page, rows do not split, and link addresses are not printed. A
  switch's page also prints its ports and LLDP/CDP neighbors. The last
  line says "NETMapper <version>, printed <date>" and the organisation
  name. The new **Inventory report** (Dashboard button) shows the counts,
  the switch list, the last scan time and the open alerts on one page. See
  "Print and PDF" in `docs/user-guide.md`. No new dependency.
- **Dashboard and Alerts on a phone.** At phone width (360 to 430 px) the
  Dashboard shows the KPI tiles in two columns, and each chart becomes a
  short list with counts. Alerts show as cards with the severity word and
  icon, title, object, time and the "why" line if there is one. Actions
  are buttons with 44 px targets, with no swiping. The top bar fits
  without the theme word, and nothing scrolls sideways. Desktop is
  unchanged.
- **Feature hints, with the guides bundled in the app.** A "?" next to the
  title of the main pages opens a small card. It says in two sentences what
  the page does, and links to its guide and to troubleshooting. The pages
  are Dashboard, Switches, the switch page, Devices, Topology, Statistics,
  Alerts, Schedules, Alerting settings, DHCP sources, SSH host keys, the
  Admin console, Advanced settings and Network tools.
  - The guides ship in the image. The build copies every `docs/**/*.md`
    file into the app, and nginx serves them under `/help/docs/`. A new
    guide viewer shows them, so the guides match the version you run and
    work without internet access. "Open online" opens the same file on
    GitHub at the release tag.
  - The new `docs/user-guide.md` has one section for each page.
  - The card is keyboard accessible: Escape closes it, and focus returns to
    the "?" button. Every role sees it. The help panel button now shows a
    book icon, so it does not look like the "?".
  - All texts and links live in `frontend/src/data/page-help.ts`. A test
    checks that every link names an existing file and heading.
  - Image builds need `docs/` as a named build context:
    `docker build --build-context docs=docs -f frontend/Dockerfile frontend`.
    Compose and the workflows pass it.

### Fixed

- **My profile, Organization and Compare Scans open again.** The account
  menu's **My profile**, **Settings > Organization** and **Compare Scans**
  sent the user to the Dashboard, because the page router did not know these
  three pages. A test now checks that the router accepts every page the app
  renders.

- **Terraform Azure: the default PostgreSQL SKU was not valid.** The default
  `postgres_sku = "Standard_B2s"` failed the azurerm plan check ("is not a
  valid sku name"). The default is now `B_Standard_B2s`, with the tier prefix
  the provider needs. A custom value needs the prefix too (`B_`, `GP_` or `MO_`).

- **The help panel linked to website pages that do not exist.** "Open the
  docs" in the help panel opened `/docs/<page>` on the website, for example
  `/docs/dashboard`, which returns "not found". It now opens the guide for
  the page from the guides bundled in the app.

- **The hourly scan limit counted each manual scan twice.** A manual scan
  wrote a `scan.trigger` audit row when the user asked for it and another
  when it ended. The limit counted both, so a user was refused at half the
  configured number. The row at the end of a manual scan now has its own
  action, `scan.complete`, and only `scan.trigger` counts. The per-user
  cooldown now starts when the user asks for a scan, not when the scan
  ends; a running scan still blocks a new one (409). A filter or a
  script that read the end-of-scan result (device count, status) from
  `scan.trigger` must now read `scan.complete`. Scheduled scans still
  write `scheduled_scan.run`. Device bulk rescans now write
  `scan.complete` instead of `scan.trigger`.
- **Topology: the layout is a tree, not a grid.** The core switch (a name
  with "core" or "spine", else the switch with the most switch links) is at
  the top. Its neighbours sit one level below, and so on. External
  neighbours hang under the switch that sees them. Switches with no link go
  in a grid under the tree. **Reset layout** puts every node back on the
  tree.
- **Topology: links no longer loop around a node.** Each link now leaves
  and enters a node on the facing side (top, bottom, left or right). Before,
  every link left the bottom of one node and entered the top of the other,
  so a link to a node above made a loop.
- **Topology: a dragged node no longer jumps back.** The page reloads its
  data every 10 seconds and used to rebuild every position. Nodes now keep
  their position and selection across reloads; only new nodes get a place.
- **Topology: link labels of sibling links no longer touch.** Labels such as
  "Uplink1 -> Downlink10" and "Uplink1 -> Downlink11" now sit at staggered
  points along their links. Each label shows its two ports on two lines,
  and long names are shortened (`GigabitEthernet1/0/1` to `Gi1/0/1`). The
  full text stays in the label's tooltip.

## [0.2.1] - 2026-12-24

Bug fix and security release for 0.2.0. Nothing breaks, and no step is
needed during the upgrade: run `scripts/upgrade.sh` with the four values of
this release. No credential rotation is needed.

### Fixed

- After an admin trusts or forgets an SSH host key, the "key refused"
  alert goes away at once. NETMapper clears the host key error code on
  every switch and DHCP source with that host and port. It does this in
  the same transaction as the audit row, and the audit row lists them.
- After **Trust this key**, the SSH host key panel on the switch page
  offers **Scan now**. It uses the normal scan button flow: if a scan
  already runs, it shows the progress of that scan.
- A scan whose switches all failed now has the status `failure`, not
  `success`. A scan where only some switches failed keeps the status
  `success`. In both cases `error_message` names the failed switches, with
  the host key code when there is one, and the scan message in the app
  shows them. The API shape and the status values do not change.
- The Switches page help now explains SSH host keys and links to the SSH
  host keys guide.
- The "last used" time of an API token is now saved. Before, it stayed
  empty, so you could not see which tokens were still in use. The time is
  written at most once a minute per token, on its own connection.
- The schema self-check no longer warns about `license_records` and
  `license_check_attempts` on a clean database. Migration 0029 creates
  these reserved tables, and Core has no model for them. The tables stay.
- A re-run of `install.sh` on a host that already has an admin user now
  exits 0 and says that an admin exists. Before, it exited 1 after the
  stack had started. The checks before the start are unchanged.
- `upgrade.sh` now counts the same tables as `rollback.sh` reads from a
  backup. It counted the partitioned parent `device_observation` as well,
  so it showed one table more and counted those rows twice. The data and
  the copy check were not affected.
- The log line for a failed AI provider connection test writes the stored
  config id, not the id from the request path (code scanning,
  log injection). The path id is already checked as an integer, so no log
  line could be forged before. No credential rotation or re-deploy needed.

### Changed
- The anomaly rule `consecutive_missed_scans` counts scans with the status
  `failure`. Scans whose switches all failed now have that status, so the
  rule can fire where it stayed silent before.
- Release notes no longer repeat the install steps. They link to the
  install and upgrade guides on netmapper.nx1xlab.dev, and keep the
  release's image values, signatures and checksums.

### Security
- CI secrets moved from the repository into GitHub environments
  (`codecov`, `core-boundary`, `snyk`), so only the job that needs a secret
  can read it. No user impact; no rotation needed.

## [0.2.0] - 2026-12-24

Database and SSH release. The database image moves from PostgreSQL 16 to
18.7. Switch scans, switch auto-detect and the SSH DHCP sources now check
the SSH host key of each device before they log in, with screens to review,
trust and forget keys. API tokens get service users, a format that secret
scanners find, a per-token rate limit and their id in the audit log. Five
changes are **Breaking**:

- **PostgreSQL 16 to 18.7.** Put the `docker-compose.yml` of 0.2.0 in
  place, then run `scripts/upgrade.sh` of 0.2.0 with all four values from
  these notes. It copies the database with a dump and restore and keeps
  the old volume `pg_data` as the way back (`scripts/rollback.sh`). Do not
  run `docker compose up` with the new file first. Steps and rollback:
  [docs/operations/upgrade.md](docs/operations/upgrade.md#020-postgresql-18).
- **The `/tools/*` probes need a `write` API token.** A token with only the
  `read` scope now gets 403. Give scripts that call them a `write` token.
  The web app is not affected.
- **The API rate limit is now enforced, per API token.**
  `NETMAPPER_API_RATELIMIT` (default `120/minute`) was documented but not
  applied. A script above it now gets 429 with `Retry-After`. Slow the
  script down, or raise the limit in `.env`.
- **SSH host keys are checked, and the policy `auto-add` is removed.** The
  default is `accept-new`, and it now applies to switch scans too. The
  first scan after the upgrade trusts the key it sees. If `.env` sets
  `NETMAPPER_SSH_HOST_KEY_POLICY=auto-add`, set `accept-new` or `strict`,
  or remove the line (NETMapper uses `accept-new` and logs a warning).
  With `strict`, trust each key before the first scan.
- **Extension builds only:** the frontend extension hook is renamed
  (`@netmapper/pro` to `@netmapper/extension-ui`, `frontend/src/pro/` to
  `frontend/src/extension-ui/`, `NETMAPPER_PRO_UI` to
  `NETMAPPER_EXTENSION_UI`). Core users do nothing.

### Added

- **SSH host key API.** New routes to see, trust, forget and fetch the SSH
  host key of a switch or an SSH DHCP source: `GET
  /switches/{id}/ssh-host-key` (`switches:read`), `GET
  /dhcp/sources/{id}/ssh-host-key` (admin), `GET /ssh-host-keys`, `POST
  /ssh-host-keys/{id}/trust`, `DELETE /ssh-host-keys/{id}`, and `POST
  .../ssh-host-key/probe` for a switch or a DHCP source (all four need
  `ssh_host_keys:manage`). Trust needs the pending fingerprint in the body
  and answers 409 when the pending key changed again. A probe runs only
  the SSH key exchange (no login) and only for an existing switch or
  source. It never trusts a key by itself, also under `accept-new`: an
  admin confirms it with trust. Trust, forget and probe are written to the
  audit log. A read-only API token cannot call them. `GET /switches` now
  has `ssh_host_key_status`, and DHCP sources have `uses_ssh`. Both fields
  are additive, so `api_version` stays 1.
- **SSH host keys in the web app.** The switch page has an **SSH host key**
  panel: status, key type, SHA256 fingerprint (with a copy button), who
  trusted the key and when, and first and last seen. When the device
  presents a key that is not trusted, the panel shows the stored and the
  presented fingerprint side by side. Users with `ssh_host_keys:manage`
  (admins by default) get **Trust this key**, **Forget key** and **Fetch key
  now**, each with a confirmation dialog. The trust dialog repeats the
  fingerprint and asks the admin to compare it with the device console
  first (for example `show ip ssh`). A scan refused by the key check shows
  an alert on the switch page with a link to the panel. The switches table
  shows a **Key changed** or **Key untrusted** chip that opens the switch
  page. When adding a switch is refused by the key check, the dialog shows
  the fingerprint and, for users who may manage keys, **Trust and retry**.
  SSH DHCP sources get a **Host key** button and dialog, and a host key
  error links to it. **Admin > SSH host keys** lists every stored key, with
  status and host filters and Forget. **Settings > Advanced** shows a
  select for settings with a fixed list of values, such as
  `ssh_host_key_policy`.
- **Service users:** a user that cannot sign in (no password; password,
  two-factor and password-reset logins all refuse it) and only owns API
  tokens. A token of a service user acts with that user's role (viewer,
  operator or a custom role), not with an admin's; the `admin` role is
  refused. New routes, for admins with a cookie session only (an API token
  gets 403): `POST /admin/service-users` and
  `POST /admin/users/{id}/api-tokens`. `GET /admin/api-tokens` now lists
  your own tokens and the tokens of every service user, with the owner
  (`owner_id`, `owner_username`, `owner_is_service_account`), and takes
  `?user_id=`; rotate and revoke work on the same set. In the web app,
  **Admin > Users** has **Add service user** and a token dialog to create
  (shown once), list and revoke its tokens. Every step is audited.
  `GET /admin/users` and `GET /auth/me` show `is_service_account`. Migration
  0058 adds `users.is_service_account`.
- **Audit rows name the API token:** every audit row written during a
  request made with an API token stores the token id (`api_token_id`,
  migration 0058; null for web sessions and older rows).
  `GET /admin/audit-log` returns it with `api_token_name` and
  `api_token_prefix` and filters by `api_token_id`; `GET /audit-log`
  returns it; the CSV export has a new last column, `api_token_id`, and the
  same filter. The audit log page shows "via token <name>". `GET /auth/me` now
  returns `token_id` for a token.
- **Terraform modules for Hetzner Cloud and Nutanix AHV (beta):**
  `terraform/hetzner` and `terraform/nutanix` create one server or VM that
  runs the release Docker Compose stack with all three images (see
  [docs/install/terraform.md](docs/install/terraform.md)).

### Changed

- **Breaking: PostgreSQL 18.** The database image `nx1x/netmapper-postgres`
  moves from PostgreSQL 16 to 18.7 (official `postgres:18.7` base, same
  hardening; PostgreSQL 18 is supported until 2030-11-14). PostgreSQL 18
  cannot open the data of PostgreSQL 16, so the database moves to a new
  volume, `pg18_data`, mounted at `/var/lib/postgresql` (data directory
  `/var/lib/postgresql/18/docker`, the layout of the official image).
  Existing installs: put the `docker-compose.yml` of this release in place,
  then run `scripts/upgrade.sh <version> <backend-digest> <frontend-digest>
  <postgres-digest>` of this release. It copies the database from the old
  volume `pg_data` with a dump and restore, and checks the row count of
  every table. The old volume `pg_data` is kept, unchanged, as the way back
  to 0.1.x: put the old `docker-compose.yml` back and run
  `scripts/rollback.sh`. Remove `pg_data` yourself when you no longer need
  it. Do not run `docker compose up` with the new file before `upgrade.sh`:
  it would start an empty database; `install.sh` now stops in that case.
  No credential rotation is needed. Steps, rollback and checks:
  docs/operations/upgrade.md, section "0.2.0: PostgreSQL 18". The dev
  stack, the CI database services and the Postgres test container use
  `postgres:18.7` too.
- **Breaking: SSH DHCP sources: default host key policy `auto-add` is now
  `accept-new`, and `auto-add` is removed.** `NETMAPPER_SSH_HOST_KEY_POLICY`
  now applies to switch scans too, accepts `accept-new` (default) or
  `strict`, and is also in **Settings > Advanced** (`ssh_host_key_policy`).
  If `.env` still sets `auto-add`, NETMapper logs a warning at startup and
  uses `accept-new`; any other unknown value means `strict`. New fields:
  `last_scan_error_code` on switches (`GET /switches`), `last_error_code`
  on DHCP sources (`GET /dhcp/sources`), `code` in a failed DHCP source
  test, and `error_code` on batch import rows. Adding a switch without a
  device type answers 409 with the code and the key fingerprints when the
  key is refused. New permission `ssh_host_keys:manage`, given to the
  admin role only (migration 0059).
- **Breaking: network probes need a `write` token.** `GET /tools/dns`,
  `/tools/ping`, `/tools/traceroute`, `/tools/port-scan` and `/tools/mtu`
  now return 403 to an API token with only the `read` scope. These probes
  send traffic from the NETMapper host, so a read-only token must not
  start them. Scripts that call them with a `read` token need a `write`
  token. The web app is not affected: the routes stay GET, and a session
  needs only the `tools:run` permission, as before. No credential
  rotation or re-deploy is needed.
- **Breaking: API rate limit now applies to API tokens, per token.**
  `NETMAPPER_API_RATELIMIT` (default `120/minute`) was documented for all
  API requests, but the backend did not apply it to any request. It now
  applies to every request made with an API token. Each verified token has
  its own budget (counted by token id), so one agent cannot use up the
  budget of another token or of the people who work from the same host.
  The first request of a token after a start, and bearer values that are
  not valid tokens, count per client IP. A script that sends more than the
  limit with one token now gets 429 with `Retry-After`. Web sessions are
  not limited by it, as before. No credential rotation or re-deploy is
  needed.
- **Breaking (extension builds only):** the frontend extension UI hook has
  new names. Core users are not affected. Extension builds must use the new
  names:
  - the import alias `@netmapper/pro` is now `@netmapper/extension-ui`
  - the drop-in folder `frontend/src/pro/` is now
    `frontend/src/extension-ui/`
  - the build variable `NETMAPPER_PRO_UI` is now `NETMAPPER_EXTENSION_UI`

  `.gitignore` and `frontend/.dockerignore` still ignore the old folder, so
  an old extension checkout is never committed or copied into the image.
  `scripts/check-core-boundary.sh` blocks the new folder and every old name.
- **Switch edit form shows the login name and port:** `GET /switches` (and
  the switch returned by `POST /switches` and `PUT /switches/{id}`) now
  includes `username` and `port`, and the Edit Switch dialog fills them in.
  Every user with `switches:read` now sees the login user name of each
  switch (for SNMPv3, the SNMPv3 user). Passwords, SNMP communities, SSH
  keys and key passphrases are still never returned, and a blank password
  or key on edit still keeps the stored one. The change is additive, so
  `api_version` stays 1.
- **API token format:** new and rotated API tokens start with `nmt_` and
  end with a checksum (42 characters). Secret scanners such as gitleaks
  and GitHub secret scanning can now find leaked tokens with few false
  positives; the repository's `.gitleaks.toml` has the rule. A token with
  the `nmt_` marker and a wrong checksum is rejected before any database
  lookup. Existing tokens keep working; you do not need to rotate them.
  Migration 0057 widens the stored token prefix to 12 characters. See
  docs/api/getting-started.md for the format and the regular expression.
- **The app uses the same NETMapper mark and icons as the website.** The
  favicon (`logo.svg`), the PWA icons and the link preview image now show
  the navy radar mark with the amber sweep. New icons: `favicon.ico` (16, 32
  and 48 px), `apple-touch-icon.png` (180 px) and a maskable 512 px manifest
  icon. The sidebar, the login, password reset and About screens draw the
  mark inline (`BrandMark`), so it follows the theme. An organization logo
  still has priority, and the mark shows if that image fails to load. The
  manifest and `theme-color` use `#1f3a5f`. The service worker cache is now
  `netmapper-v2`, so installed apps drop the old logo.
- Backend log messages and comments now say "extension" for features that
  an extension adds, for example the active-active scheduler warning and
  the unknown `vault` secrets provider warning.
- Development moves to GitHub: every Core change is now a pull request on
  this repository. The workflows README lists `core-boundary.yml` and its
  optional `CORE_LEAK_PATTERNS` secret.
- CI runs the full backend test suite on PostgreSQL 18 too (new job
  `Run Tests (Postgres)`), with the same 70% coverage gate.

### Deprecated

- `NETMAPPER_SSH_KNOWN_HOSTS_FILE` (deprecated in 0.2.0, removed in 0.3.0).
  SSH host keys are kept in the database now. While the variable is set,
  the keys in that known-hosts file are imported once at each startup; an
  imported key never replaces a trusted key that differs, and hashed host
  names are skipped.

### Fixed

- **Upgrade to 0.2.0 after a rollback could lose data.** After a rollback
  to 0.1.x, `pg18_data` still holds the old copy. With the new
  `docker-compose.yml` and the old pins, the 0.1.x `db` could start an empty
  database. `upgrade.sh` then used the old copy and backed up the empty
  database, and the printed rollback restored that empty backup. Data
  written after the rollback was then in no volume and no backup. Now
  `install.sh` starts nothing while `pg_data` exists and `.env` holds the
  pins of another release, or while the copy in `pg18_data` does not match
  `pg_data`. `upgrade.sh` records a fingerprint of `pg_data` in its done
  marker and refuses a copy when `pg_data` changed after it. It also
  refuses when the running `db` is PostgreSQL 16 without `pg_data`.
  `upgrade.sh` does not back up, and `rollback.sh` does not restore, a
  database with no users unless you add `--allow-empty`. `rollback.sh`
  prints the row counts of the backup first. Each refusal changes nothing
  and prints the steps to go on. No credential rotation or re-deploy is
  needed. See docs/operations/upgrade.md.
- `GET /admin/system` and the AI chat export showed the version as `0.1.0`
  in every release. Both now show the running version.
- The E2E workflow runs on every pull request. It is a required check, and
  its path filter left docs-only PRs waiting for a check that never ran. It
  also runs on Renovate PRs again.
- `scripts/check-core-boundary.sh` no longer fails inside a git worktree or
  submodule, where `.git` is a file that holds an absolute path.
- **Image license annotation:** the manifest and index annotations of the
  published images now carry the same license as the image label
  (`PostgreSQL AND AGPL-3.0-only` for the database image), not the
  repository default `AGPL-3.0`.

### Security

- **Switch scans now check the SSH host key.** Before, netmiko accepted any
  key from a switch, so a device that took over a switch's address got the
  stored switch password. Switch scans, switch auto-detect (add switch and
  the batch import) and the SSH DHCP sources now check the key against a
  store in the database (new table `ssh_host_keys`, migration 0059; one key
  per host and port). With the default policy `accept-new`, the first key
  of each device is trusted and a changed key is refused. A refused device
  receives no password or SSH key: the check runs after the key exchange
  and before login. The scan fails with `last_scan_error_code`
  `ssh_host_key_changed` (`ssh_host_key_unknown` under `strict`,
  `ssh_host_key_store_unavailable` when the store cannot be read). Changed
  and refused keys are written to the audit log once per new fingerprint.
  The first scan after the upgrade trusts the key it sees. No credential
  rotation or re-deploy is needed. To accept a changed key, an admin checks
  it and then trusts or forgets it on the switch page or in the host key
  dialog of the DHCP source.
- Database image: two new HIGH findings in the Kerberos client libraries
  (krb5 1.21.3-5+deb13u2), CVE-2026-144713 and CVE-2026-144715, are
  accepted until 2027-01-23 in `deploy/postgres/.trivyignore`. Neither can be
  reached: logins never use Kerberos (only `peer` and `scram-sha-256`), and
  the image has no Kerberos server (`kadmind`, `krb5kdc`). Debian has no fix
  yet; a later image rebuild takes the fixed packages. No action needed.
- CI workflows: every job permission above `contents: read` now has a
  comment that says why the job needs it, and pinned actions carry a plain
  version comment. No permission changed. No user impact, no credential
  rotation or re-deploy needed.

## [0.1.3] - 2026-12-19

Hardening release. NETMapper now ships its own database image
(`nx1x/netmapper-postgres`), the backend image moves to Alpine with no
known vulnerability at release time, and API tokens can no longer create
tokens or grant rights. Three changes are **Breaking**:

- `.env` needs the new `NETMAPPER_POSTGRES_DIGEST`. Upgrade with
  `scripts/upgrade.sh` and all four values from these notes (see
  docs/operations/upgrade.md).
- The API token routes need an admin login session, not an API token.
- The routes that create or change users, passwords, roles and 2FA need a
  login session too.

### Added

- **Related projects in About:** the About dialog and the Settings About
  tab list three public repositories, each marked "planned" (no code yet):
  netmapper-cli (command-line tool, later with an MCP server, planned for
  1.1), netmapper-extension-sdk (toolkit for extension authors, first draft
  planned with 0.6.0) and netmapper-catalog (public list of free
  extensions, planned for 1.1). The URLs are defined once, in
  `frontend/src/branding.ts`.
- **`api_version` in `GET /capabilities`:** an integer version of the HTTP
  API contract, now 1. It goes up by one only on a breaking API change, so
  a client can check that it fits the server. Defined once, as
  `API_VERSION` in `backend/netmapper/main.py`.
- **Token details in `GET /auth/me`:** the response now has `auth_method`
  (`"session"` or `"api_token"`). With an API token it also has
  `token_scopes`, `token_name` and `token_expires_at`; for a session these
  are null. The token value and its hash are never returned.
- **OpenAPI snapshot:** `docs/api/openapi.json` holds Core's OpenAPI schema
  (plugins off, sorted keys), for contract tests outside this repository.
  `scripts/export-openapi.sh` writes it. `backend/tests/test_openapi_snapshot.py`
  fails when it differs from the code and names the command to update it.

### Changed

- **CI action and tool updates:** the GitHub Actions move to their newest
  releases that are at least 14 days old (for example checkout 6.1.0,
  harden-runner 2.23.0, codeql-action 4.39.5), each still pinned to a
  commit SHA. The image scan uses Trivy 0.76.2, and the pre-commit ruff
  hook moves to 0.17.6, the version in `requirements-dev.txt`.
- **Release notes show the changes:** the GitHub Release page now starts
  with "What's changed", the CHANGELOG section of that version. Before,
  it showed only the install steps, images and checksums. A release tag
  without a CHANGELOG section now fails before any image is built
  (`scripts/changelog-section.sh`).
- **Renovate runs twice a day:** dependency updates are opened in two
  windows, 00:00-04:00 and 12:00-16:00 UTC, instead of at any time.
  Security fixes still come at any time.
- **Image descriptions:** each release image now carries its own
  description (label and index annotation), which GHCR shows on the
  package page. The README lists all three images on Docker Hub and GHCR.
- **Backend image on Alpine:** the base is now `python:3.13.18-alpine`
  (Alpine 3.25, musl) instead of Debian slim, with the same Python 3.13 and
  the same non-root uid 1001, so existing volumes keep working. All Python
  packages still install from hash-checked wheels only. The image keeps
  BusyBox (`/bin/sh`), iputils `ping` (without setuid; it uses an
  unprivileged ICMP socket as before), `traceroute`, the CA certificates
  and tzdata. It drops pip, sqlite, readline, ncurses, gdbm, libuuid,
  musl-utils, scanelf and, last, apk itself. Trivy 0.70.0 finds no
  vulnerability in it, at any severity. With the same scanner and database
  on 2026-12-19, the 0.1.2 image has 67 LOW and MEDIUM findings and 10
  without a rating. The glibc entry in `.trivyignore` is gone with the
  Debian base.
- **Breaking:** the `db` service of `docker-compose.yml` runs
  `nx1x/netmapper-postgres` instead of the official `postgres:16.16` image,
  pinned by `NETMAPPER_VERSION` and `NETMAPPER_POSTGRES_DIGEST`, with a
  read-only root file system. The data volume stays as it is. `.env` now
  needs `NETMAPPER_POSTGRES_DIGEST`: run `scripts/upgrade.sh` of 0.1.3 with
  all four values from the release notes (docs/operations/upgrade.md,
  "0.1.3: the db image changes"). `upgrade.sh` and `install.sh` stop with a
  clear message when the pin is missing, and `rollback.sh` asks for the
  0.1.2 `docker-compose.yml` first. The compose file no longer carries the
  database init scripts inline (the image has them), so
  `scripts/check-compose-init.sh` is gone. CI scans the image on every pull
  request (`dependencies.yml`) and every 6 hours after a release
  (`image-scan.yml`, with `deploy/postgres/.trivyignore`).
- **Anomaly scoring:** the change-point scorer uses its own PELT
  implementation (`netmapper/changepoint.py`, RBF kernel cost) on numpy and
  scipy. The `ruptures` dependency is removed. The breakpoints are the same
  as with ruptures 1.1.10 on a stored parity fixture of 120 cases. ruptures
  has no musllinux wheels, so this unblocks an Alpine backend image.
- Build: the frontend builds with Node 26 (`node:26.14.0-alpine`, pinned
  by digest) instead of Node 24. The GitHub workflows, the GitLab CI
  `NODE_IMAGE`, the dev container and the Dagger frontend gate use Node 26
  too. The frontend image still serves static files with nginx, so it
  ships no Node at runtime.
- **Renovate rules:** Renovate no longer changes the Terraform
  `required_version` ranges, no longer touches `image.tag` and
  `image.digest` in the Helm values, keeps nginx on the 1.30.x stable
  line, and opens redis minor updates in their own merge request.
- Code cleanup: `device_classifier.VALID_DEVICE_KINDS` is the public name
  of the device kind set (it was `_VALID_DEVICE_KINDS`). The unused
  `auth._DEFAULT_API_RATELIMIT` is gone; the default `120/minute` lives in
  the settings registry.
- Docs: ROADMAP.md matches the website roadmap, and the edition wording is
  shorter.
- CI: the "Core boundary" check (`scripts/check-core-boundary.sh`) now
  matches the plugin package name in any case and with `-`, `_` or `.`,
  so a distribution name in docs or config fails the check too.

### Fixed

- **Accessibility:** the sidebar items and the Add Switch, Export CSV, Reset
  layout and page-tour Back buttons now keep their visible text as their
  accessible name. The tooltip text is the description. Screen readers and
  voice control now match what is on screen. The E2E suite also passes
  again: its tool, webhook and 2FA specs now match the loopback block and
  the password check before 2FA setup.

- **Docs:** the `POST /admin/api-tokens` docstring listed scopes that only a plugin
  adds as valid. Core accepts only `read` and `write`; a plugin may add
  more.
- **Tests:** every backend test file now passes on its own and in reversed
  or shuffled order. `test_plugin_migrations.py` failed alone: its fake
  plugin loader answered every entry-point group, so pydantic loaded the
  fake plugin. A test that set the log level to ERROR left the root logger
  there, so a later test lost its WARNING records; the root level is now
  restored after every test. The audit retention frontend tests use a light
  DataGrid stub and no longer near the 5 s vitest timeout under CPU load.
- **Tests:** a full SQLite backend run (with coverage) now peaks at about
  0.57 GB RSS instead of about 4.4 GB, and no longer grows with each test.
  FastAPI caches every dependency callable, so each test's `get_db`
  override kept its session, engine and in-memory database alive; the
  override now reads the session from a holder that teardown empties, and
  `test_db` disposes of its engine. App startup queued about 7 scheduler
  jobs per client on the stopped APScheduler; they are now removed after
  each test. The ARP resolver property tests disposed of no engines, which
  left about 550 open databases.
- **Tests:** three slow frontend tests now run in about 40 to 370 ms
  instead of about 470 to 1000 ms on one CPU. These are AISettings "Save
  button calls POST", FirewallChannelsAdmin "renders Firewall / ARP tab
  label" and Neighbors "search field accepts and clears". They use the
  DataGrid stub where the page has a grid, `renderFast` and `fireEvent`.
  The Firewall and Neighbors `usePolling` mocks now pick data by fetcher,
  not by call order. The Firewall test connection test and the Neighbors
  search tests now check their result.
- **Backend:** the login check sets `password_ok` before the user lookup
  branches, so no value is stored and then never read (CodeQL
  `py/unused-local-variable`). The login result does not change. A new
  test checks that unknown, inactive and wrong-password logins each fail
  after exactly one password check.

### Security

- **Breaking: tokens cannot mint tokens.** Every `/admin/api-tokens` route
  (create, list, rotate, revoke) now needs an admin cookie session from
  `POST /auth/login/json`. A request authenticated with an API token gets
  403 with the message "API tokens cannot manage API tokens". A login token
  sent as an `Authorization: Bearer` header also gets 403 there. Before, a
  leaked `write` token could create a new token that never expires and keep
  access after the first token was revoked. Scripts that managed tokens
  with a token or a bearer header stop working on purpose. Log in with a
  cookie jar and send `X-CSRF-Token` instead
  ([docs/api/getting-started.md](docs/api/getting-started.md)). These
  routes now check CSRF even when an `Authorization` header is present.
- **Breaking: tokens cannot grant credentials or privileges.** The routes
  that create users, change a user, reset passwords or change roles now
  need a cookie session, like the token routes above. These are `POST
  /admin/users`, `PATCH` and `DELETE /admin/users/{id}`, and `POST
  /admin/users/{id}/reset-password`, `/role`, `/unlock` and
  `/force-password-rotation`. The 2FA changes also need it: `POST
  /me/2fa/setup`, `/verify`, `/disable` and `/regenerate-backup-codes`. An
  API token gets 403 with "API tokens cannot manage API tokens, users,
  roles or two-factor authentication"; a login token sent as a bearer
  header also gets 403. Before, a `write` token held by an admin could
  create a new admin with a known password, sign in and mint tokens.
  Read routes are unchanged: a token with read access can still call
  `GET /admin/users`, `/admin/roles`, `/admin/permissions`,
  `/admin/rbac/permissions`, `/admin/rbac/roles` and `/me/2fa/status`.
  Scripts that managed users or 2FA with a token stop working on purpose.
- **Plugin allowlist.** Core loads a plugin only if its distribution name is
  in `NETMAPPER_PLUGIN_ALLOWLIST` (comma-separated). The default is empty:
  unset or empty means Core loads no plugin (deny by default). To load a
  plugin, set the variable to its distribution name. An installed package
  that advertises a `netmapper.plugins` entry point and is not on the list
  is not imported: Core logs a WARNING that names it. This breaks only a
  deployment that installs a plugin: set the variable to keep loading it. Each loaded plugin gets an
  INFO line with its name, version and distribution. Values from package
  metadata go through `log_safe`.
- **Extensions add, never replace.** A plugin can no longer replace a
  built-in DHCP provider, scanner device type, notification channel kind,
  audit export format (`csv`) or secrets provider (`env`, `file`), or a
  name that another registration already holds. The registry logs an ERROR
  and raises `ValueError`, which stops startup when it happens inside a
  plugin. Before, `DhcpProviderFactory.register` and
  `ScannerFactory.register_scanner` let the last writer win. The firewall
  scanner registry is now read-only. Core logs the active secrets provider
  and the scheduler coordinator at startup.
- **`log_safe` escapes bidi and invisible format characters:** U+200B to
  U+200F, U+202A to U+202E, U+2060 to U+2064, U+2066 to U+2069, U+FEFF and
  every other Unicode format character (category Cf) become `\uNNNN`
  (`\UNNNNNNNN` above U+FFFF). A "Trojan Source" string (CVE-2021-42574)
  in a username or hostname can no longer reorder what a log reader sees.
- **Own database image, `nx1x/netmapper-postgres`:** built by the release
  workflow from `deploy/postgres/Dockerfile`, signed with cosign, with an
  SBOM, like backend and frontend. It is `postgres:16.16` with Debian
  updates, without gosu (it runs as uid 999) and without perl, gnupg, apt,
  util-linux, login, ncurses tools, systemd, sqlite, the locale sources and
  dpkg. Trivy 0.70.0 finds 1 CRITICAL and 11 HIGH in it, against 2 CRITICAL
  and 103 HIGH in its base (the `postgres:16.16` build of 2026-12-16) and 2
  CRITICAL and 115 HIGH in the build that `docker-compose.yml` pins. The 12
  left have no fix and are
  accepted in `deploy/postgres/.trivyignore` with reasons, until
  2027-01-18. One more HIGH appeared on 2026-12-19: CVE-2026-137717 in the
  Kerberos libraries (krb5). Debian has no fix yet. The flaw is in the
  Kerberos server (KDC), which the image does not contain, and NETMapper's
  database never uses Kerberos logins. It is accepted on the same terms,
  until 2027-01-18. NETMapper is under active development: each release
  rebuilds the image with the newest Debian packages, so the fixes arrive
  as soon as Debian ships them. `release.env` and the release notes carry its digest
  (`NETMAPPER_POSTGRES_DIGEST`). The `db` service of `docker-compose.yml`
  runs it (see Changed).
- **db service hardening in `docker-compose.yml`:** runs as uid 999 with no
  Linux capabilities and `no-new-privileges`, socket directory and `/tmp`
  on tmpfs. Its own `pg_hba.conf` replaces the one in the data volume, which
  has `trust` for the socket and for 127.0.0.1: `scram-sha-256` over TCP
  from the stack's network and 127.0.0.1 only, `peer` on the socket, no
  `trust`. Connections and disconnections are logged. An existing volume
  needs no change. To get these settings, put the new `docker-compose.yml`
  in place (see docs/operations/upgrade.md).
- **Scripts:** `upgrade.sh` takes the postgres digest as an optional fourth
  argument and brings the db container up to date before the migrations.
  `rollback.sh` restores that pin too. `install.sh` writes it into `.env`.
- **AI settings:** a failed "Test connection" probe
  (`POST /me/ai-configs/{id}/test`) now returns a fixed message, not the
  provider error text (CodeQL `py/stack-trace-exposure`). The status and
  the `{ok, detail}` shape do not change. The redacted error goes to the
  server log and to `last_error`, which the provider card shows.
- **Passwords:** the Have I Been Pwned check comments now say why it uses
  SHA-1. The range API needs the SHA-1 of the password, and only the first
  5 hex characters are sent. Passwords are stored with bcrypt. The code
  already used `usedforsecurity=False`.

- **Sensitive logging review:** all 18 CodeQL
  `py/clear-text-logging-sensitive-data` alerts were read from source to
  log call. None logs a password, token, key or secret value. The
  insecure-development-key and JWT-secret warnings now write the setting
  names as text, so no variable named like a secret reaches the log call.
  The other alerts log setting names, MAC addresses or password policy
  text.
- **Workflow permissions:** `codeql.yml` and `scorecard.yml` have only
  `contents: read` at the top. The jobs that upload results ask for
  `security-events: write` themselves.
- **Workflow pinning:** pip and pip-tools for the lock drift checks install
  from the hash-locked `.github/workflows/requirements/pip-tools.txt`
  with `--require-hashes`. The E2E bootstrap step reads JSON with `jq`
  instead of piping `curl` into `python3`, and no longer prints the start
  of the login token. The dev container copies Node 24 from the official
  `node` image (pinned by digest) instead of piping the NodeSource setup
  script into `bash`. It had Node 20 before.
- **Workflow hardening:** every `actions/checkout` sets
  `persist-credentials: false`. The release workflow passes the image
  digest and matrix values to the shell as environment variables, and
  creates the GitHub Release with the `gh` CLI instead of a third-party
  action.

## [0.1.2] - 2026-12-18

Security release: new HIGH vulnerabilities were published for packages in
the 0.1.1 images after 0.1.1 shipped. The 0.1.2 images carry no known HIGH
or CRITICAL vulnerabilities at release time, except one accepted finding in
`.trivyignore` (see below).

### Security

- **Frontend image:** rebuilt on a newer `nginx:1.30.9-alpine` build
  (same tag, new digest). busybox, busybox-binsh and ssl_client go from
  1.37.0-r32 to 1.37.0-r35 (CVE-2026-38754, CVE-2026-124747).
- **Backend image:** rebuilt with `apt-get upgrade`. login.defs goes to
  1:4.17.5-0+deb13u1 (CVE-2026-150246). The production image now also
  removes dpkg itself, as the last build step, so dpkg's CVE-2026-91094
  (no fix yet) is not in the image. Nothing in the container installs or
  queries packages at runtime.
- **Accepted finding:** CVE-2026-146838 in libc6 (no fixed Debian package
  yet). It affects only the CP1255 character set of the yi_US locale; the
  image has only the C.UTF-8 locale. The `.trivyignore` entry expires on
  2027-01-18.
- **HTTPS overlay:** the same newer `nginx:1.30.9-alpine` build.
- **Frontend dev dependencies:** minimatch 11.0.10 (cross-spawn stays at
  7.1.1). Neither is in the image.
- **CI:** `image-scan.yml` uploads to Security > Code scanning only for our
  own images, one category per image repository without the version, so
  alerts close when a fixed release ships. A HIGH or CRITICAL finding in
  our images fails the run. Third-party images (postgres, nginx, certbot,
  redis) are still scanned, but their findings are warnings in the log and
  the job summary. The run fails in a separate job, after the upload.
- **Log injection:** user-controlled values (device names, addresses,
  request fields) are escaped before they reach a log line, so CR, LF and
  other control characters cannot forge or hide log entries (CodeQL
  py/log-injection). Values CodeQL flagged as sensitive are no longer
  logged.
- **SSH DHCP sources:** new opt-in host key checking with
  `NETMAPPER_SSH_HOST_KEY_POLICY` (`accept-new` or `strict`) and
  `NETMAPPER_SSH_KNOWN_HOSTS_FILE`. Empty keeps today's behaviour (any key
  accepted), so no existing scan breaks.

### Added

- **CI:** two new checks on GitHub. "Core boundary" runs
  `scripts/check-core-boundary.sh` on every pull request and push to `main`.
  It fails if code from outside Core, key material, stray secrets or
  licensing code is in the tree. "Frontend tests" runs ESLint, the type
  check, vitest and the production build.

### Changed

- **Docs:** shorter edition wording in the README, NOTICE, ROADMAP,
  CONTRIBUTING and the versioning and dependency policy docs. The login
  footer now says AGPL-3.0.

### Removed

- The GitHub sponsor button (`.github/FUNDING.yml`) and the sponsor line in
  the README. NETMapper asks for no support or donations.

### Fixed

- **Tests:** vitest gives each test 20 s in CI (`CI` set) instead of 5 s.
  Render tests timed out on slow shared runners with no bug behind them.
- **Code quality:** unused imports and variables removed, empty `except`
  blocks log at debug level or say why they are empty, `exit()` replaced
  with `SystemExit` (CodeQL notes).

## [0.1.1] - 2026-12-13

Security release: the images carry no known HIGH or CRITICAL
vulnerabilities at release time. The 0.1.0 images had 26 (backend) and 27
(frontend, 5 of them CRITICAL), all published after 0.1.0 was built.

### Security

- **Backend image:** a newer `python:3.13.18-slim` base, and
  `apt-get upgrade` in the build, so Debian security fixes are always in.
  The production image now leaves out what the app never runs:
  `openssh-client` (all SSH goes through paramiko), pip (with its bundled
  urllib3, msgpack and setuptools), bash, perl, util-linux, mount, login,
  ncurses, sqlite, sed, tar, apt and the PAM modules. A build check fails
  if the app no longer imports or a removed package comes back.
- **Frontend image:** built on the official `nginx:1.30.9-alpine` (was
  `nginxinc/nginx-unprivileged:1.30.6-alpine`, which lags weeks behind),
  with `apk upgrade`, and without the unused nginx modules and curl. It
  still runs as uid 101 on port 8080.
- **HTTPS overlay:** `nginx:1.30.9-alpine` and `certbot/certbot:v5.11.0`.
  The dev stack uses `redis:8.8.5-alpine`.
- **CI:** the image scan now scans the production stage (it scanned the
  development stage before) and the frontend image too. A new workflow,
  `image-scan.yml`, scans the latest release images and every third-party
  image in the compose files every 6 hours and reports to Security > Code
  scanning.

### Changed

- **Backend image:** the entrypoint runs under `/bin/sh` (POSIX), because
  the image has no bash. Inside the backend container, `bash`, `cp`, `mv`,
  `sed` and `tar` are not available. `docker compose exec backend sh`
  still works, and so do `python -m netmapper.create_admin` and the other
  documented commands.
- **Renovate** may open pull requests at any time, not only on Monday
  mornings. The cooldowns stay the same; security updates skip them.
- **Docs:** the README is shorter. The full feature list, the
  configuration reference and the API route table moved to
  `docs/features.md`, `docs/configuration.md` and `docs/api/reference.md`.

## [0.1.0] - 2026-12-13

First public release of NETMapper Core: self-hosted network discovery and
inventory with an AI assistant.

### Added

- **Discovery:** scanners that read MAC and ARP tables and LLDP/CDP
  neighbors over SSH, for 11 switch vendors: HP Comware, HP ProCurve, Cisco
  IOS/IOS-XE, Cisco NX-OS, Aruba AOS-CX, Aruba AOS-Switch, Juniper Junos,
  Dell OS10, Extreme EXOS, Nokia SR Linux and SONiC. An SNMP scanner
  (SNMPv2c and SNMPv3) and mock scanners for evaluation are also included.
- **Discovery:** manual scans and scheduled scans, per switch or for all
  switches.
- **Discovery:** ARP data from Check Point, Fortinet and Palo Alto
  firewalls, and DHCP lease correlation for Kea, ISC dhcpd, MikroTik
  RouterOS, Windows DHCP (SSH and WinRM), pfSense and OPNsense, among others.
- **Inventory:** MAC address, IP address, hostname, vendor (IEEE OUI), VLAN,
  port and first and last seen time for every device. Device change history
  and CSV export.
- **Inventory:** daily anomaly scoring for device churn, IP churn, VLAN
  outliers and unknown devices.
- **Topology:** an interactive LLDP/CDP map with zoom, pan, export, a
  "Follow MAC" mode and saved views.
- **Alerts and channels:** alert rules for a new device, a missing device,
  vendor, VLAN or custom field conditions.
- **Alerts and channels:** delivery by email (SMTP), Slack, Microsoft Teams,
  generic webhook (HMAC-signed), Telegram, Discord, Mattermost, PagerDuty and
  OpsGenie. Per-rule throttling, per-channel quiet hours and a delivery
  record for each attempt.
- **AI assistant:** a read-only chat about your inventory through an
  OpenAI-compatible provider (for example OpenAI, Anthropic, Google, Groq,
  OpenRouter, Azure or a local Ollama). It can use only five read-only
  tools. AI keys are encrypted at rest. Conversations export as Markdown or
  JSON.
- **RBAC:** a catalog of 25 permissions in 13 categories and three built-in
  roles: admin, operator and viewer.
- **API tokens:** tokens with the `read` or `write` scope. A token acts with
  its creator's permissions. A `read` token can call only GET, HEAD and
  OPTIONS.
- **2FA:** TOTP two-factor authentication with backup codes.
- **Security:** login with an HttpOnly cookie and a CSRF token, bcrypt
  password hashes, a Have I Been Pwned check (k-anonymity) when a password
  is set, and login rate limits. Switch credentials, channel settings and AI
  keys are encrypted at rest.
- **Audit log:** a persistent record of every privileged and changing
  action. Retention is 90 days by default and can be changed.
- **Backups:** `scripts/backup.sh`, `scripts/restore.sh`,
  `scripts/upgrade.sh` and `scripts/rollback.sh` for Docker Compose
  installs. They need only Docker on the host. `upgrade.sh` takes a backup
  first and prints the rollback command if a step fails.
- **Install methods:** a one-command installer that checks every download
  against `SHA256SUMS`, a quickstart zip, Docker Compose with an optional
  HTTPS overlay (Let's Encrypt), a bare-metal installer with a systemd unit,
  and a Helm chart and Terraform modules (both beta). Images for `linux/amd64` on
  Docker Hub and GHCR, pinned by digest and signed with cosign.
- **Install methods:** `docker-compose.yml` works on its own, with only a
  `.env` next to it. It carries the database role scripts inline, and it is
  a release asset listed in `SHA256SUMS`. A sparse git clone is documented
  too.
- **Operations:** Prometheus metrics, a Settings > Advanced page for
  operational settings, policy documents that users must accept, and an
  installable web app (PWA).
- **Privacy:** an anonymous daily usage ping that sends nothing in this
  release, because no destination is configured. See [PRIVACY.md](PRIVACY.md).
- **Extensions:** a plugin interface (`netmapper.extensions`, entry point
  group `netmapper.plugins`) with plugin API version `1`. A plugin must
  declare the same plugin API version in `plugin_api`. If the value differs
  or is missing, the backend logs both values and refuses to start. A
  plugin can ship its own Alembic migration branch.
  `GET /capabilities` lists the version of each loaded plugin in
  `plugin_versions`.

## How to upgrade

1. Copy the new release's version and its image digests from its GitHub
   release notes (three digests from 0.1.3 on: backend, frontend and
   postgres).
2. In the directory that holds `docker-compose.yml` and `.env`, run:

   ```bash
   scripts/upgrade.sh <version> <backend-digest> <frontend-digest> <postgres-digest>
   ```

   It backs up, pulls, migrates, recreates and checks readiness. If a step
   fails, it prints the rollback command.

From 0.1.x to 0.2.0, first put the `docker-compose.yml` and the `scripts/`
of 0.2.0 in place: the database moves to PostgreSQL 18 and `upgrade.sh`
copies it.

The installer and the quickstart zip put the `scripts/` folder next to
`docker-compose.yml`. Details: [docs/operations/upgrade.md](docs/operations/upgrade.md).

## Support

- Contact: <https://nx1xlab.dev/contact>
- Product: [netmapper.nx1xlab.dev](https://netmapper.nx1xlab.dev)

<sub>Pre-1.0 software. Always test in a non-production environment first.</sub>

[Unreleased]: https://github.com/NX1X/NETMapper/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/NX1X/NETMapper/releases/tag/v0.2.0
[0.1.3]: https://github.com/NX1X/NETMapper/releases/tag/v0.1.3
[0.1.2]: https://github.com/NX1X/NETMapper/releases/tag/v0.1.2
[0.1.1]: https://github.com/NX1X/NETMapper/releases/tag/v0.1.1
[0.1.0]: https://github.com/NX1X/NETMapper/releases/tag/v0.1.0
