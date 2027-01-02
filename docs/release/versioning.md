# Versioning and support

This page explains how NETMapper numbers its releases. It also covers what
a version number promises, which release is supported, and how upgrades
and deprecations work.

---

## Semantic Versioning

NETMapper follows [Semantic Versioning](https://semver.org/). A version has
the form `MAJOR.MINOR.PATCH`, for example `0.2.1`.

### Before 1.0.0

NETMapper is pre-1.0. Until `1.0.0`, the rules are:

| Release | Example | What it may contain |
|---|---|---|
| MINOR | `0.2.0` to `0.3.0` | New features. May contain breaking changes. |
| PATCH | `0.2.0` to `0.2.1` | Bug fixes and security fixes. Not meant to break anything. |

If a patch release must break something (for example, to close a security
hole), the CHANGELOG marks it as breaking. Read it before you upgrade.

The 0.9.x line is the last step before 1.0. It brings no new features: the
API and the configuration are frozen, and 0.9.x releases bring fixes from
testing. NETMapper stays on 0.9.x for a long time, until enough users have
tested it on real networks. Separate tools (the CLI, MCP support, the SDK
and the catalog) have their own version numbers and can ship before 1.0.

### From 1.0.0 on

Standard SemVer applies. Breaking changes come only in a MAJOR release.
MINOR releases add features without breaking. PATCH releases fix bugs.

### What counts as a breaking change

A change is breaking if you must act when you upgrade. Examples:

- A REST API path, field, status code or auth rule is removed or changed.
- An environment variable or setting is renamed, removed or changes its
  meaning or default.
- A key in `.env`, `docker-compose.yml` or the Helm values changes.
- An upgrade needs a manual step (for example, a credential rotation or a
  manual database step).
- A backup made by an older release can no longer be restored.

### How breaking changes are announced

1. The CHANGELOG entry sits under its usual heading (`Changed`, `Removed`,
   `Security`).
2. The entry starts with **Breaking:**.
3. The entry says what changed and what you must do before or after the
   upgrade.
4. The GitHub release notes repeat it under "Breaking changes".

The [CHANGELOG](../../CHANGELOG.md) follows
[Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

## Which version numbers exist

### The application

One version number covers the backend and the frontend. Every release
publishes both images with the same version.

The running backend reports its version in `GET /capabilities`:

```json
{"edition": "core", "version": "0.1.0", "plugin_versions": {}, "features": []}
```

This endpoint needs no login. `plugin_versions` maps the name of each
loaded plugin to its own version. Without plugins it is empty. From 0.5.0
(planned), `edition` is deprecated. It stays `"core"`. See
[The extension interface](#the-extension-interface).

The backend reads its version from one file,
`backend/netmapper/__version__.py`. The API, `/metrics`, the update check
and telemetry all use that value. The frontend gets its version at build
time: the release workflow passes the tag version to the image build.

Before a release is built, the release workflow runs
`scripts/check-version.sh` with the version from the tag. The check fails
and names the file if one of these is not the tag version:
`backend/netmapper/__version__.py`, `backend/pyproject.toml`,
`frontend/package.json`, `frontend/package-lock.json` (both copies) and
`appVersion` in `helm/netmapper/Chart.yaml`. It also fails on any other
hard-coded version in `backend/netmapper` or `frontend/src`. Run it
yourself before you tag, for example `scripts/check-version.sh 0.1.0`.
A backend test runs it with the current version on every pull request.

To bump the version, change these five files in one commit.

### Git tags

| Tag | Meaning |
|---|---|
| `vX.Y.Z` | A full release, for example `v0.1.0`. |
| `vX.Y.Z-<suffix>` | A pre-release, for example `v0.2.0-beta.1`. |
| `stable` | Moves to the newest full release. Pre-releases do not move it. |

The one-line installer URL (`https://netmapper.nx1xlab.dev/install.sh`)
redirects to the installer at the `stable` tag, not at `main`.

### Container images

Each release publishes two images, to Docker Hub and to GHCR:

- `docker.io/nx1x/netmapper-backend` and `ghcr.io/nx1x/netmapper-backend`
- `docker.io/nx1x/netmapper-frontend` and `ghcr.io/nx1x/netmapper-frontend`

| Image tag | Set on | Moves? |
|---|---|---|
| `X.Y.Z` (for example `0.2.1`) | every release, also pre-releases | No. One release. |
| `X.Y` (for example `0.2`) | full releases only | Yes, to the newest patch of `X.Y`. |
| `latest` | full releases only | Yes, to the newest full release. |

A tag can move, but a digest cannot. Always pin images by version and
digest, for example `0.2.1@sha256:...`. The release notes list the digests.

Do not run `latest` in production. Before 1.0, `latest` can move to a new
MINOR release, and a MINOR release can break.

### The Helm chart

The chart (in beta) has two version fields in `helm/netmapper/Chart.yaml`:

| Field | Meaning |
|---|---|
| `version` | The version of the chart itself. It changes when the templates or defaults change. |
| `appVersion` | The NETMapper release that the chart deploys. It matches the application version. |

If `image.tag` is empty, the chart uses `appVersion` as the image tag. The
chart always pulls the image by digest, so `image.digest` is required.

The chart is not published to a chart repository. Install it from
`helm/netmapper` in a checkout of the release tag.

### The REST API

The API has no version of its own and no version in the URL (`/v1/...`).
It follows the application version. API changes follow the rules above, so
a breaking API change is marked in the CHANGELOG.

When the interactive API docs are on, the OpenAPI schema also carries the
application version. They are off when `NETMAPPER_ENV=production`.

### The extension interface

Extensions (called plugins before 0.5.0) use the interface in
`backend/netmapper/extensions.py`. Its version is a string with one
integer. Today it is `PLUGIN_API_VERSION = "1"`.

- An extension declares the version it was written for.
- The backend loads an extension only if that value equals its own. If the
  value differs or is missing, the backend logs both values and does not
  start.
- The version changes only when the interface changes so that an existing
  extension would break. It does not follow MINOR releases.
- A change of the interface version is in the CHANGELOG, as a breaking
  change.

#### Interface version "2" (planned for 0.5.0)

This is the target design for 0.5.0. It is not implemented yet. The
interface is described in [Extension interface version "2"](../extensions/interface.md).

- **Breaking change.** Interface "2" replaces interface "1". The backend
  loads only extensions for interface "2". An extension for interface "1"
  stops startup, as a wrong version does today. Extensions must be updated
  before the upgrade to 0.5.0.
- **New names, old names as aliases.** `netmapper.extensions`, `Extension`
  and `EXTENSION_API_VERSION` replace `netmapper.plugins`, `Plugin` and
  `PLUGIN_API_VERSION`. The old names stay as aliases in the 0.5.x
  releases only. An entry point in the old group logs a deprecation
  warning.
- **Both allowlist variables work.** The backend accepts
  `NETMAPPER_EXTENSION_ALLOWLIST` and `NETMAPPER_PLUGIN_ALLOWLIST`.
- **The manifest is versioned with the interface.** The field `interface`
  in `netmapper-extension.toml` must be `"2"`. The schema is
  [manifest.schema.json](../extensions/manifest.schema.json).
- **`edition` in `GET /capabilities` is deprecated.** It stays, always
  `"core"`, so the API version stays 1. It goes away at the next API
  version change.
- **Pre-release tags for testing.** Extension authors can test against an
  unreleased Core with a pre-release tag `vX.Y.Z-alpha.N`, for example
  `v0.5.0-alpha.1`. A pre-release can still change the interface. Only the
  full release `vX.Y.Z` fixes it.

---

## Support policy

Only the latest release is supported. Fixes go into the next release. There
are no backports to earlier releases. [SECURITY.md](../../SECURITY.md) states
the same rule for security fixes.

To stay supported, upgrade to each new release.

---

## Upgrade path

- **Database migrations always go forward.** The backend container applies
  them when it starts (`alembic upgrade heads`).
- **You can skip releases.** The migrations of every release in between run
  in order. Read the CHANGELOG entries of every release in between. Follow
  any stop that an entry asks for.
- **Downgrades are not supported**, unless the release notes say so for a
  specific release. An older release must not run against a newer database
  schema.
- **To go back, restore a backup.** Take a backup before every upgrade. The
  Docker Compose upgrade script does this for you. To go back, restore that
  backup with the previous images. Data written after the backup is lost.

The steps are in the [upgrade runbook](../operations/upgrade.md).

---

## Deprecation

A deprecated feature still works, but it will be removed or changed later.

1. The CHANGELOG lists the deprecation under `Deprecated`. The entry names
   the replacement, if there is one.
2. The entry names the earliest release that can remove the feature.
3. Where practical, the backend logs a warning when the feature is used.
4. The feature keeps working for at least two MINOR releases and at least
   three months after the deprecation, whichever is later. Example:
   deprecated in `0.3.0`, removed in `0.5.0` at the earliest, and not
   before three months have passed. A security problem can shorten this;
   the CHANGELOG then says why.
5. The removal is listed under `Removed`, as a breaking change.

From 1.0.0 on, a deprecated feature is removed only in a MAJOR release.

**Exception for security:** if keeping a feature leaves users exposed, it
can change or go without a notice period. The CHANGELOG then says why.

---

## For contributors

- Do not change version numbers in a pull request. The maintainer sets them
  when a release is cut.
- Add a CHANGELOG entry under `[Unreleased]`, as
  [CONTRIBUTING.md](../../CONTRIBUTING.md) describes.
- If your change is breaking, start the entry with **Breaking:** and say
  what users must do.
- To deprecate something, follow the deprecation steps above.
