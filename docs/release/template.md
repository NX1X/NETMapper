# Release notes template

This file is the canonical template for NETMapper release notes. Copy it for
each release and fill in the sections. Sections marked "(omit if empty)" can
be removed if there is nothing to put in them.

The release notes are published at:
- GitHub Releases: `https://github.com/NX1X/NETMapper/releases/tag/v<version>`
- In-app update notification: the backend's update check compares the
  running version with the published image tags and points admins to the
  release.

`.github/workflows/release.yml` writes its own release body (install
commands, digests, cosign verification, `SHA256SUMS`). Use this template for
the human-written part.

---

## Template (copy from here)

---

# NETMapper v<version>

Released: YYYY-MM-DD

## Highlights

<!-- 2-4 bullet points. What is the most important thing that shipped? -->
<!-- Focus on user-visible impact, not implementation detail. -->
- ...
- ...

## Breaking changes (omit if empty)

<!-- A breaking change is anything that requires operator action on upgrade: -->
<!-- changed env var names, removed API fields, schema changes that need manual steps, -->
<!-- credential rotation, changed default behavior. -->

### <Title of breaking change>

What changed: ...

What operators must do before or after upgrading: ...

## Upgrade notes

Upgrade from vX.Y.Z:

```bash
# Docker Compose: in the directory with docker-compose.yml. It backs up,
# pulls, migrates and checks readiness, and prints the rollback command if
# a step fails.
scripts/upgrade.sh <version> <backend-digest> <frontend-digest> <postgres-digest>
```

```bash
# Helm
helm upgrade netmapper helm/netmapper --values my-values.yaml
```

```bash
# bare-metal: re-run the install script with the new source
sudo bash scripts/install-baremetal.sh --source-dir /path/to/checkout-of-v<version>
```

Migrations run automatically on backend startup. No manual migration steps
are required unless noted in Breaking changes above.

See [docs/operations/upgrade.md](../operations/upgrade.md) for the full
upgrade runbook including rollback.

## New features (omit if empty)

### <Feature name>

Brief description. What problem does it solve? How does the operator enable
or use it?

## Fixes (omit if empty)

- **<Component>:** Brief description of the fix.

## Security (omit if empty)

<!-- Every security entry MUST state: -->
<!-- (1) what was vulnerable, (2) user impact, -->
<!-- (3) whether credential rotation or forced redeploy is required. -->

### <CVE or description>

- Vulnerability: ...
- User impact: ...
- Credential rotation required: Yes/No
- Forced redeploy required: Yes/No

## Dependency updates (omit if empty)

| Package | Old version | New version | Reason |
|---------|-------------|-------------|--------|
| ... | ... | ... | ... |

## Detailed changelog

Full entry: the `[<version>]` section of [CHANGELOG.md](../../CHANGELOG.md).

---

## Notes for release authors

- Run `scripts/collect-diagnostics.sh` on a clean install of this version and
  confirm it exits cleanly before tagging.
- Run `GET /capabilities` and confirm the reported `version` matches the tag.
- The CHANGELOG entry for this version must be moved from `[Unreleased]` to a
  dated `## [<version>] - YYYY-MM-DD` section before the release tag is
  pushed. Add the matching link at the end of the file.
- On a development backend, the Swagger docs (`/docs`) must render
  correctly and show the correct API version. On the release backend image
  (`NETMAPPER_ENV=production`), port 8000 must not serve `/docs`, `/redoc`
  or `/openapi.json`.
- Screenshots at `docs/screenshots/` should be updated if the UI changed
  significantly.
- After tagging, confirm the GitHub Actions `release.yml` workflow triggers.
  Its image jobs wait for approval in the GitHub environment `release`,
  which holds the Docker Hub secrets. Approve them on the run's summary page.
- Confirm it pushes both images (linux/amd64 only) to Docker Hub and GHCR:
  `nx1x/netmapper-backend:<version>`, `nx1x/netmapper-frontend:<version>`,
  `ghcr.io/nx1x/netmapper-backend:<version>` and
  `ghcr.io/nx1x/netmapper-frontend:<version>`.
- Confirm the release carries `netmapper-quickstart-<version>.zip`,
  `release.env`, `SHA256SUMS`, `install.sh`, the cosign bundles, and
  `netmapper-lib.sh`, `backup.sh`, `restore.sh`, `upgrade.sh` and
  `rollback.sh`.
