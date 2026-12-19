# NETMapper Roadmap

One theme per version, in order. There are no dates: a version ships when it
is ready. The order within a version is a rough priority, not a promise.
Plans can change, and this file changes with them.

The same plan is on the website: [netmapper.nx1xlab.dev/roadmap](https://netmapper.nx1xlab.dev/roadmap).
Finished work is in the [CHANGELOG](CHANGELOG.md). For what each version
number means, see [docs/release/versioning.md](docs/release/versioning.md).

|  |  |
|---|---|
| **Repository** | [github.com/NX1X/NETMapper](https://github.com/NX1X/NETMapper) |
| **License** | [AGPL-3.0-only](LICENSE) |
| **Website** | [netmapper.nx1xlab.dev](https://netmapper.nx1xlab.dev) |
| **Contact** | [GitHub issues](https://github.com/NX1X/NETMapper/issues) or [nx1xlab.dev/contact](https://nx1xlab.dev/contact) |

---

## 0.1.x - Hardening (in progress)

- Small security fixes and rebuilt images.
- A test suite you can trust: end-to-end tests green, tests that pass in any order.
- A hardened PostgreSQL image of our own, and more release automation.

## 0.2.0 - Foundations

- An upgrade path to a newer PostgreSQL major version.
- Safer API tokens, including tokens for service users.
- SSH host keys you can check and accept in the UI.
- Server groundwork for API clients, such as a fixed API version field.

## 0.3.0 - New look

- The app moves to the style of the website, in light and dark mode.
- The accessibility widget in the app.
- Viewers see only the actions they can run.
- Topology fixes, and scheduled scans on by default.

## 0.4.0 - Discovery breadth

- SNMPv1, and VLAN-aware MAC tables (Q-BRIDGE-MIB).
- SSH settings per switch, for older switches, with stricter defaults.
- Firmware and OS versions for switches, neighbors and devices.
- More complete vendor lookup tables, also offline.

## 0.5.0 - Extensions

- A versioned interface for extensions. Extensions add features and options. They never replace a Core feature.
- An admin page to see, turn on and turn off extensions.
- The first-party extensions become separate modules, each named for what it does.

See [How extensions will work](https://netmapper.nx1xlab.dev/extensions/).

## 0.6.0 - Platform reach and extension preview

- Images for arm64.
- Crash reports, opt-in and off by default.
- Optional TLS between the backend and PostgreSQL.
- A preview of outside extensions that run in their own container.

## 0.7.0 - HA and scale

- Run more than one copy safely: shared state moves to the database.
- Rate limits per endpoint.
- Helm chart: autoscaling, network policy and backups.
- Server-side paging for large device lists.

## 0.8.0 - Stabilization

- No new features.
- The API and the configuration are frozen.
- Upgrade tests, complete docs and security hardening with a full review.
- Release candidates for 1.0.

## 1.0 - Stable

- A written stability promise: after 1.0, a breaking change needs 2.0.
- Helm and Terraform out of beta.

## After 1.0 - Catalog and more

- A catalog of approved extensions, and an SDK for extension authors. Extensions are free for now.
- A command-line tool (CLI) for scripts and automation, with JSON output.
- MCP support, so AI assistants can work with NETMapper through the CLI, read-only by default.
- More vendor scanners from the community.

---

## Product pillars

Every user-facing feature must satisfy the eleven non-negotiables:

> Auth, Database, Permissions, Security, Caching, Logs, Rate limits,
> Deployments, Backups, Monitoring, Recovery.

A change that touches auth or data ships its permission and audit-log path in
the same pull request. It is never deferred.
