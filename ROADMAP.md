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

## 0.1.x - Hardening (released)

- Small security fixes and rebuilt images.
- A test suite you can trust: end-to-end tests green, tests that pass in any order.
- A hardened PostgreSQL image of our own, and more release automation.

## 0.2.x - Foundations (released)

- An upgrade path to a newer PostgreSQL major version.
- Safer API tokens, including tokens for service users.
- SSH host keys you can check and accept in the UI.
- Server groundwork for API clients, such as a fixed API version field.

## 0.3.0 - New look (released)

- The app moves to the style of the website, in light and dark mode.
- The accessibility widget in the app.
- Viewers see only the actions they can run.
- Topology fixes, and scheduled scans on by default.

## 0.4.0 - Discovery breadth (released)

- SNMPv1, and VLAN-aware MAC tables (Q-BRIDGE-MIB).
- SSH settings per switch, for older switches, with stricter defaults.
- Firmware and OS versions for switches, neighbors and devices.
- More complete vendor lookup tables, also offline.

## 0.5.0 - Extensions

- A versioned interface for extensions. Extensions add features and options. They never replace a Core feature.
- An admin page to see, turn on and turn off extensions.
- The first-party extensions become separate modules, each named for what it does.
- LLDP neighbors from every SSH scanner.
- Anonymous usage statistics and error reports, with a clear way to turn them off.

See [How extensions will work](https://netmapper.nx1xlab.dev/extensions/).

## 0.6.0 - Platform reach and extension preview

- A documented API for other tools to pull NETMapper data (devices, switches, topology, scans and alerts), with API tokens, paging and a version number.
- Images for arm64.
- Optional TLS between the backend and PostgreSQL.
- A preview of outside extensions that run in their own container.

## 0.7.0 - HA and scale

- Run more than one copy safely: shared state moves to the database.
- Rate limits per endpoint.
- Helm chart: autoscaling, network policy and backups.
- Server-side paging for large device lists.

## 0.8.0 - Speed

- Measure first: tracing (off by default), slow queries, page load times and scan time per switch, on a large test dataset.
- Then make the slow parts faster, with time limits checked in CI.

## 0.9.x - Stabilization and real-world testing

- No new features. The API and the configuration are frozen.
- Many automatic and manual tests, including lab tests with real vendor images for every scanner and feature.
- Upgrade tests, complete docs and security hardening with a full review.
- NETMapper stays on 0.9.x releases for a long time, until enough users have tested it on real networks and it is very stable.

## 1.0 - Stable

- A written stability promise: after 1.0, a breaking change needs 2.0.
- Helm and Terraform out of beta.

## Also planned - separate tools

These tools live in their own repositories and have their own version
numbers. They ship while NETMapper is still pre-1.0, and each one says which
NETMapper versions it supports.

- A command-line tool (CLI) for scripts and automation, with JSON output.
- MCP support, so AI assistants can work with NETMapper through the CLI, read-only by default.
- An SDK for extension authors, with the 0.5.0 extension interface.
- A catalog of approved extensions. Extensions are free for now.
- More vendor scanners from the community.

---

## Product pillars

Every user-facing feature must satisfy the eleven non-negotiables:

> Auth, Database, Permissions, Security, Caching, Logs, Rate limits,
> Deployments, Backups, Monitoring, Recovery.

A change that touches auth or data ships its permission and audit-log path in
the same pull request. It is never deferred.
