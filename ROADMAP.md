# 🗺️ NETMapper Roadmap

> The **direction** at a glance - themes and version milestones, not a task
> list. For granular tasks (backlog / in-flight / done) see
> **[CHANGELOG.md](CHANGELOG.md)**.

|  |  |
|---|---|
| **Current version** | `v0.1.0` - pre-1.0 |
| **Repository** | [github.com/NX1X/NETMapper](https://github.com/NX1X/NETMapper) |
| **License** | [AGPL-3.0-only](LICENSE) (Core). Pro add-on: commercial. |
| **Website** | [netmapper.nx1xlab.dev](https://netmapper.nx1xlab.dev) |
| **Contact** | [GitHub issues](https://github.com/NX1X/NETMapper/issues) or [nx1xlab.dev/contact](https://nx1xlab.dev/contact) |

---

## 🎯 Now - first public release

NETMapper Core is now free software (AGPL-3.0). **Focus: a clean first
public release, quality over new features.**

- 📦 **Ship pipeline** - publish digest-pinned images to Docker Hub so
  `docker-compose.yml` and the in-app update check work.
- 🧪 **Test confidence** - keep the backend and frontend suites green in
  public CI; Playwright end-to-end suite in CI.
- 🐛 **Bug-fixing from the first public installs** - triage what users report.
- 🔒 **Repo hardening** - CodeQL, secret scanning, supply-chain defence,
  signed releases.
- 📚 **Docs at netmapper.nx1xlab.dev** - install, upgrade, HTTPS, first-time
  setup, with screenshots.

## 🔜 Next - `v0.2.0`

Rounding out operability and closing the known partials.

- ⚙️ **Operator controls** - auto-scan Settings toggle, per-scan traffic budget.
- 🔔 **Alerting depth** - live SMTP/Slack smoke, native Wazuh driver.
- 📊 **Coverage to target** - remaining gap modules (SNMP scanner), top frontend
  components, surviving-mutant fixes.
- ☁️ **Infra hardening** - Helm chart out of beta (HPA/NetworkPolicy/backups), Terraform
  validation, Redis-backed caching + rate-limit storage.

## 🌅 Later - `v1.0.0` (general availability)

The "1.0 means production-grade" bar across the eleven non-negotiables.

- 🔌 **Public/external API** - versioned, authed, rate-limited surface.
- ✍️ **Network write paths** - config push (gated behind a safety model).
- 🚀 **Performance at scale** - tuned async scan for 50+ switch fleets;
  validated Postgres benchmarks.
- 🖥️ **Rich device classification** - nmap OS-detect opt-in, per-device history
  drawer (VLAN / port / DHCP lease).
- 📝 **Release notes + polish** - finalized 1.0 notes, cross-browser visual pass.

## 💭 Future - post-1.0

Bigger bets.

- Celery/Redis background workers · advanced ML anomaly detection ·
  mobile-friendly operator app · more vendor scanners (community-driven).

---

## 📐 Product pillars (the "definition of done")

Every user-facing feature must satisfy the **eleven non-negotiables**:

> **Auth · Database · Permissions · Security · Caching · Logs · Rate Limits ·
> Deployments · Backups · Monitoring · Recovery**

A change that touches auth or data ships its permission + audit-log path in the
same PR - never deferred.

---

<sub>Ordering within a version is rough priority, not a date commitment.
Completed history: [CHANGELOG.md](CHANGELOG.md) and the git log.</sub>
