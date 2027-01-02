# 0001. First-party extensions run in process; outside tools run in their own container

- Status: Accepted (target design for 0.5.0, not implemented yet)
- Date: 2027-01-02
- Related: [Extension interface version "2"](../extensions/interface.md),
  [Versioning and support](../release/versioning.md)

## Context

NETMapper Core can load extensions. An extension adds features, for
example a notification channel kind or an audit export format. Today the
interface is the plugin API version "1" in
`backend/netmapper/extensions.py`.

Two kinds of extension exist, or are planned:

1. **First-party extensions.** The NETMapper maintainers write and review
   them. They need the same data as Core: the database, the scheduler,
   the notification and audit paths. Some of them plug into Core's own
   seams, for example a secrets provider or a scheduler coordinator.
2. **Outside tools.** Other people write them. Core cannot review their
   code. They are planned with the extension SDK in 0.6.0.

The forces are:

- Code that runs in the Core process can read everything Core can read.
  This includes stored switch credentials and the encryption key. A Python
  process has no sandbox for one package inside it.
- First-party extensions need low latency and direct access to Core's
  models and transactions. An audit row must land in the same transaction
  as the action it records.
- Outside tools must not get that access. A bug or a hostile package in an
  outside tool must not reach credentials or change Core's behaviour.
- Security stays in Core: sign-in, permissions, the audit log and
  encryption. Extensions add, and never replace.
- Each extension must be easy to turn off, without a rebuild.

## Options considered

1. **Every extension in process.** Simple and fast. Rejected for outside
   tools: an outside package would get the same access as Core.
2. **Every extension in its own container.** Strong isolation. Rejected for
   first-party extensions: secrets providers, scheduler coordination and
   audit in the same transaction need in-process hooks. A remote API for
   each of these would add latency and a large new attack surface.
3. **Split by trust (chosen).** First-party extensions run in process,
   behind strict guards. Outside tools run in their own container and talk
   to Core only through the public API.

## Decision

1. First-party extensions run in the Core process. They use the extension
   interface version "2", which [interface.md](../extensions/interface.md)
   describes.
2. In-process extensions get guards, because the process gives no
   isolation:
   - Only allowlisted distributions load. The allowlist is empty by
     default.
   - Each extension ships a manifest. Core reads it without importing the
     package, so an extension that is off never runs code after a restart.
   - An extension may register only what its manifest declares.
   - An extension's routes live only under `/admin/ext/<id>/` and
     `/ext/<id>/`. Each route must declare its permission. Public routes
     are refused.
   - An extension may not add middleware outside its own route prefix. It
     cannot gate or change Core routes.
   - Permissions, tokens and the audit log stay in Core. Extension audit
     actions carry the prefix `ext.<id>.`.
   - An extension may import only a short, documented list of Core modules.
3. Outside tools run in their own container. They get their own API token,
   with the least scope they need. They have no internet access by
   default. They never load into the Core process.

## Consequences

Positive:

- First-party features keep direct, fast access to Core's data and
  transactions.
- Outside tools cannot reach credentials or the encryption key through
  Core's process.
- One rule set covers every in-process extension: routes, permissions,
  audit, jobs and migrations.

Negative:

- In-process extensions are trusted code. Review, the allowlist and signed
  images are the controls, not a sandbox.
- More in-process extensions mean more ways to block startup, because an
  enabled extension that fails to load stops startup (fail closed). The
  kill switch `NETMAPPER_EXTENSIONS_DISABLED` reduces this risk.
- Interface version "2" breaks every extension written for version "1".

Neutral:

- A scheduler coordinator extension decides where scheduled jobs run, not
  what runs. Core still owns scan scheduling.
- Outside tools depend on the public API staying stable. The API versioning
  rules in [versioning.md](../release/versioning.md) apply to them.

## When to revisit

- When Python or the runtime gets a usable in-process sandbox.
- When an outside tool needs an in-process hook that the public API cannot
  serve.
- Before 1.0.0, when the public API is declared stable.
