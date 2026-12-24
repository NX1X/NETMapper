# Privacy Policy

## TL;DR

**This release sends nothing.** NETMapper Core has a built-in anonymous
daily usage ping, but no PostHog key, PostHog host or collector URL ships
with it. With no destination, the ping makes no network request at all.
The ping goes out only when you, the operator, set a destination. If a
future release adds a destination, its release notes will say so, and this
policy will change first.

When a destination is configured, the ping contains a random install id,
version numbers, OS family, bucketed counts and the kinds of scanners and AI
providers in use. Nothing about your network: no IPs, MACs, hostnames,
switch names, credentials or scan output.

You can turn it off at any time in Settings > Telemetry (as admin) or with
`NETMAPPER_TELEMETRY_ENABLED=false` in `.env`. This release sends no crash
reports (Sentry): the setting `NETMAPPER_SENTRY_DSN` has no effect in 0.1.0.

---

## What we collect when

### Sentry crash reporting (not active in 0.1.0)

NETMapper 0.1.0 sends no crash reports. The code has a Sentry client, but
the backend never starts it, so `NETMAPPER_SENTRY_DSN` has no effect.
Settings > Telemetry does not offer a crash-report option in this release.
The web app has no crash reporting.

If a future release turns crash reporting on, its release notes will say
so, and this policy will change first. It will then send reports only to a
Sentry project that the operator configures. NETMapper maintainers will
have no access to that data.

### Anonymous usage statistics (built in; nothing is sent in this release)

NETMapper Core can send a daily anonymous ping to
[PostHog](https://posthog.com/), a product-analytics processor, or to a
collector you run. The ping tells whoever owns the destination which
versions, platforms and scanner kinds are in use.

The switch is on by default, but the ping is sent only when a destination is
configured. A destination is one of these:

- A PostHog project: set both `NETMAPPER_TELEMETRY_POSTHOG_KEY` (the
  project key) and `NETMAPPER_TELEMETRY_POSTHOG_HOST` (for example
  `https://us.i.posthog.com` for the US region or `https://eu.i.posthog.com`
  for the EU region). Neither has a default. A key without a host, or a host
  without a key, sends nothing.
- A self-hosted collector URL (`NETMAPPER_TELEMETRY_URL`, see below).

This release ships with none of them, in the code, the images, the compose
files, the Helm chart, the Terraform modules and `.env.example`. So no ping
leaves the installation and no request is made. Settings > Telemetry shows
"Nothing is sent from this installation" while no destination is configured.

The ping is a single PostHog capture event named `netmapper_ping`. The
install id is the event's `distinct_id`; the other fields below are event
properties, alongside `$lib` / `$lib_version` identifying the client.

**No IP-based geolocation.** The event sets `"$ip": null`, which tells
PostHog not to store the sender's IP address and therefore not to derive a
location from it. We do not want, and do not receive, the address the ping
came from.

**No key or host ships in the source.** `NETMAPPER_TELEMETRY_POSTHOG_KEY`
and `NETMAPPER_TELEMETRY_POSTHOG_HOST` are empty by default. To collect the
ping in your own PostHog project, set your own `phc_` project key and your
project's host. PostHog documents a project key as safe to publish: it can
send events and evaluate feature flags, and it can read none of the data in
the project.

If NX1X LAB adds its own key in a future release, the key will be in the
source (not hidden in the image), so that what the published images do is
visible in the code that built them. That release will say so in its notes.

What is sent (this is the complete list of ten fields; the backend
enforces it):

| Field | Meaning |
|---|---|
| `install_id` | Random UUID generated once per installation (`system_settings.telemetry_install_id`). Carries no user or network identity. |
| `version` | NETMapper version string (e.g. `0.1.0`). |
| `python_version` | Python version string (e.g. `3.13.2`). |
| `os` | Operating system family (e.g. `Linux`). |
| `switch_count_bucket` | Active switch count as a bucket (`0`, `1-4`, `5-9`, `10-19`, `20-49`, `50-99`, `100-199`, `200+`), never the exact number. |
| `device_count_bucket` | Active device count, same buckets. |
| `scans_per_day_bucket` | Scans in the last 24 hours, same buckets. |
| `alerts_per_day_bucket` | Alerts in the last 24 hours, same buckets. |
| `scanner_kinds` | Scanner kinds in use (e.g. `["cisco_ios", "nokia_srl"]`). |
| `ai_provider_kinds` | AI provider kinds configured (e.g. `["openai", "ollama"]`). |

Nothing about your network: no IPs, MACs, hostnames, switch names,
credentials or scan output. Also never sent: user names, passwords, email
addresses, AI API keys, prompt contents, audit log contents.

How to turn it off:

- In the UI: sign in as an admin, open Settings > Telemetry and switch off
  "Anonymous usage statistics (this installation)". The choice is stored in
  the database and takes effect immediately.
- In the environment: set `NETMAPPER_TELEMETRY_ENABLED=false` in `.env` and
  restart the backend. From 0.3.0 this is the start value: a choice saved
  with the UI switch wins over it. For automated or fleet deployments, also
  set `NETMAPPER_SETTINGS_ENV_LOCK=true`. The environment variable then
  always wins, and the UI shows the switch as locked.

Crash reporting (Sentry) is a separate mechanism and is not active in
0.1.0 (see above).

---

## What we never collect

Regardless of telemetry settings, NETMapper will never transmit:

- Switch SSH passwords or SSH private keys.
- AI provider API keys or OAuth tokens.
- User login passwords.
- Prompt contents sent to AI providers.
- Scan results, device records, MAC address tables, or ARP tables.
- Audit log contents.
- Switch IP addresses, hostnames, or network topology information.

---

## Self-hosted analytics option

You can point the daily ping at your own analytics endpoint by
setting `NETMAPPER_TELEMETRY_URL` to a URL you control. That variable
takes precedence over the PostHog settings: when it is set, PostHog is
not contacted at all. The payload is then a plain JSON POST with the ten
fields listed above and no PostHog envelope. Running
[Plausible](https://plausible.io/) or [Umami](https://umami.is/) on your
own infrastructure gives you full control of the aggregated data without
sending anything to nx1xlab.dev.

---

## Data deletion

The anonymized install UUID is stored in the `system_settings` table as
`telemetry_install_id`. Resetting or deleting that value via
`DELETE FROM system_settings WHERE key = 'telemetry_install_id'` causes
NETMapper to generate a new UUID on the next startup. There is no
association between the old and new UUIDs.

This release sends no crash data, so there is no crash data to delete.

---

## Contact

For privacy questions or requests, email
the contact form at <https://nx1xlab.dev/contact>
with the subject prefix `[PRIVACY]`.
