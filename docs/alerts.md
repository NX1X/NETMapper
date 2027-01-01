# Alerts

This page explains three things on the Alerts page and the Dashboard:

- **Alert rules.** Which rules fire, when NETMapper checks them, and their
  conditions.
- **Why an alert fired.** Every alert explains itself in plain words.
- **New since your last visit.** NETMapper marks what changed while you
  were away.

## Alert rules

An alert rule tells NETMapper when to raise an alert and which notification
channels get it. You manage rules in
[Alerting settings](user-guide.md#alerting-settings).

### When rules run

1. A scan finishes and saves its results.
2. NETMapper checks every active rule against the changes of that scan.
3. NETMapper creates one alert for each match.
4. NETMapper sends each alert to the channels of its rule. It skips channels
   that are turned off.

Device offline rules with `minutes_offline` depend on time, not on a scan.
NETMapper checks them once a minute. A rule problem never fails a scan.

### Supported types

| Type | Fires when | Other names accepted |
|---|---|---|
| `device.new` | A device is seen for the first time. | `new_device` |
| `device.offline` | A known device is no longer seen on any switch. | `device_offline` |
| `device.online` | A device that was offline is seen again. | `device_online` |
| `device.moved` | A device is seen on a different switch. | `device_moved`, `mac_moved` |
| `device.moved_port` | A device is seen on a different port of the same switch. | `device_moved_port` |
| `device.ip_changed` | A device is seen with a different IP address. | `ip_changed` |
| `scan.failed` | A scan failed for every switch, or stopped with an error. | `scan_failed`, `scan_failure` |
| `switch.unreachable` | NETMapper could not connect to a switch. | `switch_unreachable` |
| `credential.decrypt_failed` | A scan stopped because a stored switch secret did not decrypt. | `credential_decrypt_failed` |
| `arp.growth` | The ARP table grew by more than N% since the previous successful scan of the same switches. | `arp_growth`, `arp_table_growth` |

`GET /alert-rule-types` returns the same list. The API refuses a new rule
with any other type (HTTP 422). An older rule with another type still loads,
but it never fires. The rules table marks it **Never fires**. The rule API
returns `supported: false` for it.

Notes on some types:

- `switch.unreachable` covers a timeout, a refused connection and a failed
  login. It fires when a switch changes to failed. It does not fire again
  while the switch stays down.
- `scan.failed` and `credential.decrypt_failed` fire once. They fire again
  only after you acknowledge the earlier alert of the same rule.
- `credential.decrypt_failed` can fire only in production mode. Outside
  production, NETMapper reads a value that does not decrypt as plain text.
- `arp.growth` compares the ARP entry count of a scan with the previous
  successful scan of the same scope. A scan of all switches compares with
  the previous scan of all switches. A scan of some switches compares with
  the previous scan of the same switches.
- Every scan stores its ARP entry count, summed over its switches. If a
  switch fails, the count of that scan is unknown, so `arp.growth` does not
  compare it. The next complete scan compares with the last scan that has a
  count.
- `arp.growth` does not fire when the previous count is 0, or when the
  table shrinks. Scans from before this version have no count.

### Conditions

Conditions are a JSON object on the rule. Each condition narrows the rule.
NETMapper ignores keys it does not know.

| Condition | Types | Meaning |
|---|---|---|
| `vlans` | device types | Only devices in these VLANs, for example `[10, 20]`. |
| `switch_ids` | device types, `switch.unreachable` | Only these switches, by switch id. For an offline device, this is the last switch it was seen on. |
| `vendor` | device types | `null` means devices with no known vendor only. A text value matches vendors that contain it. |
| `minutes_offline` | `device.offline` | Fire when the device has been offline for at least this many minutes. |
| `include_partial` | `scan.failed` | `true` also fires when only some switches failed. |
| `growth_pct` | `arp.growth` | Fire when the ARP table grew by more than this percentage. The default is 10. |

`minutes_offline` fires once per offline period. A device that comes back
and goes offline again can fire again. A device that was already offline
before you created the rule does not fire.

### Limits

- `device.new` does not fire on the first successful scan. On that scan
  every device is new, so it would send one alert per device.
- The same holds per switch. The first successful scan that covers a switch
  is its baseline: a switch added later, or a switch left out of a scoped
  first scan. Devices found on that switch in that scan do not fire
  `device.new`.
- A rule creates at most 50 alerts per scan. If it matches more, NETMapper
  adds one summary alert, for example "and 120 more".
- The `minutes_offline` check also creates at most 50 alerts per rule per
  minute. If more devices are offline, the first check adds one summary
  alert. The next checks send the alerts of the other devices, at most 50
  per minute, without another summary. A new summary comes only for a new
  outage, or after you acknowledge the summary.
- The rule throttle (maximum deliveries per minute) still applies to every
  send.
- Anomaly detection alerts do not use rules. They still go to all active
  channels.

## Why an alert fired

NETMapper stores a short explanation with every alert when it creates the
alert. On the Alerts page, select **Why** on a row to open the panel. It
shows:

| Field | Meaning |
|---|---|
| Summary | One plain sentence. Notifications use it as the "Why" line. |
| Rule | The alert rule or detector that fired, with a link to the alert rules. |
| Source | What created the alert: anomaly scoring, an anomaly detector, an alert rule or a rule test. |
| Condition | The check, in plain words. |
| Threshold | The limit that the check uses. |
| Observed | The value that NETMapper saw. |
| Time window | The period the check looked at, for example "last 30 days". |
| Concerns | The device, switch, port or network the alert is about, with a link. |
| Started | When the condition started. |

Statistical anomalies also show the model:

| Field | Meaning |
|---|---|
| Model | EWMA drift, STL seasonality break, change-point (PELT), device churn, IP churn, rare VLAN or unknown new device. |
| Reason | One sentence on what the model saw. |
| Expected range | The range the model expected, for example "7 to 13 devices". |
| Actual | The value that was outside the range. |
| Score | The anomaly score, for example a z-score. |

For EWMA and STL the expected range is the expected value plus or minus
k standard deviations (`NETMAPPER_ANOMALY_EWMA_K_SIGMAS` and
`NETMAPPER_ANOMALY_STL_K_SIGMAS`). For the change-point model it is the
old daily alert rate plus or minus 2 standard deviations. Its "Started"
time is the day of the change.

Alerts created before this feature have no stored explanation. Their panel
shows "No details recorded for this alert".

### In notifications

Every channel that sends the message text gets one extra line at the end
of it, for example:

```
Why: EWMA drift on switch core-1: expected 7 to 13 devices, saw 22 (score 3.4).
```

PagerDuty sends only the title, so it shows no why line. The generic
webhook keeps its fields and gets a new top-level `why` object with the
full explanation. See [Generic webhook](integrations/webhooks.md).
Alerts without an explanation send the same payload as before.

### In the API

`GET /alerts` and `GET /alerts/{id}` return a `why` object (or `null`). See
[API reference](api/reference.md#alert-why). The data lives in the alert's
`context.why`, so no database change is needed.

## New since your last visit

NETMapper remembers when you last used the app. When you come back, the
Dashboard shows a small **New since your last visit** card with counts:

- new devices (links to Devices with only the new ones)
- new alerts and resolved (acknowledged) alerts (links to Alerts)
- switches that changed state (links to Switches)
- scans that finished (links to Compare Scans)

Rows on the Devices and Alerts pages carry a **New** mark when they
appeared after your previous visit. Select **Mark all as seen** to clear
the marks and the counts.

How "last visit" works:

1. The app tells the server you are here when it opens, when its tab
   becomes visible, and every 5 minutes while the tab is visible.
2. The server writes the time at most once per 5 minutes per user.
3. After 30 minutes or more without activity, your next visit starts. Its
   baseline is the end of your previous visit.

The state is per user and stored on the server, so it follows you between
browsers. It holds only timestamps and the switch states at your last
visit. Each count respects your role: a count you may not read is not
shown. Recording a visit is not written to the audit log.
