# Alerts

This page explains two things on the Alerts page and the Dashboard:

- **Why an alert fired.** Every alert explains itself in plain words.
- **New since your last visit.** NETMapper marks what changed while you
  were away.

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
- scans that finished (links to Switches)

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
