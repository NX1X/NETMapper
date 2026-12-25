# Generic Webhook Integration

NETMapper can push alert notifications to any HTTP endpoint you control via
a generic webhook channel. Use this when your target destination is not one
of the native channels (Slack, Teams, Discord, Mattermost, PagerDuty,
OpsGenie, Telegram, email).

## Why webhooks

The native channels cover the most common destinations, but every team has
bespoke tooling: custom incident dashboards, home-grown SIEM bridges,
chat systems that expose a generic HTTP ingest, or integration platforms like
n8n and Zapier. The generic webhook driver gives you a simple, stable HTTP
POST to wire those up without waiting for a native integration.

## Configuration

1. Log in as an admin and open the alerting settings, where the notification
   channels live.
2. Add a channel and set its type to **webhook**.
3. Fill in the **URL** field with the HTTPS endpoint that will receive the POST.
   HTTP (plain) is accepted but strongly discouraged in production because the
   payload may contain alert details.
4. Optionally enter a value in the **HMAC secret** field. When present,
   NETMapper signs the outbound payload with HMAC-SHA256 and adds an
   `X-NETMapper-Signature` header so your receiver can verify the message
   came from your NETMapper instance. See the verification section below.
5. Save and then click **Send test** to confirm the endpoint is reachable.

The channel `config` blob (including the HMAC secret and the URL) is stored
encrypted-at-rest using the Fernet key (`NETMAPPER_ENCRYPTION_KEY`). Loss of
that key makes all stored channel secrets unrecoverable.

## Payload shape

NETMapper sends a single JSON object. Reading the actual code in
`backend/netmapper/notifications.py`, the `send_webhook` method constructs:

```json
{
  "title": "<alert subject string>",
  "message": "<alert message body>",
  "context": {
    "<key>": "<value>"
  }
}
```

- `title` - the alert subject line; also used as the subject in email channels.
- `message` - the human-readable alert body.
- `context` - a flat string-to-string map of additional context fields
  provided by the alert rule at fire time. May be an empty object `{}`.
- `why` - only when the alert has a recorded reason: an object that says
  why the alert fired (rule, condition, threshold, observed value, time
  window, target, start time and, for anomalies, the model's expected
  range). `why.summary` is one plain sentence. The field shape is in the
  [API reference](../api/reference.md#alert-why). Receivers that do not
  know the field can ignore it; the other fields are unchanged.

```json
{
  "title": "Anomaly score: ewma",
  "message": "Statistical anomaly detected: ...",
  "context": {"scorer": "ewma", "device_id": 12, "score": 3.4},
  "why": {
    "summary": "EWMA drift on switch core-1: expected 7 to 13 devices, saw 22 (score 3.4).",
    "target": {"type": "switch", "id": 4, "name": "core-1", "port": null}
  }
}
```

The example `why` object is shortened. The other channels that send the
message text (email, Slack, Teams, Telegram, Discord, Mattermost and
OpsGenie) add one line `Why: <summary>` at the end of it instead.
PagerDuty sends only the title, so it shows no why line.

**Important note on payload shape:** This is the actual payload the generic
webhook driver sends. It is intentionally minimal. If you need the richer
structured shape (`alert.id`, `alert.severity`, `switch.id`, etc.), you can
extract those fields from the `context` dict when they are present, or use a
middleware layer (Zapier, n8n, Make) to reshape the payload before forwarding
it to the final destination.

## Headers

NETMapper sets these headers:

| Header | Value | Always present |
|---|---|---|
| `Content-Type` | `application/json` | Yes |
| `X-NETMapper-Signature` | `sha256=<hex>` | Only when HMAC secret is set |

There is no `X-NETMapper-Delivery` header. NETMapper sets no custom
`User-Agent`, so the request carries the aiohttp library default.

### Signature details

When an HMAC secret is configured, NETMapper computes:

```
HMAC-SHA256(secret, canonical_payload)
```

where `canonical_payload` is the JSON body serialised with sorted keys and
no extra whitespace (`separators=(",", ":")`, `sort_keys=True`). The resulting
hex digest is prefixed with `sha256=` and placed in the
`X-NETMapper-Signature` header.

Your receiver must reserialise the JSON body with the same canonicalisation
before computing its own digest. The examples below show the exact approach.

## Receiver verification examples

### Python

```python
import hashlib
import hmac
import json

from flask import Flask, request, abort

app = Flask(__name__)
SECRET = b"your-hmac-secret-here"

@app.route("/webhook", methods=["POST"])
def receive():
    raw = request.get_data()
    # NETMapper signs the canonicalised JSON, not the raw bytes.
    # Recanonicalise from the parsed body to match.
    body = request.get_json(force=True)
    canonical = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    expected = "sha256=" + hmac.new(SECRET, canonical, hashlib.sha256).hexdigest()
    received = request.headers.get("X-NETMapper-Signature", "")
    if not hmac.compare_digest(expected, received):
        abort(403, "signature mismatch")
    # process body["title"], body["message"], body["context"]
    return "", 200
```

### Node.js

```javascript
const crypto = require("crypto");
const express = require("express");
const app = express();
app.use(express.json());

const SECRET = "your-hmac-secret-here";

app.post("/webhook", (req, res) => {
  const canonical = JSON.stringify(
    Object.fromEntries(Object.entries(req.body).sort()),
    (_, v) => v,
  );
  // NETMapper uses sort_keys=True; replicate with a replacer that
  // sorts nested objects too if your payload has nested keys in context.
  const expected =
    "sha256=" +
    crypto
      .createHmac("sha256", SECRET)
      .update(canonical)
      .digest("hex");
  const received = req.headers["x-netmapper-signature"] || "";
  if (!crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(received))) {
    return res.status(403).send("signature mismatch");
  }
  // process req.body.title, req.body.message, req.body.context
  res.sendStatus(200);
});
```

**Node note:** For full correctness when `context` contains nested objects,
use a recursive key-sorter instead of the simple `Object.entries().sort()`
shown above. The NETMapper `context` dict is always a flat string-to-string
map, so the simple approach is sufficient in practice.

### Go

```go
package main

import (
    "crypto/hmac"
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "fmt"
    "io"
    "net/http"
    "sort"
    "strings"
)

var secret = []byte("your-hmac-secret-here")

func canonicalise(body map[string]interface{}) ([]byte, error) {
    // Sort keys to match Python's sort_keys=True.
    keys := make([]string, 0, len(body))
    for k := range body {
        keys = append(keys, k)
    }
    sort.Strings(keys)
    ordered := make(map[string]interface{}, len(body))
    for _, k := range keys {
        ordered[k] = body[k]
    }
    return json.Marshal(ordered)
}

func webhook(w http.ResponseWriter, r *http.Request) {
    raw, _ := io.ReadAll(r.Body)
    var body map[string]interface{}
    json.Unmarshal(raw, &body)
    canonical, _ := canonicalise(body)

    mac := hmac.New(sha256.New, secret)
    mac.Write(canonical)
    expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
    received := r.Header.Get("X-NETMapper-Signature")

    if !hmac.Equal([]byte(expected), []byte(received)) {
        http.Error(w, "signature mismatch", http.StatusForbidden)
        return
    }
    fmt.Println("title:", body["title"])
    w.WriteHeader(http.StatusOK)
}
```

**Go note:** `json.Marshal` does not guarantee key order on `map[string]interface{}`.
The `canonicalise` helper above sorts top-level keys. For production use, sort
recursively or use a fixed struct that matches the known payload shape.

## Retry semantics

**There is no automatic retry.** If your endpoint does not return a 2xx
response, NETMapper logs the failure, writes a `failed` row in the
`AlertDelivery` audit table, and moves on. The next alert firing attempts
delivery again independently.

Implications for your receiver:

- Respond with a 2xx status code quickly. NETMapper sets no explicit
  timeout, so the aiohttp default applies (5 minutes total in current
  aiohttp releases). A connection error or a non-2xx status counts as failed.
- If you need guaranteed delivery, implement a queue on the receiving end and
  return 200 immediately after enqueuing.
- The delivery history of an alert is available from
  `GET /alerts/{id}/deliveries`.

## Testing the channel

Click **Send test** on the channel in the admin UI. This calls
`POST /notification-channels/{id}/test` which sends a synthetic payload
through the full channel driver using the default test subject and message.
It bypasses throttle and quiet-hours logic (those gates only apply to real
alert firings via `dispatch_alert`). The response indicates whether the HTTP
POST to your endpoint succeeded.
