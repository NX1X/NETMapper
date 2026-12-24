# Prometheus and Grafana Integration

NETMapper exposes a `/metrics` endpoint in Prometheus exposition format.
This page documents how to configure Prometheus to scrape it, how to import
the bundled Grafana dashboard, and alerting rule examples for the most
important conditions.

## Metric names

All metric names are defined in `backend/netmapper/metrics.py`. The complete list:

| Metric | Type | Labels | Description |
|---|---|---|---|
| `netmapper_scan_total` | Counter | `trigger`, `status` | Completed scans. `trigger` is `manual` or `scheduled`; `status` is `success` or `failure`. |
| `netmapper_scan_duration_seconds` | Histogram | `trigger` | Scan wall-clock duration. Buckets: 0.5, 1, 5, 30, 60, 300, 1200 seconds. |
| `netmapper_device_count` | Gauge | `status` | Current device count, derived from `Device.is_active`. Sampled at each scrape. |
| `netmapper_switch_count` | Gauge | `status` | Current switch count. `status` is `active` or `inactive`. Sampled at each scrape. |
| `netmapper_alert_count` | Gauge | `severity` | Open (non-acknowledged) alerts by severity. Sampled at each scrape. |
| `netmapper_audit_log_total` | Gauge (exposed as counter-compatible) | none | Cumulative AuditLog row count. Sampled at each scrape, not a live-incremented counter. |
| `netmapper_http_requests_total` | Counter | `method`, `status` | Total HTTP requests by method and status code. Incremented by middleware. |
| `netmapper_http_request_duration_seconds` | Histogram | `method`, `path_template` | Per-request duration. Buckets: 0.005 to 10 seconds. |
| `netmapper_build_info` | Gauge (constant 1) | `version`, `python_version` | Build metadata. Useful for dashboard version display. |

**Note on `netmapper_audit_log_total`:** This is a sampled gauge, not a
live-incremented counter. The rate of change (computed via `rate()` or
`delta()`) tells you roughly how many audit rows are being written per
interval, but the granularity depends on your scrape interval. For exact
audit event counts, query the database directly or use the
`GET /admin/audit-log` endpoint.

**Note on the `prometheus_client` library:** If `prometheus_client` is not
installed in the backend environment, NETMapper falls back to a hand-rolled
Prometheus exposition renderer that produces the same text format. The metric
names and labels are identical in both paths.

## Auth gate

By default `/metrics` is open (no authentication). You can set a token in
one of two places:

1. `NETMAPPER_METRICS_TOKEN` in `.env`. The release `docker-compose.yml`
   passes it to the backend container.
2. As an admin, in **Settings > Advanced > Monitoring**. The token must be
   16 to 256 characters with no spaces. It is stored encrypted with
   `NETMAPPER_ENCRYPTION_KEY`, and the UI and API never show it again, only
   "set" or "not set". Each change writes an audit row that records only
   "set" or "not set".

The stored token wins over the `.env` value, so you can replace a leaked
`.env` token from the UI. With `NETMAPPER_SETTINGS_ENV_LOCK` on, the `.env`
value wins instead. When a token is set, the endpoint
requires:

```
Authorization: Bearer <token>
```

If the token is missing or incorrect, the endpoint returns 401. The
comparison is constant-time (safe against timing attacks). If a stored token
cannot be decrypted (for example after an encryption key change), the
endpoint refuses every request until you set the token again.

For Prometheus, add the bearer token to the scrape config's
`authorization` block (see below).

## Reaching the endpoint

In the release compose stack, the backend port 8000 is not published, and
the frontend nginx does not proxy `/metrics`. Prometheus must therefore run
on the compose network and scrape `backend:8000` directly (see the last
section). On bare-metal, the backend listens on port 8000 on the host.

---

## Prometheus scrape config

Add a job to your `prometheus.yml`:

```yaml
scrape_configs:
  - job_name: netmapper
    # Scrape the NETMapper backend directly. Replace the host/port to match
    # your deployment. In the Compose stack the service name is "backend"
    # and the port is 8000.
    static_configs:
      - targets:
          - backend:8000
        labels:
          env: production

    # If NETMAPPER_METRICS_TOKEN is set on the backend:
    # authorization:
    #   credentials: <your-token-value>

    scrape_interval: 30s
    scrape_timeout: 10s
    metrics_path: /metrics
```

Reload Prometheus after saving:

```bash
curl -X POST http://localhost:9090/-/reload
```

Verify the target is UP in the Prometheus UI at
`http://localhost:9090/targets`.

---

## Grafana dashboard import

The bundled dashboard file is at
`docs/integrations/grafana-dashboard.json`.

1. Open Grafana (default port 3000).
2. Navigate to **Dashboards > Import**.
3. Click **Upload JSON file** and select `grafana-dashboard.json`.
4. On the next screen, set the **prometheus** datasource to your Prometheus
   instance. The dashboard uses the input name `DS_PROMETHEUS`.
5. Click **Import**.

The dashboard will appear as **NETMapper - Operational** and includes:
- Switches active/inactive stat panels.
- Devices active/inactive stat panels.
- Open alerts total and by severity (time series).
- Scan rate and scan duration histogram.
- HTTP request rate and p95 latency by path.
- Audit log total rows and write rate.
- Build info (version, Python version).

The dashboard auto-refreshes every 30 seconds.

---

## Prometheus alerting rules

Save the following to a rules file (e.g.
`/etc/prometheus/rules/netmapper.yml`) and reference it in your
`prometheus.yml` under `rule_files`:

```yaml
groups:
  - name: netmapper
    interval: 30s
    rules:

      # Backend is unreachable or /metrics returns non-2xx.
      # Prometheus marks the target as DOWN when scraping fails.
      - alert: NETMapperBackendDown
        expr: up{job="netmapper"} == 0
        for: 2m
        labels:
          severity: critical
        annotations:
          summary: "NETMapper backend is unreachable"
          description: >
            The Prometheus scrape target for NETMapper ({{ $labels.instance }})
            has been DOWN for more than 2 minutes. The backend process may have
            crashed, the container may be stopped, or the network path to port
            8000 may be blocked.

      # More than 5 scan failures in a 15-minute window.
      # This fires when scans are consistently failing (wrong credentials,
      # SSH timeouts, scanner bugs). A single transient failure is normal;
      # a sustained run of failures is not.
      - alert: NETMapperScanFailureRate
        expr: >
          increase(netmapper_scan_total{status="failure"}[15m]) > 5
        for: 0m
        labels:
          severity: warning
        annotations:
          summary: "NETMapper scan failure rate is elevated"
          description: >
            More than 5 scan failures (trigger={{ $labels.trigger }}) in the
            last 15 minutes. Check the backend logs for SSH errors,
            authentication failures, or scanner exceptions.

      # Audit log write rate has dropped to zero for more than 10 minutes.
      # Under normal operation (users logging in, scans running, config changes)
      # audit rows should appear regularly. A sustained zero rate can indicate
      # the DB is unreachable, the application is in a degraded state, or all
      # activity has genuinely stopped (expected in maintenance windows).
      - alert: NETMapperAuditLogSilent
        expr: >
          rate(netmapper_audit_log_total[10m]) == 0
          and
          up{job="netmapper"} == 1
        for: 10m
        labels:
          severity: warning
        annotations:
          summary: "NETMapper audit log has had no new writes for 10 minutes"
          description: >
            The audit log row count (netmapper_audit_log_total) has not
            increased in the last 10 minutes even though the backend is
            reachable. This may indicate a database write problem or simply
            that no privileged actions have been taken (expected during
            off-hours). Investigate if this fires during normal business hours.

      # Critical alerts open in NETMapper.
      # This bridges NETMapper's own alert system into Prometheus alerting so
      # the same PagerDuty/OpsGenie route handles both NETMapper and
      # infrastructure alerts.
      - alert: NETMapperCriticalAlertsOpen
        expr: netmapper_alert_count{severity="critical"} > 0
        for: 1m
        labels:
          severity: critical
        annotations:
          summary: "NETMapper has open critical alerts"
          description: >
            {{ $value }} critical alert(s) are open (unacknowledged) in
            NETMapper. Log in to the NETMapper UI to review and acknowledge.

      # High HTTP error rate (5xx responses).
      - alert: NETMapperHighErrorRate
        expr: >
          rate(netmapper_http_requests_total{status=~"5.."}[5m])
          /
          rate(netmapper_http_requests_total[5m])
          > 0.05
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "NETMapper HTTP 5xx error rate above 5%"
          description: >
            More than 5% of HTTP requests are returning 5xx errors.
            Check the backend logs for exceptions.
```

Reference the rules file in `prometheus.yml`:

```yaml
rule_files:
  - /etc/prometheus/rules/netmapper.yml
```

Reload Prometheus after saving the rules file:

```bash
curl -X POST http://localhost:9090/-/reload
```

---

## Grafana alerting from Prometheus rules

If you prefer Grafana-managed alerts instead of Prometheus alerting rules,
you can create alert rules directly in the Grafana UI against the same
PromQL expressions listed above. Navigate to **Alerting > Alert rules > New
alert rule** and paste the `expr` from the Prometheus rules above. Set the
contact point to your notification channel (email, PagerDuty, etc.) in
**Alerting > Contact points**.

---

## Docker Compose: adding Prometheus and Grafana

If your NETMapper deployment uses Docker Compose, put these services in an
override file, for example `docker-compose.monitoring.yml`, next to the
existing stack. The repository does not ship this file. The image tags and
digests below are examples; pick current releases and pin their digests.

```yaml
services:
  prometheus:
    image: prom/prometheus:v2.53.0@sha256:075b1ba2c4ebb04bc3a6ab86c06ec8d8099f8fda1c96ef6d104d9bb1def1d8bc
    container_name: netmapper-prometheus
    restart: unless-stopped
    volumes:
      - ./monitoring/prometheus.yml:/etc/prometheus/prometheus.yml:ro
      - ./monitoring/rules:/etc/prometheus/rules:ro
      - prometheus_data:/prometheus
    command:
      - "--config.file=/etc/prometheus/prometheus.yml"
      - "--storage.tsdb.path=/prometheus"
      - "--storage.tsdb.retention.time=30d"
      - "--web.enable-lifecycle"
    ports:
      - "9090:9090"
    networks:
      - netmapper

  grafana:
    image: grafana/grafana:11.0.0@sha256:0dc5a246ab16bb2c38a349fb588174e832b4c6c2db0981d0c3e6cd774ba66a54
    container_name: netmapper-grafana
    restart: unless-stopped
    environment:
      GF_SECURITY_ADMIN_PASSWORD: ${GRAFANA_ADMIN_PASSWORD}
      GF_USERS_ALLOW_SIGN_UP: "false"
    volumes:
      - grafana_data:/var/lib/grafana
      - ./monitoring/grafana-provisioning:/etc/grafana/provisioning:ro
    ports:
      - "3000:3000"
    depends_on:
      - prometheus
    networks:
      - netmapper

volumes:
  prometheus_data:
    driver: local
  grafana_data:
    driver: local
```

Create `monitoring/prometheus.yml` with the scrape job shown above, pointing
the target at `backend:8000` (the Compose service name). Create
`monitoring/rules/netmapper.yml` with the alerting rules above. Both services
join the `netmapper` network that `docker-compose.yml` defines.

Set `GRAFANA_ADMIN_PASSWORD` in your `.env` file and activate with:

```bash
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml up -d
```
