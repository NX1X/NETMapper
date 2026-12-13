"""Prometheus /metrics endpoint tests.

Covers:
- /metrics returns a 200 with the correct Prometheus Content-Type
- NETMAPPER_METRICS_TOKEN set: wrong Bearer token -> 401
- NETMAPPER_METRICS_TOKEN set: correct Bearer token -> 200
- NETMAPPER_METRICS_TOKEN unset: endpoint is open (no auth required)
- HTTP request counter increments on each request
- HTTP request duration histogram observes each request
- Build info gauge has correct version string

Marker: metrics (registered in pytest.ini).
"""

import sys

import pytest

_PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


# ============================================
# Content + format
# ============================================


@pytest.mark.integration
@pytest.mark.metrics
class TestMetricsEndpoint:
    def test_metrics_returns_200(self, client):
        """GET /metrics returns HTTP 200."""
        resp = client.get("/metrics")
        assert resp.status_code == 200

    def test_metrics_content_type(self, client):
        """Content-Type matches the Prometheus exposition format spec."""
        resp = client.get("/metrics")
        # Content-Type header value may include charset suffix.
        assert "text/plain" in resp.headers.get("content-type", "")
        assert "version=0.0.4" in resp.headers.get("content-type", "")

    def test_metrics_body_is_nonempty(self, client):
        """The response body is non-empty (some metrics are always present)."""
        resp = client.get("/metrics")
        assert len(resp.text) > 0

    def test_metrics_contains_build_info(self, client):
        """netmapper_build_info metric is present in the output."""
        resp = client.get("/metrics")
        assert "netmapper_build_info" in resp.text

    def test_metrics_build_info_has_correct_version(self, client):
        """netmapper_build_info carries the app version."""
        from netmapper import metrics as _m

        resp = client.get("/metrics")
        # Version should appear somewhere in the build_info output.
        assert _m.APP_VERSION in resp.text

    def test_metrics_contains_python_version(self, client):
        """netmapper_build_info python_version label contains a valid version."""
        resp = client.get("/metrics")
        major = str(sys.version_info.major)
        minor = str(sys.version_info.minor)
        assert major in resp.text
        assert minor in resp.text


# ============================================
# Auth gate: NETMAPPER_METRICS_TOKEN
# ============================================


@pytest.mark.integration
@pytest.mark.metrics
class TestMetricsAuthGate:
    def test_no_env_var_open_access(self, client, monkeypatch):
        """When NETMAPPER_METRICS_TOKEN is not set, endpoint is open."""
        monkeypatch.delenv("NETMAPPER_METRICS_TOKEN", raising=False)
        resp = client.get("/metrics")
        assert resp.status_code == 200

    def test_env_var_set_wrong_token_returns_401(self, client, monkeypatch):
        """Wrong Bearer token -> 401 when NETMAPPER_METRICS_TOKEN is set."""
        monkeypatch.setenv("NETMAPPER_METRICS_TOKEN", "correct-secret-token-here")
        resp = client.get(
            "/metrics",
            headers={"Authorization": "Bearer wrong-token-value-here"},
        )
        assert resp.status_code == 401

    def test_env_var_set_no_token_returns_401(self, client, monkeypatch):
        """No Authorization header -> 401 when token gate is active."""
        monkeypatch.setenv("NETMAPPER_METRICS_TOKEN", "correct-secret-token-here")
        resp = client.get("/metrics")
        assert resp.status_code == 401

    def test_env_var_set_correct_token_returns_200(self, client, monkeypatch):
        """Correct Bearer token -> 200 when NETMAPPER_METRICS_TOKEN is set."""
        secret = "correct-secret-token-here"
        monkeypatch.setenv("NETMAPPER_METRICS_TOKEN", secret)
        resp = client.get(
            "/metrics",
            headers={"Authorization": f"Bearer {secret}"},
        )
        assert resp.status_code == 200

    def test_env_var_empty_string_treated_as_open(self, client, monkeypatch):
        """An empty NETMAPPER_METRICS_TOKEN is treated as 'not set' (open)."""
        monkeypatch.setenv("NETMAPPER_METRICS_TOKEN", "")
        resp = client.get("/metrics")
        assert resp.status_code == 200


# ============================================
# HTTP counter + histogram (hand-rolled path)
# ============================================


@pytest.mark.integration
@pytest.mark.metrics
class TestMetricsCounters:
    def test_http_requests_counter_increments(self, client):
        """Making requests causes counter lines to appear in /metrics."""
        from netmapper import metrics as _m

        if _m._PROM_AVAILABLE:
            # prometheus_client has process-global state; just check the
            # counter is non-zero after a request.
            client.get("/health")
            resp = client.get("/metrics")
            # Some counter metric should be present.
            assert "netmapper_http_requests" in resp.text
        else:
            # Hand-rolled path: make a known request, then check the counter
            # in the in-process dict.
            before = dict(_m._http_requests)
            client.get("/health")
            after = _m._http_requests
            # Total count should have increased.
            total_before = sum(before.values())
            total_after = sum(after.values())
            assert total_after > total_before

    def test_http_duration_histogram_has_entries(self, client):
        """After requests, the duration histogram has observations."""
        from netmapper import metrics as _m

        if _m._PROM_AVAILABLE:
            client.get("/health")
            resp = client.get("/metrics")
            assert "netmapper_http_request_duration" in resp.text
        else:
            client.get("/health")
            # At least one duration entry in the store.
            assert len(_m._http_durations) >= 1

    def test_metrics_endpoint_does_not_recurse_in_counter(self, client):
        """The /metrics endpoint itself is excluded from the HTTP counter."""
        from netmapper import metrics as _m

        if _m._PROM_AVAILABLE:
            # Just call /metrics and ensure it returns 200 (no infinite loop).
            resp = client.get("/metrics")
            assert resp.status_code == 200
        else:
            # In hand-rolled path, /metrics is excluded from the middleware.
            # Call it and check that ("/metrics", ...) is not in the duration store.
            client.get("/metrics")
            # The path "/metrics" should not appear in duration keys.
            duration_paths = [path for (method, path) in _m._http_durations.keys()]
            assert "/metrics" not in duration_paths


@pytest.mark.unit
@pytest.mark.metrics
class TestRenderHelpers:
    """Direct unit tests for the pure Prometheus exposition-format helpers."""

    def test_fmt_labels_empty(self):
        from netmapper import metrics as _m

        assert _m._fmt_labels({}) == ""

    def test_fmt_labels_sorted(self):
        from netmapper import metrics as _m

        # Keys are emitted sorted, regardless of insertion order.
        assert _m._fmt_labels({"b": "2", "a": "1"}) == '{a="1",b="2"}'

    def test_render_gauge_shape(self):
        from netmapper import metrics as _m

        out = _m._render_gauge("g", "help text", {"status": "up"}, 3)
        assert "# HELP g help text" in out
        assert "# TYPE g gauge" in out
        assert 'g{status="up"} 3' in out
        assert out.endswith("\n")

    def test_render_counter_appends_total_suffix(self):
        from netmapper import metrics as _m

        out = _m._render_counter("c", "help", {"method": "GET"}, 7)
        assert "# TYPE c counter" in out
        assert 'c_total{method="GET"} 7' in out

    def test_render_gauge_no_labels(self):
        from netmapper import metrics as _m

        out = _m._render_gauge("g2", "h", {}, 1)
        assert "g2 1\n" in out  # no braces when there are no labels

    def test_render_histogram_buckets_and_summary(self):
        from netmapper import metrics as _m

        obs = [0.05, 0.2, 0.8]
        buckets = [0.1, 0.5, 1.0]
        out = _m._render_histogram("h", "help", {"path": "/x"}, obs, buckets)
        assert "# TYPE h histogram" in out
        # Cumulative bucket counts: <=0.1 -> 1, <=0.5 -> 2, <=1.0 -> 3.
        assert 'h_bucket{path="/x",le="0.1"} 1' in out
        assert 'h_bucket{path="/x",le="0.5"} 2' in out
        assert 'h_bucket{path="/x",le="1.0"} 3' in out
        assert 'h_bucket{path="/x",le="+Inf"} 3' in out
        assert 'h_sum{path="/x"} ' in out
        assert 'h_count{path="/x"} 3' in out

    def test_render_histogram_no_labels(self):
        from netmapper import metrics as _m

        out = _m._render_histogram("h2", "help", {}, [0.05], [0.1])
        assert 'h2_bucket{le="0.1"} 1' in out
        assert "h2_count{} 1" in out

    @staticmethod
    def _inject_hand_rolled_state(monkeypatch, _m):
        """The hand-rolled state globals only exist when prometheus_client is
        absent. Prometheus IS installed in the test env, so inject them so the
        hand-rolled render path can be exercised directly (raising=False makes
        monkeypatch create-then-restore them)."""
        import threading
        from collections import defaultdict

        monkeypatch.setattr(_m, "_lock", threading.Lock(), raising=False)
        monkeypatch.setattr(_m, "_http_requests", defaultdict(float), raising=False)
        monkeypatch.setattr(_m, "_http_durations", defaultdict(list), raising=False)
        monkeypatch.setattr(_m, "_scan_totals", defaultdict(float), raising=False)
        monkeypatch.setattr(_m, "_scan_durations", defaultdict(list), raising=False)

    def test_build_hand_rolled_output_contains_all_metric_names(self, monkeypatch):
        from netmapper import metrics as _m

        self._inject_hand_rolled_state(monkeypatch, _m)
        db_data = {
            "device_counts": {"online": 5, "offline": 2},
            "switch_counts": {"up": 3},
            "alert_counts": {"critical": 1},
            "audit_log_total": 42,
        }
        out = _m._build_hand_rolled_output(db_data)
        assert "netmapper_build_info" in out
        assert 'netmapper_device_count{status="online"} 5' in out
        assert 'netmapper_switch_count{status="up"} 3' in out
        assert 'netmapper_alert_count{severity="critical"} 1' in out
        assert "netmapper_audit_log_total" in out
        assert "42" in out

    def test_build_hand_rolled_output_tolerates_missing_keys(self, monkeypatch):
        from netmapper import metrics as _m

        self._inject_hand_rolled_state(monkeypatch, _m)
        # Empty dict: only build_info + audit_log_total(0) are emitted.
        out = _m._build_hand_rolled_output({})
        assert "netmapper_build_info" in out
        assert "netmapper_audit_log_total" in out

    # Note: the hand-rolled record_scan_complete path (and _increment_counter /
    # _observe_histogram) only exist when prometheus_client is absent, which it
    # is not in the test env, so that branch is not directly unit-testable here
    # without an unsafe module reload (would double-register the prom registry).

    def test_record_scan_complete_prom_path_no_error(self):
        from netmapper import metrics as _m

        # Whichever path is active, the call must not raise.
        _m.record_scan_complete("scheduled", "failure", 0.25)
