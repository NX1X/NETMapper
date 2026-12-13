"""metrics.py - Prometheus-compatible /metrics endpoint for NETMapper.

Minimal SRE observability hook.

Implementation strategy
-----------------------
We attempt to import ``prometheus_client`` at module load. If it is installed
(it is hash-pinned in requirements.txt), all metrics
use the official client. If it is not installed (for example in a test
environment without the extra), we fall back to a hand-rolled
exposition format renderer that emits the same text lines - Prometheus
exposition format is just ``name{labels} value\n`` lines and is easy to
replicate without a library.

Both paths produce the same ``text/plain; version=0.0.4; charset=utf-8``
Content-Type that Prometheus expects.

Metrics exposed
---------------
  netmapper_scan_total{trigger,status}
      Counter - one increment per completed scan (trigger: manual|scheduled,
      status: success|failure).

  netmapper_scan_duration_seconds{trigger}
      Histogram - scan wall-clock duration.
      Buckets: 0.5, 1, 5, 30, 60, 300, 1200 seconds.

  netmapper_device_count{status}
      Gauge - sampled on each /metrics call.
      status: active|inactive|gone (derived from Device.is_active).

  netmapper_switch_count{status}
      Gauge - sampled on each /metrics call.
      status: active|inactive (derived from Switch.is_active).

  netmapper_alert_count{severity}
      Gauge - open (non-acknowledged) alerts by severity, sampled per call.

  netmapper_audit_log_total
      Counter - cumulative AuditLog row count (sampled, not incremented live).
      Emitted as a gauge with the COUNTER comment prefix for compatibility.

  netmapper_http_requests_total{method,status}
      Counter - incremented by the lifecycle middleware on every request.

  netmapper_http_request_duration_seconds{method,path_template}
      Histogram - per-request duration observed by the middleware.

  netmapper_build_info{version,python_version}
      Gauge=1 - informational; scraped once per Prometheus target reload.

Auth gate
---------
  If a metrics token is set (``NETMAPPER_METRICS_TOKEN`` in the environment,
  or else the encrypted value stored in Settings > Advanced), GET /metrics
  requires ``Authorization: Bearer <token>`` matching it (constant-time
  compare via hmac.compare_digest). If neither is set, the endpoint is open
  - the typical inside-cluster-scraping pattern where network policy
  enforces access rather than application-layer auth. A stored token that
  cannot be decrypted closes the endpoint.

Middleware
----------
  ``install_metrics_middleware(app)`` adds a Starlette BaseHTTPMiddleware that
  increments ``netmapper_http_requests_total`` and observes
  ``netmapper_http_request_duration_seconds`` for every request, skipping
  the /metrics endpoint itself to avoid recursion.
"""

from __future__ import annotations

import hmac
import logging
import sys
import time
from typing import TYPE_CHECKING, Any, Mapping

if TYPE_CHECKING:
    from fastapi import FastAPI, Request, Response

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Try to import prometheus_client; fall back to hand-rolled renderer
# ---------------------------------------------------------------------------

try:
    from prometheus_client import (  # noqa: F401 (conditional import; used below)
        Counter,
        Gauge,
        Histogram,
        REGISTRY,
        generate_latest,
    )

    _PROM_AVAILABLE = True
    logger.debug("metrics: prometheus_client available, using official client")
except ImportError:
    _PROM_AVAILABLE = False
    logger.info(
        "metrics: prometheus_client not installed; using hand-rolled "
        "Prometheus exposition format renderer"
    )

# ---------------------------------------------------------------------------
# Application version (read from main.py FastAPI app at import time if available,
# fall back to the static string in main.py's source docstring)
# ---------------------------------------------------------------------------
APP_VERSION = "0.1.0"

# ---------------------------------------------------------------------------
# Metric definitions
# ---------------------------------------------------------------------------

if _PROM_AVAILABLE:
    # Official prometheus_client metrics.
    # Using a custom registry avoids pollution from process/platform collectors
    # shipped by the default registry when we want a minimal surface. However,
    # we keep the default REGISTRY so
    # process metrics (gc, fd counts) come along for free and operators see
    # Python-level overhead without extra work.

    SCAN_TOTAL = Counter(
        "netmapper_scan_total",
        "Total completed scans",
        ["trigger", "status"],
    )
    SCAN_DURATION = Histogram(
        "netmapper_scan_duration_seconds",
        "Scan wall-clock duration in seconds",
        ["trigger"],
        buckets=[0.5, 1, 5, 30, 60, 300, 1200],
    )
    DEVICE_COUNT = Gauge(
        "netmapper_device_count",
        "Current device count by status",
        ["status"],
    )
    SWITCH_COUNT = Gauge(
        "netmapper_switch_count",
        "Current switch count by status",
        ["status"],
    )
    ALERT_COUNT = Gauge(
        "netmapper_alert_count",
        "Open (non-acknowledged) alert count by severity",
        ["severity"],
    )
    AUDIT_LOG_TOTAL = Gauge(
        # Exposed as Gauge with TYPE counter because it is a cumulative count
        # sampled at call time, not a live-incremented counter (we'd need the
        # DB session available at collection time to do it the "right" way, and
        # prometheus_client's pull model makes that awkward without custom
        # collectors). Prometheus won't complain about a Gauge with a large
        # monotonically-increasing value.
        "netmapper_audit_log_total",
        "Cumulative AuditLog row count (sampled)",
    )
    HTTP_REQUESTS_TOTAL = Counter(
        "netmapper_http_requests_total",
        "Total HTTP requests",
        ["method", "status"],
    )
    HTTP_REQUEST_DURATION = Histogram(
        "netmapper_http_request_duration_seconds",
        "HTTP request duration in seconds",
        ["method", "path_template"],
        buckets=[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0],
    )
    BUILD_INFO = Gauge(
        "netmapper_build_info",
        "Build information (constant 1)",
        ["version", "python_version"],
    )
    # Stamp the build info gauge immediately at import time. It never changes.
    BUILD_INFO.labels(
        version=APP_VERSION,
        python_version=f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
    ).set(1)

else:
    # Hand-rolled accumulators when prometheus_client is not installed.
    # We store state in plain Python dicts so the middleware can increment
    # counters and observe histograms without touching the DB.

    import threading
    from collections import defaultdict

    _lock = threading.Lock()

    # Counters: {label_tuple: float}
    _http_requests: dict = defaultdict(float)
    # Histograms: {label_tuple: [observation, ...]}
    _http_durations: dict = defaultdict(list)
    _scan_totals: dict = defaultdict(float)
    _scan_durations: dict = defaultdict(list)

    _HISTOGRAM_BUCKETS_HTTP = [
        0.005,
        0.01,
        0.025,
        0.05,
        0.1,
        0.25,
        0.5,
        1.0,
        2.5,
        5.0,
        10.0,
    ]
    _HISTOGRAM_BUCKETS_SCAN = [0.5, 1, 5, 30, 60, 300, 1200]

    def _increment_counter(store, key, amount=1.0) -> None:
        with _lock:
            store[key] += amount

    # Cap the raw observations kept per series so the fallback store cannot
    # grow without bound on a long-running process.
    _MAX_OBSERVATIONS_PER_SERIES = 10_000

    def _observe_histogram(store, key, value) -> None:
        with _lock:
            obs = store[key]
            obs.append(value)
            if len(obs) > _MAX_OBSERVATIONS_PER_SERIES:
                del obs[: len(obs) - _MAX_OBSERVATIONS_PER_SERIES]


# ---------------------------------------------------------------------------
# Scan metrics helpers (called from main.py scan endpoints)
# ---------------------------------------------------------------------------


def record_scan_complete(trigger: str, status: str, duration_seconds: float) -> None:
    """Record a completed scan in the metrics.

    Called from the scan background worker after each scan finishes.

    Args:
        trigger: "manual" or "scheduled".
        status: "success" or "failure".
        duration_seconds: wall-clock time for the scan.
    """
    if _PROM_AVAILABLE:
        SCAN_TOTAL.labels(trigger=trigger, status=status).inc()
        SCAN_DURATION.labels(trigger=trigger).observe(duration_seconds)
    else:
        _increment_counter(_scan_totals, (trigger, status))
        _observe_histogram(_scan_durations, (trigger,), duration_seconds)


# ---------------------------------------------------------------------------
# Hand-rolled Prometheus exposition format renderer
# ---------------------------------------------------------------------------


def _fmt_labels(label_dict: dict) -> str:
    """Render a dict of label k/v as ``{k="v",k2="v2"}``."""
    if not label_dict:
        return ""
    parts = [f'{k}="{v}"' for k, v in sorted(label_dict.items())]
    return "{" + ",".join(parts) + "}"


def _render_gauge(name: str, help_text: str, label_dict: dict, value: float) -> str:
    labels = _fmt_labels(label_dict)
    return (
        f"# HELP {name} {help_text}\n"
        f"# TYPE {name} gauge\n"
        f"{name}{labels} {value}\n"
    )


def _render_counter(name: str, help_text: str, label_dict: dict, value: float) -> str:
    labels = _fmt_labels(label_dict)
    return (
        f"# HELP {name} {help_text}\n"
        f"# TYPE {name} counter\n"
        f"{name}_total{labels} {value}\n"
    )


def _render_histogram(
    name: str,
    help_text: str,
    label_dict: dict,
    observations: list,
    buckets: list,
) -> str:
    lines = [f"# HELP {name} {help_text}", f"# TYPE {name} histogram"]
    total = sum(observations)
    count = len(observations)
    bucket_counts = [sum(1 for o in observations if o <= b) for b in buckets]
    labels_str = ",".join(f'{k}="{v}"' for k, v in sorted(label_dict.items()))
    comma = "," if labels_str else ""
    for b, bc in zip(buckets, bucket_counts):
        lines.append(f'{name}_bucket{{{labels_str}{comma}le="{b}"}} {bc}')
    lines.append(f'{name}_bucket{{{labels_str}{comma}le="+Inf"}} {count}')
    lines.append(f"{name}_sum{{{labels_str}}} {total}")
    lines.append(f"{name}_count{{{labels_str}}} {count}")
    return "\n".join(lines) + "\n"


def _build_hand_rolled_output(db_data: dict) -> str:
    """Build the full Prometheus exposition format text using hand-rolled state.

    ``db_data`` is a dict with keys:
      device_counts: dict[str, int] (status -> count)
      switch_counts: dict[str, int] (status -> count)
      alert_counts: dict[str, int] (severity -> count)
      audit_log_total: int
    """
    lines = []

    # Build info (constant 1).
    lines.append(
        _render_gauge(
            "netmapper_build_info",
            "Build information (constant 1)",
            {
                "version": APP_VERSION,
                "python_version": (
                    f"{sys.version_info.major}.{sys.version_info.minor}"
                    f".{sys.version_info.micro}"
                ),
            },
            1,
        )
    )

    # Device counts.
    for status_val, count in db_data.get("device_counts", {}).items():
        lines.append(
            _render_gauge(
                "netmapper_device_count",
                "Current device count by status",
                {"status": status_val},
                count,
            )
        )

    # Switch counts.
    for status_val, count in db_data.get("switch_counts", {}).items():
        lines.append(
            _render_gauge(
                "netmapper_switch_count",
                "Current switch count by status",
                {"status": status_val},
                count,
            )
        )

    # Alert counts.
    for severity, count in db_data.get("alert_counts", {}).items():
        lines.append(
            _render_gauge(
                "netmapper_alert_count",
                "Open (non-acknowledged) alert count by severity",
                {"severity": severity},
                count,
            )
        )

    # Audit log total.
    lines.append(
        _render_gauge(
            "netmapper_audit_log_total",
            "Cumulative AuditLog row count (sampled)",
            {},
            db_data.get("audit_log_total", 0),
        )
    )

    # HTTP request counters.
    with _lock:
        req_snapshot = dict(_http_requests)
        dur_snapshot = dict(_http_durations)
        scan_snapshot = dict(_scan_totals)
        scan_dur_snapshot = dict(_scan_durations)

    for (method, status_val), count in req_snapshot.items():
        lines.append(
            _render_counter(
                "netmapper_http_requests",
                "Total HTTP requests",
                {"method": method, "status": status_val},
                count,
            )
        )

    for (method, path), obs in dur_snapshot.items():
        lines.append(
            _render_histogram(
                "netmapper_http_request_duration_seconds",
                "HTTP request duration in seconds",
                {"method": method, "path_template": path},
                obs,
                _HISTOGRAM_BUCKETS_HTTP,
            )
        )

    for (trigger, status_val), count in scan_snapshot.items():
        lines.append(
            _render_counter(
                "netmapper_scan",
                "Total completed scans",
                {"trigger": trigger, "status": status_val},
                count,
            )
        )

    for (trigger,), obs in scan_dur_snapshot.items():
        lines.append(
            _render_histogram(
                "netmapper_scan_duration_seconds",
                "Scan wall-clock duration in seconds",
                {"trigger": trigger},
                obs,
                _HISTOGRAM_BUCKETS_SCAN,
            )
        )

    return "".join(lines)


# ---------------------------------------------------------------------------
# DB sampling helper - called by the /metrics handler to update gauges
# ---------------------------------------------------------------------------


def _sample_db_metrics(db) -> dict:
    """Query the DB for current counts. Returns a dict for both code paths.

    This function is called with a SQLAlchemy session from the /metrics handler.
    It updates the prometheus_client Gauge objects directly when the official
    client is available, and returns a dict for the hand-rolled renderer.
    """
    from netmapper.database import Device, Switch, Alert, AuditLog

    # Device counts by active status.
    active_devices = db.query(Device).filter(Device.is_active.is_(True)).count()
    inactive_devices = db.query(Device).filter(Device.is_active.is_(False)).count()

    # Switch counts by active status.
    active_switches = db.query(Switch).filter(Switch.is_active.is_(True)).count()
    inactive_switches = db.query(Switch).filter(Switch.is_active.is_(False)).count()

    # Open (non-acknowledged) alerts by severity.
    from sqlalchemy import func as _func

    alert_rows = (
        db.query(Alert.severity, _func.count(Alert.id))
        .filter(Alert.is_acknowledged.is_(False))
        .group_by(Alert.severity)
        .all()
    )
    alert_counts = {severity: count for severity, count in alert_rows}

    # Audit log total row count.
    audit_total = db.query(AuditLog).count()

    db_data = {
        "device_counts": {"active": active_devices, "inactive": inactive_devices},
        "switch_counts": {"active": active_switches, "inactive": inactive_switches},
        "alert_counts": alert_counts,
        "audit_log_total": audit_total,
    }

    if _PROM_AVAILABLE:
        DEVICE_COUNT.labels(status="active").set(active_devices)
        DEVICE_COUNT.labels(status="inactive").set(inactive_devices)
        SWITCH_COUNT.labels(status="active").set(active_switches)
        SWITCH_COUNT.labels(status="inactive").set(inactive_switches)
        for severity, count in alert_counts.items():
            ALERT_COUNT.labels(severity=severity).set(count)
        AUDIT_LOG_TOTAL.set(audit_total)

    return db_data


# ---------------------------------------------------------------------------
# /metrics endpoint handler
# ---------------------------------------------------------------------------

_PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


def metrics_endpoint(request: "Request", db) -> "Response":
    """Handler for GET /metrics.

    Auth gate: the effective token is NETMAPPER_METRICS_TOKEN from the
    environment, else the encrypted value stored in Settings > Advanced. If
    one is set, the request must carry ``Authorization: Bearer <token>``
    matching it (constant-time compare). If neither is set, the endpoint is
    open. If a stored token exists but cannot be read or decrypted, every
    request is refused: the gate fails closed, never open.

    Samples the DB for current counts (device/switch/alert/audit) before
    rendering the output so the Gauge values are always fresh.
    """
    from fastapi import (
        Response as _Response,
        HTTPException as _HTTPException,
        status as _status,
    )
    from netmapper import settings_registry as _settings

    # Auth gate. Env first, then the stored value (read fresh, not cached).
    expected_token, token_source = _settings.resolve_secret("metrics_token", db)
    if token_source == "unreadable":
        raise _HTTPException(
            status_code=_status.HTTP_401_UNAUTHORIZED,
            detail="Metrics endpoint: the configured token cannot be read",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if expected_token:
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            raise _HTTPException(
                status_code=_status.HTTP_401_UNAUTHORIZED,
                detail="Metrics endpoint requires Authorization: Bearer <NETMAPPER_METRICS_TOKEN>",
                headers={"WWW-Authenticate": "Bearer"},
            )
        presented = auth_header[len("Bearer ") :]
        # Bytes, not str: compare_digest raises TypeError on non-ASCII str,
        # which would turn a malformed header into a 500.
        if not hmac.compare_digest(
            expected_token.encode("utf-8"), presented.encode("utf-8")
        ):
            raise _HTTPException(
                status_code=_status.HTTP_401_UNAUTHORIZED,
                detail="Metrics endpoint: invalid token",
                headers={"WWW-Authenticate": "Bearer"},
            )

    # Sample the DB.
    try:
        db_data = _sample_db_metrics(db)
    except Exception:  # noqa: BLE001 - metrics must never 500 the scraper
        logger.warning("metrics: DB sampling failed", exc_info=True)
        db_data = {
            "device_counts": {},
            "switch_counts": {},
            "alert_counts": {},
            "audit_log_total": 0,
        }

    # Render.
    if _PROM_AVAILABLE:
        output = generate_latest(REGISTRY).decode("utf-8")
    else:
        output = _build_hand_rolled_output(db_data)

    return _Response(
        content=output,
        media_type=_PROMETHEUS_CONTENT_TYPE,
    )


# ---------------------------------------------------------------------------
# Starlette BaseHTTPMiddleware for HTTP request metrics
# ---------------------------------------------------------------------------

UNMATCHED_ROUTE_LABEL = "unmatched"
_KNOWN_METHODS = frozenset(
    {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"}
)


def _normalise_method(method: str) -> str:
    """Map the HTTP method to a fixed set so it cannot grow the label space."""
    upper = (method or "").upper()
    return upper if upper in _KNOWN_METHODS else "OTHER"


def route_template_label(scope: Mapping[str, Any]) -> str:
    """Return the matched route template for a request scope.

    Unrouted paths (404s, scanners probing random URLs) all share the fixed
    ``unmatched`` label, so the series count stays bounded by the number of
    routes the app defines.
    """
    route = scope.get("route")
    path = getattr(route, "path", None)
    if isinstance(path, str) and path:
        return path
    return UNMATCHED_ROUTE_LABEL


def install_metrics_middleware(app: "FastAPI") -> None:
    """Attach the HTTP metrics middleware to the FastAPI app.

    Increments ``netmapper_http_requests_total`` and observes
    ``netmapper_http_request_duration_seconds`` for every request, skipping
    the /metrics path itself to avoid recursion.
    """
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.requests import Request as _Request
    from starlette.responses import Response as _Response

    class _MetricsMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request: _Request, call_next) -> _Response:
            # Skip /metrics itself to avoid recursion.
            if request.url.path == "/metrics":
                return await call_next(request)

            start = time.perf_counter()
            response = await call_next(request)
            duration = time.perf_counter() - start

            method = _normalise_method(request.method)
            status_code = str(response.status_code)
            # Label with the matched route template, never the raw path:
            # raw paths are attacker-controlled (unbounded series) and can
            # carry secrets such as reset tokens.
            path_template = route_template_label(request.scope)

            if _PROM_AVAILABLE:
                HTTP_REQUESTS_TOTAL.labels(method=method, status=status_code).inc()
                HTTP_REQUEST_DURATION.labels(
                    method=method, path_template=path_template
                ).observe(duration)
            else:
                _increment_counter(_http_requests, (method, status_code))
                _observe_histogram(_http_durations, (method, path_template), duration)

            return response

    app.add_middleware(_MetricsMiddleware)
