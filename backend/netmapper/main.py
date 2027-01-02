"""
NETMapper - FastAPI Application
Simple network device scanner with basic API endpoints
"""

import asyncio
import base64
import binascii
import csv
import io
import ipaddress
import json
import os
import re
import secrets
import sys
import time
import threading
import logging
import zoneinfo
from datetime import datetime, timedelta, timezone
from typing import Annotated, List, Literal, Optional, Dict, Any, Union
from fastapi import (
    BackgroundTasks,
    Body,
    FastAPI,
    Depends,
    File,
    HTTPException,
    Query,
    Request,
    UploadFile,
)
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from sqlalchemy import ColumnElement, CursorResult, delete, or_, text, true
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from pydantic import (
    ConfigDict,
    Field,
    HttpUrl,
    computed_field,
    field_validator,
    model_validator,
)

# ApiModel is a BaseModel whose datetime fields always serialise as UTC with a
# "Z" suffix (the DB holds naive UTC). Aliased so every model below inherits it.
from netmapper.api_datetime import (
    ApiModel as BaseModel,
    install_utc_json_encoder,
    iso_utc,
)

from netmapper.database import (
    init_db,
    get_db,
    engine,
    SessionLocal,  # background task opens its own session
    Switch,
    Device,
    DeviceObservation,
    Neighbor,
    NotificationChannel,
    AlertRule,
    Alert,
    AlertDelivery,
    AuditLog,  # persistent audit trail
    ScanSchedule,  # scheduled scanning
    ScanHistory,  # scheduled scanning
    LogSetting,
    DhcpLease,  # DHCP Kea integration
    UserAIConfig,  # MCP/AI credential store
    ToolRun,  # persistent network-tool runs
    UserDashboardLayout,  # editable dashboard
    DhcpSource,  # DHCP plugin sources
    AIConversation,  # AI conversation persistence
    AIMessage,  # AI conversation messages
    AiPromptTemplate,  # prompt template library
    ApiToken,  # service-account API tokens
    LegalDocument,  # legal documents
    LegalAcceptance,  # legal acceptances
    AnomalyResult,  # statistical anomaly results
    Role,  # Advanced RBAC
    UserViewPreference,  # server-side bookmarks + tags
    VlanArpSourcePriority,  # VLAN ARP source priority
    OrganizationSettings,  # white-label org profile
    OrganizationMaintenanceWindow,  # maintenance windows
    SwitchPort,  # SNMP per-port scan cache
    PasswordRecoveryToken,  # self-service password recovery
)
from netmapper import audit_export  # audit log CSV/JSONL/syslog export
from netmapper.__version__ import __version__  # the one release version
from netmapper import (
    anomaly as _anomaly_mod,
)  # rule-based anomaly detection
from netmapper import (
    telemetry as _telemetry_mod,
)  # anonymous stats (opt-out)
from netmapper import cache as _cache_mod  # in-process TTL cache
from netmapper import ai_cache as _ai_cache_mod  # AI response LRU cache
from netmapper import extensions as _extensions  # edition plugin API
from netmapper import (
    settings_registry,
)  # operator-tunable settings (env > DB > default)
from netmapper.request_utils import _request_ip, _request_ip_from_scope  # noqa: F401
from netmapper.rbac_shared import RbacRoleResponse, _role_to_response  # noqa: F401
from netmapper.rbac_shared import RbacPermissionResponse, permission_catalog
from netmapper.legal import legal_service as _legal_service  # singleton
from netmapper.audit import write_audit  # persistent audit trail helper
from netmapper import audit_retention  # daily AuditLog pruning
from netmapper import tool_run_retention  # daily tool_runs pruning
from netmapper import scheduler as scan_scheduler  # scheduled scanning
from netmapper.auth import (  # auth + RBAC + CSRF
    router as auth_router,
    get_current_user,
    require_admin,
    require_permission,  # fine-grained permission check
    require_csrf,  # CSRF double-submit protection
    require_cookie_session,  # API token management: no API tokens
    require_token_write_scope,  # active probes: API tokens need write
    install_login_rate_limiter,
    install_api_rate_limiter,
    limiter as _auth_limiter,  # rate-limit unauthenticated recovery endpoints
    issue_session_cookies as _auth_issue_session_cookies,
    revoke_user_sessions as _auth_revoke_user_sessions,
    role_id_for as _auth_role_id_for,
    SAFE_METHODS,  # methods a read-only API token may call
)
from netmapper.permissions import (
    ALL_PERMISSION_KEYS as _ALL_PERMISSION_KEYS,
    OPERATOR_PERMISSIONS as _OPERATOR_PERMISSIONS,
    VIEWER_PERMISSIONS as _VIEWER_PERMISSIONS,
)  # permission catalog and the seed sets of the built-in roles
from netmapper.middleware import install_cors, install_security_headers
from netmapper.api_errors import install_error_handlers  # one error body
from netmapper.exceptions import APIError  # HTTPException with an error code
from netmapper import api_tokens as _api_tokens_mod  # API token helpers
from netmapper import metrics as _metrics_mod  # Prometheus /metrics
from netmapper.switch_import import (  # batch credential import
    PARSERS as IMPORT_PARSERS,
    TEMPLATE_CSV as IMPORT_TEMPLATE_CSV,
    VALID_CONFLICT_MODES,
    VALID_MODES,
    apply_import,
)
from netmapper.database import User
from netmapper import crypto  # production secret gate uses crypto.is_configured()
from netmapper import security  # production secret gate
from netmapper.notifications import (
    NotificationService,
    send_password_recovery_email,  # self-service password recovery
)  # test-send + rate budget
from netmapper.classification import classify_all_devices
from netmapper.device_classifier import (  # smart device categorisation
    classify_device as _classify_device,
    VALID_DEVICE_KINDS as _VALID_DEVICE_KINDS,
)
from netmapper import network_tools
from netmapper.scanners import ScannerFactory  # plugin-based scanner factory
from netmapper import ssh_host_keys as _ssh_host_keys  # SSH host key store
from netmapper.ssh_host_keys import HostKeyError
from netmapper import ssh_host_keys_api as _ssh_host_keys_api  # host key routes
from netmapper import ssh_profiles as _ssh_profiles  # per-switch SSH profile
from netmapper import oui_api as _oui_api  # vendor table upload / refresh
from netmapper import search_api as _search_api  # GET /search (command palette)
from netmapper import extension_admin as _extension_admin  # extension routes
from netmapper.scanners.snmp_scanner import (
    SNMP_DEVICE_TYPE_VERSIONS,
    SNMPScanner,
    snmp_config_for_switch,
    snmp_port_for_switch,
)
from netmapper.scanners.mock_snmp_scanner import (
    MockSNMPScanner,
)  # mock for tests/demo
from netmapper import dhcp_kea  # DHCP Kea integration (legacy env-var path)
from netmapper.dhcp_providers import (
    DhcpProviderFactory,
    get_provider,
    ProviderError,
)
from netmapper import (
    ai_gateway,
)  # read-only tool whitelist for AI queries
from netmapper import outbound as _outbound  # outbound target policy
from netmapper import alert_why as _alert_why  # plain-language alert "why"
from netmapper import alert_rules as _alert_rules  # alert rule evaluator
from netmapper import firmware as _firmware  # model / firmware version parsing
from netmapper import last_visit as _last_visit  # "new since your last visit"
from netmapper import redaction as _redaction  # shared secret masking
from netmapper.redaction import log_safe  # log-injection guard
from netmapper import (
    update_check as _update_check,
)  # auto-update check (notify-only)
from netmapper.oui_lookup import (
    get_vendor_from_mac,
    get_oui_stats,
    ensure_oui_database,
)  # vendor lookup
from netmapper.hostname_lookup import (
    get_hostname_from_ip,
)  # hostname resolution

# Values of sensitive NotificationChannel.config keys are masked before the
# dict leaves this process via an API response. The key policy is shared
# with the audit writer and the audit export (``redaction.is_sensitive_key``):
# password, token, api_key, url, webhook_url, routing_key, hmac_secret,
# bot_token, headers, ... A masked value sent back on edit means "keep the
# stored value" (see ``_merge_channel_config``).


def _redact_channel_config(config: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Return a copy of ``config`` with the values of sensitive keys masked."""
    if not config:
        return {}
    return _redaction.mask_mapping(config) or {}


def _channel_response(channel: NotificationChannel) -> "NotificationChannelResponse":
    """Build a ``NotificationChannelResponse`` with secrets redacted."""
    return NotificationChannelResponse(
        id=channel.id,
        name=channel.name,
        type=channel.type,
        is_active=channel.is_active,
        config=_redact_channel_config(channel.config),
        quiet_hours_start=getattr(channel, "quiet_hours_start", None),
        quiet_hours_end=getattr(channel, "quiet_hours_end", None),
        created_at=channel.created_at,
        updated_at=channel.updated_at,
    )


# Setup logging
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)

# Stamp the process start time for uptime_seconds computation.
_PROCESS_START_TIME = time.monotonic()

install_utc_json_encoder()

# Version of the HTTP API contract, reported by GET /capabilities. Clients
# (a future CLI, scripts) compare it to the version they were built for.
# Raise it by one on every breaking API change: a removed or renamed route,
# field or parameter, a changed type or meaning, or a new required input.
# Additive changes (a new route, a new optional field) keep it as is.
API_VERSION: int = 1

# Initialize FastAPI app. The interactive API docs (/docs, /redoc and the
# /openapi.json schema) are off when NETMAPPER_ENV=production and on in
# development and test.
_API_DOCS_ENABLED = security.api_docs_enabled()
app = FastAPI(
    title="NETMapper",
    description="Network Device Scanner for Managed Switches",
    version=__version__,
    docs_url="/docs" if _API_DOCS_ENABLED else None,
    redoc_url="/redoc" if _API_DOCS_ENABLED else None,
    openapi_url="/openapi.json" if _API_DOCS_ENABLED else None,
)

# One error body for every error response: {"detail": ..., "code": ...}.
# See netmapper.api_errors for the codes and how a route sets its own.
install_error_handlers(app)

# CORS allow-list (env-driven via NETMAPPER_CORS_ORIGINS; dev default is
# http://localhost:5173; production with an unset env value denies all cross-
# origin requests - fail closed). Security headers on every API response
# (HSTS over HTTPS only, X-Content-Type-Options, X-Frame-Options=DENY,
# Referrer-Policy, strict CSP, Permissions-Policy). Both installed BEFORE the
# login limiter so a preflight that gets rate-limited still carries CORS headers.
install_cors(app)
install_security_headers(app)

# Rate-limit the auth login endpoints. Installs slowapi's Limiter +
# RateLimitExceeded handler on the app and decorates the login routes inside
# auth.py. The default limit + a per-deployment override come from
# ``NETMAPPER_LOGIN_RATELIMIT`` (e.g. ``5/minute``). See auth.install_login_rate_limiter
# for the exact wiring and reset() semantics used by the test suite.
install_login_rate_limiter(app)

# API-token rate limit. Default 120/minute, overridable via
# NETMAPPER_API_RATELIMIT. Applies to requests with an API token: a
# verified token has its own bucket (token:<id>), other bearer values count
# per IP. Web sessions are not limited by it. The budgets are tracked
# separately from the login limiter.
install_api_rate_limiter(app)

# HTTP metrics middleware. Records
# netmapper_http_requests_total{method,status} and
# netmapper_http_request_duration_seconds{method,path_template} for every
# request that is NOT /metrics (skipped to avoid recursion). Installed AFTER
# the rate limiter so a limited request still gets a metrics row.
_metrics_mod.install_metrics_middleware(app)

# Edition plugins add their routers and middleware here, after Core's own
# middleware, so a plugin middleware runs inside CORS and the security
# headers.
_extensions.setup_app(app)


# ============================================================
# Admin IP allowlist middleware.
#
# When ``organization_settings.admin_ip_allowlist`` is non-null, every request
# whose path starts with ``/admin`` is checked against the configured CIDR list.
# Requests from addresses NOT in the list receive 403 with no body leak.
# The check is skipped entirely when the allowlist is null (default, no restriction).
#
# Implementation note: reading the DB on every /admin request is acceptable at
# this scale (single-tenant, low traffic). A future optimization would be to
# cache the list in an in-process dict with a short TTL. We do NOT cache here
# to avoid stale-allowlist bugs when an operator tightens the list mid-session.
# ============================================================


class AdminIpAllowlistMiddleware:
    """ASGI middleware that enforces the admin_ip_allowlist org setting.

    Paths that do NOT start with ``/admin`` are passed through unchanged.
    """

    def __init__(self, app_inner):
        self._app = app_inner

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            path = scope.get("path", "")
            if path.startswith("/admin"):
                # Lazy import inside call to avoid circular-import risk.
                from netmapper.database import OrganizationSettings, SessionLocal as _SL

                allowlist_raw = None
                try:
                    with _SL() as _db:
                        row = _db.query(OrganizationSettings).filter_by(id=1).first()
                        if row is not None:
                            allowlist_raw = row.admin_ip_allowlist
                except Exception:  # noqa: BLE001
                    pass

                if allowlist_raw:
                    try:
                        allowlist = json.loads(allowlist_raw)
                    except (json.JSONDecodeError, ValueError):
                        allowlist = []

                    if allowlist:
                        # Client IP from the ASGI scope, never from
                        # X-Forwarded-For. Behind a proxy, uvicorn's
                        # --proxy-headers (NETMAPPER_FORWARDED_ALLOW_IPS)
                        # already rewrote scope["client"] for trusted
                        # proxies, the same source as request.client.host.
                        client = scope.get("client")
                        client_ip_str = client[0] if client else None
                        allowed = False
                        if client_ip_str:
                            try:
                                client_addr = ipaddress.ip_address(client_ip_str)
                                for cidr in allowlist:
                                    try:
                                        if client_addr in ipaddress.ip_network(
                                            cidr, strict=False
                                        ):
                                            allowed = True
                                            break
                                    except ValueError:
                                        # A malformed allowlist entry matches
                                        # nothing; try the next one.
                                        pass
                            except ValueError:
                                # Unparseable client address: stay denied
                                # (fail closed, allowed is still False).
                                pass

                        if not allowed:
                            from starlette.responses import JSONResponse as _JR

                            response = _JR(
                                status_code=403,
                                content={"detail": "Forbidden", "code": "forbidden"},
                            )
                            await response(scope, receive, send)
                            return

        await self._app(scope, receive, send)


app.add_middleware(AdminIpAllowlistMiddleware)


# Initialize database on startup
@app.on_event("startup")
async def startup_event():
    logger.info("🚀 Starting NETMapper...")
    # Production secret gate: refuse to start if NETMAPPER_ENV=production
    # has been declared without real JWT + encryption secrets. The gate is a
    # no-op in development; in development we ALSO log secrets_configured=False
    # exactly once so an operator sees the dev-fallback state at a glance.
    security.enforce_production_secrets()
    secrets_configured = security.is_configured() and crypto.is_configured()
    if not secrets_configured:
        logger.warning(
            "Startup: secrets_configured=False (dev mode). "
            "NETMAPPER_JWT_SECRET / NETMAPPER_ENCRYPTION_KEY are using the "
            "in-source DEV fallback. Set NETMAPPER_ENV=production with real "
            "values before any production use."
        )
    init_db()

    # Schema self-check: diff ORM metadata against live DB schema after
    # init_db (SQLite) / alembic upgrade head (Postgres) has run. Catches
    # partial-apply migration bugs before the first real request arrives.
    # Strict mode (NETMAPPER_DB_SELF_CHECK_STRICT=true) aborts startup on
    # any error-severity drift; soft mode (default) only logs.
    try:
        from netmapper.db_self_check import run_self_check
        from netmapper.database import Base as _Base

        _strict = os.getenv("NETMAPPER_DB_SELF_CHECK_STRICT", "").lower() in (
            "1",
            "true",
            "yes",
        )
        run_self_check(engine, _Base.metadata, strict=_strict)
    except SystemExit:
        raise
    except Exception:  # noqa: BLE001
        logger.warning(
            "db_self_check: unexpected error during startup check; continuing",
            exc_info=True,
        )

    # SSH host keys: warn about a removed auto-add policy and import the
    # deprecated known_hosts file once. Never raises.
    _ssh_host_keys.run_startup_checks()

    # First-admin setup code: while no user exists, write a fresh one-time
    # code and print "NETMAPPER SETUP CODE: <code>" to the log. POST
    # /auth/bootstrap requires it. Never raises.
    from netmapper.auth import announce_setup_code
    from netmapper.database import SessionLocal as _SetupSL

    announce_setup_code(_SetupSL)

    # The scheduler always starts outside tests, because it carries the
    # maintenance jobs registered further down (telemetry ping, audit and
    # tool-run pruning, anomaly scoring, the weekly vendor refresh) as well as
    # scan schedules. NETMAPPER_SCHEDULER_ENABLED only decides whether scan
    # schedules fire, which is the is_enabled() check right below: when it is
    # on, reload_from_db() re-registers the persisted ScanSchedule rows so a
    # restart resumes the cron schedule with no manual step.
    scan_scheduler.start()
    if scan_scheduler.is_enabled():
        try:
            registered = scan_scheduler.reload_from_db()
            logger.info("scheduler: reload_from_db registered %d jobs", registered)
        except Exception:  # noqa: BLE001 - scheduler errors must not block startup
            logger.warning(
                "scheduler: reload_from_db failed at startup; continuing",
                exc_info=True,
            )
    # Read the LogSetting singleton and apply the configured level.
    # NOTE: level changes applied here take effect for this worker only.
    # Multi-worker deployments (Gunicorn / multi-uvicorn) require a full
    # restart to propagate the level change to all workers.
    try:
        from netmapper.database import SessionLocal as _SL

        with _SL() as _startup_db:
            _log_row = _startup_db.query(LogSetting).filter(LogSetting.id == 1).first()
            if _log_row:
                logging.getLogger().setLevel(_log_row.level)
                logger.info(
                    "LogSetting: applied level=%s retention_days=%d",
                    _log_row.level,
                    _log_row.retention_days,
                )
    except Exception:  # noqa: BLE001 - log setting errors must not block startup
        logger.warning("LogSetting: failed to read at startup", exc_info=True)

    # DHCP Kea refresh job (only when DHCP_KEA_URL is configured
    # AND the scheduler is enabled - mirrors the scan-schedule gating logic).
    if dhcp_kea.is_enabled() and scan_scheduler.is_enabled():
        try:
            _dhcp_interval = dhcp_kea.kea_refresh_interval()
            scan_scheduler._scheduler.add_job(
                _dhcp_refresh_job,
                trigger="interval",
                seconds=_dhcp_interval,
                id="dhcp_kea_refresh",
                replace_existing=True,
                max_instances=1,
                coalesce=True,
            )
            logger.info("dhcp_kea: refresh job registered every %ds", _dhcp_interval)
        except Exception:  # noqa: BLE001
            logger.warning("dhcp_kea: failed to register refresh job", exc_info=True)

    # Update-check job (daily; runs even when the scan scheduler is
    # disabled - it is intentionally separate from the scan scheduler gate).
    try:
        _update_check.schedule_update_check(scan_scheduler._scheduler)
    except Exception:  # noqa: BLE001
        logger.warning("update_check: failed to schedule job at startup", exc_info=True)

    # Daily audit-log retention prune (03:30 server-local time).
    # Runs regardless of NETMAPPER_SCHEDULER_ENABLED - the retention job
    # does NOT scan switches and must run even in evaluation mode.
    # 03:30 gives the anomaly scorer (02:30) a 60-minute head start before
    # pruning.
    try:
        scan_scheduler._scheduler.add_job(
            audit_retention.prune_audit_log,
            trigger="cron",
            hour=3,
            minute=30,
            id="audit_log_prune_daily",
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )
        logger.info("audit_retention: daily prune job registered (03:30 local time)")
    except Exception:  # noqa: BLE001
        logger.warning(
            "audit_retention: failed to register daily prune job at startup",
            exc_info=True,
        )

    # Daily tool_runs retention prune (03:30 server-local time). Enforces the
    # 14-day TTL + 50-per-user cap defined in tool_run_retention.py.
    try:
        scan_scheduler._scheduler.add_job(
            tool_run_retention.prune_tool_runs,
            trigger="cron",
            hour=3,
            minute=30,
            id="tool_runs_prune_daily",
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )
        logger.info("tool_run_retention: daily prune job registered (03:30 local time)")
    except Exception:  # noqa: BLE001
        logger.warning(
            "tool_run_retention: failed to register daily prune job at startup",
            exc_info=True,
        )

    # Daily statistical anomaly scoring (02:30 server-local time).
    # Gated by NETMAPPER_ANOMALY_SCORING_ENABLED (default true). Runs before
    # the audit prune (03:30) so the two heavy cron jobs do not overlap.
    if _anomaly_mod.scoring_enabled():

        def _anomaly_scoring_job() -> None:
            """APScheduler job: run statistical anomaly scoring and commit."""
            db_scoring = SessionLocal()
            try:
                summary = _anomaly_mod.run_anomaly_scoring(db_scoring)
                db_scoring.commit()
                logger.info(
                    "anomaly_scoring: daily run complete churn=%d ip_churn=%d "
                    "vlan=%d unknown=%d",
                    summary["churn"],
                    summary["ip_churn"],
                    summary["vlan"],
                    summary["unknown"],
                )
            except Exception:  # noqa: BLE001
                logger.warning("anomaly_scoring: daily job failed", exc_info=True)
                try:
                    db_scoring.rollback()
                except Exception:  # noqa: BLE001
                    pass
            finally:
                db_scoring.close()

        try:
            scan_scheduler._scheduler.add_job(
                _anomaly_scoring_job,
                trigger="cron",
                hour=2,
                minute=30,
                id="anomaly_scoring_daily",
                replace_existing=True,
                max_instances=1,
                coalesce=True,
            )
            logger.info("anomaly_scoring: daily job registered (02:30 local time)")
        except Exception:  # noqa: BLE001
            logger.warning(
                "anomaly_scoring: failed to register daily job at startup",
                exc_info=True,
            )

    # Alert rules with "minutes_offline" depend on time, not on a scan, so
    # this job checks them once a minute. It does not scan switches, so it
    # runs even when scheduled scans are off. Other rules run after each scan.
    try:
        scan_scheduler._scheduler.add_job(
            _alert_rules.offline_check_job,
            trigger="interval",
            seconds=_alert_rules.OFFLINE_CHECK_INTERVAL_SECONDS,
            id="alert_rules_offline_check",
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )
        logger.info(
            "alert_rules: offline check registered every %ds",
            _alert_rules.OFFLINE_CHECK_INTERVAL_SECONDS,
        )
    except Exception:  # noqa: BLE001
        logger.warning(
            "alert_rules: failed to register the offline check", exc_info=True
        )

    # Edition plugins register their own startup work and scheduler jobs.
    _extensions.run_startup(app, scan_scheduler._scheduler)

    # Daily telemetry ping (05:30 local time).
    # Gated by telemetry.is_enabled: the ``telemetry_enabled`` SystemSettings
    # key, then NETMAPPER_TELEMETRY_ENABLED env, then default true (opt-out).
    # NETMAPPER_SETTINGS_ENV_LOCK puts the env var first.
    # No clash with Core jobs: 02:30 anomaly, 03:30 audit/tool prune.
    def _telemetry_daily_ping_job() -> None:
        """APScheduler job: send anonymous telemetry ping if enabled."""
        db_tel = SessionLocal()
        try:
            sent = _telemetry_mod.send_telemetry_ping(db_tel)
            db_tel.commit()
            logger.info("telemetry: daily ping complete sent=%s", sent)
        except Exception:  # noqa: BLE001
            logger.warning("telemetry: daily ping job failed", exc_info=True)
            try:
                db_tel.rollback()
            except Exception:  # noqa: BLE001
                pass
        finally:
            db_tel.close()

    try:
        scan_scheduler._scheduler.add_job(
            _telemetry_daily_ping_job,
            trigger="cron",
            hour=5,
            minute=30,
            id="telemetry_daily_ping",
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )
        logger.info("telemetry: daily ping job registered (05:30 local time)")
    except Exception:  # noqa: BLE001
        logger.warning(
            "telemetry: failed to register daily ping job at startup", exc_info=True
        )

    # IEEE OUI database: fetched here rather than on import, so a host with no
    # route to standards-oui.ieee.org still starts at once. Vendor lookup
    # reports "Unknown" until the first fetch finishes. See
    # netmapper/oui_lookup.py.
    def _oui_refresh_job() -> None:
        """Download the IEEE OUI database when the cache is stale."""
        try:
            ok = ensure_oui_database()
            logger.info("oui: database refresh complete up_to_date=%s", ok)
        except Exception:  # noqa: BLE001
            logger.warning("oui: database refresh failed", exc_info=True)

    # A plain daemon thread, deliberately NOT an APScheduler job: the scan
    # scheduler only starts when NETMAPPER_SCHEDULER_ENABLED is true, so a
    # scheduler job would never run for anyone who turns scheduled scans off,
    # and vendor lookup would stay empty forever.
    def _oui_startup_thread() -> None:
        time.sleep(15)  # let the first requests through before a 6 MB download
        _oui_refresh_job()

    try:
        threading.Thread(
            target=_oui_startup_thread, name="oui-refresh", daemon=True
        ).start()
        logger.info("oui: first refresh starting in 15s on a background thread")
    except Exception:  # noqa: BLE001
        logger.warning("oui: could not start the refresh thread", exc_info=True)

    # Weekly top-up, best effort: it only fires when the scheduler is running.
    # The cache stays valid for CACHE_EXPIRY_DAYS, and the thread above
    # refreshes it on the next restart, so this is a convenience, not the
    # mechanism.
    try:
        scan_scheduler._scheduler.add_job(
            _oui_refresh_job,
            trigger="cron",
            day_of_week="sun",
            hour=4,
            minute=30,
            id="oui_refresh_weekly",
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )
        logger.info("oui: weekly refresh registered (Sunday 04:30 local time)")
    except Exception:  # noqa: BLE001
        logger.warning("oui: failed to register the weekly refresh", exc_info=True)

    logger.info("Application started successfully")


def _dhcp_refresh_job() -> None:
    """APScheduler job: fetch fresh DHCP leases from Kea and persist them.

    Opens its own DB session (mirrors the scan scheduler job pattern).
    """
    import asyncio as _asyncio  # noqa: PLC0415

    db = SessionLocal()
    try:
        loop = _asyncio.new_event_loop()
        try:
            loop.run_until_complete(dhcp_kea.refresh_leases_from_kea(db))
        finally:
            loop.close()
    except Exception:  # noqa: BLE001
        logger.warning("dhcp_kea: refresh job failed", exc_info=True)
        try:
            db.rollback()
        except Exception:  # noqa: BLE001
            pass
    finally:
        db.close()


@app.on_event("shutdown")
async def shutdown_event():
    """Clean shutdown for the background scheduler and advisory lock."""
    _extensions.run_shutdown(app)
    try:
        scan_scheduler.stop(wait=False, engine=engine)
    except Exception:  # noqa: BLE001 - shutdown is best-effort
        logger.debug("scheduler.stop failed during shutdown", exc_info=True)


# ============================================
# Auth + RBAC
# ============================================
#
# `auth_router` exposes POST /auth/login, POST /auth/login/json, GET /auth/me.
#
# Every mutating endpoint below now depends on `require_admin`
# (admin-only) or `get_current_user` (any authenticated user, used only by
# POST /alerts/{id}/acknowledge). Read-only GET endpoints are intentionally
# left public so the polling frontend and the unauthenticated read tests keep
# working. Enforced route -> role table:
#
#   POST   /switches                      -> admin
#   PUT    /switches/{switch_id}          -> admin
#   DELETE /switches/{switch_id}          -> admin
#   POST   /scan                          -> admin
#   DELETE /devices/{device_id}           -> admin
#   POST   /notification-channels         -> admin
#   PUT    /notification-channels/{id}    -> admin
#   DELETE /notification-channels/{id}    -> admin
#   POST   /alert-rules                   -> admin
#   PUT    /alert-rules/{rule_id}         -> admin
#   DELETE /alert-rules/{rule_id}         -> admin
#   DELETE /alerts/{alert_id}             -> admin
#   POST   /alerts/{alert_id}/acknowledge -> any authenticated user
#
# 401 = missing/invalid/expired token; 403 = valid token, insufficient role.
# Each protected mutation audit-logs the acting username (who-did-what); the
# auth router still logs login success/failure.
app.include_router(auth_router)
# SSH host keys: view, trust, forget and probe (ssh_host_keys_api.py).
app.include_router(_ssh_host_keys_api.router)
# IEEE vendor tables: upload, remove upload, refresh (oui_api.py).
app.include_router(_oui_api.router)
# "New since your last visit": POST /me/visit and /me/visit/mark-seen.
app.include_router(_last_visit.router)
# Global search for the command palette (search_api.py).
app.include_router(_search_api.router)
# Extensions: list, turn on and off, and the enabled ids (extension_admin.py).
app.include_router(_extension_admin.router)


# ============================================
# Pydantic Models (API Request/Response)
# ============================================


# Values of switches.ssh_profile (see netmapper/ssh_profiles.py).
SshProfileName = Literal["default", "strict", "compat", "legacy", "telnet"]


class SwitchCreate(BaseModel):
    """Request model for adding a switch.

    ``device_type`` is optional. When omitted (or set to ``null``), the
    backend will attempt SSH banner auto-detection via netmiko's SSHDetect
    and populate the field automatically. If auto-detection also fails the
    request is rejected with HTTP 400 and the list of supported types.

    SSH key auth (experimental):
    Set ``auth_method='ssh_key'`` and provide ``ssh_key_private`` (PEM string).
    ``password`` is then optional (used only when auth_method='password').

    SSH profile (``ssh_profile``): ``default`` (the default) follows the
    global setting ``ssh_profile_default`` (strict unless an admin changed
    it); ``strict`` removes CBC ciphers and the MD5/SHA1 MACs; ``compat``
    keeps paramiko's full default list for older switches; ``legacy`` uses
    asyncssh with SHA-1 key exchange, ssh-rsa (SHA-1) and DSA host keys
    allowed; ``telnet`` connects over Telnet (clear text, no host key
    check). ``legacy`` and ``telnet`` need a ``device_type`` that supports
    them (422 otherwise), and with ``telnet`` ``port`` defaults to 23 when
    omitted.
    """

    name: str
    ip_address: str
    username: str
    password: Optional[str] = None
    device_type: Optional[str] = None  # None -> auto-detect via SSHDetect
    port: int = 22
    # SSH key auth
    auth_method: str = "password"
    ssh_key_private: Optional[str] = None
    ssh_key_passphrase: Optional[str] = None
    ssh_profile: SshProfileName = "default"

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "name": "Core Switch",
                "ip_address": "192.168.1.1",
                "username": "admin",
                "password": "your_password",
                "device_type": "hp_comware",
                "port": 22,
            }
        }
    )


class SwitchUpdate(BaseModel):
    """Request model for editing a switch (PUT /switches/{id}).

    The API never returns stored secrets, so an edit form cannot echo them
    back. GET /switches returns ``username`` and ``port``, so a form can
    prefill those. Every field is optional and an omitted value keeps what
    is stored:

    * ``name``, ``ip_address``, ``username``, ``port``, ``auth_method``:
      omitted or null keeps the stored value.
    * ``password``, ``ssh_key_private``, ``ssh_key_passphrase``: omitted,
      null or an empty string keeps the stored secret.
    * ``device_type``: omitted or null keeps the stored value. An update
      never re-runs SSH auto-detection.
    * ``ssh_profile``: omitted or null keeps the stored value. A change to
      ``compat``, ``legacy`` or ``telnet`` writes a
      ``switch.ssh_profile_change`` audit row. ``legacy`` needs a device
      type the legacy adapter supports (422 otherwise). A change to or
      from ``telnet`` without a ``port`` moves a
      default port (22 to 23, or 23 to 22). A caller who is not an admin
      must send the password (or SSH key) again to switch to ``telnet``,
      because Telnet sends it in clear text.
    """

    name: Optional[str] = None
    ip_address: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    device_type: Optional[str] = None
    port: Optional[int] = None
    auth_method: Optional[str] = None
    ssh_key_private: Optional[str] = None
    ssh_key_passphrase: Optional[str] = None
    ssh_profile: Optional[SshProfileName] = None

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "name": "Core Switch",
                "ip_address": "192.168.1.1",
                "username": "admin",
                "device_type": "hp_comware",
                "port": 22,
            }
        }
    )


class SwitchResponse(BaseModel):
    """Response model for switch"""

    id: int
    name: str
    ip_address: str
    # Login name and port, so the edit form can show the stored values.
    # Every switches:read user sees the login name (accepted trade-off).
    # Secrets (password, SNMP community, SSH key, passphrase) are never
    # part of this model. For SNMP switches ``username`` is the SNMPv3 user
    # and ``port`` is the same stored column (SNMP polls 161 when it is 22).
    username: str
    # Nullable on legacy rows; the SSH scanner then uses its default.
    port: Optional[int] = None
    is_active: bool
    last_scan: Optional[datetime] = None
    # Device info read from the switch: SSH "show version" (or the vendor's
    # equivalent), or parsed from SNMP sysDescr on a best-effort basis.
    hostname: Optional[str] = None
    model: Optional[str] = None
    version: Optional[str] = None
    # Raw SNMP sysDescr the model / version were parsed from. NULL for SSH.
    sys_descr: Optional[str] = None
    # device_type is returned so the frontend can show "auto-detected as …"
    device_type: Optional[str] = None
    # Auth method + key presence indicator (never exposes the key)
    auth_method: str = "password"
    has_ssh_key: bool = False
    # SSH profile as stored: default, strict, compat, legacy or telnet
    # (netmapper/ssh_profiles.py).
    ssh_profile: str = "default"
    # The profile a scan uses now: "default" resolved to the global default
    # (a global legacy is compat for a vendor without legacy support).
    ssh_profile_effective: str = "strict"

    @field_validator("ssh_profile", mode="before")
    @classmethod
    def _ssh_profile_default(cls, value: Any) -> Any:
        # An ORM row built in memory (not flushed) has no column default yet.
        return value or "default"

    # Credential rotation tracking. NULL = never confirmed rotated.
    # Surfaced here so the frontend can compute "X days ago" / ">90 day" chip
    # without an extra round-trip.
    credentials_rotated_at: Optional[datetime] = None
    # Per-VLAN active-device counts for the topology heatmap.
    # Dict of vlan_id (string) -> count of active devices on this switch in
    # that VLAN. Empty dict when there are no active devices. Frontends that
    # do not consume this field continue to work (additive, backward-compatible).
    vlan_device_counts: Dict[str, int] = {}
    # Status columns (migration 0047). ``status`` is the
    # displayable state (may be upgraded to ``warning`` here at read time
    # even if the stored value is ``online``, when last_scan is stale).
    status: str = "unknown"
    last_scan_status: Optional[str] = None
    last_scan_error: Optional[str] = None
    # Machine-readable reason of the last failure, for example
    # "ssh_host_key_changed" (see ssh_host_keys.ERROR_CODES). NULL otherwise.
    last_scan_error_code: Optional[str] = None
    # SSH host key status of the switch's endpoint: none, trusted, changed,
    # unknown or not_applicable (SNMP and mock). Set by GET /switches only;
    # null in the other switch responses.
    ssh_host_key_status: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)

    @model_validator(mode="after")
    def _upgrade_stale_online_to_warning(self) -> "SwitchResponse":
        # Status derivation runs at response build time so
        # every endpoint that returns a Switch (list / detail / patch)
        # picks it up without a per-call helper.
        if self.status == "online" and self.last_scan is not None:
            last_scan = self.last_scan
            age = datetime.now(timezone.utc) - (
                last_scan
                if last_scan.tzinfo
                else last_scan.replace(tzinfo=timezone.utc)
            )
            if age.total_seconds() > _switch_stale_hours() * 3600:
                self.status = "warning"
        return self


# Response-layer status derivation.
#
# The scan handler stamps ``switch.status = "online"`` on success and
# ``"offline"`` on failure. Between scans, that stored value can drift
# from reality (e.g. the last scan succeeded but was 3 days ago, meaning
# the switch may or may not still be reachable). We upgrade ``online``
# to ``warning`` when the last successful scan is older than the stale
# threshold, so the SPA renders an amber chip.
#
# ``NETMAPPER_SWITCH_STALE_HOURS`` (default 24) controls the threshold.
# The TCP reachability probe (reachability_probe.py) also writes
# ``status`` between scans when it runs.


def _switch_stale_hours() -> int:
    return settings_registry.get_int("switch_stale_hours")


def _device_stale_hours() -> int:
    return settings_registry.get_int("device_stale_hours")


class DeviceResponse(BaseModel):
    """Response model for device"""

    id: int
    mac_address: str
    ip_address: Optional[str] = None

    # Device identification
    vendor: Optional[str] = None
    hostname: Optional[str] = None

    # Reserved for advanced detection
    device_type: Optional[str] = None
    os_type: Optional[str] = None
    os_version: Optional[str] = None
    model: Optional[str] = None

    # Classification fields
    os_family: Optional[str] = None
    os_label: Optional[str] = None
    vendor_label: Optional[str] = None
    classified_at: Optional[datetime] = None

    # Network information
    port: Optional[str] = None
    vlan: Optional[str] = None

    # Timestamps
    first_seen: datetime
    last_seen: datetime
    is_active: bool
    # Displayable status for the SPA chip.
    # Derived from ``is_active`` + age of ``last_seen`` at read time
    # (not persisted).
    status: str = "unknown"
    # Port details (hostname is declared above)
    switch_id: Optional[int] = None
    port_status: Optional[str] = None
    port_speed: Optional[str] = None
    port_duplex: Optional[str] = None
    interface_description: Optional[str] = None

    @model_validator(mode="after")
    def _derive_status(self) -> "DeviceResponse":
        # Response-layer derivation so every endpoint that
        # returns a Device picks it up automatically.
        if self.is_active is False:
            self.status = "offline"
            return self
        if self.last_seen is None:
            self.status = "unknown"
            return self
        age = datetime.now(timezone.utc) - (
            self.last_seen
            if self.last_seen.tzinfo
            else self.last_seen.replace(tzinfo=timezone.utc)
        )
        if age.total_seconds() > _device_stale_hours() * 3600:
            self.status = "warning"
        else:
            self.status = "online"
        return self

    # device_kind from the smart categorisation classifier.
    # One of: workstation, server, printer, mobile, iot, network-equipment,
    # or None when unclassified / classifier returned None.
    device_kind: Optional[str] = None
    device_kind_classified_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class NeighborResponse(BaseModel):
    """Response model for LLDP/CDP neighbor"""

    id: int
    switch_id: int
    local_port: str
    neighbor_device: Optional[str] = None
    neighbor_port: Optional[str] = None
    neighbor_platform: Optional[str] = None
    # Software version the neighbour advertises (LLDP-MED software revision,
    # else parsed from the LLDP system description). NULL when not seen.
    neighbor_software_version: Optional[str] = None
    neighbor_ip: Optional[str] = None
    neighbor_capabilities: Optional[str] = None
    discovered_at: datetime
    last_seen: datetime

    model_config = ConfigDict(from_attributes=True)


class PortEntryResponse(BaseModel):
    """Response model for a single switch port returned by GET /switches/{id}/ports.

    Mirrors SNMPScanner.PortEntry. Returned whether data comes from
    cached SwitchPort rows or from a fresh SNMP poll.
    """

    if_index: int
    name: str
    admin_status: str
    oper_status: str
    speed_mbps: Optional[int] = None
    duplex: Optional[str] = None
    mac: Optional[str] = None
    alias: Optional[str] = None
    in_octets: int = 0
    out_octets: int = 0
    in_errors: int = 0
    out_errors: int = 0
    scanned_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class ScanResult(BaseModel):
    """Response model for scan operation"""

    success: bool
    message: str
    devices_found: int
    devices: List[DeviceResponse] = []
    # Per-scan grouping key stamped on every DeviceObservation emitted
    # by this scan. Optional/Nullable so the "no switches configured" early
    # return doesn't have to invent one.
    scan_id: Optional[int] = None


# At most this many switch ids in one POST /scan request.
_SCAN_SWITCH_IDS_MAX = 1000


class ScanRequest(BaseModel):
    """Optional body of POST /scan.

    ``switch_ids`` limits the scan to these switches. Missing, null or an
    empty list means all active switches (the behaviour without a body).
    Duplicate ids are removed. Every id must name an existing, active
    switch, or the request fails before a scan starts.
    """

    switch_ids: Optional[List[Annotated[int, Field(ge=1)]]] = Field(
        default=None,
        max_length=_SCAN_SWITCH_IDS_MAX,
        description=(
            "Switch ids to scan. Missing or empty = all active switches. "
            "Duplicates are removed."
        ),
    )


class ScanQueued(BaseModel):
    """Response model for the async POST /scan.

    The endpoint returns HTTP 202 immediately and hands the actual scan
    work to a FastAPI BackgroundTask.  Clients poll ``GET /scans/{scan_id}``
    for progress.
    """

    scan_id: int
    status: str  # always "queued" at 202 time


class ScanProgressResponse(BaseModel):
    """Response model for GET /scans/{scan_id}.

    ``switches_total`` is populated once the background task has fetched the
    switch list; it is 0 while status is still 'pending' / 'queued'.

    ``percent`` is a convenience field computed server-side:
        min(100, switches_done * 100 // max(switches_total, 1))
    It returns 0 when the total is unknown (pending state).
    """

    scan_id: int
    status: str
    trigger: str
    started_at: datetime
    completed_at: Optional[datetime] = None
    switches_total: int
    switches_done: int
    device_count: Optional[int] = None
    error_message: Optional[str] = None
    percent: int
    # The switches in scope (sorted ids), or None for all active switches.
    switch_ids: Optional[List[int]] = None


class DeviceObservationResponse(BaseModel):
    """Response model for a single device change-event row.

    Mirrors the ``DeviceObservation`` model verbatim - all snapshot columns
    are surfaced so history consumers can reconstruct where/what without
    re-joining the (mutable) Device row.
    """

    id: int
    # Null once the device row is deleted (FK is ON DELETE SET NULL).
    device_id: Optional[int] = None
    mac_address: str
    switch_id: Optional[int] = None
    port: Optional[str] = None
    vlan: Optional[str] = None
    ip_address: Optional[str] = None
    event_type: str
    observed_at: datetime
    scan_id: Optional[int] = None

    model_config = ConfigDict(from_attributes=True)


class DeviceBulkAction(BaseModel):
    """Request body for POST /devices/bulk-action.

    ``action`` is one of ``delete`` or ``rescan``.
    ``device_ids`` must contain 1 to 1000 IDs (DoS guard on the upper end).
    """

    action: Literal["delete", "rescan"]
    device_ids: List[int] = Field(..., min_length=1, max_length=1000)


class DeviceBulkActionResponse(BaseModel):
    """Response body for POST /devices/bulk-action."""

    action: str
    requested: int
    affected: int
    not_found: List[int]


# ============================================
# API Endpoints
# ============================================


@app.get("/", response_class=HTMLResponse)
async def root():
    """
    Root endpoint - Simple HTML page to view devices
    """
    html_content = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>NETMapper</title>
        <style>
            body {
                font-family: "Source Sans 3", system-ui, -apple-system,
                    "Segoe UI", Roboto, Arial, sans-serif;
                max-width: 1200px;
                margin: 50px auto;
                padding: 20px;
                background-color: #f5f5f5;
            }
            h1 {
                color: #333;
                text-align: center;
            }
            .container {
                background-color: white;
                padding: 30px;
                border-radius: 10px;
                box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            }
            .buttons {
                text-align: center;
                margin: 20px 0;
            }
            button {
                background-color: #4CAF50;
                color: white;
                padding: 15px 30px;
                margin: 0 10px;
                border: none;
                border-radius: 5px;
                cursor: pointer;
                font-size: 16px;
            }
            button:hover {
                background-color: #45a049;
            }
            .refresh-btn {
                background-color: #2196F3;
            }
            .refresh-btn:hover {
                background-color: #0b7dda;
            }
            table {
                width: 100%;
                border-collapse: collapse;
                margin-top: 20px;
            }
            th, td {
                padding: 12px;
                text-align: left;
                border-bottom: 1px solid #ddd;
            }
            th {
                background-color: #4CAF50;
                color: white;
            }
            tr:hover {
                background-color: #f5f5f5;
            }
            .status {
                padding: 5px 10px;
                border-radius: 3px;
                font-size: 12px;
            }
            .active {
                background-color: #4CAF50;
                color: white;
            }
            .inactive {
                background-color: #f44336;
                color: white;
            }
            #status {
                text-align: center;
                margin: 20px 0;
                font-size: 18px;
                color: #666;
            }
            .loading {
                color: #2196F3;
            }
            .success {
                color: #4CAF50;
            }
            .error {
                color: #f44336;
            }
        </style>
    </head>
    <body>
        <div class="container">
            <h1>🌐 NETMapper</h1>
            <div class="buttons">
                <button onclick="scanNetwork()">🔍 Scan Network</button>
                <button class="refresh-btn" onclick="loadDevices()">🔄 Refresh Devices</button>
            </div>
            <div id="status"></div>
            <div id="devices"></div>
        </div>

        <script>
            // Load devices on page load
            window.onload = function() {
                loadDevices();
            };

            // Trigger network scan
            async function scanNetwork() {
                const status = document.getElementById('status');
                status.innerHTML = '<span class="loading">⏳ Scanning network... This may take 30-60 seconds.</span>';

                try {
                    const response = await fetch('/scan', { method: 'POST' });
                    const data = await response.json();

                    if (data.success) {
                        status.innerHTML = `<span class="success">✅ ${data.message} - Found ${data.devices_found} devices</span>`;
                        loadDevices();
                    } else {
                        status.innerHTML = `<span class="error">❌ ${data.message}</span>`;
                    }
                } catch (error) {
                    status.innerHTML = `<span class="error">❌ Error: ${error.message}</span>`;
                }
            }

            // Load and display devices
            async function loadDevices() {
                const devicesDiv = document.getElementById('devices');
                const status = document.getElementById('status');

                try {
                    const response = await fetch('/devices');
                    const devices = await response.json();

                    if (devices.length === 0) {
                        devicesDiv.innerHTML = '<p style="text-align:center; color:#999;">No devices found. Click "Scan Network" to discover devices.</p>';
                        return;
                    }

                    let html = `
                        <h2>📋 Discovered Devices (${devices.length})</h2>
                        <table>
                            <thead>
                                <tr>
                                    <th>MAC Address</th>
                                    <th>IP Address</th>
                                    <th>Vendor</th>
                                    <th>Port</th>
                                    <th>Status</th>
                                    <th>Speed</th>
                                    <th>VLAN</th>
                                    <th>Description</th>
                                    <th>Last Seen</th>
                                </tr>
                            </thead>
                            <tbody>
                    `;

                    devices.forEach(device => {
                        const lastSeen = new Date(device.last_seen).toLocaleString();
                        const portStatus = device.port_status || 'N/A';
                        const portSpeed = device.port_speed ? `${device.port_speed} Mbps` : 'N/A';
                        const description = device.interface_description || 'N/A';

                        // Color code port status
                        let statusColor = '#999';
                        if (portStatus === 'up') statusColor = '#4CAF50';
                        else if (portStatus === 'down') statusColor = '#f44336';

                        html += `
                            <tr>
                                <td><strong>${device.mac_address}</strong></td>
                                <td>${device.ip_address || 'N/A'}</td>
                                <td>${device.vendor || 'Unknown'}</td>
                                <td>${device.port || 'N/A'}</td>
                                <td style="color: ${statusColor}"><strong>${portStatus}</strong></td>
                                <td>${portSpeed}</td>
                                <td>${device.vlan || 'N/A'}</td>
                                <td style="max-width: 200px; overflow: hidden; text-overflow: ellipsis;">${description}</td>
                                <td>${lastSeen}</td>
                            </tr>
                        `;
                    });

                    html += '</tbody></table>';
                    devicesDiv.innerHTML = html;

                } catch (error) {
                    devicesDiv.innerHTML = `<p class="error">Error loading devices: ${error.message}</p>`;
                }
            }
        </script>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)


@app.get("/health")
async def health_check() -> Dict[str, Any]:
    """Liveness probe.

    Returns 200 as long as the process is running. Does NOT touch the
    database - a backend that has lost its DB is still "alive" from the
    orchestrator's perspective (it should be restarted only if the process
    itself is wedged). Use ``/ready`` for the DB-touching readiness probe
    that the Compose healthcheck should target.

    Includes the ``scheduler_leader`` field:
    - ``true``  - this instance holds the Postgres advisory lock and runs
      the APScheduler.
    - ``false`` - active-active is enabled but another instance is the leader.
    - ``null``  - ``NETMAPPER_ACTIVE_ACTIVE_ENABLED`` is false (single-host
      mode); leadership concept does not apply.
    """
    # Leader election is provided by an edition plugin; Core is single-node.
    coordinator = _extensions.scheduler_coordinator()
    scheduler_leader: bool | None = (
        coordinator.is_leader(engine) if coordinator is not None else None
    )
    return {"status": "ok", "scheduler_leader": scheduler_leader}


@app.get(
    "/capabilities",
    tags=["health"],
    summary="Edition and feature flags of this deployment",
)
def capabilities():
    """Public and unauthenticated: the login page needs it, and it reveals
    nothing beyond the edition name, release versions and coarse feature
    flags.

    ``version`` is Core's version. ``api_version`` is the integer version of
    the HTTP API contract (``API_VERSION``); it goes up only on a breaking
    API change. ``plugin_versions`` maps each loaded plugin's name to its own
    release version (empty without plugins). The plugin API version is not
    reported: it helps no user."""
    return {
        "edition": _extensions.edition(),
        "version": app.version,
        "api_version": API_VERSION,
        "plugin_versions": _extensions.plugin_versions(),
        "features": _extensions.features(),
    }


@app.get("/ready")
async def readiness_check():
    """Readiness probe.

    Executes ``SELECT 1`` against the configured engine to confirm the
    process can actually serve traffic (DB reachable, pool not exhausted).
    Returns 200 on success, 503 on failure. This is the endpoint that the
    Compose healthcheck must hit so the orchestrator only routes
    traffic to a backend whose DB connection is up.
    """
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except (SQLAlchemyError, OSError) as exc:
        # Exercised in tests/test_health.py via a monkeypatched engine.connect
        # that raises OperationalError; in prod this fires when the DB has
        # genuinely gone away (Postgres down, network partition, pool drained).
        logger.warning("Readiness check failed: %s", exc)
        return JSONResponse(
            status_code=503,
            content={"status": "unavailable", "database": "unreachable"},
        )
    return {"status": "ok", "database": "ok"}


def _effective_ssh_profile(
    switch: "Switch", ssh_profile_default: Optional[str] = None
) -> str:
    """The SSH profile a scan of ``switch`` uses now (see
    ``ssh_profiles.effective_profile``). ``ssh_profile_default`` is the
    global default when the caller already read it; otherwise it is read
    through the switch's own session. An unknown stored value reads as
    strict, the profile the scan would fail closed to."""
    if ssh_profile_default is None:
        from sqlalchemy.orm import object_session  # noqa: PLC0415

        ssh_profile_default = _ssh_profiles.global_default_profile(
            object_session(switch)
        )
    try:
        return _ssh_profiles.effective_profile(
            getattr(switch, "ssh_profile", None),
            switch.device_type,
            ssh_profile_default,
        )
    except ValueError:
        return _ssh_profiles.PROFILE_STRICT


def _switch_response(
    switch: "Switch",
    vlan_device_counts: Optional[Dict[str, int]] = None,
    ssh_host_key_status: Optional[str] = None,
    ssh_profile_default: Optional[str] = None,
) -> "SwitchResponse":
    """Build a SwitchResponse with has_ssh_key computed from the ORM row.

    Never expose ssh_key_private or ssh_key_passphrase;
    surface has_ssh_key: bool instead so the frontend can show a key-set
    indicator without accessing the credential.

    credentials_rotated_at is surfaced so the frontend can
    render "X days ago" / "> 90 days" chip without an extra round-trip.

    vlan_device_counts is a dict of vlan_id -> active device
    count for the topology VLAN heatmap. Callers that don't compute it
    may pass None (defaults to empty dict).

    status, last_scan_status and last_scan_error must be
    copied from the row. SwitchResponse defaults status to "unknown", so
    leaving them out made every switch show "Unknown" in the SPA.
    """
    return SwitchResponse(
        id=switch.id,
        name=switch.name,
        ip_address=switch.ip_address,
        username=switch.username,
        port=switch.port,
        # Column is nullable on legacy rows; treat NULL as inactive.
        is_active=bool(switch.is_active),
        last_scan=switch.last_scan,
        hostname=switch.hostname,
        model=switch.model,
        version=switch.version,
        sys_descr=getattr(switch, "sys_descr", None),
        device_type=switch.device_type,
        auth_method=getattr(switch, "auth_method", "password"),
        has_ssh_key=bool(getattr(switch, "ssh_key_private", None)),
        ssh_profile=getattr(switch, "ssh_profile", None) or "default",
        ssh_profile_effective=_effective_ssh_profile(switch, ssh_profile_default),
        credentials_rotated_at=getattr(switch, "credentials_rotated_at", None),
        vlan_device_counts=vlan_device_counts or {},
        # Status columns. The scan loop (_run_scan_inner) and
        # the reachability probe write these on the ORM row; without them
        # here every switch read back as the schema default "unknown".
        # NULL on legacy rows falls back to "unknown".
        status=getattr(switch, "status", None) or "unknown",
        last_scan_status=getattr(switch, "last_scan_status", None),
        last_scan_error=getattr(switch, "last_scan_error", None),
        last_scan_error_code=getattr(switch, "last_scan_error_code", None),
        ssh_host_key_status=ssh_host_key_status,
    )


def _parse_dt_param(value: Optional[str]) -> Optional[datetime]:
    """Parse a datetime query-string token into a naive UTC datetime.

    Naive parity with DB column.
    TestClient (httpx) passes ISO 8601 strings such as
    ``2026-06-18T10:00:00+00:00`` verbatim in the URL; the ``+`` is decoded
    as a space by RFC-3986 form-encoding rules, so FastAPI receives
    ``"2026-06-18T10:00:00 00:00"``.  We re-canonicalise to ``+`` before
    parsing, then strip tzinfo so the resulting naive datetime is safe to
    compare against the naive DateTime() columns used throughout the ORM.

    Returns None when *value* is None or unparseable (callers skip filters).
    """
    if value is None:
        return None
    # Re-map space back to + (URL query string: + means space)
    normalised = value.replace(" ", "+")
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
    ):
        try:
            dt = datetime.strptime(normalised, fmt)
            return dt.replace(tzinfo=None)  # naive parity with DB column
        except ValueError:
            continue
    return None


def _validate_switch_target(ip_address: Optional[str], port: Optional[int]) -> None:
    """Validate a switch host and SSH port on create and update (422 on error).

    Same shape check as the bulk import (``switch_import._hostlike``), plus
    the shared outbound policy without DNS: no loopback, link-local or
    metadata addresses and no compose service names, so stored credentials
    cannot be pointed at the backend's own network.
    """
    from netmapper.switch_import import _hostlike

    if ip_address is not None:
        host = ip_address.strip()
        if not _hostlike(host) or len(host) > 253:
            raise HTTPException(
                status_code=422, detail=f"Invalid ip_address: {ip_address!r}"
            )
        try:
            _outbound.check_host(host, allow_private=True, allow_loopback=False)
        except _outbound.OutboundBlockedError as exc:
            raise HTTPException(
                status_code=422, detail=f"ip_address rejected: {exc}"
            ) from exc
    if port is not None and not 1 <= int(port) <= 65535:
        raise HTTPException(
            status_code=422, detail=f"Port out of range (1-65535): {port}"
        )


def _ssh_profile_problem(profile: str, device_type: Optional[str]) -> Optional[str]:
    """Why ``profile`` cannot be used with ``device_type``, or None.

    ``telnet`` needs a device type with a netmiko Telnet driver and
    ``legacy`` one the asyncssh adapter supports. Neither works without a
    device type, because auto-detect needs netmiko over SSH.
    """
    if profile == _ssh_profiles.PROFILE_LEGACY:
        if not device_type:
            return (
                "ssh_profile 'legacy' needs a device_type (auto-detect does not "
                "work with the legacy profile)."
            )
        if not _ssh_profiles.supports_legacy(device_type):
            supported = sorted(_ssh_profiles.LEGACY_DEVICE_TYPES)
            return (
                f"ssh_profile 'legacy' is not available for device type "
                f"{device_type!r}. Legacy works with: {', '.join(supported)}."
            )
    return None


def _validate_ssh_profile(profile: str, device_type: Optional[str]) -> None:
    """422 when ``telnet`` is chosen for a device type without a Telnet
    driver, or ``legacy`` for one the legacy adapter does not support (or
    either with no device type, since auto-detect needs netmiko SSH)."""
    problem = _ssh_profile_problem(profile, device_type)
    if problem:
        raise HTTPException(status_code=422, detail=problem)
    if profile != _ssh_profiles.PROFILE_TELNET:
        return
    if not device_type:
        raise HTTPException(
            status_code=422,
            detail="ssh_profile 'telnet' needs a device_type (auto-detect uses SSH).",
        )
    if not _ssh_profiles.supports_telnet(device_type):
        supported = sorted(_ssh_profiles.TELNET_DEVICE_TYPES)
        raise HTTPException(
            status_code=422,
            detail=(
                f"ssh_profile 'telnet' is not available for device type "
                f"{device_type!r}. Telnet works with: {', '.join(supported)}."
            ),
        )


def _audit_ssh_profile_change(
    db: Session,
    request: Request,
    actor: User,
    switch: "Switch",
    old: Optional[str],
    new: str,
) -> None:
    """Audit row for a switch whose SSH profile becomes less strict.

    Written only for ``compat``, ``legacy`` and ``telnet``, in the caller's
    transaction (the caller commits). ``old`` is None on create.
    ``default`` writes no row here: the global setting has its own audit
    row when an admin makes it less strict.
    """
    if (
        new in (_ssh_profiles.PROFILE_STRICT, _ssh_profiles.PROFILE_DEFAULT)
        or old == new
    ):
        return
    write_audit(
        db,
        actor=actor,
        action="switch.ssh_profile_change",
        target_type="switch",
        target_id=switch.id,
        context={
            "name": switch.name,
            "ip_address": switch.ip_address,
            "old_ssh_profile": old,
            "new_ssh_profile": new,
        },
        request_ip=_request_ip(request),
    )


@app.post("/switches", response_model=SwitchResponse)
async def add_switch(
    switch: SwitchCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("switches:write")),
    _csrf: None = Depends(require_csrf),
):
    """
    Add a new switch to monitor

    This endpoint allows you to register a switch for scanning.
    Switch credentials are encrypted at rest (see crypto.py).
    Requires switches:write permission.
    """
    logger.info(
        f"➕ user={current_user.username!r} adding switch: "
        f"{log_safe(switch.name)} ({log_safe(switch.ip_address)})"
    )
    ssh_profile = switch.ssh_profile
    # Telnet listens on 23; an omitted port follows the profile.
    port = switch.port
    if (
        ssh_profile == _ssh_profiles.PROFILE_TELNET
        and "port" not in switch.model_fields_set
    ):
        port = _ssh_profiles.TELNET_PORT
    _validate_switch_target(switch.ip_address, port)
    _validate_ssh_profile(ssh_profile, switch.device_type)

    # Check if switch already exists
    existing = db.query(Switch).filter(Switch.ip_address == switch.ip_address).first()
    if existing:
        raise HTTPException(
            status_code=400, detail="Switch with this IP already exists"
        )

    # Validate auth_method consistency.
    _VALID_AUTH_METHODS = {"password", "ssh_key"}
    if switch.auth_method not in _VALID_AUTH_METHODS:
        raise HTTPException(
            status_code=422,
            detail=f"auth_method must be one of {sorted(_VALID_AUTH_METHODS)}",
        )
    if switch.auth_method == "ssh_key" and not switch.ssh_key_private:
        raise HTTPException(
            status_code=422,
            detail="auth_method='ssh_key' requires ssh_key_private",
        )
    if switch.auth_method == "password" and not switch.password:
        raise HTTPException(
            status_code=422,
            detail="auth_method='password' requires password",
        )

    # Auto-detect device_type when the caller did not supply one.
    resolved_device_type = switch.device_type
    if resolved_device_type is None:
        logger.info(
            f"device_type not supplied for {log_safe(switch.ip_address)}; "
            "attempting SSH auto-detect"
        )
        # Blocking SSH probe: run it off the event loop.
        try:
            resolved_device_type = await asyncio.to_thread(
                ScannerFactory.auto_detect_device_type,
                host=switch.ip_address,
                username=switch.username,
                password=switch.password or "",
                port=port,
                # Omitted means "default": the detect resolves the global
                # default itself (a global legacy detects with compat).
                **(
                    {"ssh_profile": ssh_profile}
                    if ssh_profile != _ssh_profiles.PROFILE_DEFAULT
                    else {}
                ),
            )
        except HostKeyError as exc:
            # The host key check refused the device before login. 409 with
            # the code and fingerprints so the UI can offer to trust it.
            raise HTTPException(status_code=409, detail=exc.as_detail()) from exc
        if resolved_device_type is None:
            supported = sorted(ScannerFactory.get_supported_types())
            raise HTTPException(
                status_code=400,
                detail={
                    "message": (
                        "Could not auto-detect device_type; please supply one manually."
                    ),
                    "supported_types": supported,
                },
            )
        logger.info(
            f"Auto-detected device_type={resolved_device_type!r} "
            f"for {log_safe(switch.ip_address)}"
        )

    # Create new switch
    db_switch = Switch(
        name=switch.name,
        ip_address=switch.ip_address,
        username=switch.username,
        password=switch.password or "",
        device_type=resolved_device_type,
        port=port,
        auth_method=switch.auth_method,
        ssh_key_private=switch.ssh_key_private,
        ssh_key_passphrase=switch.ssh_key_passphrase,
        ssh_profile=ssh_profile,
    )

    db.add(db_switch)
    # Flush so we have an id for the audit row; both rows commit together
    # so the audit is bound to the action.
    db.flush()
    # Persistent audit trail. Context names the switch but NEVER the
    # password - write_audit redacts password-shaped keys, but we don't
    # send them in the first place.
    write_audit(
        db,
        actor=current_user,
        action="switch.create",
        target_type="switch",
        target_id=db_switch.id,
        context={
            "name": db_switch.name,
            "ip_address": db_switch.ip_address,
            "device_type": db_switch.device_type,
            "ssh_profile": db_switch.ssh_profile,
        },
        request_ip=_request_ip(request),
    )
    # A new switch that starts on compat or telnet gets its own row too.
    _audit_ssh_profile_change(
        db, request, current_user, db_switch, None, db_switch.ssh_profile
    )
    db.commit()
    db.refresh(db_switch)
    _cache_mod.invalidate_all()  # bust list caches after mutation

    logger.info(f"✅ Switch added: {db_switch.name}")
    return _switch_response(db_switch)


@app.post("/switches/import")
async def import_switches(
    request: Request,
    _csrf: None = Depends(require_csrf),
    mode: str = Query(
        "dry_run",
        description="dry_run (default; validates but does not commit) or commit",
    ),
    on_conflict: str = Query(
        "error",
        description="Behavior when ip_address already exists: skip / update / error",
    ),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("switches:write")),
):
    """Batch credential import for switches.

    Accepts CSV / JSON / YAML body. Each row is validated INDEPENDENTLY
    so one bad row does not abort the rest of the batch. The response
    body returns a per-row outcome plus aggregate counts so the SPA can
    render a dry-run preview before committing.

    Content-Type routing:
        text/csv                -> CSV with required header row
                                   name,ip_address,username,password,device_type[,port]
        application/json        -> JSON array of objects with the same fields
        application/yaml,
        application/x-yaml,
        text/yaml               -> YAML list of mappings (same fields)

    Query parameters:
        mode=dry_run            -> validate + DB lookup, ROLL BACK before
                                   return. Default. No state change. No
                                   AuditLog row.
        mode=commit             -> validate + DB lookup, COMMIT changes.
                                   Writes one ``switches.import`` AuditLog
                                   row with the totals (added / updated /
                                   skipped / failed / on_conflict /
                                   content_type).

        on_conflict=skip        -> existing ip_address rows left alone.
        on_conflict=update      -> existing ip_address rows updated in place.
        on_conflict=error       -> existing ip_address rows count as failed.
                                   Default - prevents accidental overwrites.

    Returns:
        200 with {mode, on_conflict, summary, rows}. Credentials are
        NEVER echoed back in the response - the row entries only show
        name / ip_address / device_type / port / action / error.

        400 on parse failure or invalid mode / on_conflict values.

    Requires switches:write permission.
    """
    content_type_header = request.headers.get("content-type", "")
    # Strip charset/etc. parameters off the media type.
    content_type = content_type_header.split(";", 1)[0].strip().lower()

    if mode not in VALID_MODES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid mode {mode!r}; expected one of {sorted(VALID_MODES)}",
        )
    if on_conflict not in VALID_CONFLICT_MODES:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Invalid on_conflict {on_conflict!r}; expected one of "
                f"{sorted(VALID_CONFLICT_MODES)}"
            ),
        )

    parser = IMPORT_PARSERS.get(content_type)
    if parser is None:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Unsupported content-type {content_type!r}. Supported: "
                f"{sorted(IMPORT_PARSERS.keys())}"
            ),
        )

    body = await request.body()
    try:
        text_body = body.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="Body must be UTF-8 encoded")

    try:
        raw_rows = parser(text_body)
    except Exception as e:  # noqa: BLE001 - any parser error -> 400 with message
        raise HTTPException(
            status_code=400,
            detail=f"Failed to parse {content_type}: {e}",
        )

    if not isinstance(raw_rows, list):
        raise HTTPException(
            status_code=400,
            detail="Parsed payload must be a list of switch objects",
        )

    dry_run = mode == "dry_run"
    summary = apply_import(db, raw_rows, on_conflict=on_conflict, dry_run=dry_run)

    # Audit log: only on commit, and only the totals (per-row detail is
    # in the response body the operator already sees).
    if not dry_run:
        write_audit(
            db,
            actor=current_user,
            action="switches.import",
            target_type="switch",
            context={
                "total": summary.total,
                "added": summary.added,
                "updated": summary.updated,
                "skipped": summary.skipped,
                "failed": summary.failed,
                "on_conflict": on_conflict,
                "content_type": content_type,
            },
            request_ip=_request_ip(request),
        )
        db.commit()

    logger.info(
        "📦 user=%r switches.import mode=%s on_conflict=%s "
        "total=%d added=%d updated=%d skipped=%d failed=%d",
        current_user.username,
        log_safe(mode),
        log_safe(on_conflict),
        summary.total,
        summary.added,
        summary.updated,
        summary.skipped,
        summary.failed,
    )

    return {
        "mode": mode,
        "on_conflict": on_conflict,
        "summary": {
            "total": summary.total,
            "added": summary.added,
            "updated": summary.updated,
            "skipped": summary.skipped,
            "failed": summary.failed,
        },
        "rows": [
            {
                "line_no": r.line_no,
                "name": r.name,
                "ip_address": r.ip_address,
                "device_type": r.device_type,
                "port": r.port,
                "action": r.action.value,
                "error": r.error,
                "error_code": r.error_code,
            }
            for r in summary.rows
        ],
    }


@app.get("/switches/import/template.csv")
async def import_switches_template():
    """Download a CSV template for the batch-import endpoint.

    Public (no auth) so operators can grab the template before they have
    a token. Contents are static and contain ``REPLACE_ME`` placeholders
    instead of real credentials.
    """
    return Response(
        content=IMPORT_TEMPLATE_CSV,
        media_type="text/csv",
        headers={
            "Content-Disposition": (
                "attachment; filename=netmapper-switches-template.csv"
            ),
        },
    )


@app.get("/switches", response_model=List[SwitchResponse])
async def list_switches(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("switches:read")),
):
    """
    List all registered switches. Requires switches:read permission.

    Each response includes ``vlan_device_counts`` - a dict of
    vlan_id (string) -> count of active devices on that switch in that VLAN.
    Computed in a single query across all switches and attached per switch.
    """
    switches = db.query(Switch).all()

    # Build per-switch VLAN device count map.
    # One pass over active devices to build {switch_id: {vlan: count}}.
    _vlan_counts: Dict[int, Dict[str, int]] = {}
    active_devices = (
        db.query(Device.switch_id, Device.vlan)
        .filter(Device.is_active.is_(True))
        .filter(Device.switch_id.isnot(None))
        .filter(Device.vlan.isnot(None))
        .all()
    )
    for row_switch_id, row_vlan in active_devices:
        # The query filters NULL switch_id out; this guard tells the type
        # checker so (SQLAlchemy 2.1 types the column as Optional[int]).
        if row_switch_id is None:
            continue
        bucket = _vlan_counts.setdefault(row_switch_id, {})
        bucket[str(row_vlan)] = bucket.get(str(row_vlan), 0) + 1

    # Host key status of every switch from one query (no query per switch).
    _key_status = _ssh_host_keys_api.statuses_for_switches(db, switches)
    # Global default SSH profile, read once through this session.
    _ssh_default = _ssh_profiles.global_default_profile(db)

    return [
        _switch_response(
            s,
            vlan_device_counts=_vlan_counts.get(s.id, {}),
            ssh_host_key_status=_key_status.get(s.id),
            ssh_profile_default=_ssh_default,
        )
        for s in switches
    ]


@app.delete("/switches/{switch_id}")
async def delete_switch(
    switch_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("switches:write")),
    _csrf: None = Depends(require_csrf),
):
    """
    Delete a switch from the database. Requires switches:write permission.
    """
    switch = db.query(Switch).filter(Switch.id == switch_id).first()

    if not switch:
        raise HTTPException(status_code=404, detail="Switch not found")

    # Snapshot the descriptive fields before delete; we need them in the
    # AuditLog row and ``switch`` is about to become unusable.
    deleted_name = switch.name
    deleted_ip = switch.ip_address

    db.delete(switch)
    write_audit(
        db,
        actor=current_user,
        action="switch.delete",
        target_type="switch",
        target_id=switch_id,
        context={"name": deleted_name, "ip_address": deleted_ip},
        request_ip=_request_ip(request),
    )
    db.commit()
    _cache_mod.invalidate_all()  # bust list caches after mutation

    logger.info(
        f"🗑️ user={current_user.username!r} deleted switch: "
        f"{deleted_name} ({deleted_ip})"
    )
    return {"message": "Switch deleted successfully"}


@app.put("/switches/{switch_id}")
async def update_switch(
    switch_id: int,
    switch_update: SwitchUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("switches:write")),
    _csrf: None = Depends(require_csrf),
):
    """
    Update an existing switch. Requires switches:write permission.

    Omitted fields keep their stored values (see ``SwitchUpdate``). A blank
    password or SSH key keeps the stored secret, so an edit form does not
    have to re-enter credentials the API never returns.

    Exception: when ``ip_address``, ``port`` or ``username`` changes, a
    caller who is not an admin must send the password (or the SSH key, for
    key auth) again. Otherwise an operator could send the stored credentials
    to a host of their choice.
    """
    switch = db.query(Switch).filter(Switch.id == switch_id).first()

    if not switch:
        raise HTTPException(status_code=404, detail="Switch not found")

    _validate_switch_target(switch_update.ip_address, switch_update.port)

    # SSH profile: supplied value, else the stored one.
    old_profile = switch.ssh_profile or _ssh_profiles.DEFAULT_SSH_PROFILE
    new_profile = switch_update.ssh_profile or old_profile
    effective_device_type = (
        switch_update.device_type
        if switch_update.device_type is not None
        else switch.device_type
    )
    _validate_ssh_profile(new_profile, effective_device_type)
    to_telnet = (
        new_profile == _ssh_profiles.PROFILE_TELNET
        and old_profile != _ssh_profiles.PROFILE_TELNET
    )
    from_telnet = (
        old_profile == _ssh_profiles.PROFILE_TELNET
        and new_profile != _ssh_profiles.PROFILE_TELNET
    )
    # An omitted port follows a change to or from Telnet when it is still
    # the other protocol's default.
    auto_port: Optional[int] = None
    if switch_update.port is None:
        if to_telnet and switch.port in (None, _ssh_profiles.SSH_PORT):
            auto_port = _ssh_profiles.TELNET_PORT
        elif from_telnet and switch.port == _ssh_profiles.TELNET_PORT:
            auto_port = _ssh_profiles.SSH_PORT

    # Same duplicate-IP rule as create. Keeping the switch's own IP is fine.
    if (
        switch_update.ip_address is not None
        and switch_update.ip_address != switch.ip_address
    ):
        clash = (
            db.query(Switch)
            .filter(
                Switch.ip_address == switch_update.ip_address,
                Switch.id != switch.id,
            )
            .first()
        )
        if clash:
            raise HTTPException(
                status_code=400, detail="Switch with this IP already exists"
            )

    # Effective values: what was supplied, else what is stored. Blank
    # secrets mean "keep the stored secret".
    new_password = switch_update.password or None
    new_key = switch_update.ssh_key_private or None
    new_passphrase = switch_update.ssh_key_passphrase or None
    effective_auth = (
        switch_update.auth_method
        if switch_update.auth_method is not None
        else (switch.auth_method or "password")
    )
    effective_password = new_password or switch.password
    effective_key = new_key or switch.ssh_key_private

    # Validate auth_method consistency on update.
    _VALID_AUTH_METHODS = {"password", "ssh_key"}
    if effective_auth not in _VALID_AUTH_METHODS:
        raise HTTPException(
            status_code=422,
            detail=f"auth_method must be one of {sorted(_VALID_AUTH_METHODS)}",
        )
    if effective_auth == "ssh_key" and not effective_key:
        raise HTTPException(
            status_code=422,
            detail="auth_method='ssh_key' requires ssh_key_private",
        )
    if effective_auth == "password" and not effective_password:
        raise HTTPException(
            status_code=422,
            detail="auth_method='password' requires password",
        )

    # Stored credentials stay bound to the host, port and username they were
    # entered for. Moving them needs the secret again (admins excepted).
    target_changed = any(
        new is not None and str(new).strip() != str(old if old is not None else "")
        for new, old in (
            (switch_update.ip_address, switch.ip_address),
            (switch_update.port, switch.port),
            (switch_update.username, switch.username),
        )
    )
    is_admin = bool(current_user.is_superuser) or current_user.role == "admin"
    # Telnet sends the stored password in clear text, so switching to it
    # is treated like moving the credentials.
    if (target_changed or to_telnet) and not is_admin:
        secret_supplied = (
            new_key is not None if effective_auth == "ssh_key" else new_password
        )
        if not secret_supplied:
            raise HTTPException(
                status_code=422,
                detail=(
                    "Changing ip_address, port, username or switching to "
                    "Telnet requires the "
                    + ("SSH key" if effective_auth == "ssh_key" else "password")
                    + " again."
                ),
            )

    # Update only the fields that were supplied.
    if switch_update.name is not None:
        switch.name = switch_update.name
    if switch_update.ip_address is not None:
        switch.ip_address = switch_update.ip_address
    if switch_update.username is not None:
        switch.username = switch_update.username
    if switch_update.port is not None:
        switch.port = switch_update.port
    elif auto_port is not None:
        switch.port = auto_port
    if switch_update.device_type is not None:
        switch.device_type = switch_update.device_type
    switch.ssh_profile = new_profile
    switch.auth_method = effective_auth
    if new_password is not None:
        switch.password = new_password
    if new_key is not None:
        switch.ssh_key_private = new_key
    if new_passphrase is not None:
        switch.ssh_key_passphrase = new_passphrase

    write_audit(
        db,
        actor=current_user,
        action="switch.update",
        target_type="switch",
        target_id=switch.id,
        context={
            "name": switch.name,
            "ip_address": switch.ip_address,
            "device_type": switch.device_type,
            "ssh_profile": switch.ssh_profile,
        },
        request_ip=_request_ip(request),
    )
    _audit_ssh_profile_change(
        db, request, current_user, switch, old_profile, new_profile
    )
    db.commit()
    db.refresh(switch)

    logger.info(
        f"📝 user={current_user.username!r} updated switch: "
        f"{log_safe(switch.name)} ({log_safe(switch.ip_address)})"
    )
    return _switch_response(switch)


def _run_scan_inner(
    db: Session,
    history: "ScanHistory",
    switches: list,
    *,
    actor: Optional[User],
    actor_id: Optional[int],
    trigger: str,
    request_ip: Optional[str],
    scan_id: int,
) -> ScanResult:
    """Core per-switch loop shared by _run_scan (scheduler) and _run_scan_background.

    Assumes the caller has already:
    - Created and committed the ScanHistory row at 'running' status.
    - Fetched the list of switches.

    After each switch finishes, increments ``history.switches_done`` and
    commits so pollers see live progress. The final commit writes the
    completed status, device counts, and audit row.

    Args:
        db: Open SQLAlchemy session (owned by the caller).
        history: The in-session ScanHistory ORM row to update.
        switches: List of Switch ORM instances to scan.
        actor: The authenticated User or None for scheduled/background runs.
        actor_id: actor.id (passed explicitly so background tasks can
            re-attach a user object from the fresh session).
        trigger: "manual" or "scheduled".
        request_ip: Client IP string or None.
        scan_id: The numeric scan identifier minted by the caller.

    Returns:
        ScanResult populated for the legacy scheduler path.
    """
    all_devices = []
    # MACs seen anywhere in this scan, across all switches. Used after the
    # per-switch loop to find Devices that have gone offline.
    seen_macs: set[str] = set()
    # Switches whose scan succeeded in this run. The offline pass only
    # judges devices last seen on one of these: a switch that failed (or
    # was not part of this scan) tells us nothing about its devices.
    scanned_ok_switch_ids: set[int] = set()
    any_switch_failed = False
    # Switches that failed in this run, as "name (code)" or "name", for the
    # scan status and error message at the end.
    failed_switches: list[str] = []
    # The same failures with their reason and the status before this scan,
    # for the alert rule evaluator (switch.unreachable).
    failed_info: list[_alert_rules.FailedSwitch] = []
    # Switch, port and IP of each changed device before this scan, so the
    # alert rules can tell "other switch" from "other port, same switch".
    previous_state: dict[int, dict[str, Any]] = {}
    # Switches whose last scan before this one succeeded. The device.new
    # rule uses it to find a switch's first covered scan (its baseline).
    previously_ok_switch_ids: set[int] = set()
    # Count change-events emitted, for the audit log line at the end.
    events_emitted = 0
    # ARP entries returned by the switches, for scan_history.arp_entry_count
    # (the arp.growth alert rule). The count is stored only when every
    # switch in scope succeeded and reported one; otherwise it is NULL.
    arp_entry_total = 0
    arp_count_known = True

    for switch in switches:
        logger.info(f"📡 Scanning switch: {switch.name} ({switch.ip_address})")
        previous_switch_status = switch.last_scan_status
        if previous_switch_status == "success":
            previously_ok_switch_ids.add(switch.id)

        # Create scanner using factory (automatically picks right plugin based on device_type)
        try:
            scanner = ScannerFactory.create(
                device_type=switch.device_type,
                host=switch.ip_address,
                username=switch.username,
                password=switch.password,
                port=switch.port,
                # Pass SSH key auth fields to the scanner.
                auth_method=getattr(switch, "auth_method", "password"),
                ssh_key_private=getattr(switch, "ssh_key_private", None),
                ssh_key_passphrase=getattr(switch, "ssh_key_passphrase", None),
                ssh_profile=getattr(switch, "ssh_profile", None),
            )
        except ValueError as e:
            logger.error(f"❌ {str(e)}")
            # Mark the switch offline so the operator UI
            # surfaces the "no scanner plugin for device_type=X" state
            # instead of leaving the chip stuck on unknown / online.
            switch.status = "offline"
            switch.last_scan_status = "failure"
            switch.last_scan_error = str(e)[:4096]
            switch.last_scan_error_code = None
            switch.last_scan = datetime.now(timezone.utc)
            any_switch_failed = True
            failed_switches.append(switch.name)
            failed_info.append(
                _alert_rules.FailedSwitch(
                    switch_id=switch.id,
                    name=switch.name,
                    error=switch.last_scan_error,
                    previous_status=previous_switch_status,
                )
            )
            # Still count as "done" for progress tracking.
            history.switches_done += 1
            db.commit()
            continue  # Skip this switch and move to next one

        # Device info (model, firmware version) and LLDP/CDP neighbour
        # persistence happen AFTER scan() returns (further down), because
        # scan() is what opens the SSH session: a call before it hits an
        # unconnected scanner and returns nothing.

        # Perform scan. scan() also fetches LLDP via
        # self.get_lldp_neighbors() and stashes the result on
        # scanner._last_neighbors so we can persist it below in the SAME
        # SSH session (no second connect).
        #
        # Per-switch failure isolation + status write: a scanner.scan()
        # exception is caught here, the switch is stamped offline, and the
        # loop continues with the next switch, so one dead device does not
        # fail the whole scan_id.
        try:
            discovered = scanner.scan()
        except Exception as scan_exc:  # noqa: BLE001
            logger.error(
                "❌ Scan failed for switch %s (%s): %s",
                switch.name,
                switch.ip_address,
                scan_exc,
            )
            switch.status = "offline"
            switch.last_scan_status = "failure"
            switch.last_scan_error = str(scan_exc)[:4096]
            # A refused SSH host key carries a code the UI acts on.
            switch.last_scan_error_code = (
                scan_exc.code if isinstance(scan_exc, HostKeyError) else None
            )
            switch.last_scan = datetime.now(timezone.utc)
            any_switch_failed = True
            failed_switches.append(
                f"{switch.name} ({switch.last_scan_error_code})"
                if switch.last_scan_error_code
                else switch.name
            )
            failed_info.append(
                _alert_rules.FailedSwitch(
                    switch_id=switch.id,
                    name=switch.name,
                    error=switch.last_scan_error,
                    code=switch.last_scan_error_code,
                    previous_status=previous_switch_status,
                )
            )
            history.switches_done += 1
            db.commit()
            continue

        # Success path - stamp switch status + clear any stale error.
        scanned_ok_switch_ids.add(switch.id)
        switch.status = "online"
        switch.last_scan_status = "success"
        switch.last_scan_error = None
        switch.last_scan_error_code = None
        # Update switch last scan time
        switch.last_scan = datetime.now(timezone.utc)

        arp_count = getattr(scanner, "_last_arp_count", None)
        if isinstance(arp_count, int) and not isinstance(arp_count, bool):
            arp_entry_total += arp_count
        else:
            arp_count_known = False

        # Model / firmware version / hostname. SSH scanners read them inside
        # scan() (needs the open session) and stash the result; a scanner
        # that does not (SNMP: one stateless GET of sysDescr) is asked now.
        try:
            device_info = getattr(scanner, "_last_device_info", None)
            if not isinstance(device_info, dict):
                device_info = scanner.get_device_info()
            if _firmware.apply_device_info(switch, device_info):
                logger.info(
                    f"✅ Updated switch info: {switch.hostname} "
                    f"({switch.model}, {switch.version})"
                )
        except Exception as e:  # noqa: BLE001 - device info is nice-to-have
            logger.warning(f"⚠️ Could not get device info: {str(e)}")

        # Persist LLDP/CDP neighbours that scan() stashed on the scanner.
        # Strategy: replace the entire neighbour set for this switch atomically
        # (delete the old rows, insert the freshly observed ones). Reasons:
        #   - LLDP neighbour tables are small (typically <50 rows per switch)
        #     so a wipe-and-rewrite is cheap.
        #   - Upsert-by-(switch_id, local_port, neighbor_device) leaves stale
        #     rows around when a neighbour disappears (cable unplugged,
        #     neighbour reboots, etc.). The Topology page would then render
        #     phantom edges. Replace-all guarantees the table mirrors the
        #     last successful scan.
        #   - On a scan() failure, _last_neighbors is reset to [] before the
        #     fetch runs, so a failure won't accidentally wipe the existing
        #     rows: we only replace when the fetch succeeded AND returned
        #     data (the `if scanner._last_neighbors` guard below).
        # Note: an empty list from a SUCCESSFUL fetch (switch has no LLDP
        # neighbours) deliberately does NOT clear the table - that would be
        # indistinguishable from a partial scan failure. The neighbours
        # naturally age out via the last_seen timestamp.
        new_neighbours = getattr(scanner, "_last_neighbors", []) or []
        if new_neighbours:
            # Wipe + rewrite, all in this transaction.
            db.query(Neighbor).filter(Neighbor.switch_id == switch.id).delete(
                synchronize_session=False
            )
            now = datetime.now(timezone.utc)
            for n in new_neighbours:
                db.add(
                    Neighbor(
                        switch_id=switch.id,
                        local_port=n.get("local_port") or "",
                        neighbor_device=n.get("neighbor_device"),
                        neighbor_port=n.get("neighbor_port"),
                        neighbor_platform=n.get("neighbor_platform"),
                        neighbor_software_version=_firmware.clean(
                            n.get("neighbor_software_version")
                        ),
                        neighbor_ip=n.get("neighbor_ip"),
                        neighbor_capabilities=n.get("neighbor_capabilities"),
                        discovered_at=now,
                        last_seen=now,
                    )
                )
            logger.info(
                f"🔗 Persisted {len(new_neighbours)} LLDP/CDP neighbours for "
                f"{switch.name}"
            )

        # Save or update devices.
        # ``processed_macs`` is per-switch dedup for the scanner output;
        # ``seen_macs`` (set above) is the cross-switch "saw this MAC this
        # scan" set used after the loop to detect offline transitions.
        processed_macs = set()

        for device_data in discovered:
            mac = device_data["mac_address"]

            # Skip if we already processed this MAC in this scan
            if mac in processed_macs:
                logger.info(f"⏭️ Skipping duplicate MAC in same scan: {mac}")
                continue

            processed_macs.add(mac)
            seen_macs.add(mac)

            # Check if device exists in database
            device = db.query(Device).filter(Device.mac_address == mac).first()

            # Get device identification
            ip = device_data.get("ip_address")
            vendor = get_vendor_from_mac(mac)  # IEEE OUI database lookup
            # Prefer a scanner-provided hostname when present
            # (mock scanners supply realistic hostnames matching the
            # classifier's regex patterns). Only fall back to reverse DNS
            # when the scanner didn't tell us. Real production scanners
            # don't set `hostname` today so this is a no-op for them.
            hostname = device_data.get("hostname") or (
                get_hostname_from_ip(ip) if ip else None
            )
            new_port = device_data.get("port")
            new_vlan = device_data.get("vlan")

            # Change-event diffing happens BEFORE we mutate the row so the "old"
            # snapshot is correct. We collect zero-or-more event types per
            # device and append the corresponding DeviceObservation rows
            # after the row mutation, using ``device.id`` (post-flush for
            # new rows).
            events_for_this_device: list[str] = []

            if device:
                old_port = device.port
                old_switch_id = device.switch_id
                old_ip = device.ip_address
                was_inactive = device.is_active is False

                # Update existing device
                device.ip_address = ip
                device.vendor = vendor  # Update vendor with enhanced lookup
                device.hostname = hostname  # Update hostname
                device.port = new_port
                device.vlan = new_vlan
                device.last_seen = datetime.now(timezone.utc)
                device.is_active = True
                # Update port details
                device.switch_id = switch.id
                device.port_status = device_data.get("port_status")
                device.port_speed = device_data.get("port_speed")
                device.port_duplex = device_data.get("port_duplex")
                device.interface_description = device_data.get("interface_description")

                # Emit an event ONLY on real state change. A
                # device that came back from inactive emits ``online``; a
                # device that changed switch/port emits ``moved``; a device
                # whose IP changed emits ``ip_changed``. An unchanged scan
                # emits NOTHING, so history holds change events only.
                if was_inactive:
                    events_for_this_device.append("online")
                if old_port != new_port or old_switch_id != switch.id:
                    events_for_this_device.append("moved")
                if old_ip != ip:
                    events_for_this_device.append("ip_changed")
                if events_for_this_device:
                    # setdefault: a MAC seen on two switches in one scan keeps
                    # its state from before the scan.
                    previous_state.setdefault(
                        device.id,
                        {"switch_id": old_switch_id, "port": old_port, "ip": old_ip},
                    )

                # Log with enhanced info
                device_name = hostname or mac
                logger.info(f"📝 Updated device: {device_name} ({vendor})")
            else:
                # Create new device - look up org default tags.
                _new_tags_json: Optional[str] = None
                try:
                    _org_row = db.query(OrganizationSettings).filter_by(id=1).first()
                    if _org_row and _org_row.default_device_tags:
                        _new_tags_json = _org_row.default_device_tags
                except Exception:  # noqa: BLE001
                    pass

                device = Device(
                    mac_address=mac,
                    ip_address=ip,
                    vendor=vendor,  # Enhanced vendor from IEEE OUI database
                    hostname=hostname,  # Hostname from reverse DNS
                    port=new_port,
                    vlan=new_vlan,
                    first_seen=datetime.now(timezone.utc),
                    last_seen=datetime.now(timezone.utc),
                    is_active=True,
                    # Port details
                    switch_id=switch.id,
                    port_status=device_data.get("port_status"),
                    port_speed=device_data.get("port_speed"),
                    port_duplex=device_data.get("port_duplex"),
                    interface_description=device_data.get("interface_description"),
                    tags_json=_new_tags_json,
                )
                db.add(device)
                # New device: one ``new`` event.
                events_for_this_device.append("new")

                # Log with enhanced info
                device_name = hostname or mac
                logger.info(f"➕ New device: {device_name} ({vendor})")

            # Flush so a freshly-created Device has its PK assigned before
            # we use it as a FK on the DeviceObservation rows.
            db.flush()

            for evt in events_for_this_device:
                db.add(
                    DeviceObservation(
                        device_id=device.id,
                        mac_address=mac,
                        switch_id=switch.id,
                        port=new_port,
                        vlan=new_vlan,
                        ip_address=ip,
                        event_type=evt,
                        observed_at=datetime.now(timezone.utc),
                        scan_id=scan_id,
                    )
                )
                events_emitted += 1

            all_devices.append(device)

        # End-device OS version from LLDP-MED inventory (passive: what the
        # device advertised to this switch). Runs after the device rows of
        # this switch exist, so a device first seen in this scan is filled.
        try:
            med_updated = _firmware.apply_med_os_versions(db, new_neighbours)
            if med_updated:
                logger.info(
                    f"🏷️ Set the OS version of {med_updated} devices from LLDP-MED"
                )
        except Exception as e:  # noqa: BLE001 - OS version is nice-to-have
            logger.warning(f"⚠️ LLDP-MED OS version update failed: {e}")

        # Increment per-switch progress counter and commit so pollers
        # see real-time progress without waiting for the full scan to finish.
        history.switches_done += 1
        db.commit()

    # ---- Cross-switch offline pass. After every switch has been
    # scanned, any Device that was previously ``is_active=True`` but did
    # NOT appear in any switch's MAC table this scan transitions to
    # inactive and gets one ``offline`` observation. We flush rather than
    # commit between the per-switch loop and this pass so the whole scan
    # is one atomic transaction (commit at the end).
    #
    # Only devices last seen on a switch that was scanned successfully in
    # this run are judged. Without that limit, a switch that failed (wrong
    # credentials, management VLAN down) or was left out of a partial scan
    # would make all of its devices "offline", and if every switch failed,
    # seen_macs would be empty and the whole inventory would go offline at
    # once. Devices with no switch_id (legacy rows) are judged only by a
    # scan of all active switches in which no switch failed: a partial scan
    # cannot tell where such a device was.
    db.flush()

    judged: ColumnElement[bool] = Device.switch_id.in_(scanned_ok_switch_ids)
    if not any_switch_failed and not history.switch_ids:
        judged = or_(judged, Device.switch_id.is_(None))
    missing_actives = (
        db.query(Device)
        .filter(Device.is_active == True)  # noqa: E712 (SQLA truthiness)
        .filter(judged)
        .filter(~Device.mac_address.in_(seen_macs) if seen_macs else true())
        .all()
    )
    for dev in missing_actives:
        dev.is_active = False
        db.add(
            DeviceObservation(
                device_id=dev.id,
                mac_address=dev.mac_address,
                # ``offline`` means "not seen on any switch this scan", so a
                # snapshot switch_id would be misleading - null it.
                switch_id=None,
                port=dev.port,
                vlan=dev.vlan,
                ip_address=dev.ip_address,
                event_type="offline",
                observed_at=datetime.now(timezone.utc),
                scan_id=scan_id,
            )
        )
        events_emitted += 1

    # Re-classify all devices as a cheap post-scan pass.
    # Does not add network calls; uses locally-available OUI / hostname signals.
    try:
        classify_all_devices(db)
    except Exception:  # noqa: BLE001 - classification errors must not fail the scan
        logger.warning(
            "classify_all_devices failed during scan; continuing", exc_info=True
        )

    # Mark the ScanHistory row finished. The row stays in the same
    # session and is committed together with the rest of the scan below.
    # The status is honest about failed switches. There is no "partial"
    # value (clients know pending, running, success and failure only):
    # - every switch failed: "failure", error_message names them;
    # - some switches failed: "success", error_message names the failed ones;
    # - none failed: "success", error_message NULL.
    all_failed = bool(switches) and len(failed_switches) == len(switches)
    history.status = "failure" if all_failed else "success"
    history.error_message = _scan_failure_message(failed_switches, len(switches))
    history.completed_at = datetime.now(timezone.utc)
    history.switch_count = len(switches)
    history.device_count = len(all_devices)
    history.arp_entry_count = (
        arp_entry_total
        if switches and arp_count_known and not failed_switches
        else None
    )

    # Write the audit row INSIDE the same transaction as the scan
    # side-effects so audit + scan land atomically. For manual triggers
    # the action is ``scan.complete`` (actor = the calling user); for
    # scheduled runs the action is ``scheduled_scan.run`` (actor = None).
    audit_action = _scan_finish_audit_action(trigger)
    write_audit(
        db,
        actor=actor,
        action=audit_action,
        target_type=None,
        target_id=None,
        context={
            "scan_id": scan_id,
            "switch_count": len(switches),
            "devices_found": len(all_devices),
            "events_emitted": events_emitted,
            "trigger": trigger,
            "switches_failed": len(failed_switches),
            "status": history.status,
            # None = all active switches.
            "switch_ids": history.switch_ids,
        },
        request_ip=request_ip,
    )

    # Single atomic commit for the entire scan: per-device row mutations,
    # the cross-switch offline transitions, AND every observation row land
    # together or not at all. If any earlier step raised, the session has
    # already rolled back via get_db's exception handling.
    db.commit()

    # Bust the in-process list caches so the next GET /devices,
    # GET /switches, and GET /stats/summary requests reflect the fresh data.
    _cache_mod.invalidate_all()

    logger.info(
        f"✅ Scan complete! Found {len(all_devices)} devices, "
        f"emitted {events_emitted} change events (scan_id={scan_id})"
    )

    result = ScanResult(
        success=not all_failed,
        message=history.error_message or "Scan completed successfully",
        devices_found=len(all_devices),
        devices=[DeviceResponse.model_validate(d) for d in all_devices],
        scan_id=scan_id,
    )

    # Alert rules run after the scan's commit and never fail the scan:
    # run_after_scan catches its own errors and rolls back only its work.
    try:
        _alert_rules.run_after_scan(
            db,
            scan_id=scan_id,
            history=history,
            failed_switches=failed_info,
            previous_state=previous_state,
            previously_ok_switch_ids=previously_ok_switch_ids,
        )
    except Exception:  # noqa: BLE001
        logger.warning("alert rules after scan_id=%s failed", scan_id, exc_info=True)

    return result


# At most this many switch names in a scan's error message.
_SCAN_FAILURE_NAMES_MAX = 10


def _scan_failure_message(failed: List[str], total: int) -> Optional[str]:
    """``error_message`` of a finished scan: which switches failed, or None.

    The per-switch reason is on each switch (``last_scan_error``); this
    message only names them, with the host key code where there is one.
    """
    if not failed:
        return None
    shown = ", ".join(failed[:_SCAN_FAILURE_NAMES_MAX])
    more = len(failed) - _SCAN_FAILURE_NAMES_MAX
    if more > 0:
        shown += f" and {more} more"
    if len(failed) == total:
        noun = "the only switch" if total == 1 else f"all {total} switches"
        return f"The scan failed for {noun}: {shown}."
    return f"{len(failed)} of {total} switches failed: {shown}."


def _scan_finish_audit_action(trigger: str) -> str:
    """Audit action of the row written when a scan finishes.

    ``scan.trigger`` is written once, by ``POST /scan`` when the user asks
    for a scan; the cooldown and the hourly scan limit count those rows.
    The end of a manual scan is ``scan.complete``, so one scan counts once.
    A scheduled run has no request row and ends with ``scheduled_scan.run``.
    """
    return "scan.complete" if trigger == "manual" else "scheduled_scan.run"


def _scan_scope(switch_ids: Optional[List[int]]) -> Optional[List[int]]:
    """Normalise a scan scope: sorted ids without duplicates, or None.

    None or an empty list means "all active switches" and maps to None,
    the value stored in ``ScanHistory.switch_ids`` for a full scan.
    """
    if not switch_ids:
        return None
    return sorted(set(switch_ids))


def _run_scan(
    db: Session,
    *,
    actor: Optional[User],
    trigger: str,
    request_ip: Optional[str] = None,
    switch_ids: Optional[List[int]] = None,
) -> ScanResult:
    """Shared scan worker used by both the HTTP endpoint and the scheduler.

    Responsibilities:

    * Mint the per-scan ``scan_id`` and write a ``ScanHistory(status='running')``
      row at the top of the run, then update it to ``success`` / ``failure``
      at the end. The history row participates in the same SQLAlchemy
      session as the scan side-effects so a rollback also rolls back the
      history row (consistent with the audit binding rule).
    * Do the per-switch scan loop via _run_scan_inner.
    * Emit the persistent ``AuditLog`` entry. For manual triggers the
      action is ``scan.complete`` (actor = the calling user); for scheduled
      runs the action is ``scheduled_scan.run`` (actor = None, the
      scheduler is not a user).
    * Commit the unit-of-work in one atomic shot.

    Args:
        db: SQLAlchemy session bound to the request / scheduler invocation.
        actor: The triggering ``User`` or ``None`` for system / scheduled.
        trigger: ``"manual"`` or ``"scheduled"`` (validated by the API
            layer; never passed by an external client).
        request_ip: Optional client IP for the audit row (None for
            scheduled runs).
        switch_ids: Optional restriction to some switches (used by the
            scheduler to run "scan switch X every N seconds" and by the
            device bulk rescan). Stored, sorted and without duplicates, in
            ``ScanHistory.switch_ids``. When None or empty, scans all active
            switches.

    Returns:
        ScanResult with success/devices_found/scan_id populated.
    """
    scan_id = int(time.time() * 1000)
    started_at = datetime.now(timezone.utc)
    scope = _scan_scope(switch_ids)

    actor_label = repr(actor.username) if actor is not None else "scheduler"
    logger.info(
        f"🔍 actor={actor_label} trigger={trigger} starting network scan "
        f"(scan_id={scan_id})..."
    )

    # Open a ScanHistory row at "running" so a long-running scan is visible
    # in GET /scan-history before it finishes. We commit lazily at the end
    # of the function alongside the rest of the unit-of-work; if anything
    # raises mid-scan the get_db dependency rolls everything back.
    history = ScanHistory(
        scan_id=scan_id,
        started_at=started_at,
        status="running",
        trigger=trigger,
        switches_done=0,
        switch_ids=scope,
    )
    db.add(history)
    db.flush()

    # Get switches (optionally restricted to ``switch_ids`` for the
    # scheduler's per-switch jobs).
    sw_query = db.query(Switch).filter(Switch.is_active == True)  # noqa: E712
    if scope:
        sw_query = sw_query.filter(Switch.id.in_(scope))
    switches = sw_query.all()

    if not switches:
        # No-op trigger still gets a history row (status=success, zero
        # work) + an audit entry so the bored-admin / cron-too-eager
        # signal is preserved.
        history.status = "success"
        history.completed_at = datetime.now(timezone.utc)
        history.switch_count = 0
        history.device_count = 0

        audit_action = _scan_finish_audit_action(trigger)
        write_audit(
            db,
            actor=actor,
            action=audit_action,
            target_type=None,
            target_id=None,
            context={
                "scan_id": scan_id,
                "switch_count": 0,
                "devices_found": 0,
                "events_emitted": 0,
                "trigger": trigger,
                "no_switches_configured": True,
                "switch_ids": scope,
            },
            request_ip=request_ip,
        )
        db.commit()
        return ScanResult(
            success=False,
            message="No switches configured. Please add a switch first.",
            devices_found=0,
            scan_id=scan_id,
        )

    return _run_scan_inner(
        db,
        history,
        switches,
        actor=actor,
        actor_id=actor.id if actor is not None else None,
        trigger=trigger,
        request_ip=request_ip,
        scan_id=scan_id,
    )


def _run_scan_background(
    scan_id: int,
    actor_id: Optional[int],
    trigger: str,
    request_ip: Optional[str],
    switch_ids: Optional[List[int]],
) -> None:
    """FastAPI BackgroundTask target for the async POST /scan.

    Opens a FRESH ``SessionLocal()`` session - never reuses the request
    session which is already closed by the time this runs. Fetches the
    pre-created ScanHistory row (status='pending'), advances it to
    'running', then delegates to ``_run_scan_inner`` for the per-switch
    loop with per-switch progress commits. On any unhandled exception
    marks the history row as 'failure' and logs.

    Args:
        scan_id: The numeric scan id minted by POST /scan and already
            persisted in the ScanHistory row at 'pending'.
        actor_id: PK of the User who triggered the scan, or None for
            system triggers. Used to re-fetch the actor from the fresh
            session for audit-row attribution.
        trigger: "manual" or "scheduled".
        request_ip: Client IP from the original HTTP request.
        switch_ids: Optional set of switch PKs to restrict the scan.
    """
    db = SessionLocal()
    try:
        # Re-fetch the history row; it was committed by the endpoint.
        history = db.query(ScanHistory).filter(ScanHistory.scan_id == scan_id).first()
        if history is None:
            logger.error(
                "scan_background: ScanHistory row not found for scan_id=%s; aborting",
                scan_id,
            )
            return

        # Re-attach the actor from the fresh session (needed for write_audit).
        actor: Optional[User] = None
        if actor_id is not None:
            actor = db.query(User).filter(User.id == actor_id).first()

        actor_label = repr(actor.username) if actor is not None else "system"
        logger.info(
            "scan_background: actor=%s trigger=%s scan_id=%s starting",
            actor_label,
            trigger,
            scan_id,
        )

        # Advance to 'running' and commit so other readers see progress.
        history.status = "running"
        db.commit()

        # Fetch switches.
        sw_query = db.query(Switch).filter(Switch.is_active == True)  # noqa: E712
        if switch_ids:
            sw_query = sw_query.filter(Switch.id.in_(switch_ids))
        switches = sw_query.all()

        # Update switch_count now that we know it (before the loop).
        history.switch_count = len(switches)
        db.commit()

        if not switches:
            history.status = "success"
            history.completed_at = datetime.now(timezone.utc)
            history.switch_count = 0
            history.device_count = 0
            audit_action = _scan_finish_audit_action(trigger)
            write_audit(
                db,
                actor=actor,
                action=audit_action,
                target_type=None,
                target_id=None,
                context={
                    "scan_id": scan_id,
                    "switch_count": 0,
                    "devices_found": 0,
                    "events_emitted": 0,
                    "trigger": trigger,
                    "no_switches_configured": True,
                    "switch_ids": history.switch_ids,
                },
                request_ip=request_ip,
            )
            db.commit()
            return

        _run_scan_inner(
            db,
            history,
            switches,
            actor=actor,
            actor_id=actor_id,
            trigger=trigger,
            request_ip=request_ip,
            scan_id=scan_id,
        )

    except Exception as exc:  # noqa: BLE001
        logger.error(
            "scan_background: unhandled exception for scan_id=%s: %s",
            scan_id,
            exc,
            exc_info=True,
        )
        try:
            db.rollback()
            history_err = (
                db.query(ScanHistory).filter(ScanHistory.scan_id == scan_id).first()
            )
            if history_err is not None:
                history_err.status = "failure"
                history_err.completed_at = datetime.now(timezone.utc)
                history_err.error_message = str(exc)
                db.commit()
        except Exception:  # noqa: BLE001
            logger.error(
                "scan_background: could not persist failure status for scan_id=%s",
                scan_id,
                exc_info=True,
            )
        # scan.failed and credential.decrypt_failed rules. Never raises.
        _alert_rules.evaluate_scan_crash(db, scan_id=scan_id, error=exc)
    finally:
        db.close()


@app.post("/scan", response_model=ScanQueued, status_code=202)
async def scan_network(
    request: Request,
    background_tasks: BackgroundTasks,
    body: Optional[ScanRequest] = Body(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("scan:trigger")),
    _csrf: None = Depends(require_csrf),
):
    """Trigger a manual network scan. Requires scan:trigger permission. Returns 202 immediately.

    Returns HTTP 202 with ``{scan_id, status: 'queued'}`` without blocking.
    The actual scan runs in a FastAPI BackgroundTask after the response is
    sent.  Poll ``GET /scans/{scan_id}`` for progress.

    The optional body ``{"switch_ids": [...]}`` limits the scan to these
    switches. No body, null or an empty list scans all active switches.
    Duplicates are removed. An id with no switch returns 404; a disabled
    switch returns 400. ``scan:trigger`` covers every switch, so there is no
    per-switch permission check. A scoped scan counts against the cooldown
    and the hourly budget like a full scan, and takes the same global lock.

    Returns HTTP 409 if a scan is already in progress (status pending or
    running) - returns the existing scan_id so the caller can poll that one
    instead of starting a duplicate.

    The concurrency lock is implemented as a synchronous DB read inside the
    request session: SELECT ... WHERE status IN ('pending','running') LIMIT 1.
    On SQLite (single-writer WAL) this is safe because only one HTTP worker
    can write the 'pending' row.  On Postgres the advisory lock or
    transaction isolation would be the belt-and-suspenders, but for the
    expected scan frequency (operator-triggered, rare) a simple status check
    is sufficient and avoids cross-platform DDL.
    """
    # Scope check first: a bad id is a client error, and it must not start
    # a scan or write an audit row (which would count against the budget).
    scope = _scan_scope(body.switch_ids if body is not None else None)
    if scope:
        found = {
            row.id: row
            for row in db.query(Switch.id, Switch.name, Switch.is_active)
            .filter(Switch.id.in_(scope))
            .all()
        }
        missing = [i for i in scope if i not in found]
        if missing:
            raise HTTPException(
                status_code=404,
                detail="Switch not found: " + ", ".join(str(i) for i in missing),
            )
        disabled = [found[i] for i in scope if not found[i].is_active]
        if disabled:
            raise HTTPException(
                status_code=400,
                detail="Switch is disabled and cannot be scanned: "
                + ", ".join(f"{row.name} (id {row.id})" for row in disabled),
            )

    # Governance checks (cooldown + per-user hourly budget)
    # run before the concurrency lock so a spamming user is throttled per
    # user, not just blocked by the global in-flight guard.
    from netmapper.scan_governance import (
        ScanGovernanceViolation,
        enforce_scan_governance,
    )

    try:
        enforce_scan_governance(db, current_user.id)
    except ScanGovernanceViolation as exc:
        raise HTTPException(
            status_code=429,
            detail=exc.detail,
            headers={"Retry-After": str(exc.retry_after_seconds)},
        ) from exc

    # --- Concurrency lock: reject if a scan is already in flight ---
    in_flight = (
        db.query(ScanHistory)
        .filter(ScanHistory.status.in_(["pending", "running"]))
        .first()
    )
    if in_flight is not None:
        raise APIError(
            409,
            {
                "detail": "Scan already in progress",
                "scan_id": in_flight.scan_id,
            },
            code="scan_in_progress",
        )

    # Mint the scan_id and write the 'pending' row immediately so the
    # lock check above will block any concurrent POST /scan calls.
    scan_id = int(time.time() * 1000)
    history = ScanHistory(
        scan_id=scan_id,
        started_at=datetime.now(timezone.utc),
        status="pending",
        trigger="manual",
        switches_done=0,
        switch_ids=scope,
    )
    db.add(history)

    # Write the audit row for the trigger action (even before the scan runs)
    # so the audit trail is complete regardless of background-task outcome.
    # ``switch_ids`` is None for a scan of all active switches.
    write_audit(
        db,
        actor=current_user,
        action="scan.trigger",
        target_type=None,
        target_id=None,
        context={
            "scan_id": scan_id,
            "trigger": "manual",
            "async": True,
            "switch_ids": scope,
        },
        request_ip=_request_ip(request),
    )
    db.commit()

    # Dispatch the actual scan to a BackgroundTask. FastAPI runs this AFTER
    # the 202 response is sent, in the same uvicorn worker process. The
    # background task opens its own SessionLocal() and never touches this
    # request's session (already closed by get_db's finally block).
    background_tasks.add_task(
        _run_scan_background,
        scan_id=scan_id,
        actor_id=current_user.id,
        trigger="manual",
        request_ip=_request_ip(request),
        switch_ids=scope,
    )

    logger.info(
        "scan_network: scan_id=%s queued for user=%r switch_ids=%r",
        scan_id,
        current_user.username,
        scope,
    )
    return ScanQueued(scan_id=scan_id, status="queued")


@app.get("/scans/{scan_id}", response_model=ScanProgressResponse)
async def get_scan_progress(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return current progress for a specific scan by scan_id.

    Auth required (any authenticated user). 404 if the scan_id does not exist.

    The ``percent`` field is computed as::

        min(100, switches_done * 100 // max(switches_total, 1))

    It returns 0 when ``switches_total`` is not yet known (status='pending').
    """
    history = db.query(ScanHistory).filter(ScanHistory.scan_id == scan_id).first()
    if history is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    switches_total = history.switch_count or 0
    switches_done = history.switches_done or 0
    percent = min(100, switches_done * 100 // max(switches_total, 1))

    return ScanProgressResponse(
        scan_id=history.scan_id,
        status=history.status,
        trigger=history.trigger,
        started_at=history.started_at,
        completed_at=history.completed_at,
        switches_total=switches_total,
        switches_done=switches_done,
        device_count=history.device_count,
        error_message=history.error_message,
        percent=percent,
        switch_ids=history.switch_ids,
    )


# GET /devices pagination. A cursor is opaque to clients: the URL-safe
# base64 of "d1:<last device id>". Pages are ordered by id, which never
# changes for a row, so a device added or updated between two pages does not
# shift the rows that follow.
DEVICE_LIST_MAX_LIMIT = 1000
DEVICE_LIST_CURSOR_HEADER = "X-Next-Cursor"
_DEVICE_CURSOR_PREFIX = "d1:"


def _encode_device_cursor(last_id: int) -> str:
    raw = f"{_DEVICE_CURSOR_PREFIX}{int(last_id)}".encode("ascii")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_device_cursor(cursor: str) -> int:
    """Return the last id of the previous page, or 400 ``invalid_cursor``."""
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii")).decode("ascii")
        if not raw.startswith(_DEVICE_CURSOR_PREFIX):
            raise ValueError("bad prefix")
        last_id = int(raw[len(_DEVICE_CURSOR_PREFIX) :])
        if last_id < 0:
            raise ValueError("negative id")
        return last_id
    except (ValueError, UnicodeError, binascii.Error):
        raise APIError(
            400,
            "Invalid cursor. Use the X-Next-Cursor value of the previous page.",
            code="invalid_cursor",
        ) from None


def _like_escape(text_value: str) -> str:
    """Escape LIKE wildcards so ``q`` matches literally (escape char ``\\``)."""
    return text_value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@app.get("/devices", response_model=List[DeviceResponse])
async def list_devices(
    response: Response,
    active_only: bool = False,
    switch_id: Optional[int] = None,
    q: Optional[str] = Query(
        default=None,
        max_length=100,
        description=(
            "Case-insensitive text search in MAC address, IP address, "
            "hostname and vendor."
        ),
    ),
    limit: Optional[int] = Query(
        default=None,
        ge=1,
        le=DEVICE_LIST_MAX_LIMIT,
        description=(
            "Page size. Without it the full list is returned, as before. "
            "With it, devices come in id order and the X-Next-Cursor "
            "response header holds the cursor of the next page."
        ),
    ),
    cursor: Optional[str] = Query(
        default=None,
        max_length=64,
        description="Opaque cursor from the X-Next-Cursor header of the previous page.",
    ),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("devices:read")),
):
    """
    List all discovered devices. Requires devices:read permission.

    Query parameters:
    - active_only: If true, only return active devices (default: false)
    - switch_id: If set, only return devices on this switch.
    - q: Case-insensitive search in MAC, IP, hostname and vendor.
    - limit: Page size (1 to 1000). Without ``limit`` and ``cursor`` the
      response is the full list, newest ``last_seen`` first, as before.
    - cursor: The ``X-Next-Cursor`` header value of the previous page.

    With ``limit`` or ``cursor`` the rows are ordered by id. The body is the
    same JSON list in both modes. When more rows follow, the response has an
    ``X-Next-Cursor`` header; the last page has none.
    """
    query = db.query(Device)

    if active_only:
        query = query.filter(Device.is_active.is_(True))

    if switch_id is not None:
        query = query.filter(Device.switch_id == switch_id)

    needle = (q or "").strip()
    if needle:
        pattern = f"%{_like_escape(needle)}%"
        query = query.filter(
            or_(
                Device.mac_address.ilike(pattern, escape="\\"),
                Device.ip_address.ilike(pattern, escape="\\"),
                Device.hostname.ilike(pattern, escape="\\"),
                Device.vendor.ilike(pattern, escape="\\"),
            )
        )

    if limit is None and cursor is None:
        return query.order_by(Device.last_seen.desc()).all()

    if cursor is not None:
        query = query.filter(Device.id > _decode_device_cursor(cursor))
    query = query.order_by(Device.id.asc())
    if limit is None:
        return query.all()

    rows = query.limit(limit + 1).all()
    if len(rows) > limit:
        rows = rows[:limit]
        response.headers[DEVICE_LIST_CURSOR_HEADER] = _encode_device_cursor(rows[-1].id)
    return rows


@app.get("/devices/{device_id}", response_model=DeviceResponse)
async def get_device(
    device_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("devices:read")),
):
    """
    Get details for a specific device. Requires devices:read permission.
    """
    device = db.query(Device).filter(Device.id == device_id).first()

    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    return device


@app.delete("/devices/{device_id}")
async def delete_device(
    device_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("devices:write")),
    _csrf: None = Depends(require_csrf),
):
    """
    Delete a device from the database. Requires devices:write permission.
    """
    device = db.query(Device).filter(Device.id == device_id).first()

    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    deleted_mac = device.mac_address
    db.delete(device)
    write_audit(
        db,
        actor=current_user,
        action="device.delete",
        target_type="device",
        target_id=device_id,
        context={"mac_address": deleted_mac},
        request_ip=_request_ip(request),
    )
    db.commit()
    _cache_mod.invalidate_all()  # bust list caches after mutation

    logger.info(f"🗑️ user={current_user.username!r} deleted device: {deleted_mac}")
    return {"message": "Device deleted successfully"}


@app.post("/devices/bulk-action", response_model=DeviceBulkActionResponse)
async def bulk_device_action(
    body: DeviceBulkAction,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("devices:write")),
    _csrf: None = Depends(require_csrf),
):
    """Perform a bulk action (delete or rescan) on a set of devices. Requires devices:write permission.

    For ``action="delete"``: deletes every Device row whose id is in
    ``device_ids``, using a single bulk DELETE statement. Cascade behaviour
    matches the existing single-row ``DELETE /devices/{id}`` endpoint -
    DeviceObservation history rows are LEFT IN PLACE (the FK is nullable-
    equivalent in SQLite test mode; production Postgres relies on the same
    "no ondelete" policy so observation rows survive for forensic queries).

    For ``action="rescan"``: resolves the unique set of switch_ids for the
    given devices and triggers ``_run_scan`` against those switches only.
    This is safe because ``_run_scan`` accepts an optional ``switch_ids``
    argument. Any device_id that does not exist is reported in ``not_found``
    and the rescan proceeds for all found devices.

    Returns a ``DeviceBulkActionResponse`` with ``affected`` (rows deleted or
    switches triggered), ``not_found`` (ids that had no matching Device row),
    and one ``AuditLog`` row regardless of how many rows were affected.
    """
    requested_ids = list(dict.fromkeys(body.device_ids))  # dedupe, preserve order

    # Resolve which of the requested IDs actually exist.
    existing = (
        db.query(Device.id, Device.switch_id).filter(Device.id.in_(requested_ids)).all()
    )
    existing_ids = {row[0] for row in existing}
    not_found = [i for i in requested_ids if i not in existing_ids]

    if body.action == "delete":
        # Single-statement bulk delete - no N+1.
        result = db.execute(
            delete(Device)
            .where(Device.id.in_(existing_ids))
            .execution_options(synchronize_session=False)
        )
        assert isinstance(result, CursorResult)
        affected = result.rowcount

        write_audit(
            db,
            actor=current_user,
            action="devices.bulk_delete",
            target_type="device",
            target_id=None,
            context={
                "requested": len(requested_ids),
                "affected": affected,
                "device_ids_count": len(requested_ids),
            },
            request_ip=_request_ip(request),
        )
        db.commit()

        logger.info(
            "user=%r bulk_delete requested=%d affected=%d not_found=%d",
            current_user.username,
            len(requested_ids),
            affected,
            len(not_found),
        )
        return DeviceBulkActionResponse(
            action="delete",
            requested=len(requested_ids),
            affected=affected,
            not_found=not_found,
        )

    # action == "rescan"
    # Resolve the unique switch_ids for the found devices.
    switch_ids = list({row[1] for row in existing if row[1] is not None})

    if not switch_ids:
        # All found devices have switch_id=None (unassigned); nothing to scan.
        write_audit(
            db,
            actor=current_user,
            action="devices.bulk_rescan",
            target_type=None,
            target_id=None,
            context={
                "requested": len(requested_ids),
                "affected": 0,
                "device_ids_count": len(requested_ids),
            },
            request_ip=_request_ip(request),
        )
        db.commit()
        return DeviceBulkActionResponse(
            action="rescan",
            requested=len(requested_ids),
            affected=0,
            not_found=not_found,
        )

    # Trigger scan against only the relevant switches. _run_scan commits
    # internally (the normal scan path), so we write the audit row BEFORE
    # the scan so it lands in the same transaction as the scan's own audit.
    # Actually, _run_scan opens a fresh transaction on the same session and
    # commits at the end - we therefore write the bulk_rescan audit row
    # first and let _run_scan commit everything in one shot.
    write_audit(
        db,
        actor=current_user,
        action="devices.bulk_rescan",
        target_type=None,
        target_id=None,
        context={
            "requested": len(requested_ids),
            "affected": len(switch_ids),
            "device_ids_count": len(requested_ids),
        },
        request_ip=_request_ip(request),
    )

    scan_result = _run_scan(
        db,
        actor=current_user,
        trigger="manual",
        request_ip=_request_ip(request),
        switch_ids=switch_ids,
    )

    logger.info(
        "user=%r bulk_rescan requested=%d switch_ids=%r devices_found=%d",
        current_user.username,
        len(requested_ids),
        switch_ids,
        scan_result.devices_found,
    )
    return DeviceBulkActionResponse(
        action="rescan",
        requested=len(requested_ids),
        affected=len(switch_ids),
        not_found=not_found,
    )


# ============================================
# Device classification endpoint
# ============================================


class ClassifyResponse(BaseModel):
    """Response for POST /devices/classify."""

    classified: int
    message: str

    model_config = ConfigDict(from_attributes=False)


@app.post(
    "/devices/classify",
    response_model=ClassifyResponse,
    tags=["devices"],
    summary="Re-classify all devices",
)
async def classify_devices_endpoint(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("devices:write")),
    _csrf: None = Depends(require_csrf),
):
    """Re-run OS/vendor classification on all Device rows. Requires devices:write permission.

    Uses OUI vendor lookup + hostname pattern matching + TTL fingerprint
    (when available in observation context) to assign os_family, os_label,
    and vendor_label to each device.  This is a lightweight, local-only
    pass - no network calls are made.  Classification is also run
    automatically at the end of every scan.

    Returns the number of rows updated.
    """
    count = classify_all_devices(db)
    write_audit(
        db,
        actor=current_user,
        action="devices.classify",
        target_type=None,
        target_id=None,
        context={"classified": count},
        request_ip=_request_ip(request),
    )
    db.commit()
    logger.info(
        "user=%r triggered device classification; classified=%d",
        current_user.username,
        count,
    )
    return ClassifyResponse(
        classified=count,
        message=f"Classified {count} device(s)",
    )


@app.get("/devices.csv")
async def export_devices_csv(
    vendor: Optional[str] = Query(
        None, description="Substring match on vendor (case-insensitive)"
    ),
    vlan: Optional[str] = Query(None, description="Exact match on vlan"),
    switch_id: Optional[int] = Query(None, description="Exact match on switch_id"),
    is_active: Optional[bool] = Query(None, description="Filter by is_active flag"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("devices:read")),
):
    """Export all (or filtered) devices as a CSV file. Requires devices:read.

    Returns a streaming CSV with Content-Disposition: attachment so browsers
    download rather than display it. Columns (in order):
    id, mac_address, ip_address, hostname, vendor, port, vlan, switch_id,
    switch_name, last_seen, first_seen, is_active, port_status, port_speed,
    port_duplex, interface_description.

    Query parameters (all optional, ANDed together):
    - vendor: substring match (case-insensitive)
    - vlan: exact match
    - switch_id: exact match
    - is_active: true / false
    """
    _CSV_COLUMNS = [
        "id",
        "mac_address",
        "ip_address",
        "hostname",
        "vendor",
        "port",
        "vlan",
        "switch_id",
        "switch_name",
        "last_seen",
        "first_seen",
        "is_active",
        "port_status",
        "port_speed",
        "port_duplex",
        "interface_description",
    ]

    # Build a switch_id -> switch_name lookup once before streaming.
    switches_by_id: Dict[int, str] = {
        s.id: s.name for s in db.query(Switch.id, Switch.name).all()
    }

    # Apply optional filters.
    query = db.query(Device)
    if vendor is not None:
        query = query.filter(Device.vendor.ilike(f"%{vendor}%"))
    if vlan is not None:
        query = query.filter(Device.vlan == vlan)
    if switch_id is not None:
        query = query.filter(Device.switch_id == switch_id)
    if is_active is not None:
        query = query.filter(Device.is_active.is_(is_active))

    devices = query.order_by(Device.last_seen.desc()).all()

    def _generate_csv():
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(_CSV_COLUMNS)
        yield buf.getvalue()

        for device in devices:
            buf = io.StringIO()
            writer = csv.writer(buf)
            # Hostnames, descriptions and vendor strings come from the
            # network; neutralise anything a spreadsheet would run.
            writer.writerow(
                _redaction.csv_safe_row(
                    [
                        device.id,
                        device.mac_address,
                        device.ip_address,
                        device.hostname,
                        device.vendor,
                        device.port,
                        device.vlan,
                        device.switch_id,
                        (
                            switches_by_id.get(device.switch_id)
                            if device.switch_id
                            else None
                        ),
                        iso_utc(device.last_seen),
                        iso_utc(device.first_seen),
                        device.is_active,
                        device.port_status,
                        device.port_speed,
                        device.port_duplex,
                        device.interface_description,
                    ]
                )
            )
            yield buf.getvalue()

    return StreamingResponse(
        _generate_csv(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=devices.csv"},
    )


_HISTORY_VALID_EVENT_TYPES = ("new", "moved", "ip_changed", "offline", "online")


@app.get(
    "/devices/{device_id}/history",
    response_model=List[DeviceObservationResponse],
)
async def get_device_history(
    device_id: int,
    event_type: Optional[str] = Query(
        None,
        description=(
            "Filter to one event_type: new, moved, ip_changed, offline, online"
        ),
    ),
    limit: int = Query(100, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("devices:read")),
):
    """Return change-event history for a single device, newest first.

    Requires ``devices:read``, like ``GET /devices``. The (device_id, observed_at) composite index defined
    on ``DeviceObservation`` serves this query without scanning the full
    history.

    Returns an empty list if the device has no observations yet; returns
    404 only if the device row itself does not exist.
    """
    # Validate the device exists so consumers get a clear 404 rather than
    # silently-empty history for a typo'd id.
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    if event_type is not None and event_type not in _HISTORY_VALID_EVENT_TYPES:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Invalid event_type {event_type!r}. Must be one of: "
                + ", ".join(_HISTORY_VALID_EVENT_TYPES)
            ),
        )

    query = db.query(DeviceObservation).filter(DeviceObservation.device_id == device_id)
    if event_type is not None:
        query = query.filter(DeviceObservation.event_type == event_type)

    return query.order_by(DeviceObservation.observed_at.desc()).limit(limit).all()


@app.get("/history", response_model=List[DeviceObservationResponse])
async def list_history(
    device_id: Optional[int] = None,
    event_type: Optional[str] = Query(
        None,
        description=(
            "Filter to one event_type: new, moved, ip_changed, offline, online"
        ),
    ),
    since: Optional[str] = Query(
        None, description="Only events with observed_at >= this ISO datetime"
    ),
    until: Optional[str] = Query(
        None, description="Only events with observed_at < this ISO datetime"
    ),
    limit: int = Query(100, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("devices:read")),
):
    """Return change-event history across all devices, newest first.

    Requires ``devices:read``. Filters combine with AND. ``until`` is an
    exclusive upper bound so the canonical "last 24h" form is
    ``since=<now-24h>`` with no ``until``, and "all of May 2026" is
    ``since=2026-05-01&until=2026-06-01``.
    """
    if event_type is not None and event_type not in _HISTORY_VALID_EVENT_TYPES:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Invalid event_type {event_type!r}. Must be one of: "
                + ", ".join(_HISTORY_VALID_EVENT_TYPES)
            ),
        )

    # naive parity with DB column - parse string params to naive datetimes.
    since_dt = _parse_dt_param(since)
    until_dt = _parse_dt_param(until)

    query = db.query(DeviceObservation)
    if device_id is not None:
        query = query.filter(DeviceObservation.device_id == device_id)
    if event_type is not None:
        query = query.filter(DeviceObservation.event_type == event_type)
    if since_dt is not None:
        query = query.filter(DeviceObservation.observed_at >= since_dt)
    if until_dt is not None:
        query = query.filter(DeviceObservation.observed_at < until_dt)

    return query.order_by(DeviceObservation.observed_at.desc()).limit(limit).all()


@app.get("/neighbors", response_model=List[NeighborResponse])
async def list_neighbors(
    switch_id: Optional[int] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("switches:read")),
):
    """
    List all LLDP/CDP neighbors. Requires switches:read, like GET /switches.

    Query parameters:
    - switch_id: Filter by switch ID (optional)
    """
    query = db.query(Neighbor)

    if switch_id:
        query = query.filter(Neighbor.switch_id == switch_id)

    neighbors = query.order_by(Neighbor.last_seen.desc()).all()
    return neighbors


@app.get("/switches/{switch_id}/neighbors", response_model=List[NeighborResponse])
async def get_switch_neighbors(
    switch_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("switches:read")),
):
    """
    Get all neighbors for a specific switch. Requires switches:read.
    """
    switch = db.query(Switch).filter(Switch.id == switch_id).first()

    if not switch:
        raise HTTPException(status_code=404, detail="Switch not found")

    neighbors = db.query(Neighbor).filter(Neighbor.switch_id == switch_id).all()
    return neighbors


class SwitchHealthResponse(BaseModel):
    """Per-switch reachability summary.

    Aggregates the last ``window_minutes`` of probe_history rows into a
    single summary the SPA can render as a health panel. Zero probes in
    the window returns all zeros and null latency (the panel should
    display "No probes yet - enable NETMAPPER_REACHABILITY_ENABLED" in
    that case).
    """

    switch_id: int
    window_minutes: int
    probes_count: int
    success_count: int
    failure_count: int
    packet_loss_pct: float
    avg_latency_ms: Optional[float] = None
    last_probe_at: Optional[datetime] = None
    last_probe_ok: Optional[bool] = None


@app.get(
    "/switches/{switch_id}/health",
    response_model=SwitchHealthResponse,
    tags=["switches"],
    summary="Per-switch reachability health summary",
)
async def get_switch_health(
    switch_id: int,
    window_minutes: int = 60,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("switches:read")),
):
    """Return the last ``window_minutes`` of TCP-probe history for a switch.

    Bounded to [1, 1440] minutes. 404 if the switch does not exist.
    Populated by the reachability_probe scheduler; if the scheduler is
    disabled, returns a summary with probes_count=0.
    """
    switch = db.query(Switch).filter(Switch.id == switch_id).first()
    if switch is None:
        raise HTTPException(status_code=404, detail=f"Switch {switch_id} not found.")
    window = max(1, min(1440, int(window_minutes)))
    from netmapper.reachability_probe import compute_switch_health

    summary = compute_switch_health(db, switch_id, window_minutes=window)
    return SwitchHealthResponse(
        switch_id=summary.switch_id,
        window_minutes=summary.window_minutes,
        probes_count=summary.probes_count,
        success_count=summary.success_count,
        failure_count=summary.failure_count,
        packet_loss_pct=summary.packet_loss_pct,
        avg_latency_ms=summary.avg_latency_ms,
        last_probe_at=summary.last_probe_at,
        last_probe_ok=summary.last_probe_ok,
    )


@app.get("/switches/{switch_id}/ports", response_model=List[PortEntryResponse])
async def get_switch_ports(
    switch_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("switches:read")),
):
    """Return per-port SNMP detail for a switch.

    Behavior:
    - 404 if the switch is not found.
    - Returns cached SwitchPort rows if any exist (populated by the last scan).
    - If no cached rows exist AND the switch device_type is "snmpv1", "snmp"
      or "snmpv3", triggers a fresh live SNMP poll, caches the result, and returns it.
    - 503 if the switch is SNMP-typed but the scanner cannot reach the device.
    - 200 with an empty list for non-SNMP switches that have no cached data.

    Requires switches:read permission.
    """
    switch = db.query(Switch).filter(Switch.id == switch_id).first()
    if not switch:
        raise HTTPException(status_code=404, detail="Switch not found")

    # Serve from cache first (populated by the last successful SNMP scan).
    cached = (
        db.query(SwitchPort)
        .filter(SwitchPort.switch_id == switch_id)
        .order_by(SwitchPort.if_index)
        .all()
    )
    if cached:
        return [
            PortEntryResponse(
                if_index=row.if_index,
                name=row.name,
                admin_status=row.admin_status,
                oper_status=row.oper_status,
                speed_mbps=row.speed_mbps,
                duplex=row.duplex,
                mac=row.mac,
                alias=row.alias,
                in_octets=row.in_octets,
                out_octets=row.out_octets,
                in_errors=row.in_errors,
                out_errors=row.out_errors,
                scanned_at=row.scanned_at,
            )
            for row in cached
        ]

    # No cached data: if SNMP-typed, do a live poll.
    device_type = switch.device_type or ""
    if device_type not in SNMP_DEVICE_TYPE_VERSIONS:
        return []

    # Build SNMP config from the switch record. For SNMPv1/v2c the password
    # field carries the community; for SNMPv3 the switch's username +
    # password fields carry the USM credentials.
    snmp_cfg = snmp_config_for_switch(device_type, switch.password)

    # Use MockSNMPScanner for snmp_mock type (fixture-driven, no real network),
    # SNMPScanner for snmpv1/snmp/snmpv3 (real SNMP polling).
    _snmp_class = MockSNMPScanner if device_type == "snmp_mock" else SNMPScanner
    try:
        scanner = _snmp_class(
            host=switch.ip_address,
            username=switch.username,
            password=switch.password or "",
            port=snmp_port_for_switch(switch.port),
            snmp_config=snmp_cfg,
        )
    except Exception as exc:
        logger.warning(
            "Failed to construct SNMPScanner for switch %s: %s",
            log_safe(switch_id),
            log_safe(exc),
        )
        raise HTTPException(status_code=503, detail="Failed to initialise SNMP scanner")

    try:
        scanner.connect()
        port_entries = scanner.get_port_entries()
    except Exception as exc:
        logger.warning(
            "SNMP port poll failed for switch %s: %s",
            log_safe(switch_id),
            log_safe(exc),
        )
        raise HTTPException(status_code=503, detail="SNMP device unreachable")

    if not scanner._reachable and not port_entries:
        raise HTTPException(status_code=503, detail="SNMP device unreachable")

    # Cache the results.
    now = datetime.now(timezone.utc)
    db.query(SwitchPort).filter(SwitchPort.switch_id == switch_id).delete()
    for entry in port_entries:
        db.add(
            SwitchPort(
                switch_id=switch_id,
                if_index=entry.if_index,
                name=entry.name,
                admin_status=entry.admin_status,
                oper_status=entry.oper_status,
                speed_mbps=entry.speed_mbps,
                duplex=entry.duplex,
                mac=entry.mac,
                alias=entry.alias,
                in_octets=entry.in_octets,
                out_octets=entry.out_octets,
                in_errors=entry.in_errors,
                out_errors=entry.out_errors,
                scanned_at=now,
            )
        )
    db.commit()

    return [
        PortEntryResponse(
            if_index=entry.if_index,
            name=entry.name,
            admin_status=entry.admin_status,
            oper_status=entry.oper_status,
            speed_mbps=entry.speed_mbps,
            duplex=entry.duplex,
            mac=entry.mac,
            alias=entry.alias,
            in_octets=entry.in_octets,
            out_octets=entry.out_octets,
            in_errors=entry.in_errors,
            out_errors=entry.out_errors,
            scanned_at=now,
        )
        for entry in port_entries
    ]


@app.get("/system/oui-stats")
async def get_oui_database_stats(current_user: User = Depends(get_current_user)):
    """
    Get IEEE OUI database statistics. Any signed-in user.

    Returns information about the vendor lookup database:
    - Total vendors loaded
    - Cache status
    - Last update date
    """
    stats = get_oui_stats()
    return {
        "oui_database": stats,
        "description": "IEEE OUI database provides vendor identification from MAC addresses",
    }


# ============================================
# Alerting Schemas
# ============================================


class NotificationChannelCreate(BaseModel):
    name: str
    type: str
    config: Dict[str, Any]
    is_active: bool = True
    # Quiet hours as "HH:MM" 24h strings. Null = no quiet hours.
    quiet_hours_start: Optional[str] = None
    quiet_hours_end: Optional[str] = None


class NotificationTestRequest(BaseModel):
    """Optional body for POST /notification-channels/{id}/test."""

    subject: str = "NETMapper test notification"
    message: str = (
        "This is a test message from NETMapper. "
        "If you see this, the channel is configured correctly."
    )


class NotificationTestResponse(BaseModel):
    """Response body for POST /notification-channels/{id}/test."""

    delivered: bool
    channel_type: str
    channel_name: str


class NotificationChannelResponse(BaseModel):
    id: int
    name: str
    type: str
    is_active: bool
    config: Dict[str, Any]
    # Quiet hours surfaced in responses.
    quiet_hours_start: Optional[str] = None
    quiet_hours_end: Optional[str] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AlertRuleCreate(BaseModel):
    name: str
    alert_type: str
    notification_channel_ids: List[int]
    severity: str = "info"
    description: Optional[str] = None
    is_active: bool = True
    conditions: Optional[Dict[str, Any]] = None
    # throttle_per_minute - null = no throttle; >= 1 required.
    throttle_per_minute: Optional[int] = Field(default=None, ge=1)


class AlertRuleResponse(BaseModel):
    id: int
    name: str
    description: Optional[str] = None
    alert_type: str
    severity: str
    is_active: bool
    notification_channel_ids: List[int]
    conditions: Optional[Dict[str, Any]] = None
    throttle_per_minute: Optional[int] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def supported(self) -> bool:
        """False when the evaluator does not know the type: the rule never fires."""
        return _alert_rules.is_supported(self.alert_type)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def canonical_type(self) -> Optional[str]:
        """The supported type this rule maps to (aliases resolved), or null."""
        return _alert_rules.canonical_type(self.alert_type)


def _check_alert_type(alert_type: str, current: Optional[str] = None) -> None:
    """Reject an alert type the evaluator does not support (422).

    ``current`` is the rule's stored type: an older rule may keep an
    unsupported type when another field is edited, so it still saves.
    """
    if current is not None and alert_type == current:
        return
    if not _alert_rules.is_supported(alert_type):
        raise HTTPException(
            status_code=422,
            detail=(
                f"Unsupported alert_type {alert_type!r}. Supported types: "
                + ", ".join(_alert_rules.SUPPORTED_ALERT_TYPES)
                + ". See GET /alert-rule-types."
            ),
        )


class AlertWhyRule(BaseModel):
    """The alert rule that fired the alert."""

    id: Optional[int] = None
    name: Optional[str] = None


class AlertWhyTarget(BaseModel):
    """The object the alert is about."""

    type: Optional[str] = Field(
        default=None, description="device, switch, port or network"
    )
    id: Optional[Union[int, str]] = None
    name: Optional[str] = None
    port: Optional[str] = None


class AlertWhyModel(BaseModel):
    """For statistical anomalies: the model and what it expected."""

    name: Optional[str] = Field(
        default=None, description="Scorer kind, for example ewma, stl, changepoint"
    )
    label: Optional[str] = None
    reason: Optional[str] = None
    score: Optional[float] = None
    expected: Optional[float] = None
    expected_low: Optional[float] = None
    expected_high: Optional[float] = None
    actual: Optional[float] = None
    unit: Optional[str] = None


class AlertWhy(BaseModel):
    """Why an alert fired, in plain words.

    Stored at creation time in ``Alert.context["why"]``. Null for alerts
    created before this field existed. Every field except ``summary`` may
    be null.
    """

    version: int = 1
    summary: str = Field(description="One plain sentence; the notification line")
    source: Optional[str] = Field(
        default=None,
        description="anomaly_scoring, anomaly_detector, alert_rule or rule_test",
    )
    rule: Optional[AlertWhyRule] = None
    condition: Optional[str] = None
    threshold: Optional[Union[float, str]] = None
    observed: Optional[Union[float, str]] = None
    unit: Optional[str] = None
    window: Optional[str] = None
    target: Optional[AlertWhyTarget] = None
    started_at: Optional[datetime] = None
    model: Optional[AlertWhyModel] = None


class AlertResponse(BaseModel):
    id: int
    alert_rule_id: Optional[int] = None
    device_id: Optional[int] = None
    alert_type: str
    severity: str
    title: str
    message: str
    context: Optional[Dict[str, Any]] = None
    is_acknowledged: bool
    acknowledged_at: Optional[datetime] = None
    acknowledged_by: Optional[str] = None
    created_at: datetime
    why: Optional[AlertWhy] = Field(
        default=None,
        description=(
            "Why the alert fired, read from context.why. Null for alerts "
            "with no recorded details."
        ),
    )

    model_config = ConfigDict(from_attributes=True)

    @model_validator(mode="after")
    def _fill_why(self) -> "AlertResponse":
        if self.why is None:
            raw = _alert_why.get_why(self.context)
            if raw is not None:
                try:
                    self.why = AlertWhy.model_validate(raw)
                except Exception:  # noqa: BLE001 - a bad blob is "no details"
                    self.why = None
        return self


# ============================================
# Network Tools Endpoints
# ============================================
#
# Every /tools/* route requires the ``tools:run`` permission. The tools run
# blocking subprocesses, so each call runs in a worker thread (never on the
# event loop) and holds a slot of the global and per-user tool budget in
# ``network_tools.TOOL_GATE``; a call that finds no free slot gets HTTP 429.
# Targets are resolved once and checked by ``network_tools.resolve_target``
# (no loopback, link-local, metadata or compose service names); the tool then
# runs against the checked IP. shell=True is NEVER used in network_tools.py.
#
# The five sync probes stay GET for the web app, but they send traffic from
# the NETMapper host, so an API token needs a write scope for them
# (require_token_write_scope); a read token gets 403. A web session needs
# only tools:run, as before. The async POST /tools/{kind}/runs routes get
# the same rule from the method check in get_current_user.
_ACTIVE_PROBE_DEPENDENCIES = [Depends(require_token_write_scope)]

# Retry-After (seconds) on the "tool busy" 429. A slot frees when a running
# tool ends; most tools end within seconds (the hard cap is
# network_tools.MAX_CALL_SECONDS), so a short wait is the useful hint.
TOOL_BUSY_RETRY_AFTER_SECONDS = 5


def _tool_busy_error(exc: Exception) -> APIError:
    """429 ``tool_busy`` with a Retry-After header, for a full tool budget."""
    return APIError(
        429,
        str(exc),
        code="tool_busy",
        headers={"Retry-After": str(TOOL_BUSY_RETRY_AFTER_SECONDS)},
    )


async def _run_network_tool(
    current_user: User,
    target: Optional[str],
    func: Any,
    *args: Any,
    **kwargs: Any,
) -> Any:
    """Run one blocking network tool off the event loop, within the budget.

    When ``target`` is given it is resolved and checked first, and ``func``
    gets the checked IP as its first argument. A ``"target"`` field in the
    result is set back to what the caller asked for.

    The slot is released by the worker thread, in a ``finally``, when the
    tool really ends. A cancelled request (client gone, server shutdown)
    stops awaiting, but the thread keeps running and keeps its slot until
    it is done. If the thread never started, the coroutine releases the
    slot itself; a claim flag makes sure exactly one side releases it.
    """
    user_key = current_user.id
    try:
        network_tools.TOOL_GATE.acquire(user_key)
    except network_tools.ToolBusyError as exc:
        raise _tool_busy_error(exc) from exc

    claim = threading.Lock()

    def _worker() -> Any:
        if not claim.acquire(blocking=False):
            return None  # the coroutine gave up before this thread started
        try:
            call_args = args
            if target is not None:
                call_args = (network_tools.resolve_target(target), *args)
            return func(*call_args, **kwargs)
        finally:
            network_tools.TOOL_GATE.release(user_key)

    try:
        result = await asyncio.to_thread(_worker)
    except BaseException as exc:
        # Only when the worker never ran: the slot is still ours.
        if claim.acquire(blocking=False):
            network_tools.TOOL_GATE.release(user_key)
        if isinstance(exc, ValueError):
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        raise
    if target is not None and isinstance(result, dict) and "target" in result:
        result["target"] = target.strip()
    return result


@app.get(
    "/tools/dns",
    tags=["tools"],
    summary="DNS speed test - resolve a hostname against multiple resolvers",
    dependencies=_ACTIVE_PROBE_DEPENDENCIES,
)
async def tools_dns(
    name: str = Query(..., description="Hostname to resolve"),
    resolvers: Optional[str] = Query(
        None,
        description=(
            "Comma-separated resolver IPs, at most 5 "
            "(default: 1.1.1.1,8.8.8.8,9.9.9.9)"
        ),
    ),
    current_user: User = Depends(require_permission("tools:run")),
):
    """Resolve a hostname against one or more DNS resolvers."""
    resolver_list = None
    if resolvers:
        resolver_list = [r.strip() for r in resolvers.split(",") if r.strip()]
    return await _run_network_tool(
        current_user, None, network_tools.dns_lookup, name, resolver_list
    )


@app.get(
    "/tools/ping",
    tags=["tools"],
    summary="ICMP ping a target",
    dependencies=_ACTIVE_PROBE_DEPENDENCIES,
)
async def tools_ping(
    target: str = Query(..., description="Hostname or IP to ping"),
    count: int = Query(4, ge=1, le=20, description="Number of ICMP echo requests"),
    timeout: int = Query(5, ge=1, le=30, description="Per-packet timeout in seconds"),
    current_user: User = Depends(require_permission("tools:run")),
):
    """Ping a target and return packet statistics."""
    return await _run_network_tool(
        current_user, target, network_tools.ping, count=count, timeout=timeout
    )


@app.get(
    "/tools/traceroute",
    tags=["tools"],
    summary="Traceroute to a target",
    dependencies=_ACTIVE_PROBE_DEPENDENCIES,
)
async def tools_traceroute(
    target: str = Query(..., description="Hostname or IP"),
    max_hops: int = Query(20, ge=1, le=30, description="Maximum number of hops"),
    timeout: int = Query(
        5, ge=1, le=30, description="Per-hop wait in seconds (capped at 5)"
    ),
    current_user: User = Depends(require_permission("tools:run")),
):
    """Run traceroute and return per-hop results."""
    return await _run_network_tool(
        current_user,
        target,
        network_tools.traceroute,
        max_hops=max_hops,
        timeout=timeout,
    )


@app.get(
    "/tools/port-scan",
    tags=["tools"],
    summary="TCP connect port scan",
    dependencies=_ACTIVE_PROBE_DEPENDENCIES,
)
async def tools_port_scan(
    target: str = Query(..., description="Hostname or IP"),
    ports: str = Query(
        "22,80,443", description="Port spec e.g. '22,80,443' or '1-1024'"
    ),
    timeout: float = Query(
        3.0, ge=0.1, le=30.0, description="Per-port connect timeout"
    ),
    current_user: User = Depends(require_permission("tools:run")),
):
    """TCP connect port scan. Max 100 ports per call."""
    # network_tools.port_scan calls asyncio.run() internally, so it must run
    # in a worker thread that has no running event loop.
    return await _run_network_tool(
        current_user, target, network_tools.port_scan, ports=ports, timeout=timeout
    )


@app.get(
    "/tools/mtu",
    tags=["tools"],
    summary="Path MTU probe (binary-search ICMP DF)",
    dependencies=_ACTIVE_PROBE_DEPENDENCIES,
)
async def tools_mtu(
    target: str = Query(..., description="Hostname or IP"),
    max_size: int = Query(1500, ge=576, le=9000, description="Upper MTU bound"),
    current_user: User = Depends(require_permission("tools:run")),
):
    """Estimate the path MTU using binary-search ICMP with DF bit set."""
    return await _run_network_tool(
        current_user, target, network_tools.mtu_probe, max_size=max_size
    )


# ============================================
# Persistent async network-tool runs
# ============================================
#
# The existing GET /tools/* endpoints above are kept for backwards-compat
# (and for quick sync probes from scripts / curl). The endpoints below
# add an async-with-persistence flavour so the SPA can kick off a tool,
# let the user navigate away, and surface the result on a "Recent runs"
# panel when they come back. State lives in the tool_runs table.

import json as _json_tools  # noqa: E402  # local alias keeps this section self-contained

_TOOL_KINDS = ("dns", "ping", "traceroute", "port_scan", "mtu")


class DnsToolParams(BaseModel):
    """Body for POST /tools/dns/runs."""

    name: str
    resolvers: Optional[str] = None


class PingToolParams(BaseModel):
    """Body for POST /tools/ping/runs."""

    target: str
    count: int = Field(4, ge=1, le=20)
    timeout: int = Field(5, ge=1, le=30)


class TracerouteToolParams(BaseModel):
    """Body for POST /tools/traceroute/runs."""

    target: str
    max_hops: int = Field(20, ge=1, le=30)
    timeout: int = Field(5, ge=1, le=30)


class PortScanToolParams(BaseModel):
    """Body for POST /tools/port_scan/runs."""

    target: str
    ports: str = "22,80,443"
    timeout: float = Field(3.0, ge=0.1, le=30.0)


class MtuToolParams(BaseModel):
    """Body for POST /tools/mtu/runs."""

    target: str
    max_size: int = Field(1500, ge=576, le=9000)


_TOOL_PARAM_MODELS: Dict[str, Any] = {
    "dns": DnsToolParams,
    "ping": PingToolParams,
    "traceroute": TracerouteToolParams,
    "port_scan": PortScanToolParams,
    "mtu": MtuToolParams,
}


class ToolRunKickoffResponse(BaseModel):
    """202 response from POST /tools/{kind}/runs - the bare task handle."""

    task_id: int
    started_at: datetime
    status: str  # always "running" at kickoff time


class ToolRunResponse(BaseModel):
    """Full tool-run record returned from GET /tools/runs[/{id}]."""

    id: int
    user_id: int
    tool_kind: str
    params: Dict[str, Any]
    started_at: datetime
    completed_at: Optional[datetime] = None
    status: str
    result: Optional[Any] = None
    error_message: Optional[str] = None


def _serialise_tool_run(row: ToolRun) -> ToolRunResponse:
    """Hydrate a ToolRun ORM row into the API response shape.

    JSON columns are stored as Text so the serialisation is identical on
    SQLite and Postgres; parsing happens here on the way out.
    """
    params = _json_tools.loads(row.params_json) if row.params_json else {}
    result = _json_tools.loads(row.result_json) if row.result_json else None
    return ToolRunResponse(
        id=row.id,
        user_id=row.user_id,
        tool_kind=row.tool_kind,
        params=params,
        started_at=row.started_at,
        completed_at=row.completed_at,
        status=row.status,
        result=result,
        error_message=row.error_message,
    )


def _execute_tool_run(
    task_id: int,
    tool_kind: str,
    params: Dict[str, Any],
    pinned_target: Optional[str] = None,
    slot_user_id: Optional[int] = None,
) -> None:
    """Background runner: execute one tool, write result back to the row.

    Opens its own SessionLocal because the request-scoped session is closed
    by the time this runs. Never raises - failures are persisted on the
    row (status="error" + error_message) so the user still sees the
    attempt in their Recent runs list.

    ``pinned_target`` is the checked IP from ``network_tools.resolve_target``;
    the tool runs against it instead of resolving the name again.
    ``slot_user_id`` names the tool-budget slot taken at kickoff, released
    here when the run ends.
    """
    if pinned_target:
        params = {**params, "target": pinned_target}
    db = SessionLocal()
    try:
        row = db.query(ToolRun).filter(ToolRun.id == task_id).first()
        if row is None:
            logger.warning("_execute_tool_run: task_id=%s not found", task_id)
            return
        try:
            if tool_kind == "dns":
                resolver_list = None
                if params.get("resolvers"):
                    resolver_list = [
                        r.strip()
                        for r in str(params["resolvers"]).split(",")
                        if r.strip()
                    ]
                result: Any = network_tools.dns_lookup(params["name"], resolver_list)
            elif tool_kind == "ping":
                result = network_tools.ping(
                    params["target"],
                    count=int(params.get("count", 4)),
                    timeout=int(params.get("timeout", 5)),
                )
            elif tool_kind == "traceroute":
                result = network_tools.traceroute(
                    params["target"],
                    max_hops=int(params.get("max_hops", 20)),
                    timeout=int(params.get("timeout", 5)),
                )
            elif tool_kind == "port_scan":
                result = network_tools.port_scan(
                    params["target"],
                    ports=str(params.get("ports", "22,80,443")),
                    timeout=float(params.get("timeout", 3.0)),
                )
            elif tool_kind == "mtu":
                result = network_tools.mtu_probe(
                    params["target"],
                    max_size=int(params.get("max_size", 1500)),
                )
            else:
                raise ValueError(f"unknown tool kind: {tool_kind}")
            if pinned_target and isinstance(result, dict) and "target" in result:
                result["target"] = _tool_run_target_display(row)
            row.status = "done"
            row.result_json = _json_tools.dumps(result, default=str)
        except Exception as exc:
            logger.warning(
                "_execute_tool_run: task_id=%s kind=%s failed: %s",
                task_id,
                tool_kind,
                type(exc).__name__,
            )
            row.status = "error"
            row.error_message = _redaction.safe_error_message(exc)
        row.completed_at = datetime.now(timezone.utc)
        db.commit()
    finally:
        db.close()
        if slot_user_id is not None:
            network_tools.TOOL_GATE.release(slot_user_id)


def _tool_run_target_display(row: ToolRun) -> Optional[str]:
    """The target as the user entered it, read back from the stored params."""
    try:
        return (_json_tools.loads(row.params_json or "{}") or {}).get("target")
    except ValueError:
        return None


@app.post(
    "/tools/{kind}/runs",
    response_model=ToolRunKickoffResponse,
    status_code=202,
    tags=["tools"],
    summary="Kick off an async network-tool run",
)
async def kickoff_tool_run(
    kind: str,
    params: Dict[str, Any],
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("tools:run")),
    _csrf: None = Depends(require_csrf),
):
    """Create a tool_runs row and dispatch the tool to a BackgroundTask.

    Returns 202 immediately with `{task_id, started_at, status}`. Clients
    poll `GET /tools/runs/{task_id}` for the result, or fetch
    `GET /tools/runs` for the user's recent run history.

    The target is checked here (422 when blocked) and a tool-budget slot is
    taken here (429 when none is free); the background run releases it.
    """
    if kind not in _TOOL_KINDS:
        raise HTTPException(
            status_code=422,
            detail=f"unknown tool kind {kind!r}; expected one of {list(_TOOL_KINDS)}",
        )
    model = _TOOL_PARAM_MODELS[kind]
    try:
        parsed = model.model_validate(params)
    except Exception as exc:  # pydantic ValidationError or AttributeError
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    run_params = parsed.model_dump()

    pinned_target: Optional[str] = None
    try:
        if kind == "dns":
            network_tools.check_dns_request(
                run_params["name"], run_params.get("resolvers")
            )
        else:
            pinned_target = await asyncio.to_thread(
                network_tools.resolve_target, run_params["target"]
            )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    try:
        network_tools.TOOL_GATE.acquire(current_user.id)
    except network_tools.ToolBusyError as exc:
        raise _tool_busy_error(exc) from exc

    try:
        row = ToolRun(
            user_id=current_user.id,
            tool_kind=kind,
            params_json=_json_tools.dumps(run_params),
            started_at=datetime.now(timezone.utc),
            status="running",
        )
        db.add(row)
        db.commit()
        db.refresh(row)
    except Exception:
        network_tools.TOOL_GATE.release(current_user.id)
        raise

    background_tasks.add_task(
        _execute_tool_run,
        task_id=row.id,
        tool_kind=kind,
        params=run_params,
        pinned_target=pinned_target,
        slot_user_id=current_user.id,
    )
    logger.info(
        "kickoff_tool_run: user=%r kind=%s task_id=%s",
        current_user.username,
        log_safe(kind),
        row.id,
    )
    return ToolRunKickoffResponse(
        task_id=row.id, started_at=row.started_at, status="running"
    )


@app.get(
    "/tools/runs",
    response_model=List[ToolRunResponse],
    tags=["tools"],
    summary="List the current user's recent network-tool runs",
)
async def list_tool_runs(
    limit: int = Query(50, ge=1, le=200),
    kind: Optional[str] = Query(None, description="Filter by tool kind"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("tools:run")),
):
    """Return the caller's last N tool runs, newest first. Optional `kind` filter."""
    q = db.query(ToolRun).filter(ToolRun.user_id == current_user.id)
    if kind:
        if kind not in _TOOL_KINDS:
            raise HTTPException(
                status_code=422,
                detail=f"unknown tool kind {kind!r}; expected one of {list(_TOOL_KINDS)}",
            )
        q = q.filter(ToolRun.tool_kind == kind)
    rows = q.order_by(ToolRun.started_at.desc()).limit(limit).all()
    return [_serialise_tool_run(r) for r in rows]


@app.get(
    "/tools/runs/{run_id}",
    response_model=ToolRunResponse,
    tags=["tools"],
    summary="Fetch a single tool run by id",
)
async def get_tool_run(
    run_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("tools:run")),
):
    """Read one tool_runs row by id.

    Returns 404 if the row does not exist OR if it belongs to a different
    user and the caller is not an admin (don't leak existence).
    """
    row = db.query(ToolRun).filter(ToolRun.id == run_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Tool run not found")
    if row.user_id != current_user.id and current_user.role != "admin":
        raise HTTPException(status_code=404, detail="Tool run not found")
    return _serialise_tool_run(row)


# ============================================
# Statistics tab endpoints (/stats/*)
# ============================================
#
# Read-only aggregate views computed from the existing tables (devices,
# device_observation, switches, neighbors, scan_history, alerts). No new
# schema. Every endpoint is auth-gated (current_user dep) but not admin-
# only - this is "look at your network" data.
#
# Three topics, chosen to give an operator a useful single-page summary
# without dragging in a metrics/timeseries database:
#   /stats/inventory  - device population shape: counts, churn, vendor mix,
#                       OS family mix
#   /stats/switches   - per-switch operational health: last scan status,
#                       neighbor count, device count
#   /stats/alerts     - alerting activity: volume by day, severity / type
#                       breakdowns, MTTR
#
# All endpoints accept ``days`` (1-90) for the time window where it makes
# sense. The default of 14 matches the tool-run retention default and is
# short enough to keep queries cheap on Postgres.


def _local_date_str(ts: datetime) -> str:
    """Format a UTC datetime as YYYY-MM-DD for grouping by day.

    Postgres has ``date_trunc('day', ...)`` and SQLite has
    ``strftime('%Y-%m-%d', ...)``; doing the conversion in Python keeps
    the query engine-portable and the result format identical.
    """
    return ts.strftime("%Y-%m-%d")


@app.get(
    "/stats/inventory",
    tags=["stats"],
    summary="Inventory statistics: counts, churn, vendor + OS distribution",
)
def stats_inventory(
    days: int = Query(14, ge=1, le=90, description="Window for churn timeline"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return the inventory shape: now-counts, recent churn, vendor + OS mix.

    Response shape::

        {
          "summary": {"total": int, "active": int, "inactive": int},
          "churn_by_day": [
            {"date": "YYYY-MM-DD",
             "new": int, "moved": int, "ip_changed": int,
             "offline": int, "online": int},
            ...
          ],
          "top_vendors": [{"vendor": str, "count": int}, ...],
          "os_families": [{"os_family": str, "count": int}, ...],
        }
    """
    # Retired assets are excluded from the active count but the
    # raw total still includes them so historical records are not hidden.
    total = db.query(Device).filter(Device.retired_at.is_(None)).count()
    active = (
        db.query(Device)
        .filter(Device.is_active.is_(True), Device.retired_at.is_(None))
        .count()
    )
    inactive = total - active

    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    observations = (
        db.query(DeviceObservation.observed_at, DeviceObservation.event_type)
        .filter(DeviceObservation.observed_at >= cutoff)
        .all()
    )
    # Bucket observations by day -> event_type. Pre-seed every day in the
    # window so the timeline doesn't have gaps when no events occurred.
    churn: Dict[str, Dict[str, int]] = {}
    today = datetime.now(timezone.utc).date()
    for i in range(days):
        key = (today - timedelta(days=days - 1 - i)).strftime("%Y-%m-%d")
        churn[key] = {
            "new": 0,
            "moved": 0,
            "ip_changed": 0,
            "offline": 0,
            "online": 0,
        }
    for observed_at, event_type in observations:
        key = _local_date_str(observed_at)
        if key in churn and event_type in churn[key]:
            churn[key][event_type] += 1
    churn_by_day = [{"date": k, **v} for k, v in sorted(churn.items())]

    # Top vendors: prefer classifier output (vendor_label), fall back to
    # raw OUI vendor. Full list returned (frontend slices if it wants).
    vendor_rows = db.query(Device.vendor_label, Device.vendor).all()
    vendor_counts: Dict[str, int] = {}
    for vendor_label, vendor in vendor_rows:
        v = vendor_label or vendor or "Unknown"
        vendor_counts[v] = vendor_counts.get(v, 0) + 1
    top_vendors = [
        {"vendor": k, "count": v}
        for k, v in sorted(vendor_counts.items(), key=lambda kv: kv[1], reverse=True)
    ]

    # OS families: skip None (devices the classifier didn't tag).
    os_rows = db.query(Device.os_family).filter(Device.os_family.isnot(None)).all()
    os_counts: Dict[str, int] = {}
    for (fam,) in os_rows:
        if fam:
            os_counts[fam] = os_counts.get(fam, 0) + 1
    os_families = [
        {"os_family": k, "count": v}
        for k, v in sorted(os_counts.items(), key=lambda kv: kv[1], reverse=True)
    ]

    return {
        "summary": {"total": total, "active": active, "inactive": inactive},
        "churn_by_day": churn_by_day,
        "top_vendors": top_vendors,
        "os_families": os_families,
    }


@app.get(
    "/stats/switches",
    tags=["stats"],
    summary="Per-switch operational health",
)
def stats_switches(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Per-switch summary: device count, neighbor count, last-scan status.

    Response shape::

        {"switches": [
            {"id": int, "name": str, "is_active": bool,
             "last_scan": str|null, "device_count": int,
             "neighbor_count": int},
            ...
        ]}
    """
    rows = []
    for sw in db.query(Switch).order_by(Switch.name.asc()).all():
        device_count = db.query(Device).filter(Device.switch_id == sw.id).count()
        neighbor_count = db.query(Neighbor).filter(Neighbor.switch_id == sw.id).count()
        rows.append(
            {
                "id": sw.id,
                "name": sw.name,
                "is_active": sw.is_active,
                "last_scan": iso_utc(sw.last_scan),
                "device_count": device_count,
                "neighbor_count": neighbor_count,
            }
        )
    return {"switches": rows}


@app.get(
    "/stats/alerts",
    tags=["stats"],
    summary="Alert activity: volume per day, severity + type breakdown, MTTR",
)
def stats_alerts(
    days: int = Query(14, ge=1, le=90, description="Window for the volume timeline"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return alert activity statistics.

    MTTR (mean time to resolve) is the average wall-clock between
    ``created_at`` and ``acknowledged_at`` over alerts created in the
    window that have been acknowledged. Returned in seconds; null when
    no acknowledged alerts exist in the window.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)

    # Volume timeline: count per day, pre-seeded with zeros so the chart
    # doesn't render with gaps.
    volume: Dict[str, int] = {}
    today = datetime.now(timezone.utc).date()
    for i in range(days):
        key = (today - timedelta(days=days - 1 - i)).strftime("%Y-%m-%d")
        volume[key] = 0
    created_rows = db.query(Alert.created_at).filter(Alert.created_at >= cutoff).all()
    for (created_at,) in created_rows:
        key = _local_date_str(created_at)
        if key in volume:
            volume[key] += 1
    alerts_by_day = [{"date": k, "count": v} for k, v in sorted(volume.items())]

    # Severity breakdown (full table, not just window - users want the
    # current shape, not a windowed slice).
    sev_rows = db.query(Alert.severity).all()
    sev_counts: Dict[str, int] = {}
    for (severity,) in sev_rows:
        if severity:
            sev_counts[severity] = sev_counts.get(severity, 0) + 1
    by_severity = [
        {"severity": k, "count": v}
        for k, v in sorted(sev_counts.items(), key=lambda kv: kv[1], reverse=True)
    ]

    # Type breakdown (top 10).
    type_rows = db.query(Alert.alert_type).all()
    type_counts: Dict[str, int] = {}
    for (alert_type,) in type_rows:
        if alert_type:
            type_counts[alert_type] = type_counts.get(alert_type, 0) + 1
    by_type = [
        {"alert_type": k, "count": v}
        for k, v in sorted(type_counts.items(), key=lambda kv: kv[1], reverse=True)
    ][:10]

    # MTTR: window-scoped, only alerts that have been acknowledged.
    mttr_rows = (
        db.query(Alert.created_at, Alert.acknowledged_at)
        .filter(
            Alert.created_at >= cutoff,
            Alert.acknowledged_at.isnot(None),
        )
        .all()
    )
    if mttr_rows:
        total_s = sum(
            (
                (ack - created).total_seconds()
                for created, ack in mttr_rows
                if ack and created
            ),
            0.0,
        )
        mttr_seconds: Optional[float] = total_s / len(mttr_rows)
    else:
        mttr_seconds = None

    return {
        "alerts_by_day": alerts_by_day,
        "by_severity": by_severity,
        "by_type": by_type,
        "mttr_seconds": mttr_seconds,
    }


# ============================================
# Editable Dashboard layout
# ============================================
#
# Per-user customisation of which Dashboard widgets are visible.
# Stored as a JSON blob in `user_dashboard_layouts` (UNIQUE per user).
# Frontend owns the widget id vocabulary so this layer doesn't need a
# migration when a new widget ships. GET returns the user's layout or
# null when they haven't customised; PUT upserts the layout for the
# caller.

_DASHBOARD_LAYOUT_VERSION = 1


class DashboardLayoutPayload(BaseModel):
    """Request body for PUT /me/dashboard-layout.

    `visible_widgets` is the only required field for v1. `version` is
    forward-compat for when drag-and-drop ships and adds grid positions.
    """

    visible_widgets: List[str]
    version: int = _DASHBOARD_LAYOUT_VERSION


class DashboardLayoutResponse(BaseModel):
    """GET response shape.

    `layout` is the parsed JSON (DashboardLayoutPayload-shaped) or null
    when the user has no custom layout. `updated_at` reflects the row's
    update timestamp - null when no row exists.
    """

    layout: Optional[Dict[str, Any]] = None
    updated_at: Optional[datetime] = None


@app.get(
    "/me/dashboard-layout",
    response_model=DashboardLayoutResponse,
    tags=["me"],
    summary="Read the caller's Dashboard layout",
)
def get_dashboard_layout(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return the caller's dashboard layout or null when not set.

    Returning a default layout server-side would force every client to
    accept the server's choice of widgets; returning null lets the
    frontend ship its own default vocabulary (the list of all known
    widgets) which keeps the backend out of UI decisions.
    """
    row = (
        db.query(UserDashboardLayout)
        .filter(UserDashboardLayout.user_id == current_user.id)
        .first()
    )
    if row is None:
        return DashboardLayoutResponse(layout=None, updated_at=None)
    try:
        parsed: Dict[str, Any] = _json_tools.loads(row.layout_json)
    except Exception:  # noqa: BLE001
        # Corrupt row - treat as if missing so the user can re-save and
        # overwrite. Logged at WARNING so an operator can investigate.
        logger.warning(
            "user_dashboard_layouts: corrupt layout_json for user_id=%s; "
            "treating as missing",
            current_user.id,
            exc_info=True,
        )
        return DashboardLayoutResponse(layout=None, updated_at=row.updated_at)
    return DashboardLayoutResponse(layout=parsed, updated_at=row.updated_at)


@app.put(
    "/me/dashboard-layout",
    response_model=DashboardLayoutResponse,
    tags=["me"],
    summary="Upsert the caller's Dashboard layout",
)
def put_dashboard_layout(
    payload: DashboardLayoutPayload,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _csrf: None = Depends(require_csrf),
):
    """Insert-or-update the caller's dashboard layout.

    Validates that `visible_widgets` is a list of strings (Pydantic does
    that) and bounds-checks the length to avoid pathological payloads.
    """
    if len(payload.visible_widgets) > 50:
        raise HTTPException(
            status_code=422,
            detail="visible_widgets must contain at most 50 entries",
        )
    body = {
        "version": payload.version,
        "visible_widgets": payload.visible_widgets,
    }
    serialised = _json_tools.dumps(body)

    row = (
        db.query(UserDashboardLayout)
        .filter(UserDashboardLayout.user_id == current_user.id)
        .first()
    )
    if row is None:
        row = UserDashboardLayout(
            user_id=current_user.id,
            layout_json=serialised,
            updated_at=datetime.now(timezone.utc),
        )
        db.add(row)
    else:
        row.layout_json = serialised
        row.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(row)
    return DashboardLayoutResponse(layout=body, updated_at=row.updated_at)


@app.delete(
    "/me/dashboard-layout",
    status_code=204,
    tags=["me"],
    summary="Reset the caller's Dashboard layout to the default",
)
def delete_dashboard_layout(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _csrf: None = Depends(require_csrf),
):
    """Drop the caller's custom layout so they fall back to the default."""
    db.query(UserDashboardLayout).filter(
        UserDashboardLayout.user_id == current_user.id
    ).delete()
    db.commit()


# ============================================
# Welcome-seen endpoints
# ============================================


@app.get(
    "/me/welcome-status",
    tags=["me"],
    summary="Get the caller's welcome-modal seen status",
)
def get_welcome_status(
    current_user: User = Depends(get_current_user),
):
    """Return whether the caller has seen the onboarding welcome modal.

    Read-only; no CSRF token required. Returns ``{welcome_seen: bool}``.
    The frontend calls this on first mount to decide whether to show the
    welcome flow; a False result means the modal should be displayed.
    """
    return {"welcome_seen": bool(current_user.welcome_seen)}


@app.post(
    "/me/welcome-seen",
    status_code=204,
    tags=["me"],
    summary="Mark the caller's welcome modal as seen",
)
def post_welcome_seen(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _csrf: None = Depends(require_csrf),
):
    """Set welcome_seen=True for the calling user.

    Idempotent: calling this multiple times is safe - only the first call
    writes a DB change and an AuditLog row. Subsequent calls are no-ops
    (still return 204, no duplicate audit rows).

    CSRF required (mutating endpoint). Returns 204 No Content on success.
    """
    if not current_user.welcome_seen:
        current_user.welcome_seen = True
        write_audit(
            db,
            actor=current_user,
            action="user.welcome_seen",
            target_type="user",
            target_id=current_user.id,
            context={"username": current_user.username},
            request_ip=_request_ip(request),
        )
        db.commit()
    # If already seen: idempotent no-op, no audit duplicate.


# ============================================
# User profile fields (migration 0044)
# ============================================
#
# Self-service surface for the five profile columns added by migration 0044.
# The admin console can already edit them via /admin/users/{id}; these
# endpoints let a non-admin user update their own profile.


class UserProfileResponse(BaseModel):
    """Read shape of the calling user's profile fields."""

    model_config = ConfigDict(from_attributes=True)

    username: str
    email: Optional[str] = None
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    avatar_url: Optional[str] = None
    job_title: Optional[str] = None
    phone: Optional[str] = None
    # Wishlist columns (migration 0046).
    department: Optional[str] = None
    team: Optional[str] = None
    location: Optional[str] = None
    employee_id: Optional[str] = None
    timezone: Optional[str] = None
    locale: Optional[str] = None
    theme: Optional[str] = None
    # Computed display name (not stored).
    display_name: Optional[str] = None

    @classmethod
    def from_user(cls, user: "User") -> "UserProfileResponse":
        """Build the response, computing display_name from first/last/username."""
        parts = [p for p in (user.first_name, user.last_name) if p]
        computed = " ".join(parts).strip() or user.username
        return cls(
            username=user.username,
            email=user.email,
            first_name=user.first_name,
            last_name=user.last_name,
            avatar_url=user.avatar_url,
            job_title=user.job_title,
            phone=user.phone,
            department=getattr(user, "department", None),
            team=getattr(user, "team", None),
            location=getattr(user, "location", None),
            employee_id=getattr(user, "employee_id", None),
            timezone=getattr(user, "timezone", None),
            locale=getattr(user, "locale", None),
            theme=getattr(user, "theme", None),
            display_name=computed,
        )


class UserProfileUpdate(BaseModel):
    """PATCH body for /me/profile. All fields optional; missing == unchanged."""

    email: Optional[str] = None
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    avatar_url: Optional[str] = None
    job_title: Optional[str] = None
    phone: Optional[str] = None
    # Wishlist columns.
    department: Optional[str] = None
    team: Optional[str] = None
    location: Optional[str] = None
    employee_id: Optional[str] = None
    timezone: Optional[str] = None
    locale: Optional[str] = None
    theme: Optional[str] = None


@app.get(
    "/me/profile",
    response_model=UserProfileResponse,
    tags=["me"],
    summary="Get the calling user's profile fields",
)
def get_my_profile(current_user: User = Depends(get_current_user)):
    """Return the calling user's profile fields.

    Read-only, no CSRF. Password, role, and 2FA state deliberately
    excluded - those go through their own endpoints.
    """
    return UserProfileResponse.from_user(current_user)


@app.put(
    "/me/profile",
    response_model=UserProfileResponse,
    tags=["me"],
    summary="Update the calling user's profile fields",
)
def update_my_profile(
    payload: UserProfileUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _csrf: None = Depends(require_csrf),
):
    """Update any subset of the calling user's profile fields.

    Field validation:
      - email: max 254 chars, contains an "@" - full RFC-5321 validation
        is intentionally not attempted (deliverability is not our job).
      - first_name / last_name: max 64 chars each.
      - avatar_url: max 1024 chars; must start with http:// or https://.
      - job_title: max 128 chars.
      - phone: max 32 chars (digits + . - + ( ) and spaces only).
    """
    changed: dict = {}
    updates = payload.model_dump(exclude_unset=True)

    # --- Validation ------------------------------------------------------
    def _bail(field: str, msg: str) -> None:
        raise HTTPException(status_code=422, detail={"field": field, "message": msg})

    if "email" in updates:
        v = (updates["email"] or "").strip() or None
        if v is not None:
            if len(v) > 254 or "@" not in v:
                _bail("email", "Email must contain '@' and be <=254 chars.")
        updates["email"] = v
    if "first_name" in updates:
        v = (updates["first_name"] or "").strip() or None
        if v is not None and len(v) > 64:
            _bail("first_name", "first_name must be 64 characters or fewer.")
        updates["first_name"] = v
    if "last_name" in updates:
        v = (updates["last_name"] or "").strip() or None
        if v is not None and len(v) > 64:
            _bail("last_name", "last_name must be 64 characters or fewer.")
        updates["last_name"] = v
    if "avatar_url" in updates:
        v = (updates["avatar_url"] or "").strip() or None
        if v is not None:
            if len(v) > 1024:
                _bail("avatar_url", "avatar_url must be 1024 characters or fewer.")
            if not (v.startswith("http://") or v.startswith("https://")):
                _bail("avatar_url", "avatar_url must start with http:// or https://")
        updates["avatar_url"] = v
    if "job_title" in updates:
        v = (updates["job_title"] or "").strip() or None
        if v is not None and len(v) > 128:
            _bail("job_title", "job_title must be 128 characters or fewer.")
        updates["job_title"] = v
    if "phone" in updates:
        v = (updates["phone"] or "").strip() or None
        if v is not None:
            if len(v) > 32:
                _bail("phone", "phone must be 32 characters or fewer.")
            import string as _string

            allowed = set(_string.digits + "+-.() ")
            if not all(c in allowed for c in v):
                _bail("phone", "phone contains characters not in [0-9+.-() space].")
        updates["phone"] = v

    # Wishlist fields.
    for str_field, max_len in (
        ("department", 128),
        ("team", 128),
        ("location", 128),
        ("employee_id", 64),
    ):
        if str_field in updates:
            v = (updates[str_field] or "").strip() or None
            if v is not None and len(v) > max_len:
                _bail(str_field, f"{str_field} must be {max_len} characters or fewer.")
            updates[str_field] = v

    if "timezone" in updates:
        v = (updates["timezone"] or "").strip() or None
        if v is not None:
            # Validate against IANA zoneinfo. Cheap; runs once per PUT.
            if v not in zoneinfo.available_timezones():
                _bail(
                    "timezone",
                    "timezone must be a valid IANA name (e.g. 'Europe/London').",
                )
        updates["timezone"] = v

    if "locale" in updates:
        v = (updates["locale"] or "").strip() or None
        if v is not None:
            # BCP-47 short form: two letters, optional dash + 2-letter region.
            import re as _re_loc

            if not _re_loc.fullmatch(r"[a-zA-Z]{2}(-[a-zA-Z]{2})?", v):
                _bail(
                    "locale",
                    "locale must be BCP-47 short form (e.g. 'en', 'en-US', 'en-GB').",
                )
        updates["locale"] = v

    if "theme" in updates:
        v = (updates["theme"] or "").strip().lower() or None
        if v is not None and v not in ("light", "dark", "system"):
            _bail("theme", "theme must be one of 'light', 'dark', 'system'.")
        updates["theme"] = v

    # --- Apply -----------------------------------------------------------
    for field, value in updates.items():
        if getattr(current_user, field) != value:
            setattr(current_user, field, value)
            changed[field] = value

    if changed:
        write_audit(
            db,
            actor=current_user,
            action="user.profile_updated",
            target_type="user",
            target_id=current_user.id,
            context={"username": current_user.username, "fields": sorted(changed)},
            request_ip=_request_ip(request),
        )
        db.commit()
        db.refresh(current_user)

    return UserProfileResponse.from_user(current_user)


# ============================================
# User view preferences (server-side bookmarks + tags)
# ============================================
#
# Stores opaque JSON blobs keyed by ``kind`` (e.g. "topology_bookmarks",
# "device_tags", "dashboard_layout"). One row per (user, kind). The
# backend is intentionally agnostic about the value shape - the frontend
# owns it and the backend stores + returns it verbatim.
#
# Validation guards:
#   - kind must match ^[a-z0-9_-]{1,64}$ (URL-safe + storage-tidy).
#   - value payload must not exceed 256 KB (raw JSON string length).

import re as _re_prefs  # noqa: E402  # local alias for user-preferences section

_PREF_KIND_RE = _re_prefs.compile(r"^[a-z0-9_-]{1,64}$")
_PREF_VALUE_MAX_BYTES = 256 * 1024  # 256 KB


def _validate_pref_kind(kind: str) -> None:
    if not _PREF_KIND_RE.match(kind):
        raise HTTPException(
            status_code=400,
            detail=(
                "kind must match ^[a-z0-9_-]{1,64}$ "
                "(lowercase, digits, hyphens, underscores; 1-64 chars)"
            ),
        )


def _validate_pref_value_size(raw: str) -> None:
    if len(raw.encode("utf-8")) > _PREF_VALUE_MAX_BYTES:
        raise HTTPException(
            status_code=413,
            detail="value payload exceeds 256 KB limit",
        )


class UserViewPreferencePayload(BaseModel):
    """Request body for PUT /me/preferences/{kind}."""

    model_config = ConfigDict(extra="forbid")

    value: Any


class UserViewPreferenceResponse(BaseModel):
    """Response shape for preference endpoints."""

    model_config = ConfigDict(from_attributes=True)

    kind: str
    value: Any
    updated_at: datetime


@app.get(
    "/me/preferences",
    response_model=List[UserViewPreferenceResponse],
    tags=["me"],
    summary="List all of the caller's view preferences",
)
def list_preferences(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return all preference rows for the calling user.

    Useful for the SPA to hydrate all bookmarks/tags/layouts in one call
    on app boot. Returns an empty list when the user has no saved preferences.
    """
    rows = (
        db.query(UserViewPreference)
        .filter(UserViewPreference.user_id == current_user.id)
        .all()
    )
    return [
        UserViewPreferenceResponse(
            kind=r.kind,
            value=r.value_json,
            updated_at=r.updated_at,
        )
        for r in rows
    ]


@app.get(
    "/me/preferences/{kind}",
    response_model=UserViewPreferenceResponse,
    tags=["me"],
    summary="Get a single view preference by kind",
)
def get_preference(
    kind: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return the saved preference for this kind.

    Returns 404 when no row exists so the frontend knows to fall back to
    its localStorage default. Validates kind format but does not check the
    value shape - that is the frontend's concern.
    """
    _validate_pref_kind(kind)
    row = (
        db.query(UserViewPreference)
        .filter(
            UserViewPreference.user_id == current_user.id,
            UserViewPreference.kind == kind,
        )
        .first()
    )
    if row is None:
        raise HTTPException(status_code=404, detail="preference not found")
    return UserViewPreferenceResponse(
        kind=row.kind,
        value=row.value_json,
        updated_at=row.updated_at,
    )


import json as _json_prefs  # noqa: E402  # local alias to avoid re-import conflicts


@app.put(
    "/me/preferences/{kind}",
    tags=["me"],
    summary="Upsert a view preference",
)
def upsert_preference(
    kind: str,
    payload: UserViewPreferencePayload,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _csrf: None = Depends(require_csrf),
):
    """Insert or update the preference blob for this kind.

    Returns 201 Created when a new row is inserted, 200 OK when an
    existing row is updated. The value field is opaque JSON; any valid
    JSON value (object, array, string, number, bool, null) is accepted.
    Writes an AuditLog row (action='preferences.save').
    """
    _validate_pref_kind(kind)
    raw = _json_prefs.dumps(payload.value, separators=(",", ":"))
    _validate_pref_value_size(raw)

    now = datetime.now(timezone.utc)
    row = (
        db.query(UserViewPreference)
        .filter(
            UserViewPreference.user_id == current_user.id,
            UserViewPreference.kind == kind,
        )
        .first()
    )
    is_new = row is None
    if row is None:
        row = UserViewPreference(
            user_id=current_user.id,
            kind=kind,
            value_json=payload.value,
            created_at=now,
            updated_at=now,
        )
        db.add(row)
    else:
        row.value_json = payload.value
        row.updated_at = now

    write_audit(
        db,
        actor=current_user,
        action="preferences.save",
        target_type="user_view_preference",
        target_id=kind,
        context={"kind": kind, "is_new": is_new},
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(row)

    resp = UserViewPreferenceResponse(
        kind=row.kind,
        value=row.value_json,
        updated_at=row.updated_at,
    )
    from fastapi.responses import JSONResponse as _JSONResponse
    import json as _j

    status_code = 201 if is_new else 200
    return _JSONResponse(
        content=_j.loads(resp.model_dump_json()),
        status_code=status_code,
    )


@app.delete(
    "/me/preferences/{kind}",
    status_code=204,
    tags=["me"],
    summary="Delete a view preference",
)
def delete_preference(
    kind: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _csrf: None = Depends(require_csrf),
):
    """Delete the preference row for this kind.

    Returns 204 whether or not the row existed (idempotent for the
    status code). AuditLog row is written only when a row was actually
    deleted, since a DELETE of an absent row is a no-op.
    """
    _validate_pref_kind(kind)
    deleted = (
        db.query(UserViewPreference)
        .filter(
            UserViewPreference.user_id == current_user.id,
            UserViewPreference.kind == kind,
        )
        .delete()
    )
    if deleted:
        write_audit(
            db,
            actor=current_user,
            action="preferences.delete",
            target_type="user_view_preference",
            target_id=kind,
            context={"kind": kind},
            request_ip=_request_ip(request),
        )
    db.commit()


# ============================================
# Notification Channel Endpoints
# ========================================================

# Channel kinds built into NETMapper Core. Edition plugins add more through
# netmapper.extensions.register_notification_channel().
_ALL_KNOWN_CHANNEL_KINDS = {
    "email",
    "webhook",
    "slack",
    "teams",
    "telegram",
    "discord",
    "mattermost",
    "pagerduty",
    "opsgenie",
}


# Mask secret shapes (webhook paths, bot tokens, query secrets) in every log
# line from here on. Installed once, when this module is imported at app
# start; idempotent.
_redaction.install_log_redaction()


def _check_channel_url(kind: str, field: str, url: Any, *, allow_http: bool) -> str:
    """Validate one channel URL field with the shared outbound policy.

    No DNS lookup here: delivery resolves the host again, checks every
    address and connects only to the checked one.
    """
    if not isinstance(url, str) or not url.strip():
        raise HTTPException(status_code=422, detail=f"{kind} channel requires {field}.")
    try:
        _outbound.validate_url(
            url,
            allowed_schemes=("https", "http") if allow_http else ("https",),
            allow_private=True,
            allow_loopback=False,
        )
    except _outbound.OutboundBlockedError as exc:
        raise HTTPException(
            status_code=422, detail=f"{kind} channel {field} rejected: {exc}"
        ) from exc
    return url


def _validate_channel_config(kind: str, config: dict) -> None:
    """Validate per-kind config on create/update. Raises HTTPException 422 on bad config.

    Every URL field goes through the shared outbound validator
    (``outbound.validate_url``): no credentials in the URL, no loopback,
    link-local or metadata addresses, no compose service names.
    slack, discord, teams and mattermost need an https ``webhook_url`` (slack
    and discord on their official hosts); a generic ``webhook`` needs a
    ``url`` over http or https. email needs a valid SMTP host and a port from
    1 to 65535 (``smtp_host`` / ``smtp_port``, or the older first-run wizard
    keys ``host`` / ``port``) and at least one recipient in ``to``; a sender
    (``smtp_from``, ``from`` or ``from_address``) must be one line.
    telegram needs a ``bot_token`` of the form
    ``<digits>:<token>`` and a ``chat_id``. pagerduty requires a 32-char
    ``routing_key``; opsgenie a non-empty ``api_key``. Unknown kinds are
    rejected.

    Validation needs no DNS lookup. Delivery resolves and checks the host
    again. HTTP channels connect only to the checked address. SMTP resolves
    the name once more when it connects, so a DNS answer that changes
    between the check and the connect is not caught (SECURITY.md, known
    limitations).
    """
    if kind not in _ALL_KNOWN_CHANNEL_KINDS:
        # Kinds contributed by an edition plugin validate themselves.
        registered = _extensions.notification_channel(kind)
        if registered is None:
            known = sorted(
                _ALL_KNOWN_CHANNEL_KINDS | set(_extensions.notification_channel_kinds())
            )
            raise HTTPException(
                status_code=422,
                detail=f"Unknown channel kind {kind!r}. Must be one of: {', '.join(known)}.",
            )
        if registered.validate is not None:
            try:
                registered.validate(config)
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
        return
    if kind == "slack":
        url = config.get("webhook_url", "")
        if not isinstance(url, str) or not url.startswith(
            "https://hooks.slack.com/services/"
        ):
            raise HTTPException(
                status_code=422,
                detail="slack channel requires webhook_url starting with "
                "https://hooks.slack.com/services/",
            )
        _check_channel_url(kind, "webhook_url", url, allow_http=False)
    elif kind == "teams":
        # Custom proxied endpoints are allowed, but only over https and only
        # to hosts the outbound policy accepts.
        _check_channel_url(
            kind, "webhook_url", config.get("webhook_url"), allow_http=False
        )
    elif kind == "discord":
        url = config.get("webhook_url", "")
        if not isinstance(url, str) or not url.startswith(
            "https://discord.com/api/webhooks/"
        ):
            raise HTTPException(
                status_code=422,
                detail="discord channel requires webhook_url starting with "
                "https://discord.com/api/webhooks/",
            )
        _check_channel_url(kind, "webhook_url", url, allow_http=False)
    elif kind == "mattermost":
        _check_channel_url(
            kind, "webhook_url", config.get("webhook_url"), allow_http=False
        )
    elif kind == "webhook":
        _check_channel_url(kind, "url", config.get("url"), allow_http=True)
    elif kind == "email":
        from netmapper.notifications import (
            check_smtp_target,
            email_recipients,
            smtp_host_port,
        )

        try:
            check_smtp_target(*smtp_host_port(config))
            # Delivery fails without a recipient, so refuse the channel now.
            email_recipients(config.get("to"))
            for key in ("smtp_from", "from", "from_address"):
                sender = config.get(key)
                if sender is None:
                    continue
                if (
                    not isinstance(sender, str)
                    or len(sender) > 320
                    or "\r" in sender
                    or "\n" in sender
                ):
                    raise ValueError(f"{key} must be one sender address")
        except ValueError as exc:
            raise HTTPException(
                status_code=422, detail=f"email channel rejected: {exc}"
            ) from exc
    elif kind == "telegram":
        bot_token = config.get("bot_token")
        if not isinstance(bot_token, str) or not re.fullmatch(
            r"\d{1,20}:[A-Za-z0-9_-]{20,200}", bot_token
        ):
            raise HTTPException(
                status_code=422,
                detail="telegram channel requires a bot_token of the form "
                "<digits>:<token>.",
            )
        chat_id = config.get("chat_id")
        if not isinstance(chat_id, (str, int)) or not str(chat_id).strip():
            raise HTTPException(
                status_code=422, detail="telegram channel requires a chat_id."
            )
    elif kind == "pagerduty":
        routing_key = config.get("routing_key", "")
        if not isinstance(routing_key, str) or len(routing_key) != 32:
            raise HTTPException(
                status_code=422,
                detail="pagerduty channel requires routing_key of exactly 32 characters.",
            )
    elif kind == "opsgenie":
        api_key = config.get("api_key", "")
        if not isinstance(api_key, str) or not api_key:
            raise HTTPException(
                status_code=422,
                detail="opsgenie channel requires a non-empty api_key.",
            )


@app.get("/notification-channels", response_model=List[NotificationChannelResponse])
async def list_notification_channels(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications:read")),
):
    """List all notification channels. Requires notifications:read permission.

    Secret-shaped config keys (passwords, webhook URLs, tokens, API keys) are
    redacted in the response. Plaintext is still available on the
    persisted row for the notification sender.
    """
    channels = db.query(NotificationChannel).order_by(NotificationChannel.id).all()
    return [_channel_response(c) for c in channels]


@app.post("/notification-channels", response_model=NotificationChannelResponse)
async def create_notification_channel(
    channel: NotificationChannelCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications:manage")),
    _csrf: None = Depends(require_csrf),
):
    """Create a notification channel. Requires notifications:manage permission.

    The ``config`` dict is persisted via the EncryptedJSON column type so any
    SMTP password / webhook URL / token is encrypted at rest. Secrets
    are also redacted in the response.

    Per-kind config validation runs before the row is persisted.
    Unknown kinds or malformed configs are rejected with HTTP 422.
    """
    # A mask value has nothing stored to stand for on create; drop it so
    # validation reports the field as missing.
    config = _redaction.merge_masked_values(channel.config, None)
    _validate_channel_config(channel.type, config)
    db_channel = NotificationChannel(
        name=channel.name,
        type=channel.type,
        is_active=channel.is_active,
        config=config,
        quiet_hours_start=channel.quiet_hours_start,
        quiet_hours_end=channel.quiet_hours_end,
    )
    db.add(db_channel)
    db.flush()
    # Audit. The full config dict is intentionally passed through the
    # write_audit redactor (password / webhook_url / token / api_key /
    # secret keys are masked) so the audit trail records WHAT was configured
    # without ever logging the actual secret value.
    write_audit(
        db,
        actor=current_user,
        action="notification_channel.create",
        target_type="notification_channel",
        target_id=db_channel.id,
        context={
            "name": db_channel.name,
            "type": db_channel.type,
            "config": config,
        },
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(db_channel)
    logger.info(
        f"➕ user={current_user.username!r} created notification "
        f"channel: {db_channel.name}"
    )
    return _channel_response(db_channel)


@app.get(
    "/notification-channels/{channel_id}",
    response_model=NotificationChannelResponse,
)
async def get_notification_channel(
    channel_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications:read")),
):
    """Get a specific notification channel (secrets redacted). Requires notifications:read permission."""
    channel = (
        db.query(NotificationChannel)
        .filter(NotificationChannel.id == channel_id)
        .first()
    )
    if not channel:
        raise HTTPException(status_code=404, detail="Notification channel not found")
    return _channel_response(channel)


@app.put(
    "/notification-channels/{channel_id}",
    response_model=NotificationChannelResponse,
)
@app.patch(
    "/notification-channels/{channel_id}",
    response_model=NotificationChannelResponse,
    include_in_schema=False,
)
async def update_notification_channel(
    channel_id: int,
    update: NotificationChannelCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications:manage")),
    _csrf: None = Depends(require_csrf),
):
    """Update a notification channel (full replacement). Requires notifications:manage permission.

    The updated ``config`` dict is re-encrypted at rest by EncryptedJSON
    and secrets are redacted in the response.

    A config value equal to the response mask (``***REDACTED***``) means
    "keep the stored value", so a client can send back what it loaded
    without overwriting secrets it never saw. PATCH is accepted as an alias
    of PUT for the web client, with the same full-replacement body.

    Per-kind config validation runs on the merged config before the row is
    modified. Unknown kinds or malformed configs are rejected with HTTP 422.
    """
    channel = (
        db.query(NotificationChannel)
        .filter(NotificationChannel.id == channel_id)
        .first()
    )
    if not channel:
        raise HTTPException(status_code=404, detail="Notification channel not found")

    stored = channel.config if channel.type == update.type else None
    config = _redaction.merge_masked_values(
        update.config, stored if isinstance(stored, dict) else None
    )
    _validate_channel_config(update.type, config)

    channel.name = update.name
    channel.type = update.type
    channel.is_active = update.is_active
    channel.config = config
    channel.quiet_hours_start = update.quiet_hours_start
    channel.quiet_hours_end = update.quiet_hours_end
    write_audit(
        db,
        actor=current_user,
        action="notification_channel.update",
        target_type="notification_channel",
        target_id=channel.id,
        context={
            "name": channel.name,
            "type": channel.type,
            "config": config,
        },
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(channel)
    logger.info(
        f"📝 user={current_user.username!r} updated notification "
        f"channel id={log_safe(channel_id)} ({log_safe(channel.name)})"
    )
    return _channel_response(channel)


@app.delete("/notification-channels/{channel_id}")
async def delete_notification_channel(
    channel_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications:manage")),
    _csrf: None = Depends(require_csrf),
):
    """Delete a notification channel. Requires notifications:manage permission."""
    channel = (
        db.query(NotificationChannel)
        .filter(NotificationChannel.id == channel_id)
        .first()
    )
    if not channel:
        raise HTTPException(status_code=404, detail="Notification channel not found")

    deleted_name = channel.name
    deleted_type = channel.type
    db.delete(channel)
    write_audit(
        db,
        actor=current_user,
        action="notification_channel.delete",
        target_type="notification_channel",
        target_id=channel_id,
        context={"name": deleted_name, "type": deleted_type},
        request_ip=_request_ip(request),
    )
    db.commit()
    logger.info(
        f"🗑️ user={current_user.username!r} deleted notification "
        f"channel id={log_safe(channel_id)} ({log_safe(deleted_name)})"
    )
    return {"message": "Notification channel deleted successfully"}


# Fixed content for POST /notification-channels/{id}/test. The caller cannot
# choose the subject or body, so the endpoint cannot be used to send
# arbitrary messages through a stored channel.
_NOTIFICATION_TEST_SUBJECT = "NETMapper test notification"
_NOTIFICATION_TEST_MESSAGE = (
    "This is a test message from NETMapper. "
    "If you see this, the channel is configured correctly."
)
# Per client IP, across all channels.
_NOTIFICATION_TEST_RATE_LIMIT = "10/minute"


@app.post(
    "/notification-channels/{channel_id}/test",
    response_model=NotificationTestResponse,
)
@_auth_limiter.limit(_NOTIFICATION_TEST_RATE_LIMIT)
async def test_notification_channel(
    channel_id: int,
    request: Request,
    body: Optional[NotificationTestRequest] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("notifications:manage")),
    _csrf: None = Depends(require_csrf),
):
    """Send a fixed test notification through a configured channel.

    Requires notifications:manage: the call makes a live outbound request
    with the channel's stored credentials. The subject and message are
    fixed; a ``subject`` or ``message`` in the body is ignored (the body
    model is kept so older clients still validate). Rate limited per client
    IP (``_NOTIFICATION_TEST_RATE_LIMIT``).

    Returns HTTP 200 in both delivered=true and delivered=false cases so the
    caller can distinguish a delivery failure from a configuration error.

    Status codes:
      200 - handler ran; check ``delivered`` field for success/failure.
      401 - missing or invalid auth token.
      403 - caller lacks notifications:manage.
      404 - no channel with that id.
      422 - channel is disabled (is_active=False) or type has no registered handler.
      429 - rate limit reached.
    """
    channel = (
        db.query(NotificationChannel)
        .filter(NotificationChannel.id == channel_id)
        .first()
    )
    if not channel:
        raise HTTPException(status_code=404, detail="Notification channel not found")

    if not channel.is_active:
        raise HTTPException(
            status_code=422,
            detail="Channel is disabled; enable it before sending a test notification.",
        )

    # Validate that a handler exists for this channel type before making any
    # network call. This mirrors the handler dict in NotificationService so
    # an unknown type surfaces immediately as a config error (422) rather
    # than a silent False delivery.
    _known_types = {
        "email",
        "webhook",
        "slack",
        "teams",
        "telegram",
        "discord",
        "mattermost",
        "pagerduty",
        "opsgenie",
    }
    if channel.type not in _known_types:
        raise HTTPException(
            status_code=422,
            detail=f"Channel type {channel.type!r} has no registered handler.",
        )

    delivered = await NotificationService.send_notification(
        channel_type=channel.type,
        config=channel.config or {},
        subject=_NOTIFICATION_TEST_SUBJECT,
        message=_NOTIFICATION_TEST_MESSAGE,
    )

    write_audit(
        db,
        actor=current_user,
        action="notification_channel.test",
        target_type="notification_channel",
        target_id=channel.id,
        context={
            "name": channel.name,
            "type": channel.type,
            "delivered": delivered,
        },
        request_ip=_request_ip(request),
    )
    db.commit()

    logger.info(
        "user=%r sent test notification via channel id=%s (%s) delivered=%s",
        current_user.username,
        log_safe(channel_id),
        log_safe(channel.type),
        delivered,
    )
    return NotificationTestResponse(
        delivered=delivered,
        channel_type=channel.type,
        channel_name=channel.name,
    )


# ============================================
# Alert Rule Endpoints
# ============================================


@app.get("/alert-rules", response_model=List[AlertRuleResponse])
async def list_alert_rules(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("alert_rules:read")),
):
    """List all alert rules. Requires alert_rules:read permission."""
    return db.query(AlertRule).order_by(AlertRule.id).all()


@app.post("/alert-rules", response_model=AlertRuleResponse)
async def create_alert_rule(
    rule: AlertRuleCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("alert_rules:write")),
    _csrf: None = Depends(require_csrf),
):
    """Create an alert rule. Requires alert_rules:write permission.

    ``alert_type`` must be a supported type or alias (see
    ``GET /alert-rule-types``); other values return 422.
    """
    _check_alert_type(rule.alert_type)
    db_rule = AlertRule(
        name=rule.name,
        description=rule.description,
        alert_type=rule.alert_type,
        severity=rule.severity,
        is_active=rule.is_active,
        notification_channel_ids=rule.notification_channel_ids,
        conditions=rule.conditions,
        throttle_per_minute=rule.throttle_per_minute,
    )
    db.add(db_rule)
    db.flush()
    write_audit(
        db,
        actor=current_user,
        action="alert_rule.create",
        target_type="alert_rule",
        target_id=db_rule.id,
        context={
            "name": db_rule.name,
            "alert_type": db_rule.alert_type,
            "severity": db_rule.severity,
        },
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(db_rule)
    logger.info(f"user={current_user.username!r} created alert rule: {db_rule.name}")
    return db_rule


@app.get("/alert-rules/{rule_id}", response_model=AlertRuleResponse)
async def get_alert_rule(
    rule_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("alert_rules:read")),
):
    """Get a specific alert rule. Requires alert_rules:read permission."""
    rule = db.query(AlertRule).filter(AlertRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Alert rule not found")
    return rule


@app.put("/alert-rules/{rule_id}", response_model=AlertRuleResponse)
async def update_alert_rule(
    rule_id: int,
    update: AlertRuleCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("alert_rules:write")),
    _csrf: None = Depends(require_csrf),
):
    """Update an alert rule (full replacement). Requires alert_rules:write permission."""
    rule = db.query(AlertRule).filter(AlertRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Alert rule not found")
    _check_alert_type(update.alert_type, current=rule.alert_type)

    rule.name = update.name
    rule.description = update.description
    rule.alert_type = update.alert_type
    rule.severity = update.severity
    rule.is_active = update.is_active
    rule.notification_channel_ids = update.notification_channel_ids
    rule.conditions = update.conditions
    rule.throttle_per_minute = update.throttle_per_minute
    write_audit(
        db,
        actor=current_user,
        action="alert_rule.update",
        target_type="alert_rule",
        target_id=rule.id,
        context={
            "name": rule.name,
            "alert_type": rule.alert_type,
            "severity": rule.severity,
        },
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(rule)
    logger.info(
        f"📝 user={current_user.username!r} updated alert rule "
        f"id={log_safe(rule_id)} ({log_safe(rule.name)})"
    )
    return rule


_VALID_SEVERITIES = {"info", "warning", "critical"}


class AlertRulePatch(BaseModel):
    """Partial update body for PATCH /alert-rules/{id}.

    All fields are optional; only present fields are updated.
    ``throttle_per_minute`` >= 1 is enforced when present.
    ``severity`` must be one of info / warning / critical when present.
    """

    name: Optional[str] = None
    description: Optional[str] = None
    alert_type: Optional[str] = None
    severity: Optional[str] = None
    is_active: Optional[bool] = None
    notification_channel_ids: Optional[List[int]] = None
    conditions: Optional[Dict[str, Any]] = None
    throttle_per_minute: Optional[int] = Field(default=None, ge=1)

    model_config = ConfigDict(extra="forbid")


@app.patch("/alert-rules/{rule_id}", response_model=AlertRuleResponse)
async def patch_alert_rule(
    rule_id: int,
    patch: AlertRulePatch,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("alert_rules:write")),
    _csrf: None = Depends(require_csrf),
):
    """Partial update of an alert rule. Requires alert_rules:write permission.

    Only fields present in the request body are updated. Absent fields are
    left unchanged. Validates severity and throttle_per_minute when present.
    Writes an audit log row on success.
    """
    rule = db.query(AlertRule).filter(AlertRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Alert rule not found")

    if patch.severity is not None and patch.severity not in _VALID_SEVERITIES:
        raise HTTPException(
            status_code=422,
            detail=f"severity must be one of {sorted(_VALID_SEVERITIES)}",
        )
    if patch.alert_type is not None:
        _check_alert_type(patch.alert_type, current=rule.alert_type)

    changed: Dict[str, Any] = {}
    if patch.name is not None:
        rule.name = patch.name
        changed["name"] = patch.name
    if patch.description is not None:
        rule.description = patch.description
        changed["description"] = patch.description
    if patch.alert_type is not None:
        rule.alert_type = patch.alert_type
        changed["alert_type"] = patch.alert_type
    if patch.severity is not None:
        rule.severity = patch.severity
        changed["severity"] = patch.severity
    if patch.is_active is not None:
        rule.is_active = patch.is_active
        changed["is_active"] = patch.is_active
    if patch.notification_channel_ids is not None:
        rule.notification_channel_ids = patch.notification_channel_ids
        changed["notification_channel_ids"] = patch.notification_channel_ids
    if patch.conditions is not None:
        rule.conditions = patch.conditions
        changed["conditions"] = patch.conditions
    if patch.throttle_per_minute is not None:
        rule.throttle_per_minute = patch.throttle_per_minute
        changed["throttle_per_minute"] = patch.throttle_per_minute

    write_audit(
        db,
        actor=current_user,
        action="alert_rule.patch",
        target_type="alert_rule",
        target_id=rule.id,
        context={"name": rule.name, "changes": changed},
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(rule)
    logger.info(
        "user=%r patched alert rule id=%s changes=%s",
        current_user.username,
        log_safe(rule_id),
        log_safe(repr(changed)),
    )
    return rule


class AlertRuleTestResponse(BaseModel):
    """Response for POST /alert-rules/{id}/test."""

    fired: bool
    channels: List[Dict[str, Any]]

    model_config = ConfigDict(from_attributes=False)


@app.post("/alert-rules/{rule_id}/test", response_model=AlertRuleTestResponse)
async def test_alert_rule(
    rule_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _csrf: None = Depends(require_csrf),
):
    """Fire a synthetic test alert for an alert rule.

    Any authenticated user may call this (same as the test-channel endpoint).
    Builds a synthetic Alert payload matching the rule's alert_type and
    severity, runs it through the rule -> channel pipeline (throttle +
    quiet-hours + AlertDelivery), and returns per-channel delivery status.

    Status codes:
      200 - test fired (check ``fired`` and ``channels`` for outcomes).
      404 - rule not found.
      422 - rule has no notification_channel_ids configured.
    """
    rule = db.query(AlertRule).filter(AlertRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Alert rule not found")

    channel_ids: List[int] = rule.notification_channel_ids or []
    if not channel_ids:
        raise HTTPException(
            status_code=422,
            detail="Alert rule has no notification channels configured",
        )

    # Build a synthetic Alert row (not persisted; only alert_id matters).
    synthetic_alert = Alert(
        alert_rule_id=rule.id,
        alert_type=rule.alert_type,
        severity=rule.severity,
        title=f"[TEST] {rule.name}",
        message=(
            f"This is a synthetic test alert fired via POST /alert-rules/{rule_id}/test."
        ),
        context={"why": _alert_why.why_for_rule_test(rule.id, rule.name)},
        is_acknowledged=False,
    )
    db.add(synthetic_alert)
    db.flush()  # Obtain synthetic_alert.id for AlertDelivery FK

    channels = (
        db.query(NotificationChannel)
        .filter(NotificationChannel.id.in_(channel_ids))
        .all()
    )

    channel_results: List[Dict[str, Any]] = []
    from netmapper.notifications import NotificationService as _NS

    for channel in channels:
        delivered = await _NS.dispatch_alert(
            alert_id=synthetic_alert.id,
            channel=channel,
            config=channel.config or {},
            subject=synthetic_alert.title,
            message=synthetic_alert.message,
            context=_alert_why.attach_why(
                {"rule_id": rule.id, "rule_name": rule.name, "test": True},
                synthetic_alert.context["why"],
            ),
            rule_id=rule.id,
            throttle_per_minute=rule.throttle_per_minute,
            db=db,
            severity=synthetic_alert.severity,
        )
        channel_results.append(
            {
                "id": channel.id,
                "name": channel.name,
                "delivery_status": "delivered" if delivered else "failed",
            }
        )

    any_delivered = any(c["delivery_status"] == "delivered" for c in channel_results)

    write_audit(
        db,
        actor=current_user,
        action="alert_rule.test_fire",
        target_type="alert_rule",
        target_id=rule.id,
        context={
            "name": rule.name,
            "alert_type": rule.alert_type,
            "channels": [c["id"] for c in channel_results],
            "any_delivered": any_delivered,
        },
        request_ip=_request_ip(request),
    )
    db.commit()

    logger.info(
        "user=%r test-fired alert rule id=%s (%s) delivered=%s",
        current_user.username,
        log_safe(rule_id),
        log_safe(rule.name),
        any_delivered,
    )
    return AlertRuleTestResponse(fired=any_delivered, channels=channel_results)


class AlertRuleDryRunChannel(BaseModel):
    """Per-channel verdict from POST /alert-rules/{id}/dry-run."""

    channel_id: int
    channel_name: Optional[str]
    channel_type: Optional[str]
    would_fire: bool
    suppressed_by: List[str]

    model_config = ConfigDict(from_attributes=False)


class AlertRuleDryRunResponse(BaseModel):
    """Response shape for POST /alert-rules/{id}/dry-run."""

    rule_id: int
    rule_active: bool
    channels: List[AlertRuleDryRunChannel]
    would_fire_count: int
    suppressed_count: int

    model_config = ConfigDict(from_attributes=False)


@app.post(
    "/alert-rules/{rule_id}/dry-run",
    response_model=AlertRuleDryRunResponse,
    tags=["alerts"],
    summary="Predict which channels would fire for a rule without sending",
)
async def dry_run_alert_rule(
    rule_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("alert_rules:read")),
):
    """Predict, without sending anything, what would happen if this rule fired now.

    Walks the rule's notification_channel_ids and reports per-channel
    whether the dispatch would have been delivered or which guards
    (rule_inactive, channel_missing, channel_inactive, throttled,
    quiet_hours, rate_capped) would have suppressed it. Reads the live
    in-process throttle counters and the live org rate-cap counter
    WITHOUT mutating them - calling dry-run never affects subsequent
    real dispatches.

    Status codes:
      200 - dry-run completed (see per-channel suppressed_by lists).
      404 - rule not found.

    Read-only - no CSRF required. ``alert_rules:read`` permission gates it.
    """
    rule = db.query(AlertRule).filter(AlertRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Alert rule not found")

    channel_ids = list(rule.notification_channel_ids or [])
    channels = (
        db.query(NotificationChannel)
        .filter(NotificationChannel.id.in_(channel_ids))
        .all()
        if channel_ids
        else []
    )

    # Resolve the live org rate cap so the dry-run honours it.
    org_row = db.query(OrganizationSettings).filter_by(id=1).first()
    org_cap = (org_row.notifications_per_hour_cap if org_row else 0) or 0

    from netmapper.notifications import dry_run_rule as _dry_run_rule  # late import

    verdict = _dry_run_rule(rule, channels, org_cap=org_cap)
    return AlertRuleDryRunResponse(**verdict)


@app.delete("/alert-rules/{rule_id}")
async def delete_alert_rule(
    rule_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("alert_rules:write")),
    _csrf: None = Depends(require_csrf),
):
    """Delete an alert rule. Requires alert_rules:write permission."""
    rule = db.query(AlertRule).filter(AlertRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Alert rule not found")

    deleted_name = rule.name
    deleted_type = rule.alert_type
    db.delete(rule)
    write_audit(
        db,
        actor=current_user,
        action="alert_rule.delete",
        target_type="alert_rule",
        target_id=rule_id,
        context={"name": deleted_name, "alert_type": deleted_type},
        request_ip=_request_ip(request),
    )
    db.commit()
    logger.info(
        f"🗑️ user={current_user.username!r} deleted alert rule "
        f"id={log_safe(rule_id)} ({log_safe(deleted_name)})"
    )
    return {"message": "Alert rule deleted successfully"}


# ============================================
# Alert Endpoints
# ============================================


@app.get("/alerts", response_model=List[AlertResponse])
async def list_alerts(
    alert_type: Optional[str] = None,
    severity: Optional[str] = None,
    is_acknowledged: Optional[bool] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("alerts:read")),
):
    """List alerts, newest first, with optional filters. Requires alerts:read permission."""
    query = db.query(Alert)
    if alert_type is not None:
        query = query.filter(Alert.alert_type == alert_type)
    if severity is not None:
        query = query.filter(Alert.severity == severity)
    if is_acknowledged is not None:
        query = query.filter(Alert.is_acknowledged.is_(is_acknowledged))
    return query.order_by(Alert.created_at.desc()).all()


@app.get("/alerts/{alert_id}", response_model=AlertResponse)
async def get_alert(
    alert_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("alerts:read")),
):
    """Get a specific alert. Requires alerts:read permission."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@app.post("/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(
    alert_id: int,
    request: Request,
    acknowledged_by: Optional[str] = None,  # deprecated; see below
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("alerts:acknowledge")),
    _csrf: None = Depends(require_csrf),
):
    """Acknowledge an alert. Requires alerts:acknowledge permission.

    Identity-spoof protection: the recorded acknowledger is ALWAYS the
    authenticated ``current_user.username``. The legacy ``acknowledged_by``
    query parameter is accepted (so existing clients like Alerts.tsx that
    still send ``?acknowledged_by=web-ui`` don't get a 422), but it is
    intentionally ignored and a warning is emitted if it ever differs from
    the authenticated user. The param will be removed in a future release.
    """
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    if acknowledged_by and acknowledged_by != current_user.username:
        # Never let a client choose the recorded identity. Audit-log the
        # attempt so a deliberate spoof is traceable.
        logger.warning(
            "Ack: ignoring client-supplied acknowledged_by=%r; recording "
            "authenticated user %r for alert id=%s",
            log_safe(acknowledged_by),
            current_user.username,
            log_safe(alert_id),
        )

    ack_name = current_user.username
    # Capture fields before commit so they are available for PagerDuty resolve.
    _alert_rule_id = alert.alert_rule_id
    _alert_device_id = getattr(alert, "device_id", None)
    _alert_severity = alert.severity
    _alert_title = alert.title
    _alert_message = alert.message
    _alert_context = alert.context

    alert.is_acknowledged = True
    alert.acknowledged_at = datetime.now(timezone.utc)
    alert.acknowledged_by = ack_name
    write_audit(
        db,
        actor=current_user,
        action="alert.acknowledge",
        target_type="alert",
        target_id=alert.id,
        context={
            "alert_type": alert.alert_type,
            "severity": alert.severity,
        },
        request_ip=_request_ip(request),
    )
    db.commit()
    logger.info(
        f"✅ user={current_user.username!r} acknowledged alert "
        f"id={log_safe(alert_id)} (recorded as {ack_name!r})"
    )

    # PagerDuty auto-resolve on ack.
    # For every active PagerDuty channel, send a "resolve" event.  The
    # dedup_key format mirrors the trigger path: "<rule_id>:<target_id>"
    # where rule_id = alert.alert_rule_id (or "0") and target_id =
    # alert.device_id (or "0").  This ensures PagerDuty auto-closes the
    # on-call incident opened by the original trigger.
    # Failures are logged and swallowed - a broken PagerDuty connection
    # must not cause the ack to return 500.
    try:
        from netmapper.notifications import NotificationService as _NS

        pd_channels = (
            db.query(NotificationChannel)
            .filter(
                NotificationChannel.type == "pagerduty",
                NotificationChannel.is_active.is_(True),
            )
            .all()
        )
        for _pd_ch in pd_channels:
            try:
                await _NS.send_pagerduty(
                    config=_pd_ch.config or {},
                    subject=_alert_title,
                    message=_alert_message,
                    context=_alert_context,
                    severity=_alert_severity,
                    event_action="resolve",
                    rule_id=_alert_rule_id,
                    target_id=_alert_device_id,
                )
            except Exception as _pd_exc:  # noqa: BLE001
                logger.warning(
                    "PagerDuty resolve failed for channel id=%s alert id=%s: %s",
                    _pd_ch.id,
                    log_safe(alert_id),
                    log_safe(_pd_exc),
                )
    except Exception as _pd_outer_exc:  # noqa: BLE001
        logger.warning(
            "PagerDuty resolve outer error for alert id=%s: %s",
            log_safe(alert_id),
            log_safe(_pd_outer_exc),
        )

    return {"message": f"Alert acknowledged by {ack_name}"}


@app.delete("/alerts/{alert_id}")
async def delete_alert(
    alert_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("alerts:write")),
    _csrf: None = Depends(require_csrf),
):
    """Delete an alert. Requires alerts:write permission."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    deleted_type = alert.alert_type
    deleted_severity = alert.severity
    db.delete(alert)
    write_audit(
        db,
        actor=current_user,
        action="alert.delete",
        target_type="alert",
        target_id=alert_id,
        context={"alert_type": deleted_type, "severity": deleted_severity},
        request_ip=_request_ip(request),
    )
    db.commit()
    logger.info(
        f"🗑️ user={current_user.username!r} deleted alert id={log_safe(alert_id)}"
    )
    return {"message": "Alert deleted successfully"}


# ============================================
# Scheduler Endpoints
# ============================================


class ScanScheduleCreate(BaseModel):
    """Request: create-or-replace a scan schedule.

    ``target_all_switches=True`` creates an all-switches schedule
    (``switch_id`` must be omitted / null). ``target_all_switches=False``
    (default) creates a per-switch schedule (``switch_id`` required).

    XOR rule (Pydantic model_validator):
      target_all_switches=True  + switch_id != None  -> 422
      target_all_switches=False + switch_id == None  -> 422 (switch_id required)
    """

    switch_id: Optional[int] = None
    interval_seconds: int
    enabled: bool = True
    target_all_switches: bool = False

    @model_validator(mode="after")
    def _validate_target_xor(self) -> "ScanScheduleCreate":
        if self.target_all_switches and self.switch_id is not None:
            raise ValueError("switch_id must be null when target_all_switches is true")
        if not self.target_all_switches and self.switch_id is None:
            raise ValueError("switch_id is required when target_all_switches is false")
        return self


class ScanScheduleUpdate(BaseModel):
    """Request: update an existing schedule (PUT keyed on schedule id).

    Fields are optional so a caller can flip ``enabled`` without resending
    ``interval_seconds`` (and vice versa); at least one must be present or
    the update is a no-op and a 400 is returned.

    ``target_all_switches`` can be flipped. If flipping to True,
    ``switch_id`` is ignored (set to null server-side). If flipping to False,
    a ``switch_id`` must be provided.
    """

    interval_seconds: Optional[int] = None
    enabled: Optional[bool] = None
    target_all_switches: Optional[bool] = None
    switch_id: Optional[int] = None


class ScanScheduleResponse(BaseModel):
    id: int
    switch_id: Optional[int] = None  # None when target_all_switches=True
    interval_seconds: int
    enabled: bool
    target_all_switches: bool = False
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ScanHistoryResponse(BaseModel):
    id: int
    scan_id: int
    started_at: datetime
    completed_at: Optional[datetime] = None
    status: str
    trigger: str
    switch_count: Optional[int] = None
    device_count: Optional[int] = None
    error_message: Optional[str] = None
    # The switches in scope (sorted ids), or None for all active switches.
    switch_ids: Optional[List[int]] = None

    model_config = ConfigDict(from_attributes=True)


_SCHEDULE_MIN_INTERVAL = scan_scheduler.MIN_INTERVAL_SECONDS


def _validate_interval(seconds: int) -> None:
    """Reject sub-minute intervals from the API layer.

    Mirrors the scheduler's own floor. We reject at the edge so a bad
    request is a clear 422 instead of a silent "scheduler ignored your
    interval" surprise.
    """
    if seconds < _SCHEDULE_MIN_INTERVAL:
        raise HTTPException(
            status_code=422,
            detail=(
                f"interval_seconds must be >= {_SCHEDULE_MIN_INTERVAL} "
                f"(got {seconds})"
            ),
        )


@app.get("/scan-schedules", response_model=List[ScanScheduleResponse])
async def list_scan_schedules(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("schedules:read")),
):
    """List all scheduled scans, newest-first by created_at. Requires schedules:read permission."""
    return db.query(ScanSchedule).order_by(ScanSchedule.created_at.desc()).all()


@app.post("/scan-schedules", response_model=ScanScheduleResponse)
async def create_scan_schedule(
    payload: ScanScheduleCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("schedules:manage")),
    _csrf: None = Depends(require_csrf),
):
    """Create-or-replace a scan schedule. Requires schedules:manage permission.

    ``target_all_switches=True`` creates a schedule that fires
    against ALL active switches on each tick (``switch_id`` must be null).
    ``target_all_switches=False`` (default) creates a per-switch schedule.

    For per-switch schedules the endpoint upserts (UNIQUE on switch_id):
    if a schedule for that switch exists we update it in-place.
    For all-switches schedules a new row is always inserted.
    """
    _validate_interval(payload.interval_seconds)

    if payload.target_all_switches:
        # All-switches schedule: no switch lookup, always a new row.
        schedule = ScanSchedule(
            switch_id=None,
            target_all_switches=True,
            interval_seconds=payload.interval_seconds,
            enabled=payload.enabled,
        )
        db.add(schedule)
        db.flush()
    else:
        # Per-switch schedule: validate switch exists, upsert.
        switch = db.query(Switch).filter(Switch.id == payload.switch_id).first()
        if not switch:
            raise HTTPException(status_code=404, detail="Switch not found")

        existing = (
            db.query(ScanSchedule)
            .filter(ScanSchedule.switch_id == payload.switch_id)
            .first()
        )
        if existing:
            existing.interval_seconds = payload.interval_seconds
            existing.enabled = payload.enabled
            existing.target_all_switches = False
            schedule = existing
        else:
            schedule = ScanSchedule(
                switch_id=payload.switch_id,
                target_all_switches=False,
                interval_seconds=payload.interval_seconds,
                enabled=payload.enabled,
            )
            db.add(schedule)
        db.flush()

    write_audit(
        db,
        actor=current_user,
        action="scan_schedule.create",
        target_type="scan_schedule",
        target_id=schedule.id,
        context={
            "switch_id": payload.switch_id,
            "interval_seconds": payload.interval_seconds,
            "enabled": payload.enabled,
            "target_all_switches": payload.target_all_switches,
        },
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(schedule)

    # Reflect in the live scheduler. Both register_* functions are no-ops when
    # the scheduler isn't started (NETMAPPER_SCHEDULER_ENABLED=false) so
    # tests / dev sandboxes are unaffected.
    if schedule.enabled:
        if schedule.target_all_switches:
            scan_scheduler.register_all_switches(schedule.id, schedule.interval_seconds)
        elif schedule.switch_id is not None:
            scan_scheduler.register_switch(
                schedule.switch_id, schedule.interval_seconds
            )
    else:
        if schedule.target_all_switches:
            scan_scheduler.unregister_all_switches(schedule.id)
        elif schedule.switch_id is not None:
            scan_scheduler.unregister_switch(schedule.switch_id)
    return schedule


@app.put("/scan-schedules/{switch_id}", response_model=ScanScheduleResponse)
async def update_scan_schedule(
    switch_id: int,
    payload: ScanScheduleUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("schedules:manage")),
    _csrf: None = Depends(require_csrf),
):
    """Update an existing per-switch scan schedule (keyed on switch_id). Requires schedules:manage permission.

    Also accepts ``target_all_switches`` + ``switch_id`` for
    transitioning a per-switch schedule to an all-switches schedule or vice
    versa. For all-switches schedules use PATCH /scan-schedules/{id} instead.
    """
    if (
        payload.interval_seconds is None
        and payload.enabled is None
        and payload.target_all_switches is None
    ):
        raise HTTPException(
            status_code=400,
            detail="At least one of interval_seconds, enabled, or target_all_switches must be set",
        )
    if payload.interval_seconds is not None:
        _validate_interval(payload.interval_seconds)

    schedule = (
        db.query(ScanSchedule).filter(ScanSchedule.switch_id == switch_id).first()
    )
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")

    if payload.interval_seconds is not None:
        schedule.interval_seconds = payload.interval_seconds
    if payload.enabled is not None:
        schedule.enabled = payload.enabled
    if payload.target_all_switches is not None:
        if payload.target_all_switches:
            # Flip to all-switches: clear switch_id.
            schedule.target_all_switches = True
            schedule.switch_id = None
        else:
            # Flip to per-switch: switch_id required in payload.
            if payload.switch_id is None:
                raise HTTPException(
                    status_code=422,
                    detail="switch_id is required when setting target_all_switches=false",
                )
            schedule.target_all_switches = False
            schedule.switch_id = payload.switch_id

    write_audit(
        db,
        actor=current_user,
        action="scan_schedule.update",
        target_type="scan_schedule",
        target_id=schedule.id,
        context={
            "switch_id": schedule.switch_id,
            "interval_seconds": schedule.interval_seconds,
            "enabled": schedule.enabled,
            "target_all_switches": schedule.target_all_switches,
        },
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(schedule)

    if schedule.enabled:
        if schedule.target_all_switches:
            scan_scheduler.register_all_switches(schedule.id, schedule.interval_seconds)
        elif schedule.switch_id is not None:
            scan_scheduler.register_switch(
                schedule.switch_id, schedule.interval_seconds
            )
    else:
        if schedule.target_all_switches:
            scan_scheduler.unregister_all_switches(schedule.id)
        elif schedule.switch_id is not None:
            scan_scheduler.unregister_switch(schedule.switch_id)
    return schedule


@app.patch("/scan-schedules/{schedule_id}", response_model=ScanScheduleResponse)
async def patch_scan_schedule(
    schedule_id: int,
    payload: ScanScheduleUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("schedules:manage")),
    _csrf: None = Depends(require_csrf),
):
    """Partial-update a scan schedule by schedule PK. Requires schedules:manage permission.

    Unlike PUT /scan-schedules/{switch_id} (keyed on the switch), this endpoint
    uses the schedule's own primary key so it works for both per-switch and
    all-switches schedules (all-switches schedules have switch_id=NULL and
    therefore cannot be addressed by the PUT endpoint).
    """
    if (
        payload.interval_seconds is None
        and payload.enabled is None
        and payload.target_all_switches is None
    ):
        raise HTTPException(
            status_code=400,
            detail="At least one of interval_seconds, enabled, or target_all_switches must be set",
        )
    if payload.interval_seconds is not None:
        _validate_interval(payload.interval_seconds)

    schedule = db.query(ScanSchedule).filter(ScanSchedule.id == schedule_id).first()
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")

    if payload.interval_seconds is not None:
        schedule.interval_seconds = payload.interval_seconds
    if payload.enabled is not None:
        schedule.enabled = payload.enabled
    if payload.target_all_switches is not None:
        if payload.target_all_switches:
            schedule.target_all_switches = True
            schedule.switch_id = None
        else:
            if payload.switch_id is None and schedule.switch_id is None:
                raise HTTPException(
                    status_code=422,
                    detail="switch_id is required when setting target_all_switches=false on a schedule that has no switch_id",
                )
            schedule.target_all_switches = False
            if payload.switch_id is not None:
                schedule.switch_id = payload.switch_id
    elif payload.switch_id is not None:
        # Updating switch_id without touching target_all_switches.
        if schedule.target_all_switches:
            raise HTTPException(
                status_code=422,
                detail="Cannot set switch_id on a target_all_switches=true schedule; set target_all_switches=false first",
            )
        schedule.switch_id = payload.switch_id

    write_audit(
        db,
        actor=current_user,
        action="scan_schedule.update",
        target_type="scan_schedule",
        target_id=schedule.id,
        context={
            "switch_id": schedule.switch_id,
            "interval_seconds": schedule.interval_seconds,
            "enabled": schedule.enabled,
            "target_all_switches": schedule.target_all_switches,
        },
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(schedule)

    if schedule.enabled:
        if schedule.target_all_switches:
            scan_scheduler.register_all_switches(schedule.id, schedule.interval_seconds)
        elif schedule.switch_id is not None:
            scan_scheduler.register_switch(
                schedule.switch_id, schedule.interval_seconds
            )
    else:
        if schedule.target_all_switches:
            scan_scheduler.unregister_all_switches(schedule.id)
        elif schedule.switch_id is not None:
            scan_scheduler.unregister_switch(schedule.switch_id)
    return schedule


@app.delete("/scan-schedules/{path_id}")
async def delete_scan_schedule(
    path_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("schedules:manage")),
    _csrf: None = Depends(require_csrf),
):
    """Delete a scan schedule. Requires schedules:manage permission.

    ``path_id`` is resolved as either ``ScanSchedule.switch_id``
    (per-switch lookup) or ``ScanSchedule.id`` (schedule PK
    lookup, required for all-switches schedules whose switch_id is NULL).
    The per-switch lookup is tried first so callers that pass a switch id
    keep working.
    """
    schedule = db.query(ScanSchedule).filter(ScanSchedule.switch_id == path_id).first()
    if schedule is None:
        # Fallback: try schedule PK lookup (all-switches schedules).
        schedule = db.query(ScanSchedule).filter(ScanSchedule.id == path_id).first()
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")

    deleted_interval = schedule.interval_seconds
    deleted_target_all = schedule.target_all_switches
    deleted_schedule_id = schedule.id
    deleted_switch_id = schedule.switch_id
    db.delete(schedule)
    write_audit(
        db,
        actor=current_user,
        action="scan_schedule.delete",
        target_type="scan_schedule",
        target_id=deleted_schedule_id,
        context={
            "switch_id": deleted_switch_id,
            "interval_seconds": deleted_interval,
            "target_all_switches": deleted_target_all,
        },
        request_ip=_request_ip(request),
    )
    db.commit()

    if deleted_target_all:
        scan_scheduler.unregister_all_switches(deleted_schedule_id)
    elif deleted_switch_id is not None:
        scan_scheduler.unregister_switch(deleted_switch_id)
    return {"message": "Scan schedule deleted successfully"}


@app.get("/scan-history", response_model=List[ScanHistoryResponse])
async def list_scan_history(
    switch_id: Optional[int] = None,  # reserved; ScanHistory has no per-switch rows yet
    status: Optional[str] = None,
    trigger: Optional[str] = None,
    since: Optional[str] = Query(
        None, description="Only history rows with started_at >= this datetime"
    ),
    until: Optional[str] = Query(
        None, description="Only history rows with started_at < this datetime"
    ),
    limit: int = Query(100, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("devices:read")),
):
    """List scan-history rows, newest-first. Requires ``devices:read``, the
    same permission as the scan diff (``GET /scans/{a}/diff/{b}``) that
    this list feeds.

    ``switch_id`` is accepted but currently ignored: ScanHistory is a
    per-invocation table, not per-switch.
    """
    _ = switch_id  # silence linter; kept in the signature for API stability
    # naive parity with DB column - parse string params to naive datetimes.
    since_dt = _parse_dt_param(since)
    until_dt = _parse_dt_param(until)
    query = db.query(ScanHistory)
    if status is not None:
        query = query.filter(ScanHistory.status == status)
    if trigger is not None:
        query = query.filter(ScanHistory.trigger == trigger)
    if since_dt is not None:
        query = query.filter(ScanHistory.started_at >= since_dt)
    if until_dt is not None:
        query = query.filter(ScanHistory.started_at < until_dt)
    return (
        query.order_by(ScanHistory.started_at.desc(), ScanHistory.id.desc())
        .limit(limit)
        .all()
    )


# ============================================
# Audit Log Endpoint
# ============================================


class AuditLogResponse(BaseModel):
    """Read model for AuditLog rows.

    All columns of the persisted row are surfaced verbatim. Secrets are
    NEVER in the persisted ``context`` (the writer redacts before save) so
    we do not have to apply a second redaction layer at read time.
    """

    id: int
    actor_username: Optional[str] = None
    actor_id: Optional[int] = None
    action: str
    target_type: Optional[str] = None
    target_id: Optional[str] = None
    context: Optional[Dict[str, Any]] = None
    occurred_at: datetime
    request_ip: Optional[str] = None
    # Id of the API token that authenticated the request; null for a web
    # session, a system job or a row written before 0.2.0.
    api_token_id: Optional[int] = None

    model_config = ConfigDict(from_attributes=True)


def _audit_token_labels(db: Session, rows: List[AuditLog]) -> Dict[int, ApiToken]:
    """Load the API tokens named by ``rows`` in one query, keyed by id.

    A token row that no longer exists (its user was deleted) is missing
    from the result; the caller then shows only the id.
    """
    ids = {r.api_token_id for r in rows if r.api_token_id is not None}
    if not ids:
        return {}
    tokens = db.query(ApiToken).filter(ApiToken.id.in_(ids)).all()
    return {t.id: t for t in tokens}


@app.get("/audit-log", response_model=List[AuditLogResponse])
async def list_audit_log(
    actor_username: Optional[str] = None,
    action: Optional[str] = None,
    target_type: Optional[str] = None,
    target_id: Optional[str] = None,
    since: Optional[datetime] = Query(
        None, description="Only events with occurred_at >= this ISO datetime"
    ),
    until: Optional[datetime] = Query(
        None, description="Only events with occurred_at < this ISO datetime"
    ),
    limit: int = Query(100, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """List audit log entries, newest-first. Admin-only.

    Filters AND together. ``until`` is an exclusive upper bound so the
    canonical "last hour" form is ``since=<now-1h>`` with no ``until``.
    ``limit`` is capped at 1000 to keep this endpoint from being a denial
    vector against a long-lived deployment's audit table.
    """
    query = db.query(AuditLog)
    if actor_username is not None:
        query = query.filter(AuditLog.actor_username == actor_username)
    if action is not None:
        query = query.filter(AuditLog.action == action)
    if target_type is not None:
        query = query.filter(AuditLog.target_type == target_type)
    if target_id is not None:
        query = query.filter(AuditLog.target_id == target_id)
    if since is not None:
        query = query.filter(AuditLog.occurred_at >= since)
    if until is not None:
        query = query.filter(AuditLog.occurred_at < until)

    return (
        query.order_by(AuditLog.occurred_at.desc(), AuditLog.id.desc())
        .limit(limit)
        .all()
    )


# ============================================
# Admin: user management
# ============================================


class ForceRotationResponse(BaseModel):
    """Response for POST /admin/users/{user_id}/force-password-rotation."""

    username: str
    must_change_password: bool

    model_config = ConfigDict(from_attributes=True)


@app.post(
    "/admin/users/{user_id}/force-password-rotation",
    response_model=ForceRotationResponse,
    tags=["admin"],
    summary="Force password rotation on a specific user",
    dependencies=[Depends(require_cookie_session)],
)
def force_password_rotation(
    user_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Set must_change_password=True on the target user, forcing them to
    rotate their password before any non-/auth/* endpoint will work.

    Admin-only (require_admin).

    Responses:
      * 200 - flag set successfully; ``{username, must_change_password: true}``.
      * 400 - caller is trying to force-rotate themselves AND they are the
              ONLY admin in the system (would create a self-lockout where no
              admin could manage the rotation).
      * 404 - target user not found.

    One AuditLog row is written per successful call (action
    ``user.force_password_rotation``).
    """
    target = db.query(User).filter(User.id == user_id).first()
    if target is None:
        raise HTTPException(
            status_code=404,
            detail=f"User {user_id} not found.",
        )
    _refuse_service_user_password(target)

    # Guard: if the caller is trying to force-rotate themselves and they are
    # the ONLY admin, block the action.  Once must_change_password=True, they
    # would not be able to use any admin endpoint (including un-forcing
    # themselves via this same endpoint) until they POST /auth/change-password,
    # which is fine when another admin exists.  But if they are the sole admin,
    # this creates a genuine lockout on all admin management operations.
    if target.id == current_user.id:
        admin_count = (
            db.query(User)
            .filter(
                (User.role == "admin") | (User.is_superuser.is_(True)),
                User.is_active.is_(True),
            )
            .count()
        )
        if admin_count <= 1:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Cannot force-rotate yourself when you are the only active admin. "
                    "Create a second admin account first, or use "
                    "POST /auth/change-password to rotate your own password directly."
                ),
            )

    target.must_change_password = True

    write_audit(
        db,
        actor=current_user,
        action="user.force_password_rotation",
        target_type="user",
        target_id=target.id,
        context={
            "actor_username": current_user.username,
            "target_username": target.username,
        },
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(target)

    logger.info(
        "Admin: user %r force-rotated password flag on user %r (id=%d)",
        current_user.username,
        target.username,
        target.id,
    )
    return ForceRotationResponse(
        username=target.username,
        must_change_password=target.must_change_password,
    )


class UnlockUserResponse(BaseModel):
    """Response for POST /admin/users/{user_id}/unlock."""

    username: str
    was_locked: bool


@app.post(
    "/admin/users/{user_id}/unlock",
    response_model=UnlockUserResponse,
    tags=["admin"],
    summary="Clear the failed-login lock of a user",
    dependencies=[Depends(require_cookie_session)],
)
def unlock_user(
    user_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Clear the per-account login back-off of the target user.

    Admin-only. After 5 failed logins inside 15 minutes an account is locked
    for 30 seconds, doubling up to 15 minutes (``auth._AccountLoginGuard``).
    The state is in process memory, so a backend restart also clears it.
    ``was_locked`` is False when the user had no failure count. One AuditLog
    row is written per call (action ``user.unlock``).
    """
    from netmapper.auth import account_login_guard

    target = db.query(User).filter(User.id == user_id).first()
    if target is None:
        raise HTTPException(status_code=404, detail=f"User {user_id} not found.")
    was_locked = account_login_guard.clear(target.username)
    write_audit(
        db,
        actor=current_user,
        action="user.unlock",
        target_type="user",
        target_id=target.id,
        context={"target_username": target.username, "was_locked": was_locked},
        request_ip=_request_ip(request),
    )
    db.commit()
    logger.info(
        "Admin: user %r cleared the login lock of user %r (was_locked=%s)",
        current_user.username,
        target.username,
        was_locked,
    )
    return UnlockUserResponse(username=target.username, was_locked=was_locked)


# ============================================
# Admin console endpoints
# ============================================

# ---- Role/permission constants ----
#
# Roles-as-code map. Roles and their associated permission strings are
# defined here. The map validates role names on the admin user endpoints and
# feeds the admin console display; it does not enforce access (route-level
# enforcement is done via require_permission / require_admin Depends). The
# ROUTE_PERMISSIONS constant lets the permissions endpoint render a route x role
# grid for the frontend without runtime introspection of FastAPI internals;
# that grid uses the RBAC seed sets in netmapper.permissions, not this map.

ROLES: Dict[str, List[str]] = {
    "admin": [
        "switches:read",
        "switches:write",
        "ssh_host_keys:manage",
        "devices:read",
        "devices:write",
        "scan:trigger",
        "tools:run",
        "alerts:read",
        "alerts:write",
        "alerts:acknowledge",
        "alert_rules:read",
        "alert_rules:write",
        "notification_channels:read",
        "notification_channels:write",
        "audit_log:read",
        "users:read",
        "users:write",
        "system:read",
        "schedules:read",
        "schedules:write",
    ],
    "operator": [
        "switches:read",
        "devices:read",
        "scan:trigger",
        "tools:run",
        "alerts:read",
        "alerts:acknowledge",
        "alert_rules:read",
        "notification_channels:read",
        "schedules:read",
    ],
    "viewer": [
        "switches:read",
        "devices:read",
        "alerts:read",
        "alert_rules:read",
        "notification_channels:read",
        "schedules:read",
    ],
}

# Route -> what the route needs. Used by GET /admin/permissions.
#
# Every Core route is listed, keyed "METHOD /path" with the real path
# template. The value is the RBAC permission the route checks, or one of:
#   "admin"  - the admin role (require_admin)
#   "user"   - any signed-in user (get_current_user only)
#   "public" - no sign-in
# tests/test_route_permissions_map.py fails when a route is missing, stale
# or has a different requirement than its dependencies. Add new routes here.
ROUTE_PERMISSIONS: Dict[str, str] = {
    "GET /": "public",
    "GET /admin/ai-cache/stats": "admin",
    "GET /admin/anomalies": "admin",
    "POST /admin/anomalies/score-now": "admin",
    "POST /admin/anomaly/scan": "admin",
    "GET /admin/api-tokens": "admin",
    "POST /admin/api-tokens": "admin",
    "DELETE /admin/api-tokens/{token_id}": "admin",
    "POST /admin/api-tokens/{token_id}/rotate": "admin",
    "GET /admin/audit-log": "admin",
    "GET /admin/audit-log/export": "admin",
    "POST /admin/audit-log/prune": "admin",
    "POST /admin/audit-log/prune-now": "admin",
    "GET /admin/audit-log/retention": "admin",
    "POST /admin/cache/invalidate": "admin",
    "GET /admin/db/schema-check": "admin",
    "GET /admin/extensions": "admin",
    "GET /admin/extensions/{ext_id}": "admin",
    "POST /admin/extensions/{ext_id}/disable": "admin",
    "POST /admin/extensions/{ext_id}/enable": "admin",
    "GET /extensions": "user",
    "GET /admin/legal/acceptances": "admin",
    "POST /admin/legal/documents": "admin",
    "PUT /admin/legal/documents/{document_id}": "admin",
    "GET /admin/log-settings": "admin",
    "PATCH /admin/log-settings": "admin",
    "GET /admin/organization/maintenance-windows": "admin",
    "POST /admin/organization/maintenance-windows": "admin",
    "GET /admin/organization/maintenance-windows/active": "admin",
    "PUT /admin/organization/maintenance-windows/{window_id}": "admin",
    "DELETE /admin/organization/maintenance-windows/{window_id}": "admin",
    "POST /admin/organization/webhook-secret/revoke-previous": "admin",
    "GET /admin/permissions": "admin",
    "GET /admin/rbac/permissions": "admin",
    "GET /admin/rbac/roles": "admin",
    "GET /admin/retired-assets": "admin",
    "GET /admin/roles": "admin",
    "POST /admin/service-users": "admin",
    "GET /admin/settings": "admin",
    "PUT /admin/settings": "admin",
    "GET /admin/system": "admin",
    "GET /admin/telemetry": "admin",
    "PUT /admin/telemetry": "admin",
    "POST /admin/telemetry/send": "admin",
    "GET /admin/users": "admin",
    "POST /admin/users": "admin",
    "PATCH /admin/users/{user_id}": "admin",
    "DELETE /admin/users/{user_id}": "admin",
    "POST /admin/users/{user_id}/api-tokens": "admin",
    "POST /admin/users/{user_id}/force-password-rotation": "admin",
    "POST /admin/users/{user_id}/reset-password": "admin",
    "POST /admin/users/{user_id}/role": "admin",
    "POST /admin/users/{user_id}/unlock": "admin",
    "GET /admin/vlan-arp-priority": "admin",
    "POST /admin/vlan-arp-priority": "admin",
    "DELETE /admin/vlan-arp-priority/{rule_id}": "admin",
    "GET /ai/prompt-templates": "ai:query",
    "POST /ai/prompt-templates": "ai:query",
    "PUT /ai/prompt-templates/{template_id}": "ai:query",
    "DELETE /ai/prompt-templates/{template_id}": "ai:query",
    "POST /ai/query": "ai:query",
    "GET /ai/tools": "user",
    "GET /alert-rule-templates": "user",
    "GET /alert-rule-types": "user",
    "GET /alert-rules": "alert_rules:read",
    "POST /alert-rules": "alert_rules:write",
    "GET /alert-rules/{rule_id}": "alert_rules:read",
    "PUT /alert-rules/{rule_id}": "alert_rules:write",
    "PATCH /alert-rules/{rule_id}": "alert_rules:write",
    "DELETE /alert-rules/{rule_id}": "alert_rules:write",
    "POST /alert-rules/{rule_id}/dry-run": "alert_rules:read",
    "POST /alert-rules/{rule_id}/test": "user",
    "GET /alerts": "alerts:read",
    "GET /alerts/{alert_id}": "alerts:read",
    "DELETE /alerts/{alert_id}": "alerts:write",
    "POST /alerts/{alert_id}/acknowledge": "alerts:acknowledge",
    "GET /alerts/{alert_id}/deliveries": "admin",
    "GET /audit-log": "admin",
    "POST /auth/bootstrap": "public",
    "GET /auth/bootstrap-status": "public",
    "POST /auth/change-password": "user",
    "POST /auth/forgot-password": "public",
    "POST /auth/login": "public",
    "POST /auth/login/json": "public",
    "POST /auth/login/totp": "public",
    "POST /auth/logout": "public",
    "GET /auth/me": "user",
    "POST /auth/reset-password": "public",
    "GET /auth/reset-password/{token}": "public",
    "GET /capabilities": "public",
    "GET /devices": "devices:read",
    "GET /devices.csv": "devices:read",
    "POST /devices/bulk-action": "devices:write",
    "POST /devices/bulk-tag": "devices:write",
    "POST /devices/classify": "devices:write",
    "POST /devices/classify-all": "devices:write",
    "GET /devices/{device_id}": "devices:read",
    "DELETE /devices/{device_id}": "devices:write",
    "POST /devices/{device_id}/classify": "devices:write",
    "GET /devices/{device_id}/history": "devices:read",
    "PATCH /devices/{device_id}/kind": "devices:write",
    "POST /devices/{device_id}/retire": "admin",
    "POST /devices/{device_id}/unretire": "admin",
    "GET /dhcp/leases": "user",
    "POST /dhcp/leases/refresh": "admin",
    "GET /dhcp/sources": "admin",
    "POST /dhcp/sources": "admin",
    "GET /dhcp/sources/kinds": "admin",
    "PATCH /dhcp/sources/{source_id}": "admin",
    "DELETE /dhcp/sources/{source_id}": "admin",
    "POST /dhcp/sources/{source_id}/refresh": "admin",
    "GET /dhcp/sources/{source_id}/ssh-host-key": "admin",
    "POST /dhcp/sources/{source_id}/ssh-host-key/probe": "ssh_host_keys:manage",
    "POST /dhcp/sources/{source_id}/test": "admin",
    "GET /health": "public",
    "GET /history": "devices:read",
    "GET /legal/documents": "user",
    "GET /legal/documents/{slug}": "user",
    "POST /me/2fa/disable": "user",
    "POST /me/2fa/regenerate-backup-codes": "user",
    "POST /me/2fa/setup": "user",
    "GET /me/2fa/status": "user",
    "POST /me/2fa/verify": "user",
    "GET /me/ai-configs": "user",
    "POST /me/ai-configs": "ai:query",
    "PATCH /me/ai-configs/{config_id}": "ai:query",
    "DELETE /me/ai-configs/{config_id}": "user",
    "POST /me/ai-configs/{config_id}/test": "ai:query",
    "GET /me/ai-conversations": "user",
    "POST /me/ai-conversations": "ai:query",
    "GET /me/ai-conversations/search": "user",
    "GET /me/ai-conversations/{conversation_id}": "user",
    "DELETE /me/ai-conversations/{conversation_id}": "user",
    "GET /me/ai-conversations/{conversation_id}/export.html": "user",
    "POST /me/ai-conversations/{conversation_id}/messages": "ai:query",
    "POST /me/ai-conversations/{conversation_id}/pin": "user",
    "POST /me/ai-conversations/{conversation_id}/unpin": "user",
    "GET /me/dashboard-layout": "user",
    "PUT /me/dashboard-layout": "user",
    "DELETE /me/dashboard-layout": "user",
    "POST /me/legal/accept": "user",
    "GET /me/legal/pending": "user",
    "GET /me/preferences": "user",
    "GET /me/preferences/{kind}": "user",
    "PUT /me/preferences/{kind}": "user",
    "DELETE /me/preferences/{kind}": "user",
    "GET /me/profile": "user",
    "PUT /me/profile": "user",
    "GET /me/telemetry-status": "user",
    "POST /me/telemetry-status": "user",
    "POST /me/visit": "user",
    "POST /me/visit/mark-seen": "user",
    "POST /me/welcome-seen": "user",
    "GET /me/welcome-status": "user",
    "GET /metrics": "public",
    "GET /neighbors": "switches:read",
    "GET /notification-channels": "notifications:read",
    "POST /notification-channels": "notifications:manage",
    "GET /notification-channels/{channel_id}": "notifications:read",
    "PUT /notification-channels/{channel_id}": "notifications:manage",
    "PATCH /notification-channels/{channel_id}": "notifications:manage",
    "DELETE /notification-channels/{channel_id}": "notifications:manage",
    "POST /notification-channels/{channel_id}/test": "notifications:manage",
    "GET /organization": "user",
    "PUT /organization": "admin",
    "GET /organization/logo": "public",
    "POST /organization/logo": "admin",
    "DELETE /organization/logo": "admin",
    "GET /ready": "public",
    "POST /scan": "scan:trigger",
    "GET /scan-history": "devices:read",
    "GET /scan-schedules": "schedules:read",
    "POST /scan-schedules": "schedules:manage",
    "DELETE /scan-schedules/{path_id}": "schedules:manage",
    "PATCH /scan-schedules/{schedule_id}": "schedules:manage",
    "PUT /scan-schedules/{switch_id}": "schedules:manage",
    "GET /scans/{scan_id_a}/diff/{scan_id_b}": "devices:read",
    "GET /scans/{scan_id}": "user",
    "GET /search": "user",
    "GET /ssh-host-keys": "ssh_host_keys:manage",
    "DELETE /ssh-host-keys/{key_id}": "ssh_host_keys:manage",
    "POST /ssh-host-keys/{key_id}/trust": "ssh_host_keys:manage",
    "GET /stats/alerts": "user",
    "GET /stats/inventory": "user",
    "GET /stats/switches": "user",
    "GET /switches": "switches:read",
    "POST /switches": "switches:write",
    "POST /switches/bulk-mark-rotated": "switches:write",
    "POST /switches/import": "switches:write",
    "GET /switches/ssh-profile": "switches:read",
    "POST /switches/ssh-profile": "switches:write",
    "GET /switches/import/template.csv": "public",
    "PUT /switches/{switch_id}": "switches:write",
    "DELETE /switches/{switch_id}": "switches:write",
    "GET /switches/{switch_id}/health": "switches:read",
    "POST /switches/{switch_id}/mark-rotated": "switches:write",
    "GET /switches/{switch_id}/neighbors": "switches:read",
    "GET /switches/{switch_id}/port-history": "switches:read",
    "GET /switches/{switch_id}/port-traffic": "switches:read",
    "GET /switches/{switch_id}/ports": "switches:read",
    "POST /switches/{switch_id}/retire": "admin",
    "GET /switches/{switch_id}/ssh-host-key": "switches:read",
    "POST /switches/{switch_id}/ssh-host-key/probe": "ssh_host_keys:manage",
    "POST /switches/{switch_id}/unretire": "admin",
    "GET /system/oui-stats": "user",
    "POST /system/oui/refresh": "admin",
    "POST /system/oui/upload": "admin",
    "DELETE /system/oui/upload/{registry}": "admin",
    "GET /tools/dns": "tools:run",
    "GET /tools/mtu": "tools:run",
    "GET /tools/ping": "tools:run",
    "GET /tools/port-scan": "tools:run",
    "GET /tools/runs": "tools:run",
    "GET /tools/runs/{run_id}": "tools:run",
    "GET /tools/traceroute": "tools:run",
    "POST /tools/{kind}/runs": "tools:run",
    "GET /update-check": "user",
    "POST /update-check/refresh": "admin",
}

# GET routes that still need a write scope on an API token: the active
# network probes (require_token_write_scope). Every non-GET route needs a
# write scope anyway (the method check in get_current_user).
ROUTE_GET_NEEDS_WRITE_SCOPE: frozenset = frozenset(
    {
        "GET /tools/dns",
        "GET /tools/mtu",
        "GET /tools/ping",
        "GET /tools/port-scan",
        "GET /tools/traceroute",
    }
)

# Routes an API token can never call: they need a signed-in session cookie
# (require_cookie_session): API tokens, users, roles, 2FA and extension changes.
ROUTE_SESSION_ONLY: frozenset = frozenset(
    {
        "GET /admin/api-tokens",
        "POST /admin/api-tokens",
        "DELETE /admin/api-tokens/{token_id}",
        "POST /admin/api-tokens/{token_id}/rotate",
        "POST /admin/extensions/{ext_id}/disable",
        "POST /admin/extensions/{ext_id}/enable",
        "POST /admin/service-users",
        "POST /admin/users",
        "PATCH /admin/users/{user_id}",
        "DELETE /admin/users/{user_id}",
        "POST /admin/users/{user_id}/api-tokens",
        "POST /admin/users/{user_id}/force-password-rotation",
        "POST /admin/users/{user_id}/reset-password",
        "POST /admin/users/{user_id}/role",
        "POST /admin/users/{user_id}/unlock",
        "POST /me/2fa/disable",
        "POST /me/2fa/regenerate-backup-codes",
        "POST /me/2fa/setup",
        "POST /me/2fa/verify",
    }
)


def route_token_scope(route_key: str) -> str:
    """What an API token needs to call ``route_key`` ("METHOD /path").

    ``"none"`` for a public route, ``"session"`` when no API token is
    accepted (a session cookie is required), ``"write"`` when the token
    needs the ``write`` scope (or a ``write:*`` scope), and ``"read"`` when
    a ``read`` token is enough.
    """
    if ROUTE_PERMISSIONS.get(route_key) == "public":
        return "none"
    if route_key in ROUTE_SESSION_ONLY:
        return "session"
    method = route_key.split(" ", 1)[0].upper()
    if method not in SAFE_METHODS or route_key in ROUTE_GET_NEEDS_WRITE_SCOPE:
        return "write"
    return "read"


# ---- Pydantic schemas for admin user endpoints ----


class AdminUserResponse(BaseModel):
    """User representation for admin endpoints. Never includes password fields."""

    id: int
    username: str
    email: Optional[str] = None
    role: str
    is_active: bool
    must_change_password: bool
    # A service user cannot sign in; it only owns API tokens.
    is_service_account: bool = False
    last_login_at: Optional[datetime] = None
    created_at: datetime
    # Profile fields (nullable strings, migration 0044).
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    avatar_url: Optional[str] = None
    job_title: Optional[str] = None
    phone: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class AdminUserCreate(BaseModel):
    """Body for POST /admin/users."""

    username: str
    password: str
    email: Optional[str] = None
    role: str = "viewer"
    # Profile fields (optional at create time).
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    avatar_url: Optional[str] = None
    job_title: Optional[str] = None
    phone: Optional[str] = None


class AdminUserPatch(BaseModel):
    """Body for PATCH /admin/users/{id}. Username/password not patchable here."""

    email: Optional[str] = None
    role: Optional[str] = None
    is_active: Optional[bool] = None
    # Profile fields.
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    avatar_url: Optional[str] = None
    job_title: Optional[str] = None
    phone: Optional[str] = None


class ServiceUserCreate(BaseModel):
    """Body for POST /admin/service-users.

    A service user has no password and cannot sign in. ``role`` is a
    built-in role other than ``admin`` (``viewer`` or ``operator``); assign
    a custom role afterwards with ``POST /admin/users/{id}/role``.
    """

    username: str = Field(..., min_length=1, max_length=64)
    role: str = "viewer"
    email: Optional[str] = None


# Errors for routes that do not apply to a service user.
_SERVICE_USER_NO_PASSWORD = (
    "This is a service user. It has no password and cannot sign in; it acts "
    "only through API tokens. Manage its tokens instead."
)
_SERVICE_USER_NOT_ADMIN = (
    "A service user cannot have the admin role. Give it a role with only the "
    "permissions its tokens need, such as viewer or operator."
)


def _refuse_service_user_password(target: User) -> None:
    """400 when *target* is a service user (password routes)."""
    if target.is_service_account:
        raise HTTPException(status_code=400, detail=_SERVICE_USER_NO_PASSWORD)


class AdminResetPasswordResponse(BaseModel):
    """Response for POST /admin/users/{id}/reset-password."""

    username: str
    temp_password: str
    must_change_password: bool


class AlertDeliveryResponse(BaseModel):
    """Response model for GET /alerts/{alert_id}/deliveries."""

    id: int
    alert_id: int
    channel_id: Optional[int] = None
    attempted_at: datetime
    status: str
    error_message: Optional[str] = None
    latency_ms: Optional[int] = None

    model_config = ConfigDict(from_attributes=True)


# ---- Helper ----


def _active_admin_count(db: Session) -> int:
    """Count active admin users (for last-admin guard)."""
    return (
        db.query(User)
        .filter(
            (User.role == "admin") | (User.is_superuser.is_(True)),
            User.is_active.is_(True),
        )
        .count()
    )


# ---- Endpoints: Users CRUD ----


@app.get(
    "/admin/users",
    response_model=List[AdminUserResponse],
    tags=["admin"],
    summary="List all users",
)
def list_admin_users(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """List all application users. Admin-only. Never returns password fields."""
    return db.query(User).order_by(User.id).all()


@app.post(
    "/admin/users",
    response_model=AdminUserResponse,
    status_code=201,
    tags=["admin"],
    summary="Create a user",
    dependencies=[Depends(require_cookie_session)],
)
def create_admin_user(
    payload: AdminUserCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Create a new user. Admin-only. Enforces password policy + HIBP check."""
    from netmapper.security import validate_password_policy, hash_password

    if payload.role not in ROLES:
        raise HTTPException(
            status_code=422,
            detail=f"Unknown role {payload.role!r}. Valid roles: {sorted(ROLES)}",
        )

    # Check uniqueness
    existing = db.query(User).filter(User.username == payload.username).first()
    if existing:
        raise HTTPException(
            status_code=409,
            detail=f"Username {payload.username!r} is already taken.",
        )

    # validate_password_policy calls validate_password_strength internally and
    # additionally applies the org-level character-class and min-length rules
    # from OrganizationSettings (id=1).
    violations = validate_password_policy(
        db, payload.password, username=payload.username
    )
    if violations:
        raise HTTPException(
            status_code=422,
            detail={
                "message": "Password does not meet organization policy: "
                + "; ".join(violations),
                "violations": violations,
            },
        )

    new_user = User(
        username=payload.username,
        email=payload.email,
        hashed_password=hash_password(payload.password),
        role=payload.role,
        role_id=_auth_role_id_for(db, payload.role),
        is_superuser=(payload.role == "admin"),
        is_active=True,
        must_change_password=False,
        # Profile fields (all optional at create time).
        first_name=payload.first_name,
        last_name=payload.last_name,
        avatar_url=payload.avatar_url,
        job_title=payload.job_title,
        phone=payload.phone,
    )
    db.add(new_user)
    db.flush()
    write_audit(
        db,
        actor=current_user,
        action="admin.user.create",
        target_type="user",
        target_id=new_user.id,
        context={"username": new_user.username, "role": new_user.role},
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(new_user)
    logger.info(
        "Admin: user %r created user %r (role=%s)",
        current_user.username,
        new_user.username,
        new_user.role,
    )
    return new_user


_SERVICE_USERNAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@:-]{0,63}")


@app.post(
    "/admin/service-users",
    response_model=AdminUserResponse,
    status_code=201,
    tags=["admin"],
    summary="Create a service user (owns API tokens, cannot sign in)",
    dependencies=[Depends(require_cookie_session)],
)
def create_service_user(
    payload: ServiceUserCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Create a service user. Admin-only, cookie session + CSRF.

    A service user has no usable password: the stored hash is of a random
    value that is never shown. Every login path refuses it. It exists to own
    API tokens (``POST /admin/users/{id}/api-tokens``), so a token acts with
    this user's role instead of an admin's. ``admin`` is refused.

    Audit: ``admin.service_user.create``.
    """
    from netmapper.security import hash_password

    if not _SERVICE_USERNAME_RE.fullmatch(payload.username):
        raise HTTPException(
            status_code=422,
            detail=(
                "Username must be 1 to 64 characters: letters, digits and "
                ". _ @ : -, starting with a letter or digit."
            ),
        )
    if payload.role == "admin":
        raise HTTPException(status_code=422, detail=_SERVICE_USER_NOT_ADMIN)
    if payload.role not in ROLES:
        raise HTTPException(
            status_code=422,
            detail=f"Unknown role {payload.role!r}. Valid roles: "
            f"{sorted(r for r in ROLES if r != 'admin')}",
        )
    if db.query(User).filter(User.username == payload.username).first():
        raise HTTPException(
            status_code=409,
            detail=f"Username {payload.username!r} is already taken.",
        )

    new_user = User(
        username=payload.username,
        email=payload.email,
        # Unusable password: a random value nobody ever sees.
        hashed_password=hash_password(secrets.token_urlsafe(32)),
        role=payload.role,
        role_id=_auth_role_id_for(db, payload.role),
        is_superuser=False,
        is_active=True,
        must_change_password=False,
        is_service_account=True,
    )
    db.add(new_user)
    db.flush()
    write_audit(
        db,
        actor=current_user,
        action="admin.service_user.create",
        target_type="user",
        target_id=new_user.id,
        context={"username": new_user.username, "role": new_user.role},
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(new_user)
    logger.info(
        "Admin: user %r created service user %r (role=%s)",
        current_user.username,
        log_safe(new_user.username),
        new_user.role,
    )
    return new_user


@app.patch(
    "/admin/users/{user_id}",
    response_model=AdminUserResponse,
    tags=["admin"],
    summary="Partial-update a user",
    dependencies=[Depends(require_cookie_session)],
)
def patch_admin_user(
    user_id: int,
    payload: AdminUserPatch,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Partial update: email, role, is_active. Cannot change username or password here."""
    target = db.query(User).filter(User.id == user_id).first()
    if target is None:
        raise HTTPException(status_code=404, detail=f"User {user_id} not found.")

    if payload.role is not None and payload.role not in ROLES:
        raise HTTPException(
            status_code=422,
            detail=f"Unknown role {payload.role!r}. Valid roles: {sorted(ROLES)}",
        )
    if payload.role == "admin" and target.is_service_account:
        raise HTTPException(status_code=422, detail=_SERVICE_USER_NOT_ADMIN)

    # Guard: cannot demote the last active admin.
    if (
        payload.role is not None
        and payload.role != "admin"
        and (target.role == "admin" or target.is_superuser)
    ):
        if _active_admin_count(db) <= 1:
            raise HTTPException(
                status_code=400,
                detail="Cannot demote the last active admin. Create another admin first.",
            )

    # Guard: deactivating the last active admin.
    if payload.is_active is False and (target.role == "admin" or target.is_superuser):
        if _active_admin_count(db) <= 1:
            raise HTTPException(
                status_code=400,
                detail="Cannot deactivate the last active admin.",
            )

    changed: Dict[str, Any] = {}
    if payload.email is not None:
        target.email = payload.email
        changed["email"] = payload.email
    if payload.role is not None:
        role_changed = payload.role != target.role
        target.role = payload.role
        # Keep the Advanced RBAC FK in step with the role string:
        # user_has_permission reads role_obj, so a stale role_id would keep
        # the old rights after a demotion.
        target.role_id = _auth_role_id_for(db, payload.role)
        target.is_superuser = payload.role == "admin"
        changed["role"] = payload.role
        if role_changed:
            _auth_revoke_user_sessions(target)
    if payload.is_active is not None:
        if payload.is_active is False and target.is_active:
            _auth_revoke_user_sessions(target)
        target.is_active = payload.is_active
        changed["is_active"] = payload.is_active
    # Profile fields - explicit-None means "clear".
    profile_updates = payload.model_dump(
        include={"first_name", "last_name", "avatar_url", "job_title", "phone"},
        exclude_unset=True,
    )
    for field, value in profile_updates.items():
        setattr(target, field, value)
        changed[field] = value

    write_audit(
        db,
        actor=current_user,
        action="admin.user.update",
        target_type="user",
        target_id=user_id,
        context={"username": target.username, "changes": changed},
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(target)
    logger.info(
        "Admin: user %r patched user %r changes=%s",
        current_user.username,
        target.username,
        log_safe(repr(changed)),
    )
    return target


@app.delete(
    "/admin/users/{user_id}",
    tags=["admin"],
    summary="Delete (or deactivate) a user",
    dependencies=[Depends(require_cookie_session)],
)
def delete_admin_user(
    user_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Hard-delete a user, unless they have AuditLog rows (soft-delete by
    setting is_active=False to preserve the audit trail). Cannot delete the
    last active admin.
    """
    target = db.query(User).filter(User.id == user_id).first()
    if target is None:
        raise HTTPException(status_code=404, detail=f"User {user_id} not found.")

    # Guard: cannot delete the last active admin.
    if target.role == "admin" or target.is_superuser:
        if _active_admin_count(db) <= 1:
            raise HTTPException(
                status_code=400,
                detail="Cannot delete the last active admin.",
            )

    # Check if audit_log references this user.
    has_audit = db.query(AuditLog).filter(AuditLog.actor_id == user_id).first()
    username_snapshot = target.username

    if has_audit:
        # Soft-delete: deactivate only.
        target.is_active = False
        action = "admin.user.deactivate"
        msg = f"User {username_snapshot!r} deactivated (has audit history)."
    else:
        db.delete(target)
        action = "admin.user.delete"
        msg = f"User {username_snapshot!r} deleted."

    write_audit(
        db,
        actor=current_user,
        action=action,
        target_type="user",
        target_id=user_id,
        context={"username": username_snapshot},
        request_ip=_request_ip(request),
    )
    db.commit()
    logger.info(
        "Admin: user %r %s user %r",
        current_user.username,
        action,
        username_snapshot,
    )
    return {"message": msg}


@app.post(
    "/admin/users/{user_id}/reset-password",
    response_model=AdminResetPasswordResponse,
    tags=["admin"],
    summary="Admin reset a user's password",
    dependencies=[Depends(require_cookie_session)],
)
def admin_reset_password(
    user_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Generate a one-time temp password, set must_change_password=True.
    Returns the temp password ONCE in the response (not stored in plaintext).
    Audit-logged.
    """
    from netmapper.security import hash_password

    target = db.query(User).filter(User.id == user_id).first()
    if target is None:
        raise HTTPException(status_code=404, detail=f"User {user_id} not found.")
    _refuse_service_user_password(target)

    # Generate a temporary password: URL-safe token (24 bytes = 32 chars).
    # Long enough to pass the 12-char policy floor.
    temp_password = secrets.token_urlsafe(24)
    target.hashed_password = hash_password(temp_password)
    target.must_change_password = True
    # End the user's existing sessions: the old password is gone.
    _auth_revoke_user_sessions(target)

    write_audit(
        db,
        actor=current_user,
        action="admin.user.reset_password",
        target_type="user",
        target_id=user_id,
        context={"target_username": target.username},
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(target)
    logger.info(
        "Admin: user %r reset password for user %r",
        current_user.username,
        target.username,
    )
    return AdminResetPasswordResponse(
        username=target.username,
        temp_password=temp_password,
        must_change_password=True,
    )


# ---- Endpoint: Roles ----


@app.get(
    "/admin/roles",
    tags=["admin"],
    summary="Return the role->permission map",
)
def get_admin_roles(
    current_user: User = Depends(require_admin),
):
    """Return the roles-as-code map: {role: [permission, ...]}. Admin-only."""
    return ROLES


# ---- Endpoint: Permissions ----


@app.get(
    "/admin/permissions",
    tags=["admin"],
    summary="Return permission->roles map + route->permission map",
)
def get_admin_permissions(
    current_user: User = Depends(require_admin),
):
    """Return the inverse permission map and route->permission lookup. Admin-only.

    - ``permission_to_roles``: permission -> built-in roles that hold it, from
      the seed sets the RBAC check uses (``netmapper.permissions``). The
      pseudo permissions of ``ROUTE_PERMISSIONS`` are included: ``admin``
      (admin role only), ``user`` and ``public`` (every role). An extension
      permission is held by ``admin`` only.
    - ``route_permissions``: ``"METHOD /path"`` -> permission, for every route.
    - ``route_token_scopes``: ``"METHOD /path"`` -> what an API token needs:
      ``read``, ``write``, ``session`` (no API token accepted) or ``none``
      (public route).
    - ``permissions``: the permission catalog, as in
      ``GET /admin/rbac/permissions``.
    - ``route_extensions``: ``"METHOD /path"`` -> extension id, for the routes
      of extensions.

    Routes and permissions of extensions are listed while the extension is on.
    """
    seeds: Dict[str, List[str]] = {
        "admin": list(_ALL_PERMISSION_KEYS),
        "operator": list(_OPERATOR_PERMISSIONS),
        "viewer": list(_VIEWER_PERMISSIONS),
    }
    # Build inverse: permission -> [role, ...]
    perm_to_roles: Dict[str, List[str]] = {}
    for role, perms in seeds.items():
        for perm in perms:
            perm_to_roles.setdefault(perm, []).append(role)
    perm_to_roles["admin"] = ["admin"]
    perm_to_roles["user"] = list(seeds)
    perm_to_roles["public"] = list(seeds)

    catalog = permission_catalog()
    for entry in catalog:
        if entry.extension is not None:
            perm_to_roles[entry.key] = ["admin"]
    route_permissions = dict(ROUTE_PERMISSIONS)
    scopes = {key: route_token_scope(key) for key in ROUTE_PERMISSIONS}
    route_extensions: Dict[str, str] = {}
    for key, (extension_id, found) in _extensions.active_routes().items():
        route_permissions[key] = found.need
        route_extensions[key] = extension_id
        if found.session_only:
            scopes[key] = "session"
        elif key.split(" ", 1)[0] not in SAFE_METHODS or found.token_write:
            scopes[key] = "write"
        else:
            scopes[key] = "read"

    return {
        "permission_to_roles": perm_to_roles,
        "route_permissions": route_permissions,
        "route_token_scopes": scopes,
        "permissions": catalog,
        "route_extensions": route_extensions,
    }


# ============================================================
# Advanced RBAC endpoints
# ============================================================
#
# GET  /admin/rbac/permissions  - the permission catalog
# GET  /admin/rbac/roles        - all roles + their permission sets
# Creating, updating and deleting custom roles is an extension feature.
# Core reads roles and assigns the built-in ones.
# POST /admin/users/{id}/role   - assign a role to a user (by role_id)


class RbacAssignRoleRequest(BaseModel):
    """Body for POST /admin/users/{user_id}/role."""

    role_id: int


@app.get(
    "/admin/rbac/permissions",
    response_model=List[RbacPermissionResponse],
    tags=["admin", "rbac"],
    summary="Permission catalog",
)
def get_rbac_permissions(
    current_user: User = Depends(require_admin),
):
    """Return the full permission catalog, with the permissions of the
    extensions that are on. Admin-only."""
    return permission_catalog()


@app.get(
    "/admin/rbac/roles",
    response_model=List[RbacRoleResponse],
    tags=["admin", "rbac"],
    summary="All roles with permission sets",
)
def get_rbac_roles(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Return all roles (system + custom) with their permission sets. Admin-only."""
    roles = db.query(Role).order_by(Role.id).all()
    return [_role_to_response(r) for r in roles]


@app.post(
    "/admin/users/{user_id}/role",
    response_model=AdminUserResponse,
    tags=["admin", "rbac"],
    summary="Assign a role to a user by role_id",
    dependencies=[Depends(require_cookie_session)],
)
def assign_user_role(
    user_id: int,
    payload: RbacAssignRoleRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Assign a role to a user by role_id. Updates both role_id (FK) and the
    legacy role string column so the JWT issuer and existing code keep working.
    Admin-only + CSRF. Audit-logged.
    """
    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise HTTPException(status_code=404, detail=f"User {user_id} not found.")

    role = db.query(Role).filter(Role.id == payload.role_id).first()
    if role is None:
        raise HTTPException(
            status_code=404, detail=f"Role {payload.role_id} not found."
        )
    if role.name == "admin" and user.is_service_account:
        raise HTTPException(status_code=422, detail=_SERVICE_USER_NOT_ADMIN)

    # Guard: cannot remove the last admin.
    if (user.role == "admin" or user.is_superuser) and role.name != "admin":
        if _active_admin_count(db) <= 1:
            raise HTTPException(
                status_code=400,
                detail="Cannot reassign the last active admin to a non-admin role.",
            )

    old_role = user.role
    if user.role_id != role.id or old_role != role.name:
        # Role change: end the user's existing sessions.
        _auth_revoke_user_sessions(user)
    user.role_id = role.id
    user.role = role.name
    user.is_superuser = role.name == "admin"

    write_audit(
        db,
        actor=current_user,
        action="rbac.user.assign_role",
        target_type="user",
        target_id=user_id,
        context={
            "username": user.username,
            "old_role": old_role,
            "new_role": role.name,
            "role_id": role.id,
        },
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(user)
    logger.info(
        "RBAC: user %r assigned role %r -> %r to user %r",
        current_user.username,
        old_role,
        role.name,
        user.username,
    )
    return user


# ---- Endpoint: Audit log (admin alias) ----
# GET /audit-log already supports all required filters.
# /admin/audit-log mirrors it and adds paging.


@app.get(
    "/admin/audit-log",
    response_model=List[AuditLogResponse],
    tags=["admin"],
    summary="Filtered audit log (admin alias)",
)
async def list_admin_audit_log(
    actor: Optional[str] = Query(None, alias="actor"),
    action: Optional[str] = None,
    target_type: Optional[str] = None,
    target_id: Optional[str] = None,
    from_time: Optional[datetime] = Query(None, alias="from_time"),
    to_time: Optional[datetime] = Query(None, alias="to_time"),
    api_token_id: Optional[int] = Query(
        None, description="Only rows of requests made with this API token"
    ),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Paged audit log with total count. Admin-only.

    Mirrors ``GET /audit-log`` with added ``offset`` and
    ``from_time``/``to_time`` aliases plus a ``total`` count field. Each row
    also names the API token behind the request (``api_token_id``,
    ``api_token_name``, ``api_token_prefix``; null for a web session).
    """
    query = db.query(AuditLog)
    if api_token_id is not None:
        query = query.filter(AuditLog.api_token_id == api_token_id)
    if actor is not None:
        query = query.filter(AuditLog.actor_username == actor)
    if action is not None:
        query = query.filter(AuditLog.action == action)
    if target_type is not None:
        query = query.filter(AuditLog.target_type == target_type)
    if target_id is not None:
        query = query.filter(AuditLog.target_id == target_id)
    if from_time is not None:
        query = query.filter(AuditLog.occurred_at >= from_time)
    if to_time is not None:
        query = query.filter(AuditLog.occurred_at < to_time)

    total = query.count()
    rows = (
        query.order_by(AuditLog.occurred_at.desc(), AuditLog.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    tokens = _audit_token_labels(db, rows)

    def _token_field(row: AuditLog, attr: str) -> Optional[str]:
        token = tokens.get(row.api_token_id) if row.api_token_id is not None else None
        return getattr(token, attr) if token is not None else None

    return JSONResponse(
        content={
            "total": total,
            "limit": limit,
            "offset": offset,
            "rows": [
                {
                    "id": r.id,
                    "actor_username": r.actor_username,
                    "actor_id": r.actor_id,
                    "action": r.action,
                    "target_type": r.target_type,
                    "target_id": r.target_id,
                    "context": r.context,
                    "occurred_at": iso_utc(r.occurred_at),
                    "request_ip": r.request_ip,
                    # The API token behind the request, if any. Name and
                    # prefix are null when the token row was deleted.
                    "api_token_id": r.api_token_id,
                    "api_token_name": _token_field(r, "name"),
                    "api_token_prefix": _token_field(r, "token_prefix"),
                }
                for r in rows
            ],
        }
    )


# ---- Endpoint: Immediate audit-log prune ----


class AuditPruneResponse(BaseModel):
    """Response body for POST /admin/audit-log/prune."""

    deleted: int
    retention_days: int


@app.post(
    "/admin/audit-log/prune",
    response_model=AuditPruneResponse,
    tags=["admin"],
    summary="Immediately prune AuditLog rows beyond the retention window",
)
def prune_admin_audit_log(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Trigger an immediate AuditLog prune using the configured retention_days.

    Reads the effective retention_days at call time (saved LogSetting ->
    env -> LogSetting -> default; not cached). Deletes in batches of 10K to
    avoid long-running transactions on Postgres. The prune itself is
    audit-logged (meta-audit) for traceability. Admin-only + CSRF-protected.

    Returns ``{deleted: int, retention_days: int}``.
    """
    # Resolve retention_days for the response with the same order the
    # prune uses (audit_retention reads it again
    # internally - no caching between the two calls is intentional).
    retention_days, _source = audit_retention._get_retention_days(db)

    deleted = audit_retention.prune_audit_log(db)

    # The meta-audit row was already written by prune_audit_log; write a
    # second row attributing the manual trigger to the requesting admin so
    # "who triggered the prune" is always traceable.
    write_audit(
        db,
        actor=current_user,
        action="audit_log.prune.manual",
        target_type="audit_log",
        context={
            "deleted_count": deleted,
            "retention_days": retention_days,
            "triggered_by": current_user.username,
        },
        request_ip=_request_ip(request),
    )
    db.commit()

    logger.info(
        "admin audit-log prune: user=%r deleted=%d retention_days=%d",
        current_user.username,
        deleted,
        retention_days,
    )
    return AuditPruneResponse(deleted=deleted, retention_days=retention_days)


# ---- Endpoint: Audit-log retention config (GET) ----


class AuditRetentionResponse(BaseModel):
    """Response body for GET /admin/audit-log/retention."""

    model_config = ConfigDict(from_attributes=True)

    retention_days: int
    source: str  # "env" | "db" | "default"
    # NETMAPPER_AUDIT_RETENTION_DAYS has a valid value (the start value).
    env_set: bool = False
    env_value: Optional[int] = None
    # True when NETMAPPER_SETTINGS_ENV_LOCK is on and the env var is set:
    # the retention is then read-only on the Logs page.
    env_locked: bool = False
    # An admin saved the Logs page value, so it wins over the env var.
    saved: bool = False
    last_prune_at: Optional[datetime]
    last_prune_count: Optional[int]
    # Legal hold flag surfaced so admin UI can show the banner.
    legal_hold_active: bool = False


@app.get(
    "/admin/audit-log/retention",
    response_model=AuditRetentionResponse,
    tags=["admin"],
    summary="Audit-log retention configuration",
)
def get_audit_log_retention(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Return the current audit-log retention settings and last-prune metadata.

    ``retention_days`` is the effective value: a value saved on the Logs
    page, then ``NETMAPPER_AUDIT_RETENTION_DAYS``, then the seeded
    ``log_settings`` row, then the default (90 days).  With
    ``NETMAPPER_SETTINGS_ENV_LOCK`` on, the env var comes first.
    ``source`` reports where the value came from: ``"db"``, ``"env"`` or
    ``"default"``.  ``env_set``, ``env_value``, ``env_locked`` and ``saved``
    let the UI explain the order.

    ``last_prune_at`` / ``last_prune_count`` are derived from the most recent
    ``audit_log.prune`` row written by the prune job itself.  Both are null
    if no prune has ever run.

    Admin-only.  No CSRF required (read-only GET).
    """
    retention_days, source = audit_retention._get_retention_days(db)

    # Locate the most recent system-authored prune row.
    last_prune_row = (
        db.query(AuditLog)
        .filter(
            AuditLog.action == "audit_log.prune",
            AuditLog.actor_username == "system",
        )
        .order_by(AuditLog.occurred_at.desc(), AuditLog.id.desc())
        .first()
    )

    last_prune_at: Optional[datetime] = None
    last_prune_count: Optional[int] = None
    if last_prune_row is not None:
        last_prune_at = last_prune_row.occurred_at
        ctx = last_prune_row.context or {}
        raw_count = ctx.get("deleted_count")
        if raw_count is not None:
            try:
                last_prune_count = int(raw_count)
            except (TypeError, ValueError):
                # A malformed audit context leaves the count unknown (None).
                pass

    # Surface legal hold flag so the admin UI can show a banner.
    org_row = _get_or_create_org_settings(db)
    legal_hold = (
        bool(org_row.legal_hold_active)
        if org_row.legal_hold_active is not None
        else False
    )

    env_days = audit_retention.env_retention_days()
    return AuditRetentionResponse(
        retention_days=retention_days,
        source=source,
        env_set=env_days is not None,
        env_value=env_days,
        env_locked=env_days is not None and settings_registry.env_lock_enabled(),
        saved=audit_retention.retention_saved(db),
        last_prune_at=last_prune_at,
        last_prune_count=last_prune_count,
        legal_hold_active=legal_hold,
    )


# ---- Endpoint: Immediate audit-log prune (POST /prune-now) ----


@app.post(
    "/admin/audit-log/prune-now",
    response_model=AuditPruneResponse,
    tags=["admin"],
    summary="Immediately prune AuditLog rows (legal-hold aware)",
)
def prune_now_admin_audit_log(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Trigger an immediate AuditLog prune using the configured retention_days.

    This is the canonical endpoint name. It works like
    ``POST /admin/audit-log/prune`` and both are kept for
    backward compatibility, but only this one checks the legal hold.

    Reads the effective retention_days at call time (saved LogSetting ->
    env -> LogSetting -> default; not cached).  Deletes in batches of 10K.
    Admin-only + CSRF.

    Returns HTTP 423 when legal_hold_active is True.

    Returns ``{deleted: int, retention_days: int}``.
    """
    # Legal hold blocks pruning.
    org_row = _get_or_create_org_settings(db)
    if org_row.legal_hold_active:
        write_audit(
            db,
            actor=current_user,
            action="audit_log.prune.attempt.blocked.legal_hold",
            target_type="audit_log",
            context={"triggered_by": current_user.username},
            request_ip=_request_ip(request),
        )
        db.commit()
        raise HTTPException(
            status_code=423,
            detail=(
                "Audit log prune blocked: organization legal hold is active. "
                "Toggle Settings > Organization > Compliance > Legal hold to release."
            ),
        )

    retention_days, _source = audit_retention._get_retention_days(db)

    deleted = audit_retention.prune_audit_log(db)

    write_audit(
        db,
        actor=current_user,
        action="audit_log.prune.manual",
        target_type="audit_log",
        context={
            "deleted_count": deleted,
            "retention_days": retention_days,
            "triggered_by": current_user.username,
        },
        request_ip=_request_ip(request),
    )
    db.commit()

    logger.info(
        "admin audit-log prune-now: user=%r deleted=%d retention_days=%d",
        current_user.username,
        deleted,
        retention_days,
    )
    return AuditPruneResponse(deleted=deleted, retention_days=retention_days)


# ---- Endpoint: System info ----


@app.get(
    "/admin/system",
    tags=["admin"],
    summary="System settings snapshot",
)
def get_admin_system(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Return a settings snapshot. Never includes credentials or secrets.
    Admin-only.
    """
    from netmapper.database import DATABASE_URL

    db_url_kind = "postgresql" if not DATABASE_URL.startswith("sqlite") else "sqlite"

    # Cheap DB size estimate (SQLite only; None on Postgres).
    db_size_mb: Optional[float] = None
    if db_url_kind == "sqlite":
        # Extract path from sqlite:///./path or sqlite:///path
        sqlite_path = DATABASE_URL.replace("sqlite:///", "")
        try:
            size_bytes = os.path.getsize(sqlite_path)
            db_size_mb = round(size_bytes / (1024 * 1024), 3)
        except OSError:
            # In-memory or unreadable file: the size stays unknown (None).
            pass

    uptime_seconds = int(time.monotonic() - _PROCESS_START_TIME)

    scan_count = db.query(ScanHistory).count()
    switch_count = db.query(Switch).count()
    device_count = db.query(Device).count()
    user_count = db.query(User).count()
    alert_rule_count = db.query(AlertRule).count()
    channel_count = db.query(NotificationChannel).count()

    # APScheduler jobs (if scheduler is enabled).
    scheduler_jobs: Optional[List[str]] = None
    try:
        from netmapper import scheduler as _sched

        if _sched.is_enabled():
            scheduler_jobs = [str(j) for j in _sched._scheduler.get_jobs()]
    except Exception:  # noqa: BLE001
        pass

    return {
        "version": app.version,
        "python_version": sys.version,
        "db_url_kind": db_url_kind,
        "db_size_mb": db_size_mb,
        "uptime_seconds": uptime_seconds,
        "scan_count": scan_count,
        "switch_count": switch_count,
        "device_count": device_count,
        "user_count": user_count,
        "alert_rule_count": alert_rule_count,
        "channel_count": channel_count,
        "scheduler_jobs": scheduler_jobs,
    }


# ============================================
# Schema self-check - on-demand endpoint
# ============================================


class SchemaDriftItem(BaseModel):
    """A single schema drift finding returned by GET /admin/db/schema-check."""

    severity: str
    table: str
    column: Optional[str]
    detail: str

    model_config = ConfigDict(from_attributes=True)


class SchemaCheckResponse(BaseModel):
    """Response body for GET /admin/db/schema-check."""

    ok: bool
    drift_count: int
    drift: List[SchemaDriftItem]

    model_config = ConfigDict(from_attributes=True)


@app.get(
    "/admin/db/schema-check",
    response_model=SchemaCheckResponse,
    tags=["admin"],
    summary="On-demand ORM vs live-DB schema drift check",
)
def get_db_schema_check(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Diff the live database schema against the ORM metadata.

    Returns every drift finding found by ``db_self_check.diff_schema``.
    ``ok`` is True when ``drift`` contains no error-severity items.

    An AuditLog row is written regardless of drift state so operators have
    a record of every on-demand check invocation.

    Admin + CSRF required.
    """
    from netmapper.db_self_check import diff_schema as _diff_schema
    from netmapper.database import Base as _Base

    drift_items = _diff_schema(engine, _Base.metadata)

    errors = [d for d in drift_items if d.severity == "error"]
    ok = len(errors) == 0

    write_audit(
        db,
        actor=current_user,
        action="db.schema_check",
        target_type="db",
        context={
            "drift_count": len(drift_items),
            "error_count": len(errors),
            "ok": ok,
        },
        request_ip=request.client.host if request.client else None,
    )
    db.commit()

    return SchemaCheckResponse(
        ok=ok,
        drift_count=len(drift_items),
        drift=[
            SchemaDriftItem(
                severity=d.severity,
                table=d.table,
                column=d.column,
                detail=d.detail,
            )
            for d in drift_items
        ],
    )


# ============================================
# Log Settings Endpoints
# ============================================

_VALID_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR"}


class LogSettingResponse(BaseModel):
    """Response model for GET/PATCH /admin/log-settings."""

    id: int
    level: str
    retention_days: int
    updated_at: datetime
    updated_by: Optional[int] = None

    model_config = ConfigDict(from_attributes=True)


class LogSettingPatch(BaseModel):
    """Partial update body for PATCH /admin/log-settings."""

    level: Optional[str] = None
    retention_days: Optional[int] = Field(default=None, ge=1, le=3650)

    model_config = ConfigDict(extra="forbid")


def _get_or_create_log_setting(db: Session) -> "LogSetting":
    """Return the singleton LogSetting row (id=1), creating it if absent.

    The row is normally seeded by migration 0017. This guard handles the
    SQLite test path where create_all is used and migrations are not run.
    """
    row = db.query(LogSetting).filter(LogSetting.id == 1).first()
    if row is None:
        row = LogSetting(
            id=1,
            level="INFO",
            # Must equal the audit default: this row overrides it, and a
            # page view must not shorten audit retention.
            retention_days=audit_retention.DEFAULT_RETENTION_DAYS,
            updated_at=datetime.now(timezone.utc),
        )
        db.add(row)
        db.flush()
    return row


@app.get(
    "/admin/log-settings",
    response_model=LogSettingResponse,
    tags=["admin"],
    summary="Get logging level and retention settings",
)
def get_log_settings(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Return the current logging level and retention policy. Admin-only."""
    return _get_or_create_log_setting(db)


@app.patch(
    "/admin/log-settings",
    response_model=LogSettingResponse,
    tags=["admin"],
    summary="Update logging level and/or retention settings",
)
def patch_log_settings(
    payload: LogSettingPatch,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Update log level and/or retention_days. Admin-only.

    NOTE: level changes require a process restart to take full effect in a
    multi-worker deployment. In a single-worker setup the Python root logger
    level is updated immediately by the startup hook and this PATCH; a restart
    is still recommended for Gunicorn / multi-worker uvicorn deployments.

    A saved ``retention_days`` wins over ``NETMAPPER_AUDIT_RETENTION_DAYS``.
    ``"retention_days": null`` removes the saved mark, so retention follows
    the env var again (or this row when the env var is unset). Saving the env
    value itself removes the mark too. With ``NETMAPPER_SETTINGS_ENV_LOCK``
    on and the env var set, a retention change is refused with 409. The
    audit row records the retention in force before and after.
    """
    if payload.level is not None and payload.level not in _VALID_LOG_LEVELS:
        raise HTTPException(
            status_code=422,
            detail=f"level must be one of {sorted(_VALID_LOG_LEVELS)}",
        )

    row = _get_or_create_log_setting(db)

    retention_sent = "retention_days" in payload.model_fields_set
    env_days = audit_retention.env_retention_days()
    env_pins = env_days is not None and settings_registry.env_lock_enabled()
    if retention_sent and env_pins and payload.retention_days != row.retention_days:
        # An unchanged value is let through: older clients resend it with
        # every level change.
        raise HTTPException(
            status_code=409,
            detail=(
                "Audit log retention is set by NETMAPPER_AUDIT_RETENTION_DAYS "
                "in the environment and cannot be changed here, because "
                "NETMAPPER_SETTINGS_ENV_LOCK is on. Remove it from .env first."
            ),
        )

    changed: Dict[str, Any] = {}
    if payload.level is not None:
        row.level = payload.level
        changed["level"] = payload.level
        # Apply immediately to the running process (single-worker path).
        logging.getLogger().setLevel(payload.level)
    if retention_sent and not env_pins:
        old_days, old_source = audit_retention._get_retention_days(db)
        if payload.retention_days is None:
            audit_retention.mark_retention_saved(db, False)
        else:
            row.retention_days = payload.retention_days
            audit_retention.mark_retention_saved(
                db, env_days is None or payload.retention_days != env_days
            )
        db.flush()
        new_days, new_source = audit_retention._get_retention_days(db)
        changed["retention_days"] = new_days
        changed["retention"] = {
            "old": old_days,
            "old_source": old_source,
            "new": new_days,
            "source": new_source,
            "cleared": payload.retention_days is None,
        }
    # Otherwise the lock is on, the env var is set and the value is unchanged
    # (else 409 above): an older client resending the row value with a level
    # change. Nothing to write.

    row.updated_at = datetime.now(timezone.utc)
    row.updated_by = current_user.id

    write_audit(
        db,
        actor=current_user,
        action="log_settings.update",
        target_type="log_settings",
        target_id=1,
        context={"changes": changed},
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(row)
    logger.info(
        "user=%r updated log_settings changes=%s",
        current_user.username,
        log_safe(repr(changed)),
    )
    return row


# ============================================
# Alerting endpoints: rule templates and deliveries
# ============================================

# ---- Endpoint: Alert rule templates ----

_ALERT_RULE_TEMPLATES = [
    {
        "name": "device-offline",
        "rule_type": "device.offline",
        "severity": "warning",
        "condition_default": '{"minutes_offline": 30}',
        "description": "Fire when a known device has not been seen for N minutes.",
    },
    {
        "name": "scan-failed",
        "rule_type": "scan.failed",
        "severity": "critical",
        "condition_default": "{}",
        "description": "Fire when a scheduled or manual scan returns an error status.",
    },
    {
        "name": "switch-unreachable",
        "rule_type": "switch.unreachable",
        "severity": "critical",
        "condition_default": "{}",
        "description": "Fire when an SSH connection to a managed switch times out.",
    },
    {
        "name": "new-unknown-vendor",
        "rule_type": "device.new",
        "severity": "warning",
        "condition_default": '{"vendor": null}',
        "description": "Fire when a device with an unrecognised OUI/vendor is discovered.",
    },
    {
        "name": "arp-table-growth",
        "rule_type": "arp.growth",
        "severity": "info",
        "condition_default": '{"growth_pct": 10}',
        "description": (
            "Fire when the ARP table grows by more than N% compared with "
            "the previous scan of the same switches."
        ),
    },
    {
        "name": "mac-moved-switch",
        "rule_type": "device.moved",
        "severity": "warning",
        "condition_default": "{}",
        "description": "Fire when a device MAC address is seen on a different switch.",
    },
    {
        "name": "credential-decrypt-failed",
        "rule_type": "credential.decrypt_failed",
        "severity": "critical",
        "condition_default": "{}",
        "description": (
            "Fire when a stored switch credential cannot be decrypted "
            "(key rotation may be required)."
        ),
    },
    {
        "name": "device-moved-port",
        "rule_type": "device.moved_port",
        "severity": "info",
        "condition_default": "{}",
        "description": "Fire when a device is seen on a different port on the same switch.",
    },
]


@app.get(
    "/alert-rule-templates",
    tags=["alerting"],
    summary="Pre-built alert rule templates",
)
def list_alert_rule_templates(
    current_user: User = Depends(get_current_user),
):
    """Return the list of pre-built alert rule templates. Any authenticated user.

    Each template has ``supported``: false means the evaluator cannot fire
    its type yet.
    """
    return [
        {**tpl, "supported": _alert_rules.is_supported(tpl["rule_type"])}
        for tpl in _ALERT_RULE_TEMPLATES
    ]


class AlertRuleTypeInfo(BaseModel):
    """One supported alert rule type (GET /alert-rule-types)."""

    type: str
    label: str
    description: str
    conditions: List[str]
    aliases: List[str]


@app.get(
    "/alert-rule-types",
    response_model=List[AlertRuleTypeInfo],
    tags=["alerting"],
    summary="Alert rule types the evaluator supports",
)
def list_alert_rule_types(
    current_user: User = Depends(get_current_user),
):
    """Return the alert rule types that fire, with their conditions.

    Rules are checked after every scan. ``device.offline`` rules with
    ``minutes_offline`` are also checked once a minute. A rule with any
    other type is stored but never fires. Any authenticated user.
    """
    return _alert_rules.supported_types()


# ---- Endpoint: Alert deliveries ----


@app.get(
    "/alerts/{alert_id}/deliveries",
    response_model=List[AlertDeliveryResponse],
    tags=["alerting"],
    summary="List delivery attempts for an alert",
)
def list_alert_deliveries(
    alert_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """List all delivery attempts for a specific alert. Admin-only."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    return (
        db.query(AlertDelivery)
        .filter(AlertDelivery.alert_id == alert_id)
        .order_by(AlertDelivery.attempted_at.desc())
        .all()
    )


# ============================================
# DHCP Kea integration
# ============================================

_DHCP_DISABLED_DETAIL = (
    "DHCP visibility is disabled: DHCP_KEA_URL is not configured. "
    "Set DHCP_KEA_URL in .env to enable Kea Control Agent polling."
)


class DhcpLeaseResponse(BaseModel):
    """Response model for a DHCP lease snapshot row."""

    id: int
    ip_address: str
    mac_address: str
    hostname: Optional[str] = None
    subnet_id: Optional[int] = None
    client_id: Optional[str] = None
    valid_lifetime: Optional[int] = None
    expires_at: Optional[datetime] = None
    state: str
    source: str
    fetched_at: datetime

    model_config = ConfigDict(from_attributes=True)


@app.get(
    "/dhcp/leases",
    response_model=List[DhcpLeaseResponse],
    tags=["dhcp"],
    summary="List DHCP lease snapshot",
)
def list_dhcp_leases(
    mac: Optional[str] = Query(
        None, description="Filter by MAC address (partial match)"
    ),
    ip: Optional[str] = Query(None, description="Filter by IP address (partial match)"),
    source: Optional[str] = Query("kea", description="Source filter (default: kea)"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return the latest DHCP lease snapshot from the dhcp_leases table.

    Returns HTTP 503 ONLY when no DHCP integration is configured at all
    (no legacy env-var Kea AND no rows in `dhcp_sources`). Once either
    path is in place this endpoint returns the persisted snapshot,
    optionally filtered.

    Query params:
      mac=    partial match on mac_address
      ip=     partial match on ip_address
      source= exact match on source (default 'kea')
    """
    # 503 only when neither integration is configured. The legacy
    # DHCP_KEA_URL env var keeps working; if it's set, we're enabled.
    # If at least one row exists in dhcp_sources we're also enabled even
    # without the env var.
    have_any_source = db.query(DhcpSource).first() is not None
    if not dhcp_kea.is_enabled() and not have_any_source:
        raise HTTPException(status_code=503, detail=_DHCP_DISABLED_DETAIL)

    query = db.query(DhcpLease)
    if source:
        query = query.filter(DhcpLease.source == source)
    if mac:
        query = query.filter(DhcpLease.mac_address.contains(mac))
    if ip:
        query = query.filter(DhcpLease.ip_address.contains(ip))
    return query.order_by(DhcpLease.ip_address).all()


@app.post(
    "/dhcp/leases/refresh",
    tags=["dhcp"],
    summary="Trigger a fresh Kea lease fetch",
)
async def refresh_dhcp_leases(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Trigger an immediate Kea Control Agent poll and update the lease snapshot.

    Admin-only + CSRF-gated. Audit-logged.
    Returns HTTP 503 when DHCP_KEA_URL is not configured.
    Returns ``{leases_fetched: int}`` on success.
    """
    if not dhcp_kea.is_enabled():
        raise HTTPException(status_code=503, detail=_DHCP_DISABLED_DETAIL)

    try:
        leases = await dhcp_kea.fetch_leases(
            dhcp_kea.kea_url(),  # type: ignore[arg-type]
            dhcp_kea.kea_username(),
            dhcp_kea.kea_password(),
        )
        count = dhcp_kea.persist_leases(db, leases)
    except Exception as exc:
        raise HTTPException(
            status_code=502, detail=f"Kea Control Agent error: {exc}"
        ) from exc

    write_audit(
        db,
        actor=current_user,
        action="dhcp.leases.refresh",
        target_type=None,
        target_id=None,
        context={"leases_fetched": count, "source": "kea"},
        request_ip=_request_ip(request),
    )
    db.commit()
    logger.info(
        "dhcp: manual refresh by user=%r fetched %d leases",
        current_user.username,
        count,
    )
    return {"leases_fetched": count}


# ============================================
# DHCP source CRUD + multi-provider lease refresh
# ============================================
#
# Admin-only CRUD over the `dhcp_sources` table. Each row is one DHCP
# server NETMapper polls via the appropriate provider plugin
# (`backend/dhcp_providers/`). The legacy env-var Kea path keeps working
# alongside this; new sources land here.


class DhcpSourceCreate(BaseModel):
    """Request body for POST /dhcp/sources."""

    name: str = Field(..., min_length=1, max_length=120)
    kind: str = Field(..., description="One of the registered provider kinds")
    hostname: str = Field(..., min_length=1)
    port: Optional[int] = Field(None, ge=1, le=65535)
    username: Optional[str] = None
    password: Optional[str] = Field(
        None, description="Plaintext on input; stored Fernet-encrypted at rest."
    )
    transport: Optional[str] = Field(
        None, description="Provider-specific. Windows: 'ssh' | 'winrm'."
    )
    extra: Optional[Dict[str, Any]] = Field(
        None, description="Free-form provider-specific config."
    )
    is_active: bool = True


class DhcpSourceUpdate(BaseModel):
    """Request body for PATCH /dhcp/sources/{id}. Every field optional."""

    name: Optional[str] = None
    hostname: Optional[str] = None
    port: Optional[int] = Field(None, ge=1, le=65535)
    username: Optional[str] = None
    password: Optional[str] = None
    transport: Optional[str] = None
    extra: Optional[Dict[str, Any]] = None
    is_active: Optional[bool] = None


class DhcpSourceResponse(BaseModel):
    """Public-facing source row. Excludes plaintext password (only `has_password` is exposed)."""

    id: int
    name: str
    kind: str
    hostname: str
    port: Optional[int]
    username: Optional[str]
    has_password: bool
    transport: Optional[str]
    extra: Optional[Dict[str, Any]]
    is_active: bool
    last_seen: Optional[datetime]
    last_error: Optional[str]
    # Machine-readable reason of last_error, for example
    # "ssh_host_key_changed". NULL when there is none.
    last_error_code: Optional[str] = None
    # True when this source connects over SSH, so it has an SSH host key
    # (GET /dhcp/sources/{id}/ssh-host-key).
    uses_ssh: bool = False
    created_at: datetime
    updated_at: datetime


def _serialise_source(row: DhcpSource) -> DhcpSourceResponse:
    extra_obj: Optional[Dict[str, Any]] = None
    if row.extra_json:
        try:
            extra_obj = _json_tools.loads(row.extra_json)
        except Exception:  # noqa: BLE001
            extra_obj = None
    return DhcpSourceResponse(
        id=row.id,
        name=row.name,
        kind=row.kind,
        hostname=row.hostname,
        port=row.port,
        username=row.username,
        # Never leak the plaintext or ciphertext; just signal presence.
        has_password=bool(row.password_enc),
        transport=row.transport,
        extra=extra_obj,
        is_active=row.is_active,
        last_seen=row.last_seen,
        last_error=row.last_error,
        last_error_code=row.last_error_code,
        uses_ssh=_ssh_host_keys_api.dhcp_source_uses_ssh(row),
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


@app.get(
    "/dhcp/sources",
    response_model=List[DhcpSourceResponse],
    tags=["dhcp"],
    summary="List configured DHCP sources",
)
def list_dhcp_sources(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Admin-only. Returns every row in dhcp_sources, newest first."""
    rows = db.query(DhcpSource).order_by(DhcpSource.id.desc()).all()
    return [_serialise_source(r) for r in rows]


@app.get(
    "/dhcp/sources/kinds",
    tags=["dhcp"],
    summary="List the provider kinds the backend understands",
)
def list_dhcp_source_kinds(
    current_user: User = Depends(require_admin),
):
    """Returns the set of provider kinds the factory knows about so the
    UI can populate a dropdown without hardcoding the list. Currently:
    ['kea', 'windows']."""
    return {"kinds": DhcpProviderFactory.known_kinds()}


@app.post(
    "/dhcp/sources",
    response_model=DhcpSourceResponse,
    status_code=201,
    tags=["dhcp"],
    summary="Create a DHCP source",
)
def create_dhcp_source(
    payload: DhcpSourceCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Admin + CSRF. Validates `kind` is registered. Audit-logged."""
    if payload.kind.lower() not in DhcpProviderFactory.known_kinds():
        raise HTTPException(
            status_code=422,
            detail=(
                f"Unknown DHCP kind {payload.kind!r}; expected one of "
                f"{DhcpProviderFactory.known_kinds()}"
            ),
        )
    row = DhcpSource(
        name=payload.name.strip(),
        kind=payload.kind.lower(),
        hostname=payload.hostname.strip(),
        port=payload.port,
        username=payload.username,
        # password_enc goes through EncryptedString -> Fernet on write.
        password_enc=payload.password,
        transport=payload.transport,
        extra_json=_json_tools.dumps(payload.extra) if payload.extra else None,
        is_active=payload.is_active,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    db.add(row)
    db.flush()  # populate row.id for the audit entry
    write_audit(
        db,
        actor=current_user,
        action="dhcp_source.create",
        target_type="dhcp_source",
        target_id=str(row.id),
        context={"kind": row.kind, "name": row.name, "hostname": row.hostname},
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(row)
    return _serialise_source(row)


@app.patch(
    "/dhcp/sources/{source_id}",
    response_model=DhcpSourceResponse,
    tags=["dhcp"],
    summary="Update a DHCP source (partial)",
)
def update_dhcp_source(
    source_id: int,
    payload: DhcpSourceUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Admin + CSRF. Only the fields present in the body are touched.

    A `password` of "" (empty string) means "clear the saved password";
    a missing `password` key means "leave it unchanged" - the standard
    PATCH-with-secrets convention.
    """
    row = db.query(DhcpSource).filter(DhcpSource.id == source_id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="DHCP source not found")

    changed: Dict[str, Any] = {}
    if payload.name is not None:
        row.name = payload.name.strip()
        changed["name"] = row.name
    if payload.hostname is not None:
        row.hostname = payload.hostname.strip()
        changed["hostname"] = row.hostname
    if payload.port is not None:
        row.port = payload.port
        changed["port"] = row.port
    if payload.username is not None:
        row.username = payload.username
        changed["username"] = row.username
    if payload.password is not None:
        # Explicit empty string clears the credential; non-empty replaces.
        row.password_enc = payload.password if payload.password else None
        changed["password"] = "***changed***" if payload.password else "***cleared***"
    if payload.transport is not None:
        row.transport = payload.transport
        changed["transport"] = row.transport
    if payload.extra is not None:
        row.extra_json = _json_tools.dumps(payload.extra) if payload.extra else None
        changed["extra"] = "***changed***"
    if payload.is_active is not None:
        row.is_active = payload.is_active
        changed["is_active"] = row.is_active
    row.updated_at = datetime.now(timezone.utc)
    write_audit(
        db,
        actor=current_user,
        action="dhcp_source.update",
        target_type="dhcp_source",
        target_id=str(row.id),
        context={"changes": changed},
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(row)
    return _serialise_source(row)


@app.delete(
    "/dhcp/sources/{source_id}",
    status_code=204,
    tags=["dhcp"],
    summary="Delete a DHCP source",
)
def delete_dhcp_source(
    source_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Admin + CSRF. Hard delete; any persisted leases for this source
    keep their `source` discriminator string for a forensic trail
    (nothing FKs into dhcp_sources today)."""
    row = db.query(DhcpSource).filter(DhcpSource.id == source_id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="DHCP source not found")
    write_audit(
        db,
        actor=current_user,
        action="dhcp_source.delete",
        target_type="dhcp_source",
        target_id=str(source_id),
        context={"kind": row.kind, "name": row.name},
        request_ip=_request_ip(request),
    )
    db.delete(row)
    db.commit()


@app.post(
    "/dhcp/sources/{source_id}/test",
    tags=["dhcp"],
    summary="Test connectivity to a DHCP source",
)
async def test_dhcp_source(
    source_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Run the provider's test_connection() and surface the result.

    Returns `{ok: bool, detail: str}`. Updates `last_seen` / `last_error`
    on the row so the UI badge reflects the latest probe.
    """
    row = db.query(DhcpSource).filter(DhcpSource.id == source_id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="DHCP source not found")
    provider = get_provider(row.kind)
    if provider is None:
        raise HTTPException(
            status_code=422,
            detail=f"No provider registered for kind {row.kind!r}",
        )
    result = await provider.test_connection(row)
    if result.get("ok"):
        row.last_seen = datetime.now(timezone.utc)
        row.last_error = None
        row.last_error_code = None
    else:
        row.last_error = (result.get("detail") or "")[:1000]
        row.last_error_code = result.get("code")
    row.updated_at = datetime.now(timezone.utc)
    db.commit()
    return result


@app.post(
    "/dhcp/sources/{source_id}/refresh",
    tags=["dhcp"],
    summary="Fetch fresh leases from one source and persist",
)
async def refresh_dhcp_source(
    source_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Replace-all upsert of the leases for one source. Mirrors the
    legacy Kea env-var path but scoped to a single dhcp_sources row."""
    row = db.query(DhcpSource).filter(DhcpSource.id == source_id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="DHCP source not found")
    if not row.is_active:
        raise HTTPException(
            status_code=422,
            detail="Source is disabled; enable it before refreshing.",
        )
    provider = get_provider(row.kind)
    if provider is None:
        raise HTTPException(
            status_code=422,
            detail=f"No provider registered for kind {row.kind!r}",
        )

    try:
        leases = await provider.fetch_leases(row)
    except ProviderError as exc:
        row.last_error = str(exc)[:1000]
        row.last_error_code = exc.code
        row.updated_at = datetime.now(timezone.utc)
        db.commit()
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    # Replace-all by source discriminator (matches the legacy Kea path).
    now = datetime.now(timezone.utc)
    db.query(DhcpLease).filter(DhcpLease.source == row.kind).delete(
        synchronize_session=False
    )
    for lease in leases:
        db.add(
            DhcpLease(
                ip_address=lease.get("ip_address", ""),
                mac_address=lease.get("mac_address", ""),
                hostname=lease.get("hostname"),
                subnet_id=lease.get("subnet_id"),
                client_id=lease.get("client_id"),
                valid_lifetime=lease.get("valid_lifetime"),
                expires_at=lease.get("expires_at"),
                state=lease.get("state", "active"),
                source=row.kind,
                fetched_at=now,
            )
        )

    row.last_seen = now
    row.last_error = None
    row.last_error_code = None
    row.updated_at = now
    write_audit(
        db,
        actor=current_user,
        action="dhcp_source.refresh",
        target_type="dhcp_source",
        target_id=str(row.id),
        context={"leases_fetched": len(leases), "kind": row.kind},
        request_ip=_request_ip(request),
    )
    db.commit()
    return {"leases_fetched": len(leases), "source": row.kind}


# ============================================
# AI gateway
# ============================================
#
# GET /ai/tools exposes the canonical tool whitelist over HTTP so the admin
# UI can render "What can the AI see?". POST /ai/query calls a provider's
# chat-completion endpoint with these tools.


class AIQueryRequest(BaseModel):
    """Body for POST /ai/query."""

    prompt: str = Field(..., min_length=1, max_length=4000)
    # Optional - the user can pick which configured provider to use. If
    # omitted, we pick the first active config row sorted by provider.
    provider: Optional[str] = None


@app.post(
    "/ai/query",
    tags=["ai"],
    summary="Send a prompt to the user's configured AI provider",
)
async def ai_query(
    payload: AIQueryRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("ai:query")),
    _csrf: None = Depends(require_csrf),
):
    """Run the chat-completion query loop on behalf of the caller.

    Picks the user's AI config (their `/me/ai-configs` row), forwards
    the prompt + read-only tool schemas, dispatches any tool calls the
    model requests, and returns the final answer. Audit-logged.

    Returns: `{answer, tool_calls, iterations, provider, model}`.
    """
    # Resolve which config row to use.
    q = (
        db.query(UserAIConfig)
        .filter(UserAIConfig.user_id == current_user.id)
        .filter(UserAIConfig.is_active.is_(True))
    )
    if payload.provider:
        q = q.filter(UserAIConfig.provider == payload.provider)
    cfg = q.order_by(UserAIConfig.provider).first()
    if cfg is None:
        raise HTTPException(
            status_code=422,
            detail=(
                "No active AI provider configured for this user. "
                "Add one in Settings -> AI (or POST /me/ai-configs)."
            ),
        )

    from netmapper import ai_query as ai_query_module  # local to keep cold-start lean

    try:
        result = await ai_query_module.run_query(
            provider=cfg.provider,
            api_key=cfg.api_key,  # EncryptedString gives plaintext on read
            model=cfg.model,
            base_url=cfg.base_url,
            user_prompt=payload.prompt,
            user=current_user,
            db=db,
        )
    except ai_query_module.AIQueryError as exc:
        # Audit even on failure - the AI was attempted.
        ai_gateway.audit_ai_query(
            db,
            user=current_user,
            prompt=payload.prompt,
            provider=cfg.provider,
            tool_calls=[],
            request_ip=_request_ip(request),
        )
        # Stamp the failure on the config row so the credentials
        # management view can surface "last attempt failed".
        cfg.last_used_at = datetime.now(timezone.utc)
        cfg.last_status = "error"
        cfg.last_error = _redaction.redact_text(exc)[:500]
        db.commit()
        raise HTTPException(
            status_code=422, detail=_redaction.redact_text(exc)
        ) from exc

    ai_gateway.audit_ai_query(
        db,
        user=current_user,
        prompt=payload.prompt,
        provider=cfg.provider,
        tool_calls=result.get("tool_calls", []),
        request_ip=_request_ip(request),
    )
    # Stamp the successful usage on the config row.
    cfg.last_used_at = datetime.now(timezone.utc)
    cfg.last_status = "ok"
    cfg.last_error = None
    cfg.total_queries = (cfg.total_queries or 0) + 1
    # Token usage when the provider reports it (Anthropic / OpenAI all do).
    usage = result.get("usage") or {}
    if isinstance(usage, dict):
        cfg.total_tokens_in = (cfg.total_tokens_in or 0) + int(
            usage.get("input_tokens", 0) or 0
        )
        cfg.total_tokens_out = (cfg.total_tokens_out or 0) + int(
            usage.get("output_tokens", 0) or 0
        )
    db.commit()

    return {
        **result,
        "provider": cfg.provider,
        "model": cfg.model or "(provider default)",
    }


@app.post(
    "/me/ai-configs/{config_id}/test",
    tags=["ai-configs"],
    summary="Verify an AI provider credential with a minimal probe call",
)
async def test_ai_config(
    config_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("ai:query")),
    _csrf: None = Depends(require_csrf),
):
    """Send a one-shot 'reply with "pong"' prompt to verify the
    credential / model / base_url combination actually works.

    Updates last_used_at / last_status / last_error on the row so the
    UI can show a fresh probe result even if no real /ai/query has run.
    Does NOT increment total_queries (probes are out-of-band).
    """
    cfg = (
        db.query(UserAIConfig)
        .filter(UserAIConfig.id == config_id)
        .filter(UserAIConfig.user_id == current_user.id)
        .first()
    )
    if cfg is None:
        raise HTTPException(status_code=404, detail="AI config not found.")

    from netmapper import ai_query as ai_query_module

    try:
        result = await ai_query_module.run_query(
            provider=cfg.provider,
            api_key=cfg.api_key,
            model=cfg.model,
            base_url=cfg.base_url,
            user_prompt="Respond with the single word: pong",
            user=current_user,
            db=db,
        )
    except ai_query_module.AIQueryError as exc:
        cfg.last_used_at = datetime.now(timezone.utc)
        cfg.last_status = "error"
        cfg.last_error = _redaction.redact_text(exc)[:500]
        db.commit()
        # The response carries a fixed message, not the exception text
        # (CodeQL py/stack-trace-exposure). The redacted detail goes to the
        # server log and to last_error, which the provider card shows.
        logger.warning(
            "AI config %d probe failed: %s",
            # The stored row id, not the path parameter (py/log-injection).
            cfg.id,
            log_safe(cfg.last_error),
        )
        return {
            "ok": False,
            "detail": (
                "Connection test failed. The last error is shown on the "
                "provider card."
            ),
        }

    cfg.last_used_at = datetime.now(timezone.utc)
    cfg.last_status = "ok"
    cfg.last_error = None
    db.commit()
    return {
        "ok": True,
        "detail": "Connection verified.",
        "answer_preview": (result.get("answer") or "")[:200],
        "iterations": result.get("iterations", 1),
    }


@app.get(
    "/ai/tools",
    tags=["ai"],
    summary="List the read-only tools the AI gateway exposes",
)
def list_ai_tools(
    current_user: User = Depends(get_current_user),
):
    """Return the OpenAI function-calling style schemas for every
    whitelisted tool. The list is the SAME regardless of which AI
    provider the user has configured - the gateway is provider-agnostic.

    Admins can review this list to understand exactly what the AI can
    read. The set is hand-curated in `ai_gateway.py` and intentionally
    excludes every write path; the AI cannot create / modify / delete
    anything via this gateway.
    """
    from netmapper import ai_gateway

    return {"tools": ai_gateway.tool_schemas()}


# ============================================
# MCP/AI credential store
# ============================================

# Supported providers. "copilot" is Azure OpenAI (Microsoft
# Copilot is built on it; users supply endpoint + deployment + key).
# "gemini" is Google AI Studio. "groq" is Groq Cloud. The AI gateway
# (ai_query.py) handles chat completions for every provider listed here.
_VALID_AI_PROVIDERS = frozenset(
    {
        "openai",
        "anthropic",
        "openrouter",
        "local",
        "copilot",  # Azure OpenAI / Microsoft Copilot
        "gemini",  # Google AI Studio
        "groq",  # Groq Cloud
    }
)
_VALID_AI_SCOPES = frozenset({"read-only", "suggest-action", "auto-remediate"})


class AIConfigCreate(BaseModel):
    """Request body for POST /me/ai-configs."""

    provider: str
    api_key: str
    model: Optional[str] = None
    base_url: Optional[str] = None
    scope: str = "read-only"


class AIConfigPatch(BaseModel):
    """Request body for PATCH /me/ai-configs/{id}."""

    api_key: Optional[str] = None
    model: Optional[str] = None
    base_url: Optional[str] = None
    scope: Optional[str] = None
    is_active: Optional[bool] = None


class AIConfigResponse(BaseModel):
    """Response model for an AI config - api_key NEVER included."""

    id: int
    user_id: int
    provider: str
    has_key: bool
    model: Optional[str] = None
    base_url: Optional[str] = None
    scope: str
    is_active: bool
    created_at: datetime
    updated_at: datetime
    # Usage tracking. last_used_at is None until the first
    # /ai/query (or /test) call against this row.
    last_used_at: Optional[datetime] = None
    total_queries: int = 0
    total_tokens_in: int = 0
    total_tokens_out: int = 0
    last_status: Optional[str] = None
    last_error: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


def _ai_config_response(row: UserAIConfig) -> AIConfigResponse:
    """Build an AIConfigResponse - never exposes the api_key value."""
    return AIConfigResponse(
        id=row.id,
        user_id=row.user_id,
        provider=row.provider,
        has_key=bool(row.api_key),
        model=row.model,
        base_url=row.base_url,
        scope=row.scope,
        is_active=row.is_active,
        created_at=row.created_at,
        updated_at=row.updated_at,
        last_used_at=row.last_used_at,
        total_queries=row.total_queries or 0,
        total_tokens_in=row.total_tokens_in or 0,
        total_tokens_out=row.total_tokens_out or 0,
        last_status=row.last_status,
        last_error=row.last_error,
    )


@app.get(
    "/me/ai-configs",
    response_model=List[AIConfigResponse],
    tags=["ai-config"],
    summary="List the calling user's AI provider configs",
)
def list_my_ai_configs(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return all AI provider configs for the calling user.

    The api_key is NEVER returned; use has_key to check whether one exists.
    Auth required (any authenticated user).
    """
    rows = (
        db.query(UserAIConfig)
        .filter(UserAIConfig.user_id == current_user.id)
        .order_by(UserAIConfig.provider)
        .all()
    )
    return [_ai_config_response(r) for r in rows]


def _checked_ai_base_url(provider: str, base_url: Optional[str]) -> Optional[str]:
    """Validate a base_url for ``provider`` (422 when the policy refuses it).

    https and public hosts only, except for the ``local`` provider, which may
    use http and private or loopback addresses. Link-local, metadata
    addresses and compose service names are always refused. Each request
    checks and pins the resolved address again (``ai_query``).
    """
    from netmapper import ai_query as ai_query_module

    try:
        return ai_query_module.validate_ai_base_url(provider, base_url)
    except ValueError as exc:
        raise HTTPException(
            status_code=422, detail=f"base_url rejected: {exc}"
        ) from exc


@app.post(
    "/me/ai-configs",
    response_model=AIConfigResponse,
    status_code=201,
    tags=["ai-config"],
    summary="Create an AI provider config for the calling user",
)
def create_my_ai_config(
    body: AIConfigCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("ai:query")),
    _csrf: None = Depends(require_csrf),
):
    """Store an encrypted AI provider credential for the calling user.

    The api_key is encrypted at rest. Enforces provider whitelist.
    Returns the saved config without the key (has_key: bool).
    Auth + CSRF required. Audit-logged (key value never in audit context).
    """
    if body.provider not in _VALID_AI_PROVIDERS:
        raise HTTPException(
            status_code=422,
            detail=f"provider must be one of: {sorted(_VALID_AI_PROVIDERS)}",
        )
    if body.scope not in _VALID_AI_SCOPES:
        raise HTTPException(
            status_code=422,
            detail=f"scope must be one of: {sorted(_VALID_AI_SCOPES)}",
        )
    base_url = _checked_ai_base_url(body.provider, body.base_url)

    # Check for existing config for this user+provider (unique constraint).
    existing = (
        db.query(UserAIConfig)
        .filter(
            UserAIConfig.user_id == current_user.id,
            UserAIConfig.provider == body.provider,
        )
        .first()
    )
    if existing is not None:
        raise HTTPException(
            status_code=409,
            detail=(
                f"An AI config for provider '{body.provider}' already exists. "
                "Use PATCH /me/ai-configs/{id} to update it."
            ),
        )

    now = datetime.now(timezone.utc)
    row = UserAIConfig(
        user_id=current_user.id,
        provider=body.provider,
        api_key=body.api_key,  # encrypted at rest by EncryptedString
        model=body.model,
        base_url=base_url,
        scope=body.scope,
        is_active=True,
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    db.flush()

    write_audit(
        db,
        actor=current_user,
        action="user_ai_config.create",
        target_type="user_ai_config",
        target_id=row.id,
        context={"provider": body.provider, "scope": body.scope},
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(row)
    logger.info(
        "ai_config: user=%r created config for provider=%r",
        current_user.username,
        log_safe(body.provider),
    )
    return _ai_config_response(row)


@app.patch(
    "/me/ai-configs/{config_id}",
    response_model=AIConfigResponse,
    tags=["ai-config"],
    summary="Update an AI provider config",
)
def patch_my_ai_config(
    config_id: int,
    body: AIConfigPatch,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("ai:query")),
    _csrf: None = Depends(require_csrf),
):
    """Update an AI provider config owned by the calling user.

    Only the caller's own configs are accessible (ownership enforced).
    Auth + CSRF required. Audit-logged (key value never in audit context).
    """
    row = (
        db.query(UserAIConfig)
        .filter(
            UserAIConfig.id == config_id,
            UserAIConfig.user_id == current_user.id,
        )
        .first()
    )
    if row is None:
        raise HTTPException(status_code=404, detail="AI config not found.")

    updated_fields: Dict[str, Any] = {}
    if body.api_key is not None:
        row.api_key = body.api_key
        updated_fields["api_key"] = "***REDACTED***"
    if body.model is not None:
        row.model = body.model
        updated_fields["model"] = body.model
    if body.base_url is not None:
        # An empty string clears the override (back to the provider default).
        row.base_url = _checked_ai_base_url(row.provider, body.base_url)
        updated_fields["base_url"] = row.base_url
    if body.scope is not None:
        if body.scope not in _VALID_AI_SCOPES:
            raise HTTPException(
                status_code=422,
                detail=f"scope must be one of: {sorted(_VALID_AI_SCOPES)}",
            )
        row.scope = body.scope
        updated_fields["scope"] = body.scope
    if body.is_active is not None:
        row.is_active = body.is_active
        updated_fields["is_active"] = body.is_active

    if not updated_fields:
        raise HTTPException(status_code=400, detail="No fields to update.")

    row.updated_at = datetime.now(timezone.utc)
    write_audit(
        db,
        actor=current_user,
        action="user_ai_config.update",
        target_type="user_ai_config",
        target_id=config_id,
        context={
            "provider": row.provider,
            "updated_fields": list(updated_fields.keys()),
        },
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(row)
    return _ai_config_response(row)


@app.delete(
    "/me/ai-configs/{config_id}",
    status_code=204,
    tags=["ai-config"],
    summary="Delete an AI provider config",
)
def delete_my_ai_config(
    config_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _csrf: None = Depends(require_csrf),
):
    """Delete an AI provider config owned by the calling user.

    Ownership enforced. Auth + CSRF required. Audit-logged.
    Returns 204 No Content on success.
    """
    row = (
        db.query(UserAIConfig)
        .filter(
            UserAIConfig.id == config_id,
            UserAIConfig.user_id == current_user.id,
        )
        .first()
    )
    if row is None:
        raise HTTPException(status_code=404, detail="AI config not found.")

    provider = row.provider
    db.delete(row)
    write_audit(
        db,
        actor=current_user,
        action="user_ai_config.delete",
        target_type="user_ai_config",
        target_id=config_id,
        context={"provider": provider},
        request_ip=_request_ip(request),
    )
    db.commit()
    logger.info(
        "ai_config: user=%r deleted config for provider=%r",
        current_user.username,
        provider,
    )
    return Response(status_code=204)


# ============================================
# AI conversation persistence
# ============================================
#
# Endpoints for per-user AI chat conversation CRUD and message posting.
# All mutating endpoints are CSRF-gated and audit-logged.
#
# Data model:
#   AIConversation  - one thread per row; FK to users (ON DELETE CASCADE)
#   AIMessage       - one message per row; FK to ai_conversations (CASCADE)
#
# Security:
#   - User isolation is enforced at the query layer (filter user_id ==
#     current_user.id). Attempting to access another user's conversation
#     returns 404 (not 403) to avoid leaking whether the id exists.
#   - POST .../messages pipes the full conversation history into the
#     existing ai_query.run_query loop. The underlying audit_ai_query call
#     in ai_gateway writes one audit row per LLM call - we do NOT
#     double-log here.
#   - The api_key is read from UserAIConfig via EncryptedString and never
#     logged or returned.


class AIConversationCreate(BaseModel):
    """Body for POST /me/ai-conversations."""

    provider: str
    model: Optional[str] = None


class AIConversationResponse(BaseModel):
    """Summary response for an AI conversation (list endpoint)."""

    id: int
    user_id: int
    title: Optional[str] = None
    provider: str
    model: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    message_count: int
    # pinned_at is None when not pinned.
    pinned_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class AIMessageResponse(BaseModel):
    """Response for a single AI message."""

    id: int
    conversation_id: int
    role: str
    content: str
    tool_calls_json: Optional[str] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AIConversationDetailResponse(BaseModel):
    """Full conversation response including all messages."""

    id: int
    user_id: int
    title: Optional[str] = None
    provider: str
    model: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    messages: List[AIMessageResponse]

    model_config = ConfigDict(from_attributes=True)


class AIMessageCreate(BaseModel):
    """Body for POST /me/ai-conversations/{id}/messages."""

    content: str = Field(..., min_length=1, max_length=4000)


def _conversation_response(
    conv: AIConversation, message_count: int
) -> AIConversationResponse:
    """Build an AIConversationResponse summary."""
    return AIConversationResponse(
        id=conv.id,
        user_id=conv.user_id,
        title=conv.title,
        provider=conv.provider,
        model=conv.model,
        created_at=conv.created_at,
        updated_at=conv.updated_at,
        message_count=message_count,
        pinned_at=conv.pinned_at,
    )


@app.get(
    "/me/ai-conversations",
    response_model=List[AIConversationResponse],
    tags=["ai-conversations"],
    summary="List the calling user's AI conversations",
)
def list_my_ai_conversations(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return a paginated list of AI conversations for the calling user.

    Sort order is pinned conversations first (by pinned_at DESC),
    then unpinned (by updated_at DESC). Pinned_at NULL sorts to the end.
    Each item includes a ``message_count`` for UI display.
    Auth required (any authenticated user).
    """
    from sqlalchemy import func as _func, case as _case

    # Pinned first (pinned_at IS NOT NULL -> sort value 0), then by pinned_at
    # DESC within pinned group, then unpinned by updated_at DESC.
    rows = (
        db.query(AIConversation)
        .filter(AIConversation.user_id == current_user.id)
        .order_by(
            _case(
                (AIConversation.pinned_at.isnot(None), 0),
                else_=1,
            ),
            AIConversation.pinned_at.desc().nullslast(),
            AIConversation.updated_at.desc(),
        )
        .offset(offset)
        .limit(limit)
        .all()
    )
    result = []
    for conv in rows:
        count = (
            db.query(_func.count(AIMessage.id))
            .filter(AIMessage.conversation_id == conv.id)
            .scalar()
            or 0
        )
        result.append(_conversation_response(conv, count))
    return result


@app.post(
    "/me/ai-conversations",
    response_model=AIConversationResponse,
    status_code=201,
    tags=["ai-conversations"],
    summary="Create a new empty AI conversation",
)
def create_my_ai_conversation(
    body: AIConversationCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("ai:query")),
    _csrf: None = Depends(require_csrf),
):
    """Create an empty AI conversation thread.

    The conversation is owned by the calling user. The provider must be one of
    the valid AI providers (_VALID_AI_PROVIDERS). Auth + CSRF required.
    Audit-logged (action='ai.conversation.create').
    """
    if body.provider not in _VALID_AI_PROVIDERS:
        raise HTTPException(
            status_code=422,
            detail=f"provider must be one of: {sorted(_VALID_AI_PROVIDERS)}",
        )

    now = datetime.now(timezone.utc)
    conv = AIConversation(
        user_id=current_user.id,
        title=None,
        provider=body.provider,
        model=body.model,
        created_at=now,
        updated_at=now,
    )
    db.add(conv)
    db.flush()  # realise the PK for the audit row

    write_audit(
        db,
        actor=current_user,
        action="ai.conversation.create",
        target_type="ai_conversation",
        target_id=conv.id,
        context={"provider": body.provider, "model": body.model},
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(conv)
    return _conversation_response(conv, message_count=0)


# ---------------------------------------------------------------------------
# AI Chat conversation search
#
# NOTE: This block MUST be declared BEFORE the /me/ai-conversations/{conversation_id}
# routes below. FastAPI matches routes in declaration order, so if the
# parameterised path were registered first the literal "/search" segment would
# be coerced into the conversation_id Path arg and the request would 422 with
# "Input should be a valid integer".
# ---------------------------------------------------------------------------


class AIConversationSearchResult(BaseModel):
    """One hit from GET /me/ai-conversations/search."""

    conversation_id: int
    conversation_title: Optional[str] = None
    snippet: str
    matched_in: str  # 'title' | 'message'
    message_id: Optional[int] = None
    occurred_at: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


@app.get(
    "/me/ai-conversations/search",
    response_model=List[AIConversationSearchResult],
    tags=["ai-conversations"],
    summary="Full-text search over conversation titles and message bodies",
)
def search_ai_conversations(
    q: str = Query(..., min_length=1, max_length=200),
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Search the calling user's AI conversations and messages.

    Performs a case-insensitive substring search across both conversation
    titles and message bodies.  Returns up to *limit* hits sorted by recency
    (most recently updated conversation first).

    Auth required (any authenticated user). No CSRF needed (read-only).
    """
    pattern = f"%{q}%"
    results: List[AIConversationSearchResult] = []

    # --- Title matches ---
    title_hits = (
        db.query(AIConversation)
        .filter(
            AIConversation.user_id == current_user.id,
            AIConversation.title.ilike(pattern),
        )
        .order_by(AIConversation.updated_at.desc())
        .limit(limit)
        .all()
    )
    for conv in title_hits:
        # Derive a short snippet from the title.
        _title = conv.title or ""
        _idx = _title.lower().find(q.lower())
        _snippet = (
            _title[max(0, _idx - 20) : _idx + 80].strip() if _idx >= 0 else _title[:80]
        )
        results.append(
            AIConversationSearchResult(
                conversation_id=conv.id,
                conversation_title=conv.title,
                snippet=_snippet,
                matched_in="title",
                message_id=None,
                occurred_at=iso_utc(conv.updated_at),
            )
        )

    # --- Message body matches ---
    msg_hits = (
        db.query(AIMessage)
        .join(AIConversation, AIConversation.id == AIMessage.conversation_id)
        .filter(
            AIConversation.user_id == current_user.id,
            AIMessage.content.ilike(pattern),
        )
        .order_by(AIMessage.created_at.desc())
        .limit(limit)
        .all()
    )
    seen_msg_ids = set()
    for msg in msg_hits:
        if msg.id in seen_msg_ids:
            continue
        seen_msg_ids.add(msg.id)
        _content = msg.content or ""
        _idx = _content.lower().find(q.lower())
        _snippet = (
            _content[max(0, _idx - 40) : _idx + 160].strip()
            if _idx >= 0
            else _content[:160]
        )
        # Fetch the parent conversation for the title.
        _conv = (
            db.query(AIConversation)
            .filter(AIConversation.id == msg.conversation_id)
            .first()
        )
        results.append(
            AIConversationSearchResult(
                conversation_id=msg.conversation_id,
                conversation_title=_conv.title if _conv else None,
                snippet=_snippet,
                matched_in="message",
                message_id=msg.id,
                occurred_at=iso_utc(msg.created_at),
            )
        )

    # Deduplicate by conversation_id + matched_in, sort by occurred_at desc, apply limit.
    unique: dict = {}
    for r in results:
        _key = (r.conversation_id, r.matched_in, r.message_id)
        if _key not in unique:
            unique[_key] = r
    sorted_results = sorted(
        unique.values(),
        key=lambda x: x.occurred_at or "",
        reverse=True,
    )[:limit]
    return sorted_results


@app.get(
    "/me/ai-conversations/{conversation_id}",
    response_model=AIConversationDetailResponse,
    tags=["ai-conversations"],
    summary="Get a conversation with all messages",
)
def get_my_ai_conversation(
    conversation_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return a single conversation and its full message list (oldest first).

    Returns 404 when the conversation does not exist or belongs to another user
    (ownership enforced; 404 not 403 to avoid leaking ID existence).
    Auth required.
    """
    conv = (
        db.query(AIConversation)
        .filter(
            AIConversation.id == conversation_id,
            AIConversation.user_id == current_user.id,
        )
        .first()
    )
    if conv is None:
        raise HTTPException(status_code=404, detail="Conversation not found.")

    messages = (
        db.query(AIMessage)
        .filter(AIMessage.conversation_id == conv.id)
        .order_by(AIMessage.created_at.asc())
        .all()
    )
    return AIConversationDetailResponse(
        id=conv.id,
        user_id=conv.user_id,
        title=conv.title,
        provider=conv.provider,
        model=conv.model,
        created_at=conv.created_at,
        updated_at=conv.updated_at,
        messages=[
            AIMessageResponse(
                id=m.id,
                conversation_id=m.conversation_id,
                role=m.role,
                content=m.content,
                tool_calls_json=m.tool_calls_json,
                created_at=m.created_at,
            )
            for m in messages
        ],
    )


@app.delete(
    "/me/ai-conversations/{conversation_id}",
    status_code=204,
    tags=["ai-conversations"],
    summary="Delete an AI conversation",
)
def delete_my_ai_conversation(
    conversation_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _csrf: None = Depends(require_csrf),
):
    """Delete a conversation and all its messages (ON DELETE CASCADE).

    Ownership enforced. Auth + CSRF required.
    Audit-logged (action='ai.conversation.delete').
    Returns 204 No Content on success.
    """
    conv = (
        db.query(AIConversation)
        .filter(
            AIConversation.id == conversation_id,
            AIConversation.user_id == current_user.id,
        )
        .first()
    )
    if conv is None:
        raise HTTPException(status_code=404, detail="Conversation not found.")

    write_audit(
        db,
        actor=current_user,
        action="ai.conversation.delete",
        target_type="ai_conversation",
        target_id=conversation_id,
        context={"provider": conv.provider, "title": conv.title},
        request_ip=_request_ip(request),
    )
    db.delete(conv)
    db.commit()
    return Response(status_code=204)


@app.post(
    "/me/ai-conversations/{conversation_id}/messages",
    response_model=AIMessageResponse,
    status_code=201,
    tags=["ai-conversations"],
    summary="Post a message to a conversation",
)
async def post_message_to_ai_conversation(
    conversation_id: int,
    body: AIMessageCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("ai:query")),
    _csrf: None = Depends(require_csrf),
):
    """Append a user message to the conversation and get the AI reply.

    Flow:
    1. Ownership check (404 if not owned by caller).
    2. Resolve the user's active AI config for this conversation's provider.
       Returns 422 if no active config exists.
    3. Persist the "user" message row.
    4. Auto-derive the conversation title from the first 80 chars of the
       user message when the title is still NULL.
    5. Build the prior-message history (role/content pairs) and call
       ai_query.run_query with that history so the model has context.
    6. Persist an "assistant" message row with the LLM's final answer.
    7. For each tool call the model made, persist a "tool" message row
       carrying the tool name and a result summary.
    8. Update conversation.updated_at.

    The underlying ai_gateway.audit_ai_query writes one audit row tagged
    'ai.query' - we do NOT double-log here.

    Returns the assistant's final AIMessage row.
    Auth + CSRF required.
    """
    import json as _json
    from netmapper import (
        ai_query as _ai_query_module,
    )  # local import keeps cold-start lean

    # 1. Ownership check.
    conv = (
        db.query(AIConversation)
        .filter(
            AIConversation.id == conversation_id,
            AIConversation.user_id == current_user.id,
        )
        .first()
    )
    if conv is None:
        raise HTTPException(status_code=404, detail="Conversation not found.")

    # 2. Resolve AI config for this conversation's provider.
    cfg = (
        db.query(UserAIConfig)
        .filter(
            UserAIConfig.user_id == current_user.id,
            UserAIConfig.provider == conv.provider,
            UserAIConfig.is_active.is_(True),
        )
        .first()
    )
    if cfg is None:
        raise HTTPException(
            status_code=422,
            detail=(
                f"No active AI config for provider '{conv.provider}'. "
                "Add one in Settings -> AI (or POST /me/ai-configs)."
            ),
        )

    now = datetime.now(timezone.utc)

    # 3. Persist the user message.
    user_msg = AIMessage(
        conversation_id=conv.id,
        role="user",
        content=body.content,
        tool_calls_json=None,
        created_at=now,
    )
    db.add(user_msg)
    db.flush()

    # 4. Auto-derive title from the first user message.
    if not conv.title:
        conv.title = body.content[:80]
        db.flush()

    # 5. Build prior-message history for the LLM (all messages before this one,
    #    oldest first, in OpenAI role/content shape). We exclude "tool" role rows
    #    here because the tool-result context is already embedded in the
    #    assistant turn's tool_calls_json; the underlying run_query loop handles
    #    live tool dispatch independently. We only need to feed the user/assistant
    #    exchange to give the model conversation context.
    prior_rows = (
        db.query(AIMessage)
        .filter(
            AIMessage.conversation_id == conv.id,
            AIMessage.id != user_msg.id,
            AIMessage.role.in_(["user", "assistant"]),
        )
        .order_by(AIMessage.created_at.asc())
        .all()
    )
    prior_messages = [{"role": m.role, "content": m.content} for m in prior_rows]

    # 6. Call the AI query loop.
    # Resolve effective scope. "suggest-action" is only activated
    # when the org-level toggle is on; otherwise fall back to "read-only".
    _effective_scope = cfg.scope or "read-only"
    if _effective_scope == "suggest-action":
        _org_row = db.query(OrganizationSettings).filter_by(id=1).first()
        _suggest_enabled = (
            bool(_org_row.ai_suggest_action_enabled)
            if _org_row and _org_row.ai_suggest_action_enabled is not None
            else False
        )
        if not _suggest_enabled:
            _effective_scope = "read-only"

    try:
        result = await _ai_query_module.run_query(
            provider=conv.provider,
            api_key=cfg.api_key,
            model=cfg.model,
            base_url=cfg.base_url,
            user_prompt=body.content,
            user=current_user,
            db=db,
            prior_messages=prior_messages,
            scope=_effective_scope,
        )
    except _ai_query_module.AIQueryError as exc:
        # Audit the failed attempt via the gateway helper then surface the error.
        ai_gateway.audit_ai_query(
            db,
            user=current_user,
            prompt=body.content,
            provider=conv.provider,
            tool_calls=[],
            request_ip=_request_ip(request),
        )
        db.commit()
        raise HTTPException(
            status_code=422, detail=_redaction.redact_text(exc)
        ) from exc

    # Audit (written by ai_gateway.audit_ai_query - no double-log needed).
    ai_gateway.audit_ai_query(
        db,
        user=current_user,
        prompt=body.content,
        provider=conv.provider,
        tool_calls=result.get("tool_calls", []),
        request_ip=_request_ip(request),
    )

    reply_at = datetime.now(timezone.utc)

    # 7. Persist the assistant message.
    tool_calls_list = result.get("tool_calls", [])
    tool_calls_json_str = _json.dumps(tool_calls_list) if tool_calls_list else None

    assistant_msg = AIMessage(
        conversation_id=conv.id,
        role="assistant",
        content=result.get("answer", ""),
        tool_calls_json=tool_calls_json_str,
        created_at=reply_at,
    )
    db.add(assistant_msg)
    db.flush()

    # 8. Update conversation.updated_at to now so it bubbles to the top of the
    #    list endpoint (ordered by updated_at DESC).
    conv.updated_at = reply_at
    db.flush()

    db.commit()
    db.refresh(assistant_msg)

    return AIMessageResponse(
        id=assistant_msg.id,
        conversation_id=assistant_msg.conversation_id,
        role=assistant_msg.role,
        content=assistant_msg.content,
        tool_calls_json=assistant_msg.tool_calls_json,
        created_at=assistant_msg.created_at,
    )


# ============================================
# AI chat: export, pinning, prompt templates, cache stats
# ============================================


# The conversation search route is declared earlier, before the
# /me/ai-conversations/{conversation_id} routes, so the literal
# "/search" segment does not get matched as an integer conversation_id by
# FastAPI's route resolver (which checks declaration order, not specificity).


# ---------------------------------------------------------------------------
# AI Chat conversation export to HTML
# ---------------------------------------------------------------------------


@app.get(
    "/me/ai-conversations/{conversation_id}/export.html",
    tags=["ai-conversations"],
    summary="Export a conversation as a self-contained HTML document",
)
def export_ai_conversation_html(
    conversation_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Produce a self-contained HTML render of the conversation.

    The HTML includes a NETMapper letterhead (org name, version, export date)
    and each message formatted as a block.  The document is suitable for
    browser print-to-PDF without any server-side PDF dependency.

    Ownership enforced (404 for another user's conversation).
    Auth required. No CSRF needed (read-only).
    """
    import html as _html_module

    conv = (
        db.query(AIConversation)
        .filter(
            AIConversation.id == conversation_id,
            AIConversation.user_id == current_user.id,
        )
        .first()
    )
    if conv is None:
        raise HTTPException(status_code=404, detail="Conversation not found.")

    messages = (
        db.query(AIMessage)
        .filter(AIMessage.conversation_id == conv.id)
        .order_by(AIMessage.created_at.asc())
        .all()
    )

    # Fetch org name for letterhead.
    org_row = db.query(OrganizationSettings).filter_by(id=1).first()
    org_name = (org_row.name if org_row and org_row.name else None) or "NETMapper"

    _app_version = app.version
    export_date = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    conv_title = _html_module.escape(conv.title or "(untitled)")
    provider_str = _html_module.escape(conv.provider)

    # Build message blocks.
    msg_blocks = []
    for msg in messages:
        _role = _html_module.escape(msg.role)
        _content_escaped = _html_module.escape(msg.content)
        _ts = msg.created_at.strftime("%Y-%m-%d %H:%M UTC") if msg.created_at else ""
        _role_class = {
            "user": "role-user",
            "assistant": "role-assistant",
            "tool": "role-tool",
        }.get(msg.role, "role-other")
        msg_blocks.append(
            f'<div class="message {_role_class}">'
            f'<div class="message-header"><span class="role">{_role}</span>'
            f'<span class="ts">{_html_module.escape(_ts)}</span></div>'
            f'<pre class="message-body">{_content_escaped}</pre>'
            f"</div>"
        )
    msgs_html = "\n".join(msg_blocks)

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>{_html_module.escape(org_name)} - AI Conversation Export</title>
<style>
  body {{ font-family: "Source Sans 3", system-ui, -apple-system, "Segoe UI", Roboto,
                       Arial, sans-serif;
          max-width: 900px; margin: 40px auto; color: #222; }}
  .letterhead {{ border-bottom: 2px solid #1976d2; padding-bottom: 12px; margin-bottom: 24px; }}
  .letterhead h1 {{ margin: 0; font-size: 1.4em; color: #1976d2; }}
  .letterhead p {{ margin: 4px 0; font-size: 0.9em; color: #555; }}
  .conversation-title {{ font-size: 1.2em; font-weight: bold; margin-bottom: 16px; }}
  .message {{ border: 1px solid #ddd; border-radius: 6px; margin-bottom: 12px; padding: 12px; }}
  .role-user {{ background: #e8f4fd; }}
  .role-assistant {{ background: #f0fff4; }}
  .role-tool {{ background: #fff8e1; }}
  .message-header {{ display: flex; justify-content: space-between; margin-bottom: 6px; }}
  .role {{ font-weight: bold; text-transform: capitalize; }}
  .ts {{ font-size: 0.8em; color: #888; }}
  .message-body {{ white-space: pre-wrap; word-break: break-word; margin: 0;
                   font-family: "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo,
                                Consolas, monospace;
                   font-size: 0.9em; }}
  @media print {{ body {{ margin: 20px; }} }}
</style>
</head>
<body>
<div class="letterhead">
  <h1>{_html_module.escape(org_name)}</h1>
  <p>NETMapper v{_html_module.escape(_app_version)} &mdash; AI Conversation Export</p>
  <p>Provider: {provider_str} &mdash; Exported: {_html_module.escape(export_date)}</p>
</div>
<div class="conversation-title">{conv_title}</div>
{msgs_html}
</body>
</html>"""

    filename = (
        f"netmapper-ai-conversation-{conversation_id}-"
        f"{datetime.now(timezone.utc).strftime('%Y%m%d')}.html"
    )
    return HTMLResponse(
        content=html_content,
        media_type="text/html; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ---------------------------------------------------------------------------
# AI conversation pin / unpin
# ---------------------------------------------------------------------------


@app.post(
    "/me/ai-conversations/{conversation_id}/pin",
    response_model=AIConversationResponse,
    tags=["ai-conversations"],
    summary="Pin an AI conversation",
)
def pin_ai_conversation(
    conversation_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _csrf: None = Depends(require_csrf),
):
    """Pin a conversation so it sorts to the top of the conversation list.

    Sets ``pinned_at`` to now (UTC).  Idempotent: pinning an already-pinned
    conversation refreshes the timestamp.
    Ownership enforced. Auth + CSRF required.
    """
    from sqlalchemy import func as _func

    conv = (
        db.query(AIConversation)
        .filter(
            AIConversation.id == conversation_id,
            AIConversation.user_id == current_user.id,
        )
        .first()
    )
    if conv is None:
        raise HTTPException(status_code=404, detail="Conversation not found.")

    conv.pinned_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(conv)
    count = (
        db.query(_func.count(AIMessage.id))
        .filter(AIMessage.conversation_id == conv.id)
        .scalar()
        or 0
    )
    return _conversation_response(conv, count)


@app.post(
    "/me/ai-conversations/{conversation_id}/unpin",
    response_model=AIConversationResponse,
    tags=["ai-conversations"],
    summary="Unpin an AI conversation",
)
def unpin_ai_conversation(
    conversation_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    _csrf: None = Depends(require_csrf),
):
    """Remove the pin from a conversation.

    Sets ``pinned_at`` to NULL.  Idempotent.
    Ownership enforced. Auth + CSRF required.
    """
    from sqlalchemy import func as _func

    conv = (
        db.query(AIConversation)
        .filter(
            AIConversation.id == conversation_id,
            AIConversation.user_id == current_user.id,
        )
        .first()
    )
    if conv is None:
        raise HTTPException(status_code=404, detail="Conversation not found.")

    conv.pinned_at = None
    db.commit()
    db.refresh(conv)
    count = (
        db.query(_func.count(AIMessage.id))
        .filter(AIMessage.conversation_id == conv.id)
        .scalar()
        or 0
    )
    return _conversation_response(conv, count)


# ---------------------------------------------------------------------------
# AI prompt template library
# ---------------------------------------------------------------------------


class AiPromptTemplateCreate(BaseModel):
    """Body for POST /ai/prompt-templates."""

    name: str = Field(..., min_length=1, max_length=100)
    body: str = Field(..., min_length=1, max_length=4000)
    scope: str = Field(default="mine")  # 'mine' | 'org'


class AiPromptTemplatePatch(BaseModel):
    """Body for PUT /ai/prompt-templates/{id}."""

    name: Optional[str] = Field(default=None, min_length=1, max_length=100)
    body: Optional[str] = Field(default=None, min_length=1, max_length=4000)


class AiPromptTemplateResponse(BaseModel):
    """Response for a single prompt template."""

    id: int
    name: str
    body: str
    user_id: Optional[int] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


@app.get(
    "/ai/prompt-templates",
    response_model=List[AiPromptTemplateResponse],
    tags=["ai-prompt-templates"],
    summary="List prompt templates (own + org-wide)",
)
def list_ai_prompt_templates(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("ai:query")),
):
    """Return the calling user's own templates plus all org-wide templates.

    Sorted by name. Permission: ai:query.
    """
    from sqlalchemy import or_ as _or

    rows = (
        db.query(AiPromptTemplate)
        .filter(
            _or(
                AiPromptTemplate.user_id == current_user.id,
                AiPromptTemplate.user_id.is_(None),
            )
        )
        .order_by(AiPromptTemplate.name.asc())
        .all()
    )
    return [
        AiPromptTemplateResponse(
            id=r.id,
            name=r.name,
            body=r.body,
            user_id=r.user_id,
            created_at=r.created_at,
            updated_at=r.updated_at,
        )
        for r in rows
    ]


@app.post(
    "/ai/prompt-templates",
    response_model=AiPromptTemplateResponse,
    status_code=201,
    tags=["ai-prompt-templates"],
    summary="Create a prompt template",
)
def create_ai_prompt_template(
    body: AiPromptTemplateCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("ai:query")),
    _csrf: None = Depends(require_csrf),
):
    """Create a new prompt template.

    ``scope='org'`` creates an org-wide template (user_id=NULL); requires admin.
    ``scope='mine'`` creates a personal template (user_id=current).
    Permission: ai:query (scope='mine') or admin (scope='org').
    CSRF required.
    Audit-logged (action='ai.prompt_template.create').
    """
    if body.scope not in ("mine", "org"):
        raise HTTPException(status_code=422, detail="scope must be 'mine' or 'org'.")
    if body.scope == "org" and current_user.role != "admin":
        raise HTTPException(
            status_code=403, detail="Only admins can create org-wide templates."
        )

    owner_id = None if body.scope == "org" else current_user.id

    # Check uniqueness for user-owned templates at the application layer.
    # (SQL UNIQUE on (name, user_id) handles user-owned; NULL-NULL collisions
    # are checked here for org-wide.)
    existing = (
        db.query(AiPromptTemplate)
        .filter(
            AiPromptTemplate.name == body.name,
            AiPromptTemplate.user_id == owner_id,
        )
        .first()
    )
    if existing:
        raise HTTPException(
            status_code=409,
            detail=f"A template named {body.name!r} already exists in this scope.",
        )

    now = datetime.now(timezone.utc)
    tpl = AiPromptTemplate(
        name=body.name,
        body=body.body,
        user_id=owner_id,
        created_at=now,
        updated_at=now,
    )
    db.add(tpl)
    db.flush()

    write_audit(
        db,
        actor=current_user,
        action="ai.prompt_template.create",
        target_type="ai_prompt_template",
        target_id=tpl.id,
        context={"name": body.name, "scope": body.scope},
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(tpl)
    return AiPromptTemplateResponse(
        id=tpl.id,
        name=tpl.name,
        body=tpl.body,
        user_id=tpl.user_id,
        created_at=tpl.created_at,
        updated_at=tpl.updated_at,
    )


@app.put(
    "/ai/prompt-templates/{template_id}",
    response_model=AiPromptTemplateResponse,
    tags=["ai-prompt-templates"],
    summary="Update a prompt template",
)
def update_ai_prompt_template(
    template_id: int,
    body: AiPromptTemplatePatch,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("ai:query")),
    _csrf: None = Depends(require_csrf),
):
    """Update a prompt template's name and/or body.

    Only the template owner or an admin may update. Attempting to update
    another user's personal template returns 403. Org-wide templates
    (user_id=NULL) require admin.
    Permission: ai:query + ownership or admin.
    CSRF required.
    Audit-logged.
    """
    tpl = db.query(AiPromptTemplate).filter(AiPromptTemplate.id == template_id).first()
    if tpl is None:
        raise HTTPException(status_code=404, detail="Template not found.")

    # Permission check: user owns it or is admin.
    if tpl.user_id is None:
        # Org-wide template.
        if current_user.role != "admin":
            raise HTTPException(
                status_code=403, detail="Only admins can edit org-wide templates."
            )
    elif tpl.user_id != current_user.id:
        if current_user.role != "admin":
            raise HTTPException(status_code=403, detail="You do not own this template.")

    if body.name is not None:
        tpl.name = body.name
    if body.body is not None:
        tpl.body = body.body
    tpl.updated_at = datetime.now(timezone.utc)

    write_audit(
        db,
        actor=current_user,
        action="ai.prompt_template.update",
        target_type="ai_prompt_template",
        target_id=tpl.id,
        context={"name": tpl.name},
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(tpl)
    return AiPromptTemplateResponse(
        id=tpl.id,
        name=tpl.name,
        body=tpl.body,
        user_id=tpl.user_id,
        created_at=tpl.created_at,
        updated_at=tpl.updated_at,
    )


@app.delete(
    "/ai/prompt-templates/{template_id}",
    status_code=204,
    tags=["ai-prompt-templates"],
    summary="Delete a prompt template",
)
def delete_ai_prompt_template(
    template_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("ai:query")),
    _csrf: None = Depends(require_csrf),
):
    """Delete a prompt template.

    Same ownership rules as PUT. Returns 204 on success.
    """
    tpl = db.query(AiPromptTemplate).filter(AiPromptTemplate.id == template_id).first()
    if tpl is None:
        raise HTTPException(status_code=404, detail="Template not found.")

    if tpl.user_id is None:
        if current_user.role != "admin":
            raise HTTPException(
                status_code=403, detail="Only admins can delete org-wide templates."
            )
    elif tpl.user_id != current_user.id:
        if current_user.role != "admin":
            raise HTTPException(status_code=403, detail="You do not own this template.")

    write_audit(
        db,
        actor=current_user,
        action="ai.prompt_template.delete",
        target_type="ai_prompt_template",
        target_id=tpl.id,
        context={"name": tpl.name},
        request_ip=_request_ip(request),
    )
    db.delete(tpl)
    db.commit()
    return Response(status_code=204)


# ---------------------------------------------------------------------------
# AI cache stats (admin endpoint)
# ---------------------------------------------------------------------------


class AiCacheStatsResponse(BaseModel):
    """Response for GET /admin/ai-cache/stats."""

    hits: int
    misses: int
    size: int
    capacity: int
    ttl_seconds: int

    model_config = ConfigDict(from_attributes=True)


@app.get(
    "/admin/ai-cache/stats",
    response_model=AiCacheStatsResponse,
    tags=["ai-cache"],
    summary="AI response cache statistics",
)
def get_ai_cache_stats(
    current_user: User = Depends(require_admin),
):
    """Return current in-memory AI response cache statistics.

    Includes hit count, miss count, current size, capacity cap, and TTL.
    Permission: admin only.
    """
    stats = _ai_cache_mod.get_stats()
    return AiCacheStatsResponse(
        hits=stats["hits"],
        misses=stats["misses"],
        size=stats["size"],
        capacity=stats["capacity"],
        ttl_seconds=stats["ttl_seconds"],
    )


# ============================================
# Auto-update check (notify-only)
# ============================================


@app.get(
    "/update-check",
    tags=["system"],
    summary="Check for a newer NETMapper release",
)
def get_update_check(
    current_user: User = Depends(get_current_user),
):
    """Return the last update-check result plus a timestamp.

    The result is cached in memory for up to 1 hour (UPDATE_CHECK_CACHE_SECONDS)
    to avoid hammering the GitHub API.  Auth required (any authenticated user).

    Returns:
        ``{result, checked_at, current_version}`` where ``result`` is
        ``{latest_version, release_url, release_notes, is_newer}`` or null
        when no check has completed yet or the last check failed.

        Admins also get ``enabled``, ``error``, ``details`` (latest GitHub
        release: date, URL, capped notes, Breaking flag, skipped versions
        and the validated release.env values), ``details_error``,
        ``refresh_cooldown_seconds`` and ``next_refresh_at`` for the Updates
        page. The app never runs the upgrade itself.
    """
    from netmapper.auth import _is_admin  # noqa: PLC0415

    return _update_check.get_cached_result(include_details=_is_admin(current_user))


@app.post(
    "/update-check/refresh",
    tags=["system"],
    summary="Run the update check now (admin)",
    dependencies=[Depends(require_csrf)],
    responses={
        409: {"description": "The update check is turned off"},
        429: {"description": "A manual check ran less than a minute ago"},
    },
)
def refresh_update_check(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Re-run the update check now ("Check now" on the Updates page).

    Admin-only and CSRF-gated. One manual run per
    ``MANUAL_REFRESH_COOLDOWN_SECONDS`` (429 with Retry-After within it).
    409 when a plugin turned the check off. Writes an audit row. Returns the
    same admin shape as ``GET /update-check``.
    """
    try:
        body = _update_check.refresh_now()
    except _update_check.UpdateCheckDisabled:
        raise HTTPException(status_code=409, detail="The update check is turned off.")
    except _update_check.RefreshCooldown as exc:
        raise HTTPException(
            status_code=429,
            detail="A check ran a moment ago. Try again shortly.",
            headers={"Retry-After": str(exc.retry_after)},
        )
    details = body.get("details") or {}
    write_audit(
        db,
        actor=current_user,
        action="update_check.refresh",
        target_type="system",
        context={
            "latest_version": details.get("latest_version"),
            "is_newer": details.get("is_newer"),
            "failed": body.get("error") is not None
            or body.get("details_error") is not None,
        },
        request_ip=_client_ip(request),
    )
    db.commit()
    return body


# ============================================
# 2FA TOTP management endpoints
# ============================================

import json as _json_2fa  # noqa: E402  # local alias to avoid re-import conflict


def _client_ip(request: Request) -> Optional[str]:
    """Best-effort client IP from the Starlette Request, for AuditLog rows.

    Returns the connecting peer's address when Starlette exposes one. Tests
    using TestClient produce ``"testclient"`` here.
    """
    try:
        return request.client.host if request.client else None
    except Exception:  # noqa: BLE001
        return None


class TwoFactorStatusResponse(BaseModel):
    enabled: bool
    verified_at: Optional[datetime] = None
    backup_codes_remaining: int = 0

    model_config = ConfigDict(from_attributes=True)


class TwoFactorSetupResponse(BaseModel):
    secret: str
    provisioning_uri: str
    backup_codes: list

    model_config = ConfigDict(from_attributes=True)


class TwoFactorSetupRequest(BaseModel):
    """Body for POST /me/2fa/setup: re-authentication for the change."""

    password: str = Field(..., max_length=1024)
    # Current 6-digit TOTP code. Required only when 2FA is already on.
    code: Optional[str] = Field(default=None, max_length=32)


class TwoFactorVerifyRequest(BaseModel):
    code: str


class TwoFactorDisableRequest(BaseModel):
    password: str = Field(..., max_length=1024)
    # Current TOTP code or an unused backup code. Required when 2FA is on.
    code: Optional[str] = Field(default=None, max_length=32)


class TwoFactorRegenBackupCodesRequest(BaseModel):
    password: str = Field(..., max_length=1024)
    # Current TOTP code or an unused backup code. Required.
    code: Optional[str] = Field(default=None, max_length=32)


def _check_second_factor(user: User, code: Optional[str]) -> bool:
    """True when ``code`` is the user's current TOTP code or a backup code.

    A matching backup code is consumed (removed from ``backup_codes_json``);
    the caller commits. Used to re-authenticate changes to the second factor,
    so a stolen session plus the password is not enough.
    """
    from netmapper.two_factor import verify_backup_code, verify_totp

    if not code:
        return False
    secret = getattr(user, "totp_secret_encrypted", None)
    if secret and verify_totp(secret, code):
        return True
    raw = getattr(user, "backup_codes_json", None)
    try:
        hashes = _json_2fa.loads(raw) if raw else []
    except (ValueError, TypeError):
        hashes = []
    if not isinstance(hashes, list):
        return False
    matched = verify_backup_code(code, hashes)
    if matched is None:
        return False
    hashes.remove(matched)
    user.backup_codes_json = _json_2fa.dumps(hashes)
    return True


@app.get(
    "/me/2fa/status",
    response_model=TwoFactorStatusResponse,
    tags=["2fa"],
    summary="Get the current user's 2FA status",
)
def get_2fa_status(
    current_user: User = Depends(get_current_user),
):
    """Return the 2FA status for the authenticated user.

    Used by the frontend to decide which 2FA setup UI state to render.
    Returns: {enabled, verified_at, backup_codes_remaining}.
    backup_codes_remaining counts unconsumed backup codes; 0 when none exist.
    """
    remaining = 0
    raw = getattr(current_user, "backup_codes_json", None)
    if raw:
        try:
            remaining = len(_json_2fa.loads(raw))
        except (ValueError, TypeError):
            remaining = 0

    return TwoFactorStatusResponse(
        enabled=bool(getattr(current_user, "totp_enabled", False)),
        verified_at=getattr(current_user, "totp_verified_at", None),
        backup_codes_remaining=remaining,
    )


@app.post(
    "/me/2fa/setup",
    response_model=TwoFactorSetupResponse,
    tags=["2fa"],
    summary="Begin 2FA setup - generate secret + backup codes",
    dependencies=[Depends(require_csrf), Depends(require_cookie_session)],
)
def setup_2fa(
    request: Request,
    payload: TwoFactorSetupRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Generate a new pending TOTP secret and 10 backup codes.

    Re-authentication: the body must carry the current ``password``, and,
    when 2FA is already on, the current TOTP ``code``. A session alone is
    not enough to change the second factor. A wrong password or code
    returns HTTP 400 (not 401, so the SPA does not sign the user out).

    The new secret and backup-code hashes go to the pending columns only.
    The active 2FA state (``totp_enabled``, the active secret and backup
    codes) does not change until POST /me/2fa/verify succeeds with a code
    from the new secret. Returns the plaintext backup codes ONCE; they are
    never echoed again. The provisioning_uri is suitable for QR-code display.

    Calling setup again before verify replaces the pending secret.

    Audit: writes 2fa.setup action with NO secret fields in context.
    """
    from netmapper.security import verify_password as _verify_password
    from netmapper.two_factor import (
        generate_secret,
        generate_provisioning_uri,
        generate_backup_codes,
        hash_backup_code,
        verify_totp,
    )

    failure_reason: Optional[str] = None
    if not _verify_password(payload.password, current_user.hashed_password):
        failure_reason = "bad_password"
    elif getattr(current_user, "totp_enabled", False):
        active_secret = getattr(current_user, "totp_secret_encrypted", None)
        if (
            not payload.code
            or not active_secret
            or not verify_totp(active_secret, payload.code)
        ):
            failure_reason = "bad_totp_code"
    if failure_reason is not None:
        write_audit(
            db,
            actor=current_user,
            action="2fa.setup.failure",
            target_type="user",
            target_id=current_user.id,
            context={"reason": failure_reason},
            request_ip=_client_ip(request),
        )
        db.commit()
        raise HTTPException(
            status_code=400,
            detail=(
                "Incorrect password."
                if failure_reason == "bad_password"
                else "The current authenticator code is missing or incorrect."
            ),
        )

    secret = generate_secret()
    email = getattr(current_user, "email", None) or current_user.username
    provisioning_uri = generate_provisioning_uri(secret, email)
    backup_codes_plain = generate_backup_codes(10)

    # Hash backup codes for storage; plaintext list returned once.
    backup_hashes = [hash_backup_code(code) for code in backup_codes_plain]

    # Store the (encrypted) secret and backup hashes as PENDING. The active
    # 2FA state stays as it is until verify succeeds.
    current_user.totp_pending_secret_encrypted = secret
    current_user.totp_pending_backup_codes_json = _json_2fa.dumps(backup_hashes)

    write_audit(
        db,
        actor=current_user,
        action="2fa.setup",
        target_type="user",
        target_id=current_user.id,
        context={"step": "pending_verify"},
        request_ip=_client_ip(request),
    )
    db.commit()

    return TwoFactorSetupResponse(
        secret=secret,
        provisioning_uri=provisioning_uri,
        backup_codes=backup_codes_plain,
    )


@app.post(
    "/me/2fa/verify",
    tags=["2fa"],
    summary="Verify a TOTP code to activate 2FA",
    dependencies=[Depends(require_csrf), Depends(require_cookie_session)],
)
def verify_2fa(
    request: Request,
    response: Response,
    payload: TwoFactorVerifyRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Verify a TOTP code against the pending secret and activate 2FA.

    The user must call POST /me/2fa/setup first to generate a secret, then
    scan the QR code with their authenticator app, then POST /me/2fa/verify
    with the 6-digit code. Only on a correct code does the pending secret
    (and its backup codes) become active and totp_enabled become True.

    On success every other session of the user is revoked; this response
    sets fresh session cookies so the caller stays signed in.

    Returns: {enabled: true} on success.
    HTTP 400 if no secret has been set up yet.
    HTTP 422 if the code is wrong.
    """
    from netmapper.two_factor import verify_totp

    pending = getattr(current_user, "totp_pending_secret_encrypted", None)
    # Rows from before migration 0051 kept an unverified secret in the
    # active column with totp_enabled=False; accept that one too.
    legacy = (
        getattr(current_user, "totp_secret_encrypted", None)
        if not getattr(current_user, "totp_enabled", False)
        else None
    )
    secret = pending or legacy
    if not secret:
        raise HTTPException(
            status_code=400,
            detail="No TOTP secret found. Call POST /me/2fa/setup first.",
        )

    if not verify_totp(secret, payload.code):
        raise HTTPException(
            status_code=422,
            detail="TOTP code is incorrect or expired. Try again.",
        )

    if pending:
        current_user.totp_secret_encrypted = pending
        current_user.backup_codes_json = current_user.totp_pending_backup_codes_json
        current_user.totp_pending_secret_encrypted = None
        current_user.totp_pending_backup_codes_json = None
    current_user.totp_enabled = True
    current_user.totp_verified_at = datetime.now(timezone.utc)
    _auth_revoke_user_sessions(current_user)
    _auth_issue_session_cookies(response, current_user)

    write_audit(
        db,
        actor=current_user,
        action="2fa.enabled",
        target_type="user",
        target_id=current_user.id,
        request_ip=_client_ip(request),
    )
    db.commit()

    logger.info("Auth: user %r enabled 2FA successfully", current_user.username)
    return {"enabled": True}


@app.post(
    "/me/2fa/disable",
    tags=["2fa"],
    summary="Disable 2FA after re-authenticating with password",
    dependencies=[Depends(require_csrf), Depends(require_cookie_session)],
)
def disable_2fa(
    request: Request,
    response: Response,
    payload: TwoFactorDisableRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Disable TOTP 2FA after verifying the password and the second factor.

    Re-authentication: the body must carry the current ``password`` and,
    when 2FA is on, ``code``: the current TOTP code or an unused backup
    code. A session plus the password alone is not enough.

    Clears totp_secret_encrypted, totp_enabled, totp_verified_at,
    backup_codes_json and any pending enrolment. A re-enable requires going
    through setup + verify again. Every other session of the user is
    revoked; this response sets fresh session cookies for the caller.

    Returns: {disabled: true} on success.
    HTTP 401 if the password is wrong.
    HTTP 400 if 2FA is on and the code is missing or wrong (not 401, so
    the SPA does not sign the user out).
    """
    from netmapper.security import verify_password as _verify_password

    failure_reason: Optional[str] = None
    if not _verify_password(payload.password, current_user.hashed_password):
        failure_reason = "bad_password"
    elif getattr(current_user, "totp_enabled", False) and not _check_second_factor(
        current_user, payload.code
    ):
        failure_reason = "bad_totp_code"
    if failure_reason is not None:
        write_audit(
            db,
            actor=current_user,
            action="2fa.disable.failure",
            target_type="user",
            target_id=current_user.id,
            context={"reason": failure_reason},
            request_ip=_client_ip(request),
        )
        db.commit()
        if failure_reason == "bad_password":
            raise HTTPException(status_code=401, detail="Incorrect password.")
        raise HTTPException(
            status_code=400,
            detail="The authenticator code or backup code is missing or incorrect.",
        )

    current_user.totp_secret_encrypted = None
    current_user.totp_enabled = False
    current_user.totp_verified_at = None
    current_user.backup_codes_json = None
    current_user.totp_pending_secret_encrypted = None
    current_user.totp_pending_backup_codes_json = None
    _auth_revoke_user_sessions(current_user)
    _auth_issue_session_cookies(response, current_user)

    write_audit(
        db,
        actor=current_user,
        action="2fa.disabled",
        target_type="user",
        target_id=current_user.id,
        request_ip=_client_ip(request),
    )
    db.commit()

    logger.info("Auth: user %r disabled 2FA", current_user.username)
    return {"disabled": True}


@app.post(
    "/me/2fa/regenerate-backup-codes",
    tags=["2fa"],
    summary="Regenerate 2FA backup codes after re-authenticating",
    dependencies=[Depends(require_csrf), Depends(require_cookie_session)],
)
def regenerate_backup_codes(
    request: Request,
    payload: TwoFactorRegenBackupCodesRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Regenerate 10 new backup codes after verifying password and second factor.

    Re-authentication: the body must carry the current ``password`` and
    ``code``: the current TOTP code or an unused backup code.

    Replaces all existing backup codes. Returns the plaintext codes ONCE.
    2FA must be enabled before calling this endpoint.

    HTTP 400 if 2FA is not enabled, or the code is missing or wrong.
    HTTP 401 if the password is wrong.
    """
    from netmapper.security import verify_password as _verify_password
    from netmapper.two_factor import generate_backup_codes, hash_backup_code

    if not getattr(current_user, "totp_enabled", False):
        raise HTTPException(
            status_code=400,
            detail="2FA is not enabled. Enable it first.",
        )

    failure_reason: Optional[str] = None
    if not _verify_password(payload.password, current_user.hashed_password):
        failure_reason = "bad_password"
    elif not _check_second_factor(current_user, payload.code):
        failure_reason = "bad_totp_code"
    if failure_reason is not None:
        write_audit(
            db,
            actor=current_user,
            action="2fa.backup_codes.regenerate.failure",
            target_type="user",
            target_id=current_user.id,
            context={"reason": failure_reason},
            request_ip=_client_ip(request),
        )
        db.commit()
        if failure_reason == "bad_password":
            raise HTTPException(status_code=401, detail="Incorrect password.")
        raise HTTPException(
            status_code=400,
            detail="The authenticator code or backup code is missing or incorrect.",
        )

    backup_codes_plain = generate_backup_codes(10)
    backup_hashes = [hash_backup_code(code) for code in backup_codes_plain]
    current_user.backup_codes_json = _json_2fa.dumps(backup_hashes)

    write_audit(
        db,
        actor=current_user,
        action="2fa.backup_codes.regenerated",
        target_type="user",
        target_id=current_user.id,
        request_ip=_client_ip(request),
    )
    db.commit()

    return {"backup_codes": backup_codes_plain}


# ============================================
# Prometheus /metrics endpoint
# ============================================


@app.get(
    "/metrics",
    tags=["observability"],
    summary="Prometheus metrics endpoint",
    response_class=Response,
    include_in_schema=True,
)
def get_metrics(request: Request, db: Session = Depends(get_db)):
    """Return Prometheus exposition format metrics.

    Auth gate: if ``NETMAPPER_METRICS_TOKEN`` env var is set, requires
    ``Authorization: Bearer <token>`` matching it (constant-time compare).
    If unset, the endpoint is open (inside-cluster scraping pattern).

    Content-Type: ``text/plain; version=0.0.4; charset=utf-8`` (Prometheus
    standard).

    Available metrics:
      - netmapper_scan_total{trigger,status}
      - netmapper_scan_duration_seconds{trigger}
      - netmapper_device_count{status}
      - netmapper_switch_count{status}
      - netmapper_alert_count{severity}
      - netmapper_audit_log_total
      - netmapper_http_requests_total{method,status}
      - netmapper_http_request_duration_seconds{method,path_template}
      - netmapper_build_info{version,python_version}
    """
    return _metrics_mod.metrics_endpoint(request, db)


# ============================================
# Service-account API tokens (/admin/api-tokens)
# ============================================
#
# All endpoints are admin-only and need a cookie session
# (require_cookie_session): an API token, or a login JWT sent as a bearer
# header, gets 403, so a leaked token cannot mint, rotate or revoke tokens.
# POST / DELETE / POST .../rotate are also CSRF-gated.
#
# An admin manages two kinds of tokens: their own, and the tokens of every
# service user (POST /admin/users/{id}/api-tokens creates one). The tokens
# of other admins and normal users stay private to them.
_TOKEN_MANAGEMENT_DEPENDENCIES = [Depends(require_cookie_session)]


class ApiTokenCreateRequest(BaseModel):
    """Body for POST /admin/api-tokens."""

    name: str
    scope: str  # Space-separated permission strings; validated against VALID_SCOPES
    expires_in_days: Optional[int] = Field(
        None,
        ge=1,
        le=3650,
        description="Token lifetime in days from now. Omit for a never-expiring token.",
    )


class ApiTokenResponse(BaseModel):
    """List/read response for an API token (never includes token_hash or plaintext)."""

    id: int
    name: str
    token_prefix: str
    scope: str
    expires_at: Optional[datetime]
    last_used_at: Optional[datetime]
    created_at: datetime
    revoked_at: Optional[datetime]
    is_active: bool
    # The user the token acts as: the token gets this user's role.
    owner_id: int
    owner_username: str
    owner_is_service_account: bool = False

    model_config = ConfigDict(from_attributes=True)


class ApiTokenCreateResponse(ApiTokenResponse):
    """Create / rotate response: same as list response plus the one-time plaintext."""

    plaintext_token: str


def _api_token_fields(token: ApiToken) -> Dict[str, Any]:
    """Response fields of a token row (never the hash or the plaintext)."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)  # naive parity with DB column
    is_active = token.revoked_at is None and (
        token.expires_at is None or token.expires_at > now
    )
    owner = token.user
    return {
        "id": token.id,
        "name": token.name,
        "token_prefix": token.token_prefix,
        "scope": token.scope,
        "expires_at": token.expires_at,
        "last_used_at": token.last_used_at,
        "created_at": token.created_at,
        "revoked_at": token.revoked_at,
        "is_active": is_active,
        "owner_id": token.user_id,
        "owner_username": owner.username if owner is not None else "",
        "owner_is_service_account": bool(
            owner is not None and owner.is_service_account
        ),
    }


def _api_token_to_response(token: ApiToken) -> ApiTokenResponse:
    """Build an ApiTokenResponse (no plaintext) from a DB row."""
    return ApiTokenResponse(**_api_token_fields(token))


def _issue_api_token(
    db: Session,
    *,
    owner: User,
    payload: ApiTokenCreateRequest,
    actor: User,
    request: Request,
) -> ApiTokenCreateResponse:
    """Create a token owned by *owner*, audit it as *actor*, and commit.

    Validates the scope (422 on an unknown one). The plaintext is in the
    returned response only. Audit: ``api_token.create`` with the name,
    scope, expiry and owner, never the token itself.
    """
    try:
        _api_tokens_mod.parse_scope(payload.scope)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    plaintext, prefix = _api_tokens_mod.generate_token()
    token_hash = _api_tokens_mod.hash_token(plaintext)

    expires_at: Optional[datetime] = None
    if payload.expires_in_days is not None:
        expires_at = (
            datetime.now(timezone.utc) + timedelta(days=payload.expires_in_days)
        ).replace(
            tzinfo=None
        )  # naive parity with DB column

    token_row = ApiToken(
        user_id=owner.id,
        name=payload.name,
        token_hash=token_hash,
        token_prefix=prefix,
        scope=payload.scope,
        expires_at=expires_at,
    )
    db.add(token_row)
    db.flush()  # Realise the auto-increment id before audit

    write_audit(
        db,
        actor=actor,
        action="api_token.create",
        target_type="api_token",
        target_id=token_row.id,
        context={
            "name": payload.name,
            "scope": payload.scope,
            "expires_at": iso_utc(expires_at),
            "owner_user_id": owner.id,
            "owner_username": owner.username,
        },
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(token_row)
    return ApiTokenCreateResponse(
        **_api_token_fields(token_row), plaintext_token=plaintext
    )


def _managed_token_or_404(db: Session, token_id: int, current_user: User) -> ApiToken:
    """Return a token the admin may manage: their own or a service user's."""
    token_row = (
        db.query(ApiToken)
        .join(User, ApiToken.user_id == User.id)
        .filter(
            ApiToken.id == token_id,
            (ApiToken.user_id == current_user.id) | (User.is_service_account.is_(True)),
        )
        .first()
    )
    if token_row is None:
        raise HTTPException(status_code=404, detail="API token not found")
    return token_row


@app.post(
    "/admin/api-tokens",
    response_model=ApiTokenCreateResponse,
    status_code=201,
    tags=["admin"],
    summary="Create a new service-account API token",
    dependencies=_TOKEN_MANAGEMENT_DEPENDENCIES,
)
def create_api_token(
    payload: ApiTokenCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Create a new service-account API token for the current admin user.

    The plaintext token is returned in the response body exactly ONCE. It
    is not stored anywhere and cannot be retrieved again. Copy it immediately.

    ``scope`` is a space-separated list of scopes from
    ``api_tokens.valid_scopes()``. Core accepts only ``read`` (GET, HEAD and
    OPTIONS) and ``write`` (the creator's permissions). An edition plugin
    may register more scopes; any other value returns 422.

    ``expires_in_days`` is optional. Omit for a never-expiring token.

    Audit: writes api_token.create to the AuditLog (context includes name,
    scope, expires_at - never the token itself).

    The token acts with the admin's own permissions. For a token with less
    power, create a service user (``POST /admin/service-users``) and use
    ``POST /admin/users/{id}/api-tokens``.
    """
    return _issue_api_token(
        db, owner=current_user, payload=payload, actor=current_user, request=request
    )


@app.post(
    "/admin/users/{user_id}/api-tokens",
    response_model=ApiTokenCreateResponse,
    status_code=201,
    tags=["admin"],
    summary="Create an API token owned by a service user",
    dependencies=_TOKEN_MANAGEMENT_DEPENDENCIES,
)
def create_service_user_api_token(
    user_id: int,
    payload: ApiTokenCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Create an API token that acts as the service user ``user_id``.

    Admin-only, cookie session + CSRF (an API token gets 403). The token
    gets the role of the service user (viewer, operator or a custom role),
    not the admin's. Its scope still limits it: ``read`` allows only GET,
    HEAD and OPTIONS. The plaintext is in this response only.

    Responses: 201 with the token; 404 when the user does not exist; 400
    when the user is not a service user or is disabled; 422 on a bad scope.

    Audit: ``api_token.create`` with the owner in the context.
    """
    owner = db.query(User).filter(User.id == user_id).first()
    if owner is None:
        raise HTTPException(status_code=404, detail=f"User {user_id} not found.")
    if not owner.is_service_account:
        raise HTTPException(
            status_code=400,
            detail=(
                "Tokens can be created only for service users. A person "
                "creates their own tokens with POST /admin/api-tokens."
            ),
        )
    if not owner.is_active:
        raise HTTPException(
            status_code=400,
            detail="This service user is disabled. Enable it first.",
        )
    return _issue_api_token(
        db, owner=owner, payload=payload, actor=current_user, request=request
    )


@app.get(
    "/admin/api-tokens",
    response_model=List[ApiTokenResponse],
    tags=["admin"],
    summary="List service-account API tokens",
    dependencies=_TOKEN_MANAGEMENT_DEPENDENCIES,
)
def list_api_tokens(
    user_id: Optional[int] = Query(
        None,
        description=(
            "Only the tokens of this user: yourself or a service user. "
            "Omit for your own tokens plus those of every service user."
        ),
    ),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """List the API tokens the admin manages, newest first.

    Without ``user_id``: the admin's own tokens and the tokens of every
    service user. ``owner_*`` fields name the user each token acts as.
    With ``user_id``: only that user's tokens; 404 unless it is the admin
    or a service user.

    Returns metadata only: never token_hash or plaintext. ``is_active``
    is derived from revoked_at and expires_at.
    """
    query = db.query(ApiToken).join(User, ApiToken.user_id == User.id)
    if user_id is not None:
        owner = db.query(User).filter(User.id == user_id).first()
        if owner is None or (
            owner.id != current_user.id and not owner.is_service_account
        ):
            raise HTTPException(status_code=404, detail=f"User {user_id} not found.")
        query = query.filter(ApiToken.user_id == user_id)
    else:
        query = query.filter(
            (ApiToken.user_id == current_user.id) | (User.is_service_account.is_(True))
        )
    tokens = query.order_by(ApiToken.created_at.desc(), ApiToken.id.desc()).all()
    return [_api_token_to_response(t) for t in tokens]


@app.delete(
    "/admin/api-tokens/{token_id}",
    status_code=204,
    tags=["admin"],
    summary="Revoke an API token",
    response_model=None,
    dependencies=_TOKEN_MANAGEMENT_DEPENDENCIES,
)
def revoke_api_token(
    token_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Revoke an API token by setting revoked_at = now.

    The row is NOT deleted (audit history). The token is immediately rejected
    by the auth dependency after this call returns.

    Returns 404 if the token does not exist or belongs to another user who
    is not a service user.

    Audit: writes api_token.revoke to the AuditLog.
    """
    token_row = _managed_token_or_404(db, token_id, current_user)

    token_row.revoked_at = datetime.now(timezone.utc)

    write_audit(
        db,
        actor=current_user,
        action="api_token.revoke",
        target_type="api_token",
        target_id=token_id,
        context={
            "name": token_row.name,
            "prefix": token_row.token_prefix,
            "owner_user_id": token_row.user_id,
        },
        request_ip=_request_ip(request),
    )
    db.commit()


@app.post(
    "/admin/api-tokens/{token_id}/rotate",
    response_model=ApiTokenCreateResponse,
    tags=["admin"],
    summary="Rotate an API token",
    dependencies=_TOKEN_MANAGEMENT_DEPENDENCIES,
)
def rotate_api_token(
    token_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Issue a new plaintext token for an existing token record.

    The old token is rejected immediately after this call. The new plaintext
    is returned in the response body exactly ONCE (same semantics as POST
    /admin/api-tokens).

    Returns 404 if the token does not exist or belongs to another user who
    is not a service user.
    Returns 400 if the token is already revoked (rotate a revoked token is
    semantically odd; create a new one instead).

    Audit: writes api_token.rotate to the AuditLog.
    """
    token_row = _managed_token_or_404(db, token_id, current_user)

    if token_row.revoked_at is not None:
        raise HTTPException(
            status_code=400,
            detail="Token is already revoked. Create a new token instead.",
        )

    plaintext, prefix = _api_tokens_mod.generate_token()
    token_hash = _api_tokens_mod.hash_token(plaintext)

    token_row.token_hash = token_hash
    token_row.token_prefix = prefix
    # Clear last_used_at so the new token starts fresh.
    token_row.last_used_at = None

    write_audit(
        db,
        actor=current_user,
        action="api_token.rotate",
        target_type="api_token",
        target_id=token_id,
        context={
            "name": token_row.name,
            "new_prefix": prefix,
            "owner_user_id": token_row.user_id,
        },
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(token_row)

    return ApiTokenCreateResponse(
        **_api_token_fields(token_row), plaintext_token=plaintext
    )


# ============================================
# Audit log export (GET /admin/audit-log/export)
# ============================================

_AUDIT_EXPORT_MAX_ROWS = 10_000
# Built into NETMapper Core. Edition plugins add formats (JSONL, syslog)
# through netmapper.extensions.register_audit_export_format().
_AUDIT_EXPORT_FORMATS = {"csv"}

# Mapping from org data_export_format -> audit export format.
# "parquet" is not yet supported by the export endpoint; fall back to "csv".
_ORG_EXPORT_FORMAT_MAP = {"json": "jsonl", "csv": "csv", "parquet": "csv"}


@app.get(
    "/admin/audit-log/export",
    tags=["admin"],
    summary="Export audit log as CSV, JSONL, or syslog",
)
async def export_audit_log(
    request: Request,
    format: Optional[str] = Query(
        None,
        description=(
            "Output format: csv | jsonl | syslog. "
            "Defaults to the org data_export_format setting when omitted."
        ),
    ),
    since: Optional[datetime] = Query(
        None, description="Start of window (inclusive ISO)"
    ),
    until: Optional[datetime] = Query(
        None, description="End of window (exclusive ISO)"
    ),
    action: Optional[str] = Query(None, description="Filter by action string"),
    actor_id: Optional[int] = Query(None, description="Filter by actor user ID"),
    actor_username: Optional[str] = Query(None, description="Filter by actor username"),
    target_type: Optional[str] = Query(None, description="Filter by target type"),
    target_id: Optional[str] = Query(None, description="Filter by target id"),
    api_token_id: Optional[int] = Query(
        None, description="Filter by the API token that made the request"
    ),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Stream audit log rows in the requested format.  Admin-only, GET (no CSRF).

    Max 10000 rows per call; use since/until to paginate larger archives.
    Every call writes an ``audit.export`` row to the audit log itself.

    When ``format`` is omitted the endpoint reads
    ``OrganizationSettings.data_export_format`` and maps it to the nearest
    supported export format (json -> jsonl; parquet -> csv).

    Filter params mirror the ``GET /audit-log`` list
    endpoint (``actor_username``, ``target_type``, ``target_id``)
    so the operator can export the same slice they're viewing.
    """
    # Resolve default format from org settings when not supplied.
    if format is None:
        org_row = _get_or_create_org_settings(db)
        org_fmt = org_row.data_export_format if org_row.data_export_format else "json"
        format = _ORG_EXPORT_FORMAT_MAP.get(org_fmt, "csv")
        # The org default may name a format this edition does not ship.
        if (
            format not in _AUDIT_EXPORT_FORMATS
            and _extensions.audit_export_format(format) is None
        ):
            format = "csv"

    plugin_format = None
    if format not in _AUDIT_EXPORT_FORMATS:
        plugin_format = _extensions.audit_export_format(format)
        if plugin_format is None:
            known = sorted(
                _AUDIT_EXPORT_FORMATS | set(_extensions.audit_export_format_names())
            )
            raise HTTPException(
                status_code=422, detail=f"format must be one of {known}"
            )

    query = db.query(AuditLog)
    if since is not None:
        query = query.filter(AuditLog.occurred_at >= since)
    if until is not None:
        query = query.filter(AuditLog.occurred_at < until)
    if action is not None:
        query = query.filter(AuditLog.action == action)
    if actor_id is not None:
        query = query.filter(AuditLog.actor_id == actor_id)
    if actor_username is not None:
        query = query.filter(AuditLog.actor_username == actor_username)
    if target_type is not None:
        query = query.filter(AuditLog.target_type == target_type)
    if target_id is not None:
        query = query.filter(AuditLog.target_id == target_id)
    if api_token_id is not None:
        query = query.filter(AuditLog.api_token_id == api_token_id)

    rows = (
        query.order_by(AuditLog.occurred_at.asc(), AuditLog.id.asc())
        .limit(_AUDIT_EXPORT_MAX_ROWS)
        .all()
    )

    # Write meta-audit row for the export action itself.
    write_audit(
        db,
        actor=current_user,
        action="audit.export",
        target_type="audit_log",
        context={
            "format": format,
            "row_count": len(rows),
            "since": iso_utc(since),
            "until": iso_utc(until),
            "action_filter": action,
            "actor_id_filter": actor_id,
            "actor_username_filter": actor_username,
            "target_type_filter": target_type,
            "target_id_filter": target_id,
            # Not "api_token_id...": keys that contain "token" are redacted.
            "api_tkn_id_filter": api_token_id,
        },
        request_ip=_request_ip(request),
    )
    db.commit()

    if format == "csv":
        content = audit_export.audit_csv(rows)
        media_type = "text/csv"
        filename = "audit_log.csv"
    else:
        assert plugin_format is not None  # validated above
        content = plugin_format.formatter(rows)
        media_type = plugin_format.media_type
        filename = plugin_format.filename

    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ============================================
# Asset retirement endpoints
# ============================================


class RetiredAssetResponse(BaseModel):
    """One retired switch or device row."""

    kind: str  # "switch" | "device"
    id: int
    name: Optional[str] = None
    ip_address: Optional[str] = None
    mac_address: Optional[str] = None
    retired_at: datetime
    last_seen: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


@app.post(
    "/switches/{switch_id}/retire",
    tags=["switches"],
    summary="Retire a switch",
)
def retire_switch(
    switch_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Mark a switch as retired (sets retired_at=utcnow). Idempotent. Admin-only."""
    sw = db.query(Switch).filter(Switch.id == switch_id).first()
    if sw is None:
        raise HTTPException(status_code=404, detail="Switch not found")
    if sw.retired_at is None:
        sw.retired_at = datetime.now(timezone.utc)
        write_audit(
            db,
            actor=current_user,
            action="switch.retire",
            target_type="switch",
            target_id=switch_id,
            context={"name": sw.name, "ip_address": sw.ip_address},
            request_ip=_request_ip(request),
        )
        db.commit()
        _cache_mod.invalidate_all()
    return {
        "id": sw.id,
        "retired_at": iso_utc(sw.retired_at),
    }


@app.post(
    "/switches/{switch_id}/unretire",
    tags=["switches"],
    summary="Un-retire a switch",
)
def unretire_switch(
    switch_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Clear retired_at on a switch (un-retire). Idempotent. Admin-only."""
    sw = db.query(Switch).filter(Switch.id == switch_id).first()
    if sw is None:
        raise HTTPException(status_code=404, detail="Switch not found")
    if sw.retired_at is not None:
        sw.retired_at = None
        write_audit(
            db,
            actor=current_user,
            action="switch.unretire",
            target_type="switch",
            target_id=switch_id,
            context={"name": sw.name, "ip_address": sw.ip_address},
            request_ip=_request_ip(request),
        )
        db.commit()
        _cache_mod.invalidate_all()
    return {"id": sw.id, "retired_at": None}


@app.post(
    "/devices/{device_id}/retire",
    tags=["devices"],
    summary="Retire a device",
)
def retire_device(
    device_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Mark a device as retired (sets retired_at=utcnow). Idempotent. Admin-only."""
    dev = db.query(Device).filter(Device.id == device_id).first()
    if dev is None:
        raise HTTPException(status_code=404, detail="Device not found")
    if dev.retired_at is None:
        dev.retired_at = datetime.now(timezone.utc)
        write_audit(
            db,
            actor=current_user,
            action="device.retire",
            target_type="device",
            target_id=device_id,
            context={"mac_address": dev.mac_address},
            request_ip=_request_ip(request),
        )
        db.commit()
        _cache_mod.invalidate_all()
    return {
        "id": dev.id,
        "retired_at": iso_utc(dev.retired_at),
    }


@app.post(
    "/devices/{device_id}/unretire",
    tags=["devices"],
    summary="Un-retire a device",
)
def unretire_device(
    device_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Clear retired_at on a device (un-retire). Idempotent. Admin-only."""
    dev = db.query(Device).filter(Device.id == device_id).first()
    if dev is None:
        raise HTTPException(status_code=404, detail="Device not found")
    if dev.retired_at is not None:
        dev.retired_at = None
        write_audit(
            db,
            actor=current_user,
            action="device.unretire",
            target_type="device",
            target_id=device_id,
            context={"mac_address": dev.mac_address},
            request_ip=_request_ip(request),
        )
        db.commit()
        _cache_mod.invalidate_all()
    return {"id": dev.id, "retired_at": None}


@app.get(
    "/admin/retired-assets",
    response_model=List[RetiredAssetResponse],
    tags=["admin"],
    summary="List all retired switches and devices",
)
def list_retired_assets(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Return union of retired switches + devices with retired_at + last_seen. Admin-only."""
    results: List[RetiredAssetResponse] = []

    for sw in db.query(Switch).filter(Switch.retired_at.isnot(None)).all():
        assert sw.retired_at is not None  # guaranteed by the filter above
        results.append(
            RetiredAssetResponse(
                kind="switch",
                id=sw.id,
                name=sw.name,
                ip_address=sw.ip_address,
                mac_address=None,
                retired_at=sw.retired_at,
                last_seen=sw.last_scan,
            )
        )

    for dev in db.query(Device).filter(Device.retired_at.isnot(None)).all():
        assert dev.retired_at is not None  # guaranteed by the filter above
        results.append(
            RetiredAssetResponse(
                kind="device",
                id=dev.id,
                name=dev.hostname,
                ip_address=dev.ip_address,
                mac_address=dev.mac_address,
                retired_at=dev.retired_at,
                last_seen=dev.last_seen,
            )
        )

    results.sort(key=lambda r: r.retired_at, reverse=True)
    return results


# ============================================
# Anomaly detection (POST /admin/anomaly/scan)
# ============================================


class AnomalyScanRequest(BaseModel):
    """Optional body for POST /admin/anomaly/scan."""

    restricted_vlans: Optional[List[str]] = Field(
        default=None,
        description="VLANs to check for new-OUI anomalies. Empty = skip that detector.",
    )


class AnomalyFinding(BaseModel):
    """One anomaly finding returned from POST /admin/anomaly/scan."""

    rule_name: str
    severity: str
    target_type: str
    target_id: str
    context: Optional[Dict[str, Any]] = None

    model_config = ConfigDict(extra="allow")


class AnomalyScanResponse(BaseModel):
    """Response for POST /admin/anomaly/scan."""

    findings_count: int
    alerts_created: int
    findings: List[AnomalyFinding]


@app.post(
    "/admin/anomaly/scan",
    response_model=AnomalyScanResponse,
    tags=["admin"],
    summary="Run all anomaly detectors and create Alert rows for findings",
)
async def run_anomaly_scan(
    request: Request,
    body: Optional[AnomalyScanRequest] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Run every anomaly detector once and create Alert rows for any findings.

    Admin-only + CSRF-gated.  Safe to call repeatedly (idempotent at the
    detection layer; Alert rows accumulate over time).

    Optional body ``{restricted_vlans: [\"10\", \"20\"]}`` is passed to
    the ``new_mac_oui_in_restricted_vlan`` detector.

    After the commit, any newly-created Alert rows are
    dispatched to all active notification channels, using the same
    dispatch_alert path as the normal alert-rule engine.  A failure on one
    channel does not block delivery to others.
    """
    restricted_vlans = (body.restricted_vlans if body else None) or []
    raw_findings = _anomaly_mod.run_all_detectors(db, restricted_vlans)

    alerts_created = 0
    finding_objs: List[AnomalyFinding] = []
    new_alerts: List[Alert] = []

    for f in raw_findings:
        finding_objs.append(AnomalyFinding(**f))
        # Create an Alert row for each finding, with its plain-language why.
        alert = Alert(
            alert_type=f["rule_name"],
            severity=f.get("severity", "info"),
            title=f"Anomaly: {f['rule_name']}",
            message=(
                f"Anomaly detector '{f['rule_name']}' flagged "
                f"{f['target_type']}:{f['target_id']}"
            ),
            context=_alert_why.attach_why(
                f.get("context"), _alert_why.why_for_finding(f)
            ),
        )
        db.add(alert)
        new_alerts.append(alert)
        alerts_created += 1

    if raw_findings:
        db.flush()  # Populate alert.id for AlertDelivery FK references.

    write_audit(
        db,
        actor=current_user,
        action="anomaly.scan",
        target_type=None,
        context={
            "findings_count": len(raw_findings),
            "alerts_created": alerts_created,
            "restricted_vlans": restricted_vlans,
        },
        request_ip=_request_ip(request) if request else None,
    )
    db.commit()

    # Dispatch newly-created anomaly alerts to all active channels.
    # This runs after the commit so alert IDs are stable.  Each alert is
    # dispatched independently; a failure on one channel does not block
    # others.  We do not filter by rule; anomaly alerts have no AlertRule FK,
    # so we broadcast to every active channel.
    if new_alerts:
        from netmapper.notifications import NotificationService as _NS

        active_channels = (
            db.query(NotificationChannel)
            .filter(NotificationChannel.is_active.is_(True))
            .all()
        )
        for _alert in new_alerts:
            for _ch in active_channels:
                try:
                    await _NS.dispatch_alert(
                        alert_id=_alert.id,
                        channel=_ch,
                        config=_ch.config or {},
                        subject=_alert.title,
                        message=_alert.message,
                        context=_alert.context,
                        rule_id=None,
                        throttle_per_minute=None,
                        db=db,
                        severity=_alert.severity,
                    )
                except Exception as _exc:  # noqa: BLE001
                    logger.warning(
                        "anomaly dispatch failed: alert_id=%s channel_id=%s: %s",
                        _alert.id,
                        _ch.id,
                        _exc,
                    )

    return AnomalyScanResponse(
        findings_count=len(raw_findings),
        alerts_created=alerts_created,
        findings=finding_objs,
    )


class AnomalyScoringResponse(BaseModel):
    """Response for POST /admin/anomalies/score-now."""

    churn: int
    ip_churn: int
    vlan: int
    unknown: int
    ewma: int = 0
    stl: int = 0
    changepoint: int = 0
    total: int

    model_config = ConfigDict(from_attributes=True)


@app.post(
    "/admin/anomalies/score-now",
    response_model=AnomalyScoringResponse,
    tags=["admin"],
    summary="Run statistical anomaly scoring immediately",
)
async def run_anomaly_scoring_now(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Trigger the statistical anomaly scoring run synchronously.

    Writes ``AnomalyResult`` rows for each device that scores above the
    configured threshold, then commits.  Admin-only + CSRF-gated.

    The manual-trigger audit action is ``anomaly.score-now.manual``.

    Returns a summary ``{churn, ip_churn, vlan, unknown, total}`` dict.
    """
    summary = _anomaly_mod.run_anomaly_scoring(db, write_audit_row=False)

    write_audit(
        db,
        actor=current_user,
        action="anomaly.score-now.manual",
        target_type=None,
        context={
            "churn": summary["churn"],
            "ip_churn": summary["ip_churn"],
            "vlan": summary["vlan"],
            "unknown": summary["unknown"],
        },
        request_ip=_request_ip(request) if request else None,
    )
    db.commit()

    total = sum(summary.values())
    logger.info(
        "anomaly.score-now.manual: user=%s total=%d",
        current_user.username,
        total,
    )

    return AnomalyScoringResponse(
        churn=summary["churn"],
        ip_churn=summary["ip_churn"],
        vlan=summary["vlan"],
        unknown=summary["unknown"],
        total=total,
    )


@app.get(
    "/admin/anomalies",
    tags=["admin"],
    summary="List recent AnomalyResult rows",
)
async def list_anomaly_results(
    kind: Optional[str] = Query(
        None, description="Filter by kind (churn|ip_churn|vlan|unknown)"
    ),
    limit: int = Query(100, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Return recent statistical anomaly results, newest first.

    Optionally filter by ``kind``.  Admin-only.
    """
    query = db.query(AnomalyResult)
    if kind:
        query = query.filter(AnomalyResult.kind == kind)
    rows = query.order_by(AnomalyResult.created_at.desc()).limit(limit).all()
    return [
        {
            "id": r.id,
            "device_id": r.device_id,
            "kind": r.kind,
            "score": r.score,
            "details": r.details,
            "created_at": iso_utc(r.created_at),
        }
        for r in rows
    ]


# ============================================
# Telemetry endpoints
# ============================================


class TelemetryStatusResponse(BaseModel):
    """Response for GET /me/telemetry-status."""

    anon_stats_enabled: bool
    crash_reporting_enabled: bool

    model_config = ConfigDict(from_attributes=True)


class TelemetryStatusPatch(BaseModel):
    """Body for POST /me/telemetry-status."""

    anon_stats_enabled: Optional[bool] = None
    crash_reporting_enabled: Optional[bool] = None

    model_config = ConfigDict(extra="forbid")


@app.get(
    "/me/telemetry-status",
    response_model=TelemetryStatusResponse,
    tags=["me"],
    summary="Get per-user telemetry opt-in toggles",
)
def get_telemetry_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return the current user's telemetry preferences."""
    return TelemetryStatusResponse(
        anon_stats_enabled=getattr(current_user, "telemetry_anon_stats_enabled", False),
        crash_reporting_enabled=getattr(
            current_user, "telemetry_crash_reporting_enabled", False
        ),
    )


@app.post(
    "/me/telemetry-status",
    response_model=TelemetryStatusResponse,
    tags=["me"],
    summary="Update per-user telemetry opt-in toggles",
    dependencies=[Depends(require_csrf)],
)
def update_telemetry_status(
    payload: TelemetryStatusPatch,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Toggle the current user's telemetry preferences."""
    changed: Dict[str, Any] = {}
    if payload.anon_stats_enabled is not None:
        current_user.telemetry_anon_stats_enabled = payload.anon_stats_enabled
        changed["anon_stats_enabled"] = payload.anon_stats_enabled
    if payload.crash_reporting_enabled is not None:
        current_user.telemetry_crash_reporting_enabled = payload.crash_reporting_enabled
        changed["crash_reporting_enabled"] = payload.crash_reporting_enabled
    if changed:
        db.commit()
        db.refresh(current_user)
    return TelemetryStatusResponse(
        anon_stats_enabled=getattr(current_user, "telemetry_anon_stats_enabled", False),
        crash_reporting_enabled=getattr(
            current_user, "telemetry_crash_reporting_enabled", False
        ),
    )


class AdminTelemetryToggleResponse(BaseModel):
    """Response for GET /admin/telemetry and PUT /admin/telemetry.

    ``source`` says where the effective value came from. ``env_set`` is True
    when ``NETMAPPER_TELEMETRY_ENABLED`` has a valid value, and ``env_value``
    is that value (null when unset). ``env_locked`` is True only when
    ``NETMAPPER_SETTINGS_ENV_LOCK`` is on and the env var is set: the switch
    is then read-only. Without the lock a saved value wins over the env var.
    ``destination_configured`` is False when neither a PostHog key and host
    nor a collector URL is set; the ping is then never sent, even when
    enabled.
    """

    telemetry_enabled: bool
    source: Literal["env", "setting", "default"] = "default"
    env_locked: bool = False
    env_set: bool = False
    env_value: Optional[bool] = None
    destination_configured: bool = False

    model_config = ConfigDict(from_attributes=True)


@app.get(
    "/admin/telemetry",
    response_model=AdminTelemetryToggleResponse,
    tags=["admin"],
    summary="Read the installation-wide anonymous statistics switch",
)
def get_admin_telemetry(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Return the effective anonymous-statistics switch for this installation.

    Resolution order: the SystemSettings key ``telemetry_enabled``, then the
    ``NETMAPPER_TELEMETRY_ENABLED`` env var, then the default (on). With
    ``NETMAPPER_SETTINGS_ENV_LOCK`` on, the env var comes first.
    """
    return _admin_telemetry_response(db)


def _admin_telemetry_response(db: Session) -> "AdminTelemetryToggleResponse":
    """Build the GET / PUT /admin/telemetry response from the committed state."""
    enabled, source = _telemetry_mod.resolve_enabled(db)
    env_value = _telemetry_mod.env_override()
    return AdminTelemetryToggleResponse(
        telemetry_enabled=enabled,
        source=source,
        env_locked=env_value is not None and _telemetry_mod.env_locked(),
        env_set=env_value is not None,
        env_value=env_value,
        destination_configured=_telemetry_mod.destination_configured(),
    )


class AdminTelemetryToggleRequest(BaseModel):
    """Request body for PUT /admin/telemetry.

    ``null`` deletes the stored value, so the switch goes back to
    ``NETMAPPER_TELEMETRY_ENABLED`` or the default.
    """

    telemetry_enabled: Optional[bool]


@app.put(
    "/admin/telemetry",
    response_model=AdminTelemetryToggleResponse,
    tags=["admin"],
    summary="Turn installation-wide anonymous statistics on or off",
    dependencies=[Depends(require_csrf)],
)
def put_admin_telemetry(
    body: AdminTelemetryToggleRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Write the anonymous-statistics switch to SystemSettings.

    Stores ``telemetry_enabled`` = "true" or "false" in the system_settings
    table.  The daily 05:30 ping job reads this value before sending.  A
    saved value wins over ``NETMAPPER_TELEMETRY_ENABLED``.  ``null``, or a
    value equal to the env var, deletes the stored row, so the switch
    follows the env var (or the default) again.

    Returns 409 only when ``NETMAPPER_SETTINGS_ENV_LOCK`` is on and the env
    var is set, because the environment then wins and the write would have
    no effect.  Admin-only + CSRF-gated.  Writes an audit row with the old
    and the new effective value in the same transaction.
    """
    from netmapper.database import SystemSettings  # noqa: PLC0415

    env_value = _telemetry_mod.env_override()
    if env_value is not None and _telemetry_mod.env_locked():
        raise HTTPException(
            status_code=409,
            detail=(
                "Anonymous usage statistics are controlled by the "
                "NETMAPPER_TELEMETRY_ENABLED environment variable on this "
                "installation, because NETMAPPER_SETTINGS_ENV_LOCK is on. "
                "Change or unset it in .env and restart the backend to use "
                "this switch."
            ),
        )

    old_enabled, old_source = _telemetry_mod.resolve_enabled(db)
    row = (
        db.query(SystemSettings)
        .filter(SystemSettings.key == "telemetry_enabled")
        .first()
    )
    cleared = body.telemetry_enabled is None or (
        env_value is not None and body.telemetry_enabled == env_value
    )
    if cleared:
        if row is not None:
            db.delete(row)
    else:
        new_value = "true" if body.telemetry_enabled else "false"
        if row is None:
            db.add(SystemSettings(key="telemetry_enabled", value=new_value))
        else:
            row.value = new_value
    db.flush()
    new_enabled, new_source = _telemetry_mod.resolve_enabled(db)

    write_audit(
        db,
        actor=current_user,
        action="telemetry.toggle",
        target_type="system_settings",
        target_id="telemetry_enabled",
        context={
            "telemetry_enabled": new_enabled,
            "old": old_enabled,
            "old_source": old_source,
            "source": new_source,
            "stored_value_removed": cleared,
        },
        request_ip=_request_ip(request) if request else None,
    )
    db.commit()
    return _admin_telemetry_response(db)


class AdminSettingResponse(BaseModel):
    """One operator-tunable setting, as Settings > Advanced renders it."""

    key: str
    group: str
    label: str
    help: str
    type: str
    value: Any
    default: Any
    source: str  # "database" | "env" | "default"
    # True only when NETMAPPER_SETTINGS_ENV_LOCK is on and env_var is set:
    # the setting is then read-only. Without the lock a saved value wins.
    pinned_by_env: bool
    # env_var has a value in the environment (the start value).
    env_set: bool = False
    # NETMAPPER_SETTINGS_ENV_LOCK is on for this deployment.
    env_locked: bool = False
    # The parsed environment value of a plain setting, null when unset or
    # invalid. Always null for a secret.
    env_value: Any = None
    env_var: str
    minimum: Optional[float] = None
    maximum: Optional[float] = None
    choices: Optional[List[str]] = None
    restart_required: bool
    # A secret is write-only: value and default are always null, and is_set
    # says whether one is configured (from the environment or stored).
    secret: bool = False
    is_set: Optional[bool] = None


class AdminSettingsResponse(BaseModel):
    """Response for GET /admin/settings and PUT /admin/settings."""

    settings: List[AdminSettingResponse]


class AdminSettingsUpdateRequest(BaseModel):
    """Request body for PUT /admin/settings.

    A partial map of setting key to new value. Keys absent from the map are
    left alone, so the UI can save one field without resending the form.
    A value of ``null`` deletes the stored value, so the setting goes back
    to its environment variable or the default.
    """

    values: Dict[str, Any]


@app.get(
    "/admin/settings",
    response_model=AdminSettingsResponse,
    tags=["admin"],
    summary="List every operator-tunable setting with its resolved value",
)
def get_admin_settings(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Return all settings, each with where its current value came from.

    ``source`` is "database", "env" or "default". A value saved here wins
    over the environment variable named in ``env_var``, which is the start
    value. ``env_set`` and ``env_value`` let the UI say which value a saved
    one overrides (``env_value`` is never sent for a secret).

    With ``NETMAPPER_SETTINGS_ENV_LOCK`` on (``env_locked``), the
    environment wins instead. A setting its env var sets is then
    ``pinned_by_env`` and read-only, and the UI greys the field out rather
    than letting an admin make a change that would have no effect.
    """
    return AdminSettingsResponse(
        settings=[
            AdminSettingResponse(**row) for row in settings_registry.describe_all(db)
        ]
    )


def _audit_ssh_profile_default_change(
    db: Session,
    request: Optional[Request],
    actor: User,
    old_values: Dict[str, Any],
    written: Dict[str, Any],
) -> None:
    """Extra audit row when the global default SSH profile becomes compat or
    legacy. ``settings.update`` already records every change; this row makes
    the weaker default easy to find, like ``switch.ssh_profile_change`` for
    one switch. The caller commits."""
    key = _ssh_profiles.SETTING_KEY
    if key not in written:
        return
    new = str(written[key])
    old = None if old_values.get(key) is None else str(old_values[key])
    if new == old or new not in (
        _ssh_profiles.PROFILE_COMPAT,
        _ssh_profiles.PROFILE_LEGACY,
    ):
        return
    write_audit(
        db,
        actor=actor,
        action="settings.ssh_profile_default_change",
        target_type="system_settings",
        target_id=key,
        context={"old_ssh_profile": old, "new_ssh_profile": new},
        request_ip=_request_ip(request) if request else None,
    )


@app.put(
    "/admin/settings",
    response_model=AdminSettingsResponse,
    tags=["admin"],
    summary="Change one or more operator-tunable settings",
    dependencies=[Depends(require_csrf)],
)
def put_admin_settings(
    body: AdminSettingsUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Validate and store the supplied settings, then return the full list.

    All or nothing: if any value is unknown, the wrong type or out of range,
    nothing is written and the response is 400 naming the offending key.
    With ``NETMAPPER_SETTINGS_ENV_LOCK`` on, a key its environment variable
    sets is refused the same way. That stops a form save from applying half
    of itself.

    A saved value wins over the environment variable. ``null`` deletes the
    stored row, so the setting goes back to the environment value or the
    default. A value equal to that base value deletes the row too, so "set
    back" and "never changed" are one state rather than two.

    Admin-only, CSRF-gated, and audited in the same transaction as the write.
    The audit row carries, for each key, the value in force before and
    after the write, and lists the keys whose stored value was cleared. A
    secret (the metrics token) is recorded only as "set" or "not set",
    before and after, so its value never reaches the audit log.
    """
    # Snapshot before the write. audit_value never returns a secret's value.
    old_values = {
        k: settings_registry.audit_value(k, db) for k in sorted(body.values or {})
    }
    try:
        written = settings_registry.set_values(db, body.values)
    except settings_registry.SettingError as exc:
        # The registry raises for a bad key, a bad value or an env-pinned key.
        # None of those are server faults, so they are 400, not 500.
        raise HTTPException(status_code=400, detail=str(exc))
    # A null (or, for a secret, an empty value) asks to clear the stored row.
    cleared = sorted(
        k
        for k, v in (body.values or {}).items()
        if v is None or (isinstance(v, str) and not v.strip())
    )

    write_audit(
        db,
        actor=current_user,
        action="settings.update",
        target_type="system_settings",
        target_id=",".join(sorted(written)),
        context={
            # set_values already redacts secrets to "set" / "not set".
            # write_audit also masks any key that looks secret (such as
            # metrics_token) in "values", so "changes" names the setting in
            # a value, not a key, to keep the set / not set state readable.
            "values": {k: str(v) for k, v in sorted(written.items())},
            "changes": [
                {
                    "setting": k,
                    "old": None if old_values.get(k) is None else str(old_values[k]),
                    "new": str(written[k]),
                }
                for k in sorted(written)
            ],
            "cleared": cleared,
        },
        request_ip=_request_ip(request) if request else None,
    )
    _audit_ssh_profile_default_change(db, request, current_user, old_values, written)
    db.commit()
    if _ssh_profiles.SETTING_KEY in written:
        # Every SwitchResponse carries the effective profile.
        _cache_mod.invalidate_all()
    # Read back through the same session, so the response is exactly what was
    # committed rather than whatever this worker had cached.
    return AdminSettingsResponse(
        settings=[
            AdminSettingResponse(**row) for row in settings_registry.describe_all(db)
        ]
    )


@app.post(
    "/admin/telemetry/send",
    tags=["admin"],
    summary="Trigger an immediate anonymous stats send",
    dependencies=[Depends(require_csrf)],
)
def admin_telemetry_send(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Post the anonymous payload over the configured transport.

    NETMAPPER_TELEMETRY_URL wins when set (self-hosted collector), otherwise
    the payload goes to PostHog when a project key and host are configured.

    Admin-only.  Best-effort: never raises on network failure.  Returns
    ``{sent: bool, payload: ...}`` for operator inspection.
    """
    url = os.getenv("NETMAPPER_TELEMETRY_URL", "").strip()
    posthog_configured = _telemetry_mod.posthog_configured()
    payload = _telemetry_mod.collect_anonymous_payload(db)
    db.commit()  # persist install_id if newly generated

    sent = _telemetry_mod.send_configured(db)

    write_audit(
        db,
        actor=current_user,
        action="telemetry.send.manual",
        target_type=None,
        context={
            "url_configured": bool(url),
            "posthog_configured": posthog_configured,
            "sent": sent,
        },
    )
    db.commit()

    return {"sent": sent, "payload": payload}


# ============================================
# Cache management
# ============================================


@app.post(
    "/admin/cache/invalidate",
    tags=["admin"],
    summary="Manually invalidate all in-process list caches",
    dependencies=[Depends(require_csrf)],
)
def invalidate_cache(
    current_user: User = Depends(require_admin),
):
    """Force-bust all in-process TTL caches.  Admin-only.  Returns entry count dropped."""
    count = _cache_mod.invalidate_all()
    return {"invalidated": count}


# ============================================
# Legal document endpoints
# ============================================


class LegalDocumentResponse(BaseModel):
    id: int
    slug: str
    title: str
    version: str
    is_active: bool

    model_config = ConfigDict(from_attributes=True)


class LegalDocumentDetailResponse(BaseModel):
    id: int
    slug: str
    title: str
    version: str
    body_md: Optional[str] = None
    is_active: bool

    model_config = ConfigDict(from_attributes=True)


class LegalAcceptRequest(BaseModel):
    document_id: int
    version: str

    model_config = ConfigDict(
        json_schema_extra={"example": {"document_id": 1, "version": "1.0"}}
    )


class LegalDocumentCreateRequest(BaseModel):
    slug: str
    title: str
    body_md: str
    version: str

    model_config = ConfigDict(from_attributes=True)


class LegalDocumentUpdateRequest(BaseModel):
    body_md: str
    version: str

    model_config = ConfigDict(from_attributes=True)


@app.get(
    "/legal/documents",
    tags=["legal"],
    summary="List active legal documents (authenticated)",
)
async def list_legal_documents(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return the list of active legal documents.  Auth required - never anonymous."""
    docs = _legal_service.list_active_documents(db)
    return [
        {"id": d.id, "slug": d.slug, "title": d.title, "version": d.version}
        for d in docs
    ]


@app.get(
    "/legal/documents/{slug}",
    tags=["legal"],
    summary="Get a legal document body by slug (authenticated)",
)
async def get_legal_document(
    slug: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return the full document body for a given slug.  Auth required."""
    doc = (
        db.query(LegalDocument)
        .filter(
            LegalDocument.slug == slug,
            LegalDocument.is_active.is_(True),
        )
        .first()
    )
    if not doc:
        raise HTTPException(status_code=404, detail="Legal document not found")
    return {
        "id": doc.id,
        "slug": doc.slug,
        "title": doc.title,
        "version": doc.version,
        "body_md": doc.body_md,
        "is_active": doc.is_active,
    }


@app.get(
    "/me/legal/pending",
    tags=["legal"],
    summary="Documents the current user has not yet accepted (current version)",
)
async def my_legal_pending(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return active documents the current user has not accepted at the current version."""
    pending = _legal_service.pending_for_user(db, current_user.id)
    return [
        {"id": d.id, "slug": d.slug, "title": d.title, "version": d.version}
        for d in pending
    ]


@app.post(
    "/me/legal/accept",
    tags=["legal"],
    summary="Record acceptance of a legal document (auth + CSRF)",
    status_code=201,
    dependencies=[Depends(require_csrf)],
)
async def accept_legal_document(
    body: LegalAcceptRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Record the current user's acceptance of a legal document version.

    Runs the registered legal-acceptance hooks on success.
    If SMTP is not configured the acceptance is still stored; the email failure
    is logged at WARNING level only.
    """
    try:
        acceptance = _legal_service.record_acceptance(
            db=db,
            user_id=current_user.id,
            document_id=body.document_id,
            ip=_request_ip_from_scope(request),
            username=current_user.username,
            document_version=body.version,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    write_audit(
        db,
        actor=current_user,
        action="legal.accept",
        target_type="legal_document",
        target_id=body.document_id,
        context={"version": body.version},
        request_ip=_request_ip_from_scope(request),
    )
    db.commit()

    return {
        "id": acceptance.id,
        "document_id": acceptance.document_id,
        "document_version": acceptance.document_version,
        "accepted_at": iso_utc(acceptance.accepted_at),
    }


@app.get(
    "/admin/legal/acceptances",
    tags=["admin"],
    summary="List all acceptances for a document (admin only)",
)
async def admin_legal_acceptances(
    document_id: Optional[int] = Query(None),
    limit: int = Query(100, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Admin view of legal document acceptances."""
    query = db.query(LegalAcceptance)
    if document_id is not None:
        query = query.filter(LegalAcceptance.document_id == document_id)
    rows = query.order_by(LegalAcceptance.accepted_at.desc()).limit(limit).all()
    return [
        {
            "id": r.id,
            "user_id": r.user_id,
            "document_id": r.document_id,
            "document_version": r.document_version,
            "accepted_at": iso_utc(r.accepted_at),
            "accepted_ip": r.accepted_ip,
            "email_sent_at": iso_utc(r.email_sent_at),
        }
        for r in rows
    ]


@app.put(
    "/admin/legal/documents/{document_id}",
    tags=["admin"],
    summary="Publish a new version of a legal document (admin + CSRF)",
    dependencies=[Depends(require_csrf)],
)
async def admin_update_legal_document(
    document_id: int,
    body: LegalDocumentUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Update the body and version of a legal document.

    Bumping the version means all users must re-accept before the next login.
    """
    doc = db.query(LegalDocument).filter(LegalDocument.id == document_id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Legal document not found")

    old_version = doc.version
    doc.body_md = body.body_md
    doc.version = body.version
    doc.updated_at = datetime.now(timezone.utc)
    db.flush()

    write_audit(
        db,
        actor=current_user,
        action="legal.document.update",
        target_type="legal_document",
        target_id=document_id,
        context={
            "old_version": old_version,
            "new_version": body.version,
            "slug": doc.slug,
        },
        request_ip=_request_ip_from_scope(request),
    )
    db.commit()

    return {
        "id": doc.id,
        "slug": doc.slug,
        "title": doc.title,
        "version": doc.version,
        "is_active": doc.is_active,
    }


@app.post(
    "/admin/legal/documents",
    tags=["admin"],
    summary="Create a new legal document (admin + CSRF)",
    dependencies=[Depends(require_csrf)],
    status_code=201,
)
async def admin_create_legal_document(
    body: LegalDocumentCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Create a new legal document.  Slug must be unique."""
    existing = db.query(LegalDocument).filter(LegalDocument.slug == body.slug).first()
    if existing:
        raise HTTPException(
            status_code=409,
            detail=f"Legal document with slug={body.slug!r} already exists",
        )
    doc = LegalDocument(
        slug=body.slug,
        title=body.title,
        version=body.version,
        body_md=body.body_md,
        is_active=True,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    db.add(doc)
    db.flush()

    write_audit(
        db,
        actor=current_user,
        action="legal.document.create",
        target_type="legal_document",
        target_id=doc.id,
        context={"slug": doc.slug, "title": doc.title, "version": doc.version},
        request_ip=_request_ip_from_scope(request),
    )
    db.commit()

    return {
        "id": doc.id,
        "slug": doc.slug,
        "title": doc.title,
        "version": doc.version,
        "is_active": doc.is_active,
    }


# ============================================
# VLAN ARP source priority endpoints
# ============================================

# Pydantic schemas


class VlanArpPriorityCreate(BaseModel):
    """Request body for POST /admin/vlan-arp-priority."""

    model_config = ConfigDict(extra="forbid")

    vlan_id: int = Field(..., ge=0, le=4094, description="802.1Q VLAN ID (0-4094).")
    source_kind: str = Field(
        ...,
        min_length=1,
        max_length=32,
        description="Source identifier, e.g. 'switch:core01' or 'firewall:fw01'.",
    )
    priority: int = Field(
        ...,
        ge=1,
        le=9999,
        description="Priority rank; lower wins.  1 is highest priority.",
    )


class VlanArpPriorityResponse(BaseModel):
    """Response schema for a single vlan_arp_source_priority row."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    vlan_id: int
    source_kind: str
    priority: int
    created_at: datetime
    updated_at: datetime


@app.get(
    "/admin/vlan-arp-priority",
    response_model=List[VlanArpPriorityResponse],
    tags=["admin"],
    summary="List all VLAN ARP source priority rules",
)
def list_vlan_arp_priority(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Return all configured VLAN ARP source priority rules, ordered by
    vlan_id then priority.
    """
    rows = (
        db.query(VlanArpSourcePriority)
        .order_by(
            VlanArpSourcePriority.vlan_id.asc(),
            VlanArpSourcePriority.priority.asc(),
        )
        .all()
    )
    return rows


@app.post(
    "/admin/vlan-arp-priority",
    response_model=VlanArpPriorityResponse,
    status_code=201,
    tags=["admin"],
    summary="Create a VLAN ARP source priority rule",
)
def create_vlan_arp_priority(
    payload: VlanArpPriorityCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Create a new VLAN ARP source priority rule.

    Returns 409 if a rule for the same (vlan_id, source_kind) already exists.
    """
    existing = (
        db.query(VlanArpSourcePriority)
        .filter(
            VlanArpSourcePriority.vlan_id == payload.vlan_id,
            VlanArpSourcePriority.source_kind == payload.source_kind,
        )
        .first()
    )
    if existing:
        raise HTTPException(
            status_code=409,
            detail=(
                f"A priority rule for vlan_id={payload.vlan_id} "
                f"source_kind={payload.source_kind!r} already exists (id={existing.id}). "
                "DELETE it first or update the existing rule."
            ),
        )

    row = VlanArpSourcePriority(
        vlan_id=payload.vlan_id,
        source_kind=payload.source_kind,
        priority=payload.priority,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    db.add(row)
    db.flush()

    write_audit(
        db,
        actor=current_user,
        action="vlan_arp_priority.create",
        target_type="vlan_arp_priority",
        target_id=row.id,
        context={
            "vlan_id": payload.vlan_id,
            "source_kind": payload.source_kind,
            "priority": payload.priority,
        },
        request_ip=_request_ip_from_scope(request),
    )
    db.commit()
    db.refresh(row)
    return row


@app.delete(
    "/admin/vlan-arp-priority/{rule_id}",
    status_code=204,
    tags=["admin"],
    summary="Delete a VLAN ARP source priority rule",
)
def delete_vlan_arp_priority(
    rule_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Delete a VLAN ARP source priority rule by ID.

    Returns 404 if the rule does not exist.
    """
    row = (
        db.query(VlanArpSourcePriority)
        .filter(VlanArpSourcePriority.id == rule_id)
        .first()
    )
    if not row:
        raise HTTPException(
            status_code=404, detail=f"No vlan_arp_priority rule with id={rule_id}"
        )

    write_audit(
        db,
        actor=current_user,
        action="vlan_arp_priority.delete",
        target_type="vlan_arp_priority",
        target_id=rule_id,
        context={
            "vlan_id": row.vlan_id,
            "source_kind": row.source_kind,
            "priority": row.priority,
        },
        request_ip=_request_ip_from_scope(request),
    )

    db.delete(row)
    db.commit()
    return Response(status_code=204)


# ============================================
# Organization profile (white-label)
# ============================================
#
# Single-tenant white-label: ONE organization profile per deployment.
# Stored in the organization_settings singleton table (id=1).
# The logo is served unauthenticated so the AppBar can render before login.

# Magic-byte and sniff constants for allowed image types.
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_LOGO_MAX_BYTES = 200 * 1024  # 200 KB


def _detect_logo_mime(data: bytes) -> Optional[str]:
    """Return the MIME type for ``data`` based on magic bytes / sniff.

    Accepted types:
    - PNG: first 8 bytes are the PNG signature.
    - SVG: leading whitespace then ``<svg`` or ``<?xml``.

    Returns None when the bytes do not match any accepted type.
    """
    if data[:8] == _PNG_MAGIC:
        return "image/png"
    # SVG sniff: skip leading whitespace, look for <svg or <?xml
    stripped = data.lstrip()
    if stripped.startswith(b"<svg") or stripped.startswith(b"<?xml"):
        return "image/svg+xml"
    return None


def _get_or_create_org_settings(db: Session) -> OrganizationSettings:
    """Return the singleton OrganizationSettings row (id=1).

    Creates it when absent (SQLite test path where migrations are not run).
    """
    row = db.query(OrganizationSettings).filter(OrganizationSettings.id == 1).first()
    if row is None:
        row = OrganizationSettings(id=1)
        db.add(row)
        db.flush()
    return row


_COMPLIANCE_MODES = {"none", "hipaa", "sox", "pci"}
_TAG_RE = re.compile(r"^[a-zA-Z0-9_-]{1,40}$")
# Compliance fields
_DATA_EXPORT_FORMATS = {"json", "csv", "parquet"}
# The region tag (e.g. us, eu, us-east, eu-west) is validated by the pattern
# on the ``data_residency_region`` request field.
_ARCHIVE_URL_SCHEMES = {"s3", "sftp", "https"}


def _parse_cidr_list(raw: Optional[str], field_name: str) -> Optional[List[str]]:
    """Parse a JSON array of CIDR strings from ``raw``.

    Returns None when ``raw`` is None (field not set).
    Raises HTTPException 422 when any entry is not a valid CIDR.
    """
    if raw is None:
        return None
    try:
        entries = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        raise HTTPException(
            status_code=422,
            detail=f"{field_name}: value must be a JSON array of CIDR strings.",
        )
    if not isinstance(entries, list):
        raise HTTPException(
            status_code=422,
            detail=f"{field_name}: value must be a JSON array of CIDR strings.",
        )
    for entry in entries:
        try:
            ipaddress.ip_network(entry, strict=False)
        except ValueError:
            raise HTTPException(
                status_code=422,
                detail=f"{field_name}: {entry!r} is not a valid CIDR string.",
            )
    return entries


def _org_response(row: OrganizationSettings) -> "OrganizationResponse":
    """Build an OrganizationResponse from the DB row."""
    logo_url: Optional[str] = "/organization/logo" if row.logo_data else None
    return OrganizationResponse(
        name=row.name,
        support_email=row.support_email,
        support_url=row.support_url,
        address=row.address,
        timezone=row.timezone,
        locale=row.locale,
        accent_color=row.accent_color,
        logo_url=logo_url,
        updated_at=row.updated_at,
        # Management fields
        password_min_length=row.password_min_length,
        password_require_uppercase=row.password_require_uppercase,
        password_require_lowercase=row.password_require_lowercase,
        password_require_digit=row.password_require_digit,
        password_require_symbol=row.password_require_symbol,
        password_max_age_days=row.password_max_age_days,
        password_history_count=row.password_history_count,
        session_idle_timeout_minutes=row.session_idle_timeout_minutes,
        session_absolute_timeout_minutes=row.session_absolute_timeout_minutes,
        admin_ip_allowlist=(
            json.loads(row.admin_ip_allowlist) if row.admin_ip_allowlist else None
        ),
        default_device_tags=(
            json.loads(row.default_device_tags) if row.default_device_tags else None
        ),
        discovery_subnet_allowlist=(
            json.loads(row.discovery_subnet_allowlist)
            if row.discovery_subnet_allowlist
            else None
        ),
        discovery_subnet_blocklist=(
            json.loads(row.discovery_subnet_blocklist)
            if row.discovery_subnet_blocklist
            else None
        ),
        notifications_per_hour_cap=row.notifications_per_hour_cap,
        compliance_mode=row.compliance_mode,
        outbound_email_signature_md=row.outbound_email_signature_md,
        # Webhook secret is never returned; only signal presence.
        has_org_webhook_secret=row.org_webhook_secret is not None,
        org_webhook_secret_rotated_at=row.org_webhook_secret_rotated_at,
        # Compliance fields
        audit_log_external_archive_url=row.audit_log_external_archive_url,
        data_residency_region=row.data_residency_region,
        legal_hold_active=(
            row.legal_hold_active if row.legal_hold_active is not None else False
        ),
        data_export_format=(
            row.data_export_format if row.data_export_format is not None else "json"
        ),
    )


class OrganizationResponse(BaseModel):
    """Public org profile - no logo bytes, only a URL when the logo exists.

    Includes management fields (password policy, session config, etc.).
    ``has_org_webhook_secret`` is True when a webhook secret is configured;
    the secret itself is never returned.
    """

    name: Optional[str] = None
    support_email: Optional[str] = None
    support_url: Optional[str] = None
    address: Optional[str] = None
    timezone: Optional[str] = None
    locale: Optional[str] = None
    accent_color: Optional[str] = None
    logo_url: Optional[str] = None
    updated_at: Optional[datetime] = None
    # Password policy
    password_min_length: Optional[int] = None
    password_require_uppercase: Optional[bool] = None
    password_require_lowercase: Optional[bool] = None
    password_require_digit: Optional[bool] = None
    password_require_symbol: Optional[bool] = None
    password_max_age_days: Optional[int] = None
    password_history_count: Optional[int] = None
    # Session timeouts
    session_idle_timeout_minutes: Optional[int] = None
    session_absolute_timeout_minutes: Optional[int] = None
    # IP / subnet / tag lists (decoded from JSON text)
    admin_ip_allowlist: Optional[List[str]] = None
    default_device_tags: Optional[List[str]] = None
    discovery_subnet_allowlist: Optional[List[str]] = None
    discovery_subnet_blocklist: Optional[List[str]] = None
    # Rate cap and compliance
    notifications_per_hour_cap: Optional[int] = None
    compliance_mode: Optional[str] = None
    outbound_email_signature_md: Optional[str] = None
    # Webhook secret presence flag (never the secret itself)
    has_org_webhook_secret: bool = False
    org_webhook_secret_rotated_at: Optional[datetime] = None
    # Compliance fields
    audit_log_external_archive_url: Optional[str] = None
    data_residency_region: Optional[str] = None
    legal_hold_active: bool = False
    data_export_format: str = "json"

    model_config = ConfigDict(from_attributes=True)


class OrganizationUpdate(BaseModel):
    """Request body for PUT /organization (profile fields only, not logo).

    Includes management fields. Validators:
    - compliance_mode: must be in {none, hipaa, sox, pci}
    - admin_ip_allowlist / discovery_subnet_allowlist / discovery_subnet_blocklist:
      each entry validated as a CIDR via ipaddress.ip_network()
    - default_device_tags: list of strings, each <= 40 chars, ^[a-zA-Z0-9_-]+$
    - password_min_length: 8-256
    - notifications_per_hour_cap: >= 0
    """

    name: Optional[str] = Field(None, max_length=120)
    # RFC-5321 simplified pattern - does not require email-validator package.
    support_email: Optional[str] = Field(
        None,
        max_length=254,
        pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$",
    )
    support_url: Optional[HttpUrl] = None
    address: Optional[str] = Field(None, max_length=2000)
    timezone: Optional[str] = Field(None, max_length=64)
    locale: Optional[str] = Field(
        None,
        max_length=16,
        pattern=r"^[a-zA-Z]{2,3}(-[A-Z]{2})?$",
    )
    accent_color: Optional[str] = Field(
        None,
        pattern=r"^#[0-9A-Fa-f]{6}([0-9A-Fa-f]{2})?$",
    )
    # Password policy
    password_min_length: Optional[int] = Field(None, ge=8, le=256)
    password_require_uppercase: Optional[bool] = None
    password_require_lowercase: Optional[bool] = None
    password_require_digit: Optional[bool] = None
    password_require_symbol: Optional[bool] = None
    password_max_age_days: Optional[int] = Field(None, ge=0)
    password_history_count: Optional[int] = Field(None, ge=0)
    # Session timeouts
    session_idle_timeout_minutes: Optional[int] = Field(None, ge=1)
    session_absolute_timeout_minutes: Optional[int] = Field(None, ge=1)
    # IP / subnet / tag lists (accepted as list[str]; stored as JSON text)
    admin_ip_allowlist: Optional[List[str]] = None
    default_device_tags: Optional[List[str]] = None
    discovery_subnet_allowlist: Optional[List[str]] = None
    discovery_subnet_blocklist: Optional[List[str]] = None
    # Rate cap and compliance
    notifications_per_hour_cap: Optional[int] = Field(None, ge=0)
    compliance_mode: Optional[str] = None
    outbound_email_signature_md: Optional[str] = None
    # Webhook secret (write-only; set to rotate)
    org_webhook_secret: Optional[str] = None
    # Compliance fields
    # Accepts s3://, sftp://, https:// URLs up to 500 chars.
    audit_log_external_archive_url: Optional[str] = Field(None, max_length=500)
    # IANA-style region tag: 2-3 lowercase letters, optional dash + 2-4 lowercase letters.
    data_residency_region: Optional[str] = Field(
        None,
        max_length=32,
        pattern=r"^[a-z]{2,3}(-[a-z]{2,4})?$",
    )
    legal_hold_active: Optional[bool] = None
    data_export_format: Optional[str] = None


@app.get(
    "/organization",
    response_model=OrganizationResponse,
    tags=["organization"],
    summary="Get the organization profile",
)
def get_organization(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return the operator org profile.

    Auth required (any authenticated user). Logo bytes are not returned;
    use GET /organization/logo for the image.
    """
    row = _get_or_create_org_settings(db)
    return _org_response(row)


@app.put(
    "/organization",
    response_model=OrganizationResponse,
    tags=["organization"],
    summary="Update the organization profile",
)
def update_organization(
    payload: OrganizationUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Upsert the org profile fields (name, emails, color, management policies, etc.)

    Admin + CSRF required. Logo has its own endpoint.

    Validates:
    - ``timezone`` against the IANA zoneinfo database.
    - ``compliance_mode`` against the allowed enum: none / hipaa / sox / pci.
    - ``admin_ip_allowlist`` / ``discovery_subnet_allowlist`` /
      ``discovery_subnet_blocklist``: each entry via ipaddress.ip_network().
    - ``default_device_tags``: each entry ^[a-zA-Z0-9_-]{1,40}$.
    - ``password_min_length``: 8-256.
    - ``notifications_per_hour_cap``: >= 0.

    Writes an AuditLog row with an action key that identifies the category
    of fields changed (e.g. organization.update.password_policy).
    """
    # ---- timezone ----
    if payload.timezone is not None:
        try:
            zoneinfo.ZoneInfo(payload.timezone)
        except (zoneinfo.ZoneInfoNotFoundError, KeyError):
            raise HTTPException(
                status_code=422,
                detail=f"Unknown timezone: {payload.timezone!r}",
            )

    # ---- compliance_mode ----
    if payload.compliance_mode is not None:
        if payload.compliance_mode not in _COMPLIANCE_MODES:
            raise HTTPException(
                status_code=422,
                detail=(
                    f"Invalid compliance_mode {payload.compliance_mode!r}. "
                    f"Allowed: {sorted(_COMPLIANCE_MODES)}"
                ),
            )

    # ---- CIDR list validation ----
    def _validate_cidr_list(values: Optional[List[str]], field_name: str) -> None:
        if values is None:
            return
        for entry in values:
            try:
                ipaddress.ip_network(entry, strict=False)
            except ValueError:
                raise HTTPException(
                    status_code=422,
                    detail=f"{field_name}: {entry!r} is not a valid CIDR string.",
                )

    _validate_cidr_list(payload.admin_ip_allowlist, "admin_ip_allowlist")
    _validate_cidr_list(
        payload.discovery_subnet_allowlist, "discovery_subnet_allowlist"
    )
    _validate_cidr_list(
        payload.discovery_subnet_blocklist, "discovery_subnet_blocklist"
    )

    # ---- default_device_tags ----
    if payload.default_device_tags is not None:
        for tag in payload.default_device_tags:
            if not _TAG_RE.match(tag):
                raise HTTPException(
                    status_code=422,
                    detail=(
                        f"default_device_tags: tag {tag!r} is invalid. "
                        "Each tag must be 1-40 characters, alphanumeric, dash, or underscore."
                    ),
                )

    # ---- audit_log_external_archive_url ----
    if payload.audit_log_external_archive_url is not None:
        url_val = payload.audit_log_external_archive_url
        scheme = url_val.split("://")[0].lower() if "://" in url_val else ""
        if scheme not in _ARCHIVE_URL_SCHEMES:
            raise HTTPException(
                status_code=422,
                detail=(
                    f"audit_log_external_archive_url: scheme {scheme!r} is not allowed. "
                    f"Accepted: {sorted(_ARCHIVE_URL_SCHEMES)}"
                ),
            )

    # ---- data_export_format ----
    if payload.data_export_format is not None:
        if payload.data_export_format not in _DATA_EXPORT_FORMATS:
            raise HTTPException(
                status_code=422,
                detail=(
                    f"Invalid data_export_format {payload.data_export_format!r}. "
                    f"Allowed: {sorted(_DATA_EXPORT_FORMATS)}"
                ),
            )

    row = _get_or_create_org_settings(db)

    changed: dict = {}

    # Branding fields
    if payload.name is not None:
        row.name = payload.name
        changed["name"] = payload.name
    if payload.support_email is not None:
        row.support_email = str(payload.support_email)
        changed["support_email"] = str(payload.support_email)
    if payload.support_url is not None:
        row.support_url = str(payload.support_url)
        changed["support_url"] = str(payload.support_url)
    if payload.address is not None:
        row.address = payload.address
        changed["address"] = payload.address
    if payload.timezone is not None:
        row.timezone = payload.timezone
        changed["timezone"] = payload.timezone
    if payload.locale is not None:
        row.locale = payload.locale
        changed["locale"] = payload.locale
    if payload.accent_color is not None:
        row.accent_color = payload.accent_color
        changed["accent_color"] = payload.accent_color

    # Password policy fields
    password_policy_changed: dict = {}
    if payload.password_min_length is not None:
        row.password_min_length = payload.password_min_length
        password_policy_changed["password_min_length"] = payload.password_min_length
    if payload.password_require_uppercase is not None:
        row.password_require_uppercase = payload.password_require_uppercase
        password_policy_changed["password_require_uppercase"] = (
            payload.password_require_uppercase
        )
    if payload.password_require_lowercase is not None:
        row.password_require_lowercase = payload.password_require_lowercase
        password_policy_changed["password_require_lowercase"] = (
            payload.password_require_lowercase
        )
    if payload.password_require_digit is not None:
        row.password_require_digit = payload.password_require_digit
        password_policy_changed["password_require_digit"] = (
            payload.password_require_digit
        )
    if payload.password_require_symbol is not None:
        row.password_require_symbol = payload.password_require_symbol
        password_policy_changed["password_require_symbol"] = (
            payload.password_require_symbol
        )
    if payload.password_max_age_days is not None:
        row.password_max_age_days = payload.password_max_age_days
        password_policy_changed["password_max_age_days"] = payload.password_max_age_days
    if payload.password_history_count is not None:
        row.password_history_count = payload.password_history_count
        password_policy_changed["password_history_count"] = (
            payload.password_history_count
        )

    if password_policy_changed:
        changed.update(password_policy_changed)

    # Session timeouts
    if payload.session_idle_timeout_minutes is not None:
        row.session_idle_timeout_minutes = payload.session_idle_timeout_minutes
        changed["session_idle_timeout_minutes"] = payload.session_idle_timeout_minutes
    if payload.session_absolute_timeout_minutes is not None:
        row.session_absolute_timeout_minutes = payload.session_absolute_timeout_minutes
        changed["session_absolute_timeout_minutes"] = (
            payload.session_absolute_timeout_minutes
        )

    # IP / subnet / tag lists (serialised to JSON text for storage)
    if payload.admin_ip_allowlist is not None:
        row.admin_ip_allowlist = json.dumps(payload.admin_ip_allowlist)
        changed["admin_ip_allowlist"] = payload.admin_ip_allowlist
    if payload.default_device_tags is not None:
        row.default_device_tags = json.dumps(payload.default_device_tags)
        changed["default_device_tags"] = payload.default_device_tags
    if payload.discovery_subnet_allowlist is not None:
        row.discovery_subnet_allowlist = json.dumps(payload.discovery_subnet_allowlist)
        changed["discovery_subnet_allowlist"] = payload.discovery_subnet_allowlist
    if payload.discovery_subnet_blocklist is not None:
        row.discovery_subnet_blocklist = json.dumps(payload.discovery_subnet_blocklist)
        changed["discovery_subnet_blocklist"] = payload.discovery_subnet_blocklist

    # Rate cap and compliance
    if payload.notifications_per_hour_cap is not None:
        row.notifications_per_hour_cap = payload.notifications_per_hour_cap
        changed["notifications_per_hour_cap"] = payload.notifications_per_hour_cap
    if payload.compliance_mode is not None:
        row.compliance_mode = payload.compliance_mode
        changed["compliance_mode"] = payload.compliance_mode
    if payload.outbound_email_signature_md is not None:
        row.outbound_email_signature_md = payload.outbound_email_signature_md
        changed["outbound_email_signature_md"] = "[set]"

    # Webhook secret rotation (write-only; the value itself is never in changed)
    if payload.org_webhook_secret is not None:
        row.org_webhook_secret_prev = row.org_webhook_secret
        row.org_webhook_secret = payload.org_webhook_secret
        row.org_webhook_secret_rotated_at = datetime.now(timezone.utc)
        changed["org_webhook_secret"] = "[rotated]"

    # Compliance fields
    if payload.audit_log_external_archive_url is not None:
        row.audit_log_external_archive_url = payload.audit_log_external_archive_url
        changed["audit_log_external_archive_url"] = "[set]"
    if payload.data_residency_region is not None:
        row.data_residency_region = payload.data_residency_region
        changed["data_residency_region"] = payload.data_residency_region
    if payload.legal_hold_active is not None:
        row.legal_hold_active = payload.legal_hold_active
        changed["legal_hold_active"] = payload.legal_hold_active
    if payload.data_export_format is not None:
        row.data_export_format = payload.data_export_format
        changed["data_export_format"] = payload.data_export_format

    row.updated_at = datetime.now(timezone.utc)
    row.updated_by_user_id = current_user.id

    # Choose the most specific audit action key based on what changed.
    if password_policy_changed and len(changed) == len(password_policy_changed):
        audit_action = "organization.update.password_policy"
    elif "compliance_mode" in changed and len(changed) == 1:
        audit_action = "organization.update.compliance"
    elif "admin_ip_allowlist" in changed and len(changed) == 1:
        audit_action = "organization.update.admin_ip_allowlist"
    elif "org_webhook_secret" in changed and len(changed) == 1:
        audit_action = "organization.update.webhook_secret"
    else:
        audit_action = "organization.update"

    write_audit(
        db,
        actor=current_user,
        action=audit_action,
        target_type="organization_settings",
        target_id=1,
        context={
            "changes": changed,
            "compliance_mode": row.compliance_mode,
        },
        request_ip=_request_ip_from_scope(request),
    )
    db.commit()
    db.refresh(row)
    return _org_response(row)


@app.post(
    "/organization/logo",
    response_model=OrganizationResponse,
    tags=["organization"],
    summary="Upload the organization logo",
)
async def upload_organization_logo(
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Upload a PNG or SVG logo (max 200 KB).

    Admin + CSRF required. MIME is detected from magic bytes - a file whose
    bytes do not match a PNG or SVG signature is rejected with 415.
    Writes an AuditLog row with action="organization.logo.set".
    """
    data = await file.read()

    if len(data) > _LOGO_MAX_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Logo file exceeds the 200 KB limit ({len(data)} bytes received).",
        )

    detected_mime = _detect_logo_mime(data)
    if detected_mime is None:
        raise HTTPException(
            status_code=415,
            detail=(
                "Unsupported logo format. Only PNG and SVG files are accepted. "
                "Detection is based on file content, not the filename or Content-Type header."
            ),
        )

    row = _get_or_create_org_settings(db)
    row.logo_data = data
    row.logo_mime = detected_mime
    row.updated_at = datetime.now(timezone.utc)
    row.updated_by_user_id = current_user.id

    write_audit(
        db,
        actor=current_user,
        action="organization.logo.set",
        target_type="organization_settings",
        target_id=1,
        context={"mime": detected_mime, "size_bytes": len(data)},
        request_ip=_request_ip_from_scope(request),
    )
    db.commit()
    db.refresh(row)
    return _org_response(row)


@app.delete(
    "/organization/logo",
    response_model=OrganizationResponse,
    tags=["organization"],
    summary="Delete the organization logo",
)
def delete_organization_logo(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Clear the stored logo bytes and MIME type.

    Admin + CSRF required. After this call GET /organization/logo returns 404.
    Writes an AuditLog row with action="organization.logo.clear".
    """
    row = _get_or_create_org_settings(db)
    row.logo_data = None
    row.logo_mime = None
    row.updated_at = datetime.now(timezone.utc)
    row.updated_by_user_id = current_user.id

    write_audit(
        db,
        actor=current_user,
        action="organization.logo.clear",
        target_type="organization_settings",
        target_id=1,
        context={},
        request_ip=_request_ip_from_scope(request),
    )
    db.commit()
    db.refresh(row)
    return _org_response(row)


# ============================================
# Webhook signing-key rotation - revoke previous endpoint.
# ============================================
#
# The existing PATCH /admin/organization endpoint rotates the active webhook
# secret (writes a new value; the prior value slides into
# org_webhook_secret_prev for a 24h dual-validation window). There was no
# path to clear org_webhook_secret_prev once the operator confirms downstream
# consumers have migrated. This endpoint provides that final step.


@app.post(
    "/admin/organization/webhook-secret/revoke-previous",
    response_model=OrganizationResponse,
    tags=["organization", "admin"],
    summary="Revoke the previous webhook signing secret",
)
def revoke_previous_webhook_secret(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Clear ``org_webhook_secret_prev`` so old-secret signatures stop being
    accepted by downstream verifiers.

    Idempotent: safe to call when no previous secret is set; the response
    still reflects the current org state.

    Admin + CSRF. Writes an audit row
    ``organization.webhook_secret_prev_revoked``.
    """
    row = _get_or_create_org_settings(db)
    had_prev = row.org_webhook_secret_prev is not None
    row.org_webhook_secret_prev = None
    row.updated_at = datetime.now(timezone.utc)
    row.updated_by_user_id = current_user.id

    write_audit(
        db,
        actor=current_user,
        action="organization.webhook_secret_prev_revoked",
        target_type="organization",
        target_id=row.id,
        # Use a key that does NOT match the audit-log secret-redaction list
        # (substrings like "secret" / "password" / "token" are auto-redacted).
        context={"prior_value_was_set": had_prev},
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(row)
    return _org_response(row)


@app.get(
    "/organization/logo",
    tags=["organization"],
    summary="Serve the organization logo image",
)
def get_organization_logo(
    db: Session = Depends(get_db),
):
    """Serve the raw logo bytes.

    No authentication required - the AppBar needs to render before login.
    Returns 404 when no logo has been uploaded.
    Cache-Control: public, max-age=300 (5 minutes).
    """
    row = db.query(OrganizationSettings).filter(OrganizationSettings.id == 1).first()
    if row is None or not row.logo_data:
        raise HTTPException(
            status_code=404, detail="No organization logo has been uploaded."
        )
    return Response(
        content=bytes(row.logo_data),
        media_type=row.logo_mime,
        headers={"Cache-Control": "public, max-age=300"},
    )


# ============================================
# Maintenance Windows
# ============================================

_RECURRENCE_VALUES = {"none", "daily", "weekly", "monthly"}


class MaintenanceWindowCreate(BaseModel):
    """Request body for POST /admin/organization/maintenance-windows."""

    name: str = Field(..., max_length=120)
    starts_at: datetime
    ends_at: datetime
    recurrence: str = Field("none")
    suppress_alerts: bool = True
    suppress_anomaly_scoring: bool = False
    suppress_telemetry_ping: bool = False
    notes: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class MaintenanceWindowUpdate(BaseModel):
    """Request body for PUT /admin/organization/maintenance-windows/{id}."""

    name: Optional[str] = Field(None, max_length=120)
    starts_at: Optional[datetime] = None
    ends_at: Optional[datetime] = None
    recurrence: Optional[str] = None
    suppress_alerts: Optional[bool] = None
    suppress_anomaly_scoring: Optional[bool] = None
    suppress_telemetry_ping: Optional[bool] = None
    notes: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class MaintenanceWindowResponse(BaseModel):
    """Response shape for maintenance window rows."""

    id: int
    name: str
    starts_at: datetime
    ends_at: datetime
    recurrence: str
    suppress_alerts: bool
    suppress_anomaly_scoring: bool
    suppress_telemetry_ping: bool
    notes: Optional[str] = None
    created_at: datetime
    created_by_user_id: Optional[int] = None

    model_config = ConfigDict(from_attributes=True)


def _mw_response(row: OrganizationMaintenanceWindow) -> MaintenanceWindowResponse:
    return MaintenanceWindowResponse(
        id=row.id,
        name=row.name,
        starts_at=row.starts_at,
        ends_at=row.ends_at,
        recurrence=row.recurrence,
        suppress_alerts=row.suppress_alerts,
        suppress_anomaly_scoring=row.suppress_anomaly_scoring,
        suppress_telemetry_ping=row.suppress_telemetry_ping,
        notes=row.notes,
        created_at=row.created_at,
        created_by_user_id=row.created_by_user_id,
    )


def _validate_mw_recurrence(value: str) -> None:
    if value not in _RECURRENCE_VALUES:
        raise HTTPException(
            status_code=422,
            detail=(
                f"Invalid recurrence {value!r}. "
                f"Allowed: {sorted(_RECURRENCE_VALUES)}"
            ),
        )


def _validate_mw_times(starts_at: datetime, ends_at: datetime) -> None:
    if ends_at <= starts_at:
        raise HTTPException(
            status_code=422,
            detail="ends_at must be after starts_at.",
        )


@app.get(
    "/admin/organization/maintenance-windows",
    response_model=List[MaintenanceWindowResponse],
    tags=["organization"],
    summary="List maintenance windows",
)
def list_maintenance_windows(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Return all maintenance windows ordered by starts_at ascending."""
    rows = (
        db.query(OrganizationMaintenanceWindow)
        .order_by(OrganizationMaintenanceWindow.starts_at.asc())
        .all()
    )
    return [_mw_response(r) for r in rows]


@app.get(
    "/admin/organization/maintenance-windows/active",
    response_model=List[MaintenanceWindowResponse],
    tags=["organization"],
    summary="Return currently active maintenance windows",
)
def get_active_maintenance_windows(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Return windows where starts_at <= now() <= ends_at."""
    now = datetime.now(timezone.utc)
    rows = (
        db.query(OrganizationMaintenanceWindow)
        .filter(
            OrganizationMaintenanceWindow.starts_at <= now,
            OrganizationMaintenanceWindow.ends_at >= now,
        )
        .order_by(OrganizationMaintenanceWindow.starts_at.asc())
        .all()
    )
    return [_mw_response(r) for r in rows]


@app.post(
    "/admin/organization/maintenance-windows",
    response_model=MaintenanceWindowResponse,
    status_code=201,
    tags=["organization"],
    summary="Create a maintenance window",
)
def create_maintenance_window(
    payload: MaintenanceWindowCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Create a new maintenance window.

    Admin + CSRF required. Writes an AuditLog row.
    """
    _validate_mw_recurrence(payload.recurrence)
    _validate_mw_times(payload.starts_at, payload.ends_at)

    row = OrganizationMaintenanceWindow(
        name=payload.name,
        starts_at=payload.starts_at,
        ends_at=payload.ends_at,
        recurrence=payload.recurrence,
        suppress_alerts=payload.suppress_alerts,
        suppress_anomaly_scoring=payload.suppress_anomaly_scoring,
        suppress_telemetry_ping=payload.suppress_telemetry_ping,
        notes=payload.notes,
        created_at=datetime.now(timezone.utc),
        created_by_user_id=current_user.id,
    )
    db.add(row)
    db.flush()

    write_audit(
        db,
        actor=current_user,
        action="maintenance_window.create",
        target_type="organization_maintenance_window",
        target_id=row.id,
        context={"name": payload.name, "starts_at": str(payload.starts_at)},
        request_ip=_request_ip_from_scope(request),
    )
    db.commit()
    db.refresh(row)
    return _mw_response(row)


@app.put(
    "/admin/organization/maintenance-windows/{window_id}",
    response_model=MaintenanceWindowResponse,
    tags=["organization"],
    summary="Update a maintenance window",
)
def update_maintenance_window(
    window_id: int,
    payload: MaintenanceWindowUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Update an existing maintenance window by id.

    Admin + CSRF required. Writes an AuditLog row.
    """
    row = (
        db.query(OrganizationMaintenanceWindow)
        .filter(OrganizationMaintenanceWindow.id == window_id)
        .first()
    )
    if row is None:
        raise HTTPException(
            status_code=404, detail=f"Maintenance window {window_id} not found."
        )

    if payload.recurrence is not None:
        _validate_mw_recurrence(payload.recurrence)

    # Compute effective start/end for time validation.
    new_starts = payload.starts_at if payload.starts_at is not None else row.starts_at
    new_ends = payload.ends_at if payload.ends_at is not None else row.ends_at
    _validate_mw_times(new_starts, new_ends)

    changed: dict = {}
    if payload.name is not None:
        row.name = payload.name
        changed["name"] = payload.name
    if payload.starts_at is not None:
        row.starts_at = payload.starts_at
        changed["starts_at"] = str(payload.starts_at)
    if payload.ends_at is not None:
        row.ends_at = payload.ends_at
        changed["ends_at"] = str(payload.ends_at)
    if payload.recurrence is not None:
        row.recurrence = payload.recurrence
        changed["recurrence"] = payload.recurrence
    if payload.suppress_alerts is not None:
        row.suppress_alerts = payload.suppress_alerts
        changed["suppress_alerts"] = payload.suppress_alerts
    if payload.suppress_anomaly_scoring is not None:
        row.suppress_anomaly_scoring = payload.suppress_anomaly_scoring
        changed["suppress_anomaly_scoring"] = payload.suppress_anomaly_scoring
    if payload.suppress_telemetry_ping is not None:
        row.suppress_telemetry_ping = payload.suppress_telemetry_ping
        changed["suppress_telemetry_ping"] = payload.suppress_telemetry_ping
    if payload.notes is not None:
        row.notes = payload.notes
        changed["notes"] = "[set]"

    write_audit(
        db,
        actor=current_user,
        action="maintenance_window.update",
        target_type="organization_maintenance_window",
        target_id=row.id,
        context={"changes": changed},
        request_ip=_request_ip_from_scope(request),
    )
    db.commit()
    db.refresh(row)
    return _mw_response(row)


@app.delete(
    "/admin/organization/maintenance-windows/{window_id}",
    status_code=204,
    tags=["organization"],
    summary="Delete a maintenance window",
)
def delete_maintenance_window(
    window_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
):
    """Delete a maintenance window by id.

    Admin + CSRF required. Writes an AuditLog row.
    """
    row = (
        db.query(OrganizationMaintenanceWindow)
        .filter(OrganizationMaintenanceWindow.id == window_id)
        .first()
    )
    if row is None:
        raise HTTPException(
            status_code=404, detail=f"Maintenance window {window_id} not found."
        )

    write_audit(
        db,
        actor=current_user,
        action="maintenance_window.delete",
        target_type="organization_maintenance_window",
        target_id=window_id,
        context={"name": row.name},
        request_ip=_request_ip_from_scope(request),
    )
    db.delete(row)
    db.commit()
    return Response(status_code=204)


# ============================================
# Self-service password recovery
# ============================================
#
# Three unauthenticated endpoints. All return HTTP 202 or 200 only - never
# 404 on "user not found" to prevent username/email enumeration.
#
# Rate-limited via the existing auth Limiter (keyed by the client IP from
# request.client.host) at a conservative 3/minute for the write paths and
# 10/minute for the validation path. Each endpoint has its own named scope:
# the validation path carries the token in the URL, so without a fixed
# scope every guessed token would get a fresh bucket.
#
# The reset link is built from NETMAPPER_BASE_URL only, never from the
# request Host header (an attacker controls that header, and the emailed
# link would point at the attacker's host). Without NETMAPPER_BASE_URL no
# email is sent.

ENV_BASE_URL = "NETMAPPER_BASE_URL"


def _public_base_url() -> Optional[str]:
    """Return NETMAPPER_BASE_URL without a trailing slash, or None if unset."""
    raw = (os.environ.get(ENV_BASE_URL) or "").strip().rstrip("/")
    return raw or None


def _password_reset_link(base_url: str, raw_token: str) -> str:
    """Frontend reset route: the SPA uses hash routing (ResetPassword.tsx)."""
    return f"{base_url}/#/auth/reset-password?token={raw_token}"


class ForgotPasswordRequest(BaseModel):
    """Body for POST /auth/forgot-password."""

    username_or_email: str = Field(..., min_length=1, max_length=256)


class ResetPasswordRequest(BaseModel):
    """Body for POST /auth/reset-password."""

    token: str = Field(..., min_length=1, max_length=512)
    new_password: str = Field(..., min_length=1, max_length=128)


@app.post(
    "/auth/forgot-password",
    status_code=202,
    tags=["auth"],
    summary="Request a self-service password reset email",
)
@_auth_limiter.shared_limit("3/minute", scope="auth-forgot-password")
async def forgot_password(
    payload: ForgotPasswordRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    """Initiate a password-reset flow.

    ALWAYS returns 202 regardless of whether the username/email exists, to
    prevent enumeration attacks. An AuditLog row is written for every
    call (both hits and misses) with the action ``auth.forgot_password``.

    When a matching user is found: a ``PasswordRecoveryToken`` row is created
    (SHA-256 hash only; the raw token is emailed). The raw token expires in
    30 minutes. Previous unused tokens for the same user are NOT invalidated
    (each forgotten-password attempt produces an independent token; the first
    valid one consumed wins).

    Timing: every path does the same visible work before the 202. It looks
    up the user, writes and commits the audit row, and runs one bcrypt
    verify against a dummy hash. The token row and the email happen in a
    background task after the response is sent, so a hit with or without
    ``NETMAPPER_BASE_URL`` takes as long as a miss. The audit row for a
    miss stores a placeholder, not the typed text.

    The reset link is ``{NETMAPPER_BASE_URL}/#/auth/reset-password?token=...``.
    The request Host header is never used. When ``NETMAPPER_BASE_URL`` is
    unset, no token is created and no email is sent: the background task
    logs a warning, and the response is the same 202.
    """
    from netmapper.auth import UNKNOWN_USER_PLACEHOLDER
    from netmapper.security import verify_password_dummy

    client_ip = _request_ip(request)

    # Resolve the user - try username first, then email if it contains '@'.
    user = db.query(User).filter(User.username == payload.username_or_email).first()
    if user is None and "@" in payload.username_or_email:
        user = db.query(User).filter(User.email == payload.username_or_email).first()

    write_audit(
        db,
        actor=user,
        actor_username=None if user else UNKNOWN_USER_PLACEHOLDER,
        action="auth.forgot_password",
        target_type="user",
        target_id=str(user.id) if user else None,
        context={"found": user is not None},
        request_ip=client_ip,
    )

    # The same work on every path: one bcrypt verify, one commit.
    verify_password_dummy(payload.username_or_email)
    db.commit()

    # A service user has no password to reset; it gets the same 202 and no
    # reset token.
    if user is not None and user.is_active and not user.is_service_account:
        # Token row and email run after the response is sent. The task gets
        # the engine, not this session: the request session is closed by then.
        background_tasks.add_task(
            _deliver_password_reset, db.get_bind(), user.id, client_ip
        )
    return Response(status_code=202)


async def _deliver_password_reset(
    bind: Any, user_id: int, client_ip: Optional[str]
) -> None:
    """Background task of POST /auth/forgot-password for an active user.

    Creates the ``PasswordRecoveryToken`` row and sends the reset email.
    Runs after the 202 is sent, in its own session on ``bind``. Never
    raises: a failure is logged, because nobody waits for the result.
    """
    from netmapper.security import (
        generate_recovery_token,
        RECOVERY_TOKEN_EXPIRE_MINUTES,
    )

    base_url = _public_base_url()
    if base_url is None:
        logger.warning(
            "Password recovery: %s is not set, so no reset email was sent. "
            "Set it to the public URL of NETMapper (for example "
            "https://netmapper.example.com) to enable reset emails.",
            ENV_BASE_URL,
        )
        return

    session = Session(bind=bind, autoflush=False)
    try:
        user = session.get(User, user_id)
        if user is None or not user.is_active or user.is_service_account:
            return
        raw_token, token_hash = generate_recovery_token()
        expires_at = datetime.now(timezone.utc) + timedelta(
            minutes=RECOVERY_TOKEN_EXPIRE_MINUTES
        )
        session.add(
            PasswordRecoveryToken(
                user_id=user.id,
                token_hash=token_hash,
                expires_at=expires_at,
                requested_from_ip=client_ip,
            )
        )
        session.commit()

        # Build the reset link from NETMAPPER_BASE_URL only (never the Host
        # header). The SPA route is hash based.
        reset_link = _password_reset_link(base_url, raw_token)

        # SMTP config from the active email notification channel, if any;
        # otherwise send_password_recovery_email falls back to localhost:25.
        smtp_cfg: Optional[Dict[str, Any]] = None
        email_channel = (
            session.query(NotificationChannel)
            .filter(NotificationChannel.type == "email")
            .filter(NotificationChannel.is_active.is_(True))
            .first()
        )
        if email_channel and email_channel.config:
            smtp_cfg = email_channel.config

        to_addr = user.email or ""
        username = user.username
        # If the user has no email address, the token is still created and
        # audited; an operator can find the request in the audit log.
        if to_addr:
            await send_password_recovery_email(
                to_address=to_addr,
                username=username,
                reset_link=reset_link,
                smtp_config=smtp_cfg,
            )
    except Exception:  # noqa: BLE001 - background task, nobody to raise to
        session.rollback()
        logger.exception("Password recovery: could not create or send the reset")
    finally:
        session.close()


@app.get(
    "/auth/reset-password/{token}",
    tags=["auth"],
    summary="Validate a reset token and return the username for the form",
)
@_auth_limiter.shared_limit("10/minute", scope="auth-reset-password-check")
async def validate_reset_token(
    token: str,
    request: Request,
    db: Session = Depends(get_db),
):
    """Validate a password-reset token.

    Returns 200 + ``{username}`` when the token is valid (not expired, not
    used). Returns 404 when the token is invalid/expired/already used.

    The frontend uses this to pre-fill the username on the reset form so the
    user does not have to retype it.
    """

    # We need to search by hash. Compute it and look up the row.
    candidate_hash = security.hash_recovery_token(token)
    row = (
        db.query(PasswordRecoveryToken)
        .filter(PasswordRecoveryToken.token_hash == candidate_hash)
        .first()
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Token not found or expired.")
    if row.used_at is not None:
        raise HTTPException(status_code=404, detail="Token not found or expired.")
    if row.expires_at < datetime.now(timezone.utc).replace(
        tzinfo=None
    ):  # naive parity with DB column
        raise HTTPException(status_code=404, detail="Token not found or expired.")

    user = db.query(User).filter(User.id == row.user_id).first()
    if user is None or not user.is_active or user.is_service_account:
        raise HTTPException(status_code=404, detail="Token not found or expired.")

    return {"username": user.username}


@app.post(
    "/auth/reset-password",
    status_code=200,
    tags=["auth"],
    summary="Consume a reset token and set a new password",
)
@_auth_limiter.shared_limit("3/minute", scope="auth-reset-password")
async def reset_password(
    payload: ResetPasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Consume a password-reset token and set a new password.

    Validates: token exists, not expired, not already used. Then applies the
    same ``validate_password_policy`` checks as the change-password endpoint
    (length, common passwords, org policy, HIBP k-anonymity). On success:
      - Hashes and writes the new password.
      - Stamps ``used_at`` on the token (single-use).
      - Writes an AuditLog row.

    Returns 200 on success, 422 on bad token or policy violations.
    """
    from netmapper.security import (
        hash_password,
        validate_password_policy,
    )

    client_ip = _request_ip(request)

    candidate_hash = security.hash_recovery_token(payload.token)
    row = (
        db.query(PasswordRecoveryToken)
        .filter(PasswordRecoveryToken.token_hash == candidate_hash)
        .first()
    )

    if (
        row is None
        or row.used_at is not None
        or row.expires_at
        < datetime.now(timezone.utc).replace(tzinfo=None)  # naive parity with DB column
    ):
        write_audit(
            db,
            action="auth.reset_password.invalid_token",
            context={"reason": "token invalid/expired/used"},
            request_ip=client_ip,
        )
        db.commit()
        raise HTTPException(
            status_code=422, detail="Token is invalid, expired, or already used."
        )

    user = db.query(User).filter(User.id == row.user_id).first()
    if user is None or not user.is_active or user.is_service_account:
        write_audit(
            db,
            action="auth.reset_password.invalid_token",
            context={"reason": "user not found, inactive or a service user"},
            request_ip=client_ip,
        )
        db.commit()
        raise HTTPException(
            status_code=422, detail="Token is invalid, expired, or already used."
        )

    violations = validate_password_policy(
        db, payload.new_password, username=user.username
    )
    if violations:
        raise HTTPException(status_code=422, detail={"violations": violations})

    user.hashed_password = hash_password(payload.new_password)
    row.used_at = datetime.now(timezone.utc)
    # A reset means the old password may be known to someone else: end
    # every existing session of the user.
    _auth_revoke_user_sessions(user)

    write_audit(
        db,
        actor=user,
        action="auth.reset_password",
        target_type="user",
        target_id=str(user.id),
        context={"method": "recovery_token"},
        request_ip=client_ip,
    )
    db.commit()

    return {
        "detail": "Password has been reset. You can now log in with your new password."
    }


# ============================================================
# Discovery + Inventory Features
# ============================================================

# ---------------------------------------------------------------------------
# Scan diff endpoint
# ---------------------------------------------------------------------------
#
# Compares two scan snapshots via device_observation rows.  A device is
# considered "in scan X" if there is a DeviceObservation with scan_id == X.
# Added = in B not A; Removed = in A not B; Moved = in both but
# (switch_id, port) differs.  No side-effects; requires devices:read.
#
# A scan with a scope (``scan_history.switch_ids``) only looked at those
# switches. A device seen on a switch outside the other scan's scope is
# neither added nor removed: the other scan did not look there. Such rows
# are counted in ``out_of_scope_count``.
# ---------------------------------------------------------------------------


class ScanDiffDeviceEntry(BaseModel):
    """One device row in the scan diff result."""

    id: Optional[int] = None
    mac_address: str
    ip_address: Optional[str] = None
    switch_id: Optional[int] = None
    switch_name: Optional[str] = None
    port: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class ScanDiffMovedEntry(BaseModel):
    """A device that appeared in both scans but changed location."""

    id: Optional[int] = None
    mac_address: str
    old_switch_id: Optional[int] = None
    old_port: Optional[str] = None
    new_switch_id: Optional[int] = None
    new_port: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class ScanDiffSummary(BaseModel):
    """Metadata block for one scan in the diff."""

    id: int
    started_at: Optional[datetime] = None
    switch_count: Optional[int] = None
    # The switches in scope (sorted ids), or None for all active switches.
    switch_ids: Optional[List[int]] = None


class ScanDiffResponse(BaseModel):
    """Full scan-diff response."""

    scan_a: ScanDiffSummary
    scan_b: ScanDiffSummary
    added: List[ScanDiffDeviceEntry] = []
    removed: List[ScanDiffDeviceEntry] = []
    moved: List[ScanDiffMovedEntry] = []
    unchanged_count: int = 0
    # Devices seen in one scan on a switch outside the other scan's scope.
    # They are not listed as added or removed.
    out_of_scope_count: int = 0

    model_config = ConfigDict(from_attributes=True)


@app.get(
    "/scans/{scan_id_a}/diff/{scan_id_b}",
    response_model=ScanDiffResponse,
    tags=["scans"],
    summary="Compare two scan snapshots",
)
def get_scan_diff(
    scan_id_a: int,
    scan_id_b: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("devices:read")),
):
    """Return a structured diff between two scan snapshots.

    Uses ``device_observation`` rows stamped with each scan_id to determine
    which devices were present in each scan, then computes added / removed /
    moved / unchanged sets.

    Requires ``devices:read`` permission (read-only; no CSRF needed).
    Returns 404 if either scan_id has no observation rows.
    """
    # Load observations for scan A.
    obs_a = (
        db.query(DeviceObservation).filter(DeviceObservation.scan_id == scan_id_a).all()
    )
    obs_b = (
        db.query(DeviceObservation).filter(DeviceObservation.scan_id == scan_id_b).all()
    )

    # Resolve ScanHistory rows for the summary block.
    hist_a = db.query(ScanHistory).filter(ScanHistory.scan_id == scan_id_a).first()
    hist_b = db.query(ScanHistory).filter(ScanHistory.scan_id == scan_id_b).first()

    if hist_a is None:
        raise HTTPException(
            status_code=404,
            detail=f"Scan {scan_id_a} not found in scan_history.",
        )
    if hist_b is None:
        raise HTTPException(
            status_code=404,
            detail=f"Scan {scan_id_b} not found in scan_history.",
        )

    # Build lookup: mac_address -> (switch_id, port) for each scan.
    # If a device appears multiple times in a scan (shouldn't happen normally
    # but partitioning can produce multiple change types), use the last row.
    def _obs_map(obs_list):
        result = {}
        for obs in obs_list:
            result[obs.mac_address] = obs
        return result

    map_a = _obs_map(obs_a)
    map_b = _obs_map(obs_b)

    # Cache switch name lookup.
    _switch_name_cache: Dict[int, str] = {}

    def _switch_name(sid: Optional[int]) -> Optional[str]:
        if sid is None:
            return None
        if sid not in _switch_name_cache:
            sw = db.query(Switch).filter(Switch.id == sid).first()
            _switch_name_cache[sid] = sw.name if sw else str(sid)
        return _switch_name_cache[sid]

    def _device_id_for_mac(mac: str) -> Optional[int]:
        dev = db.query(Device).filter(Device.mac_address == mac).first()
        return dev.id if dev else None

    macs_a = set(map_a.keys())
    macs_b = set(map_b.keys())

    scope_a = _scan_scope(hist_a.switch_ids)
    scope_b = _scan_scope(hist_b.switch_ids)

    def _in_scope(obs, scope: Optional[List[int]]) -> bool:
        # No scope = all switches. A row without a switch (an offline
        # event) is kept: the offline pass judged it in its own scan.
        return scope is None or obs.switch_id is None or obs.switch_id in scope

    candidates_added = macs_b - macs_a
    candidates_removed = macs_a - macs_b
    added_macs = {m for m in candidates_added if _in_scope(map_b[m], scope_a)}
    removed_macs = {m for m in candidates_removed if _in_scope(map_a[m], scope_b)}
    out_of_scope_count = (len(candidates_added) - len(added_macs)) + (
        len(candidates_removed) - len(removed_macs)
    )
    common_macs = macs_a & macs_b

    added: List[ScanDiffDeviceEntry] = []
    for mac in sorted(added_macs):
        obs = map_b[mac]
        added.append(
            ScanDiffDeviceEntry(
                id=_device_id_for_mac(mac),
                mac_address=mac,
                ip_address=obs.ip_address,
                switch_id=obs.switch_id,
                switch_name=_switch_name(obs.switch_id),
                port=obs.port,
            )
        )

    removed: List[ScanDiffDeviceEntry] = []
    for mac in sorted(removed_macs):
        obs = map_a[mac]
        removed.append(
            ScanDiffDeviceEntry(
                id=_device_id_for_mac(mac),
                mac_address=mac,
                ip_address=obs.ip_address,
                switch_id=obs.switch_id,
                switch_name=_switch_name(obs.switch_id),
                port=obs.port,
            )
        )

    moved: List[ScanDiffMovedEntry] = []
    unchanged_count = 0
    for mac in sorted(common_macs):
        oa = map_a[mac]
        ob = map_b[mac]
        if (oa.switch_id, oa.port) != (ob.switch_id, ob.port):
            moved.append(
                ScanDiffMovedEntry(
                    id=_device_id_for_mac(mac),
                    mac_address=mac,
                    old_switch_id=oa.switch_id,
                    old_port=oa.port,
                    new_switch_id=ob.switch_id,
                    new_port=ob.port,
                )
            )
        else:
            unchanged_count += 1

    return ScanDiffResponse(
        scan_a=ScanDiffSummary(
            id=hist_a.scan_id,
            started_at=hist_a.started_at,
            switch_count=hist_a.switch_count,
            switch_ids=scope_a,
        ),
        scan_b=ScanDiffSummary(
            id=hist_b.scan_id,
            started_at=hist_b.started_at,
            switch_count=hist_b.switch_count,
            switch_ids=scope_b,
        ),
        added=added,
        removed=removed,
        moved=moved,
        unchanged_count=unchanged_count,
        out_of_scope_count=out_of_scope_count,
    )


# ---------------------------------------------------------------------------
# Bulk tag operations
# ---------------------------------------------------------------------------


class BulkTagRequest(BaseModel):
    """Body for POST /devices/bulk-tag."""

    device_ids: List[int] = Field(..., min_length=1)
    add_tags: List[str] = Field(default_factory=list)
    remove_tags: List[str] = Field(default_factory=list)

    model_config = ConfigDict(from_attributes=True)


class BulkTagResponse(BaseModel):
    """Response for POST /devices/bulk-tag."""

    updated: int
    not_found: List[int] = []

    model_config = ConfigDict(from_attributes=True)


@app.post(
    "/devices/bulk-tag",
    response_model=BulkTagResponse,
    tags=["devices"],
    summary="Add or remove tags on multiple devices at once",
)
def bulk_tag_devices(
    payload: BulkTagRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("devices:write")),
    _csrf: None = Depends(require_csrf),
):
    """Apply tag additions and/or removals to a set of devices in one call.

    Tags are stored in ``Device.tags_json`` (JSON array of strings).
    Each tag must match ``^[a-zA-Z0-9_-]{1,40}$``; invalid tags cause 422.

    The endpoint is idempotent: adding a tag that already exists is a no-op;
    removing a tag that does not exist is a no-op.

    Writes a single ``device.bulk_tag`` AuditLog row.
    Requires ``devices:write`` + CSRF.
    """
    # Validate all provided tags.
    all_tags = list(payload.add_tags) + list(payload.remove_tags)
    for tag in all_tags:
        if not _TAG_RE.match(tag):
            raise HTTPException(
                status_code=422,
                detail=(
                    f"Tag {tag!r} is invalid. " "Tags must match ^[a-zA-Z0-9_-]{1,40}$."
                ),
            )

    updated = 0
    not_found: List[int] = []

    for device_id in payload.device_ids:
        device = db.query(Device).filter(Device.id == device_id).first()
        if device is None:
            not_found.append(device_id)
            continue

        current_tags: List[str] = []
        if device.tags_json:
            try:
                current_tags = json.loads(device.tags_json)
                if not isinstance(current_tags, list):
                    current_tags = []
            except (json.JSONDecodeError, ValueError):
                current_tags = []

        # Add tags (dedup).
        tags_set = set(current_tags)
        for tag in payload.add_tags:
            tags_set.add(tag)
        # Remove tags.
        for tag in payload.remove_tags:
            tags_set.discard(tag)

        device.tags_json = json.dumps(sorted(tags_set))
        updated += 1

    # Write a single audit row for the entire bulk operation.
    write_audit(
        db,
        actor=current_user,
        action="device.bulk_tag",
        target_type="device",
        target_id=None,
        context={
            "device_ids": payload.device_ids,
            "add_tags": payload.add_tags,
            "remove_tags": payload.remove_tags,
            "updated": updated,
            "not_found": not_found,
        },
        request_ip=_request_ip(request),
    )
    db.commit()

    return BulkTagResponse(updated=updated, not_found=not_found)


# ---------------------------------------------------------------------------
# Smart device categorisation endpoints
# ---------------------------------------------------------------------------


class DeviceKindOverride(BaseModel):
    """Body for PATCH /devices/{id}/kind."""

    device_kind: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


@app.post(
    "/devices/{device_id}/classify",
    response_model=DeviceResponse,
    tags=["devices"],
    summary="Run the smart classifier on a single device",
)
def classify_single_device(
    device_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("devices:write")),
    _csrf: None = Depends(require_csrf),
):
    """Run the heuristic device classifier on one device and persist the result.

    Sets ``device_kind`` and ``device_kind_classified_at`` on the device row.
    Returns the updated device.

    ``open_port_count`` is derived from ``Device.device_type`` (not yet a
    dedicated column); defaults to 0 when not determinable.

    Requires ``devices:write`` + CSRF.
    """
    device = db.query(Device).filter(Device.id == device_id).first()
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")

    kind = _classify_device(
        vendor=device.vendor,
        lldp_sys_descr=None,  # LLDP sys-descr not captured on Device row yet
        open_port_count=0,
    )
    now = datetime.now(timezone.utc)
    device.device_kind = kind
    device.device_kind_classified_at = now

    write_audit(
        db,
        actor=current_user,
        action="device.classify",
        target_type="device",
        target_id=device_id,
        context={"device_kind": kind},
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(device)
    return DeviceResponse.model_validate(device)


@app.post(
    "/devices/classify-all",
    tags=["devices"],
    summary="Classify all unclassified devices",
)
def classify_all_unclassified_devices(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("devices:write")),
    _csrf: None = Depends(require_csrf),
):
    """Run the heuristic classifier over every device with ``device_kind IS NULL``.

    Returns ``{ "classified": N }`` where N is the number of rows updated.

    Requires ``devices:write`` + CSRF.  No rollback on partial failure - each
    device is classified independently and committed in a single batch.
    """
    devices = db.query(Device).filter(Device.device_kind.is_(None)).all()
    now = datetime.now(timezone.utc)
    count = 0
    for device in devices:
        kind = _classify_device(
            vendor=device.vendor,
            lldp_sys_descr=None,
            open_port_count=0,
        )
        device.device_kind = kind
        device.device_kind_classified_at = now
        count += 1

    write_audit(
        db,
        actor=current_user,
        action="device.classify_all",
        target_type="device",
        target_id=None,
        context={"classified": count},
        request_ip=_request_ip(request),
    )
    db.commit()
    return {"classified": count}


@app.patch(
    "/devices/{device_id}/kind",
    response_model=DeviceResponse,
    tags=["devices"],
    summary="Override the device_kind for a device",
)
def override_device_kind(
    device_id: int,
    payload: DeviceKindOverride,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("devices:write")),
    _csrf: None = Depends(require_csrf),
):
    """Operator override for the heuristic classifier result.

    Accepts one of the valid kind strings or ``null`` (to clear the kind).
    Invalid kind values (not in the allowed set and not null) return 422.

    Stamps ``device_kind_classified_at`` to now so the frontend can display
    "last classified at …".

    Requires ``devices:write`` + CSRF. Writes audit ``device.kind_overridden``.
    """
    device = db.query(Device).filter(Device.id == device_id).first()
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")

    new_kind = payload.device_kind
    if new_kind is not None and new_kind not in _VALID_DEVICE_KINDS:
        raise HTTPException(
            status_code=422,
            detail=(
                f"device_kind {new_kind!r} is not valid. "
                f"Allowed values: {sorted(_VALID_DEVICE_KINDS)} or null."
            ),
        )

    old_kind = device.device_kind
    device.device_kind = new_kind
    device.device_kind_classified_at = datetime.now(timezone.utc)

    write_audit(
        db,
        actor=current_user,
        action="device.kind_overridden",
        target_type="device",
        target_id=device_id,
        context={"old_kind": old_kind, "new_kind": new_kind},
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(device)
    return DeviceResponse.model_validate(device)


# ---------------------------------------------------------------------------
# Per-switch credential rotation tracking
# ---------------------------------------------------------------------------


class BulkMarkRotatedRequest(BaseModel):
    """Body for POST /switches/bulk-mark-rotated."""

    switch_ids: List[int] = Field(..., min_length=1)

    model_config = ConfigDict(from_attributes=True)


class BulkMarkRotatedResponse(BaseModel):
    """Response for POST /switches/bulk-mark-rotated."""

    updated: int
    not_found: List[int] = []

    model_config = ConfigDict(from_attributes=True)


@app.post(
    "/switches/{switch_id}/mark-rotated",
    response_model=SwitchResponse,
    tags=["switches"],
    summary="Mark switch credentials as rotated now",
)
def mark_switch_credentials_rotated(
    switch_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("switches:write")),
    _csrf: None = Depends(require_csrf),
):
    """Record that the credentials for a switch have been rotated.

    Sets ``credentials_rotated_at = now()`` on the Switch row.  Returns the
    updated SwitchResponse (including the new timestamp) so the frontend can
    immediately refresh the "last rotated" chip.

    Requires ``switches:write`` + CSRF.
    Writes audit row ``switch.credentials_rotated``.
    """
    switch = db.query(Switch).filter(Switch.id == switch_id).first()
    if switch is None:
        raise HTTPException(status_code=404, detail="Switch not found")

    switch.credentials_rotated_at = datetime.now(timezone.utc)

    write_audit(
        db,
        actor=current_user,
        action="switch.credentials_rotated",
        target_type="switch",
        target_id=switch_id,
        context={"name": switch.name, "ip_address": switch.ip_address},
        request_ip=_request_ip(request),
    )
    db.commit()
    db.refresh(switch)
    return _switch_response(switch)


@app.post(
    "/switches/bulk-mark-rotated",
    response_model=BulkMarkRotatedResponse,
    tags=["switches"],
    summary="Mark multiple switch credentials as rotated now",
)
def bulk_mark_switches_credentials_rotated(
    payload: BulkMarkRotatedRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("switches:write")),
    _csrf: None = Depends(require_csrf),
):
    """Record credential rotation for multiple switches in one call.

    Returns ``{ "updated": N, "not_found": [...] }``.
    Writes a single ``switch.credentials_rotated`` audit row covering all ids.
    Requires ``switches:write`` + CSRF.
    """
    now = datetime.now(timezone.utc)
    updated = 0
    not_found: List[int] = []

    for sid in payload.switch_ids:
        switch = db.query(Switch).filter(Switch.id == sid).first()
        if switch is None:
            not_found.append(sid)
            continue
        switch.credentials_rotated_at = now
        updated += 1

    write_audit(
        db,
        actor=current_user,
        action="switch.credentials_rotated",
        target_type="switch",
        target_id=None,
        context={
            "switch_ids": payload.switch_ids,
            "updated": updated,
            "not_found": not_found,
        },
        request_ip=_request_ip(request),
    )
    db.commit()
    return BulkMarkRotatedResponse(updated=updated, not_found=not_found)


# ---------------------------------------------------------------------------
# SSH profile: global default (read) and bulk change
# ---------------------------------------------------------------------------


class SshProfileDefaultsResponse(BaseModel):
    """Response for GET /switches/ssh-profile."""

    # The global default in force (setting ssh_profile_default).
    default: Literal["strict", "compat", "legacy"]
    # NETMapper device types that may use the legacy and telnet profiles.
    legacy_device_types: List[str]
    telnet_device_types: List[str]


class BulkSshProfileRequest(BaseModel):
    """Body for POST /switches/ssh-profile."""

    switch_ids: List[int] = Field(..., min_length=1, max_length=1000)
    ssh_profile: SshProfileName


class BulkSshProfileResponse(BaseModel):
    """Response for POST /switches/ssh-profile."""

    ssh_profile: str
    updated: List[int] = []
    unchanged: List[int] = []
    not_found: List[int] = []


@app.get(
    "/switches/ssh-profile",
    response_model=SshProfileDefaultsResponse,
    tags=["switches"],
    summary="Global default SSH profile and which device types allow legacy or Telnet",
)
def get_switch_ssh_profile_defaults(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("switches:read")),
):
    """The global default SSH profile that switches with the profile
    ``default`` use, for the switch form's "Default (strict)" label. The
    setting itself is changed with PUT /admin/settings
    (``ssh_profile_default``, admin only)."""
    return SshProfileDefaultsResponse(
        default=_ssh_profiles.global_default_profile(db),
        legacy_device_types=sorted(_ssh_profiles.LEGACY_DEVICE_TYPES),
        telnet_device_types=sorted(_ssh_profiles.TELNET_DEVICE_TYPES),
    )


@app.post(
    "/switches/ssh-profile",
    response_model=BulkSshProfileResponse,
    tags=["switches"],
    summary="Set the SSH profile of several switches in one step",
)
def bulk_set_switch_ssh_profile(
    payload: BulkSshProfileRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("switches:write")),
    _csrf: None = Depends(require_csrf),
):
    """Set ``ssh_profile`` on every switch in ``switch_ids``.

    All or nothing: 422 when ``ssh_profile`` is ``telnet`` (Telnet is set
    per switch in the edit form, because it moves the port and a caller who
    is not an admin must enter the password again), or when ``legacy`` is
    asked for a switch whose device type the legacy adapter does not
    support (the detail lists those switches). Unknown ids are reported in
    ``not_found`` and skipped.

    A switch that leaves ``telnet`` on port 23 moves back to port 22, as in
    the edit form. Writes one ``switch.ssh_profile_change`` audit row per
    switch whose profile changed (context ``bulk: true``), in the same
    transaction. Requires ``switches:write`` + CSRF.
    """
    new_profile = payload.ssh_profile
    if new_profile == _ssh_profiles.PROFILE_TELNET:
        raise HTTPException(
            status_code=422,
            detail=(
                "Telnet cannot be set in bulk. Set it per switch in the edit "
                "form, which checks the vendor, moves the port to 23 and asks "
                "for the password again where needed."
            ),
        )
    ids = list(dict.fromkeys(payload.switch_ids))
    rows = db.query(Switch).filter(Switch.id.in_(ids)).all()
    by_id = {row.id: row for row in rows}
    not_found = [sid for sid in ids if sid not in by_id]

    blocked = [
        {"id": row.id, "name": row.name, "device_type": row.device_type}
        for row in rows
        if _ssh_profile_problem(new_profile, row.device_type)
    ]
    if blocked:
        supported = sorted(_ssh_profiles.LEGACY_DEVICE_TYPES)
        raise HTTPException(
            status_code=422,
            detail={
                "message": (
                    f"ssh_profile '{new_profile}' is not available for "
                    f"{len(blocked)} of the selected switches. Legacy works with: "
                    f"{', '.join(supported)}. Nothing was changed."
                ),
                "switches": blocked,
            },
        )

    updated: List[int] = []
    unchanged: List[int] = []
    for sid in ids:
        switch = by_id.get(sid)
        if switch is None:
            continue
        old_profile = switch.ssh_profile or _ssh_profiles.DEFAULT_SSH_PROFILE
        if old_profile == new_profile:
            unchanged.append(sid)
            continue
        if (
            old_profile == _ssh_profiles.PROFILE_TELNET
            and switch.port == _ssh_profiles.TELNET_PORT
        ):
            switch.port = _ssh_profiles.SSH_PORT
        switch.ssh_profile = new_profile
        updated.append(sid)
        write_audit(
            db,
            actor=current_user,
            action="switch.ssh_profile_change",
            target_type="switch",
            target_id=switch.id,
            context={
                "name": switch.name,
                "ip_address": switch.ip_address,
                "old_ssh_profile": old_profile,
                "new_ssh_profile": new_profile,
                "bulk": True,
            },
            request_ip=_request_ip(request),
        )
    db.commit()
    if updated:
        _cache_mod.invalidate_all()
    logger.info(
        "ssh profile: user=%r set %s on %d switches (%d unchanged, %d not found)",
        current_user.username,
        new_profile,
        len(updated),
        len(unchanged),
        len(not_found),
    )
    return BulkSshProfileResponse(
        ssh_profile=new_profile,
        updated=updated,
        unchanged=unchanged,
        not_found=not_found,
    )


# ---------------------------------------------------------------------------
# Per-switch port history + port traffic
# ---------------------------------------------------------------------------
#
# Note on port_traffic: NETMapper does not currently have a
# ``port_samples`` table (time-series octet-delta snapshots per port).
# The only per-port data available is the ``switch_ports`` single-snapshot
# cache (SNMP IF-MIB, populated by the last scan).  Implementing a genuine
# delta series would require a separate time-series table and a periodic
# sampler job - those are not in this sprint's scope.
#
# The ``GET /switches/{id}/port-traffic`` endpoint is therefore NOT
# implemented.  A placeholder 501 response is returned with a clear
# explanation so the frontend knows the gap exists and can display a
# "not available" state instead of spinning forever.
# ---------------------------------------------------------------------------


class PortHistoryRow(BaseModel):
    """One row in the port-history response."""

    device_id: Optional[int] = None
    mac_address: str
    port: Optional[str] = None
    occurred_at: datetime
    change_kind: str  # event_type alias for clarity

    model_config = ConfigDict(from_attributes=True)


@app.get(
    "/switches/{switch_id}/port-history",
    response_model=List[PortHistoryRow],
    tags=["switches"],
    summary="Recent device-observation events for a switch",
)
def get_switch_port_history(
    switch_id: int,
    limit: int = Query(default=200, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("switches:read")),
):
    """Return the last N ``device_observation`` rows for devices seen on
    this switch, ordered newest-first.

    ``limit`` (default 200, max 1000) controls how many rows are returned.

    Requires ``switches:read`` (read-only; no CSRF).
    Returns 404 if the switch does not exist.
    """
    switch = db.query(Switch).filter(Switch.id == switch_id).first()
    if switch is None:
        raise HTTPException(status_code=404, detail="Switch not found")

    rows = (
        db.query(DeviceObservation)
        .filter(DeviceObservation.switch_id == switch_id)
        .order_by(DeviceObservation.observed_at.desc())
        .limit(limit)
        .all()
    )

    return [
        PortHistoryRow(
            device_id=row.device_id,
            mac_address=row.mac_address,
            port=row.port,
            occurred_at=row.observed_at,
            change_kind=row.event_type,
        )
        for row in rows
    ]


@app.get(
    "/switches/{switch_id}/port-traffic",
    tags=["switches"],
    summary="Per-port octet-delta traffic for a switch (not implemented)",
)
def get_switch_port_traffic(
    switch_id: int,
    hours: int = Query(default=24, ge=1, le=168),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("switches:read")),
):
    """Per-port in/out octet deltas over the last N hours.

    NOT IMPLEMENTED: NETMapper does not have a ``port_samples`` time-series
    table.  The ``switch_ports`` table holds only the most-recent IF-MIB
    snapshot (no history), so computing deltas is not possible.

    Returns HTTP 501 with a clear explanation.  Future Sprint (post-Z):
    add a ``port_samples`` table + periodic SNMP sampler, then implement
    the delta computation here.
    """
    # Verify the switch exists so a 404 is returned for missing switches
    # even when the feature is not yet implemented.
    switch = db.query(Switch).filter(Switch.id == switch_id).first()
    if switch is None:
        raise HTTPException(status_code=404, detail="Switch not found")

    raise HTTPException(
        status_code=501,
        detail=(
            "port-traffic is not yet implemented: NETMapper has no port_samples "
            "time-series table. The switch_ports table holds only the most-recent "
            "IF-MIB snapshot and cannot provide per-period deltas. "
            "This endpoint will be implemented in a future sprint once a "
            "periodic SNMP sampler + port_samples table are added."
        ),
    )


# ============================================
# Main Entry Point
# ============================================

if __name__ == "__main__":
    import uvicorn

    logger.info("🚀 Starting NETMapper server...")
    # `host="0.0.0.0"` is intentional - containerised app must bind all
    # interfaces so docker can route the host port. B104 is skipped via
    # backend/.bandit (the inline `# nosec` approach was off-by-one on
    # Bandit's multi-line-call line tracking).
    # nosec B104 - 0.0.0.0 is intentional for a containerised app; docker
    # routes the host port to the container's 0.0.0.0 bind. Binding to
    # localhost would make the service unreachable from outside the
    # container.
    uvicorn.run(
        "netmapper.main:app",
        host="0.0.0.0",  # nosec B104
        port=8000,
        reload=True,  # Auto-reload on code changes
        log_level="info",
    )
