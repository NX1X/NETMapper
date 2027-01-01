"""telemetry.py - Anonymous usage statistics.

Architecture
------------
* Anonymous usage statistics are **on by default** for the installation,
  with a clear opt-out.  ``is_enabled`` resolves the switch in this order:
  the ``telemetry_enabled`` row in ``system_settings`` (written by
  ``PUT /admin/telemetry``), then the ``NETMAPPER_TELEMETRY_ENABLED``
  environment variable (the start value), then the default of True.
  With ``NETMAPPER_SETTINGS_ENV_LOCK`` on, the environment variable comes
  first and the switch is read-only, as in releases before 0.3.0.
* The User model additionally carries two per-user booleans:
  ``telemetry_anon_stats_enabled`` and ``telemetry_crash_reporting_enabled``
  (both default False; added by migration 0028).
* ``system_settings`` table holds a persistent ``telemetry_install_id``
  UUID generated once on first call.  This table is also added by 0028.
* ``collect_anonymous_payload`` assembles the payload from environment
  data and DB counts.  No PII; no credentials; no device MACs or IPs.
* ``send_anonymous_stats`` POSTs the payload via ``httpx`` if available,
  falling back to ``urllib.request`` from the stdlib.  Network errors
  are swallowed (best-effort).
* Crash reporting (Sentry) is separate and stays off unless
  ``NETMAPPER_SENTRY_DSN`` is configured.

Transport precedence
--------------------
``send_configured`` (used by the daily ping and by the admin manual
send) picks the transport in this order:

1. ``NETMAPPER_TELEMETRY_URL`` - when set, the raw payload is POSTed
   there unchanged.  This is the escape hatch for operators running
   their own collector; PostHog is then not contacted at all.
2. PostHog.  ``send_posthog_stats`` wraps the same payload in a PostHog
   capture event (``POST <host>/capture/``) using
   ``NETMAPPER_TELEMETRY_POSTHOG_KEY`` as the project write key and
   ``NETMAPPER_TELEMETRY_POSTHOG_HOST`` as the host (for example
   ``https://us.i.posthog.com`` or ``https://eu.i.posthog.com``).
   Neither has a default: the ping goes to PostHog only when the operator
   sets both.  With either one empty the ping is skipped and no request is
   made.

The install id becomes the PostHog ``distinct_id``; every other payload
field is passed through under ``properties`` with its own name, plus
``$lib`` / ``$lib_version`` and ``"$ip": None`` so PostHog does not
derive a location from the sender address.

Sentry SDK integration
----------------------
``sentry-sdk`` is pinned in requirements.in.  ``maybe_init_sentry``
performs a proper, hardened
init when NETMAPPER_SENTRY_DSN is set.  See the function docstring for
the locked constraints (send_default_pii=False etc.).

``maybe_init_sentry_for_user`` is the per-request variant used by the
request path; the session-level ``maybe_init_sentry`` is called once at
startup and is the canonical init path.  The orchestrator will wire the
startup call to ``main.py``; this module only exports the symbol.
"""

from __future__ import annotations

import logging
import os
import platform
import sys
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Literal, Optional, Tuple

from netmapper.__version__ import __version__

logger = logging.getLogger(__name__)

# Sentry: optional import - sentry-sdk==2.59.0 is now in requirements.in
# (approved 2026-05-28). The try/except is kept so that the application
# continues to run correctly if the package is somehow absent (e.g. in a
# stripped production image that omits optional deps).
try:
    import sentry_sdk as _sentry_sdk  # type: ignore
    from sentry_sdk.integrations.logging import LoggingIntegration as _LoggingIntegration  # type: ignore

    _SENTRY_AVAILABLE = True
except ImportError:
    _sentry_sdk = None  # type: ignore
    _LoggingIntegration = None  # type: ignore
    _SENTRY_AVAILABLE = False

# Lazy httpx import (already in our transitive requirements via fastapi).
try:
    import httpx as _httpx  # type: ignore

    _HTTPX_AVAILABLE = True
except ImportError:
    _httpx = None  # type: ignore
    _HTTPX_AVAILABLE = False


# The release version, from netmapper/__version__.py (the single source).
_NETMAPPER_VERSION = __version__

_SYSTEM_SETTINGS_INSTALL_ID_KEY = "telemetry_install_id"
_SYSTEM_SETTINGS_ENABLED_KEY = "telemetry_enabled"
_ENV_ENABLED_KEY = "NETMAPPER_TELEMETRY_ENABLED"

_ENV_URL_KEY = "NETMAPPER_TELEMETRY_URL"
_ENV_POSTHOG_KEY = "NETMAPPER_TELEMETRY_POSTHOG_KEY"
_ENV_POSTHOG_HOST_KEY = "NETMAPPER_TELEMETRY_POSTHOG_HOST"

# No default PostHog key or host ships with NETMapper: the operator sets both
# (NETMAPPER_TELEMETRY_POSTHOG_KEY and NETMAPPER_TELEMETRY_POSTHOG_HOST).
POSTHOG_EVENT_NAME = "netmapper_ping"

_TRUTHY = frozenset({"true", "1", "yes", "on"})
_FALSY = frozenset({"false", "0", "no", "off"})

EnabledSource = Literal["env", "setting", "default"]


def destination_configured() -> bool:
    """True when the daily ping has somewhere to go.

    A destination is a PostHog project (``NETMAPPER_TELEMETRY_POSTHOG_KEY``
    and ``NETMAPPER_TELEMETRY_POSTHOG_HOST``, both set) or a self-hosted
    collector URL (``NETMAPPER_TELEMETRY_URL``). Releases ship with none of
    them, so by default the ping is never sent, even when the switch is on.
    """
    url = os.environ.get(_ENV_URL_KEY, "").strip()
    return bool(url) or posthog_configured()


def posthog_configured() -> bool:
    """True when both the PostHog key and the PostHog host are set."""
    key = os.environ.get(_ENV_POSTHOG_KEY, "").strip()
    host = os.environ.get(_ENV_POSTHOG_HOST_KEY, "").strip()
    return bool(key and host)


def env_override() -> Optional[bool]:
    """Return the ``NETMAPPER_TELEMETRY_ENABLED`` value, or None when unset.

    Empty strings (compose passes ``${VAR:-}``) and unrecognised values
    count as unset; the latter logs a warning so a typo does not silently
    flip the default.
    """
    raw = os.environ.get(_ENV_ENABLED_KEY, "").strip().lower()
    if not raw:
        return None
    if raw in _TRUTHY:
        return True
    if raw in _FALSY:
        return False
    logger.warning(
        "telemetry: ignoring unrecognised %s=%r (expected true/false)",
        _ENV_ENABLED_KEY,
        raw,
    )
    return None


def resolve_enabled(db) -> Tuple[bool, EnabledSource]:
    """Return ``(enabled, source)`` for the installation-wide statistics switch.

    Precedence: the ``telemetry_enabled`` SystemSettings row, then the
    environment variable, then the default (True). With
    ``NETMAPPER_SETTINGS_ENV_LOCK`` on (see :func:`env_locked`), the
    environment variable comes first.
    """
    from netmapper.database import SystemSettings  # noqa: PLC0415

    env_value = env_override()
    if env_value is not None and env_locked():
        return env_value, "env"

    row = (
        db.query(SystemSettings)
        .filter(SystemSettings.key == _SYSTEM_SETTINGS_ENABLED_KEY)
        .first()
    )
    if row is not None and row.value in ("true", "false"):
        return row.value == "true", "setting"

    if env_value is not None:
        return env_value, "env"

    return True, "default"


def env_locked() -> bool:
    """True when ``NETMAPPER_SETTINGS_ENV_LOCK`` makes the environment win."""
    from netmapper import settings_registry  # noqa: PLC0415

    return settings_registry.env_lock_enabled()


def is_enabled(db) -> bool:
    """True when anonymous usage statistics may be sent (see ``resolve_enabled``)."""
    return resolve_enabled(db)[0]


def _get_or_create_install_id(db) -> str:
    """Return the persistent install-id UUID, creating it on first call.

    The id is stored in the ``system_settings`` table under the key
    ``telemetry_install_id``.  The table is created by migration 0028.
    On a fresh SQLite test DB (``create_all_for_sqlite_tests``) the
    table also exists, so this function works in both paths.

    Returns a UUID4 string (36 chars, lowercase).
    """
    from netmapper.database import SystemSettings  # local import

    row = (
        db.query(SystemSettings)
        .filter(SystemSettings.key == _SYSTEM_SETTINGS_INSTALL_ID_KEY)
        .first()
    )
    if row is not None:
        return row.value

    new_id = str(uuid.uuid4())
    row = SystemSettings(
        key=_SYSTEM_SETTINGS_INSTALL_ID_KEY,
        value=new_id,
    )
    db.add(row)
    db.flush()
    logger.info("telemetry: generated new install_id=%s", new_id)
    return new_id


def _bucket_count(n: int) -> str:
    """Return a privacy-preserving bucket string for an integer count.

    Prevents inferring exact topology from the payload.

    Examples: 0->``"0"``, 1-4->``"1-4"``, 5-9->``"5-9"``,
    10-19->``"10-19"``, 20-49->``"20-49"``, 50-99->``"50-99"``,
    100-199->``"100-199"``, 200+->``"200+"``.
    """
    if n == 0:
        return "0"
    if n < 5:
        return "1-4"
    if n < 10:
        return "5-9"
    if n < 20:
        return "10-19"
    if n < 50:
        return "20-49"
    if n < 100:
        return "50-99"
    if n < 200:
        return "100-199"
    return "200+"


# Locked field allow-list for the telemetry payload.
# Tests enforce that no key outside this set is present.
PAYLOAD_ALLOWED_FIELDS = frozenset(
    {
        "install_id",
        "version",
        "python_version",
        "os",
        "switch_count_bucket",
        "device_count_bucket",
        "scans_per_day_bucket",
        "alerts_per_day_bucket",
        "scanner_kinds",
        "ai_provider_kinds",
    }
)


def collect_anonymous_payload(db) -> Dict[str, Any]:
    """Assemble the anonymous telemetry payload.

    Locked field allow-list (PAYLOAD_ALLOWED_FIELDS):

    * ``install_id``           - persistent UUID (no MAC / IP / hostname)
    * ``version``              - NETMapper version string
    * ``python_version``       - Python version string
    * ``os``                   - OS family from platform.system()
    * ``switch_count_bucket``  - Privacy-bucketed active switch count
    * ``device_count_bucket``  - Privacy-bucketed active device count
    * ``scans_per_day_bucket`` - Privacy-bucketed scan count in last 24 h
    * ``alerts_per_day_bucket``- Privacy-bucketed alert count in last 24 h
    * ``scanner_kinds``        - Set of device_type strings in use
    * ``ai_provider_kinds``    - Set of AI provider kinds configured

    NEVER included: device MACs, IPs, hostnames, switch IPs/names, credentials,
    scan output, customer name, user data, ARP tables, MAC tables.

    Args:
        db: SQLAlchemy session (used to read counts + install_id).

    Returns:
        Dict suitable for JSON serialisation.  No PII.
        Keys are exactly the members of PAYLOAD_ALLOWED_FIELDS.
    """
    from datetime import timedelta  # noqa: PLC0415

    from netmapper.database import (
        Alert,
        Device,
        ScanHistory,
        Switch,
        UserAIConfig,
    )  # local import

    install_id = _get_or_create_install_id(db)

    # Active switch count - bucketed.
    switch_count = (
        db.query(Switch)
        .filter(Switch.is_active.is_(True))
        .filter(Switch.retired_at.is_(None))
        .count()
    )

    # Active (non-retired) device count - bucketed.
    device_count = db.query(Device).filter(Device.retired_at.is_(None)).count()

    # Scans in the last 24 hours - bucketed.
    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    scans_per_day = (
        db.query(ScanHistory).filter(ScanHistory.started_at >= cutoff).count()
    )

    # Alerts in the last 24 hours - bucketed.
    alerts_per_day = db.query(Alert).filter(Alert.created_at >= cutoff).count()

    # Distinct device_types (scanner kinds) in use.
    scanner_rows = (
        db.query(Switch.device_type).filter(Switch.is_active.is_(True)).distinct().all()
    )
    scanner_kinds = sorted({r.device_type for r in scanner_rows if r.device_type})

    # Distinct AI provider kinds configured.
    ai_rows = (
        db.query(UserAIConfig.provider)
        .filter(UserAIConfig.is_active.is_(True))
        .distinct()
        .all()
    )
    ai_provider_kinds = sorted({r.provider for r in ai_rows if r.provider})

    return {
        "install_id": install_id,
        "version": _NETMAPPER_VERSION,
        "python_version": sys.version.split()[0],
        "os": platform.system(),
        "switch_count_bucket": _bucket_count(switch_count),
        "device_count_bucket": _bucket_count(device_count),
        "scans_per_day_bucket": _bucket_count(scans_per_day),
        "alerts_per_day_bucket": _bucket_count(alerts_per_day),
        "scanner_kinds": scanner_kinds,
        "ai_provider_kinds": ai_provider_kinds,
    }


def send_telemetry_ping(db) -> bool:
    """Send the anonymous telemetry ping unless the operator turned it off.

    Uses ``is_enabled`` (env var, then SystemSettings row, then default
    True).  When disabled this is a no-op and returns False.

    The transport follows ``send_configured``: ``NETMAPPER_TELEMETRY_URL``
    when set, otherwise PostHog when its key and host are set.  With no
    destination nothing is sent.  Network errors are swallowed
    (best-effort).

    Args:
        db: SQLAlchemy session.  Used to read the toggle + collect payload.
            The caller must commit after this call (to persist a newly
            generated install_id, if any).

    Returns:
        True when the ping was sent successfully; False otherwise.
    """
    try:
        enabled, source = resolve_enabled(db)
    except Exception:  # noqa: BLE001
        logger.warning("telemetry.ping: failed to read toggle from DB", exc_info=True)
        return False

    if not enabled:
        logger.debug("telemetry.ping: disabled via %s; skipping", source)
        return False

    return send_configured(db)


def send_configured(db) -> bool:
    """Send the payload over the configured transport, ignoring the toggle.

    ``NETMAPPER_TELEMETRY_URL`` wins when set (raw POST to a self-hosted
    collector); otherwise the payload goes to PostHog, and only when the
    PostHog key and host are both set.  Callers that must honour the
    opt-out use ``send_telemetry_ping`` instead.
    """
    url = os.environ.get(_ENV_URL_KEY, "").strip()
    if url:
        return send_anonymous_stats(url, db)
    return send_posthog_stats(db)


def posthog_capture_url(host: Optional[str] = None) -> Optional[str]:
    """Return the PostHog capture endpoint, or None when no host is set.

    ``host`` wins; when it is None the ``NETMAPPER_TELEMETRY_POSTHOG_HOST``
    environment variable is used.  There is no default host.
    """
    raw = host if host is not None else os.environ.get(_ENV_POSTHOG_HOST_KEY, "")
    resolved = (raw or "").strip()
    if not resolved:
        return None
    return resolved.rstrip("/") + "/capture/"


def build_posthog_event(payload: Dict[str, Any], api_key: str) -> Dict[str, Any]:
    """Wrap an anonymous payload in a PostHog capture event.

    ``install_id`` becomes ``distinct_id``; every other payload field keeps
    its name under ``properties``.  ``"$ip": None`` tells PostHog not to
    record or geolocate the sender address.
    """
    properties: Dict[str, Any] = {
        key: value for key, value in payload.items() if key != "install_id"
    }
    properties["$lib"] = "netmapper"
    properties["$lib_version"] = _NETMAPPER_VERSION
    properties["$ip"] = None

    return {
        "api_key": api_key,
        "event": POSTHOG_EVENT_NAME,
        "distinct_id": payload.get("install_id"),
        "properties": properties,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def send_posthog_stats(
    db, api_key: Optional[str] = None, host: Optional[str] = None
) -> bool:
    """POST the anonymous payload to PostHog as a capture event.

    Nothing is sent unless both a key and a host are configured; neither
    has a default.

    Args:
        db: SQLAlchemy session for ``collect_anonymous_payload``.
        api_key: Project write key; read from
            ``NETMAPPER_TELEMETRY_POSTHOG_KEY`` when None.
        host: PostHog host; read from ``NETMAPPER_TELEMETRY_POSTHOG_HOST``
            when None.

    Returns:
        True on HTTP 2xx, False on any failure or skip.
    """
    raw_key = api_key if api_key is not None else os.environ.get(_ENV_POSTHOG_KEY, "")
    key = (raw_key or "").strip()
    if not key:
        logger.info(
            "telemetry.send: enabled but no PostHog key configured "
            "(%s is empty); skipping ping",
            _ENV_POSTHOG_KEY,
        )
        return False

    capture_url = posthog_capture_url(host)
    if capture_url is None:
        logger.warning(
            "telemetry.send: %s is set but no PostHog host configured "
            "(%s is empty); skipping ping",
            _ENV_POSTHOG_KEY,
            _ENV_POSTHOG_HOST_KEY,
        )
        return False

    try:
        payload = collect_anonymous_payload(db)
    except Exception:  # noqa: BLE001
        logger.warning("telemetry.send: payload collection failed", exc_info=True)
        return False

    return _post_json(capture_url, build_posthog_event(payload, key))


def send_anonymous_stats(url: str, db) -> bool:
    """POST the anonymous payload to ``url`` (self-hosted collector).

    Swallows all network errors (best-effort; must not break the
    calling endpoint on failure).

    Args:
        url: The telemetry collection endpoint URL.
        db: SQLAlchemy session for ``collect_anonymous_payload``.

    Returns:
        True on HTTP 2xx, False on any failure or skip.
    """
    if not url:
        logger.debug("telemetry.send: url is empty, skipping")
        return False

    try:
        payload = collect_anonymous_payload(db)
    except Exception:  # noqa: BLE001
        logger.warning("telemetry.send: payload collection failed", exc_info=True)
        return False

    return _post_json(url, payload)


def _post_json(url: str, document: Dict[str, Any]) -> bool:
    """POST ``document`` as JSON to ``url``; True on 2xx, False on any failure."""
    import json as _json

    body = _json.dumps(document).encode()
    headers = {
        "Content-Type": "application/json",
        "User-Agent": f"netmapper/{_NETMAPPER_VERSION}",
    }

    if _HTTPX_AVAILABLE:
        try:
            resp = _httpx.post(url, content=body, headers=headers, timeout=10)
            if resp.is_success:
                logger.info("telemetry.send: OK status=%d", resp.status_code)
                return True
            logger.warning("telemetry.send: non-2xx status=%d", resp.status_code)
            return False
        except Exception:  # noqa: BLE001
            logger.warning("telemetry.send: httpx request failed", exc_info=True)
            return False

    # Fallback: stdlib urllib.
    try:
        import urllib.request as _urllib_req

        # nosec B310 - URL is the operator-configured telemetry endpoint
        # (loaded from settings, not user input). httpx is the preferred
        # client; this stdlib fallback is reached only when httpx is not
        # installed and the operator has not turned telemetry off.
        req = _urllib_req.Request(
            url, data=body, headers=headers, method="POST"
        )  # nosec B310
        with _urllib_req.urlopen(req, timeout=10) as resp:  # nosec B310
            return 200 <= resp.status < 300
    except Exception:  # noqa: BLE001
        logger.warning("telemetry.send: urllib fallback failed", exc_info=True)
        return False


def init_sentry() -> bool:
    """Initialise Sentry SDK at application startup if NETMAPPER_SENTRY_DSN is set.

    Returns True if active, False otherwise.

    Fixed constraints:

    * ``send_default_pii`` MUST stay False so stack-frame locals never leave
      the host.  This is the SDK default but we set it explicitly so a future
      SDK version that changes the default is immediately obvious in diff.
    * ``traces_sample_rate`` and ``profiles_sample_rate`` both default 0.0
      (no performance tracing unless the operator opts in via
      ``NETMAPPER_SENTRY_TRACES`` - not yet wired).
    * DSN comes from ``NETMAPPER_SENTRY_DSN`` env only; never hardcoded.
    * Returns False when the SDK is missing or DSN is unset.

    NOTE: This is the **session-level** init, meant to run once at
    application startup.  It is not yet called from the ``main.py``
    lifespan.  See ``maybe_init_sentry(user)`` for the per-request per-user consent check.

    IMPORTANT: Do NOT call ``_sentry_sdk.init()`` more than once per process.
    Subsequent calls are no-ops in the SDK but are wasteful.
    """
    dsn = os.environ.get("NETMAPPER_SENTRY_DSN", "").strip()
    if not dsn:
        return False
    if not _SENTRY_AVAILABLE:
        logger.warning(
            "telemetry: NETMAPPER_SENTRY_DSN is set but sentry-sdk is not "
            "installed - crash reporting is disabled."
        )
        return False
    try:
        _sentry_sdk.init(
            dsn=dsn,
            send_default_pii=False,  # locked: never override - see docstring
            traces_sample_rate=0.0,  # opt-in only via NETMAPPER_SENTRY_TRACES
            profiles_sample_rate=0.0,
            integrations=[
                _LoggingIntegration(
                    level=logging.INFO,
                    event_level=logging.ERROR,
                ),
            ],
            release=_NETMAPPER_VERSION,
        )
        logger.info("telemetry: Sentry initialised (release=%s)", _NETMAPPER_VERSION)
        return True
    except Exception:  # noqa: BLE001
        logger.warning("telemetry: Sentry init failed", exc_info=True)
        return False


def maybe_init_sentry(user) -> None:
    """Initialise Sentry for the current request if all conditions are met.

    Conditions:
      1. ``sentry-sdk`` is installed (pinned in requirements.in).
      2. ``NETMAPPER_SENTRY_DSN`` env var is set.
      3. ``user.telemetry_crash_reporting_enabled`` is True.

    This is intentionally a no-op when any condition is not met.

    NOTE: For the session-level startup init (once per process, before any
    request), use ``init_sentry()`` instead.  ``init_sentry()`` is not yet
    called from the ``main.py`` lifespan.
    ``maybe_init_sentry(user)`` is the per-request consent-check variant.
    """
    if not _SENTRY_AVAILABLE:
        return
    dsn = os.getenv("NETMAPPER_SENTRY_DSN", "")
    if not dsn:
        return
    if not getattr(user, "telemetry_crash_reporting_enabled", False):
        return
    try:
        _sentry_sdk.init(
            dsn=dsn,
            send_default_pii=False,  # locked: never override
            traces_sample_rate=0.0,
            profiles_sample_rate=0.0,
            integrations=[
                _LoggingIntegration(
                    level=logging.INFO,
                    event_level=logging.ERROR,
                ),
            ],
            release=_NETMAPPER_VERSION,
        )
        logger.debug(
            "telemetry: Sentry initialised for user %r", getattr(user, "username", "?")
        )
    except Exception:  # noqa: BLE001
        logger.warning("telemetry: Sentry init failed", exc_info=True)
