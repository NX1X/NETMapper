"""settings_registry.py - one place for every operator-tunable setting.

NETMapper's operational knobs used to live only in environment variables, so
changing one meant editing ``.env`` and restarting the container. This module
makes the same knobs editable in Settings > Advanced while keeping ``.env``
working as the start value.

**Precedence, highest first (the default):**

1. The ``SystemSettings`` row, saved in the UI or through the API. A value
   saved there wins.
2. The environment variable. It is the start value: it applies until an
   admin saves a different value, and again after the stored row is cleared.
3. The default in this file.

**The lock.** ``NETMAPPER_SETTINGS_ENV_LOCK`` (1, true, yes or on, any case)
restores the old order: the environment variable wins, the API reports the
setting as ``pinned_by_env`` and refuses a write, and the UI shows it
read-only. The lock is a bootstrap value read straight from ``os.environ``,
not a registry setting, so it cannot be turned off from the UI it protects.
See :func:`env_lock_enabled`.

``telemetry.resolve_enabled``, ``audit_retention`` and
``ssh_host_keys.current_policy`` follow the same order and the same lock.

**Out-of-range values are clamped, not rejected, when they come from the
environment or the database.** Every reader this module replaced ended in
``max(floor, n)``, so an existing deployment that set a value outside the
range keeps the behaviour it had. A value typed into the UI is rejected
instead, because telling the operator beats silently storing something else.

**Reads do not need a database session.** Call sites are spread through the
request path, the scheduler and module-level helpers, and threading a session
into all of them would be invasive. Instead the database layer is cached in
process, loaded on first use and re-read when it is older than
``CACHE_TTL_SECONDS``. A write through the API invalidates the cache
immediately for the worker that served it.

The consequence, stated plainly: with more than one worker process, a change
made in the UI reaches the other workers within ``CACHE_TTL_SECONDS``, not
instantly. Values that only matter at startup are flagged
``restart_required`` so the UI can say so.

**Adding a setting.** Append a ``Setting`` to ``SETTINGS``, then read it with
``get_int`` / ``get_bool`` / ``get_float`` / ``get_str`` instead of
``os.environ``. The API and the UI pick it up with no further changes. Keep
the env var name and the default identical to what the old reader used, or you
have changed behaviour rather than moved a knob.

Bootstrap values deliberately do NOT belong here. The encryption key, the JWT
secret, the database URL, the cookie flags and the edition plugins stay
environment-only: some of them are needed before a database session exists,
and the encryption key cannot live in the database it encrypts.

**Secret settings** (``secret=True``, today only the metrics token) are the
one exception, and they follow stricter rules:

* the stored row holds a Fernet token from ``crypto.encrypt``, never the
  plain value;
* the API is write-only: :func:`describe_all` reports ``is_set`` and never
  the value, and :func:`audit_value` reports "set" or "not set";
* an empty value in a write clears the stored row;
* readers that gate access use :func:`resolve_secret`, which skips the cache
  and fails closed: a stored value that cannot be read reports
  "unreadable" so the caller can refuse rather than open up. This holds even
  when the environment also sets the secret, because a stored value may
  exist to replace a leaked environment value.

**Clearing a stored value.** A write of ``None`` (JSON ``null``) deletes the
stored row, so the setting goes back to the environment value or the
default. A write equal to that base value also deletes the row, so "never
changed" and "set back" are one state rather than two.
"""

from __future__ import annotations

import logging
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from netmapper.redaction import log_safe

logger = logging.getLogger(__name__)

# How long a cached database value is trusted before it is re-read. Short
# enough that a UI change converges across workers quickly, long enough that
# hot paths do not hit the database on every call.
CACHE_TTL_SECONDS = 30.0

_TRUTHY = frozenset({"true", "1", "yes", "on", "enabled"})
# "disabled" and "enabled" are here because the auto-scan kill switch used
# to accept them: `raw not in ("false", "0", "no", "off", "disabled")`.
# Dropping "disabled" would have silently turned that switch into a no-op.
_FALSY = frozenset({"false", "0", "no", "off", "disabled"})

# slowapi limit strings, e.g. "5/minute", "120/minute", "10/second".
_RATE_LIMIT_RE = re.compile(r"^\d+\s*/\s*(second|minute|hour|day)$", re.I)

# The bootstrap switch that makes the environment win again. See the module
# docstring and env_lock_enabled().
SETTINGS_ENV_LOCK_VAR = "NETMAPPER_SETTINGS_ENV_LOCK"
_LOCK_TRUTHY = frozenset({"1", "true", "yes", "on"})

# Marks "no value" where None is a real value (a secret's default).
_MISSING: Any = object()


class SettingError(ValueError):
    """A value was rejected: unknown key, wrong type, or out of range."""


@dataclass(frozen=True)
class Setting:
    """One operator-tunable setting."""

    key: str  # API field name and SystemSettings key
    env: str  # environment variable that gives its start value
    type: str  # "int" | "float" | "bool" | "str"
    default: Any
    group: str  # UI grouping
    label: str  # UI label
    help: str  # one or two sentences for the UI
    minimum: Optional[float] = None
    maximum: Optional[float] = None
    choices: Optional[Tuple[str, ...]] = None
    restart_required: bool = False
    validator: Optional[Callable[[Any], bool]] = field(default=None, compare=False)
    # Write-only, encrypted at rest. See the module docstring.
    secret: bool = False


def _is_rate_limit(value: Any) -> bool:
    return bool(_RATE_LIMIT_RE.match(str(value)))


# A secret typed into the UI: 16 to 256 printable ASCII characters, no spaces.
# It travels in an HTTP header, so whitespace and control characters are out.
# 256 characters encrypt to well under the 1024-character SystemSettings.value.
_SECRET_RE = re.compile(r"^[\x21-\x7e]{16,256}$")


# ---------------------------------------------------------------------------
# The registry
#
# Every default here must match what the reader it replaced used, so that
# moving a knob into this table changes nothing for an existing install.
# ---------------------------------------------------------------------------

SETTINGS: Tuple[Setting, ...] = (
    # --- Scanning ---------------------------------------------------------
    Setting(
        key="scan_cooldown_seconds",
        env="NETMAPPER_SCAN_COOLDOWN_SECONDS",
        type="int",
        default=30,
        minimum=0,
        maximum=86400,
        group="Scanning",
        label="Manual scan cooldown",
        help=(
            "Seconds a user must wait between two manual scans. 0 disables the "
            "cooldown. Protects switches from a refresh-button storm."
        ),
    ),
    Setting(
        key="scan_user_hourly_limit",
        env="NETMAPPER_SCAN_USER_HOURLY_LIMIT",
        type="int",
        default=30,
        minimum=1,
        maximum=1000000,
        group="Scanning",
        label="Manual scans per user per hour",
        help="Upper bound on manual scans one user can trigger in an hour.",
    ),
    Setting(
        key="auto_scan_enabled",
        env="NETMAPPER_AUTO_SCAN_ENABLED",
        type="bool",
        default=True,
        group="Scanning",
        label="Scheduled scans may run",
        help=(
            "Kill switch for scans started by a schedule. Turn it off to stop "
            "automatic scanning without deleting your schedules. Manual scans "
            "are unaffected."
        ),
    ),
    Setting(
        key="scheduler_enabled",
        env="NETMAPPER_SCHEDULER_ENABLED",
        type="bool",
        default=True,
        group="Scanning",
        label="Register scan schedules at startup",
        help=(
            "Whether persisted scan schedules are registered when NETMapper "
            "starts. On by default. Maintenance jobs such as pruning and the "
            "vendor database refresh run either way."
        ),
        restart_required=True,
    ),
    # --- Inventory --------------------------------------------------------
    Setting(
        key="device_stale_hours",
        env="NETMAPPER_DEVICE_STALE_HOURS",
        type="int",
        default=24,
        minimum=1,
        maximum=876000,
        group="Inventory",
        label="Device considered stale after",
        help=(
            "Hours without being seen before a device is shown as stale. It is "
            "not deleted, only marked."
        ),
    ),
    Setting(
        key="switch_stale_hours",
        env="NETMAPPER_SWITCH_STALE_HOURS",
        type="int",
        default=24,
        minimum=1,
        maximum=876000,
        group="Inventory",
        label="Switch considered stale after",
        help="Hours without a successful scan before a switch is shown as stale.",
    ),
    # --- Security ---------------------------------------------------------
    Setting(
        key="password_min_length",
        env="NETMAPPER_PASSWORD_MIN_LENGTH",
        type="int",
        default=12,
        # 12 is a floor, not a default to tune downward. security.py has always
        # refused to go below it even when the environment said so, so the
        # registry refuses too: this setting can only make the policy stronger.
        minimum=12,
        maximum=128,
        group="Security",
        label="Minimum password length",
        help=(
            "Floor for new and changed passwords. It can be raised but not "
            "lowered below 12. bcrypt only reads the first 72 bytes of a "
            "password, so a value above that adds no strength."
        ),
    ),
    Setting(
        key="login_rate_limit",
        env="NETMAPPER_LOGIN_RATELIMIT",
        type="str",
        default="5/minute",
        group="Security",
        label="Login rate limit",
        help=(
            "Per client IP, as count/period, for example 5/minute. Applies to "
            "the login endpoints. Takes effect on restart."
        ),
        validator=_is_rate_limit,
        restart_required=True,
    ),
    Setting(
        key="api_rate_limit",
        env="NETMAPPER_API_RATELIMIT",
        type="str",
        default="120/minute",
        group="Security",
        label="API rate limit",
        help=(
            "Limit for requests made with an API token, as count/period: per "
            "token once the token is verified, per client IP before that. "
            "Web sessions are not limited by it. Takes effect on restart."
        ),
        validator=_is_rate_limit,
        restart_required=True,
    ),
    Setting(
        key="mutation_rate_limit",
        env="NETMAPPER_MUTATION_RATE_LIMIT",
        type="str",
        default="60/minute",
        group="Security",
        label="Write request rate limit",
        help=(
            "Limit for requests that change data, per client IP, as "
            "count/period. Takes effect on restart."
        ),
        validator=_is_rate_limit,
        restart_required=True,
    ),
    Setting(
        # Read by ssh_host_keys.current_policy(), which also maps the removed
        # value "auto-add" in the environment to accept-new.
        key="ssh_host_key_policy",
        env="NETMAPPER_SSH_HOST_KEY_POLICY",
        type="str",
        default="accept-new",
        choices=("accept-new", "strict"),
        group="Security",
        label="SSH host key policy",
        help=(
            "How switch scans and SSH DHCP sources check the device's SSH host "
            "key. accept-new trusts the first key of a device and refuses a "
            "changed key. strict connects only to devices whose key an admin "
            "has trusted. A refused device gets no credentials."
        ),
    ),
    Setting(
        # Read by ssh_profiles.effective_profile() at connect time, for every
        # switch whose own SSH profile is "default". Telnet is per switch
        # only, so it is not a choice here.
        key="ssh_profile_default",
        env="NETMAPPER_SSH_PROFILE_DEFAULT",
        type="str",
        default="strict",
        choices=("strict", "compat", "legacy"),
        group="Security",
        label="Default SSH profile for switches",
        help=(
            "SSH profile of every switch whose own profile is Default. strict "
            "allows modern algorithms only. compat also allows CBC ciphers and "
            "SHA-1 MACs. legacy also allows SHA-1 key exchange, ssh-rsa (SHA-1) "
            "and DSA host keys, which weakens the protection of the switch "
            "password against a network attacker. With legacy, a switch whose "
            "vendor has no legacy support uses compat."
        ),
    ),
    Setting(
        key="jwt_expire_minutes",
        env="NETMAPPER_JWT_EXPIRE_MINUTES",
        type="int",
        default=60,
        minimum=5,
        maximum=1440,
        group="Security",
        label="Session lifetime",
        help=(
            "Minutes a sign-in stays valid, from 5 to 1440 (24 hours). A change "
            "applies to sessions started after it; existing sessions keep the "
            "lifetime they were issued with."
        ),
    ),
    # --- Monitoring -------------------------------------------------------
    Setting(
        key="metrics_token",
        env="NETMAPPER_METRICS_TOKEN",
        type="str",
        default=None,
        group="Monitoring",
        label="Metrics bearer token",
        help=(
            "When set, GET /metrics requires 'Authorization: Bearer <token>'. "
            "When not set, /metrics is open on the internal network. 16 to 256 "
            "characters, no spaces. Stored encrypted and never shown again; "
            "leave it empty and save to remove it."
        ),
        secret=True,
    ),
    # --- Reachability probe ----------------------------------------------
    Setting(
        key="reachability_enabled",
        env="NETMAPPER_REACHABILITY_ENABLED",
        type="bool",
        default=False,
        group="Reachability probe",
        label="Probe devices for reachability",
        help=(
            "Periodically check whether known devices answer. Off by default "
            "because it generates traffic on your network."
        ),
        restart_required=True,
    ),
    Setting(
        key="reachability_interval_seconds",
        env="NETMAPPER_REACHABILITY_INTERVAL_SECONDS",
        type="int",
        default=60,
        minimum=10,
        maximum=2592000,
        group="Reachability probe",
        label="Probe interval",
        help="Seconds between probe cycles. Takes effect on restart.",
        restart_required=True,
    ),
    Setting(
        key="reachability_timeout_ms",
        env="NETMAPPER_REACHABILITY_TIMEOUT_MS",
        type="int",
        default=2000,
        minimum=100,
        maximum=600000,
        group="Reachability probe",
        label="Probe timeout",
        help="Milliseconds to wait for one device to answer.",
    ),
    Setting(
        key="reachability_icmp",
        env="NETMAPPER_REACHABILITY_ICMP",
        type="bool",
        default=False,
        group="Reachability probe",
        label="Use ICMP ping",
        help=(
            "Probe with ICMP instead of a TCP connect. Needs the container to "
            "be allowed to send ICMP."
        ),
    ),
    Setting(
        key="probe_retention_hours",
        env="NETMAPPER_PROBE_RETENTION_HOURS",
        type="int",
        default=24,
        minimum=1,
        maximum=876000,
        group="Reachability probe",
        label="Keep probe history for",
        help="Hours of probe results to keep. Older rows are pruned daily.",
    ),
    # --- Anomaly scoring --------------------------------------------------
    Setting(
        key="anomaly_scoring_enabled",
        env="NETMAPPER_ANOMALY_SCORING_ENABLED",
        type="bool",
        default=True,
        group="Anomaly scoring",
        label="Score anomalies daily",
        help="Run the nightly anomaly scoring pass over inventory history.",
        restart_required=True,
    ),
    Setting(
        key="anomaly_dispatch_alerts",
        env="NETMAPPER_ANOMALY_DISPATCH_ALERTS",
        type="bool",
        default=True,
        group="Anomaly scoring",
        label="Send alerts for anomalies",
        help=(
            "Whether a scored anomaly fires your notification channels. Turn "
            "off to score quietly while you tune the thresholds below."
        ),
    ),
    # No maximum on the four sensitivity knobs below. The readers they replaced
    # had none, and setting one very high is a legitimate way to switch a
    # detector off without a separate flag.
    Setting(
        key="anomaly_threshold",
        env="NETMAPPER_ANOMALY_THRESHOLD",
        type="float",
        default=2.0,
        minimum=0.1,
        group="Anomaly scoring",
        label="Z-score threshold",
        help="Standard deviations from normal before a count counts as anomalous.",
    ),
    Setting(
        key="anomaly_ewma_k_sigmas",
        env="NETMAPPER_ANOMALY_EWMA_K_SIGMAS",
        type="float",
        default=3.0,
        minimum=0.1,
        group="Anomaly scoring",
        label="EWMA drift sensitivity",
        help="Sigmas of deviation from the weighted moving average. Higher is quieter.",
    ),
    Setting(
        key="anomaly_stl_k_sigmas",
        env="NETMAPPER_ANOMALY_STL_K_SIGMAS",
        type="float",
        default=3.0,
        minimum=0.1,
        group="Anomaly scoring",
        label="Seasonality break sensitivity",
        help="Sigmas of deviation from the weekly pattern. Higher is quieter.",
    ),
    Setting(
        key="anomaly_changepoint_pen",
        env="NETMAPPER_ANOMALY_CHANGEPOINT_PEN",
        type="float",
        default=10.0,
        minimum=0.1,
        group="Anomaly scoring",
        label="Change-point penalty",
        help=(
            "Cost of declaring a change in level. Higher finds fewer, larger "
            "changes."
        ),
    ),
    Setting(
        key="anomaly_changepoint_recent_days",
        env="NETMAPPER_ANOMALY_CHANGEPOINT_RECENT_DAYS",
        type="int",
        default=7,
        minimum=1,
        maximum=365,
        group="Anomaly scoring",
        label="Change-point recency window",
        help="Only report a change point that falls within this many days.",
    ),
    # --- Other ------------------------------------------------------------
    Setting(
        key="ai_cache_disabled",
        env="NETMAPPER_AI_CACHE_DISABLED",
        type="bool",
        default=False,
        group="Other",
        label="Disable the AI response cache",
        help=(
            "The assistant caches identical questions to save provider cost. "
            "Turn the cache off to always ask the provider."
        ),
    ),
    Setting(
        key="update_dockerhub_repo",
        env="NETMAPPER_UPDATE_DOCKERHUB_REPO",
        type="str",
        default="nx1x/netmapper-backend",
        group="Other",
        label="Image repository for update checks",
        help=(
            "Docker Hub repository polled for newer release tags. Point it at "
            "your own mirror if you do not reach Docker Hub."
        ),
    ),
)

BY_KEY: Dict[str, Setting] = {s.key: s for s in SETTINGS}

# A reader whose env var is a truthy/falsy flag that used to be "set = on"
# rather than parsed. Kept explicit so nothing is silently reinterpreted.
assert len(BY_KEY) == len(SETTINGS), "duplicate setting key"


# ---------------------------------------------------------------------------
# Value coercion
# ---------------------------------------------------------------------------


def _coerce(setting: Setting, raw: Any, *, source: str) -> Any:
    """Convert ``raw`` to the setting's type, or raise SettingError.

    ``source`` only shapes the log line: a bad environment variable is an
    operator mistake we warn about and fall back from, while a bad API value
    is rejected outright by :func:`set_values`.
    """
    if setting.secret:
        # Never put the value in an error message or a log line. Only a value
        # typed into the UI is checked for shape: an env value that worked
        # before must keep working, and dropping it would open the endpoint.
        if raw is None:
            return None
        text = str(raw).strip()
        if source == "api" and not _SECRET_RE.match(text):
            raise SettingError(
                f"{setting.key}: must be 16 to 256 printable characters with no spaces"
            )
        return text or None

    if setting.type == "bool":
        if isinstance(raw, bool):
            return raw
        text = str(raw).strip().lower()
        if text in _TRUTHY:
            return True
        if text in _FALSY:
            return False
        raise SettingError(f"{setting.key}: expected a true/false value, got {raw!r}")

    if setting.type == "int":
        try:
            value: Any = int(str(raw).strip())
        except (TypeError, ValueError):
            raise SettingError(f"{setting.key}: expected a whole number, got {raw!r}")
    elif setting.type == "float":
        try:
            value = float(str(raw).strip())
        except (TypeError, ValueError):
            raise SettingError(f"{setting.key}: expected a number, got {raw!r}")
    else:
        value = str(raw).strip()
        if not value:
            raise SettingError(f"{setting.key}: must not be empty")
        # Choices are lower-case words; "STRICT" in .env means strict.
        if setting.choices is not None and value.lower() in setting.choices:
            value = value.lower()

    # Out of range: an operator typing into the UI gets told, while a value
    # that is already in the environment or the database gets clamped. The
    # readers this registry replaced all did `max(floor, n)` rather than
    # refusing, and silently changing a running deployment's effective
    # configuration would be worse than clamping it as before.
    if setting.minimum is not None and value < setting.minimum:
        if source == "api":
            raise SettingError(f"{setting.key}: must be at least {setting.minimum}")
        logger.warning(
            "settings: %s=%s is below the minimum %s; using %s",
            setting.key,
            log_safe(repr(value)),
            setting.minimum,
            setting.minimum,
        )
        value = type(value)(setting.minimum)
    if setting.maximum is not None and value > setting.maximum:
        if source == "api":
            raise SettingError(f"{setting.key}: must be at most {setting.maximum}")
        logger.warning(
            "settings: %s=%s is above the maximum %s; using %s",
            setting.key,
            log_safe(repr(value)),
            setting.maximum,
            setting.maximum,
        )
        value = type(value)(setting.maximum)
    # A value that is not merely out of range but nonsense (a rate limit that
    # is not count/period, a choice that does not exist) cannot be clamped, so
    # it is rejected whatever its source. resolve() catches that and falls
    # through to the next source, which is the old behaviour too.
    if setting.choices is not None and value not in setting.choices:
        raise SettingError(
            f"{setting.key}: must be one of {', '.join(setting.choices)}"
        )
    if setting.validator is not None and not setting.validator(value):
        raise SettingError(f"{setting.key}: {value!r} is not a valid value")
    return value


# ---------------------------------------------------------------------------
# The database layer, cached in process
# ---------------------------------------------------------------------------

_db_cache: Dict[str, str] = {}
_db_cache_loaded_at: float = 0.0


def invalidate_cache() -> None:
    """Force the next read to go back to the database."""
    global _db_cache_loaded_at
    _db_cache_loaded_at = 0.0


def _query_rows(db) -> Dict[str, str]:
    """Read every stored setting row through ``db``."""
    from netmapper.database import SystemSettings  # noqa: PLC0415

    rows = db.query(SystemSettings).filter(SystemSettings.key.in_(tuple(BY_KEY))).all()
    return {row.key: row.value for row in rows if row.value is not None}


def _load_db_values(db=None) -> Dict[str, str]:
    """Return the stored setting rows.

    With ``db``, read through that session and do not cache: the admin API
    passes the request session so what it shows is exactly what is committed.

    Without ``db``, open a short-lived session and cache the result for
    ``CACHE_TTL_SECONDS``. That is the path the hot readers take, none of
    which has a session to hand.
    """
    global _db_cache, _db_cache_loaded_at

    if db is not None:
        try:
            return _query_rows(db)
        except Exception:  # noqa: BLE001
            logger.debug("settings: could not read stored values", exc_info=True)
            return {}

    now = time.monotonic()
    if _db_cache_loaded_at and (now - _db_cache_loaded_at) < CACHE_TTL_SECONDS:
        return _db_cache

    try:
        from netmapper.database import SessionLocal  # noqa: PLC0415

        with SessionLocal() as session:
            _db_cache = _query_rows(session)
    except Exception:  # noqa: BLE001
        # No database yet (early startup, a migration in flight, a dropped
        # connection). Env and defaults still answer every read, so the app
        # keeps working on the values it can see.
        logger.debug("settings: could not read stored values", exc_info=True)
        _db_cache = {}

    _db_cache_loaded_at = now
    return _db_cache


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------


def env_value(setting: Setting) -> Optional[str]:
    """Return the raw environment value for ``setting``, or None if unset.

    An empty string counts as unset, so ``FOO=`` in a .env file (which compose
    passes through as an empty value) does not pin the setting to nothing.
    """
    raw = os.environ.get(setting.env)
    if raw is None:
        return None
    raw = raw.strip()
    return raw or None


def env_lock_enabled() -> bool:
    """True when ``NETMAPPER_SETTINGS_ENV_LOCK`` makes the environment win.

    Read from ``os.environ`` on every call, never from the database: it is a
    bootstrap value. Truthy is 1, true, yes or on, in any case. Anything else,
    including unset or empty, means off.
    """
    raw = os.environ.get(SETTINGS_ENV_LOCK_VAR, "")
    return raw.strip().lower() in _LOCK_TRUTHY


def is_pinned_by_env(key: str) -> bool:
    """True when the lock is on and an environment variable sets this setting."""
    setting = BY_KEY.get(key)
    if setting is None:
        raise SettingError(f"unknown setting: {key}")
    return env_lock_enabled() and env_value(setting) is not None


def _env_layer(setting: Setting) -> Any:
    """The parsed environment value, or ``_MISSING`` if unset or invalid.

    An invalid value is logged and skipped, so a typo in .env degrades to the
    next layer instead of breaking the request.
    """
    raw_env = env_value(setting)
    if raw_env is None:
        return _MISSING
    try:
        return _coerce(setting, raw_env, source="env")
    except SettingError as exc:
        logger.warning("settings: ignoring %s: %s", setting.env, log_safe(exc))
        return _MISSING


def _db_layer(setting: Setting, db=None) -> Any:
    """The parsed stored value, or ``_MISSING`` if there is none or it is invalid."""
    raw_db = _load_db_values(db).get(setting.key)
    if raw_db is None:
        return _MISSING
    try:
        return _coerce(setting, raw_db, source="database")
    except SettingError as exc:
        logger.warning(
            "settings: ignoring stored value for %s: %s",
            log_safe(setting.key),
            log_safe(exc),
        )
        return _MISSING


def stored_value(key: str, db=None) -> Any:
    """The parsed stored value of a plain setting, or None if there is none.

    For readers with their own environment mapping (the SSH host key policy)
    that still need the stored layer on its own.
    """
    setting = BY_KEY.get(key)
    if setting is None or setting.secret:
        raise SettingError(f"not a plain setting: {key}")
    value = _db_layer(setting, db)
    return None if value is _MISSING else value


def resolve(key: str, db=None) -> Tuple[Any, str]:
    """Return ``(value, source)`` for ``key``.

    ``source`` is "database", "env" or "default". The stored row wins over the
    environment, unless :func:`env_lock_enabled` is on; then the environment
    wins. A value that fails to parse is logged and skipped, so it degrades
    to the next layer instead of breaking the request.

    Pass ``db`` to read the stored layer through an existing session and
    bypass the cache; the admin API does, so its answer is never stale.
    """
    setting = BY_KEY.get(key)
    if setting is None:
        raise SettingError(f"unknown setting: {key}")

    if setting.secret:
        value, source = resolve_secret(key, db)
        # A stored value that cannot be decrypted is still "stored"; callers
        # that gate access must use resolve_secret and refuse on "unreadable".
        return value, ("database" if source == "unreadable" else source)

    locked = env_lock_enabled()
    if locked:
        value = _env_layer(setting)
        if value is not _MISSING:
            return value, "env"

    value = _db_layer(setting, db)
    if value is not _MISSING:
        return value, "database"

    if not locked:
        value = _env_layer(setting)
        if value is not _MISSING:
            return value, "env"

    return setting.default, "default"


def resolve_secret(key: str, db=None) -> Tuple[Optional[str], str]:
    """Return ``(plain_value, source)`` for a secret setting.

    ``source`` is "database", "env", "default" (nothing set, value None) or
    "unreadable" (value None). "unreadable" means a stored row exists but
    could not be read or decrypted, or the database could not be queried at
    all. A caller that gates access on the secret must treat it as "deny",
    never as "not set": failing open would expose what the secret protects.

    The stored row wins over the environment, as for every setting, unless
    :func:`env_lock_enabled` is on. Without the lock, "unreadable" wins over
    an environment value too: a stored value may exist precisely to replace
    a leaked environment value, so falling back to it would reopen the leak.

    The stored layer is read fresh on every call, never from the process
    cache, so a change in the UI applies to the next request on every worker.
    """
    from netmapper import crypto  # noqa: PLC0415
    from netmapper.database import SystemSettings  # noqa: PLC0415

    setting = BY_KEY.get(key)
    if setting is None or not setting.secret:
        raise SettingError(f"not a secret setting: {key}")

    raw_env = env_value(setting)
    if raw_env is not None and env_lock_enabled():
        return raw_env, "env"

    def _read(session) -> Optional[str]:
        row = (
            session.query(SystemSettings)
            .filter(SystemSettings.key == key)
            .one_or_none()
        )
        return row.value if row is not None and row.value else None

    try:
        if db is not None:
            stored = _read(db)
        else:
            from netmapper.database import SessionLocal  # noqa: PLC0415

            with SessionLocal() as session:
                stored = _read(session)
    except Exception:  # noqa: BLE001
        logger.warning(
            "settings: could not read stored %s; failing closed", log_safe(key)
        )
        if db is not None:
            try:
                db.rollback()
            except Exception:  # noqa: BLE001
                pass
        return None, "unreadable"

    if stored is None:
        if raw_env is not None:
            return raw_env, "env"
        return None, "default"
    try:
        return crypto.decrypt_strict(stored), "database"
    except Exception:  # noqa: BLE001
        # No exc_info: keep the stored ciphertext out of the log.
        logger.warning(
            "settings: stored %s could not be decrypted with the configured key; "
            "failing closed",
            log_safe(key),
        )
        return None, "unreadable"


def get(key: str, db=None) -> Any:
    """Resolved value for ``key``."""
    return resolve(key, db)[0]


def get_int(key: str) -> int:
    return int(get(key))


def get_float(key: str) -> float:
    return float(get(key))


def get_bool(key: str) -> bool:
    return bool(get(key))


def get_str(key: str) -> str:
    return str(get(key))


# ---------------------------------------------------------------------------
# The API's view
# ---------------------------------------------------------------------------


def describe_all(db=None) -> List[Dict[str, Any]]:
    """Every setting with its current value, for ``GET /admin/settings``.

    ``db`` is the request session; passing it makes the listing reflect what
    is committed rather than what the process cached.

    ``env_set`` says the environment variable has a value. ``env_locked``
    says ``NETMAPPER_SETTINGS_ENV_LOCK`` is on. ``pinned_by_env`` is both
    together: only then is the setting read-only. ``env_value`` is the parsed
    environment value of a plain setting (None if unset or invalid), so the
    UI can say which value a stored row overrides. It is always None for a
    secret: the environment value of a secret never leaves the process.
    """
    locked = env_lock_enabled()
    out: List[Dict[str, Any]] = []
    for setting in SETTINGS:
        value, source = resolve(setting.key, db)
        env_set = env_value(setting) is not None
        env_parsed: Any = None
        is_set: Optional[bool] = None
        if setting.secret:
            # Write-only: report whether it is set, never what it is.
            is_set = source != "default"
            value = None
        elif env_set:
            parsed = _env_layer(setting)
            env_parsed = None if parsed is _MISSING else parsed
        out.append(
            {
                "key": setting.key,
                "group": setting.group,
                "label": setting.label,
                "help": setting.help,
                "type": setting.type,
                "value": value,
                "default": None if setting.secret else setting.default,
                "secret": setting.secret,
                "is_set": is_set,
                "source": source,
                "pinned_by_env": locked and env_set,
                "env_set": env_set,
                "env_locked": locked,
                "env_value": env_parsed,
                "env_var": setting.env,
                "minimum": setting.minimum,
                "maximum": setting.maximum,
                "choices": list(setting.choices) if setting.choices else None,
                "restart_required": setting.restart_required,
            }
        )
    return out


def set_values(db, values: Dict[str, Any]) -> Dict[str, Any]:
    """Validate and store ``values``; return the keys actually written.

    Raises SettingError for an unknown key or a value that fails validation.
    With :func:`env_lock_enabled` on, it also raises for a key the
    environment sets. Nothing is written unless every value passes, so a
    partial update cannot leave half a form applied.

    None clears the stored row, so the setting goes back to the environment
    value or the default. A value equal to that base value (the parsed
    environment value if one is set, else the default) also removes the row,
    so "set back" and "never set" are one state rather than two. Comparing
    with the default alone would be wrong: with the environment at 72, an
    admin could then never choose the default of 24.

    A secret setting is stored encrypted, and an empty value or None clears
    it. For a secret key the returned map holds :func:`audit_value`'s "set" or
    "not set", never the value, so the result is always safe to log or audit.

    For a plain key the returned map holds the value in force after the
    write, so a clear reports the environment value or the default.
    """
    from netmapper import crypto  # noqa: PLC0415
    from netmapper.database import SystemSettings  # noqa: PLC0415

    if not values:
        raise SettingError("no settings supplied")

    locked = env_lock_enabled()
    coerced: Dict[str, Any] = {}
    for key, raw in values.items():
        setting = BY_KEY.get(key)
        if setting is None:
            raise SettingError(f"unknown setting: {key}")
        if locked and env_value(setting) is not None:
            raise SettingError(
                f"{key} is set by {setting.env} in the environment and cannot be "
                f"changed here, because {SETTINGS_ENV_LOCK_VAR} is on. Remove it "
                f"from .env first."
            )
        if raw is None or (setting.secret and not str(raw).strip()):
            coerced[key] = _MISSING  # clear
            continue
        coerced[key] = _coerce(setting, raw, source="api")

    written: Dict[str, Any] = {}
    for key, value in coerced.items():
        setting = BY_KEY[key]
        row = db.query(SystemSettings).filter(SystemSettings.key == key).one_or_none()
        if setting.secret:
            if value is _MISSING:
                if row is not None:
                    db.delete(row)
            elif row is None:
                db.add(SystemSettings(key=key, value=crypto.encrypt(value)))
            else:
                row.value = crypto.encrypt(value)
            in_force = value is not _MISSING or env_value(setting) is not None
            written[key] = _SET if in_force else _NOT_SET
            continue
        base = _base_value(setting)
        if value is _MISSING or (base is not _MISSING and value == base):
            if row is not None:
                db.delete(row)
            written[key] = setting.default if base is _MISSING else base
            continue
        if row is None:
            db.add(SystemSettings(key=key, value=str(value)))
        else:
            row.value = str(value)
        written[key] = value

    # The caller commits. Clear the cache so this worker sees the new values at
    # once; other workers pick them up within CACHE_TTL_SECONDS.
    invalidate_cache()
    return written


def _base_value(setting: Setting) -> Any:
    """The value in force for ``setting`` when no row is stored.

    That is the parsed environment value if one is set, else the default.
    An environment value that does not parse gives ``_MISSING``: the base is
    then unknown (a reader such as the SSH host key policy maps such a value
    its own way), so a write is always stored rather than compared.
    """
    if env_value(setting) is None:
        return setting.default
    return _env_layer(setting)


_SET = "set"
_NOT_SET = "not set"


def audit_value(key: str, db=None) -> Any:
    """The current value of ``key`` in a form safe for the audit log.

    A plain setting gives its resolved value. A secret gives only "set" or
    "not set", so neither the old nor the new secret ever reaches the audit
    trail. Unknown keys give None, so a caller can snapshot a request body
    before validation has rejected it.
    """
    setting = BY_KEY.get(key)
    if setting is None:
        return None
    if setting.secret:
        _value, source = resolve_secret(key, db)
        return _NOT_SET if source == "default" else _SET
    return resolve(key, db)[0]
