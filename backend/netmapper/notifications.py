"""
Notification delivery service

Delivers alert notifications through email (SMTP), generic webhooks,
Slack incoming webhooks, Microsoft Teams incoming webhooks, Telegram bot,
Discord webhooks, Mattermost webhooks, PagerDuty Events API v2, and
OpsGenie Alert API v2.

Delivery controls:
  - Throttle deduplication: if ``AlertRule.throttle_per_minute`` is
    set, at most that many deliveries per minute are sent per rule. Tracked in
    an in-memory dict (_throttle_state) keyed by rule_id. Caveat: per-process
    only - multi-worker deployments do not share the throttle window.
  - Quiet-hours skip: if a NotificationChannel has quiet_hours_start
    and quiet_hours_end set ("HH:MM" 24h), delivery is skipped when the
    server-wall clock is inside the window. Logged at INFO; never raises.
  - AlertDelivery rows: every delivery attempt writes an AlertDelivery
    row (delivered / failed / skipped) via the ``write_delivery`` helper.
  - HMAC webhook signing: if channel config includes ``hmac_secret``,
    the outbound POST carries an ``X-NETMapper-Signature: sha256=<hex>`` header.
    The secret is NEVER logged.

Rich payloads per channel:
  - Slack: rich Block Kit payload (header with severity colour, section blocks,
    context block with NETMapper link).
  - Teams: Adaptive Card v1.5 with TextBlock / FactSet.
  - Discord: embed with colour, footer, fields.
  - Mattermost: Slack-compatible incoming-webhook payload.
  - PagerDuty: Events API v2 with severity mapping and dedup_key.
  - OpsGenie: Alert API v2 with priority mapping; EU endpoint support.

All public delivery methods are async and return True on success / False on
failure, so a single failing channel never breaks alert processing.
"""

import asyncio
import hashlib
import hmac as _hmac
import json
import logging
import os
import re
import smtplib
import time
from datetime import datetime, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any, Awaitable, Callable, Dict, List, Optional

import aiohttp

from netmapper import alert_why as _alert_why
from netmapper import extensions as _extensions
from netmapper import outbound as _outbound
from netmapper import redaction as _redaction

logger = logging.getLogger(__name__)

# Outbound HTTP budget for one notification POST. Redirects are never
# followed: a webhook that answers with a redirect could otherwise send the
# backend (and the payload) to a host that was never checked.
HTTP_TIMEOUT_SECONDS = 10

# Outbound policy for notification targets. Webhooks may point at a LAN
# service (private addresses are allowed), but never at the backend itself,
# link-local or cloud metadata addresses, or the stack's compose services.
_HTTP_ALLOW_PRIVATE = True
_HTTP_ALLOW_LOOPBACK = False
# A local SMTP relay on the host is a common setup, so email may use
# loopback; link-local, metadata and compose service names stay blocked.
_SMTP_ALLOW_LOOPBACK = True


def check_smtp_target(host: Any, port: Any) -> tuple:
    """Validate an SMTP host and port. Returns ``(host, port)``.

    Raises ``ValueError`` (``outbound.OutboundBlockedError`` for blocked
    hosts). No DNS lookup; ``_send_email_sync`` resolves and checks again
    before it connects.
    """
    if not isinstance(host, str) or not host.strip():
        raise ValueError("smtp_host must be a non-empty host name or IP")
    if len(host) > 253 or not all(c.isalnum() or c in ".-_:[]" for c in host):
        raise ValueError("smtp_host is not a valid host name or IP")
    try:
        port_int = int(port)
    except (TypeError, ValueError) as exc:
        raise ValueError("smtp_port must be an integer") from exc
    if isinstance(port, bool) or not 1 <= port_int <= 65535:
        raise ValueError("smtp_port must be between 1 and 65535")
    checked = _outbound.check_host(
        host, allow_private=True, allow_loopback=_SMTP_ALLOW_LOOPBACK
    )
    return checked, port_int


# One address: a local part and a domain, no spaces, no header separators.
# Deliberately loose (``admin@localhost`` is valid on a LAN); the SMTP
# server does the real check. CR and LF are never allowed, which blocks
# header injection through the ``To`` value.
_EMAIL_ADDRESS_RE = re.compile(r"[^@\s,;<>\"]+@[^@\s,;<>\"]+")
_MAX_RECIPIENTS = 50

# C0 controls (CR and LF included), DEL, C1 controls and the Unicode line
# and paragraph separators (U+2028, U+2029). None belongs in a header.
_HEADER_CONTROL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\N{LINE SEPARATOR}\N{PARAGRAPH SEPARATOR}]+"
)
_MAX_HEADER_VALUE = 900


def email_header_value(value: Any) -> str:
    """Make ``value`` safe for a one-line email header such as Subject.

    Device names and other text from the network reach alert subjects. A CR
    or LF there makes the email library refuse the message (the alert is
    lost) or, with an older policy, starts a new header. Each run of control
    characters becomes one space, the result is trimmed and cut to
    ``_MAX_HEADER_VALUE`` characters.
    """
    text = _HEADER_CONTROL_RE.sub(" ", "" if value is None else str(value))
    return text.strip()[:_MAX_HEADER_VALUE]


def email_recipients(value: Any) -> List[str]:
    """Validate the ``to`` value of an email channel. Returns the address list.

    Accepts one string with addresses separated by commas or semicolons,
    or a list of strings. Raises ``ValueError`` when no address is given,
    an address is malformed, or there are more than 50 addresses.
    """
    if isinstance(value, str):
        parts = re.split(r"[,;]", value)
    elif isinstance(value, list) and all(isinstance(v, str) for v in value):
        parts = list(value)
    else:
        raise ValueError("to must be a recipient address or a list of addresses")
    addresses = [p.strip() for p in parts if p.strip()]
    if not addresses:
        raise ValueError("to must contain at least one recipient address")
    if len(addresses) > _MAX_RECIPIENTS:
        raise ValueError(f"to accepts at most {_MAX_RECIPIENTS} addresses")
    for address in addresses:
        if len(address) > 254 or not _EMAIL_ADDRESS_RE.fullmatch(address):
            raise ValueError(f"to contains an invalid address: {address[:254]!r}")
    return addresses


def smtp_host_port(config: Dict[str, Any]) -> tuple:
    """SMTP host and port from an email channel config.

    The settings page stores ``smtp_host`` / ``smtp_port``; the first-run
    wizard stores ``host`` / ``port``. Both are read so each shape is
    validated and delivered the same way. Defaults: ``localhost``, 25.
    """
    host = config.get("smtp_host")
    if host is None:
        host = config.get("host", "localhost")
    port = config.get("smtp_port")
    if port is None:
        port = config.get("port", 25)
    return host, port


# ============================================================
# In-memory throttle state.
#
# Maps rule_id -> list of POSIX timestamps of recent deliveries.
# Caveat: this is per-process only. Multi-worker (Gunicorn/uvicorn) deployments
# will not share this dict across workers. For v1.0.0 single-worker deployments
# this is correct and has no external dependency. A future upgrade path is to
# store throttle state in Redis or a DB column.
# ============================================================
_throttle_state: Dict[int, list] = {}


def _is_throttled(rule_id: int, throttle_per_minute: Optional[int]) -> bool:
    """Return True if sending another delivery for rule_id would exceed the limit.

    Prunes timestamps older than 60 seconds before checking the count so the
    window is always a sliding 60-second look-back.
    """
    if throttle_per_minute is None or throttle_per_minute <= 0:
        return False
    now = time.monotonic()
    window = 60.0
    recent = [ts for ts in _throttle_state.get(rule_id, []) if now - ts < window]
    _throttle_state[rule_id] = recent
    return len(recent) >= throttle_per_minute


def _record_delivery_for_throttle(rule_id: int) -> None:
    """Record a delivery timestamp for throttle accounting."""
    now = time.monotonic()
    _throttle_state.setdefault(rule_id, []).append(now)


# ============================================================
# Quiet-hours check.
# ============================================================


def _in_quiet_hours(
    quiet_hours_start: Optional[str],
    quiet_hours_end: Optional[str],
    now: Optional[datetime] = None,
) -> bool:
    """Return True if the current server-wall time is inside the quiet window.

    Both ``quiet_hours_start`` and ``quiet_hours_end`` must be non-null and
    "HH:MM" formatted for the check to activate. If either is missing/invalid
    this function returns False (fail open - do not silently block delivery on
    a bad config).

    Handles windows that cross midnight (e.g. 22:00 to 06:00) correctly.
    """
    if not quiet_hours_start or not quiet_hours_end:
        return False
    try:
        sh, sm = [int(x) for x in quiet_hours_start.split(":")]
        eh, em = [int(x) for x in quiet_hours_end.split(":")]
        if not (0 <= sh <= 23 and 0 <= sm <= 59 and 0 <= eh <= 23 and 0 <= em <= 59):
            raise ValueError("hour/minute out of range")
    except (ValueError, AttributeError):
        logger.warning(
            "NotificationChannel: malformed quiet_hours value(s) start=%r end=%r; "
            "treating as no quiet hours",
            quiet_hours_start,
            quiet_hours_end,
        )
        return False

    if now is None:
        now = datetime.now(timezone.utc)
    current_minutes = now.hour * 60 + now.minute
    start_minutes = sh * 60 + sm
    end_minutes = eh * 60 + em

    if start_minutes <= end_minutes:
        # Same-day window, e.g. 09:00-17:00
        return start_minutes <= current_minutes < end_minutes
    else:
        # Cross-midnight window, e.g. 22:00-06:00
        return current_minutes >= start_minutes or current_minutes < end_minutes


# ============================================================
# Notification rule dry-run.
# ============================================================


def dry_run_rule(
    rule: Any,
    channels: list,
    *,
    org_cap: Optional[int] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Predict, without sending anything, what would happen if ``rule`` fired now.

    For each channel in the rule's notification_channel_ids list returns a
    structured verdict explaining whether the dispatch would have been
    delivered or which guard would have suppressed it. The guards checked,
    in the same order as the real dispatch path:

    1. ``rule_inactive`` if AlertRule.is_active is False
    2. ``channel_missing`` if the channel id is not in the channels list
    3. ``channel_inactive`` if NotificationChannel.is_active is False
       (also ``extension_off`` if the extension of the channel type is off)
    4. ``throttled`` if AlertRule.throttle_per_minute is at or above limit
    5. ``quiet_hours`` if the channel is inside its quiet-hours window
    6. ``rate_capped`` if the org notifications_per_hour_cap is exhausted

    This is a PURE function over the rule + channel objects + the live
    in-process throttle / rate state, and reads the global org rate
    counter without writing to it - calling dry_run_rule never affects
    a subsequent real dispatch.

    Args:
        rule: An AlertRule SQLAlchemy row (or any duck-typed equivalent
            with ``id``, ``is_active``, ``throttle_per_minute``, and
            ``notification_channel_ids`` attributes).
        channels: List of NotificationChannel rows. Channels whose id is
            not in ``rule.notification_channel_ids`` are ignored.
        org_cap: Optional override for the org-wide
            ``notifications_per_hour_cap``. Pass 0 / None to skip the
            rate-cap check; callers that want to honour the live org
            setting should pass it in explicitly.
        now: Optional datetime override for quiet-hours math (test hook).

    Returns:
        A dict::

            {
              "rule_id": int,
              "rule_active": bool,
              "channels": [
                {
                  "channel_id": int,
                  "channel_name": str,
                  "channel_type": str,
                  "would_fire": bool,
                  "suppressed_by": list[str],  // empty when would_fire=True
                },
                ...
              ],
              "would_fire_count": int,
              "suppressed_count": int,
            }
    """
    requested_ids = list(rule.notification_channel_ids or [])
    by_id = {c.id: c for c in channels}

    results: list[Dict[str, Any]] = []

    # Snapshot the global rate counter without mutating it.
    if org_cap and org_cap > 0:
        live_now = time.monotonic()
        recent_events = [ts for ts in _org_rate_timestamps if live_now - ts < 3600.0]
        rate_budget_left = org_cap - len(recent_events)
    else:
        rate_budget_left = None  # no cap, never suppressed by rate

    rule_active = bool(rule.is_active)

    for ch_id in requested_ids:
        suppressed: list[str] = []
        ch = by_id.get(ch_id)

        if not rule_active:
            suppressed.append("rule_inactive")
        if ch is None:
            suppressed.append("channel_missing")
            results.append(
                {
                    "channel_id": ch_id,
                    "channel_name": None,
                    "channel_type": None,
                    "would_fire": False,
                    "suppressed_by": suppressed,
                }
            )
            continue

        if not ch.is_active:
            suppressed.append("channel_inactive")

        if _extensions.channel_kind_off_by(ch.type):
            suppressed.append("extension_off")

        if _is_throttled(rule.id, rule.throttle_per_minute):
            suppressed.append("throttled")

        if _in_quiet_hours(ch.quiet_hours_start, ch.quiet_hours_end, now=now):
            suppressed.append("quiet_hours")

        if rate_budget_left is not None and rate_budget_left <= 0:
            suppressed.append("rate_capped")

        results.append(
            {
                "channel_id": ch.id,
                "channel_name": ch.name,
                "channel_type": ch.type,
                "would_fire": len(suppressed) == 0,
                "suppressed_by": suppressed,
            }
        )

    would_fire_count = sum(1 for r in results if r["would_fire"])
    return {
        "rule_id": rule.id,
        "rule_active": rule_active,
        "channels": results,
        "would_fire_count": would_fire_count,
        "suppressed_count": len(results) - would_fire_count,
    }


# ============================================================
# AlertDelivery write helper.
# ============================================================


def write_delivery(
    db: Any,
    alert_id: int,
    channel_id: Optional[int],
    status: str,
    error_message: Optional[str] = None,
    latency_ms: Optional[int] = None,
) -> None:
    """Append an AlertDelivery row to ``db`` and flush.

    The caller is responsible for committing the session. If the DB is None
    (unit-test path without a DB), this is a no-op.

    ``status`` must be one of "delivered", "failed", "skipped".
    """
    if db is None:
        return
    try:
        from netmapper.database import AlertDelivery

        row = AlertDelivery(
            alert_id=alert_id,
            channel_id=channel_id,
            attempted_at=datetime.now(timezone.utc),
            status=status,
            error_message=error_message,
            latency_ms=latency_ms,
        )
        db.add(row)
        db.flush()
    except Exception:  # noqa: BLE001 - delivery audit must not block the main path
        logger.warning(
            "write_delivery: failed to persist AlertDelivery row "
            "(alert_id=%s channel_id=%s status=%s); continuing",
            alert_id,
            channel_id,
            status,
            exc_info=True,
        )


class NotificationService:
    """Stateless notification dispatcher.

    Methods are class methods so they can be called without instantiating
    the service and easily patched in tests.
    """

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _format_body(message: str, context: Optional[Dict[str, Any]] = None) -> str:
        """Append context key/values to a message body."""
        if not context:
            return message
        lines = [message, "", "Details:"]
        for key, value in context.items():
            lines.append(f"  {key}: {value}")
        return "\n".join(lines)

    @staticmethod
    def _send_email_sync(
        config: Dict[str, Any],
        subject: str,
        body: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Blocking SMTP send. Patched out in unit tests."""
        msg = MIMEMultipart()
        # The subject carries device names and other text from the network.
        msg["Subject"] = email_header_value(subject)
        # The settings form stores the sender as ``smtp_from``; older rows
        # and the password-recovery path use ``from``.
        msg["From"] = email_header_value(
            config.get("from")
            or config.get("smtp_from")
            or config.get("from_address")
            or "netmapper@localhost"
        )
        # The wizard and the settings page both store ``to``; one string with
        # commas or a list are accepted. Validated again here because older
        # rows never passed the create-time check.
        msg["To"] = ", ".join(email_recipients(config.get("to")))
        msg.attach(MIMEText(NotificationService._format_body(body, context), "plain"))

        host, port = check_smtp_target(*smtp_host_port(config))
        _outbound.resolve_and_check(
            host,
            port=port,
            allow_private=True,
            allow_loopback=_SMTP_ALLOW_LOOPBACK,
        )

        with smtplib.SMTP(host, port, timeout=10) as server:
            if config.get("use_tls"):
                server.starttls()
            username = config.get("username")
            password = config.get("password")
            if username and password:
                server.login(username, password)
            server.send_message(msg)

    # ------------------------------------------------------------------
    # Channel implementations
    # ------------------------------------------------------------------

    @classmethod
    async def send_email(
        cls,
        config: Dict[str, Any],
        subject: str,
        message: str,
        context: Optional[Dict[str, Any]] = None,
        severity: str = "info",
    ) -> bool:
        """Send an email notification via SMTP (run in a worker thread)."""
        try:
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(
                None, cls._send_email_sync, config, subject, message, context
            )
            return True
        except Exception as exc:  # noqa: BLE001 - any failure is a delivery failure
            # Host and exception type only: SMTP errors can echo credentials.
            logger.error(
                "Email notification failed for smtp host %s: %s",
                str(smtp_host_port(config)[0])[:253],
                type(exc).__name__,
            )
            return False

    @staticmethod
    async def _post_json(
        url: str,
        payload: Dict[str, Any],
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> bool:
        """POST a JSON payload, returning True only on a 2xx response.

        The URL is checked with the shared outbound policy and resolved once;
        the connection goes to the checked address only. Timeout is
        ``HTTP_TIMEOUT_SECONDS`` and redirects are not followed. Log lines
        carry only the scheme, the host and the exception type: webhook
        URLs and the Telegram Bot API URL contain secrets.
        """
        target = _outbound.describe_url(url)
        try:
            connector = await _outbound.pinned_aiohttp_connector(
                url,
                allowed_schemes=("https", "http"),
                allow_private=_HTTP_ALLOW_PRIVATE,
                allow_loopback=_HTTP_ALLOW_LOOPBACK,
            )
        except _outbound.OutboundBlockedError as exc:
            logger.error(
                "HTTP notification to %s blocked by outbound policy: %s",
                target,
                _redaction.redact_text(exc),
            )
            return False
        try:
            headers = {"Content-Type": "application/json"}
            if extra_headers:
                headers.update(extra_headers)
            timeout = aiohttp.ClientTimeout(total=HTTP_TIMEOUT_SECONDS)
            async with aiohttp.ClientSession(
                connector=connector, timeout=timeout
            ) as session:
                async with session.post(
                    url, json=payload, headers=headers, allow_redirects=False
                ) as resp:
                    ok = 200 <= resp.status < 300
                    if not ok:
                        logger.warning(
                            "HTTP notification to %s returned HTTP %s",
                            target,
                            resp.status,
                        )
                    return ok
        except Exception as exc:  # noqa: BLE001
            logger.error(
                "HTTP notification failed for %s: %s", target, type(exc).__name__
            )
            return False

    @classmethod
    def _hmac_signature(cls, secret: str, payload: Dict[str, Any]) -> str:
        """Compute HMAC-SHA256 signature over the JSON-serialised payload.

        Returns ``sha256=<hex>`` for use in the ``X-NETMapper-Signature`` header.
        The secret value is NEVER logged anywhere in this function.
        """
        body_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode(
            "utf-8"
        )
        sig = _hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
        return f"sha256={sig}"

    @classmethod
    async def send_webhook(
        cls,
        config: Dict[str, Any],
        subject: str,
        message: str,
        context: Optional[Dict[str, Any]] = None,
        severity: str = "info",
        why: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Send a generic webhook (JSON POST).

        If ``config["hmac_secret"]`` is present, the outbound POST
        carries ``X-NETMapper-Signature: sha256=<hmac-sha256>`` over the JSON
        payload. The secret is never logged.

        ``why`` (the alert's plain-language reason, see ``alert_why``) is
        added as a top-level ``why`` field only when the alert has one, so
        receivers that do not know the field see the same payload as before.
        """
        payload: Dict[str, Any] = {
            "title": subject,
            "message": message,
            "context": context or {},
        }
        if why:
            payload["why"] = why
        extra_headers: Dict[str, str] = {}
        hmac_secret = config.get("hmac_secret")
        if hmac_secret:
            extra_headers["X-NETMapper-Signature"] = cls._hmac_signature(
                hmac_secret, payload
            )
        return await cls._post_json(config["url"], payload, extra_headers=extra_headers)

    # ------------------------------------------------------------------
    # Severity helpers
    # ------------------------------------------------------------------

    _SLACK_COLOUR = {
        "critical": "danger",
        "high": "danger",
        "medium": "warning",
        "low": "warning",
        "info": "good",
    }

    _DISCORD_COLOUR = {
        "critical": 0xFF0000,  # red
        "high": 0xFF4500,  # orange-red
        "medium": 0xFFA500,  # orange
        "low": 0xFFFF00,  # yellow
        "info": 0x00AA00,  # green
    }

    _PD_SEVERITY = {
        "critical": "critical",
        "high": "error",
        "medium": "warning",
        "low": "warning",
        "info": "info",
    }

    _OG_PRIORITY = {
        "critical": "P1",
        "high": "P2",
        "medium": "P3",
        "low": "P4",
        "info": "P5",
    }

    _TEAMS_COLOUR = {
        "critical": "Attention",
        "high": "Attention",
        "medium": "Warning",
        "low": "Warning",
        "info": "Good",
    }

    @classmethod
    async def send_slack(
        cls,
        config: Dict[str, Any],
        subject: str,
        message: str,
        context: Optional[Dict[str, Any]] = None,
        severity: str = "info",
    ) -> bool:
        """Send a Slack message via an incoming webhook (rich Block Kit).

        Config: ``{webhook_url: str}``. The webhook_url must start with
        ``https://hooks.slack.com/services/``.

        Emits:
          - Header block with severity colour bar.
          - Section block with bold title.
          - Section block with message text.
          - Context block with NETMapper tag + optional dashboard link.
        """
        colour = cls._SLACK_COLOUR.get(severity, "good")
        public_url = os.environ.get("NETMAPPER_PUBLIC_URL", "")
        context_elements: list = [{"type": "mrkdwn", "text": "NETMapper"}]
        if public_url:
            context_elements.append(
                {"type": "mrkdwn", "text": f"<{public_url}|View in NETMapper>"}
            )

        blocks: list = [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": subject, "emoji": True},
            },
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*{subject}*"},
            },
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": message},
            },
            {
                "type": "context",
                "elements": context_elements,
            },
        ]
        if context:
            fields_text = "\n".join(f"*{k}:* {v}" for k, v in context.items())
            blocks.insert(
                3,
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": fields_text},
                },
            )

        payload = {
            "attachments": [
                {
                    "color": colour,
                    "blocks": blocks,
                }
            ]
        }
        return await cls._post_json(config["webhook_url"], payload)

    @classmethod
    async def send_teams(
        cls,
        config: Dict[str, Any],
        subject: str,
        message: str,
        context: Optional[Dict[str, Any]] = None,
        severity: str = "info",
    ) -> bool:
        """Send a Microsoft Teams message via incoming webhook (Adaptive Card v1.5).

        Config: ``{webhook_url: str}``. The webhook_url must start with
        ``https://<tenant>.webhook.office.com``.

        Emits an Adaptive Card with:
          - TextBlock for title (weight=Bolder, size=Large, colour by severity).
          - TextBlock for message body.
          - FactSet for alert context fields (rule, target, fired_at).
        """
        colour = cls._TEAMS_COLOUR.get(severity, "Good")
        card_body: list = [
            {
                "type": "TextBlock",
                "text": subject,
                "weight": "Bolder",
                "size": "Large",
                "color": colour,
                "wrap": True,
            },
            {
                "type": "TextBlock",
                "text": message,
                "wrap": True,
            },
        ]
        if context:
            facts = [{"title": str(k), "value": str(v)} for k, v in context.items()]
            card_body.append({"type": "FactSet", "facts": facts})

        payload = {
            "type": "message",
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "contentUrl": None,
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.5",
                        "body": card_body,
                    },
                }
            ],
        }
        return await cls._post_json(config["webhook_url"], payload)

    @classmethod
    async def send_telegram(
        cls,
        config: Dict[str, Any],
        subject: str,
        message: str,
        context: Optional[Dict[str, Any]] = None,
        severity: str = "info",
    ) -> bool:
        """Send a Telegram message via the Bot API.

        Config shape: ``{"bot_token": str, "chat_id": str | int}``.
        The bot_token is stored encrypted-at-rest in NotificationChannel.config
        via EncryptedJSON (same pattern as Slack's webhook_url). It is NEVER
        logged here - only the URL path fragment (excluding the token value)
        would appear in error logs via _post_json's generic handler.
        """
        bot_token = config["bot_token"]
        chat_id = config["chat_id"]
        url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
        payload: Dict[str, Any] = {
            "chat_id": chat_id,
            "text": f"{subject}\n\n{message}",
        }
        return await cls._post_json(url, payload)

    @classmethod
    async def send_discord(
        cls,
        config: Dict[str, Any],
        subject: str,
        message: str,
        context: Optional[Dict[str, Any]] = None,
        severity: str = "info",
    ) -> bool:
        """Send a Discord notification via an incoming webhook.

        Config: ``{webhook_url: str}``. The webhook_url must start with
        ``https://discord.com/api/webhooks/``.

        Emits a rich embed with colour, title, description, footer, and fields
        for each context entry.
        """
        colour = cls._DISCORD_COLOUR.get(severity, 0x00AA00)
        embed: Dict[str, Any] = {
            "title": subject,
            "description": message,
            "color": colour,
            "footer": {"text": "NETMapper"},
        }
        if context:
            embed["fields"] = [
                {"name": str(k), "value": str(v), "inline": True}
                for k, v in list(context.items())[:4]
            ]
        payload = {"embeds": [embed]}
        return await cls._post_json(config["webhook_url"], payload)

    @classmethod
    async def send_mattermost(
        cls,
        config: Dict[str, Any],
        subject: str,
        message: str,
        context: Optional[Dict[str, Any]] = None,
        severity: str = "info",
    ) -> bool:
        """Send a Mattermost notification via an incoming webhook.

        Config: ``{webhook_url: str}``. Mattermost accepts Slack-compatible
        incoming-webhook payloads so this mirrors the Slack payload shape.

        The webhook_url must start with ``https://``.
        """
        text = f"**{subject}**\n{cls._format_body(message, context)}"
        payload = {"text": text}
        return await cls._post_json(config["webhook_url"], payload)

    @classmethod
    async def send_pagerduty(
        cls,
        config: Dict[str, Any],
        subject: str,
        message: str,
        context: Optional[Dict[str, Any]] = None,
        severity: str = "info",
        event_action: str = "trigger",
        rule_id: Optional[int] = None,
        target_id: Optional[int] = None,
    ) -> bool:
        """Send a PagerDuty alert via Events API v2.

        Config: ``{routing_key: str}`` (32-char PagerDuty integration key).

        event_action: "trigger" (default) or "resolve". Use "resolve" when
        an alert is acknowledged/cleared by NETMapper.

        dedup_key format: "<rule_id>:<target_id>" - repeated firings for the
        same rule + target auto-dedup in PagerDuty.
        """
        pd_severity = cls._PD_SEVERITY.get(severity, "info")
        dedup_parts = [
            str(rule_id) if rule_id else "0",
            str(target_id) if target_id else "0",
        ]
        dedup_key = ":".join(dedup_parts)

        pd_payload: Dict[str, Any] = {
            "summary": subject,
            "severity": pd_severity,
            "source": "NETMapper",
        }
        if context:
            pd_payload["custom_details"] = context

        body: Dict[str, Any] = {
            "routing_key": config["routing_key"],
            "event_action": event_action,
            "dedup_key": dedup_key,
            "payload": pd_payload,
        }
        url = "https://events.pagerduty.com/v2/enqueue"
        return await cls._post_json(url, body)

    @classmethod
    async def send_opsgenie(
        cls,
        config: Dict[str, Any],
        subject: str,
        message: str,
        context: Optional[Dict[str, Any]] = None,
        severity: str = "info",
        rule_id: Optional[int] = None,
        target_id: Optional[int] = None,
    ) -> bool:
        """Send an OpsGenie alert via Alert API v2.

        Config: ``{api_key: str, eu: bool}``.
          - api_key: OpsGenie API key (stored encrypted-at-rest).
          - eu: when True, route to ``https://api.eu.opsgenie.com/v2/alerts``.

        Priority mapping: critical->P1, high->P2, medium->P3, low->P4, info->P5.
        alias format: "<rule_id>:<target_id>" for deduplication.
        """
        priority = cls._OG_PRIORITY.get(severity, "P5")
        alias_parts = [
            str(rule_id) if rule_id else "0",
            str(target_id) if target_id else "0",
        ]
        alias = ":".join(alias_parts)

        use_eu = bool(config.get("eu", False))
        if use_eu:
            url = "https://api.eu.opsgenie.com/v2/alerts"
        else:
            url = "https://api.opsgenie.com/v2/alerts"

        body: Dict[str, Any] = {
            "message": subject,
            "alias": alias,
            "description": message,
            "source": "NETMapper",
            "priority": priority,
        }
        if context:
            body["details"] = {str(k): str(v) for k, v in context.items()}

        api_key = config["api_key"]
        extra_headers = {"Authorization": f"GenieKey {api_key}"}
        return await cls._post_json(url, body, extra_headers=extra_headers)

    # ------------------------------------------------------------------
    # Unified dispatch
    # ------------------------------------------------------------------

    @classmethod
    async def send_notification(
        cls,
        channel_type: str,
        config: Dict[str, Any],
        subject: str,
        message: str,
        context: Optional[Dict[str, Any]] = None,
        severity: str = "info",
    ) -> bool:
        """Dispatch to the correct channel handler by type.

        Returns False for unknown channel types instead of raising.

        ``severity`` is forwarded to handlers that use it for colour/priority
        mapping (slack, teams, discord, pagerduty, opsgenie). Handlers that do
        not use it (email, webhook, telegram, mattermost) accept and ignore it.
        """
        handlers: Dict[str, Callable[..., Awaitable[bool]]] = {
            "email": cls.send_email,
            "webhook": cls.send_webhook,
            "slack": cls.send_slack,
            "teams": cls.send_teams,
            "telegram": cls.send_telegram,
            "discord": cls.send_discord,
            "mattermost": cls.send_mattermost,
            "pagerduty": cls.send_pagerduty,
            "opsgenie": cls.send_opsgenie,
        }
        handler = handlers.get(channel_type)
        if handler is None:
            # Channel kinds contributed by an edition plugin.
            registered = _extensions.notification_channel(channel_type)
            if registered is not None:
                handler = registered.handler
        if handler is None:
            logger.warning(f"Unknown notification channel type: {channel_type}")
            return False
        # The alert "why" (context["why"]): one short "Why: ..." line in the
        # text of every channel, and a structured ``why`` field for the
        # generic webhook. It is taken out of ``context`` so the key/value
        # lists stay as before.
        why = _alert_why.get_why(context)
        if why is not None:
            context = _alert_why.strip_why(context)
            if channel_type == "webhook":
                return await cls.send_webhook(
                    config, subject, message, context, severity=severity, why=why
                )
            line = _alert_why.why_line({"why": why})
            # A blank line before it: Teams and Slack join single newlines.
            message = f"{message}\n\n{line}" if message else str(line)
        return await handler(config, subject, message, context, severity=severity)

    @classmethod
    async def dispatch_alert(
        cls,
        alert_id: int,
        channel,
        config: Dict[str, Any],
        subject: str,
        message: str,
        context: Optional[Dict[str, Any]] = None,
        rule_id: Optional[int] = None,
        throttle_per_minute: Optional[int] = None,
        db: Any = None,
        severity: str = "info",
    ) -> bool:
        """High-level dispatch with throttle, quiet-hours, and delivery audit.

        This is the entry point for the alert-firing path (throttle, quiet hours, delivery rows).
        The lower-level ``send_notification`` is still used directly by the
        test-send endpoint (which does not need throttle/quiet-hours/audit).

        Args:
            alert_id: The Alert.id this dispatch is for.
            channel: A NotificationChannel ORM row (or duck-typed object with
                id, type, config, quiet_hours_start, quiet_hours_end).
            config: The decrypted channel config dict.
            subject: Alert title.
            message: Alert message body.
            context: Optional contextual dict.
            rule_id: AlertRule.id; used for throttle state keying.
            throttle_per_minute: The rule's throttle limit (or None).
            db: SQLAlchemy session for writing AlertDelivery rows.
            severity: Alert severity string (info/low/medium/high/critical).
                Forwarded to channel handlers that use it for colour/priority
                mapping (Slack colour bar, Teams TextBlock color, Discord embed
                color, PagerDuty severity, OpsGenie priority).

        Returns:
            True on successful delivery, False otherwise.
        """
        channel_id = getattr(channel, "id", None)

        # A channel of an extension that is off. Before the rate cap, so that
        # a skipped delivery uses no budget.
        off_by = _extensions.channel_kind_off_by(getattr(channel, "type", "unknown"))
        if off_by is not None:
            logger.info(
                "NotificationChannel id=%s: delivery skipped - extension %s is off",
                channel_id,
                _redaction.log_safe(off_by),
            )
            write_delivery(
                db,
                alert_id=alert_id,
                channel_id=channel_id,
                status="skipped",
                error_message="extension_off",
            )
            if db is not None:
                try:
                    db.commit()
                except Exception:  # noqa: BLE001
                    pass
            return False

        # Org-level per-hour notification rate cap.
        # Read notifications_per_hour_cap from OrganizationSettings (id=1) and
        # gate delivery before quiet-hours or per-rule throttle checks so a
        # global budget exhaustion surfaces quickly.  If the cap is 0 or the
        # row is missing, the check is a no-op (unlimited).
        if db is not None:
            try:
                from netmapper.database import (
                    OrganizationSettings as _OrgSettings,
                )  # late import

                _org_row = db.query(_OrgSettings).filter_by(id=1).first()
                _org_cap = (
                    _org_row.notifications_per_hour_cap if _org_row is not None else 0
                ) or 0
            except Exception:  # noqa: BLE001
                _org_cap = 0

            if _org_cap > 0:
                if not _org_rate_check_and_record(_org_cap):
                    logger.warning(
                        "Org notification rate cap (%d/hr) reached; "
                        "skipping channel_id=%s for alert_id=%s",
                        _org_cap,
                        channel_id,
                        alert_id,
                    )
                    # Write an audit row so operators know the cap fired.
                    try:
                        from netmapper.audit import write_audit as _write_audit
                        from netmapper.database import get_db as _get_db  # noqa: F401

                        _write_audit(
                            db,
                            actor=None,
                            action="notifications.rate_capped",
                            target_type="notification_channel",
                            target_id=channel_id,
                            context={
                                "channel_id": channel_id,
                                "alert_id": alert_id,
                                "cap": _org_cap,
                            },
                        )
                        db.commit()
                    except Exception:  # noqa: BLE001
                        logger.warning(
                            "notifications.rate_capped: failed to write audit row",
                            exc_info=True,
                        )
                    return False
                else:
                    # Budget allows this dispatch; stamp the event so future
                    # callers see an accurate count.
                    _org_rate_record()

        # Quiet-hours check.
        qstart = getattr(channel, "quiet_hours_start", None)
        qend = getattr(channel, "quiet_hours_end", None)
        if _in_quiet_hours(qstart, qend):
            logger.info(
                "NotificationChannel id=%s: delivery skipped - inside quiet hours "
                "(%s - %s)",
                channel_id,
                qstart,
                qend,
            )
            write_delivery(
                db,
                alert_id=alert_id,
                channel_id=channel_id,
                status="skipped",
                error_message="quiet hours",
            )
            if db is not None:
                try:
                    db.commit()
                except Exception:  # noqa: BLE001
                    pass
            return False

        # Throttle check.
        if rule_id is not None and _is_throttled(rule_id, throttle_per_minute):
            logger.info(
                "AlertRule id=%s: delivery throttled (limit=%s/min)",
                rule_id,
                throttle_per_minute,
            )
            write_delivery(
                db,
                alert_id=alert_id,
                channel_id=channel_id,
                status="skipped",
                error_message=f"throttled (limit={throttle_per_minute}/min)",
            )
            if db is not None:
                try:
                    db.commit()
                except Exception:  # noqa: BLE001
                    pass
            return False

        # Attempt delivery.  Pass ``severity`` so channel handlers (Slack,
        # Teams, Discord, PagerDuty, OpsGenie) can apply the correct
        # colour/priority mapping for this alert.
        channel_type = getattr(channel, "type", "unknown")
        t0 = time.monotonic()
        try:
            delivered = await cls.send_notification(
                channel_type=channel_type,
                config=config,
                subject=subject,
                message=message,
                context=context,
                severity=severity,
            )
        except Exception as exc:  # noqa: BLE001
            latency_ms = int((time.monotonic() - t0) * 1000)
            write_delivery(
                db,
                alert_id=alert_id,
                channel_id=channel_id,
                status="failed",
                error_message=_redaction.safe_error_message(exc),
                latency_ms=latency_ms,
            )
            if db is not None:
                try:
                    db.commit()
                except Exception:  # noqa: BLE001
                    pass
            return False

        latency_ms = int((time.monotonic() - t0) * 1000)
        status = "delivered" if delivered else "failed"
        write_delivery(
            db,
            alert_id=alert_id,
            channel_id=channel_id,
            status=status,
            latency_ms=latency_ms,
        )
        if db is not None:
            try:
                db.commit()
            except Exception:  # noqa: BLE001
                pass

        if delivered and rule_id is not None:
            _record_delivery_for_throttle(rule_id)

        return delivered


# ============================================================
# Org-level notification rate budget (per-hour cap).
#
# This is an in-process sliding-window counter keyed on the string
# "org_rate_budget". The same caveat as _throttle_state applies:
# per-process only; multi-worker deployments don't share state.
#
# When the cap is set (> 0), dispatch_alert_with_org_budget must be
# called from the alert-firing path instead of dispatch_alert directly.
# The org cap is checked BEFORE per-rule throttle so a global budget
# exhaustion surfaces quickly even for rules with generous throttle limits.
# ============================================================
_org_rate_timestamps: list = []


def _org_rate_check_and_record(cap: int) -> bool:
    """Return True if the org budget allows one more dispatch this hour.

    Prunes events older than 3600 s before checking. If True is returned
    the caller MUST call ``_org_rate_record`` to stamp the event.
    """
    if cap <= 0:
        return True
    now = time.monotonic()
    window = 3600.0
    global _org_rate_timestamps
    _org_rate_timestamps = [ts for ts in _org_rate_timestamps if now - ts < window]
    return len(_org_rate_timestamps) < cap


def _org_rate_record() -> None:
    """Stamp a dispatch event for org-level rate accounting."""
    _org_rate_timestamps.append(time.monotonic())


def reset_org_rate_budget() -> None:
    """Clear the org-level rate-budget counter.

    Exposed for test isolation only - production code should never call this.
    """
    global _org_rate_timestamps
    _org_rate_timestamps = []


# ============================================
# Self-service password recovery email
# ============================================


async def send_password_recovery_email(
    to_address: str,
    username: str,
    reset_link: str,
    smtp_config: Optional[Dict[str, Any]] = None,
) -> bool:
    """Send a password-reset email to the user.

    Uses the same SMTP path as NotificationService.send_email. When
    ``smtp_config`` is None a fallback localhost:25 config is used so the
    call does not raise in dev mode (the email will simply fail to deliver,
    but the token is still created and audited).

    The raw token must already be embedded in ``reset_link`` by the caller.
    This function never sees or logs the raw token.

    Returns True on delivery success, False on any SMTP failure (caller
    should log the failure but not surface it to the unauthenticated user
    to prevent enumeration).
    """
    if smtp_config is None:
        smtp_config = {"smtp_host": "localhost", "smtp_port": 25}

    config = {
        **smtp_config,
        "to": to_address,
        "from": smtp_config.get("from", "no-reply@netmapper.local"),
    }

    subject = "Reset your NETMapper password"
    body = (
        f"Hi {username},\n\n"
        "You requested a password reset for your NETMapper account.\n\n"
        f"Click the link below (or paste it in your browser) to choose a new password. "
        f"The link expires in 30 minutes.\n\n"
        f"  {reset_link}\n\n"
        "If you did not request this, you can safely ignore this email. "
        "Your password has not been changed.\n\n"
        "-- NETMapper"
    )

    return await NotificationService.send_email(
        config=config, subject=subject, message=body
    )
