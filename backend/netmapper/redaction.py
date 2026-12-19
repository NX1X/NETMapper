"""redaction.py - one shared policy for secrets in responses, audit rows and logs.

Three consumers share the sensitive-key list below:

* API responses that echo a stored config (notification channels) mask the
  values of sensitive keys.
* ``audit.write_audit`` masks them before a row is persisted, and the audit
  export masks them again on the way out (rows written before this list grew
  are covered too).
* Free text (log lines, stored error messages) goes through
  ``redact_text``, which masks Telegram bot tokens, Slack / Discord / Teams
  webhook paths, URL credentials and secret-looking query values.

The module also holds ``csv_safe_cell``, the single helper that neutralises
spreadsheet formula injection in CSV exports, and ``log_safe``, the single
helper that neutralises log injection (CR, LF and other control characters)
in user-controlled values.
"""

from __future__ import annotations

import logging
import re
import unicodedata
from typing import Any, Iterable, List, Mapping, Optional

REDACTED = "***REDACTED***"

# Whole key segments (split on any non-alphanumeric character, so
# ``smtp_password`` -> ``smtp`` + ``password``) that mark a value as secret.
# ``chat_id`` is deliberately NOT here: a Telegram chat id only identifies a
# chat and is useless without the bot token, which is masked.
SENSITIVE_KEY_TOKENS = frozenset(
    {
        "url",
        "urls",
        "key",
        "hmac",
        "authorization",
        "header",
        "headers",
        "passphrase",
        "private",
        "community",
        "credential",
        "credentials",
        "dsn",
        "password",
        "passwd",
        "secret",
        "token",
        "cookie",
    }
)

# Substrings that mark a key as secret wherever they appear, for keys written
# without separators (``apiKey``, ``webhookurl``) or with prefixes.
SENSITIVE_KEY_SUBSTRINGS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "passphrase",
    "credential",
    "authorization",
    "webhook_url",
    "webhookurl",
    "routing_key",
    "private_key",
    "bot_token",
)

_KEY_SPLIT_RE = re.compile(r"[^a-z0-9]+")


def is_sensitive_key(key: Any) -> bool:
    """True when ``key`` names a value that must never leave the process."""
    try:
        lowered = str(key).lower()
    except Exception:  # noqa: BLE001 - an unprintable key is treated as secret
        return True
    if any(s in lowered for s in SENSITIVE_KEY_SUBSTRINGS):
        return True
    return any(part in SENSITIVE_KEY_TOKENS for part in _KEY_SPLIT_RE.split(lowered))


def mask_mapping(
    data: Optional[Mapping[str, Any]], *, recursive: bool = True
) -> Optional[dict]:
    """Return a copy of ``data`` with the values of sensitive keys masked.

    Empty values (``None`` or ``""``) stay as they are, so a client can still
    tell "not set" from "set but hidden". Nested dicts, and dicts inside
    lists, are walked when ``recursive`` is true.
    """
    if data is None:
        return None
    out: dict = {}
    for key, value in data.items():
        if is_sensitive_key(key):
            out[key] = value if value in (None, "") else REDACTED
        elif recursive and isinstance(value, Mapping):
            out[key] = mask_mapping(value)
        elif recursive and isinstance(value, list):
            out[key] = [
                mask_mapping(item) if isinstance(item, Mapping) else item
                for item in value
            ]
        else:
            out[key] = value
    return out


def merge_masked_values(
    incoming: Mapping[str, Any], stored: Optional[Mapping[str, Any]]
) -> dict:
    """Resolve masked values in an edit payload against the stored config.

    A client that loaded a masked config and sends it back unchanged must not
    overwrite the stored secret with the mask. A value equal to ``REDACTED``
    therefore means "keep the stored value"; when nothing is stored for that
    key the key is dropped.
    """
    stored = stored or {}
    merged: dict = {}
    for key, value in incoming.items():
        if value == REDACTED:
            if key in stored:
                merged[key] = stored[key]
            continue
        merged[key] = value
    return merged


# ---------------------------------------------------------------------------
# Free-text redaction
# ---------------------------------------------------------------------------

_TEXT_PATTERNS: List[tuple] = [
    # Telegram bot token in a Bot API URL or anywhere else.
    (re.compile(r"bot\d+:[\w-]+"), "bot" + REDACTED),
    # Slack incoming webhook path.
    (
        re.compile(r"(hooks\.slack\.com/(?:services|workflows|triggers)/)[^\s\"'<>]+"),
        r"\1" + REDACTED,
    ),
    # Discord webhook path (discord.com and the legacy discordapp.com).
    (
        re.compile(r"(discord(?:app)?\.com/api/webhooks/)[^\s\"'<>]+", re.IGNORECASE),
        r"\1" + REDACTED,
    ),
    # Microsoft Teams incoming webhooks (classic and Power Automate).
    (
        re.compile(r"(webhook\.office\.com/)[^\s\"'<>]+", re.IGNORECASE),
        r"\1" + REDACTED,
    ),
    (
        re.compile(r"(\.logic\.azure\.com(?::\d+)?/)[^\s\"'<>]+", re.IGNORECASE),
        r"\1" + REDACTED,
    ),
    # Credentials embedded in a URL: scheme://user:pass@host
    (re.compile(r"(\b[a-z][a-z0-9+.-]*://)[^/\s@\"'<>]+@", re.IGNORECASE), r"\1***@"),
    # Secret-looking query or form values.
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|token|access_token|api_key|apikey|key|"
            r"secret|sig|signature|code)=([^&\s\"'<>]+)"
        ),
        r"\1=" + REDACTED,
    ),
    # Authorization header values echoed in an exception string.
    (
        re.compile(r"(?i)\b(bearer|geniekey|basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
        r"\1 " + REDACTED,
    ),
    # The first-admin setup code. auth.announce_setup_code prints the real
    # code with print() to stderr, which no logging filter sees; this rule
    # masks the code if it ever reaches a log record or a stored message.
    (
        re.compile(r"(?i)(setup code:[ \t]*)[A-Za-z0-9_-]+"),
        r"\1" + REDACTED,
    ),
]

_URL_PATH_RE = re.compile(r"(\b[a-z][a-z0-9+.-]*://[^/\s\"'<>]+)[^\s\"'<>]*", re.I)


def redact_text(text: Any) -> str:
    """Mask known secret shapes inside free text."""
    out = "" if text is None else str(text)
    for pattern, replacement in _TEXT_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def safe_error_message(exc: BaseException, *, limit: int = 300) -> str:
    """Short, redacted description of an exception for storage or display.

    URL paths and queries are cut down to ``scheme://host/...`` on top of the
    ``redact_text`` masks, because a generic webhook URL can carry a secret in
    any path segment.
    """
    detail = redact_text(str(exc))
    detail = _URL_PATH_RE.sub(r"\1/...", detail)
    name = type(exc).__name__
    text = f"{name}: {detail}" if detail else name
    return text[:limit]


# ---------------------------------------------------------------------------
# Logging filter
# ---------------------------------------------------------------------------


class RedactingFilter(logging.Filter):
    """Rewrite log records so known secret shapes never reach a handler.

    The fully formatted message is redacted and stored back on the record
    (``args`` cleared). A formatted traceback is redacted into ``exc_text``,
    which formatters reuse instead of formatting ``exc_info`` again.
    """

    def filter(self, record: logging.LogRecord) -> bool:  # noqa: A003
        try:
            message = record.getMessage()
        except Exception:  # noqa: BLE001 - never drop a record over this
            return True
        redacted = redact_text(message)
        if redacted != message:
            record.msg = redacted
            record.args = None
        if record.exc_info and not record.exc_text:
            try:
                record.exc_text = redact_text(
                    logging.Formatter().formatException(record.exc_info)
                )
            except Exception:  # noqa: BLE001
                pass
        elif record.exc_text:
            record.exc_text = redact_text(record.exc_text)
        return True


_FILTER = RedactingFilter()


def _attach(targets: Iterable[Any]) -> None:
    for target in targets:
        if _FILTER not in getattr(target, "filters", []):
            target.addFilter(_FILTER)


def install_log_redaction() -> RedactingFilter:
    """Attach the shared ``RedactingFilter`` to every configured handler.

    Handler filters see records from every logger that propagates to them,
    which a filter on the root logger alone would not. Idempotent: calling it
    again only covers handlers added since the last call.
    """
    root = logging.getLogger()
    _attach([root])
    _attach(root.handlers)
    for logger_obj in list(logging.Logger.manager.loggerDict.values()):
        if isinstance(logger_obj, logging.Logger):
            _attach(logger_obj.handlers)
    return _FILTER


# ---------------------------------------------------------------------------
# CSV formula injection
# ---------------------------------------------------------------------------

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe_cell(value: Any) -> Any:
    """Neutralise a CSV cell that a spreadsheet would run as a formula.

    A string starting with ``= + - @``, a tab or a carriage return gets a
    leading apostrophe. The lone ``-`` (the RFC 5424 NILVALUE used by the
    audit export) is left as it is, as it cannot form a formula. Non-string
    values pass through unchanged.
    """
    if isinstance(value, str) and value and value != "-":
        if value.startswith(_FORMULA_PREFIXES):
            return "'" + value
    return value


def csv_safe_row(values: Iterable[Any]) -> list:
    """Apply ``csv_safe_cell`` to every cell of a row."""
    return [csv_safe_cell(v) for v in values]


# ---------------------------------------------------------------------------
# Log injection
# ---------------------------------------------------------------------------

# C0 controls, DEL, C1 controls (includes NEL U+0085), the Unicode line and
# paragraph separators, and the bidi and invisible format characters: zero
# width space, ZWNJ, ZWJ, LRM, RLM (U+200B to U+200F), the bidi embeddings and
# overrides (U+202A to U+202E), word joiner and invisible operators (U+2060 to
# U+2064), the bidi isolates (U+2066 to U+2069) and the BOM (U+FEFF). Any of
# these in a user-controlled value can fake a new log line, hide text in a
# terminal or reorder what a reader sees ("Trojan Source", CVE-2021-42574).
# The explicit ranges do not depend on the Unicode database of the running
# Python; every other format character (category Cf) is caught in log_safe.
_LOG_CONTROL_RE = re.compile(
    "[\x00-\x1f\x7f-\x9f\u2028\u2029\u200b-\u200f\u202a-\u202e"
    "\u2060-\u2064\u2066-\u2069\ufeff]"
)


def _escape_char(char: str) -> str:
    code = ord(char)
    if code <= 0x9F:
        return f"\\x{code:02x}"
    if code <= 0xFFFF:
        return f"\\u{code:04x}"
    return f"\\U{code:08x}"


def _escape_control(match: "re.Match[str]") -> str:
    return _escape_char(match.group(0))


def log_safe(value: Any) -> str:
    """Return ``value`` as text that cannot break or forge a log line.

    Use it on every user-controlled value before it goes into a log message.
    CR and LF become the visible escapes ``\\r`` and ``\\n``. Other C0 and C1
    control characters become ``\\xNN``. Line and paragraph separators, bidi
    controls and every other Unicode format character (category Cf, for
    example U+202E or U+2066) become ``\\uNNNN`` (``\\UNNNNNNNN`` above
    U+FFFF). Printable text, including non-ASCII letters, is unchanged, so
    ``log_safe("sw-01")`` is ``"sw-01"`` and ``log_safe(None)`` is
    ``"None"``, as ``%s`` would give.
    """
    text = value if isinstance(value, str) else str(value)
    # The literal "\r\n" / "\n" replace calls are what static analysers
    # (CodeQL py/log-injection) recognise as a line-break sanitiser.
    text = text.replace("\r\n", "\\r\\n").replace("\n", "\\n").replace("\r", "\\r")
    text = _LOG_CONTROL_RE.sub(_escape_control, text)
    if text.isascii():
        return text
    # Remaining format characters (soft hyphen, Arabic letter mark, Mongolian
    # vowel separator, interlinear annotation, tag characters and so on). The
    # escapes above are ASCII, so nothing is escaped twice.
    return "".join(
        _escape_char(c) if unicodedata.category(c) == "Cf" else c for c in text
    )
