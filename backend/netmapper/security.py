"""
security.py - Password hashing and JWT issue/verify primitives.

Password hashing is bcrypt, via `netmapper.password_hash`. See that module
for why it calls bcrypt directly instead of going through passlib, and for
the 72-byte limit the algorithm imposes.

JWT uses PyJWT (HS256). The signing secret is read from
NETMAPPER_JWT_SECRET; if unset a LOUD warning is logged and a deterministic
insecure development secret is used so the app still runs in dev/CI. This
mirrors the key-resolution + loud-warning pattern in crypto.py. The secret is
never logged.

We moved off python-jose for two reasons:

1. python-jose is largely unmaintained; PyJWT is the actively-maintained
   reference HS/EC JWT implementation in the Python ecosystem.
2. python-jose pulled in the pure-Python ``ecdsa`` library as a transitive
   dep, which carries the Minerva timing attack on P-256 (CVE-2024-23342 /
   GHSA-wj6h-64fc-37mp, HIGH). Dropping python-jose drops ``ecdsa`` from
   the dependency tree entirely, so the alert goes away even though the
   vulnerable code path was never reachable (we sign HS256, not ES*).
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

from netmapper import password_hash as _password_hash
from netmapper import settings_registry as _settings
from netmapper import secrets_provider as _secrets_provider

import jwt
import requests
from jwt.exceptions import InvalidTokenError

logger = logging.getLogger(__name__)


ENV_JWT_SECRET = "NETMAPPER_JWT_SECRET"
ENV_JWT_EXPIRE_MINUTES = "NETMAPPER_JWT_EXPIRE_MINUTES"
_DEV_JWT_SECRET = "netmapper-INSECURE-dev-jwt-secret-do-not-use-in-production"

JWT_ALGORITHM = "HS256"
# HS256 is HMAC-SHA256 (symmetric); no ECDSA code path is reachable. T18
# replaced python-jose with PyJWT, which removed the pure-Python ``ecdsa``
# library from the dependency tree (Dependabot alert #2,
# CVE-2024-23342 / GHSA-wj6h-64fc-37mp, Minerva timing attack on P-256).
# If you broaden ``JWT_ALGORITHM`` to include ES* algorithms, reassess the
# choice of crypto backend - PyJWT uses ``cryptography`` for EC by default,
# not the legacy pure-Python ``ecdsa`` library.

# Minimum acceptable length for ``NETMAPPER_JWT_SECRET`` in production. Matches
# the strength suggested in ``.env.example`` (``secrets.token_urlsafe(48)`` is
# ~64 chars; 32 is the documented floor).
JWT_SECRET_MIN_BYTES = 32

# Value of ``NETMAPPER_ENV`` that flips on the production secret gate; see
# ``enforce_production_secrets()`` and the FastAPI startup hook in main.py.
ENV_NETMAPPER_ENV = "NETMAPPER_ENV"
PRODUCTION_ENV_VALUE = "production"


def _access_token_expire_minutes() -> int:
    """Token lifetime in minutes, from the settings registry.

    Resolves ``NETMAPPER_JWT_EXPIRE_MINUTES`` (env), then the value stored in
    Settings > Advanced, then 60. Bounds are 5 to 1440; an env or stored
    value outside them is clamped with a warning, and one that does not parse
    falls through to the next source.

    Read at call time (not import time), so a change applies to the next
    token issued. Tokens already issued keep their ``exp`` claim.
    """
    return _settings.get_int("jwt_expire_minutes")


def _jwt_secret() -> str:
    secret = _secrets_provider.resolve(ENV_JWT_SECRET)
    if secret:
        return secret
    # The setting name is written out, not passed as ENV_JWT_SECRET: CodeQL
    # reads a variable called *SECRET as a secret value
    # (py/clear-text-logging-sensitive-data). Only the name is logged.
    # test_jwt_dev_secret_warning_names_setting keeps the text in step.
    logger.warning(
        "SECURITY: NETMAPPER_JWT_SECRET is not set. Using a DETERMINISTIC "
        "INSECURE development JWT secret derived from source. Issued tokens "
        "are forgeable by anyone with this file. Set NETMAPPER_JWT_SECRET "
        "before any production use."
    )
    return _DEV_JWT_SECRET


def is_configured() -> bool:
    """True if a real JWT secret is provided (i.e. not the dev fallback)."""
    secret = _secrets_provider.resolve(ENV_JWT_SECRET)
    return bool(secret) and secret != _DEV_JWT_SECRET


def _is_production() -> bool:
    """True iff ``NETMAPPER_ENV`` is set to the literal ``production``.

    Matched case-insensitively and after stripping whitespace so a noisy
    ``NETMAPPER_ENV=" Production "`` still trips the gate.
    """
    raw = os.environ.get(ENV_NETMAPPER_ENV, "development")
    return raw.strip().lower() == PRODUCTION_ENV_VALUE


def api_docs_enabled() -> bool:
    """True when the interactive API docs (/docs, /redoc, /openapi.json) are on.

    The docs are off when ``NETMAPPER_ENV=production`` and on otherwise
    (development and test).
    """
    return not _is_production()


def enforce_production_secrets() -> None:
    """Refuse to start if production is configured without real secrets.

    Called from the FastAPI startup hook. When ``NETMAPPER_ENV=production``:

    - ``NETMAPPER_JWT_SECRET`` must be set, must not equal the dev fallback,
      and must be at least ``JWT_SECRET_MIN_BYTES`` bytes long.
    - Either ``NETMAPPER_ENCRYPTION_KEY`` or
      ``NETMAPPER_ENCRYPTION_PASSPHRASE`` must be set so switch passwords are
      encrypted under a deployment-controlled key, not the source-derived dev
      fallback.

    Each violation raises ``RuntimeError`` with a remediation message. The
    secret value itself is NEVER logged or included in the exception message.

    In non-production mode this is a no-op; the dev fallback still applies
    and the caller is expected to log ``secrets_configured=False`` once at
    startup (the orchestrator does this from ``main.py``).
    """
    if not _is_production():
        return

    # JWT secret -----------------------------------------------------------
    secret = _secrets_provider.resolve(ENV_JWT_SECRET, "") or ""
    if not secret:
        raise RuntimeError(
            f"{ENV_NETMAPPER_ENV}=production requires {ENV_JWT_SECRET} to be set. "
            f"Generate one with: "
            f'python -c "import secrets; print(secrets.token_urlsafe(48))"'
        )
    if secret == _DEV_JWT_SECRET:
        raise RuntimeError(
            f"{ENV_JWT_SECRET} is set to the in-repo INSECURE development "
            f"fallback value. Refusing to start. Generate a real secret "
            f'with: python -c "import secrets; print(secrets.token_urlsafe(48))"'
        )
    if len(secret.encode("utf-8")) < JWT_SECRET_MIN_BYTES:
        raise RuntimeError(
            f"{ENV_JWT_SECRET} is shorter than {JWT_SECRET_MIN_BYTES} bytes. "
            f"Refusing to start. Generate a stronger secret with: "
            f'python -c "import secrets; print(secrets.token_urlsafe(48))"'
        )

    # Encryption key -------------------------------------------------------
    # Lazy import to avoid a runtime circular at module-load time.
    from netmapper.crypto import ENV_KEY, ENV_PASSPHRASE

    if not (
        _secrets_provider.resolve(ENV_KEY) or _secrets_provider.resolve(ENV_PASSPHRASE)
    ):
        raise RuntimeError(
            f"{ENV_NETMAPPER_ENV}=production requires either {ENV_KEY} or "
            f"{ENV_PASSPHRASE} to be set so stored switch credentials are "
            f"encrypted under a deployment-controlled key. Generate a Fernet "
            f'key with: python -c "from cryptography.fernet import Fernet; '
            f'print(Fernet.generate_key().decode())"'
        )


# ============================================
# Password hashing
# ============================================


def hash_password(password: str) -> str:
    """Return a salted bcrypt hash of `password`."""
    return _password_hash.hash_secret(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Constant-time verify of a plaintext password against a stored hash."""
    # A malformed or unknown hash is a non-match, not an exception.
    return _password_hash.verify_secret(plain_password, hashed_password)


# Hash of a random value, built on first use with the same bcrypt cost as a
# real password hash. Never matches a real password.
_dummy_password_hash: Optional[str] = None


def verify_password_dummy(plain_password: str) -> None:
    """Spend the same bcrypt work as ``verify_password`` and discard the result.

    Login and forgot-password call this when the account does not exist, so
    the response time does not reveal whether a username is real.
    """
    global _dummy_password_hash
    if _dummy_password_hash is None:
        _dummy_password_hash = hash_password(secrets.token_urlsafe(32))
    _password_hash.verify_secret(plain_password, _dummy_password_hash)


# ============================================
# JWT
# ============================================


def make_csrf_token() -> str:
    """Generate a fresh CSRF token value.

    Returns a 32-byte url-safe base64 string (43 characters). Fresh per login.
    The same value is:
      - embedded as a ``csrf`` claim inside the JWT (so the backend can
        verify "this CSRF header matches the JWT we issued" without a
        server-side store).
      - set as the *non*-HttpOnly ``csrf_token`` cookie so JS can read it
        and include it in the ``X-CSRF-Token`` request header.
    """
    return secrets.token_urlsafe(32)


def create_access_token(
    subject: str,
    role: str = "admin",
    expires_minutes: Optional[int] = None,
    csrf: Optional[str] = None,
) -> str:
    """
    Issue a signed JWT.

    `subject` is placed in the standard `sub` claim (we use the username).
    `role` is a custom claim for later coarse authorization.
    `csrf` is an optional CSRF token value embedded as a claim so the
    backend can double-submit verify without a server-side store. When None
    no ``csrf`` claim is added (Bearer-only flow keeps working unchanged).
    """
    expire_minutes = (
        expires_minutes
        if expires_minutes is not None
        else _access_token_expire_minutes()
    )
    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "role": role,
        # Float seconds, not a whole-second NumericDate: get_current_user
        # compares ``iat`` with ``User.tokens_valid_after`` and a token
        # issued in the same second as a password change must not survive it.
        "iat": now.timestamp(),
        "exp": now + timedelta(minutes=expire_minutes),
        # Per-token unique id so revocations can target a single
        # session without invalidating every token signed by this secret.
        # `secrets.token_urlsafe(16)` gives 22 url-safe chars from 128 bits
        # of entropy - effectively collision-free even at MMps issue rates.
        "jti": secrets.token_urlsafe(16),
    }
    if csrf is not None:
        # Embed the CSRF token so the backend can verify header == claim
        # without a server-side session store (stateless double-submit).
        payload["csrf"] = csrf
    return jwt.encode(payload, _jwt_secret(), algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> Optional[dict]:
    """
    Verify signature + expiry and return the claims dict, or None if the
    token is invalid/expired/tampered.

    ``InvalidTokenError`` is the base class for every PyJWT validation
    error (ExpiredSignatureError, InvalidSignatureError, DecodeError,
    InvalidAlgorithmError, ...) so a single except covers the same
    surface as the old ``JWTError`` from python-jose.
    """
    try:
        return jwt.decode(token, _jwt_secret(), algorithms=[JWT_ALGORITHM])
    except InvalidTokenError:
        return None


# ============================================
# Password policy
# ============================================
#
# Policy is intentionally aligned with NIST SP 800-63B v3:
#
# * Length floor of NETMAPPER_PASSWORD_MIN_LENGTH (default 12). The env
#   can RAISE the floor but not lower it below the documented default.
# * Length cap of PASSWORD_MAX_LENGTH (128) - bcrypt truncates at 72
#   bytes anyway, and an unbounded length lets long-password requests
#   chew CPU in verify; cap early.
# * Reject if the password (case-insensitive) is in the built-in
#   common-password set, or equals the username.
# * NO composition rules (no required uppercase / digit / symbol).
#   NIST explicitly recommends AGAINST complexity rules in favour of
#   length + breach checks. We do not ship a real breach-list integration
#   here (HaveIBeenPwned k-anonymity is a future item); the bundled
#   common-password set is a tripwire for the obvious cases.

ENV_PASSWORD_MIN_LENGTH = "NETMAPPER_PASSWORD_MIN_LENGTH"
_DEFAULT_PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128

# HIBP k-anonymity API.
# Module-level so tests can monkeypatch it without importing the whole module.
HIBP_API_URL = "https://api.pwnedpasswords.com/range/"
_HIBP_TIMEOUT = 2  # seconds, connect + read combined
_HIBP_USER_AGENT = "NETMapper/1.0 (HIBP-anon-check)"

_COMMON_PASSWORDS = frozenset(
    {
        # Top entries from public breach-list studies (Have-I-Been-Pwned,
        # NCSC top 100k). Short list on purpose; this is a tripwire, not
        # a replacement for a real breach service.
        "password",
        "password1",
        "password123",
        "passw0rd",
        "p@ssword",
        "p@ssw0rd",
        "12345678",
        "123456789",
        "1234567890",
        "qwerty",
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm",
        "admin",
        "admin123",
        "administrator",
        "root",
        "toor",
        "letmein",
        "welcome",
        "welcome1",
        "monkey",
        "dragon",
        "baseball",
        "football",
        "iloveyou",
        "abc123",
        "abcd1234",
        "changeme",
        "default",
        "guest",
        "user",
        "test",
        "test123",
        # App-name combos. If you ever rename the project, add new entries
        # so "<newname>admin" / "<newname>123" do not become guess-friendly.
        "netmapper",
        "netmapper123",
        "netmapperadmin",
        "netmapper1",
    }
)


def _password_min_length() -> int:
    """Resolve the minimum-length floor. It can be raised, never lowered.

    The value comes from the settings registry (environment variable first,
    then Settings > Advanced, then the default), but the ``max()`` here is the
    real guarantee: neither a misconfigured .env nor the admin UI can silently
    weaken the password policy below the documented floor.
    """
    return max(_settings.get_int("password_min_length"), _DEFAULT_PASSWORD_MIN_LENGTH)


def check_pwned(password: str) -> Optional[int]:
    """Check if ``password`` appears in the HaveIBeenPwned breach database.

    Uses the k-anonymity API so only the first 5 hex characters of the SHA-1
    hash are sent over the wire - the full hash never leaves the process.

    Returns:
        int  - the breach count (0 = not seen; > 0 = seen that many times).
        None - network / non-200 error; caller should degrade OPEN (do not
               block the user because a third-party service is unreachable).

    The password and its hash are NEVER logged. On network error, only the
    exception type is logged so operators have a breadcrumb for repeated
    HIBP outages without any credential exposure.
    """
    # This is NOT password storage (passwords are stored with bcrypt, see
    # hash_password). The Pwned Passwords range API requires the SHA-1 of
    # the password: GET https://api.pwnedpasswords.com/range/{first 5 hex}
    # (https://haveibeenpwned.com/API/v3#SearchingPwnedPasswordsByRange).
    # Only the 5-character prefix leaves the process; the suffix is
    # compared locally. usedforsecurity=False records that intent.
    # CodeQL py/weak-sensitive-data-hashing still reports this line; the
    # alert is dismissed as a false positive. Bandit: nosec B324.
    sha1 = (
        hashlib.sha1(password.encode("utf-8"), usedforsecurity=False)
        .hexdigest()
        .upper()
    )  # nosec B324
    prefix = sha1[:5]
    suffix = sha1[5:]

    try:
        resp = requests.get(
            f"{HIBP_API_URL}{prefix}",
            headers={
                "Add-Padding": "true",
                "User-Agent": _HIBP_USER_AGENT,
            },
            timeout=_HIBP_TIMEOUT,
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "HIBP check failed (%s); degrading open (password not blocked).",
            type(exc).__name__,
        )
        return None

    if resp.status_code != 200:
        logger.warning(
            "HIBP returned HTTP %s; degrading open (password not blocked).",
            resp.status_code,
        )
        return None

    # Response body: lines of "<SUFFIX>:<count>", separated by \r\n.
    for line in resp.text.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(":", 1)
        if len(parts) != 2:
            continue
        resp_suffix, count_str = parts
        if resp_suffix.upper() == suffix:
            try:
                return int(count_str)
            except ValueError:
                return 0

    return 0


def validate_password_strength(
    password: str,
    username: Optional[str] = None,
    check_breach: bool = True,
) -> list:
    """Return a list of policy-violation strings; empty list = OK.

    ``username`` (when provided) is used for the "must not equal username"
    check. Case-insensitive on both sides.

    ``check_breach`` (default ``True``) controls whether the HIBP k-anonymity
    API is called. Set to ``False`` in tests that do not want network I/O for
    unrelated password-policy paths. Production callers should leave it at the
    default so the breach check fires.

    Degrade-open policy: if HIBP is unreachable (``check_pwned`` returns
    ``None``), we log a WARNING and do NOT add a violation. Blocking the
    password-set because a third-party service is down would create a
    denial-of-service vector for password rotation. The built-in
    common-passwords tripwire and length floor still apply.
    """
    violations: list = []

    n = _password_min_length()
    if len(password) < n:
        violations.append(f"Password must be at least {n} characters long.")
    if len(password) > PASSWORD_MAX_LENGTH:
        violations.append(
            f"Password must be at most {PASSWORD_MAX_LENGTH} characters long."
        )

    lowered = password.lower()
    if lowered in _COMMON_PASSWORDS:
        violations.append("Password is in the list of common/leaked passwords.")

    if username and lowered == username.lower():
        violations.append("Password must not equal the username.")

    if check_breach:
        count = check_pwned(password)
        if count is None:
            # Network failure: degrade open - do not block the user.
            logger.warning(
                "HIBP breach check was unavailable during password validation; "
                "password accepted without breach confirmation (degrade open)."
            )
        elif count > 0:
            violations.append(
                f"Password appears in {count:,} known breaches; choose a different one."
            )

    return violations


def password_policy_description() -> str:
    """One-line human-readable summary of the active policy."""
    return (
        f"At least {_password_min_length()} characters, "
        f"at most {PASSWORD_MAX_LENGTH} characters, "
        f"not a common/leaked password, "
        f"not equal to the username, "
        f"and not in any known credential breach (HIBP)."
    )


# ============================================
# Self-service password recovery tokens
# ============================================

RECOVERY_TOKEN_EXPIRE_MINUTES = 30


def generate_recovery_token() -> tuple[str, str]:
    """Return (raw_token, sha256_hex_hash).

    The raw token is sent to the user by email. Only the hash is stored in
    the DB so a DB dump cannot be used to reset arbitrary accounts.
    """
    raw = secrets.token_urlsafe(32)
    h = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return raw, h


def hash_recovery_token(raw: str) -> str:
    """Return the SHA-256 hex digest of a raw recovery token."""
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def generate_setup_code() -> tuple[str, str]:
    """Return (raw_code, sha256_hex_hash) for the first-admin setup code.

    The raw code (128 bits from ``secrets.token_urlsafe``) is printed once to
    the backend log. Only the hash is stored.
    """
    raw = secrets.token_urlsafe(16)
    return raw, hashlib.sha256(raw.encode("utf-8")).hexdigest()


def verify_setup_code(raw: str, stored_hash: str) -> bool:
    """Constant-time check of a submitted setup code against its stored hash."""
    candidate = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return hmac.compare_digest(candidate.encode(), stored_hash.encode())


def verify_recovery_token(raw: str, stored_hash: str) -> bool:
    """Constant-time comparison of a submitted raw token against a stored hash."""
    candidate = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return hmac.compare_digest(candidate.encode(), stored_hash.encode())


def validate_password_policy(db, password: str, username: Optional[str] = None) -> list:
    """Check ``password`` against both the built-in rules and the org-level policy.

    Reads the ``OrganizationSettings`` singleton (id=1) to obtain the current
    operator-configured policy (min length, character-class requirements, etc.)
    and applies those rules in addition to the built-in HIBP / common-password
    checks that ``validate_password_strength`` always enforces.

    Args:
        db: SQLAlchemy session. May be None (policy config is skipped; built-in
            rules still apply - useful in test code that does not wire a DB).
        password: The candidate plaintext password.
        username: Optional caller username for the "must not equal username" check.

    Returns:
        A (possibly empty) list of violation-message strings. Empty means OK.
    """
    # Always run the base built-in checks (length floor, common passwords, HIBP).
    # check_breach=True: the HIBP k-anonymity call is always performed by the
    # production policy path. Tests that want to avoid real network I/O must
    # mock security.check_pwned (or pass db=None and mock at the call site).
    violations = validate_password_strength(
        password, username=username, check_breach=True
    )

    if db is None:
        return violations

    try:
        from netmapper.database import (
            OrganizationSettings,
        )  # late import avoids circular dep

        row = db.query(OrganizationSettings).filter_by(id=1).first()
    except Exception:  # noqa: BLE001
        logger.warning(
            "validate_password_policy: could not read OrganizationSettings; "
            "skipping org-level checks."
        )
        return violations

    if row is None:
        return violations

    # Org-configured minimum length overrides the env-var floor (if larger).
    org_min = row.password_min_length
    if org_min is not None and org_min > 8 and len(password) < org_min:
        # Avoid duplicating the base-check message when the base is already stricter.
        base_floor = _password_min_length()
        if org_min > base_floor:
            violations = [v for v in violations if "characters long" not in v]
            violations.append(
                f"Password must be at least {org_min} characters long (org policy)."
            )

    req_upper = row.password_require_uppercase
    if req_upper and not any(c.isupper() for c in password):
        violations.append("Password must contain at least one uppercase letter.")

    req_lower = row.password_require_lowercase
    if req_lower and not any(c.islower() for c in password):
        violations.append("Password must contain at least one lowercase letter.")

    req_digit = row.password_require_digit
    if req_digit and not any(c.isdigit() for c in password):
        violations.append("Password must contain at least one digit.")

    req_symbol = row.password_require_symbol
    if req_symbol and not any(not c.isalnum() for c in password):
        violations.append("Password must contain at least one symbol character.")

    return violations
