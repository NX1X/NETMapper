"""
auth.py - JWT auth router + FastAPI dependency.

Exposes:
  POST /auth/login   - exchange username/password for a bearer token
                       (OAuth2 password form OR JSON body)
  GET  /auth/me      - return the current user (PROTECTED; demonstrates the
                       get_current_user dependency end to end)

`get_current_user` is the reusable authentication dependency. The RBAC
layer builds `require_admin` on top of it and applies authentication to
the mutating endpoints listed in main.py. Read-only GET endpoints stay public
so the polling frontend and the unauthenticated read tests keep working.

Authorization model:
  - 401 = missing / invalid / expired token (keeps `WWW-Authenticate: Bearer`)
  - 403 = a valid token but the user lacks the required role
A user is "admin" when `role == "admin"` OR `is_superuser` is true.

Auth successes/failures and every protected mutation are logged at
INFO/WARNING as the audit path required by the production-readiness rules.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import sys
import threading
import time
import os
from collections import OrderedDict
from typing import Optional

from fastapi import (
    APIRouter,
    Cookie,
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Request,
    Response,
    status,
)
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import ConfigDict, Field

from netmapper.api_datetime import ApiModel as BaseModel
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy import or_, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import set_committed_value
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import JSONResponse

from datetime import (
    datetime,
    timedelta,
    timezone,
)  # revocation: stamp expires_at on revoked_tokens

import json

from netmapper.audit import REQUEST_API_TOKEN_ATTR, write_audit  # persistent audit log
from netmapper.database import (
    ApiToken,
    RevokedToken,
    SetupCode,
    User,
    UserTotpAttempt,
    get_db,
)
from netmapper.exceptions import APIError
from netmapper.redaction import log_safe
from netmapper.request_utils import _request_ip
from netmapper.security import (
    create_access_token,
    decode_access_token,
    generate_setup_code,
    hash_password,  # password change
    make_csrf_token,  # CSRF double-submit token
    password_policy_description,
    validate_password_policy,  # org-level password policy
    verify_password,
    verify_password_dummy,
    verify_setup_code,
)

from netmapper import settings_registry as _settings

logger = logging.getLogger(__name__)

# ============================================
# Cookie auth + CSRF configuration
# ============================================

# NETMAPPER_COOKIE_SECURE controls whether Set-Cookie carries the Secure flag.
# Default is True (production-safe). Set to "false" / "0" / "no" only in
# local http-only dev environments where the Secure flag would prevent cookies
# from being set over plain HTTP. Never disable in production.
ENV_COOKIE_SECURE = "NETMAPPER_COOKIE_SECURE"


def _cookie_secure() -> bool:
    """Resolve whether the Secure cookie flag should be emitted.

    Returns True unless NETMAPPER_COOKIE_SECURE is explicitly set to a
    falsy string ("false", "0", "no", case-insensitive). Any other value
    (including absent) keeps Secure enabled.
    """
    raw = os.environ.get(ENV_COOKIE_SECURE, "true").strip().lower()
    return raw not in ("false", "0", "no")


def _set_auth_cookies(
    response: Response, token: str, csrf_value: str, max_age: int
) -> None:
    """Set the two auth cookies on *response*.

    ``access_token`` - HttpOnly so JS cannot read the JWT (XSS protection).
    ``csrf_token``   - NOT HttpOnly so JS can read it to send as X-CSRF-Token.

    Both carry SameSite=Strict (primary CSRF defence) and the Secure flag
    unless NETMAPPER_COOKIE_SECURE=false (local HTTP dev escape hatch).
    """
    secure = _cookie_secure()
    response.set_cookie(
        key="access_token",
        value=token,
        httponly=True,
        secure=secure,
        samesite="strict",
        path="/",
        max_age=max_age,
    )
    response.set_cookie(
        key="csrf_token",
        value=csrf_value,
        httponly=False,  # JS must be able to read this for the double-submit
        secure=secure,
        samesite="strict",
        path="/",
        max_age=max_age,
    )


def _clear_auth_cookies(response: Response) -> None:
    """Expire both auth cookies (used by /auth/logout)."""
    for name in ("access_token", "csrf_token"):
        response.set_cookie(
            key=name,
            value="",
            httponly=(name == "access_token"),
            secure=_cookie_secure(),
            samesite="strict",
            path="/",
            max_age=0,
        )


# Login rate-limit configuration. The limit string follows slowapi/Limits syntax
# (e.g. ``5/minute``, ``100/hour``). Env override + a sane default match the
# .env.example contract; the default ("5/minute") lives in the settings
# registry (``login_rate_limit``). The default value is read at module-import
# time so a test that sets it via monkeypatch BEFORE import sees the override;
# tests that need a different limit per-test should call
# ``_reset_login_limiter()`` after changing the env var.
ENV_LOGIN_RATELIMIT = "NETMAPPER_LOGIN_RATELIMIT"


def _login_rate_limit() -> str:
    """Resolve the login limit: env, then Settings > Advanced, then default."""
    return _settings.get_str("login_rate_limit")


# A single in-process Limiter, keyed by remote IP. The login routes below
# reference this object via ``limiter.limit(...)`` decorators - the limiter is
# also attached to ``app.state.limiter`` in ``install_login_rate_limiter`` so
# slowapi's middleware/handler can find it.
#
# ``headers_enabled=False`` keeps slowapi from trying to inject X-RateLimit-*
# headers on the success path; doing so requires a ``response: Response``
# parameter on every limited handler and we'd rather keep the route signatures
# minimal. The Retry-After header on 429 responses is set explicitly in
# ``_rate_limit_exceeded_handler``.
#
# ``get_remote_address`` reads ``request.client.host`` only, never
# X-Forwarded-For. Behind a proxy, uvicorn sets that value from trusted
# proxy headers (``NETMAPPER_FORWARDED_ALLOW_IPS``), so each real client
# gets its own bucket. See ``netmapper.request_utils``.
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=[],
    headers_enabled=False,
)


# ============================================
# Per-account login back-off
# ============================================
#
# The IP limiter above does not stop a distributed guess against one
# account. This guard counts failed logins per submitted username (known or
# unknown, so it does not reveal which usernames exist). After
# ``_ACCOUNT_FAIL_THRESHOLD`` failures inside ``_ACCOUNT_FAIL_WINDOW_SECONDS``
# the username is locked for an exponential delay: 30 s, 60 s, 120 s, ...,
# capped at 15 minutes. A successful login clears the count.
#
# State is in-process memory, bounded to ``_ACCOUNT_TRACK_MAX`` usernames
# (oldest entries are dropped first). The backend runs one uvicorn worker,
# so one process sees every login. A restart clears the state, and an admin
# can clear one account with POST /admin/users/{user_id}/unlock.
#
# Trade-off: anyone who knows a username can keep that account locked by
# sending wrong passwords. The key is the exact submitted username, the same
# text the database lookup compares, so only that exact name counts.

_ACCOUNT_FAIL_THRESHOLD = 5
_ACCOUNT_FAIL_WINDOW_SECONDS = 15 * 60
_ACCOUNT_BASE_DELAY_SECONDS = 30
_ACCOUNT_MAX_DELAY_SECONDS = 15 * 60
_ACCOUNT_TRACK_MAX = 10_000


class _AccountLoginGuard:
    """Failed-login counter and exponential lock, keyed by username."""

    def __init__(self, clock=time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        # key -> (failure timestamps, locked_until)
        self._state: "OrderedDict[str, tuple[list[float], float]]" = OrderedDict()

    @staticmethod
    def _key(username: str) -> str:
        # The same text the login lookup compares (User.username == username,
        # exact, no strip, no lower-casing). A looser key would let "ADMIN "
        # lock the real "admin". A name longer than the lookup limit cannot
        # match a user; it is hashed so a stored key stays short.
        name = username or ""
        if len(name) <= LOGIN_USERNAME_MAX_LENGTH:
            return name
        return "sha256:" + hashlib.sha256(name.encode("utf-8")).hexdigest()

    def clear(self, username: str) -> bool:
        """Remove the failure count and lock of *username*.

        Returns True when there was something to remove. Used by the admin
        unlock endpoint and by a successful login.
        """
        with self._lock:
            return self._state.pop(self._key(username), None) is not None

    def retry_after(self, username: str) -> int:
        """Seconds until *username* may try again; 0 when it is not locked."""
        key = self._key(username)
        now = self._clock()
        with self._lock:
            entry = self._state.get(key)
            if entry is None:
                return 0
            remaining = entry[1] - now
        return int(remaining) + 1 if remaining > 0 else 0

    def record_failure(self, username: str) -> None:
        key = self._key(username)
        now = self._clock()
        with self._lock:
            failures, locked_until = self._state.pop(key, ([], 0.0))
            cutoff = now - _ACCOUNT_FAIL_WINDOW_SECONDS
            failures = [t for t in failures if t >= cutoff]
            failures.append(now)
            # Keep the list short; only the count inside the window matters.
            failures = failures[-(_ACCOUNT_FAIL_THRESHOLD * 4) :]
            over = len(failures) - _ACCOUNT_FAIL_THRESHOLD
            if over >= 0:
                delay = min(
                    _ACCOUNT_MAX_DELAY_SECONDS,
                    _ACCOUNT_BASE_DELAY_SECONDS * (2 ** min(over, 16)),
                )
                locked_until = now + delay
            self._state[key] = (failures, locked_until)
            while len(self._state) > _ACCOUNT_TRACK_MAX:
                self._state.popitem(last=False)

    def record_success(self, username: str) -> None:
        self.clear(username)

    def reset(self) -> None:
        with self._lock:
            self._state.clear()


account_login_guard = _AccountLoginGuard()


def reset_login_rate_limiter() -> None:
    """Reset the in-process Limiter storage so the next request starts fresh.

    Used by the pytest suite to keep tests deterministic - slowapi's memory
    storage is process-global so a successful login in one test would
    otherwise count against the next test's 5/minute budget. Also clears
    the per-account login back-off.
    """
    account_login_guard.reset()
    # Memory storage exposes a reset() that clears every key.
    try:
        limiter.reset()
    except Exception:  # noqa: BLE001 - best-effort, never break a test on this
        logger.debug(
            "reset_login_rate_limiter: limiter.reset() unavailable", exc_info=True
        )


def _rate_limit_exceeded_handler(request: Request, exc: Exception) -> JSONResponse:
    """Return HTTP 429 with a Retry-After header on rate-limit hits.

    slowapi ships its own ``_rate_limit_exceeded_handler`` but we wrap it so
    the JSON body shape stays inside what the FastAPI test suite already
    expects from an error response (``detail`` field) - and so an explicit
    ``Retry-After`` is set on every limited response.
    """
    # Starlette types every handler as taking ``Exception``; this one is only
    # ever registered for RateLimitExceeded.
    assert isinstance(exc, RateLimitExceeded)
    from netmapper.api_errors import error_body

    # ``exc.detail`` looks like ``"5 per 1 minute"``. The body carries the
    # shared ``code`` (rate_limited) and keeps the older ``error`` key.
    response = JSONResponse(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        content=error_body(
            f"Rate limit exceeded: {exc.detail}",
            "rate_limited",
            error="rate_limit_exceeded",
        ),
    )
    response.headers["Retry-After"] = str(_rate_limit_retry_after(request, exc))
    return response


def _rate_limit_retry_after(request: Request, exc: RateLimitExceeded) -> int:
    """Seconds until the exhausted rate-limit window resets.

    slowapi stores the limit that was hit and its storage key in
    ``request.state.view_rate_limit``. The limiter that counted the hit
    reports the window reset time. The login limiter and the API-token
    limiter keep separate storage, so both are asked and the later reset
    wins (a limiter that never saw the key reports "now"). Falls back to the
    window length of the limit, then to 60 seconds.
    """
    window: Optional[int] = None
    item = getattr(getattr(exc, "limit", None), "limit", None)
    if item is not None:
        try:
            window = int(item.get_expiry())
        except Exception:  # noqa: BLE001 - best effort only
            window = None
    best = 0
    view = getattr(request.state, "view_rate_limit", None)
    if view:
        now = time.time()
        for lim in (limiter, api_limiter):
            try:
                reset_at = lim.limiter.get_window_stats(view[0], *view[1])[0]
            except Exception:  # noqa: BLE001 - storage may not know the key
                continue
            best = max(best, int(reset_at - now) + 1)
    if best <= 0:
        best = window or 60
    if window:
        best = min(best, window)
    return max(1, best)


def install_login_rate_limiter(app: FastAPI) -> None:
    """Attach the Limiter + 429 handler to a FastAPI app.

    Called once from ``main.py`` during app construction so the login routes'
    ``@limiter.limit(...)`` decorators have somewhere to register. Idempotent
    on repeat calls (FastAPI's exception handler dict overwrites).
    """
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


# ============================================
# General API rate limit
# ============================================
#
# Separate from the strict login limiter above. Login stays 5/minute keyed by
# remote IP (cheap brute-force defense). The API limiter (``api_rate_limit``,
# default 120/minute) applies to requests that carry an API token, on every
# route: a verified token has its own bucket (``token:<id>``), so one agent
# cannot use up the budget of other tokens or of the people on the same
# host; any other bearer value counts per IP. Web sessions are not limited
# by it. See _ApiTokenRateLimitMiddleware.

ENV_API_RATELIMIT = "NETMAPPER_API_RATELIMIT"
# The default ("120/minute") lives in the settings registry (api_rate_limit).

# Substring patterns whose presence in request.url.path causes the key_func
# to return a path-scoped key. This is NOT an "exempt" mechanism (slowapi's
# default_limits still apply when key_func returns a non-empty key); it just
# keeps health-check storms from sharing the same bucket as real traffic so
# the noisy neighbour problem inside one container is localised.
_HEALTH_PATHS = frozenset({"/health", "/ready"})


def _api_rate_limit() -> str:
    """Resolve the configured API rate-limit string."""
    return _settings.get_str("api_rate_limit")


class _VerifiedApiTokenCache:
    """Maps the SHA-256 of a verified API token to its token id.

    The rate limiter runs before FastAPI resolves dependencies, so it cannot
    run the bcrypt check itself. ``_try_api_token_auth`` records each token
    that it verified; ``_api_key_func`` then keys later requests that carry
    the same token by its token id. Only a token that passed bcrypt gets
    an entry, so a made-up token can never open a fresh bucket: it stays
    in the per-IP bucket. A token that later fails auth (revoked, expired,
    rotated) is removed.

    Bounded LRU, process-local, like the slowapi counters. Holds digests,
    never token values. A digest of a 190-bit random token reveals nothing.
    """

    def __init__(self, max_entries: int = 4096) -> None:
        self._max = max_entries
        self._entries: OrderedDict[str, int] = OrderedDict()
        self._lock = threading.Lock()

    @staticmethod
    def digest(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def get(self, token: str) -> Optional[int]:
        key = self.digest(token)
        with self._lock:
            token_id = self._entries.get(key)
            if token_id is not None:
                self._entries.move_to_end(key)
            return token_id

    def remember(self, token: str, token_id: int) -> None:
        key = self.digest(token)
        with self._lock:
            self._entries[key] = token_id
            self._entries.move_to_end(key)
            while len(self._entries) > self._max:
                self._entries.popitem(last=False)

    def forget(self, token: str) -> None:
        with self._lock:
            self._entries.pop(self.digest(token), None)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


verified_api_tokens = _VerifiedApiTokenCache()


def _api_key_func(request: Request) -> str:
    """Per API token, per user, or per IP.

    * An API token that this process has verified before gets its own
      bucket, ``token:<id>``. So an agent with a token cannot use up the
      budget of the person who works from the same host, and two tokens do
      not share a budget. The first request of a token in each process is
      counted in the per-IP bucket, because the token is checked only
      after the limiter runs.
    * A login JWT in the Authorization header gets ``user:<username>``.
    * Everything else (cookie sessions, unknown tokens) gets
      ``ip:<address>``, unchanged.

    We cannot use ``Depends(get_current_user)`` because the limiter runs
    BEFORE FastAPI dependency resolution. A bad token falls through to the
    IP bucket so brute-force token guessing still gets rate-limited.
    """
    # Health-check paths get their own per-IP bucket so a docker healthcheck
    # storm cannot consume a real user's budget. Still rate-limited (would
    # only fire on a genuine flood), just isolated.
    if request.url.path in _HEALTH_PATHS:
        return f"health:{get_remote_address(request)}"

    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        token = auth[len("Bearer ") :]
        token_id = verified_api_tokens.get(token)
        if token_id is not None:
            return f"token:{token_id}"
        claims = decode_access_token(token)
        if claims:
            sub = claims.get("sub")
            if sub:
                return f"user:{sub}"
    return f"ip:{get_remote_address(request)}"


# default_limits is read at module-import time; tests that need a different
# limit per-test should set NETMAPPER_API_RATELIMIT BEFORE importing auth and
# then call reset_api_rate_limiter() between test cases.
api_limiter = Limiter(
    key_func=_api_key_func,
    default_limits=[_api_rate_limit()],
    # Surface X-RateLimit-Limit / X-RateLimit-Remaining / X-RateLimit-Reset
    # to clients for transparency. The login limiter has these disabled
    # because the response signature on slowapi-decorated routes doesn't
    # tolerate the extra Response injection cleanly; here we wire via the
    # middleware which handles the response inline.
    headers_enabled=True,
)


def reset_api_rate_limiter() -> None:
    """Drop the in-memory buckets so the next request starts fresh.

    Used by the pytest suite to keep tests deterministic. slowapi's memory
    storage is process-global so a request that exhausts the budget in one
    test would otherwise carry into the next. Also forgets the verified API
    tokens, so token ids from one test do not map to rows of the next.
    """
    verified_api_tokens.clear()
    try:
        api_limiter.reset()
    except Exception:  # noqa: BLE001 - best-effort
        logger.debug(
            "reset_api_rate_limiter: limiter.reset() unavailable", exc_info=True
        )


def _is_api_token_attempt(request: Request) -> bool:
    """True when the request carries a bearer value that is not a login JWT.

    That is an API token, valid or not. Cookie sessions, login JWTs sent as
    a bearer header and requests with no credentials return False.
    """
    if request.url.path in _HEALTH_PATHS:
        return False
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return False
    token = auth[len("Bearer ") :]
    if not token:
        return False
    if verified_api_tokens.get(token) is not None:
        return True
    return not decode_access_token(token)


class _ApiTokenRateLimitMiddleware(BaseHTTPMiddleware):
    """Apply ``api_limiter`` (``api_rate_limit``) to API-token requests.

    slowapi's own ``SlowAPIMiddleware`` reads ``app.state.limiter``, which
    is the login limiter with no default limit, so before this middleware
    the general API limit was never applied. This middleware applies ``api_limiter`` to
    requests that carry an API token, keyed by ``_api_key_func``: a
    verified token gets its own ``token:<id>`` bucket, any other bearer
    value (a guessed token, the first request of a token) the per-IP
    bucket. Web sessions and login JWTs are not limited here, as before.
    """

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        from slowapi.middleware import _find_route_handler, sync_check_limits

        if not api_limiter.enabled or not _is_api_token_attempt(request):
            return await call_next(request)
        handler = _find_route_handler(request.app.routes, request.scope)
        if handler is None:
            return await call_next(request)
        error_response, inject_headers = sync_check_limits(
            api_limiter, request, handler, request.app
        )
        if error_response is not None:
            return error_response
        response = await call_next(request)
        if inject_headers:
            response = api_limiter._inject_headers(
                response, request.state.view_rate_limit
            )
        return response


def install_api_rate_limiter(app: FastAPI) -> None:
    """Attach the API-token rate limit (``api_limiter``) to a FastAPI app.

    Called from main.py AFTER install_login_rate_limiter. The two limiters
    are independent in storage. See ``_ApiTokenRateLimitMiddleware`` for
    which requests count.
    """
    app.state.api_limiter = api_limiter
    app.add_middleware(_ApiTokenRateLimitMiddleware)
    # _rate_limit_exceeded_handler is registered by install_login_rate_limiter
    # already; SlowAPIMiddleware re-uses the same exception path for 429.
    # If install_login_rate_limiter was NOT called first, register here too.
    if not any(
        getattr(h, "__qualname__", "") == _rate_limit_exceeded_handler.__qualname__
        for h in app.exception_handlers.values()
    ):
        app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


router = APIRouter(prefix="/auth", tags=["auth"])

# auto_error=False so /auth/login can also accept a JSON body (the bearer
# scheme would otherwise 401 before the handler runs when no header is sent).
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/login", auto_error=False)


# ============================================
# Schemas
# ============================================


# Longest username a login request may carry. Longer input cannot match an
# account and is refused before any lookup.
LOGIN_USERNAME_MAX_LENGTH = 128
# Longest username text written to failed-login audit rows and logs.
AUDIT_USERNAME_MAX_LENGTH = 64
# Placeholder stored instead of the typed text when no such user exists:
# people sometimes paste a password into the username field.
UNKNOWN_USER_PLACEHOLDER = "<unknown user>"


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=LOGIN_USERNAME_MAX_LENGTH)
    password: str = Field(..., max_length=1024)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserResponse(BaseModel):
    id: int
    username: str
    role: str
    is_active: bool
    is_superuser: bool
    # Surfaced to the SPA so it can route the user to a "you must
    # change your password" screen on next render instead of trying to
    # load pages that the must_change_password gate will reject.
    must_change_password: bool = False
    # True for a service user: only API tokens act as this user.
    is_service_account: bool = False
    # Effective permission keys of the user's role. The SPA uses them only
    # to hide navigation it cannot use; every route still checks on its own.
    permissions: list[str] = Field(default_factory=list)

    model_config = ConfigDict(from_attributes=True)


class MeResponse(UserResponse):
    """Response of ``GET /auth/me``: the user plus how this request authenticated.

    ``auth_method`` is ``"session"`` for a login session (the cookie or the
    JWT bearer from ``/auth/login``) and ``"api_token"`` for a service-account
    API token. The ``token_*`` fields are set only for ``"api_token"`` and are
    null otherwise. They never carry the token value or its hash.
    """

    auth_method: str = "session"
    token_scopes: Optional[list[str]] = None
    token_id: Optional[int] = None
    token_name: Optional[str] = None
    token_expires_at: Optional[datetime] = None


class ChangePasswordRequest(BaseModel):
    """Payload for POST /auth/change-password."""

    old_password: str
    new_password: str


class TotpChallengeRequest(BaseModel):
    """Payload for POST /auth/login/totp."""

    totp_token: str
    code: str


class TotpLoginResponse(BaseModel):
    """Intermediate login response when 2FA is required."""

    login_state: str  # "totp_required"
    totp_token: str  # short-lived JWT; 5 min; claims sub=user_id, purpose="totp"


# Paths that bypass the must_change_password gate. A user with the
# flag set CAN still hit /auth/me (so the SPA can read its own state),
# POST /auth/change-password (so they can actually clear the flag),
# /auth/logout (so they can invalidate the bootstrap token), and their
# own /auth/login retry. Every other path returns 403 until the
# flag is cleared.
_MUST_CHANGE_PASSWORD_ALLOWLIST = frozenset(
    {
        "/auth/me",
        "/auth/change-password",
        "/auth/login",
        "/auth/login/json",
        "/auth/logout",
        "/auth/login/totp",  # TOTP challenge completion
    }
)


# ============================================
# Dependency
# ============================================

# HTTP methods that never change server state. A token without a write
# scope may call only these.
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# ``role`` claim values of purpose-bound JWTs that must never work as a
# session token. ``totp_challenge`` matches ``_TOTP_TOKEN_PURPOSE`` below.
_NON_SESSION_TOKEN_ROLES = frozenset({"totp_challenge"})


def _utcnow_naive() -> datetime:
    """Current UTC time without tzinfo, for the naive DateTime columns."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _epoch_seconds(value: datetime) -> float:
    """POSIX seconds for a DB datetime (naive values are UTC)."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.timestamp()


def _token_issued_after_cutoff(claims: dict, user: User) -> bool:
    """False when the token was issued before ``user.tokens_valid_after``."""
    cutoff = getattr(user, "tokens_valid_after", None)
    if cutoff is None:
        return True
    iat = claims.get("iat")
    if not isinstance(iat, (int, float)):
        return False
    return float(iat) >= _epoch_seconds(cutoff)


def revoke_user_sessions(user: User) -> None:
    """End every session of *user* that exists now.

    Sets ``tokens_valid_after`` to the current time, so every JWT issued
    before this call fails in ``get_current_user``. The caller commits. To
    keep the caller's own browser session, call ``issue_session_cookies``
    afterwards; the new token is issued after the cut-off.
    """
    user.tokens_valid_after = _utcnow_naive()


def issue_session_cookies(response: Response, user: User) -> str:
    """Issue a fresh access token + CSRF cookie pair for *user*.

    Returns the new access token. Used by the login paths and by handlers
    that revoke the user's sessions but keep the current one.
    """
    csrf_value = make_csrf_token()
    from netmapper.security import _access_token_expire_minutes

    expire_minutes = _access_token_expire_minutes()
    token = create_access_token(subject=user.username, role=user.role, csrf=csrf_value)
    _set_auth_cookies(response, token, csrf_value, max_age=expire_minutes * 60)
    return token


def token_scope_allows_write(scope: frozenset) -> bool:
    """Return True when an API token scope set permits state-changing calls.

    Core ``write`` grants the creator's full permissions. A fine-grained
    ``write:*`` scope registered by an edition plugin also passes this
    method gate; the plugin narrows it per endpoint with its own
    ``require_scope()`` dependency. Every other scope set (``read``, the
    ``read:*`` scopes, or an empty set from an invalid stored scope) is
    read-only.
    """
    return any(s == "write" or s.startswith("write:") for s in scope)


def _enforce_token_scope_method(request: Request) -> None:
    """Reject a state-changing request made with a read-only API token.

    Called once, from ``get_current_user``, right after an API token has
    authenticated. Cookie sessions and JWT bearers never reach this code.
    Raises 403 when the method is not in ``SAFE_METHODS`` and the token
    scope does not permit writes.
    """
    scope = getattr(request.state, "token_scope", None) or frozenset()
    if request.method.upper() in SAFE_METHODS or token_scope_allows_write(scope):
        return
    logger.warning(
        "Auth: read-only API token denied %s %s (scope=%r)",
        request.method,
        request.url.path,
        sorted(scope),
    )
    raise APIError(
        status.HTTP_403_FORBIDDEN,
        (
            "This API token has read-only scope. It may call only GET, HEAD "
            "and OPTIONS. Create a token with the 'write' scope to change data."
        ),
        code="insufficient_scope",
    )


# ``api_tokens.last_used_at`` is written at most once per this interval per
# token, so a busy script does not write the row on every request.
API_TOKEN_LAST_USED_INTERVAL = timedelta(seconds=60)


def _stamp_api_token_last_used(db: Session, token: ApiToken, now: datetime) -> None:
    """Persist ``token.last_used_at = now``, at most once per interval.

    The write runs on its own connection and commits there. It holds only
    this one UPDATE, so it never commits work of the request: the request
    session keeps its own transaction for the audit-on-commit flow, and a
    request that fails still rolls back all of its own writes. The UPDATE
    repeats the interval check in its WHERE clause, so parallel requests
    with the same token write the row once.

    A failed write is logged and ignored: a missing "last used" stamp must
    not refuse a valid token.
    """
    previous = token.last_used_at
    if previous is not None and now - previous < API_TOKEN_LAST_USED_INTERVAL:
        return
    cutoff = now - API_TOKEN_LAST_USED_INTERVAL
    try:
        with db.get_bind().engine.connect() as conn:
            conn.execute(
                update(ApiToken)
                .where(
                    ApiToken.id == token.id,
                    or_(
                        ApiToken.last_used_at.is_(None),
                        ApiToken.last_used_at < cutoff,
                    ),
                )
                .values(last_used_at=now)
            )
            conn.commit()
    except SQLAlchemyError:
        logger.warning(
            "Auth: could not store last_used_at for API token id=%d",
            token.id,
            exc_info=True,
        )
        return
    # Show the new value in this session without marking the row dirty, so
    # the request's own commit does not write it a second time.
    set_committed_value(token, "last_used_at", now)


def _try_api_token_auth(
    request: Request,
    bearer_token: str,
    db: Session,
) -> Optional[User]:
    """Attempt to authenticate a Bearer token as a service-account
    API token.

    Called only when the bearer token does NOT decode as a valid JWT (so the
    regular JWT path has already failed). This avoids a DB query on every
    normal JWT-authenticated request.

    Algorithm:
      1. Extract the prefix with ``api_tokens.lookup_prefix``: the first
         12 chars of a new ``nmt_`` token (after an offline checksum
         check), or the first 8 chars of a legacy token.
      2. Look up ApiToken rows by prefix (small set, typically one row).
      3. bcrypt-verify the full token against each candidate's token_hash.
      4. Check revoked_at is None AND (expires_at is None OR expires_at > now).
      5. Stamp last_used_at on the matching row (own connection, at most
         once per ``API_TOKEN_LAST_USED_INTERVAL``).
      6. Set request.state.token_scope to the frozenset of scopes.
      7. Return the owning User.

    Returns None if no matching, valid, unrevoked token is found.
    """
    from netmapper.api_tokens import effective_scope, lookup_prefix, verify_token

    # An ``nmt_`` token with a bad shape or checksum is rejected here, with
    # no database lookup, so its answer does not depend on stored rows.
    prefix = lookup_prefix(bearer_token)
    if prefix is None:
        return None

    now = datetime.now(timezone.utc).replace(tzinfo=None)  # naive parity with DB column

    candidates = db.query(ApiToken).filter(ApiToken.token_prefix == prefix).all()
    if not candidates:
        return None

    for candidate in candidates:
        # Skip revoked tokens.
        if candidate.revoked_at is not None:
            continue
        # Skip expired tokens.
        if candidate.expires_at is not None and candidate.expires_at <= now:
            continue
        # bcrypt verify.
        if not verify_token(bearer_token, candidate.token_hash):
            continue

        # Token is valid. Resolve the owning user.
        user = (
            db.query(User)
            .filter(
                User.id == candidate.user_id,
                User.is_active.is_(True),
            )
            .first()
        )
        if user is None:
            continue

        # Stamp last_used_at. A GET request never commits its session, so
        # the stamp is written on its own connection (at most once a minute).
        _stamp_api_token_last_used(db, candidate, now)

        # Attach the token's scope to the request state so require_scope()
        # can inspect it without another DB round-trip.
        try:
            request.state.token_scope = effective_scope(candidate.scope)
        except Exception:  # noqa: BLE001 - malformed scope should not crash auth
            request.state.token_scope = frozenset()
        # Non-secret token metadata for GET /auth/me. Never the token value
        # or its hash.
        request.state.api_token_name = candidate.name
        request.state.api_token_expires_at = candidate.expires_at
        request.state.api_token_id = candidate.id
        # Later requests with this token get their own rate-limit bucket.
        verified_api_tokens.remember(bearer_token, candidate.id)

        logger.info(
            "Auth: API token id=%d prefix=%r authenticated user=%r",
            candidate.id,
            prefix,
            user.username,
        )
        return user

    return None


def get_current_user(
    request: Request,
    bearer_token: Optional[str] = Depends(oauth2_scheme),
    cookie_token: Optional[str] = Cookie(default=None, alias="access_token"),
    db: Session = Depends(get_db),
) -> User:
    """
    Resolve the authenticated user from a cookie OR a Bearer token.

    Token source precedence: cookie wins if both are present (we are
    migrating toward cookies; Bearer is kept for the transition period and
    for non-browser API clients). When both are present but decode to
    different users, a WARNING is emitted - that is a misconfiguration
    signal (e.g. a script carrying a stale Authorization header while a
    newer cookie is also in scope).

    If the Bearer token does not decode as a valid JWT, it is
    tried as a service-account API token (see _try_api_token_auth). On
    success, ``request.state.token_scope`` is set to a frozenset of
    permitted scopes for use by ``require_scope()`` dependencies, and a
    token without a write scope is limited to GET / HEAD / OPTIONS (see
    ``_enforce_token_scope_method``). It still needs the creator's RBAC
    permission for the route.

    Raises 401 if the resolved token is missing/invalid/expired or the user
    no longer exists / is inactive.

    When the resolved user has ``must_change_password=True``, every
    path EXCEPT those in ``_MUST_CHANGE_PASSWORD_ALLOWLIST`` returns 403
    so the bootstrapped admin cannot do anything else until they rotate
    their password.
    """
    credentials_exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    # Ensure token_scope starts as None (cookie-session default).
    request.state.token_scope = None
    request.state.api_token_name = None
    request.state.api_token_expires_at = None
    request.state.api_token_id = None
    # How this request authenticated: "cookie", "bearer" (a login JWT in the
    # Authorization header) or "api_token". Set just before a successful
    # return; read by require_cookie_session().
    request.state.auth_source = None

    # --- token resolution with cookie-wins precedence ---
    token: Optional[str] = None
    if cookie_token:
        token = cookie_token
        # Both present? Warn if they resolve to different subjects.
        if bearer_token and bearer_token != cookie_token:
            cookie_claims = decode_access_token(cookie_token) or {}
            bearer_claims = decode_access_token(bearer_token) or {}
            if cookie_claims.get("sub") != bearer_claims.get("sub"):
                logger.warning(
                    "Auth: both cookie and Bearer token present but they "
                    "identify different subjects (cookie=%r, bearer=%r). "
                    "Using cookie. This is a misconfiguration signal.",
                    cookie_claims.get("sub"),
                    bearer_claims.get("sub"),
                )
    elif bearer_token:
        token = bearer_token

    if not token:
        raise credentials_exc

    claims = decode_access_token(token)
    if not claims:
        # JWT decode failed. Try it as a service-account API token.
        if bearer_token and token == bearer_token:
            api_user = _try_api_token_auth(request, bearer_token, db)
            if api_user is not None:
                # API token auth succeeded. Skip must_change_password check
                # for service accounts (they have no interactive password).
                # Audit rows written with actor=api_user name the token.
                setattr(api_user, REQUEST_API_TOKEN_ATTR, request.state.api_token_id)
                _enforce_token_scope_method(request)
                request.state.auth_source = "api_token"
                return api_user
            verified_api_tokens.forget(bearer_token)
        raise credentials_exc

    # Purpose-bound tokens (the TOTP challenge token) are not sessions. Their
    # ``sub`` is a user id, so without this check a challenge token would
    # authenticate as a user whose username equals that number.
    if claims.get("role") in _NON_SESSION_TOKEN_ROLES:
        logger.warning("Auth: purpose-bound token presented as a session; rejected")
        raise credentials_exc

    username = claims.get("sub")
    if not username:
        raise credentials_exc

    # Revocation lookup. The token survived signature + exp checks;
    # now confirm it has not been logged-out / admin-revoked. Tokens
    # issued before revocation support do not carry a `jti` claim - we treat that as
    # "not revoked" so existing sessions stay valid across the upgrade
    # boundary (they will be replaced organically at the next login).
    jti = claims.get("jti")
    if jti:
        revoked = db.query(RevokedToken).filter(RevokedToken.jti == jti).first()
        if revoked is not None:
            logger.info(
                "Auth: token for username=%r rejected (revoked at %s, reason=%r)",
                username,
                revoked.revoked_at,
                revoked.reason,
            )
            raise credentials_exc

    user = db.query(User).filter(User.username == username).first()
    if user is None or not user.is_active:
        logger.warning(
            "Auth: token for username=%r rejected (missing/inactive user)",
            username,
        )
        raise credentials_exc
    # A service user never holds a session. The login paths refuse it, so a
    # session token for one can only be forged or left from before the user
    # became a service user; refuse it either way.
    if getattr(user, "is_service_account", False):
        logger.warning(
            "Auth: session token for service user %r rejected", log_safe(username)
        )
        raise credentials_exc
    # The same User object can be reused across requests in one session
    # (the tests share one); clear a token id left by an earlier request.
    setattr(user, REQUEST_API_TOKEN_ATTR, None)

    # Session cut-off: reject tokens issued before the user's last password
    # change, password reset, role change or 2FA change.
    if not _token_issued_after_cutoff(claims, user):
        logger.info(
            "Auth: token for username=%r rejected (issued before session cut-off)",
            username,
        )
        raise credentials_exc

    # Enforce password rotation for users still in the bootstrap
    # state. The allowlist lets the user inspect themselves and run the
    # change-password flow; everything else 403s with an actionable
    # message until ``must_change_password`` flips False.
    if (
        getattr(user, "must_change_password", False)
        and request.url.path not in _MUST_CHANGE_PASSWORD_ALLOWLIST
    ):
        logger.info(
            "Auth: user %r blocked at %s by must_change_password gate",
            user.username,
            request.url.path,
        )
        raise APIError(
            status.HTTP_403_FORBIDDEN,
            (
                "Password change required. POST /auth/change-password "
                "with {old_password, new_password} before using any other "
                "endpoint."
            ),
            code="password_change_required",
        )

    request.state.auth_source = (
        "cookie" if cookie_token and token == cookie_token else "bearer"
    )
    return user


#: 403 details for credential and privilege routes reached without a cookie
#: session (API tokens, users, roles, 2FA). See require_cookie_session.
API_TOKEN_SELF_MANAGEMENT_DENIED = (
    "API tokens cannot manage API tokens, users, roles or two-factor "
    "authentication. This route needs a signed-in session cookie from "
    "/auth/login. Sign in and send the request with that session instead."
)
COOKIE_SESSION_REQUIRED = (
    "This route needs a signed-in session cookie from /auth/login. A token "
    "in the Authorization header is not accepted here. Send the request "
    "with the session cookie (and the X-CSRF-Token header) instead."
)


def require_cookie_session(
    request: Request,
    current_user: User = Depends(get_current_user),
) -> User:
    """Dependency: allow only requests authenticated by a cookie session.

    Used on every route that grants credentials or privileges: API token
    management (``/admin/api-tokens``), user create, update, delete,
    password reset, unlock, forced rotation and role assignment
    (``/admin/users...``), the 2FA changes (``/me/2fa/*`` POST routes) and
    custom role changes (edition plugins). A leaked API token therefore
    cannot mint a new token, create an admin with a known password, or
    change 2FA, and so cannot keep access after it is revoked. A request
    authenticated with an API token, or with a login JWT sent as a bearer
    header, gets 403. Read routes (``GET /admin/users`` and so on) do not
    use this dependency.

    ``require_csrf`` skips its check when an Authorization header is present,
    even if the cookie is what authenticated. Here the cookie always is, so
    a state-changing request must pass the CSRF double-submit check too.
    """
    source = getattr(request.state, "auth_source", None)
    if source == "cookie":
        if request.method.upper() not in SAFE_METHODS:
            csrf_cookie = request.cookies.get("csrf_token") or ""
            csrf_header = request.headers.get("X-CSRF-Token") or ""
            if not csrf_cookie or not hmac.compare_digest(
                csrf_cookie.encode("utf-8"), csrf_header.encode("utf-8")
            ):
                raise APIError(
                    status.HTTP_403_FORBIDDEN,
                    "csrf token missing or mismatch",
                    code="csrf_failed",
                )
        return current_user
    logger.warning(
        "Auth: %s request for user %s denied at %s %s: credential and "
        "privilege routes need a cookie session",
        source or "unknown",
        log_safe(current_user.username),
        request.method,
        log_safe(request.url.path),
    )
    raise APIError(
        status.HTTP_403_FORBIDDEN,
        (
            API_TOKEN_SELF_MANAGEMENT_DENIED
            if source == "api_token"
            else COOKIE_SESSION_REQUIRED
        ),
        code="session_required",
    )


TOKEN_WRITE_SCOPE_REQUIRED = (
    "This route starts an active network probe from the NETMapper host. An "
    "API token needs the 'write' scope (or a 'write:*' scope) for it, even "
    "for GET. A web session needs only the tools:run permission."
)


def require_token_write_scope(
    request: Request,
    current_user: User = Depends(get_current_user),
) -> User:
    """Dependency: an API token caller needs a write scope; sessions pass.

    For GET routes that have side effects outside NETMapper, such as the
    ``/tools/*`` probes (ping, traceroute, port scan, MTU, DNS). The method
    check in ``get_current_user`` lets a ``read`` token call any GET route,
    so these routes add this dependency. A cookie session or a login JWT is
    not changed: the route's own permission check (``tools:run``) decides.
    """
    if getattr(request.state, "auth_source", None) != "api_token":
        return current_user
    scope = getattr(request.state, "token_scope", None) or frozenset()
    if token_scope_allows_write(scope):
        return current_user
    logger.warning(
        "Auth: read-only API token denied active probe %s %s (scope=%r)",
        request.method,
        log_safe(request.url.path),
        sorted(scope),
    )
    raise APIError(
        status.HTTP_403_FORBIDDEN,
        TOKEN_WRITE_SCOPE_REQUIRED,
        code="insufficient_scope",
    )


def _is_admin(user: User) -> bool:
    """A user is admin when role == 'admin' OR the is_superuser flag is set."""
    return user.role == "admin" or bool(user.is_superuser)


def require_role(*allowed_roles: str):
    """Build a dependency that requires the authenticated user to hold one of
    `allowed_roles` (or be a superuser, which is always allowed).

    Returns 401 (via get_current_user) when there is no valid token and 403
    when the token is valid but the role is insufficient. The 403 path is
    audit-logged so an authorization denial is traceable to a username.
    """

    def _dependency(current_user: User = Depends(get_current_user)) -> User:
        if bool(current_user.is_superuser) or current_user.role in allowed_roles:
            return current_user
        logger.warning(
            "Authz: user %r (role=%r) denied - requires one of %r",
            current_user.username,
            current_user.role,
            allowed_roles,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions",
        )

    return _dependency


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    """Dependency: require an admin (role == 'admin' or is_superuser).

    401 when unauthenticated/expired, 403 when authenticated but not admin.
    Apply with `Depends(require_admin)` on admin-only mutating routes.
    """
    if _is_admin(current_user):
        return current_user
    logger.warning(
        "Authz: user %r (role=%r) denied - admin required",
        current_user.username,
        current_user.role,
    )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Insufficient permissions",
    )


# ============================================
# Advanced RBAC - permission checks
# ============================================


def user_has_permission(user: User, permission_key: str, db: Session) -> bool:
    """Return True when *user* holds *permission_key* via their current role.

    Resolution order:
    1. Superuser / admin short-circuit: always True (backwards compat).
    2. Look up the user's ``role_obj`` (loaded via joined load on the User
       model, so typically no extra query).  If the role has an explicit
       permission set, check membership.
    3. Fallback to the legacy string-role map in ``permissions.py`` so
       pre-0031 users (where role_id is NULL) keep working.

    The result is cached on ``db.info["_perm_cache"]`` keyed by
    ``(user.id, permission_key)`` so multiple ``require_permission`` deps in
    a single request only resolve once per key.
    """
    # Cache on the session's .info dict - one dict per request because we
    # use a per-request session (Depends(get_db) yields a new session each
    # time). This avoids repeated attribute traversal for stacked deps.
    cache = db.info.setdefault("_perm_cache", {})
    cache_key = (user.id, permission_key)
    if cache_key in cache:
        return cache[cache_key]

    # Superuser always wins.
    if bool(user.is_superuser) or user.role == "admin":
        cache[cache_key] = True
        return True

    # Try the new role_obj path first. ``role`` (the string) is the source
    # of truth: if ``role_id`` still points at another role (a write path
    # forgot to update it), resolve the role by name instead of trusting
    # the stale object, so a demoted user cannot keep the old rights.
    role_obj = getattr(user, "role_obj", None)
    if role_obj is not None and role_obj.name != user.role:
        from netmapper.database import Role

        logger.warning(
            "Authz: user %r role_id points at %r but role is %r; using role",
            user.username,
            role_obj.name,
            user.role,
        )
        role_obj = db.query(Role).filter(Role.name == user.role).first()
    if role_obj is not None:
        result = permission_key in role_obj.permission_keys
        cache[cache_key] = result
        return result

    # Legacy fallback: derive from the string role using the static map.
    from netmapper.permissions import (
        OPERATOR_PERMISSIONS,
        VIEWER_PERMISSIONS,
    )

    legacy_map: dict[str, list[str]] = {
        "operator": OPERATOR_PERMISSIONS,
        "viewer": VIEWER_PERMISSIONS,
    }
    allowed = legacy_map.get(user.role, [])
    result = permission_key in allowed
    cache[cache_key] = result
    return result


def require_permission(permission_key: str):
    """Build a dependency that checks whether the current user holds
    ``permission_key``.

    Usage::

        @app.get("/switches", dependencies=[Depends(require_permission("switches:read"))])

    Returns the authenticated user on success (same contract as
    ``require_admin``), raises HTTP 403 on a permission miss.

    The check is cached per-request so stacking multiple ``require_permission``
    deps does not multiply DB round-trips.
    """

    def _dep(
        request: Request,
        user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> User:
        if user_has_permission(user, permission_key, db):
            return user
        logger.warning(
            "Authz: user %r (role=%r) denied - missing permission %r",
            user.username,
            user.role,
            permission_key,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Missing permission: {permission_key}",
        )

    return _dep


def require_csrf(
    request: Request,
    csrf_cookie: Optional[str] = Cookie(default=None, alias="csrf_token"),
    x_csrf_token: Optional[str] = Header(default=None, alias="X-CSRF-Token"),
) -> None:
    """Dependency: enforce the CSRF double-submit check.

    This dependency MUST be applied to every mutating endpoint (POST, PUT,
    PATCH, DELETE) that uses cookie-based authentication.

    Design notes:
    - SameSite=Strict on the cookie is the PRIMARY defence. A cross-site POST
      from a third-party origin will never include the cookie, so the endpoint
      is already safe before this check runs.
    - This token is defense-in-depth for non-SameSite browsers and proxies.
    - The check is SKIPPED when the request carries an Authorization: Bearer
      header. Bearer tokens are not cookie-derived so they cannot be CSRF'd;
      requiring a CSRF header from API scripts / curl would just be friction.
    - The check is ALSO SKIPPED when there is no access_token cookie present.
      An unauthenticated request cannot be CSRF'd (the attacker cannot force
      the victim's browser to carry a session that does not exist). The auth
      dependency on the route will reject it with 401 as designed.
    - Token comparison uses hmac.compare_digest (constant-time) to avoid
      timing oracle leaks on the comparison itself.

    Returns None on success (FastAPI ignores the return value). Raises 403
    when the CSRF header is missing or does not match the cookie.
    """
    # Bypass: Bearer-only requests are not CSRF-attackable.
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return

    # Bypass: no cookie session present -> unauthenticated request.
    # Let the auth dependency handle it (returns 401, not 403).
    if not csrf_cookie:
        return

    # Cookie session is present: enforce the double-submit check.
    if not x_csrf_token:
        raise APIError(
            status.HTTP_403_FORBIDDEN,
            "csrf token missing or mismatch",
            code="csrf_failed",
        )

    # Constant-time comparison to prevent timing-based discovery of valid tokens.
    if not hmac.compare_digest(csrf_cookie, x_csrf_token):
        raise APIError(
            status.HTTP_403_FORBIDDEN,
            "csrf token missing or mismatch",
            code="csrf_failed",
        )


# ============================================
# Helpers
# ============================================


def _authenticate(
    db: Session,
    username: str,
    password: str,
    request_ip: Optional[str] = None,
) -> User:
    """Look up + verify a user, or raise a generic 401.

    The same generic message is returned for unknown user / wrong password /
    inactive account so the response does not reveal which usernames exist.

    A failed authentication writes an ``auth.login.failure`` AuditLog
    row whose ``actor_id`` is NULL (we will not bind a row id even if the
    user happens to exist - the request failed, no real session was
    created). ``actor_username`` is the account name, cut to
    ``AUDIT_USERNAME_MAX_LENGTH`` characters, when the account exists, and
    ``UNKNOWN_USER_PLACEHOLDER`` when it does not: the typed text is not
    stored, because people paste passwords into the username field. The
    row is committed BEFORE we raise the 401 so the failure trail survives
    even when the request handler returns an error response (which
    otherwise would not have committed the session).

    Per-account back-off: after repeated failures for one username the
    request is refused with 429 before any password check (see
    ``_AccountLoginGuard``). Unknown usernames back off the same way.

    Timing: an unknown username still costs one bcrypt verify (against a
    dummy hash), so response time does not reveal whether it exists.
    """
    retry_after = account_login_guard.retry_after(username)
    if retry_after > 0:
        logger.warning(
            "Auth: login refused, account back-off active (%d s left)", retry_after
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                "Too many failed sign-in attempts for this account. "
                f"Try again in {retry_after} seconds."
            ),
            headers={"Retry-After": str(retry_after)},
        )

    user: Optional[User] = None
    if len(username) <= LOGIN_USERNAME_MAX_LENGTH:
        user = db.query(User).filter(User.username == username).first()

    # password_ok is read first in the check below, so its False default
    # is the value used for an unknown username (no dead store).
    password_ok = False
    if user is None:
        verify_password_dummy(password)
    else:
        password_ok = verify_password(password, user.hashed_password)

    # A service user cannot sign in (it only owns API tokens). Its password
    # is unknown anyway; this check does not depend on that.
    if (
        not password_ok
        or user is None
        or not user.is_active
        or getattr(user, "is_service_account", False)
    ):
        account_login_guard.record_failure(username)
        audit_username = (
            user.username[:AUDIT_USERNAME_MAX_LENGTH]
            if user is not None
            else UNKNOWN_USER_PLACEHOLDER
        )
        logger.warning("Auth: failed login attempt for username=%r", audit_username)
        # Persistent audit-log entry for the failed attempt. We commit
        # explicitly because the wrapping endpoint is about to raise (and
        # thus will not commit). The audit row is the only side-effect of
        # this transaction so a separate commit here is safe.
        try:
            write_audit(
                db,
                actor=None,
                actor_username=audit_username,
                action="auth.login.failure",
                target_type=None,
                target_id=None,
                context=None,
                request_ip=request_ip,
            )
            db.commit()
        except Exception:  # noqa: BLE001 - audit must never gate the 401
            logger.warning(
                "Auth: failed-login audit row could not be persisted",
                exc_info=True,
            )
            db.rollback()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    account_login_guard.record_success(username)
    return user


# ============================================
# Routes
# ============================================


def _client_ip(request: Request) -> Optional[str]:
    """Client IP for AuditLog rows: ``request.client.host``.

    Never reads X-Forwarded-For. Behind a reverse proxy, uvicorn sets
    ``request.client`` from trusted proxy headers only (see
    ``netmapper.request_utils``). Tests using TestClient get ``"testclient"``.
    """
    return _request_ip(request)


# ============================================
# TOTP helpers (shared by both login variants + /auth/login/totp)
# ============================================

_TOTP_TOKEN_PURPOSE = "totp_challenge"
_TOTP_TOKEN_EXPIRE_MINUTES = 5


def _issue_totp_token(user_id: int) -> str:
    """Issue a short-lived JWT that authorises the TOTP challenge step.

    Claims: sub=<user_id as str>, purpose="totp_challenge", exp=+5min, jti=nonce.
    The ``purpose`` claim prevents a full access token from being replayed
    as a TOTP token and vice versa. ``sub`` carries the integer user id (not
    username) so the challenge endpoint can look up the user directly without
    exposing the username in the intermediate token.
    """
    return create_access_token(
        subject=str(user_id),
        role=_TOTP_TOKEN_PURPOSE,
        expires_minutes=_TOTP_TOKEN_EXPIRE_MINUTES,
    )


def _decode_totp_token(token: str) -> Optional[dict]:
    """Decode and validate a TOTP challenge token.

    Returns the claims dict if the token is valid, unexpired, AND carries the
    ``purpose=totp_challenge`` claim. Returns None otherwise so the caller
    raises 401.
    """
    claims = decode_access_token(token)
    if not claims:
        return None
    if claims.get("role") != _TOTP_TOKEN_PURPOSE:
        return None
    return claims


def _record_totp_attempt(db: Session, user_id: int, success: bool) -> None:
    """Append a UserTotpAttempt row to the session (not committed here)."""
    row = UserTotpAttempt(user_id=user_id, success=success)
    db.add(row)
    db.flush()


def _count_recent_failures(db: Session, user_id: int, window_minutes: int = 5) -> int:
    """Count failed TOTP attempts for user_id in the last ``window_minutes``."""
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=window_minutes)).replace(
        tzinfo=None
    )  # naive parity with DB column
    return (
        db.query(UserTotpAttempt)
        .filter(
            UserTotpAttempt.user_id == user_id,
            UserTotpAttempt.success.is_(False),
            UserTotpAttempt.created_at >= cutoff,
        )
        .count()
    )


def _complete_login(
    db: Session,
    response: Response,
    user: User,
    ip: Optional[str],
    variant: str,
) -> TokenResponse:
    """Issue access cookie + CSRF token and write the success audit row.

    Extracted into a helper so both the direct-login path (no 2FA) and the
    TOTP-challenge completion path share identical session-finalisation logic.

    Refuses a service user with the generic 401, as a last guard for every
    login path (form, JSON, TOTP, bootstrap).
    """
    if getattr(user, "is_service_account", False):
        logger.warning(
            "Auth: login refused for service user %r (%s)",
            log_safe(user.username),
            variant,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    setattr(user, REQUEST_API_TOKEN_ATTR, None)
    token = issue_session_cookies(response, user)

    user.last_login_at = datetime.now(timezone.utc).replace(tzinfo=None)
    logger.info("Auth: user %r logged in successfully (%s)", user.username, variant)
    write_audit(
        db,
        actor=user,
        action="auth.login.success",
        target_type=None,
        target_id=None,
        context={"variant": variant},
        request_ip=ip,
    )
    db.commit()
    return TokenResponse(access_token=token)


@router.post("/login", response_model=TokenResponse)
@limiter.limit(_login_rate_limit)
def login(
    request: Request,  # required positional arg for slowapi key_func
    response: Response,  # needed to set cookies on the response
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    """
    Exchange username + password for a JWT bearer token.

    Accepts the OAuth2 password form (used by Swagger's Authorize button and
    the test suite). Returns 401 on unknown user, wrong password, or inactive
    account with a single generic message.

    When the user has ``totp_enabled=True``, this endpoint returns
    a partial-login response instead of a full access token:
      ``{login_state: "totp_required", totp_token: <5-min JWT>}``
    The caller must then POST ``/auth/login/totp`` with the totp_token + TOTP
    code to complete authentication.

    It ALSO sets two cookies on success so the SPA can switch to the
    cookie+CSRF flow without a simultaneous deploy:
      - ``access_token``  HttpOnly, Secure, SameSite=Strict (XSS-safe)
      - ``csrf_token``    NOT HttpOnly so JS can read it for X-CSRF-Token
    The JSON body (``access_token``, ``token_type``) is still returned so
    existing Bearer clients keep working during the transition.

    Rate-limited per remote IP via ``NETMAPPER_LOGIN_RATELIMIT`` (default
    ``5/minute``). The 6th request inside the window returns HTTP 429 with a
    ``Retry-After`` header.

    Writes ``auth.login.success`` (or ``auth.login.failure`` via
    ``_authenticate``) to the persistent AuditLog.
    """
    ip = _client_ip(request)
    user = _authenticate(db, form_data.username, form_data.password, request_ip=ip)

    # TOTP gate - return partial-login token if 2FA is required.
    if getattr(user, "totp_enabled", False):
        totp_token = _issue_totp_token(user.id)
        logger.info(
            "Auth: user %r password OK; 2FA required (form login)", user.username
        )
        # Return JSON with login_state; the SPA/client must complete via
        # POST /auth/login/totp. We return HTTP 200 (not 401/403) so the
        # frontend can read the body and redirect to the TOTP challenge UI.
        from fastapi.responses import JSONResponse as _JSONResponse

        return _JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "login_state": "totp_required",
                "totp_token": totp_token,
            },
        )

    return _complete_login(db, response, user, ip, variant="form")


@router.post("/login/json", response_model=TokenResponse)
@limiter.limit(_login_rate_limit)
def login_json(
    request: Request,  # required positional arg for slowapi key_func
    response: Response,  # needed to set cookies on the response
    payload: LoginRequest,
    db: Session = Depends(get_db),
):
    """JSON-body variant of /auth/login for non-form API clients.

    Same cookie-setting behaviour as ``/auth/login``.
    Rate-limited identically to ``/auth/login``.
    Writes ``auth.login.success`` / ``auth.login.failure`` to AuditLog.
    Same TOTP gate as the form endpoint.
    """
    ip = _client_ip(request)
    user = _authenticate(db, payload.username, payload.password, request_ip=ip)

    # TOTP gate.
    if getattr(user, "totp_enabled", False):
        totp_token = _issue_totp_token(user.id)
        logger.info(
            "Auth: user %r password OK; 2FA required (json login)", user.username
        )
        from fastapi.responses import JSONResponse as _JSONResponse

        return _JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "login_state": "totp_required",
                "totp_token": totp_token,
            },
        )

    return _complete_login(db, response, user, ip, variant="json")


# ============================================
# First-run bootstrap
# ============================================
#
# NETMapper deploys with an empty database - alembic upgrade head creates the
# schema but no users. Without a way to create the first admin at run-time,
# operators had to shell into the container or run a seed script. That gap
# also broke Playwright E2E in CI (see .github/workflows/e2e.yml).
#
# Bootstrap works like this:
#   - GET /auth/bootstrap-status   returns {"needs_bootstrap": true|false}
#     based on whether ANY user row exists. Unauthenticated and safe to
#     call at any time (the frontend polls it on the Login page).
#   - POST /auth/bootstrap         creates the first admin user + sets the
#     usual login cookies + returns the same TokenResponse as /auth/login.
#     Refuses (409) once any user exists so it can never be used to add
#     a rogue admin post-bootstrap.
#
# Setup code: the first caller must also prove access to the backend log.
# At every startup while no user exists, ``announce_setup_code`` writes a
# fresh one-time code (only its SHA-256 hash goes to the ``setup_codes``
# table) and prints one line ``NETMAPPER SETUP CODE: <code>`` to stderr.
# Operators read it with ``docker compose logs backend | grep "SETUP CODE"``.
# POST /auth/bootstrap compares the code in constant time and deletes the
# row on success, so the code works once. A restart while no user exists
# replaces the code. ``netmapper.create_admin`` (CLI) needs no code.
#
# Atomicity: the handler takes a process lock and, on Postgres, locks the
# ``setup_codes`` row with SELECT ... FOR UPDATE before it checks that no
# user exists. A second concurrent call waits, then finds the row gone and
# a user present, and gets 409. SQLite ignores FOR UPDATE; there the
# process lock serialises the calls (tests and single-process dev only).

SETUP_CODE_LOG_PREFIX = "NETMAPPER SETUP CODE:"
_bootstrap_lock = threading.Lock()


class BootstrapStatus(BaseModel):
    """Response for GET /auth/bootstrap-status."""

    model_config = ConfigDict(from_attributes=True)

    needs_bootstrap: bool


class BootstrapRequest(BaseModel):
    """Payload for POST /auth/bootstrap."""

    model_config = ConfigDict(from_attributes=True)

    username: str = Field(..., max_length=256)
    password: str = Field(..., max_length=1024)
    # One-time code printed to the backend log at startup. Optional in the
    # schema so a missing code gets the same 403 as a wrong one.
    setup_code: Optional[str] = Field(default=None, max_length=128)


def rotate_setup_code(db: Session) -> Optional[str]:
    """Replace the first-admin setup code and return the new raw code.

    Returns None, and deletes any stored code, when a user already exists.
    Only the hash is stored. The caller decides how to show the raw code.
    """
    if db.query(User).count() > 0:
        db.query(SetupCode).delete()
        db.commit()
        return None
    raw, code_hash = generate_setup_code()
    row = db.get(SetupCode, 1)
    if row is None:
        db.add(SetupCode(id=1, code_hash=code_hash, created_at=_utcnow_naive()))
    else:
        row.code_hash = code_hash
        row.created_at = _utcnow_naive()
    db.commit()
    return raw


def announce_setup_code(session_factory) -> Optional[str]:
    """Startup hook: rotate the setup code and print it when no user exists.

    Prints exactly one line that starts with ``NETMAPPER SETUP CODE:`` to
    stderr, so ``docker compose logs backend | grep "SETUP CODE"`` finds it.
    Never raises: a database problem here must not stop the backend.
    Returns the raw code (for tests), or None.
    """
    try:
        with session_factory() as db:
            code = rotate_setup_code(db)
    except Exception:  # noqa: BLE001 - startup must continue
        logger.warning(
            "Bootstrap: could not create the first-admin setup code", exc_info=True
        )
        return None
    if code is None:
        return None
    # print(), not a logger: redaction.RedactingFilter masks "SETUP CODE:
    # <code>" in log records, and the operator must see the real code here.
    print(f"{SETUP_CODE_LOG_PREFIX} {code}", file=sys.stderr, flush=True)
    # This line must not contain SETUP_CODE_LOG_PREFIX: operators and
    # install.sh read the code with `grep "SETUP CODE"`, and a second match
    # here would hide the real code line.
    logger.warning(
        "Bootstrap: no user exists yet. The one-time setup code for the first "
        "admin is on the line printed just before this one. It changes at "
        "every restart until the first admin exists."
    )
    return code


def role_id_for(db: Session, role_name: str) -> Optional[int]:
    """Return the ``roles.id`` for *role_name*, or None when no such row exists."""
    from netmapper.database import Role

    role = db.query(Role).filter(Role.name == role_name).first()
    return role.id if role is not None else None


@router.get("/bootstrap-status", response_model=BootstrapStatus)
def bootstrap_status(db: Session = Depends(get_db)):
    """Return whether the deployment still needs its first admin created.

    Unauthenticated - the Login page calls this on mount to decide whether
    to show the "sign in" form or the "create first admin" form.
    """
    user_count = db.query(User).count()
    return BootstrapStatus(needs_bootstrap=user_count == 0)


@router.post(
    "/bootstrap", response_model=TokenResponse, status_code=status.HTTP_201_CREATED
)
@limiter.shared_limit(_login_rate_limit, scope="auth-bootstrap")
def bootstrap_first_admin(
    request: Request,
    response: Response,
    payload: BootstrapRequest,
    db: Session = Depends(get_db),
):
    """Create the first admin user on an empty deployment.

    - 201 Created + login cookies on success.
    - 403 Forbidden if ``setup_code`` is missing or wrong.
    - 409 Conflict if any user already exists (i.e. the deployment is not
      empty; use the normal admin console to add users).
    - 422 Unprocessable if the requested password fails the strength /
      HIBP / org-policy checks.

    Rate-limited per client IP with the ``NETMAPPER_LOGIN_RATELIMIT``
    budget, in its own bucket (scope ``auth-bootstrap``).
    """
    with _bootstrap_lock:
        return _bootstrap_locked(request, response, payload, db)


def _bootstrap_locked(
    request: Request,
    response: Response,
    payload: BootstrapRequest,
    db: Session,
) -> TokenResponse:
    """Body of POST /auth/bootstrap; runs under ``_bootstrap_lock``."""
    from netmapper.security import hash_password, validate_password_policy

    # Lock the setup-code row first (Postgres FOR UPDATE; a no-op on
    # SQLite), then check that no user exists. A concurrent caller blocks
    # here until this transaction ends.
    code_row = db.query(SetupCode).filter(SetupCode.id == 1).with_for_update().first()

    if db.query(User).count() > 0:
        logger.warning(
            "Auth: bootstrap denied - users already exist (attempt from %s)",
            _client_ip(request),
        )
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Bootstrap already completed. Use POST /auth/login to sign "
                "in, or POST /admin/users to add users."
            ),
        )

    submitted_code = (payload.setup_code or "").strip()
    if (
        code_row is None
        or not submitted_code
        or not verify_setup_code(submitted_code, code_row.code_hash)
    ):
        logger.warning(
            "Auth: bootstrap denied - missing or wrong setup code (from %s)",
            _client_ip(request),
        )
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "A valid setup code is required. Find it in the backend log: "
                'docker compose logs backend | grep "SETUP CODE"'
            ),
        )

    username = payload.username.strip()
    if not username:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Username must not be empty.",
        )
    if len(username) > 64:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Username must be 64 characters or fewer.",
        )

    # Password policy check (min length, complexity, HIBP breach lookup, org
    # overrides). Same helper the admin-console create-user endpoint uses.
    violations = validate_password_policy(db, payload.password, username=username)
    if violations:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={
                "message": "Password does not meet the security policy: "
                + "; ".join(violations),
                "violations": violations,
            },
        )

    user = User(
        username=username,
        hashed_password=hash_password(payload.password),
        role="admin",
        role_id=role_id_for(db, "admin"),
        is_superuser=True,
        is_active=True,
    )
    db.add(user)
    # The code works once: delete it in the same transaction as the insert.
    db.delete(code_row)
    try:
        db.flush()  # trigger unique constraint before we cookie the user in
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username is already taken.",
        )

    ip = _client_ip(request)
    logger.info("Auth: bootstrap created first admin %r from %s", user.username, ip)
    write_audit(
        db,
        actor=user,
        action="auth.bootstrap",
        target_type="user",
        target_id=user.id,
        context={"first_admin": True},
        request_ip=ip,
    )
    # Reuse the shared login-completion path so cookies + audit are wired
    # identically to /auth/login.
    return _complete_login(db, response, user, ip, variant="bootstrap")


@router.get("/me", response_model=MeResponse)
def read_me(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return the current user, the permission keys of their role, and how
    this request authenticated.

    With an API token, the response also names the token's scopes, its name
    and its expiry (null for a token that never expires), so a client can
    check what it may do before it tries. The token value and its hash are
    never returned.
    """
    from netmapper import extensions
    from netmapper.permissions import ALL_PERMISSION_KEYS

    # Core keys, then the keys of extensions that are on, so a UI that hides
    # controls by this list also sees extension permissions.
    keys = list(ALL_PERMISSION_KEYS) + [p.key for p in extensions.active_permissions()]
    response = MeResponse.model_validate(current_user)
    response.permissions = [
        key for key in keys if user_has_permission(current_user, key, db)
    ]
    # get_current_user sets token_scope to a frozenset only for API tokens.
    token_scope = getattr(request.state, "token_scope", None)
    if token_scope is not None:
        response.auth_method = "api_token"
        response.token_scopes = sorted(token_scope)
        response.token_id = getattr(request.state, "api_token_id", None)
        response.token_name = getattr(request.state, "api_token_name", None)
        response.token_expires_at = getattr(request.state, "api_token_expires_at", None)
    return response


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT, response_model=None)
def logout(
    request: Request,
    response: Response,  # needed to clear cookies
    db: Session = Depends(get_db),
    cookie_token: Optional[str] = Cookie(default=None, alias="access_token"),
):
    """Revoke the current session and clear auth cookies.

    Reads the token from the cookie OR the Authorization header. Adds the
    token's ``jti`` to ``revoked_tokens`` so any subsequent request carrying
    the same token gets a 401. Always clears both ``access_token`` and
    ``csrf_token`` cookies from the response.

    Idempotent: if there is no valid session (no cookie, no Bearer, or the
    token is already revoked), returns 204 anyway - the SPA may double-click.

    It always clears cookies even when the request carries no valid session,
    so a stale/expired cookie is cleaned up on the client side.

    The DB row stores the token's ``exp`` for future sweeper pruning.
    """
    ip = _client_ip(request)

    # Always clear cookies (idempotent; clears stale/expired cookies too).
    _clear_auth_cookies(response)

    # Resolve the token from cookie first, then Authorization header.
    auth_header = request.headers.get("Authorization", "")
    raw_token: Optional[str] = None
    if cookie_token:
        raw_token = cookie_token
    elif auth_header.startswith("Bearer "):
        raw_token = auth_header[len("Bearer ") :]

    claims = decode_access_token(raw_token) if raw_token else None

    # No valid claims -> nothing to revoke, cookies already cleared, done.
    if not claims:
        return

    # Try to resolve the user so we can write an audit row. Failures are
    # non-fatal; the cookie is already cleared and idempotency is the goal.
    username = claims.get("sub", "unknown")
    actor: Optional[User] = db.query(User).filter(User.username == username).first()

    if "jti" not in claims:
        logger.info(
            "Auth: /auth/logout called by %r with a legacy token (no jti); nothing to revoke",
            username,
        )
        if actor:
            write_audit(
                db,
                actor=actor,
                action="auth.logout.no_jti",
                target_type="user",
                target_id=actor.id,
                request_ip=ip,
            )
            db.commit()
        return

    jti = claims["jti"]
    exp_epoch = claims.get("exp")
    expires_at = (
        datetime.fromtimestamp(exp_epoch, tz=timezone.utc)
        if isinstance(exp_epoch, (int, float))
        else datetime.now(timezone.utc)
    )

    # Idempotent: skip if already revoked.
    existing = db.query(RevokedToken).filter(RevokedToken.jti == jti).first()
    if existing is None:
        row = RevokedToken(
            jti=jti,
            expires_at=expires_at,
            actor_username=username,
            reason="logout",
        )
        db.add(row)

    logger.info("Auth: user %r logged out (jti=%s...)", username, jti[:8])
    if actor:
        write_audit(
            db,
            actor=actor,
            action="auth.logout",
            target_type="user",
            target_id=actor.id,
            context={"jti_prefix": jti[:8]},
            request_ip=ip,
        )
    db.commit()


@router.post("/change-password")
def change_password(
    request: Request,
    response: Response,
    payload: ChangePasswordRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Change the authenticated user's password.

    Verifies the old password, validates the new password against
    ``security.validate_password_strength`` (length floor + length cap +
    common-password blocklist + not-equal-to-username), updates the
    bcrypt hash, and clears ``must_change_password`` so the user can use
    the rest of the API.

    HTTP semantics:
      * 401 - old password is wrong.
      * 422 - new password fails the policy. Response body lists the
              specific violations + a one-line summary of the policy so
              the SPA can render an actionable error.
      * 200 - password updated. Every session of the user that existed
              before the change is revoked (``tokens_valid_after``). The
              response sets fresh ``access_token`` + ``csrf_token``
              cookies and returns the new ``access_token`` in the body, so
              the caller stays signed in. The SPA should re-fetch
              ``/auth/me`` to confirm the flag is cleared.
    """
    ip = _client_ip(request)

    # A service user (reached only through its API tokens) has no password.
    if getattr(current_user, "is_service_account", False):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A service user has no password and cannot set one.",
        )

    if not verify_password(payload.old_password, current_user.hashed_password):
        logger.warning(
            "Auth: change-password failed for %r (bad old password)",
            current_user.username,
        )
        write_audit(
            db,
            actor=current_user,
            action="auth.change_password.failure",
            target_type="user",
            target_id=current_user.id,
            context={"reason": "bad_old_password"},
            request_ip=ip,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Old password is incorrect.",
        )

    # Built-in checks (length, common-password, HIBP) plus org-level policy
    # (character-class rules, org-configured min length).  validate_password_policy
    # calls validate_password_strength internally, so we no longer call both.
    violations = validate_password_policy(
        db, payload.new_password, username=current_user.username
    )
    if violations:
        # 422 not 400 - the request was well-formed JSON, it just fails
        # a domain rule. FastAPI uses 422 for validation errors too, which
        # keeps the error surface consistent.
        write_audit(
            db,
            actor=current_user,
            action="auth.change_password.failure",
            target_type="user",
            target_id=current_user.id,
            context={"reason": "policy_violation", "violations": violations},
            request_ip=ip,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "message": "Password does not meet organization policy: "
                + "; ".join(violations),
                "violations": violations,
                "policy": password_policy_description(),
            },
        )

    current_user.hashed_password = hash_password(payload.new_password)
    current_user.must_change_password = False
    revoke_user_sessions(current_user)
    new_token = issue_session_cookies(response, current_user)

    write_audit(
        db,
        actor=current_user,
        action="auth.change_password.success",
        target_type="user",
        target_id=current_user.id,
        request_ip=ip,
    )
    db.commit()

    logger.info("Auth: user %r changed password successfully", current_user.username)
    return {
        "message": "Password changed successfully.",
        "access_token": new_token,
        "token_type": "bearer",
    }


# ============================================
# POST /auth/login/totp
# ============================================

_TOTP_RATE_LIMIT_FAILURES = 5
_TOTP_RATE_LIMIT_WINDOW_MINUTES = 5


@router.post("/login/totp", response_model=TokenResponse)
def login_totp(
    request: Request,
    response: Response,
    payload: TotpChallengeRequest,
    db: Session = Depends(get_db),
):
    """Complete a TOTP-challenged login.

    Accepts a ``totp_token`` (the short-lived JWT from ``POST /auth/login``
    when ``login_state=totp_required``) and the user's 6-digit TOTP ``code``
    (or a 10-char backup code when the user has lost their TOTP device).

    Rate limiting: after 5 failed attempts in 5 minutes the endpoint returns
    HTTP 429. This prevents brute-force of the 6-digit TOTP code space
    (10^6 values). The per-user attempt count is stored in
    ``user_totp_attempts`` so it survives process restarts.

    On success: issues the full ``access_token`` + ``csrf_token`` cookies and
    returns the same ``TokenResponse`` as a direct login.

    HTTP semantics:
      * 401 - invalid / expired totp_token, or wrong TOTP/backup code.
      * 429 - rate limit exceeded (>= 5 failures in 5 min).
      * 200 - TOTP verified; full session issued.

    Writes ``auth.totp.success`` or ``auth.totp.failure`` to AuditLog.
    """
    ip = _client_ip(request)

    invalid_exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired TOTP token or code",
        headers={"WWW-Authenticate": "Bearer"},
    )

    # --- Validate the TOTP challenge token ---
    claims = _decode_totp_token(payload.totp_token)
    if not claims:
        logger.warning("Auth: TOTP login attempt with invalid totp_token")
        raise invalid_exc

    try:
        user_id = int(claims["sub"])
    except (KeyError, ValueError, TypeError):
        logger.warning("Auth: TOTP token has invalid sub claim")
        raise invalid_exc

    user = db.query(User).filter(User.id == user_id, User.is_active.is_(True)).first()
    if user is None:
        logger.warning("Auth: TOTP login for unknown/inactive user_id=%s", user_id)
        raise invalid_exc

    # Verify the user still has 2FA enabled (it may have been disabled between
    # password verification and this step - rare but possible).
    if not getattr(user, "totp_enabled", False):
        logger.warning(
            "Auth: TOTP login attempted but user %r no longer has 2FA enabled",
            user.username,
        )
        raise invalid_exc

    # --- Rate limiting: check recent failures ---
    recent_failures = _count_recent_failures(
        db, user.id, _TOTP_RATE_LIMIT_WINDOW_MINUTES
    )
    if recent_failures >= _TOTP_RATE_LIMIT_FAILURES:
        logger.warning(
            "Auth: TOTP rate limit exceeded for user %r (%d failures in %d min)",
            user.username,
            recent_failures,
            _TOTP_RATE_LIMIT_WINDOW_MINUTES,
        )
        write_audit(
            db,
            actor=user,
            action="auth.totp.rate_limited",
            target_type="user",
            target_id=user.id,
            context={
                "failures": recent_failures,
                "window_minutes": _TOTP_RATE_LIMIT_WINDOW_MINUTES,
            },
            request_ip=ip,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                f"Too many failed TOTP attempts. "
                f"Please wait {_TOTP_RATE_LIMIT_WINDOW_MINUTES} minutes and try again."
            ),
            headers={"Retry-After": str(_TOTP_RATE_LIMIT_WINDOW_MINUTES * 60)},
        )

    # --- Try TOTP code verification ---
    from netmapper.two_factor import verify_totp, verify_backup_code

    secret = getattr(user, "totp_secret_encrypted", None)
    if not secret:
        logger.warning(
            "Auth: user %r has totp_enabled but no totp_secret", user.username
        )
        raise invalid_exc

    code_accepted = False
    used_backup_hash: Optional[str] = None

    # First try regular TOTP code.
    if verify_totp(secret, payload.code):
        code_accepted = True
    else:
        # Try backup codes.
        raw_codes_json = getattr(user, "backup_codes_json", None)
        if raw_codes_json:
            try:
                stored_hashes: list = json.loads(raw_codes_json)
            except (ValueError, TypeError):
                stored_hashes = []

            matched_hash = verify_backup_code(payload.code, stored_hashes)
            if matched_hash:
                code_accepted = True
                used_backup_hash = matched_hash

    if not code_accepted:
        # Record the failure for rate-limiting.
        _record_totp_attempt(db, user.id, success=False)
        logger.warning(
            "Auth: TOTP login failed for user %r (wrong code)", user.username
        )
        write_audit(
            db,
            actor=user,
            action="auth.totp.failure",
            target_type="user",
            target_id=user.id,
            request_ip=ip,
        )
        db.commit()
        raise invalid_exc

    # --- Code accepted: finalise ---
    # Consume backup code if it was used.
    if used_backup_hash is not None:
        raw_codes_json = getattr(user, "backup_codes_json", None)
        try:
            stored_hashes = json.loads(raw_codes_json) if raw_codes_json else []
        except (ValueError, TypeError):
            stored_hashes = []
        if used_backup_hash in stored_hashes:
            stored_hashes.remove(used_backup_hash)
        user.backup_codes_json = json.dumps(stored_hashes)

    _record_totp_attempt(db, user.id, success=True)

    write_audit(
        db,
        actor=user,
        action="auth.totp.success",
        target_type="user",
        target_id=user.id,
        context={"used_backup": used_backup_hash is not None},
        request_ip=ip,
    )

    return _complete_login(db, response, user, ip, variant="totp")
