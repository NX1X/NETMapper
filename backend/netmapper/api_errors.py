"""One error body for the whole API.

Every error response has the same JSON shape::

    {"detail": <text, list or object>, "code": "<snake_case code>"}

``detail`` is what clients read today and keeps its old value. A 422
validation error keeps its list of field errors in ``detail``. ``code`` is a
stable machine code that a client can switch on without parsing the text.

Where the code comes from, first match wins:

1. ``exceptions.APIError(..., code="...")`` raised by a route.
2. A structured ``detail`` object that already holds a ``"code"`` string
   (for example the SSH host key errors).
3. The class attributes of a ``NETMapperException`` subclass.
4. The HTTP status (``STATUS_CODES`` below).

``install_error_handlers(app)`` registers the handlers. The rate-limit 429
handler lives in ``auth._rate_limit_exceeded_handler`` and uses
``error_body`` from here. ``ERROR_CODES`` lists every code with its meaning;
``docs/api/reference.md`` shows the same table, and a test keeps the two
in step.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Mapping, Optional

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException

from netmapper.exceptions import NETMapperException

logger = logging.getLogger(__name__)

#: Seconds a client should wait after a 429 when no better value is known.
DEFAULT_RETRY_AFTER_SECONDS = 60

#: Default code for each HTTP status.
STATUS_CODES: Dict[int, str] = {
    400: "bad_request",
    401: "auth_required",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    406: "not_acceptable",
    408: "request_timeout",
    409: "conflict",
    410: "gone",
    413: "payload_too_large",
    415: "unsupported_media_type",
    422: "validation_error",
    423: "locked",
    429: "rate_limited",
    500: "internal_error",
    501: "not_implemented",
    502: "bad_gateway",
    503: "service_unavailable",
    504: "gateway_timeout",
}

#: Every code the Core API returns, with its meaning. Keep in step with the
#: "Error codes" table in docs/api/reference.md.
ERROR_CODES: Dict[str, str] = {
    # Status defaults
    "bad_request": "The request is not valid (400).",
    "auth_required": "Not signed in, or the session or token is not valid (401).",
    "forbidden": "Signed in, but not allowed to do this (403).",
    "not_found": "The route or the object does not exist (404).",
    "extension_off": "The extension of this route is off or not installed (404).",
    "method_not_allowed": "The route does not accept this HTTP method (405).",
    "not_acceptable": "The server cannot produce the requested format (406).",
    "request_timeout": "The request took too long (408).",
    "conflict": "The request conflicts with the current state (409).",
    "gone": "The object existed but is gone, for example an expired link (410).",
    "payload_too_large": "The request body is too large (413).",
    "unsupported_media_type": "The body has a content type the route does not accept (415).",
    "validation_error": "A field or parameter failed validation (422).",
    "locked": "The object is locked (423).",
    "rate_limited": "Too many requests; wait for the Retry-After seconds (429).",
    "internal_error": "Unexpected server error (500).",
    "not_implemented": "The feature is not available here (501).",
    "bad_gateway": "An upstream service or device failed (502).",
    "service_unavailable": "A dependency is down or not configured (503).",
    "gateway_timeout": "An upstream service or device did not answer in time (504).",
    # Specific codes set by routes and dependencies
    "csrf_failed": "The X-CSRF-Token header is missing or does not match the cookie (403).",
    "password_change_required": "The user must change the password first (403).",
    "insufficient_scope": "The API token scope does not allow this call (403).",
    "session_required": "This route needs a signed-in session cookie, not a token (403).",
    "invalid_cursor": "The pagination cursor is not valid (400).",
    "scan_in_progress": "Another scan is pending or running (409).",
    "tool_busy": "No free network tool slot; wait for the Retry-After seconds (429).",
    "extension_not_found": "No installed or known extension has this id (404).",
    "extension_enable_refused": "The extension cannot be turned on now (409).",
    "extension_disable_refused": "The extension cannot be turned off now (409).",
    # Codes of the NETMapper exception classes
    "device_connection_failed": "The connection to a device failed (502).",
    "device_unreachable": "A device did not answer (502).",
    "device_auth_failed": "A device refused the stored credentials (502).",
    "ssh_error": "The SSH session to a device failed (502).",
    "scanner_error": "A device scan failed (502).",
    "unsupported_device": "The device type is not supported (400).",
    "database_error": "A database operation failed (500).",
    "configuration_error": "The server configuration is not valid (500).",
    # Structured codes inside detail objects (SSH host keys)
    "ssh_host_key_changed": "The device offered a key that differs from the trusted one.",
    "ssh_host_key_unknown": "The device has no trusted SSH host key yet.",
    "ssh_host_key_store_unavailable": "The SSH host key store could not be read.",
    "ssh_host_key_pending_changed": "The pending key changed since it was shown (409).",
}


def code_for_status(status_code: int) -> str:
    """Return the default code for an HTTP status."""
    if status_code in STATUS_CODES:
        return STATUS_CODES[status_code]
    return "internal_error" if status_code >= 500 else "bad_request"


def resolve_code(
    status_code: int, detail: Any = None, explicit: Optional[str] = None
) -> str:
    """Pick the error code: explicit, then a code in ``detail``, then status."""
    if isinstance(explicit, str) and explicit:
        return explicit
    if isinstance(detail, Mapping):
        inner = detail.get("code")
        if isinstance(inner, str) and inner:
            return inner
    return code_for_status(status_code)


def error_body(detail: Any, code: str, **extra: Any) -> Dict[str, Any]:
    """Build the JSON error body. ``extra`` keys go next to the two fixed ones."""
    body: Dict[str, Any] = {"detail": detail, "code": code}
    body.update(extra)
    return body


def _with_retry_after(
    status_code: int, headers: Optional[Mapping[str, str]]
) -> Optional[Dict[str, str]]:
    """Copy ``headers`` and add a default Retry-After to a 429 without one."""
    out = dict(headers) if headers else {}
    if status_code == 429 and not any(k.lower() == "retry-after" for k in out):
        out["Retry-After"] = str(DEFAULT_RETRY_AFTER_SECONDS)
    return out or None


async def http_exception_handler(request: Request, exc: Exception) -> Response:
    """Handle ``HTTPException`` (FastAPI's and Starlette's, such as 404/405)."""
    assert isinstance(exc, StarletteHTTPException)
    headers = _with_retry_after(exc.status_code, getattr(exc, "headers", None))
    # 204 / 304 and 1xx may not carry a body (same rule as FastAPI's handler).
    if exc.status_code < 200 or exc.status_code in (204, 304):
        return Response(status_code=exc.status_code, headers=headers)
    code = resolve_code(exc.status_code, exc.detail, getattr(exc, "code", None))
    return JSONResponse(
        status_code=exc.status_code,
        content=jsonable_encoder(error_body(exc.detail, code)),
        headers=headers,
    )


async def validation_exception_handler(request: Request, exc: Exception) -> Response:
    """422 with FastAPI's usual ``detail`` list plus ``code``."""
    assert isinstance(exc, RequestValidationError)
    return JSONResponse(
        status_code=422,
        content=jsonable_encoder(error_body(exc.errors(), "validation_error")),
    )


async def netmapper_exception_handler(request: Request, exc: Exception) -> Response:
    """Map a ``NETMapperException`` that escaped a route to its status and code."""
    assert isinstance(exc, NETMapperException)
    status_code = int(getattr(exc, "http_status", 500))
    explicit = getattr(exc, "code", None)
    code = explicit if isinstance(explicit, str) and explicit else exc.error_code
    if exc.expose_message:
        detail = exc.message
    else:
        logger.error(
            "%s on %s %s: %s",
            type(exc).__name__,
            request.method,
            request.url.path,
            exc.message,
        )
        detail = "Internal Server Error" if status_code >= 500 else "Request failed"
    return JSONResponse(status_code=status_code, content=error_body(detail, code))


async def unhandled_exception_handler(request: Request, exc: Exception) -> Response:
    """Any other exception: 500 with a generic text and ``internal_error``.

    Starlette still re-raises the exception after this response, so the
    server log keeps the traceback.
    """
    return JSONResponse(
        status_code=500,
        content=error_body("Internal Server Error", "internal_error"),
    )


def install_error_handlers(app: FastAPI) -> None:
    """Register the error handlers on ``app``.

    The rate-limit handler (``RateLimitExceeded``) is registered by
    ``auth.install_login_rate_limiter``; it is a subclass of
    ``HTTPException`` and its own handler wins.
    """
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.add_exception_handler(NETMapperException, netmapper_exception_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)
