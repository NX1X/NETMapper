"""middleware.py - CORS + security headers for the FastAPI app.

Two ``install_*`` helpers called once from ``main.py`` at app construction.
Kept in their own module so the boot path in ``main.py`` stays a sequence of
single-purpose installers (``install_login_rate_limiter`` from auth.py is the
existing precedent).

Design notes
------------

* **CORS.** Allowed origins come from ``NETMAPPER_CORS_ORIGINS`` as a
  comma-separated list. The default is dev-permissive
  (``http://localhost:5173``) because the SPA dev workflow runs on that
  origin. When ``NETMAPPER_ENV=production``, an UNSET or EMPTY
  ``NETMAPPER_CORS_ORIGINS`` is treated as "no origins permitted" and CORS
  responses block every cross-origin request - fail closed. Operators must
  explicitly set the list for production. ``allow_credentials=True`` is
  intentional: the SPA carries an ``Authorization: Bearer ...`` header
  added by ``services/api.ts``, and the auth flow needs the browser to
  send credentials with the preflight. ``"*"`` is never accepted as an
  origin in production - Starlette's CORSMiddleware refuses to combine
  wildcard origins with ``allow_credentials=True`` per the spec, so the
  wildcard would silently break the login flow if anyone tried it.

* **Security headers.** A small ASGI-style middleware that appends a
  fixed set of headers to every response:

      - ``Strict-Transport-Security: max-age=63072000; includeSubDomains``
        only when the request scheme is ``https`` (so a dev HTTP client
        does not get an HSTS pin against the dev port).
      - ``X-Content-Type-Options: nosniff`` (block content-type sniffing).
      - ``X-Frame-Options: DENY`` (no embedding in <iframe>; we ship no
        legitimate framing use case).
      - ``Referrer-Policy: strict-origin-when-cross-origin`` (limit
        referer leakage to other origins).
      - ``Content-Security-Policy: default-src 'none'; frame-ancestors
        'none'`` for API responses - the API never serves HTML, so the
        strictest possible policy is correct here. The SPA's CSP lives in
        ``frontend/nginx.conf`` because the bundle is served by nginx,
        not by FastAPI.
      - ``Permissions-Policy: camera=(), microphone=(), geolocation=()``
        - the API has no legitimate need to request any of these.

  Headers added by this middleware do NOT overwrite headers an endpoint
  has already set; that lets a future endpoint relax CSP per-response if
  ever needed without rewriting the middleware.
"""

from __future__ import annotations

import os
from typing import List

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

# Env var that lets an operator override the CORS allow-list without
# touching code. Matches the NETMAPPER_* naming used by every other env
# var in the app (NETMAPPER_JWT_SECRET, NETMAPPER_ENCRYPTION_KEY, ...).
ENV_CORS_ORIGINS = "NETMAPPER_CORS_ORIGINS"

# Same env-var name + matching semantics (whitespace-tolerant,
# case-insensitive) as ``security._is_production`` so the two checks
# stay consistent. Inlined here instead of importing the underscored
# private function from security.py.
_ENV_NETMAPPER_ENV = "NETMAPPER_ENV"


def _is_production() -> bool:
    raw = os.environ.get(_ENV_NETMAPPER_ENV, "development")
    return raw.strip().lower() == "production"


# Dev default. When the SPA is served by `npm run dev` on the host or by
# the compose `frontend` container, both sit on port 5173 and call the
# backend at http://localhost:8000 - so the browser preflight comes from
# this origin.
_DEV_DEFAULT_ORIGINS: tuple[str, ...] = ("http://localhost:5173",)


def _parse_origins(raw: str | None) -> List[str]:
    """Split the env value into a clean origin list.

    Empty strings, surrounding whitespace, and duplicate entries are
    discarded; the order of remaining entries is preserved (so the
    operator can keep mental model of "first origin is canonical").
    """
    if not raw:
        return []
    seen: set[str] = set()
    out: List[str] = []
    for piece in raw.split(","):
        origin = piece.strip()
        if not origin or origin in seen:
            continue
        seen.add(origin)
        out.append(origin)
    return out


def install_cors(app: FastAPI) -> None:
    """Attach Starlette's CORSMiddleware to the FastAPI app.

    * Reads allowed origins from ``NETMAPPER_CORS_ORIGINS``.
    * In production (``NETMAPPER_ENV=production``) an unset/empty value
      means "deny all cross-origin" - operators MUST list their SPA
      origins explicitly. The middleware is still installed in that case
      so a misconfigured origin gets a uniform CORS-rejected response
      rather than a confusing application-level 404.
    * In development the default is ``http://localhost:5173`` so the SPA
      dev server works out of the box.
    """
    raw = os.environ.get(ENV_CORS_ORIGINS)
    origins = _parse_origins(raw)
    if not origins and not _is_production():
        origins = list(_DEV_DEFAULT_ORIGINS)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        # The frontend uses GET/POST/PUT/DELETE today. OPTIONS is implicit
        # (preflight). PATCH is listed so a future patch endpoint does
        # not need a middleware change to be reachable from the SPA.
        allow_methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
        # Authorization is the JWT bearer; Content-Type is what fetch
        # sends for JSON bodies; both are required for the frontend.
        allow_headers=["Authorization", "Content-Type"],
        # Response headers a cross-origin script may read: the next page
        # cursor of GET /devices and the wait time of a 429.
        expose_headers=["X-Next-Cursor", "Retry-After"],
        # Browsers cache preflight answers for this many seconds. 10 min
        # is enough to amortise preflights for a long-lived SPA session
        # without sticking on a stale config.
        max_age=600,
    )


# -------- Security headers --------------------------------------------------

# Header set applied to every response unless the endpoint already set the
# header itself. The CSP here is the API-side policy (no HTML served);
# nginx serves the SPA bundle and applies its own SPA-flavoured CSP.
_STATIC_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}

# Two years, which is the duration recommended by hstspreload.org for
# eventual preload submission. includeSubDomains is set because the API
# host serves only the API; subdomains, if any, should also be HTTPS.
_HSTS_HEADER_VALUE = "max-age=63072000; includeSubDomains"


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Append a fixed set of security headers to every response.

    Implemented as a BaseHTTPMiddleware (not a raw ASGI app) so the
    interaction with FastAPI's request lifecycle stays straightforward
    and the per-endpoint header overrides remain visible to debuggers.
    """

    async def dispatch(self, request: Request, call_next) -> Response:
        response: Response = await call_next(request)
        # Don't clobber a header an endpoint already set. The contract
        # is "set defaults, never override".
        for name, value in _STATIC_HEADERS.items():
            response.headers.setdefault(name, value)

        # HSTS is conditional on the request being HTTPS. Setting HSTS
        # over plain HTTP would be ignored by browsers per RFC 6797 and
        # would also pin a dev HTTP client to HTTPS forever if it ever
        # mis-saw the header in a proxied test - avoid that whole class
        # of footgun by gating on scheme.
        if request.url.scheme == "https":
            response.headers.setdefault("Strict-Transport-Security", _HSTS_HEADER_VALUE)
        return response


def install_security_headers(app: FastAPI) -> None:
    """Attach the SecurityHeadersMiddleware to the FastAPI app.

    Idempotent only insofar as Starlette's middleware stack tolerates
    duplicate registrations gracefully - in practice this is called once
    from ``main.py`` and never again.
    """
    app.add_middleware(SecurityHeadersMiddleware)


__all__ = (
    "install_cors",
    "install_security_headers",
    "ENV_CORS_ORIGINS",
    "SecurityHeadersMiddleware",
)
