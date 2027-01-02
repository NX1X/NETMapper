"""What each route needs, read from its FastAPI dependencies.

Core's own check of ``ROUTE_PERMISSIONS``, the check that
``ctx.include_router`` runs on extension routes and
:func:`netmapper.testing.assert_extension_routes` all use these functions, so
they judge a route the same way.

The functions only read route objects. ``netmapper.auth`` is imported late, so
this module is cheap to import.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterable,
    Iterator,
    Mapping,
    Optional,
    Set,
    Tuple,
)

from netmapper.permissions import ALL_PERMISSION_KEYS

#: Methods that need ``require_csrf`` on an extension route.
MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


@dataclass(frozen=True)
class RouteRequirement:
    """What one route asks of its caller."""

    #: "public", "user", "admin" or a permission key.
    need: str
    #: The keys of all ``require_permission`` dependencies. A route may check
    #: at most one.
    permissions: FrozenSet[str]
    #: The route depends on ``get_current_user``.
    signed_in: bool
    #: No API token is accepted (``require_cookie_session``).
    session_only: bool
    #: An API token needs the write scope, also for a GET.
    token_write: bool
    #: The route depends on ``require_csrf``.
    csrf: bool
    #: Module of the endpoint function.
    module: str = ""


def dependency_calls(dependant: Any) -> Iterator[Callable]:
    """Every callable in a route's dependency tree."""
    for sub in dependant.dependencies:
        yield sub.call
        yield from dependency_calls(sub)


def iter_routes(
    routes: Iterable[Any],
) -> Iterator[Tuple[str, Set[str], Optional[Any], Optional[Callable]]]:
    """``(path, methods, dependant, endpoint)`` of each route of an app or a
    router. ``dependant`` is None for anything that is not an HTTP API route.

    FastAPI can wrap a nested ``include_router()`` in one object that has
    ``effective_route_contexts()``; both shapes are handled."""
    from fastapi.routing import APIRoute  # noqa: PLC0415

    for route in routes:
        if isinstance(route, APIRoute):
            yield route.path, set(route.methods or ()), route.dependant, route.endpoint
            continue
        contexts = getattr(route, "effective_route_contexts", None)
        found = list(contexts()) if contexts else []
        if not found:
            path = getattr(route, "path", type(route).__name__)
            yield path, set(getattr(route, "methods", None) or ()), None, None
        for item in found:
            methods = set(getattr(item, "methods", None) or ())
            dependant = getattr(item, "dependant", None) if methods else None
            path = getattr(item, "path", type(item).__name__)
            yield path, methods, dependant, getattr(item, "endpoint", None)


def requirement(dependant: Any, module: str = "") -> RouteRequirement:
    """The requirement that a route's dependencies check."""
    from netmapper import auth  # noqa: PLC0415

    calls = list(dependency_calls(dependant))
    keys = frozenset(
        cell.cell_contents
        for call in calls
        if getattr(call, "__qualname__", "").startswith("require_permission.")
        for cell in call.__closure__ or ()
        if isinstance(cell.cell_contents, str)
    )
    signed_in = auth.get_current_user in calls
    if keys:
        need = min(keys)
    elif auth.require_admin in calls:
        need = "admin"
    else:
        need = "user" if signed_in else "public"
    return RouteRequirement(
        need=need,
        permissions=keys,
        signed_in=signed_in,
        session_only=auth.require_cookie_session in calls,
        token_write=auth.require_token_write_scope in calls,
        csrf=auth.require_csrf in calls,
        module=module,
    )


def route_requirements(routes: Iterable[Any]) -> Dict[str, RouteRequirement]:
    """``"METHOD /path"`` -> requirement, for each HTTP API route.

    HEAD is left out. So are routes that are not API routes, such as the API
    docs pages."""
    out: Dict[str, RouteRequirement] = {}
    for path, methods, dependant, endpoint in iter_routes(routes):
        if dependant is None:
            continue
        found = requirement(dependant, getattr(endpoint, "__module__", "") or "")
        for method in methods - {"HEAD"}:
            out[f"{method} {path}"] = found
    return out


def extension_route_problems(
    manifest: Any, declared: Mapping[str, str], routes: Iterable[Any]
) -> Iterator[str]:
    """What is wrong with the routes of one extension router, one message per
    problem, in route order.

    ``manifest`` is the extension's manifest and ``declared`` its
    ``route_permissions``. A route must be an HTTP API route under a declared
    prefix, need sign-in, check at most one permission that the extension or
    Core has, match its declared requirement, and check CSRF if it changes
    something."""
    own_keys = {key for key, _ in manifest.permissions}
    known = {"admin", "user"} | own_keys | set(ALL_PERMISSION_KEYS)
    for path, methods, dependant, _ in iter_routes(routes):
        if dependant is None:
            yield f"Route {path!r} is not an HTTP API route."
            continue
        if not path.startswith(manifest.route_prefixes):
            yield (
                f"Route {path!r} of extension {manifest.id!r} is outside its "
                f"declared route prefixes {list(manifest.route_prefixes)}."
            )
        found = requirement(dependant)
        if not found.signed_in:
            yield (
                f"Route {path!r} of extension {manifest.id!r} needs no sign-in. "
                "Public routes are refused."
            )
            continue
        if len(found.permissions) > 1:
            yield f"Route {path!r} checks more than one permission."
            continue
        need = found.need
        if need not in known:
            yield (
                f"Route {path!r} checks permission {need!r}, which extension "
                f"{manifest.id!r} does not declare and Core does not have."
            )
        if need == "admin" and not path.startswith("/admin/"):
            yield (
                f"Route {path!r} needs admin, so it must be under "
                f"/admin/ext/{manifest.id}/."
            )
        for method in sorted(methods - {"HEAD"}):
            listed = declared.get(f"{method} {path}")
            if listed != need:
                yield (
                    f"Route '{method} {path}' of extension {manifest.id!r} checks "
                    f"{need!r}, but route_permissions declares {listed!r}."
                )
            if method in MUTATING_METHODS and not found.csrf:
                yield (
                    f"Route '{method} {path}' of extension {manifest.id!r} lacks "
                    "Depends(require_csrf)."
                )
