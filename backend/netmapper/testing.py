"""Checks that an extension's own test suite can run.

Importing this module needs no database and starts no app.
"""

from __future__ import annotations

import copy
from typing import Any, List, Optional


def assert_extension_routes(extension: Any, manifest: Optional[Any] = None) -> None:
    """Check every route of an extension the way Core checks its own routes.

    ``extension`` is the object from the ``netmapper.extensions`` entry point.
    ``manifest`` is its parsed ``netmapper-extension.toml`` (see
    ``netmapper.extension_manifest.parse_manifest``); leave it out if Core has
    already loaded the object.

    Core calls ``setup_app()`` on a copy of the object and collects the routers
    it passes to ``ctx.include_router``. It does not call ``register()``.

    Raises ``AssertionError`` that lists every problem: a route outside the
    declared prefixes, a route without sign-in, a route that is missing from
    ``route_permissions`` or differs from it, a changing route without
    ``require_csrf``, and a ``route_permissions`` entry without a route.
    """
    from netmapper import extensions, route_map  # noqa: PLC0415

    manifest = manifest or extension.manifest
    if manifest is None:
        raise AssertionError(
            "The extension has no manifest. Pass manifest=parse_manifest(...)."
        )
    target = copy.copy(extension)
    target.manifest, target.id = manifest, manifest.id
    target.name, target.version = manifest.name, manifest.version
    routers: List[Any] = []

    class _Recorder(extensions.ExtensionContext):
        def include_router(self, router: Any) -> None:
            routers.append(router)

    target.setup_app(_Recorder(target))

    problems: List[str] = []
    served = set()
    for router in routers:
        problems.extend(
            route_map.extension_route_problems(
                manifest, target.route_permissions, router.routes
            )
        )
        served.update(route_map.route_requirements(router.routes))
    problems.extend(
        f"route_permissions lists {key!r}, but the extension has no such route."
        for key in sorted(set(target.route_permissions) - served)
    )
    if problems:
        raise AssertionError(
            f"Route check of extension {manifest.id!r} failed:\n- "
            + "\n- ".join(problems)
        )
