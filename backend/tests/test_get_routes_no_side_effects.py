"""GET routes must not have side effects.

A GET can be sent by a link, a prefetch or a retry, and a read-only API
token may call any GET route. So a GET route must not:

* depend on ``require_csrf`` (CSRF protects state changes, which a GET must
  not make), and
* write an audit row (``write_audit``), which is the mark of a state change
  or a privileged action.

The CSRF check walks each route's dependency tree. The audit check looks
at the source of each GET endpoint, and also calls every GET route without
path parameters as an admin and checks that no audit row appears.

A real exception goes into ``ALLOWLIST`` with the reason.
"""

from __future__ import annotations

import inspect
from typing import Dict, Tuple

import pytest

from netmapper import auth
from netmapper.database import AuditLog
from netmapper.main import app
from tests.test_route_auth_coverage import (
    _dependency_calls,
    _iter_routes,
    plugin_module_prefixes,
)

# (path, check) -> reason. check is "csrf" or "audit".
ALLOWLIST: Dict[Tuple[str, str], str] = {
    # On-demand schema drift check: compares the live database with the ORM
    # and records every run in the audit log. It needs CSRF because the
    # frontend calls it from a button and the audit row must not be
    # written by a cross-site GET. It changes no data.
    ("/admin/db/schema-check", "csrf"): "admin button; audited read, no data change",
    ("/admin/db/schema-check", "audit"): "every run is recorded in the audit log",
    # Exporting the audit log is itself recorded (who exported what), as
    # required for audit trails. It changes no data.
    ("/admin/audit-log/export", "audit"): "audit export is recorded on purpose",
}

# GET routes the runtime audit check does not call: they send traffic out
# of the NETMapper host or depend on outside services.
RUNTIME_SKIP = {
    "/tools/dns",
    "/tools/ping",
    "/tools/traceroute",
    "/tools/port-scan",
    "/tools/mtu",
    "/update-check",
    "/dhcp/leases",
    "/metrics",
}


def _core_get_routes():
    prefixes = plugin_module_prefixes()
    for path, methods, dependant, endpoint in _iter_routes(app.routes):
        if "GET" not in methods or dependant is None or endpoint is None:
            continue
        module = getattr(endpoint, "__module__", "") or ""
        if prefixes and module.startswith(prefixes):
            continue
        yield path, dependant, endpoint


def test_get_routes_do_not_require_csrf():
    flagged = sorted(
        path
        for path, dependant, _ in _core_get_routes()
        if auth.require_csrf in _dependency_calls(dependant)
        and (path, "csrf") not in ALLOWLIST
    )
    assert not flagged, (
        "GET routes that depend on require_csrf (a GET must not change "
        f"state; use POST, or add to ALLOWLIST with a reason): {flagged}"
    )


def test_get_routes_do_not_write_audit_rows():
    flagged = []
    for path, _, endpoint in _core_get_routes():
        try:
            source = inspect.getsource(endpoint)
        except (OSError, TypeError):
            continue
        if "write_audit(" in source and (path, "audit") not in ALLOWLIST:
            flagged.append(path)
    assert not flagged, (
        "GET routes that call write_audit (a GET must not change state; use "
        f"POST, or add to ALLOWLIST with a reason): {sorted(flagged)}"
    )


def test_allowlist_has_no_stale_entries():
    csrf = {
        path
        for path, dependant, _ in _core_get_routes()
        if auth.require_csrf in _dependency_calls(dependant)
    }
    audit = set()
    for path, _, endpoint in _core_get_routes():
        try:
            if "write_audit(" in inspect.getsource(endpoint):
                audit.add(path)
        except (OSError, TypeError):
            continue
    stale = sorted(
        key
        for key in ALLOWLIST
        if (key[1] == "csrf" and key[0] not in csrf)
        or (key[1] == "audit" and key[0] not in audit)
    )
    assert not stale, f"ALLOWLIST entries that no longer apply: {stale}"


def test_detector_flags_a_csrf_get():
    from fastapi import Depends, FastAPI

    probe = FastAPI()

    @probe.get("/bad")
    def _bad(_csrf: None = Depends(auth.require_csrf)):
        return {}

    found = [
        path
        for path, methods, dependant, _ in _iter_routes(probe.routes)
        if "GET" in methods
        and dependant is not None
        and auth.require_csrf in _dependency_calls(dependant)
    ]
    assert found == ["/bad"]


def _runtime_paths():
    paths = []
    for path, _, _ in _core_get_routes():
        if "{" in path or path in RUNTIME_SKIP:
            continue
        if (path, "audit") in ALLOWLIST:
            continue
        paths.append(path)
    return sorted(set(paths))


@pytest.mark.parametrize("path", _runtime_paths())
def test_get_route_writes_no_audit_row_at_runtime(client, test_db, auth_headers, path):
    before = test_db.query(AuditLog).count()
    resp = client.get(path, headers=auth_headers)
    # Any answer is fine (some routes need setup to return 200); a GET
    # just must not leave an audit row behind.
    assert resp.status_code < 500 or resp.status_code == 503, (path, resp.text)
    test_db.expire_all()
    assert test_db.query(AuditLog).count() == before, path
