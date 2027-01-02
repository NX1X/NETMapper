"""What "off" means for a loaded extension, before the next restart."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from apscheduler.schedulers.background import BackgroundScheduler
from fastapi import APIRouter, Depends, FastAPI, HTTPException
from fastapi.testclient import TestClient

from netmapper import database, extension_state, extensions, notifications
from netmapper.api_tokens import generate_token, hash_token
from netmapper.auth import get_current_user
from netmapper.database import Alert, AlertDelivery, ApiToken
from netmapper.extension_manifest import parse_manifest
from tests._extension_fakes import FakeEntryPoint, isolated_loader, manifest_text

_PROVIDES = {
    "route_prefixes": ["/ext/demo/"],
    "channel_kinds": ["demo-chat"],
    "audit_formats": ["demo"],
    "token_scopes": ["read:demo", "write:demo"],
    "jobs": ["tick", "tock"],
    "legal_acceptance_hook": True,
    "disable_update_check": True,
}

_router = APIRouter()


@_router.get("/ext/demo/items")
def _items(user=Depends(get_current_user)):
    return {"items": []}


async def _send(config, subject, message, context, *, severity):
    _sent.append(subject)
    return True


_sent: list = []
_runs: list = []


class _Demo(extensions.Extension):
    features = ("demo",)
    route_permissions = {"GET /ext/demo/items": "user"}

    def register(self, ctx):
        ctx.register_notification_channel("demo-chat", _send)
        ctx.register_audit_export_format("demo", lambda rows: "", "text/plain", "d")
        ctx.register_token_scopes(["read:demo", "write:demo"])
        ctx.register_legal_acceptance_hook(print)
        ctx.disable_update_check("demo builds")

    def setup_app(self, ctx):
        ctx.include_router(_router)

    def on_startup(self, ctx):
        for job in ("tick", "tock"):
            ctx.add_job(lambda: _runs.append(1), job, trigger="interval", seconds=60)


@pytest.fixture
def install(monkeypatch):
    _sent.clear()
    _runs.clear()
    yield from isolated_loader(monkeypatch)


def _demo(install):
    install(FakeEntryPoint("demo", _Demo, manifest=_manifest()))
    extensions.load_plugins()


def _manifest() -> str:
    return manifest_text("demo", provides=_PROVIDES)


def _switch(on: bool, extension_id: str = "demo") -> None:
    with database.SessionLocal() as db:
        extension_state.set_enabled(db, extension_id, on, None)
        db.commit()


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


def _app() -> TestClient:
    app = FastAPI()
    extensions.setup_app(app)
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id=1)
    return TestClient(app)


def _is_off(response) -> bool:
    return (
        response.status_code == 404 and response.json().get("code") == "extension_off"
    )


def test_routes_are_404_while_off(install):
    _demo(install)
    client = _app()
    assert client.get("/ext/demo/items").status_code == 200
    _switch(False)
    for path in ("/ext/demo/items", "/admin/ext/demo/x", "/ext/demo"):
        assert _is_off(client.get(path)), path
    assert client.post("/ext/demo/items").json() == {
        "detail": "This extension is off or not installed.",
        "code": "extension_off",
    }
    _switch(True)
    assert client.get("/ext/demo/items").status_code == 200


def test_unknown_extension_and_other_paths(install):
    _demo(install)
    client = _app()
    assert _is_off(client.get("/ext/nothing/x"))
    assert _is_off(client.get("/admin/ext/nothing/x"))
    for path in ("/ext", "/extra/demo", "/admin/extensions", "/ext/demo/missing"):
        response = client.get(path)
        assert response.status_code == 404 and not _is_off(response), path


def test_guard_sees_the_path_behind_a_root_path(install):
    _demo(install)
    app = FastAPI()
    extensions.setup_app(app)
    _switch(False)
    client = TestClient(app, root_path="/netmapper")
    assert _is_off(client.get("/netmapper/ext/demo/items"))


def test_core_middleware_applies_to_the_guard(client):
    response = client.get("/ext/nothing/x")
    assert _is_off(response)
    assert response.headers["x-content-type-options"] == "nosniff"


# ---------------------------------------------------------------------------
# Registries
# ---------------------------------------------------------------------------


def _registered() -> dict:
    return {
        "kind": extensions.notification_channel("demo-chat") is not None,
        "kinds": extensions.notification_channel_kinds(),
        "format": extensions.audit_export_format("demo") is not None,
        "formats": extensions.audit_export_format_names(),
        "scopes": sorted(extensions.token_scopes()),
        "hooks": extensions.legal_acceptance_hooks(),
        "update_check": extensions.update_check_disabled_reason(),
        "features": extensions.features(),
        "versions": extensions.plugin_versions(),
        "active": extensions.is_active("demo"),
    }


def test_getters_skip_what_is_off(install):
    _demo(install)
    on = _registered()
    assert on == {
        "kind": True,
        "kinds": ["demo-chat"],
        "format": True,
        "formats": ["demo"],
        "scopes": ["read:demo", "write:demo"],
        "hooks": [print],
        "update_check": "demo builds",
        "features": ["demo"],
        "versions": {"demo": "0.0.1"},
        "active": True,
    }
    _switch(False)
    assert _registered() == {
        "kind": False,
        "kinds": [],
        "format": False,
        "formats": [],
        "scopes": [],
        "hooks": [],
        "update_check": None,
        "features": [],
        "versions": {},
        "active": False,
    }
    _switch(True)
    assert _registered() == on


def test_registrations_outside_an_extension_stay(install):
    _demo(install)
    extensions.register_audit_export_format("direct", lambda rows: "", "t", "f")
    _switch(False)
    assert extensions.audit_export_format_names() == ["direct"]


def test_critical_extension_keeps_provider_and_coordinator(install):
    class Critical(extensions.Extension):
        def register(self, ctx):
            ctx.register_secrets_provider("demo-store", object)
            ctx.set_scheduler_coordinator(SimpleNamespace())

    manifest = manifest_text(
        "demo",
        critical=True,
        provides={
            "secrets_providers": ["demo-store"],
            "scheduler_coordinator": True,
        },
    )
    install(FakeEntryPoint("demo", Critical, manifest=manifest))
    extensions.load_plugins()
    _switch(False)
    assert extensions.secrets_provider_factory("demo-store") is object
    assert extensions.scheduler_coordinator() is not None


@pytest.mark.parametrize(
    "provides, env, refused",
    [
        (
            {"secrets_providers": ["demo-store"]},
            {"NETMAPPER_SECRETS_PROVIDER": " Demo-Store "},
            "NETMAPPER_SECRETS_PROVIDER",
        ),
        ({"secrets_providers": ["demo-store"]}, {}, None),
        (
            {"scheduler_coordinator": True},
            {"NETMAPPER_ACTIVE_ACTIVE_ENABLED": "true"},
            "NETMAPPER_ACTIVE_ACTIVE_ENABLED",
        ),
        ({"scheduler_coordinator": True}, {}, None),
    ],
)
def test_critical_refusal(monkeypatch, provides, env, refused):
    for name in ("NETMAPPER_SECRETS_PROVIDER", "NETMAPPER_ACTIVE_ACTIVE_ENABLED"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    text = manifest_text("demo", critical=True, provides=provides)
    reason = extension_state.critical_refusal(parse_manifest(text.encode()))
    assert reason is None if refused is None else refused in reason


# ---------------------------------------------------------------------------
# Token scopes, new channels, audit export
# ---------------------------------------------------------------------------


def _token(db, user, scope: str) -> dict:
    plaintext, prefix = generate_token()
    db.add(
        ApiToken(
            user_id=user.id,
            name=scope,
            token_hash=hash_token(plaintext),
            token_prefix=prefix,
            scope=scope,
        )
    )
    db.commit()
    return {"Authorization": f"Bearer {plaintext}"}


@pytest.mark.parametrize(
    "scope, left",
    [
        ("write:demo", []),
        ("read write:demo", ["read"]),
        ("write write:demo", ["write"]),
    ],
)
def test_token_scopes_of_an_off_extension_drop_out(
    client, test_db, admin_user, install, scope, left
):
    _demo(install)
    headers = _token(test_db, admin_user, scope)
    client.cookies.clear()
    on = client.get("/auth/me", headers=headers).json()["token_scopes"]
    assert on == sorted(scope.split())

    _switch(False)
    assert client.get("/auth/me", headers=headers).json()["token_scopes"] == left
    response = client.post("/alert-rules", headers=headers, json={})
    denied = response.status_code == 403
    assert denied == ("write" not in left)
    if denied:
        assert response.json()["code"] == "insufficient_scope"


def test_token_scopes_when_not_imported(client, test_db, admin_user, install):
    _demo(install)
    headers = _token(test_db, admin_user, "write write:demo")
    client.cookies.clear()
    _switch(False)
    _demo(install)  # the next start
    assert extensions.get_plugins() == []
    assert client.get("/auth/me", headers=headers).json()["token_scopes"] == ["write"]


def test_new_channel_of_an_off_kind_is_unknown(install):
    from netmapper.main import _validate_channel_config

    _demo(install)
    _validate_channel_config("demo-chat", {})
    _switch(False)
    with pytest.raises(HTTPException) as refused:
        _validate_channel_config("demo-chat", {})
    assert refused.value.status_code == 422
    assert "Unknown channel kind 'demo-chat'" in refused.value.detail
    assert "demo-chat," not in refused.value.detail


def test_audit_export_format_is_unknown_while_off(client, auth_headers, install):
    _demo(install)
    url = "/admin/audit-log/export?format=demo"
    assert client.get(url, headers=auth_headers).status_code == 200
    _switch(False)
    assert client.get(url, headers=auth_headers).status_code == 422


# ---------------------------------------------------------------------------
# Deliveries
# ---------------------------------------------------------------------------


def _channel():
    return SimpleNamespace(
        id=None,
        name="c",
        type="demo-chat",
        is_active=True,
        quiet_hours_start=None,
        quiet_hours_end=None,
    )


async def _deliver(db) -> tuple:
    """``(delivered, status, error_message)`` of one dispatch."""
    alert = Alert(alert_type="x", severity="low", title="t", message="m")
    db.add(alert)
    db.commit()
    delivered = await notifications.NotificationService.dispatch_alert(
        alert_id=alert.id,
        channel=_channel(),
        config={},
        subject="s",
        message="m",
        db=db,
    )
    row = db.query(AlertDelivery).filter_by(alert_id=alert.id).one()
    return delivered, row.status, row.error_message


async def test_delivery_is_skipped_while_off(install, test_db, caplog):
    _demo(install)
    assert await _deliver(test_db) == (True, "delivered", None)
    _switch(False)
    with caplog.at_level("INFO", logger="netmapper.notifications"):
        assert await _deliver(test_db) == (False, "skipped", "extension_off")
    assert "extension demo is off" in caplog.text
    assert _sent == ["s"]


async def test_delivery_is_skipped_when_not_imported(install, test_db):
    _demo(install)
    _switch(False)
    _demo(install)  # the next start
    assert extensions.get_plugins() == []
    assert await _deliver(test_db) == (False, "skipped", "extension_off")


def test_dry_run_reports_an_off_extension(install):
    _demo(install)
    rule = SimpleNamespace(
        id=1, is_active=True, throttle_per_minute=None, notification_channel_ids=[7]
    )
    channel = _channel()
    channel.id = 7
    _switch(False)
    (result,) = notifications.dry_run_rule(rule, [channel])["channels"]
    assert result["suppressed_by"] == ["extension_off"]


# ---------------------------------------------------------------------------
# Jobs
# ---------------------------------------------------------------------------


def _started(install) -> BackgroundScheduler:
    _demo(install)
    scheduler = BackgroundScheduler()
    extensions.run_startup(FastAPI(), scheduler)
    scheduler.add_job(print, id="ext.demo-other.tick", trigger="date")
    return scheduler


def _job_ids(scheduler) -> list:
    return sorted(job.id for job in scheduler.get_jobs())


def test_job_skips_and_removes_the_jobs_while_off(install):
    scheduler = _started(install)
    job = scheduler.get_job("ext.demo.tick")
    job.func()
    assert _runs == [1]
    assert not extensions.jobs_removed("demo")
    _switch(False)
    job.func()
    assert _runs == [1]
    assert _job_ids(scheduler) == ["ext.demo-other.tick"]
    assert extensions.jobs_removed("demo")
    job.func()  # a run that was already due


def test_disable_removes_the_jobs_at_once(install):
    scheduler = _started(install)
    _switch(False)
    extensions.on_extension_disabled("demo")
    assert _job_ids(scheduler) == ["ext.demo-other.tick"]
    assert extensions.jobs_removed("demo")
    extensions.on_extension_disabled("demo")
    extensions.on_extension_disabled("never-installed")
