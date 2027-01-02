"""The extension routes (``netmapper.extension_admin``)."""

from __future__ import annotations

import pytest

from netmapper import database, extension_state, extensions
from netmapper.api_tokens import generate_token, hash_token
from netmapper.database import ApiToken, AuditLog

from tests._extension_fakes import (
    FakeEntryPoint,
    isolated_loader,
    manifest_text,
)

MUTATIONS = ("enable", "disable")


@pytest.fixture
def install(monkeypatch, test_db):
    """The fake loader, with its state in the database that the routes use."""
    loader = isolated_loader(monkeypatch)
    install_fakes = next(loader)
    # isolated_loader points SessionLocal at its own database. Use the test
    # database instead, so the loader and get_db see the same rows.
    monkeypatch.setattr(database, "SessionLocal", lambda: _Shared(test_db))
    test_db.add(
        database.SystemSettings(
            key=extension_state.SEED_MODE_KEY, value=extension_state.SEED_UPGRADE
        )
    )
    test_db.commit()
    extension_state.invalidate_cache()
    monkeypatch.delenv("NETMAPPER_SECRETS_PROVIDER", raising=False)
    monkeypatch.delenv("NETMAPPER_ACTIVE_ACTIVE_ENABLED", raising=False)

    def do(*eps, allow=None):
        install_fakes(*eps, allow=allow)
        extensions.load_plugins()

    yield do
    next(loader, None)


class _Shared:
    """``SessionLocal()`` that hands out the test session and keeps it open."""

    def __init__(self, session):
        self.session = session

    def __enter__(self):
        return self.session

    def __exit__(self, *exc):
        return False


def _ep(extension_id, provides=None, **fields):
    return FakeEntryPoint(
        extension_id,
        obj=type("Fake", (extensions.Extension,), {}),
        manifest=manifest_text(extension_id, provides=provides, **fields),
    )


def _post(client, headers, extension_id, verb):
    return client.post(f"/admin/extensions/{extension_id}/{verb}", headers=headers)


def _audit(db, prefix="extension."):
    rows = (
        db.query(AuditLog)
        .filter(AuditLog.action.like(f"{prefix}%"))
        .order_by(AuditLog.id)
    )
    return [r for r in rows if r.action != "extension.first_seen"]


def _get(client, headers, extension_id):
    resp = client.get(f"/admin/extensions/{extension_id}", headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _token(db, user, scope):
    raw, prefix = generate_token()
    db.add(
        ApiToken(
            user_id=user.id,
            name=f"t-{scope}",
            token_hash=hash_token(raw),
            token_prefix=prefix,
            scope=scope,
        )
    )
    db.commit()
    return {"Authorization": f"Bearer {raw}"}


class TestRead:
    def test_list_and_one(self, client, install, auth_headers):
        install(
            _ep(
                "demo",
                name="Demo",
                summary="A demo.",
                version="1.2.3",
                provides={"jobs": ["nightly"]},
            )
        )
        resp = client.get("/admin/extensions", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        (item,) = resp.json()["extensions"]
        assert item == _get(client, auth_headers, "demo")
        assert item["id"] == "demo"
        assert item["name"] == "Demo"
        assert item["summary"] == "A demo."
        assert item["version"] == "1.2.3"
        assert item["interface"] == "2"
        assert item["installed"] and item["enabled"] and item["loaded"]
        assert not item["killed"] and not item["critical"]
        assert not item["restart_needed"]
        assert item["requires"] == []
        assert item["data"] == {"reads": "", "sends": ""}
        assert item["provides"]["jobs"] == ["nightly"]
        assert item["first_seen_at"].endswith("Z")
        assert item["last_seen_at"].endswith("Z")
        assert item["changed_at"] is None

    def test_no_extensions(self, client, install, auth_headers):
        install()
        resp = client.get("/admin/extensions", headers=auth_headers)
        assert resp.json() == {"extensions": []}

    def test_removed_extension_stays_known(self, client, install, auth_headers):
        install(_ep("demo", version="1.2.3"))
        install()
        item = _get(client, auth_headers, "demo")
        assert item["installed"] is False
        assert item["name"] == "demo"
        assert item["version"] == "1.2.3"
        assert item["enabled"] and not item["loaded"]
        assert not item["restart_needed"]
        assert item["data"] is None and item["provides"] is None

    def test_killed(self, client, install, monkeypatch, auth_headers):
        monkeypatch.setenv(extensions.ENV_KILL, "demo")
        install(_ep("demo"))
        item = _get(client, auth_headers, "demo")
        assert item["killed"] and item["enabled"]
        assert not item["loaded"] and not item["restart_needed"]

    def test_unknown_id(self, client, install, auth_headers):
        install()
        resp = client.get("/admin/extensions/nope", headers=auth_headers)
        assert resp.status_code == 404
        assert resp.json()["code"] == "extension_not_found"

    def test_read_token_allowed(self, client, test_db, install, admin_user):
        install(_ep("demo"))
        headers = _token(test_db, admin_user, "read")
        for path in ("/admin/extensions", "/admin/extensions/demo", "/extensions"):
            assert client.get(path, headers=headers).status_code == 200


class TestPermissions:
    @pytest.mark.parametrize("who", ["viewer_headers", "operator_headers"])
    def test_user_gets_403(self, client, install, request, who):
        install(_ep("demo"))
        headers = request.getfixturevalue(who)
        assert client.get("/admin/extensions", headers=headers).status_code == 403
        assert client.get("/admin/extensions/demo", headers=headers).status_code == 403
        for verb in MUTATIONS:
            assert _post(client, headers, "demo", verb).status_code == 403

    def test_anonymous_gets_401(self, client, install):
        install(_ep("demo"))
        for path in ("/admin/extensions", "/admin/extensions/demo", "/extensions"):
            assert client.get(path).status_code == 401
        for verb in MUTATIONS:
            assert _post(client, {}, "demo", verb).status_code == 401

    @pytest.mark.parametrize("verb", MUTATIONS)
    def test_api_token_refused(self, client, test_db, install, admin_user, verb):
        install(_ep("demo"))
        resp = _post(client, _token(test_db, admin_user, "write"), "demo", verb)
        assert resp.status_code == 403
        assert resp.json()["code"] == "session_required"
        assert _audit(test_db) == []

    @pytest.mark.parametrize("verb", MUTATIONS)
    def test_bearer_login_refused(self, client, install, auth_headers, verb):
        install(_ep("demo"))
        client.cookies.clear()
        resp = _post(client, auth_headers, "demo", verb)
        assert resp.status_code == 403
        assert resp.json()["code"] == "session_required"

    @pytest.mark.parametrize("verb", MUTATIONS)
    def test_csrf_required(self, client, test_db, install, admin_session_headers, verb):
        install(_ep("demo"))
        resp = _post(client, {}, "demo", verb)
        assert resp.status_code == 403
        assert resp.json()["code"] == "csrf_failed"
        assert _audit(test_db) == []


class TestChange:
    def test_disable_then_enable(
        self, client, test_db, install, admin_session_headers, admin_user
    ):
        install(_ep("demo"))
        resp = _post(client, admin_session_headers, "demo", "disable")
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["enabled"] is False
        assert body["loaded"] is True
        assert body["restart_needed"] is True
        assert body["changed_at"] is not None
        row = test_db.get(database.ExtensionModule, "demo")
        assert row.enabled is False and row.enabled_by == admin_user.id

        resp = _post(client, admin_session_headers, "demo", "enable")
        assert resp.json()["enabled"] is True
        assert resp.json()["restart_needed"] is False

        first, second = _audit(test_db)
        assert (first.action, second.action) == (
            "extension.disabled",
            "extension.enabled",
        )
        assert first.actor_id == admin_user.id
        assert (first.target_type, first.target_id) == ("extension", "demo")
        assert first.context["changed"] is True

    def test_disable_acts_at_once_only_on_a_change(
        self, client, install, admin_session_headers, monkeypatch
    ):
        install(_ep("demo"))
        calls = []
        monkeypatch.setattr(extensions, "on_extension_disabled", calls.append)
        assert (
            _post(client, admin_session_headers, "demo", "disable").status_code == 200
        )
        assert calls == ["demo"]
        # A second "off" changes nothing, so nothing more happens.
        assert (
            _post(client, admin_session_headers, "demo", "disable").status_code == 200
        )
        assert _post(client, admin_session_headers, "demo", "enable").status_code == 200
        assert calls == ["demo"]

    def test_removed_jobs_need_a_restart(
        self, client, install, admin_session_headers, monkeypatch
    ):
        install(_ep("demo"))
        monkeypatch.setattr(extensions, "jobs_removed", lambda ext_id: ext_id == "demo")
        # On and loaded, but its jobs are gone until the next restart.
        assert _get(client, admin_session_headers, "demo")["restart_needed"] is True

    def test_enable_of_unloaded_needs_restart(
        self, client, install, admin_session_headers
    ):
        install(_ep("first"))
        # Appears after the first sync, so it starts off and is not imported.
        install(_ep("first"), _ep("later"))
        before = _get(client, admin_session_headers, "later")
        assert not before["enabled"] and not before["restart_needed"]
        body = _post(client, admin_session_headers, "later", "enable").json()
        assert body["enabled"] and not body["loaded"] and body["restart_needed"]

    def test_no_change_is_audited(
        self, client, test_db, install, admin_session_headers
    ):
        install(_ep("demo"))
        assert _post(client, admin_session_headers, "demo", "enable").status_code == 200
        (row,) = _audit(test_db)
        assert row.action == "extension.enabled"
        assert row.context["changed"] is False
        assert test_db.get(database.ExtensionModule, "demo").changed_at is None

    def test_dependencies(self, client, test_db, install, admin_session_headers):
        install(_ep("base"), _ep("child", requires=["base"]))
        resp = _post(client, admin_session_headers, "base", "disable")
        assert resp.status_code == 409
        assert resp.json()["code"] == "extension_disable_refused"
        assert "child" in resp.json()["detail"]
        assert test_db.get(database.ExtensionModule, "base").enabled is True

        assert _post(client, admin_session_headers, "child", "disable").is_success
        assert _post(client, admin_session_headers, "base", "disable").is_success
        resp = _post(client, admin_session_headers, "child", "enable")
        assert resp.status_code == 409
        assert resp.json()["code"] == "extension_enable_refused"
        assert "base" in resp.json()["detail"]
        assert test_db.get(database.ExtensionModule, "child").enabled is False

        rows = _audit(test_db)
        assert [r.action for r in rows] == [
            "extension.disable_refused",
            "extension.disabled",
            "extension.disabled",
            "extension.enable_refused",
        ]
        assert "child" in rows[0].context["reason"]
        assert "base" in rows[-1].context["reason"]

    def test_enable_of_removed_is_refused(
        self, client, test_db, install, admin_session_headers
    ):
        install(_ep("demo"))
        install()
        # Off is allowed, so that a reinstall does not start on.
        assert _post(client, admin_session_headers, "demo", "disable").is_success
        resp = _post(client, admin_session_headers, "demo", "enable")
        assert resp.status_code == 409
        assert "not installed" in resp.json()["detail"]
        assert _audit(test_db)[-1].action == "extension.enable_refused"

    @pytest.mark.parametrize("verb", MUTATIONS)
    def test_unknown_id(self, client, test_db, install, admin_session_headers, verb):
        install()
        resp = _post(client, admin_session_headers, "nope", verb)
        assert resp.status_code == 404
        assert resp.json()["code"] == "extension_not_found"
        assert _audit(test_db) == []


class TestCritical:
    @pytest.mark.parametrize(
        "provides, variable, value",
        [
            (
                {"secrets_providers": ["demo-vault"]},
                "NETMAPPER_SECRETS_PROVIDER",
                " Demo-Vault ",
            ),
            (
                {"scheduler_coordinator": True},
                "NETMAPPER_ACTIVE_ACTIVE_ENABLED",
                "true",
            ),
        ],
    )
    def test_refused_while_config_uses_it(
        self,
        client,
        test_db,
        install,
        monkeypatch,
        admin_session_headers,
        provides,
        variable,
        value,
    ):
        install(_ep("demo", critical=True, provides=provides))
        monkeypatch.setenv(variable, value)
        resp = _post(client, admin_session_headers, "demo", "disable")
        assert resp.status_code == 409
        assert resp.json()["code"] == "extension_disable_refused"
        assert variable in resp.json()["detail"]
        assert test_db.get(database.ExtensionModule, "demo").enabled is True
        assert _audit(test_db)[-1].action == "extension.disable_refused"

        monkeypatch.delenv(variable)
        assert _post(client, admin_session_headers, "demo", "disable").is_success


class TestEnabledList:
    def test_user_sees_ids_and_versions_only(
        self, client, install, admin_session_headers, viewer_headers
    ):
        install(_ep("beta", version="2.0.0"), _ep("alpha"))
        client.cookies.clear()
        resp = client.get("/extensions", headers=viewer_headers)
        assert resp.status_code == 200, resp.text
        assert resp.json() == {
            "extensions": [
                {"id": "alpha", "version": "0.0.1"},
                {"id": "beta", "version": "2.0.0"},
            ]
        }

    def test_off_leaves_at_once_and_on_waits_for_restart(
        self, client, install, admin_session_headers
    ):
        install(_ep("first"))
        install(_ep("first"), _ep("later"))
        assert _post(client, admin_session_headers, "first", "disable").is_success
        assert _post(client, admin_session_headers, "later", "enable").is_success
        resp = client.get("/extensions", headers=admin_session_headers)
        assert resp.json() == {"extensions": []}
