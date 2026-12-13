"""Edition plugin API (netmapper.extensions): loading rules and registries."""

from __future__ import annotations

import pytest

from netmapper import extensions


class _FakeEntryPoint:
    def __init__(self, name, obj=None, error=None):
        self.name, self.value, self._obj, self._error = name, f"fake:{name}", obj, error

    def load(self):
        if self._error:
            raise self._error
        return self._obj


@pytest.fixture
def fresh(monkeypatch):
    """Isolated loader state; the real state is restored afterwards."""
    saved = (
        extensions._plugins,
        dict(extensions._channel_kinds),
        dict(extensions._secrets_providers),
        extensions._scheduler_coordinator,
        dict(extensions._audit_export_formats),
        set(extensions._token_scopes),
        list(extensions._legal_acceptance_hooks),
        extensions._update_check_disabled_reason,
    )
    extensions._reset_for_tests()
    monkeypatch.delenv(extensions.ENV_DISABLE, raising=False)

    def install(*eps):
        monkeypatch.setattr(
            extensions.metadata, "entry_points", lambda group: list(eps)
        )

    yield install
    extensions._reset_for_tests()
    extensions._plugins = saved[0]
    extensions._channel_kinds.update(saved[1])
    extensions._secrets_providers.update(saved[2])
    extensions._scheduler_coordinator = saved[3]
    extensions._audit_export_formats.update(saved[4])
    extensions._token_scopes.update(saved[5])
    extensions._legal_acceptance_hooks.extend(saved[6])
    extensions._update_check_disabled_reason = saved[7]


@pytest.mark.unit
class TestLoading:
    def test_no_plugins_means_core_edition(self, fresh):
        fresh()
        assert extensions.get_plugins() == []
        assert extensions.edition() == "core"
        assert extensions.features() == []
        assert extensions.migration_paths() == []
        assert extensions.plugin_versions() == {}
        assert extensions.update_check_disabled_reason() is None

    def test_plugin_sets_edition_and_features_and_registers_once(self, fresh):
        calls = []

        class P(extensions.Plugin):
            name, edition, features = "p", "pro", ("b", "a")
            plugin_api = extensions.PLUGIN_API_VERSION

            def register(self):
                calls.append("register")

        fresh(_FakeEntryPoint("p", P))
        assert extensions.edition() == "pro"
        assert extensions.features() == ["a", "b"]
        extensions.load_plugins()
        assert calls == ["register"]

    def test_broken_plugin_fails_closed(self, fresh):
        fresh(_FakeEntryPoint("pro", error=ImportError("boom")))
        with pytest.raises(extensions.PluginLoadError, match="Refusing to start"):
            extensions.load_plugins()
        # Still failing on the next call: a broken plugin never degrades to Core.
        with pytest.raises(extensions.PluginLoadError):
            extensions.edition()

    def test_non_plugin_object_is_rejected(self, fresh):
        fresh(_FakeEntryPoint("bad", object()))
        with pytest.raises(
            extensions.PluginLoadError, match="expected a netmapper.extensions.Plugin"
        ):
            extensions.load_plugins()

    def test_failing_register_fails_closed(self, fresh):
        class P(extensions.Plugin):
            plugin_api = extensions.PLUGIN_API_VERSION

            def register(self):
                raise RuntimeError("no key")

        fresh(_FakeEntryPoint("p", P))
        with pytest.raises(extensions.PluginLoadError, match="no key"):
            extensions.load_plugins()


@pytest.mark.unit
class TestPluginApiVersion:
    """Core loads a plugin only if its plugin_api equals PLUGIN_API_VERSION."""

    @staticmethod
    def _plugin(api, calls):
        class P(extensions.Plugin):
            name, edition = "demo-plugin", "demo"
            plugin_api = api
            version = "7.8.9"

            def register(self):
                calls.append("register")

        return P

    def test_constant_is_one_integer_string(self):
        assert extensions.PLUGIN_API_VERSION == "1"
        assert extensions.Plugin.plugin_api is None

    def test_matching_plugin_loads(self, fresh, caplog):
        calls = []
        fresh(_FakeEntryPoint("demo", self._plugin("1", calls)))
        with caplog.at_level("INFO", logger="netmapper.extensions"):
            plugins = extensions.load_plugins()
        assert [p.name for p in plugins] == ["demo-plugin"]
        assert calls == ["register"]
        assert extensions.edition() == "demo"
        assert extensions.plugin_versions() == {"demo-plugin": "7.8.9"}
        assert "plugin_api=1" in caplog.text
        assert "version=7.8.9" in caplog.text

    def test_mismatched_plugin_is_refused_before_register(self, fresh, caplog):
        calls = []
        fresh(_FakeEntryPoint("demo", self._plugin("2", calls)))
        with caplog.at_level("ERROR", logger="netmapper.extensions"):
            with pytest.raises(extensions.PluginLoadError, match="Refusing to"):
                extensions.load_plugins()
        assert calls == []
        errors = [r.getMessage() for r in caplog.records if r.levelname == "ERROR"]
        assert len(errors) == 1
        assert "declares plugin API '2'" in errors[0]
        assert "provides plugin API '1'" in errors[0]
        assert "'demo-plugin'" in errors[0]
        # Still refused on the next call: never degrades to Core.
        with pytest.raises(extensions.PluginLoadError):
            extensions.edition()

    def test_missing_declaration_is_refused(self, fresh, caplog):
        calls = []
        fresh(_FakeEntryPoint("demo", self._plugin(None, calls)))
        with caplog.at_level("ERROR", logger="netmapper.extensions"):
            with pytest.raises(
                extensions.PluginLoadError, match="declares no plugin API"
            ):
                extensions.load_plugins()
        assert calls == []
        assert "provides plugin API '1'" in caplog.text

    def test_integer_declaration_is_refused(self, fresh):
        """Exact match only: the integer 1 is not the string "1"."""
        fresh(_FakeEntryPoint("demo", self._plugin(1, [])))
        with pytest.raises(extensions.PluginLoadError):
            extensions.load_plugins()

    def test_error_names_core_version_and_minor_line(self, fresh, monkeypatch):
        monkeypatch.setattr(extensions, "_core_version", lambda: "0.3.1")
        fresh(_FakeEntryPoint("demo", self._plugin("2", [])))
        with pytest.raises(
            extensions.PluginLoadError,
            match=r"Core 0\.3\.1 provides plugin API '1'.*made for Core 0\.3\.x",
        ):
            extensions.load_plugins()

    def test_no_plugin_is_unaffected(self, fresh):
        fresh()
        assert extensions.load_plugins() == []
        assert extensions.edition() == "core"

    def test_disable_flag_needs_testing_flag(self, fresh, monkeypatch):
        fresh(_FakeEntryPoint("pro", error=ImportError("boom")))
        monkeypatch.setenv(extensions.ENV_DISABLE, "1")
        monkeypatch.delenv(extensions.ENV_TESTING, raising=False)
        # Ignored outside tests, so the broken plugin still aborts startup.
        with pytest.raises(extensions.PluginLoadError):
            extensions.load_plugins()

    def test_disable_flag_honoured_under_testing(self, fresh, monkeypatch):
        fresh(_FakeEntryPoint("pro", error=ImportError("boom")))
        monkeypatch.setenv(extensions.ENV_DISABLE, "1")
        monkeypatch.setenv(extensions.ENV_TESTING, "1")
        assert extensions.load_plugins() == []


@pytest.mark.unit
class TestRegistries:
    def test_channel_kind_roundtrip_and_duplicates(self, fresh):
        fresh()

        async def handler(config, subject, message, context, *, severity="info"):
            return True

        extensions.register_notification_channel("demo", handler)
        assert extensions.notification_channel("demo").handler is handler
        assert extensions.notification_channel_kinds() == ["demo"]
        with pytest.raises(ValueError, match="already registered"):
            extensions.register_notification_channel("demo", handler)

    def test_secrets_provider_name_is_normalised(self, fresh):
        fresh()
        extensions.register_secrets_provider(" Vault ", lambda: "v")
        assert extensions.secrets_provider_factory("vault")() == "v"
        assert extensions.secrets_provider_factory("nope") is None

    def test_single_scheduler_coordinator(self, fresh):
        fresh()
        extensions.set_scheduler_coordinator(object())
        with pytest.raises(ValueError):
            extensions.set_scheduler_coordinator(object())


@pytest.mark.unit
def test_capabilities_endpoint(client):
    body = client.get("/capabilities").json()
    assert body["edition"] == extensions.edition()
    assert body["features"] == extensions.features()
    assert body["plugin_versions"] == extensions.plugin_versions()
    assert set(body) == {"edition", "version", "plugin_versions", "features"}


@pytest.mark.unit
def test_capabilities_reports_plugin_versions(client, fresh):
    class P(extensions.Plugin):
        name, edition = "demo-plugin", "demo"
        plugin_api = extensions.PLUGIN_API_VERSION
        version = "0.4.2"

    fresh(_FakeEntryPoint("demo", P))
    body = client.get("/capabilities").json()
    assert body["edition"] == "demo"
    assert body["plugin_versions"] == {"demo-plugin": "0.4.2"}
    # The plugin API version is not public.
    assert "plugin_api" not in str(body)


@pytest.mark.unit
def test_capabilities_without_plugins(client, fresh):
    fresh()
    body = client.get("/capabilities").json()
    assert body["edition"] == "core"
    assert body["plugin_versions"] == {}


@pytest.mark.unit
def test_plugin_can_disable_update_check(fresh):
    class P(extensions.Plugin):
        plugin_api = extensions.PLUGIN_API_VERSION

        def register(self):
            extensions.disable_update_check("no public feed")

    fresh(_FakeEntryPoint("demo", P))
    assert extensions.update_check_disabled_reason() == "no public feed"


@pytest.mark.unit
def test_core_rejects_channel_kinds_it_does_not_ship(client, auth_headers, fresh):
    """Without an edition plugin, syslog and the EDR kinds are not valid."""
    fresh()
    for kind in ("syslog", "crowdstrike"):
        resp = client.post(
            "/notification-channels",
            json={
                "name": kind,
                "type": kind,
                "config": {"host": "h"},
                "is_active": True,
            },
            headers=auth_headers,
        )
        assert resp.status_code == 422, kind


@pytest.mark.unit
def test_core_audit_export_is_csv_only(client, auth_headers, fresh):
    fresh()
    assert (
        client.get(
            "/admin/audit-log/export?format=csv", headers=auth_headers
        ).status_code
        == 200
    )
    resp = client.get("/admin/audit-log/export?format=jsonl", headers=auth_headers)
    assert resp.status_code == 422
    # No explicit format: the org default ("json") is not shipped by Core, so
    # the export falls back to CSV instead of failing.
    resp = client.get("/admin/audit-log/export", headers=auth_headers)
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/csv")


@pytest.mark.unit
def test_core_token_scopes_are_coarse(fresh):
    from netmapper.api_tokens import parse_scope, valid_scopes

    fresh()
    assert valid_scopes() == frozenset({"read", "write"})
    assert parse_scope("read write") == frozenset({"read", "write"})
    with pytest.raises(ValueError, match="Unknown scope"):
        parse_scope("read:devices")
    extensions.register_token_scopes(["read:devices"])
    assert parse_scope("read:devices") == frozenset({"read:devices"})


@pytest.mark.unit
def test_core_scheduler_warns_when_active_active_requested(fresh, monkeypatch, caplog):
    """Core is single-node: the active-active flag cannot silently do nothing."""
    from netmapper import scheduler as scan_scheduler

    fresh()
    # conftest sets NETMAPPER_TESTING for the whole run; this test wants the
    # real start() path, with _start_scheduler_as_leader patched out below.
    monkeypatch.delenv(scan_scheduler.ENV_TESTING, raising=False)
    monkeypatch.setenv(scan_scheduler.ENV_SCHEDULER_ENABLED, "true")
    monkeypatch.setenv(scan_scheduler.ENV_ACTIVE_ACTIVE, "true")
    started = []
    monkeypatch.setattr(
        scan_scheduler, "_start_scheduler_as_leader", lambda: started.append(1)
    )
    with caplog.at_level("WARNING", logger="netmapper.scheduler"):
        scan_scheduler.start(engine=object())
    assert started == [1]
    assert "NETMapper Pro feature" in caplog.text


@pytest.mark.unit
def test_scheduler_defers_to_registered_coordinator(fresh, monkeypatch):
    from netmapper import scheduler as scan_scheduler

    fresh()
    calls = []

    class Coord:
        def start(self, engine, start_scheduler):
            calls.append(("start", engine))

        def cancel_pending(self):
            calls.append("cancel")

        def stop(self, engine):
            calls.append(("stop", engine))

    extensions.set_scheduler_coordinator(Coord())
    monkeypatch.delenv(scan_scheduler.ENV_TESTING, raising=False)
    monkeypatch.setenv(scan_scheduler.ENV_SCHEDULER_ENABLED, "true")
    monkeypatch.setattr(
        scan_scheduler, "_start_scheduler_as_leader", lambda: calls.append("direct")
    )
    scan_scheduler.start(engine="E")
    scan_scheduler.stop(engine="E")
    assert calls == [("start", "E"), "cancel", ("stop", "E")]


@pytest.mark.unit
def test_core_sends_no_operator_email_on_legal_acceptance(fresh):
    """Core must not notify anyone outside the deployment about acceptances."""
    from netmapper import legal

    fresh()
    assert extensions.legal_acceptance_hooks() == []
    assert not hasattr(legal, "OPERATOR_EMAIL")
    assert not hasattr(legal.LegalDocumentService, "_send_acceptance_email_sync")


@pytest.mark.unit
def test_failing_legal_hook_does_not_break_acceptance(fresh, test_db):
    from netmapper.database import LegalDocument, User
    from netmapper.legal import LegalDocumentService

    fresh()

    def boom(**_kwargs):
        raise RuntimeError("smtp down")

    extensions.register_legal_acceptance_hook(boom)
    user = User(username="u1", hashed_password="x", role="viewer")
    doc = LegalDocument(
        slug="aup", title="AUP", version="1", body_md="b", is_active=True
    )
    test_db.add_all([user, doc])
    test_db.commit()
    row = LegalDocumentService.record_acceptance(test_db, user.id, doc.id, "127.0.0.1")
    assert row.id is not None
