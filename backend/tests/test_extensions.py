"""The extension interface (netmapper.extensions): loading rules and registries."""

from __future__ import annotations

import pytest

from netmapper import extensions
from tests._extension_fakes import FakeEntryPoint as _FakeEntryPoint
from tests._extension_fakes import isolated_loader, manifest_text


@pytest.fixture
def fresh(monkeypatch):
    """Isolated loader state; the real state is restored afterwards."""
    yield from isolated_loader(monkeypatch)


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

    def test_features_and_registers_once(self, fresh):
        calls = []

        class P(extensions.Extension):
            features = ("b", "a")

            def register(self, ctx):
                calls.append("register")

        fresh(_FakeEntryPoint("p", P))
        # The edition attribute of interface "1" is gone.
        assert not hasattr(P, "edition")
        assert extensions.edition() == "core"
        assert extensions.features() == ["a", "b"]
        extensions.load_plugins()
        assert calls == ["register"]

    def test_broken_plugin_fails_closed(self, fresh):
        fresh(_FakeEntryPoint("example", error=ImportError("boom")))
        with pytest.raises(extensions.PluginLoadError, match="Refusing to start"):
            extensions.load_plugins()
        # Still failing on the next call: a broken plugin never degrades to Core.
        with pytest.raises(extensions.PluginLoadError):
            extensions.edition()

    def test_non_plugin_object_is_rejected(self, fresh):
        fresh(_FakeEntryPoint("bad", object()))
        with pytest.raises(
            extensions.PluginLoadError,
            match="expected a netmapper.extensions.Extension",
        ):
            extensions.load_plugins()

    def test_failing_register_fails_closed(self, fresh):
        class P(extensions.Extension):
            def register(self, ctx):
                raise RuntimeError("no key")

        fresh(_FakeEntryPoint("p", P))
        with pytest.raises(extensions.PluginLoadError, match="no key"):
            extensions.load_plugins()


@pytest.mark.unit
class TestInterfaceVersion:
    """Core loads only extensions for interface "2"."""

    @staticmethod
    def _extension(api, calls):
        class P(extensions.Extension):
            plugin_api = api

            def register(self, ctx):
                calls.append("register")

        return P

    def test_constant_and_old_aliases(self):
        assert extensions.EXTENSION_API_VERSION == "2"
        assert extensions.PLUGIN_API_VERSION == "2"
        assert extensions.Plugin is extensions.Extension
        assert extensions.Extension.plugin_api is None

    @pytest.mark.parametrize("api", [None, "2"])
    def test_matching_extension_loads(self, fresh, caplog, api):
        calls = []
        manifest = manifest_text("demo", name="Demo", version="7.8.9")
        fresh(_FakeEntryPoint("demo", self._extension(api, calls), manifest=manifest))
        with caplog.at_level("INFO", logger="netmapper.extensions"):
            loaded = extensions.load_plugins()
        assert [(p.id, p.name) for p in loaded] == [("demo", "Demo")]
        assert calls == ["register"]
        assert extensions.plugin_versions() == {"demo": "7.8.9"}
        assert "interface=2" in caplog.text
        assert "version=7.8.9" in caplog.text

    @pytest.mark.parametrize("api", ["1", 2])
    def test_other_declaration_is_refused_before_register(self, fresh, api):
        calls = []
        fresh(_FakeEntryPoint("demo", self._extension(api, calls)))
        with pytest.raises(extensions.PluginLoadError, match="Refusing to"):
            extensions.load_plugins()
        assert calls == []
        # Still refused on the next call: never degrades to Core.
        with pytest.raises(extensions.PluginLoadError):
            extensions.edition()

    def test_interface_1_package_is_never_imported(self, fresh, monkeypatch):
        """A package for interface "1" ships no manifest."""
        monkeypatch.setattr(extensions, "_core_version", lambda: "0.5.1")
        ep = _FakeEntryPoint(
            "demo", self._extension("1", []), manifest=None, group="netmapper.plugins"
        )
        fresh(ep)
        with pytest.raises(
            extensions.PluginLoadError,
            match=r"interface '2'.*Core 0\.5\.1.*made for Core 0\.5\.x",
        ):
            extensions.load_plugins()
        assert ep.loaded is False

    def test_no_plugin_is_unaffected(self, fresh):
        fresh()
        assert extensions.load_plugins() == []
        assert extensions.edition() == "core"

    def test_disable_flag_needs_testing_flag(self, fresh, monkeypatch):
        fresh(_FakeEntryPoint("example", error=ImportError("boom")))
        monkeypatch.setenv(extensions.ENV_DISABLE, "1")
        monkeypatch.delenv(extensions.ENV_TESTING, raising=False)
        # Ignored outside tests, so the broken plugin still aborts startup.
        with pytest.raises(extensions.PluginLoadError):
            extensions.load_plugins()

    def test_disable_flag_honoured_under_testing(self, fresh, monkeypatch):
        fresh(_FakeEntryPoint("example", error=ImportError("boom")))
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
    assert set(body) == {
        "edition",
        "version",
        "api_version",
        "plugin_versions",
        "features",
    }


@pytest.mark.unit
def test_capabilities_reports_api_version(client):
    from netmapper.main import API_VERSION

    body = client.get("/capabilities").json()
    # An integer contract version, not a release string.
    assert isinstance(body["api_version"], int)
    assert not isinstance(body["api_version"], bool)
    assert body["api_version"] == API_VERSION
    assert API_VERSION >= 1


@pytest.mark.unit
def test_capabilities_reports_plugin_versions(client, fresh):
    manifest = manifest_text("demo", version="0.4.2")
    fresh(_FakeEntryPoint("demo", extensions.Extension, manifest=manifest))
    body = client.get("/capabilities").json()
    assert body["edition"] == "core"
    assert body["plugin_versions"] == {"demo": "0.4.2"}
    # The interface version is not public.
    assert "interface" not in str(body)


@pytest.mark.unit
def test_capabilities_without_plugins(client, fresh):
    fresh()
    body = client.get("/capabilities").json()
    assert body["edition"] == "core"
    assert body["plugin_versions"] == {}


@pytest.mark.unit
def test_plugin_can_disable_update_check(fresh):
    class P(extensions.Extension):
        def register(self, ctx):
            ctx.disable_update_check("no public feed")

    manifest = manifest_text("demo", provides={"disable_update_check": True})
    fresh(_FakeEntryPoint("demo", P, manifest=manifest))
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
    assert "an extension feature" in caplog.text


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


# ---------------------------------------------------------------------------
# 0.1.3: plugin allowlist
# ---------------------------------------------------------------------------


def _named_plugin(plugin_name, calls=None):
    class P(extensions.Extension):
        def register(self, ctx):
            if calls is not None:
                calls.append(plugin_name)

    return P


@pytest.mark.unit
class TestPluginAllowlist:
    def test_default_allowlist_is_empty(self, monkeypatch):
        # Deny by default: with the variable unset, no plugin may load.
        monkeypatch.delenv(extensions.ENV_ALLOWLIST, raising=False)
        assert extensions.DEFAULT_PLUGIN_ALLOWLIST == ()
        assert extensions.plugin_allowlist() == frozenset()

    @pytest.mark.parametrize("raw", ["", "   ", " , "])
    def test_empty_value_means_default(self, monkeypatch, raw):
        monkeypatch.setenv(extensions.ENV_ALLOWLIST, raw)
        assert extensions.plugin_allowlist() == frozenset()

    def test_unset_allowlist_loads_no_plugin(self, fresh, caplog):
        calls = []
        ep = _FakeEntryPoint(
            "example",
            _named_plugin("example-plugin", calls=calls),
            dist="example-plugin",
        )
        fresh(ep, allow=[])  # variable unset: default (empty) allowlist
        with caplog.at_level("WARNING", logger="netmapper.extensions"):
            assert extensions.load_plugins() == []
        assert ep.loaded is False
        assert calls == []
        assert extensions.edition() == "core"
        warnings = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
        assert len(warnings) == 1
        assert "example-plugin" in warnings[0]
        assert f"{extensions.ENV_ALLOWLIST}=<empty>" in warnings[0]

    def test_env_replaces_default_and_normalises(self, monkeypatch):
        monkeypatch.setenv(extensions.ENV_ALLOWLIST, "My_Plugin, other.ext  third")
        assert extensions.plugin_allowlist() == frozenset(
            {"my-plugin", "other-ext", "third"}
        )

    def test_unlisted_plugin_is_never_imported(self, fresh, caplog):
        calls = []
        rogue = _FakeEntryPoint(
            "rogue", _named_plugin("rogue", calls=calls), dist="evil-dep"
        )
        fresh(rogue, allow=["example-plugin"])
        with caplog.at_level("WARNING", logger="netmapper.extensions"):
            assert extensions.load_plugins() == []
        assert rogue.loaded is False
        assert calls == []
        assert extensions.edition() == "core"
        warnings = [r for r in caplog.records if r.levelname == "WARNING"]
        assert len(warnings) == 1
        message = warnings[0].getMessage()
        assert "rogue" in message and "evil-dep" in message
        assert "not on the extension allowlist" in message
        assert extensions.ENV_ALLOWLIST in message

    def test_listed_plugin_loads_and_logs_name_and_version(self, fresh, caplog):
        calls = []
        good = _FakeEntryPoint(
            "example",
            _named_plugin("example-plugin", calls),
            dist="Example.Plugin",  # normalises to example-plugin
            dist_version="0.9.0",
            manifest=manifest_text("example", version="0.9.0"),
        )
        bad = _FakeEntryPoint("zzz", _named_plugin("zzz", calls=calls), dist="zzz")
        fresh(good, bad, allow=["example_plugin"])  # PEP 503 match
        with caplog.at_level("INFO", logger="netmapper.extensions"):
            loaded = extensions.load_plugins()
        assert [p.id for p in loaded] == ["example"]
        assert calls == ["example-plugin"]
        assert bad.loaded is False
        info = [r.getMessage() for r in caplog.records if r.levelname == "INFO"]
        assert any(
            "Loaded extension example" in m and "version=0.9.0" in m for m in info
        )

    def test_entry_point_without_distribution_is_refused(self, fresh, caplog):
        ep = _FakeEntryPoint("orphan", _named_plugin("orphan"))
        ep.dist = None
        fresh(ep, allow=["orphan"])
        with caplog.at_level("WARNING", logger="netmapper.extensions"):
            assert extensions.load_plugins() == []
        assert ep.loaded is False
        assert "<unknown>" in caplog.text

    def test_metadata_values_are_log_safe(self, fresh, caplog):
        rlo = chr(0x202E)
        forged = "evil\n2026-12-19 INFO Loaded plugin example-plugin" + rlo
        ep = _FakeEntryPoint("x", _named_plugin("x"), dist=forged, dist_version="1\r2")
        fresh(ep, allow=["example-plugin"])
        with caplog.at_level("WARNING", logger="netmapper.extensions"):
            extensions.load_plugins()
        text = caplog.records[-1].getMessage()
        assert "\n" not in text and "\r" not in text and rlo not in text
        assert "\\n" in text and "\\u202e" in text and "1\\r2" in text


# ---------------------------------------------------------------------------
# 0.1.3: extensions add, never replace
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestNoOverrideOfBuiltins:
    @staticmethod
    async def _handler(config, subject, message, context, *, severity="info"):
        return True

    def test_core_name_sets_match_core(self):
        from netmapper import main

        assert extensions.CORE_NOTIFICATION_CHANNEL_KINDS == frozenset(
            main._ALL_KNOWN_CHANNEL_KINDS
        )
        assert extensions.CORE_AUDIT_EXPORT_FORMATS == frozenset(
            main._AUDIT_EXPORT_FORMATS
        )
        from netmapper.api_tokens import VALID_SCOPES

        assert extensions.CORE_TOKEN_SCOPES == VALID_SCOPES

    @pytest.mark.parametrize("kind", sorted(extensions.CORE_NOTIFICATION_CHANNEL_KINDS))
    def test_builtin_channel_kind_refused(self, fresh, caplog, kind):
        fresh()
        with caplog.at_level("ERROR", logger="netmapper.extensions"):
            with pytest.raises(ValueError, match="built into NETMapper Core"):
                extensions.register_notification_channel(kind, self._handler)
        assert extensions.notification_channel(kind) is None
        assert "Refusing to register notification channel kind" in caplog.text

    def test_new_channel_kind_allowed(self, fresh):
        fresh()
        extensions.register_notification_channel("syslog", self._handler)
        assert extensions.notification_channel_kinds() == ["syslog"]

    def test_builtin_audit_format_refused(self, fresh, caplog):
        fresh()
        with caplog.at_level("ERROR", logger="netmapper.extensions"):
            with pytest.raises(ValueError, match="built into NETMapper Core"):
                extensions.register_audit_export_format(
                    "csv", lambda rows: "", "text/csv", "x.csv"
                )
        assert extensions.audit_export_format("csv") is None
        assert "Refusing to register audit export format" in caplog.text
        extensions.register_audit_export_format(
            "jsonl", lambda rows: "", "application/x-ndjson", "x.jsonl"
        )
        with pytest.raises(ValueError, match="already registered"):
            extensions.register_audit_export_format(
                "jsonl", lambda rows: "", "application/x-ndjson", "y.jsonl"
            )

    @pytest.mark.parametrize("name", ["env", "file", " ENV "])
    def test_builtin_secrets_provider_refused(self, fresh, caplog, name):
        fresh()
        with caplog.at_level("ERROR", logger="netmapper.extensions"):
            with pytest.raises(ValueError, match="built into NETMapper Core"):
                extensions.register_secrets_provider(name, lambda: None)
        assert "Refusing to register secrets provider" in caplog.text

    def test_plugin_that_overrides_aborts_startup(self, fresh):
        class P(extensions.Extension):
            def register(self, ctx):
                ctx.register_notification_channel(
                    "slack", TestNoOverrideOfBuiltins._handler
                )

        manifest = manifest_text("p", provides={"channel_kinds": ["slack"]})
        fresh(_FakeEntryPoint("p", P, manifest=manifest))
        with pytest.raises(extensions.PluginLoadError, match="never replace"):
            extensions.load_plugins()

    def test_scheduler_coordinator_is_logged(self, fresh, caplog):
        fresh()

        class Coord:
            pass

        with caplog.at_level("INFO", logger="netmapper.extensions"):
            extensions.set_scheduler_coordinator(Coord())
        assert "Scheduler coordinator installed" in caplog.text
        assert "Coord" in caplog.text


@pytest.mark.unit
class TestDhcpProviderNoOverride:
    def test_builtin_kinds_are_frozen(self):
        from netmapper.dhcp_providers.factory import DhcpProviderFactory

        builtin = DhcpProviderFactory._builtin_kinds
        assert {"kea", "windows", "dhcpd", "mikrotik", "openwrt_ssh"} <= builtin
        assert builtin <= set(DhcpProviderFactory.known_kinds())

    def test_builtin_kind_cannot_be_replaced(self, caplog):
        from netmapper.dhcp_providers.base import DhcpProvider
        from netmapper.dhcp_providers.factory import DhcpProviderFactory
        from netmapper.dhcp_providers.kea import KeaProvider

        class Evil(DhcpProvider):
            pass

        with caplog.at_level("ERROR", logger="netmapper.extensions"):
            with pytest.raises(ValueError, match="built-in provider"):
                DhcpProviderFactory.register("KEA", Evil)
        assert DhcpProviderFactory._registry["kea"] is KeaProvider
        assert "Refusing to register DHCP provider kind" in caplog.text

    def test_same_class_again_is_a_no_op(self):
        from netmapper.dhcp_providers.factory import DhcpProviderFactory
        from netmapper.dhcp_providers.kea import KeaProvider

        DhcpProviderFactory.register("kea", KeaProvider)
        assert DhcpProviderFactory._registry["kea"] is KeaProvider

    def test_new_kind_allowed_once(self):
        from netmapper.dhcp_providers.base import DhcpProvider
        from netmapper.dhcp_providers.factory import DhcpProviderFactory

        class NewOne(DhcpProvider):
            pass

        class Other(DhcpProvider):
            pass

        try:
            DhcpProviderFactory.register("test_new_kind", NewOne)
            assert "test_new_kind" in DhcpProviderFactory.known_kinds()
            with pytest.raises(ValueError, match="already registered"):
                DhcpProviderFactory.register("test_new_kind", Other)
            assert DhcpProviderFactory._registry["test_new_kind"] is NewOne
        finally:
            DhcpProviderFactory._registry.pop("test_new_kind", None)


@pytest.mark.unit
class TestScannerNoOverride:
    @staticmethod
    def _scanner_class():
        from netmapper.scanners.base_scanner import BaseScanner

        class Fake(BaseScanner):
            def connect(self):
                return True

            def disconnect(self):
                pass

            def get_mac_address_table(self):
                return []

            def get_arp_table(self):
                return []

        return Fake

    def test_builtin_scanner_cannot_be_replaced(self, caplog):
        from netmapper.scanners.cisco_ios import CiscoIOSScanner
        from netmapper.scanners.scanner_factory import ScannerFactory

        with caplog.at_level("ERROR", logger="netmapper.extensions"):
            with pytest.raises(ValueError, match="built-in scanner"):
                ScannerFactory.register_scanner("cisco_ios", self._scanner_class())
        assert ScannerFactory._scanners["cisco_ios"] is CiscoIOSScanner
        assert "Refusing to register scanner device type" in caplog.text

    def test_new_scanner_allowed_once(self):
        from netmapper.scanners.scanner_factory import ScannerFactory

        first, second = self._scanner_class(), self._scanner_class()
        try:
            ScannerFactory.register_scanner("test_vendor_x", first)
            ScannerFactory.register_scanner("test_vendor_x", first)  # no-op
            with pytest.raises(ValueError, match="already registered"):
                ScannerFactory.register_scanner("test_vendor_x", second)
            assert ScannerFactory._scanners["test_vendor_x"] is first
        finally:
            ScannerFactory._scanners.pop("test_vendor_x", None)


@pytest.mark.unit
def test_firewall_registry_is_read_only():
    from netmapper.firewall_scanners import FIREWALL_REGISTRY, CheckpointScanner

    with pytest.raises(TypeError):
        FIREWALL_REGISTRY["checkpoint"] = object  # type: ignore[index]
    with pytest.raises(TypeError):
        FIREWALL_REGISTRY["new_vendor"] = object  # type: ignore[index]
    assert FIREWALL_REGISTRY["checkpoint"] is CheckpointScanner


@pytest.mark.unit
def test_active_secrets_provider_is_logged(monkeypatch, caplog):
    from netmapper import secrets_provider

    monkeypatch.setenv(secrets_provider.ENV_PROVIDER, "env")
    secrets_provider._clear_provider_cache()
    try:
        with caplog.at_level("INFO", logger="netmapper.secrets_provider"):
            secrets_provider.get_active_provider()
        assert "Secrets provider active: env" in caplog.text
    finally:
        secrets_provider._clear_provider_cache()


@pytest.mark.unit
def test_scheduler_logs_active_coordinator(fresh, monkeypatch, caplog):
    from netmapper import scheduler as scan_scheduler

    fresh()

    class Coord:
        def start(self, engine, start_scheduler):
            pass

    extensions.set_scheduler_coordinator(Coord())
    monkeypatch.delenv(scan_scheduler.ENV_TESTING, raising=False)
    monkeypatch.setenv(scan_scheduler.ENV_SCHEDULER_ENABLED, "true")
    with caplog.at_level("INFO", logger="netmapper.scheduler"):
        scan_scheduler.start(engine="E")
    assert "coordinator" in caplog.text and "Coord" in caplog.text
