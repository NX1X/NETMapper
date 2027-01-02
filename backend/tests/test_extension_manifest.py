"""Reading and checking netmapper-extension.toml (netmapper.extension_manifest)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from netmapper import extension_manifest as em
from netmapper import plugin_migrations
from netmapper.db_self_check import EXTENSION_VERSION_TABLE_PREFIX
from tests._extension_fakes import FakeDist, manifest_text, remove_fake_files

_SCHEMA = Path(__file__).resolve().parents[2] / "docs/extensions/manifest.schema.json"


@pytest.fixture(autouse=True)
def _cleanup():
    yield
    remove_fake_files()


def _parse(**kwargs):
    return em.parse_manifest(manifest_text(**kwargs).encode())


@pytest.mark.unit
def test_minimal_manifest_and_defaults():
    manifest = _parse(extension_id="demo-export")
    assert manifest.id == "demo-export"
    assert manifest.interface == "2"
    assert manifest.requires == ()
    assert manifest.critical is False and manifest.default_enabled is False
    assert manifest.route_prefixes == () and manifest.table_prefix is None
    assert len(manifest.sha256) == 64


@pytest.mark.unit
def test_full_manifest():
    manifest = _parse(
        extension_id="demo",
        critical=True,
        min_core_revision="0063_firmware_versions",
        migrations="demo/migrations/versions",
        provides={
            "route_prefixes": ["/ext/demo/"],
            "permissions": [("demo:run", "Run it")],
            "token_scopes": ["demo:read"],
            "secrets_providers": ["demo"],
            "scheduler_coordinator": True,
            "legal_acceptance_hook": True,
            "table_prefix": "ext_demo_",
            "ui": True,
        },
    )
    assert manifest.permissions == (("demo:run", "Run it"),)
    assert manifest.scheduler_coordinator and manifest.legal_acceptance_hook
    assert manifest.migrations == "demo/migrations/versions"


@pytest.mark.unit
@pytest.mark.parametrize(
    "fields, provides, message",
    [
        ({"id": "Demo"}, None, "invalid id"),
        ({"id": "demo_x"}, None, "invalid id"),
        ({"id": "demo\n"}, None, "invalid id"),
        ({"id": "a" * 40}, None, "invalid id"),
        ({"name": None}, None, "missing required keys: name"),
        ({"name": ""}, None, "name must be"),
        ({"version": "1.0"}, None, "not a Semantic Version"),
        ({"interface": "1"}, None, "provides extension interface '2'"),
        ({"interface": 2}, None, "provides extension interface '2'"),
        ({"requires": "other"}, None, "requires must be a list"),
        ({"requires": ["Bad"]}, None, "invalid entry"),
        ({"requires": ["a", "a"]}, None, "repeated entry"),
        ({"critical": "yes"}, None, "critical must be true or false"),
        ({"min_core_revision": "no spaces"}, None, "invalid min_core_revision"),
        ({"surprise": 1}, None, "unknown keys: 'surprise'"),
        ({"migrations": "../x"}, None, "relative directory"),
        ({"migrations": "/abs"}, None, "relative directory"),
        ({"migrations": "v"}, None, "needs min_core_revision"),
        ({}, {"surprise": []}, "unknown keys"),
        ({}, {"route_prefixes": ["/ext/other/"]}, "may only hold"),
        ({}, {"route_prefixes": ["/ext/demo"]}, "may only hold"),
        ({}, {"route_prefixes": ["/"]}, "may only hold"),
        ({}, {"permissions": [("other:run", "x")]}, "must start with 'demo:'"),
        ({}, {"permissions": [("demo:run", "")]}, "description"),
        ({}, {"permissions": [("demo:a", "x"), ("demo:a", "y")]}, "repeated key"),
        ({}, {"token_scopes": ["Bad Scope"]}, "invalid entry"),
        ({}, {"jobs": ["a.b"]}, "invalid entry"),
        ({}, {"table_prefix": "ext_other_"}, "must be 'ext_demo_'"),
        ({}, {"ui": "yes"}, "true or false"),
        ({}, {"secrets_providers": ["x"]}, "needs critical = true"),
        ({}, {"scheduler_coordinator": True}, "needs critical = true"),
    ],
)
def test_rule_violations(fields, provides, message):
    fields = dict(fields)
    extension_id = fields.pop("id", "demo")
    text = manifest_text(extension_id, provides=provides, **fields)
    with pytest.raises(em.ManifestError, match=message):
        em.parse_manifest(text.encode())


@pytest.mark.unit
@pytest.mark.parametrize("raw", [b"id = ", b"\xff\xfe"])
def test_unreadable_toml(raw):
    with pytest.raises(em.ManifestError, match="not valid TOML"):
        em.parse_manifest(raw)


@pytest.mark.unit
def test_error_keeps_a_valid_id_for_the_kill_switch():
    with pytest.raises(em.ManifestError) as caught:
        _parse(extension_id="demo", version="x")
    assert caught.value.extension_id == "demo"
    with pytest.raises(em.ManifestError) as caught:
        _parse(extension_id="NO", version="x")
    assert caught.value.extension_id is None


@pytest.mark.unit
def test_distribution_without_a_manifest():
    with pytest.raises(em.ManifestError, match="has no netmapper-extension.toml"):
        em.read_manifest(FakeDist("x"))


@pytest.mark.unit
def test_distribution_with_two_manifests():
    dist = FakeDist("x", manifest=manifest_text("x"))
    dist.files = dist.files * 2
    with pytest.raises(em.ManifestError, match="more than one"):
        em.read_manifest(dist)


@pytest.mark.unit
def test_keys_and_id_limit_match_the_published_schema():
    schema = json.loads(_SCHEMA.read_text(encoding="utf-8"))
    assert set(schema["properties"]) == set(em._TOP_KEYS)
    assert set(schema["properties"]["provides"]["properties"]) == set(em._PROVIDES_KEYS)
    assert schema["properties"]["id"]["maxLength"] == em.EXTENSION_ID_MAX
    assert schema["$defs"]["extensionId"]["maxLength"] == em.EXTENSION_ID_MAX


@pytest.mark.unit
def test_id_helpers_are_shared_with_the_migrations():
    longest = 63 - len(EXTENSION_VERSION_TABLE_PREFIX) - len("_pkc")
    assert em.EXTENSION_ID_MAX == longest
    assert plugin_migrations.table_prefix("demo-x") == em.table_prefix_for("demo-x")
    assert em.table_prefix_for("demo-x") == "ext_demo_x_"
