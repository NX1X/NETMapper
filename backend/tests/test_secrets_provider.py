"""Tests for backend/secrets_provider.py.

Covers:
  - EnvSecretsProvider: reads from os.environ.
  - FileSecretsProvider: rejects 0644 perms (POSIX); reads 0600 file correctly;
    env overrides file value; missing file returns None.
  - resolve(): falls back through chain correctly; returns default when not found.
  - get_active_provider(): dispatches on NETMAPPER_SECRETS_PROVIDER.

Tests that require POSIX permission semantics are skipped on Windows.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from netmapper.secrets_provider import (
    EnvSecretsProvider,
    FileSecretsProvider,
    _clear_provider_cache,
    get_active_provider,
    resolve,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_POSIX = os.name != "nt"


@pytest.fixture(autouse=True)
def reset_provider_cache():
    """Clear the lru_cache before and after every test."""
    _clear_provider_cache()
    yield
    _clear_provider_cache()


@pytest.fixture(autouse=True)
def isolate_provider_env(monkeypatch):
    """Remove NETMAPPER_SECRETS_PROVIDER so tests start from a clean slate."""
    monkeypatch.delenv("NETMAPPER_SECRETS_PROVIDER", raising=False)
    yield


# ---------------------------------------------------------------------------
# EnvSecretsProvider
# ---------------------------------------------------------------------------


class TestEnvSecretsProvider:
    def test_returns_set_env_var(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_TEST_SECRET_XYZ", "hello")
        p = EnvSecretsProvider()
        assert p.get_secret("NETMAPPER_TEST_SECRET_XYZ") == "hello"

    def test_returns_none_for_unset(self, monkeypatch):
        monkeypatch.delenv("NETMAPPER_TEST_SECRET_XYZ", raising=False)
        p = EnvSecretsProvider()
        assert p.get_secret("NETMAPPER_TEST_SECRET_XYZ") is None

    def test_name(self):
        assert EnvSecretsProvider().name() == "env"


# ---------------------------------------------------------------------------
# FileSecretsProvider
# ---------------------------------------------------------------------------


class TestFileSecretsProvider:
    def _write_json_file(self, tmp_path: Path, data: dict, mode: int) -> str:
        """Write a JSON secrets file with the given permissions, return path."""
        p = tmp_path / "secrets.json"
        p.write_text(json.dumps(data), encoding="utf-8")
        if _POSIX:
            p.chmod(mode)
        return str(p)

    @pytest.mark.skipif(
        not _POSIX, reason="POSIX permission check not applicable on Windows"
    )
    def test_rejects_0644_perms(self, tmp_path, monkeypatch):
        """0644 file (world-readable) must be rejected; get_secret returns None."""
        path = self._write_json_file(
            tmp_path,
            {"NETMAPPER_ENCRYPTION_KEY": "secretvalue"},
            0o644,
        )
        monkeypatch.setenv("NETMAPPER_SECRETS_FILE", path)
        p = FileSecretsProvider()
        # Should refuse to load because of insecure permissions.
        assert p.get_secret("NETMAPPER_ENCRYPTION_KEY") is None
        assert p.load_error is not None
        assert "insecure permissions" in p.load_error

    @pytest.mark.skipif(
        not _POSIX, reason="POSIX permission check not applicable on Windows"
    )
    def test_rejects_0640_perms(self, tmp_path, monkeypatch):
        """0640 (group-readable) is also rejected."""
        path = self._write_json_file(
            tmp_path,
            {"MY_SECRET": "val"},
            0o640,
        )
        monkeypatch.setenv("NETMAPPER_SECRETS_FILE", path)
        p = FileSecretsProvider()
        assert p.get_secret("MY_SECRET") is None
        assert p.load_error is not None

    @pytest.mark.skipif(
        not _POSIX, reason="POSIX permission check not applicable on Windows"
    )
    def test_accepts_0600_perms(self, tmp_path, monkeypatch):
        """0600 file is accepted and returns correct values."""
        path = self._write_json_file(
            tmp_path,
            {"NETMAPPER_ENCRYPTION_KEY": "mykey", "NETMAPPER_JWT_SECRET": "myjwt"},
            0o600,
        )
        monkeypatch.setenv("NETMAPPER_SECRETS_FILE", path)
        p = FileSecretsProvider()
        assert p.get_secret("NETMAPPER_ENCRYPTION_KEY") == "mykey"
        assert p.get_secret("NETMAPPER_JWT_SECRET") == "myjwt"
        assert p.load_error is None

    @pytest.mark.skipif(
        not _POSIX, reason="POSIX permission check not applicable on Windows"
    )
    def test_env_overrides_file(self, tmp_path, monkeypatch):
        """An env var for the same key wins over the file value."""
        path = self._write_json_file(
            tmp_path,
            {"NETMAPPER_JWT_SECRET": "from_file"},
            0o600,
        )
        monkeypatch.setenv("NETMAPPER_SECRETS_FILE", path)
        monkeypatch.setenv("NETMAPPER_JWT_SECRET", "from_env")
        p = FileSecretsProvider()
        assert p.get_secret("NETMAPPER_JWT_SECRET") == "from_env"

    def test_missing_file_returns_none(self, monkeypatch):
        """Non-existent file path returns None without raising."""
        monkeypatch.setenv("NETMAPPER_SECRETS_FILE", "/non/existent/path/secrets.json")
        p = FileSecretsProvider()
        assert p.get_secret("ANY_KEY") is None
        assert p.load_error is not None

    def test_name(self):
        assert FileSecretsProvider().name() == "file"

    def test_invalid_json_returns_none(self, tmp_path, monkeypatch):
        """A file with invalid JSON returns None and sets load_error."""
        p = tmp_path / "secrets.json"
        p.write_text("NOT JSON {{{", encoding="utf-8")
        if _POSIX:
            p.chmod(0o600)
        monkeypatch.setenv("NETMAPPER_SECRETS_FILE", str(p))
        provider = FileSecretsProvider()
        assert provider.get_secret("KEY") is None
        assert provider.load_error is not None

    def test_non_dict_json_returns_none(self, tmp_path, monkeypatch):
        """A file containing a JSON array instead of object returns None."""
        p = tmp_path / "secrets.json"
        p.write_text('["not", "an", "object"]', encoding="utf-8")
        if _POSIX:
            p.chmod(0o600)
        monkeypatch.setenv("NETMAPPER_SECRETS_FILE", str(p))
        provider = FileSecretsProvider()
        assert provider.get_secret("KEY") is None
        assert provider.load_error is not None


# ---------------------------------------------------------------------------
# get_active_provider() dispatch
# ---------------------------------------------------------------------------


class TestGetActiveProvider:
    def test_default_is_env(self, monkeypatch):
        monkeypatch.delenv("NETMAPPER_SECRETS_PROVIDER", raising=False)
        p = get_active_provider()
        assert isinstance(p, EnvSecretsProvider)

    def test_env_provider_explicit(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SECRETS_PROVIDER", "env")
        p = get_active_provider()
        assert isinstance(p, EnvSecretsProvider)

    def test_file_provider(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SECRETS_PROVIDER", "file")
        p = get_active_provider()
        assert isinstance(p, FileSecretsProvider)

    def test_plugin_registered_provider(self, monkeypatch):
        from netmapper import extensions

        class Custom(EnvSecretsProvider):
            pass

        monkeypatch.setitem(extensions._secrets_providers, "custom", Custom)
        monkeypatch.setenv("NETMAPPER_SECRETS_PROVIDER", "custom")
        assert isinstance(get_active_provider(), Custom)

    def test_unknown_provider_falls_back_to_env(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SECRETS_PROVIDER", "unknown_provider_xyz")
        p = get_active_provider()
        assert isinstance(p, EnvSecretsProvider)

    def test_case_insensitive(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SECRETS_PROVIDER", "ENV")
        p = get_active_provider()
        assert isinstance(p, EnvSecretsProvider)


# ---------------------------------------------------------------------------
# resolve() helper
# ---------------------------------------------------------------------------


class TestResolve:
    def test_returns_env_value(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SECRETS_PROVIDER", "env")
        monkeypatch.setenv("NETMAPPER_TEST_RESOLVE_KEY", "resolved_value")
        val = resolve("NETMAPPER_TEST_RESOLVE_KEY")
        assert val == "resolved_value"

    def test_returns_default_when_not_found(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SECRETS_PROVIDER", "env")
        monkeypatch.delenv("NETMAPPER_TEST_MISSING_KEY_ABC", raising=False)
        val = resolve("NETMAPPER_TEST_MISSING_KEY_ABC", default="fallback")
        assert val == "fallback"

    def test_returns_none_when_not_found_no_default(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SECRETS_PROVIDER", "env")
        monkeypatch.delenv("NETMAPPER_TEST_MISSING_KEY_ABC", raising=False)
        val = resolve("NETMAPPER_TEST_MISSING_KEY_ABC")
        assert val is None

    def test_default_not_used_when_value_present(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SECRETS_PROVIDER", "env")
        monkeypatch.setenv("NETMAPPER_TEST_PRESENT_KEY", "actual")
        val = resolve("NETMAPPER_TEST_PRESENT_KEY", default="should_not_appear")
        assert val == "actual"
