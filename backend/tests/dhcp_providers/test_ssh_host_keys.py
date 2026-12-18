"""Tests for the opt-in SSH host key policy of the SSH DHCP providers."""

from __future__ import annotations

from unittest.mock import MagicMock

import paramiko
import pytest

from netmapper.dhcp_providers import ssh_host_keys
from netmapper.dhcp_providers.base import ProviderError
from netmapper.dhcp_providers.ssh_host_keys import (
    ENV_KNOWN_HOSTS_FILE,
    ENV_POLICY,
    apply_host_key_policy,
)


@pytest.fixture(scope="module")
def host_key():
    return paramiko.RSAKey.generate(2048)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv(ENV_POLICY, raising=False)
    monkeypatch.delenv(ENV_KNOWN_HOSTS_FILE, raising=False)


def _policy_of(client: MagicMock):
    client.set_missing_host_key_policy.assert_called_once()
    return client.set_missing_host_key_policy.call_args.args[0]


@pytest.mark.unit
class TestPolicySelection:
    def test_default_is_auto_add_unchanged(self):
        client = MagicMock()
        apply_host_key_policy(client)
        assert isinstance(_policy_of(client), paramiko.AutoAddPolicy)
        client.load_host_keys.assert_not_called()

    @pytest.mark.parametrize("value", ["", "  ", "AUTO-ADD", "auto-add"])
    def test_blank_or_auto_add(self, monkeypatch, value):
        monkeypatch.setenv(ENV_POLICY, value)
        assert ssh_host_keys.host_key_policy() == "auto-add"

    def test_unknown_value_fails_closed(self, monkeypatch):
        monkeypatch.setenv(ENV_POLICY, "yes-please")
        with pytest.raises(ProviderError):
            apply_host_key_policy(MagicMock())

    @pytest.mark.parametrize("policy", ["accept-new", "strict"])
    def test_file_setting_required(self, monkeypatch, policy):
        monkeypatch.setenv(ENV_POLICY, policy)
        with pytest.raises(ProviderError, match=ENV_KNOWN_HOSTS_FILE):
            apply_host_key_policy(MagicMock())

    def test_strict_needs_existing_file(self, monkeypatch, tmp_path):
        monkeypatch.setenv(ENV_POLICY, "strict")
        monkeypatch.setenv(ENV_KNOWN_HOSTS_FILE, str(tmp_path / "missing"))
        with pytest.raises(ProviderError, match="does not exist"):
            apply_host_key_policy(MagicMock())

    def test_strict_loads_file_and_rejects_unknown(self, monkeypatch, tmp_path):
        path = tmp_path / "known_hosts"
        path.write_text("")
        monkeypatch.setenv(ENV_POLICY, "strict")
        monkeypatch.setenv(ENV_KNOWN_HOSTS_FILE, str(path))
        client = MagicMock()
        apply_host_key_policy(client)
        client.load_host_keys.assert_called_once_with(str(path))
        assert isinstance(_policy_of(client), paramiko.RejectPolicy)

    def test_accept_new_without_file_yet(self, monkeypatch, tmp_path):
        monkeypatch.setenv(ENV_POLICY, "accept-new")
        monkeypatch.setenv(ENV_KNOWN_HOSTS_FILE, str(tmp_path / "kh"))
        client = MagicMock()
        apply_host_key_policy(client)
        client.load_host_keys.assert_not_called()
        policy = _policy_of(client)
        assert not isinstance(policy, (paramiko.AutoAddPolicy, paramiko.RejectPolicy))


@pytest.mark.unit
class TestAcceptNew:
    def test_records_first_key(self, monkeypatch, tmp_path, host_key):
        path = tmp_path / "known_hosts"
        monkeypatch.setenv(ENV_POLICY, "accept-new")
        monkeypatch.setenv(ENV_KNOWN_HOSTS_FILE, str(path))

        client = paramiko.SSHClient()
        apply_host_key_policy(client)
        client._policy.missing_host_key(client, "[10.0.0.5]:2222", host_key)

        saved = paramiko.HostKeys(str(path))
        assert saved.check("[10.0.0.5]:2222", host_key)
        assert client.get_host_keys().check("[10.0.0.5]:2222", host_key)

    def test_second_client_knows_recorded_key(self, monkeypatch, tmp_path, host_key):
        path = tmp_path / "known_hosts"
        monkeypatch.setenv(ENV_POLICY, "accept-new")
        monkeypatch.setenv(ENV_KNOWN_HOSTS_FILE, str(path))

        first = paramiko.SSHClient()
        apply_host_key_policy(first)
        first._policy.missing_host_key(first, "dhcp1.example", host_key)

        # The next connection loads the file, so paramiko compares the
        # server key with the recorded one before asking the policy.
        second = paramiko.SSHClient()
        apply_host_key_policy(second)
        assert second.get_host_keys().check("dhcp1.example", host_key)
        other = paramiko.RSAKey.generate(2048)
        assert not second.get_host_keys().check("dhcp1.example", other)

    def test_keeps_other_hosts(self, monkeypatch, tmp_path, host_key):
        path = tmp_path / "known_hosts"
        monkeypatch.setenv(ENV_POLICY, "accept-new")
        monkeypatch.setenv(ENV_KNOWN_HOSTS_FILE, str(path))

        # Two clients created before either records a key: the second save
        # must not drop the first host.
        a = paramiko.SSHClient()
        b = paramiko.SSHClient()
        apply_host_key_policy(a)
        apply_host_key_policy(b)
        a._policy.missing_host_key(a, "host-a", host_key)
        b._policy.missing_host_key(b, "host-b", host_key)

        saved = paramiko.HostKeys(str(path))
        assert saved.check("host-a", host_key)
        assert saved.check("host-b", host_key)
