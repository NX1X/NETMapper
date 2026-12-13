"""crypto in production: no plaintext fallback, no dev key.

Outside production the legacy passthrough stays (see test_crypto.py).
"""

from __future__ import annotations

import pytest
from cryptography.fernet import Fernet

from netmapper import crypto
from netmapper.crypto import DecryptionError, EncryptedJSON

pytestmark = pytest.mark.unit


@pytest.fixture
def prod_key(monkeypatch):
    monkeypatch.setenv("NETMAPPER_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.delenv("NETMAPPER_ENCRYPTION_PASSPHRASE", raising=False)
    monkeypatch.setenv("NETMAPPER_ENV", "production")
    crypto.reset_cache_for_tests()
    yield
    crypto.reset_cache_for_tests()


def test_roundtrip_still_works(prod_key):
    assert crypto.decrypt(crypto.encrypt("s3cret")) == "s3cret"


def test_plaintext_raises(prod_key):
    with pytest.raises(DecryptionError) as info:
        crypto.decrypt("legacy-plaintext-password")
    assert "legacy-plaintext-password" not in str(info.value)


def test_wrong_key_raises(prod_key, monkeypatch):
    token = crypto.encrypt("s3cret")
    monkeypatch.setenv("NETMAPPER_ENCRYPTION_KEY", Fernet.generate_key().decode())
    crypto.reset_cache_for_tests()
    with pytest.raises(DecryptionError):
        crypto.decrypt(token)


def test_encrypted_json_raises(prod_key):
    with pytest.raises(DecryptionError):
        EncryptedJSON().process_result_value('{"password": "x"}', dialect=None)


def test_no_dev_key_in_production(monkeypatch):
    monkeypatch.delenv("NETMAPPER_ENCRYPTION_KEY", raising=False)
    monkeypatch.delenv("NETMAPPER_ENCRYPTION_PASSPHRASE", raising=False)
    monkeypatch.setenv("NETMAPPER_ENV", " Production ")
    crypto.reset_cache_for_tests()
    try:
        with pytest.raises(RuntimeError, match="requires"):
            crypto.encrypt("x")
    finally:
        crypto.reset_cache_for_tests()


def test_development_keeps_passthrough(monkeypatch):
    monkeypatch.setenv("NETMAPPER_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("NETMAPPER_ENV", "development")
    crypto.reset_cache_for_tests()
    try:
        assert crypto.decrypt("legacy") == "legacy"
    finally:
        crypto.reset_cache_for_tests()
