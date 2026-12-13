"""
Unit tests for credential encryption at rest (crypto.py + EncryptedString).

Covers the Fernet roundtrip, legacy-plaintext passthrough (migration safety),
and the transparent ORM column behaviour on the Switch model.
"""

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import text

from netmapper import crypto
from netmapper.database import Switch


@pytest.fixture
def real_key(monkeypatch):
    """Configure a real Fernet key for the duration of a test."""
    key = Fernet.generate_key().decode()
    monkeypatch.setenv(crypto.ENV_KEY, key)
    crypto.reset_cache_for_tests()
    yield key
    crypto.reset_cache_for_tests()


@pytest.mark.unit
class TestCryptoPrimitives:
    def test_roundtrip(self, real_key):
        assert crypto.decrypt(crypto.encrypt("s3cret-pw")) == "s3cret-pw"

    def test_roundtrip_empty_string(self, real_key):
        assert crypto.decrypt(crypto.encrypt("")) == ""

    def test_ciphertext_is_not_plaintext(self, real_key):
        token = crypto.encrypt("hunter2")
        assert "hunter2" not in token

    def test_encryption_is_non_deterministic(self, real_key):
        # Fernet embeds a timestamp + IV, so identical input -> different tokens
        assert crypto.encrypt("same") != crypto.encrypt("same")

    def test_legacy_plaintext_passthrough(self, real_key):
        # A value we never produced must come back untouched, not raise.
        assert (
            crypto.decrypt("legacy-plaintext-password") == "legacy-plaintext-password"
        )

    def test_decrypt_with_wrong_key_returns_input(self, monkeypatch):
        monkeypatch.setenv(crypto.ENV_KEY, Fernet.generate_key().decode())
        crypto.reset_cache_for_tests()
        token = crypto.encrypt("abc")
        monkeypatch.setenv(crypto.ENV_KEY, Fernet.generate_key().decode())
        crypto.reset_cache_for_tests()
        # Undecryptable under the new key -> treated as legacy plaintext.
        assert crypto.decrypt(token) == token
        crypto.reset_cache_for_tests()

    def test_none_is_rejected(self, real_key):
        with pytest.raises(ValueError):
            crypto.encrypt(None)
        with pytest.raises(ValueError):
            crypto.decrypt(None)

    def test_is_configured(self, monkeypatch):
        monkeypatch.delenv(crypto.ENV_KEY, raising=False)
        monkeypatch.delenv(crypto.ENV_PASSPHRASE, raising=False)
        assert crypto.is_configured() is False
        monkeypatch.setenv(crypto.ENV_PASSPHRASE, "correct horse battery staple")
        assert crypto.is_configured() is True

    def test_passphrase_key_is_stable(self, monkeypatch):
        monkeypatch.delenv(crypto.ENV_KEY, raising=False)
        monkeypatch.setenv(crypto.ENV_PASSPHRASE, "a-strong-passphrase")
        crypto.reset_cache_for_tests()
        token = crypto.encrypt("data")
        crypto.reset_cache_for_tests()  # simulate a process restart
        assert crypto.decrypt(token) == "data"
        crypto.reset_cache_for_tests()


@pytest.mark.unit
class TestEncryptedSwitchPassword:
    def test_password_roundtrips_through_orm(self, test_db, real_key):
        sw = Switch(
            name="Core",
            ip_address="10.0.0.1",
            username="admin",
            password="pl:nt3xt-pw",
        )
        test_db.add(sw)
        test_db.commit()
        test_db.refresh(sw)
        # Plaintext to application code...
        assert sw.password == "pl:nt3xt-pw"

    def test_password_is_ciphertext_at_rest(self, test_db, real_key):
        sw = Switch(
            name="Edge",
            ip_address="10.0.0.2",
            username="admin",
            password="should-be-encrypted",
        )
        test_db.add(sw)
        test_db.commit()
        # ...ciphertext in the actual DB cell (raw Core read bypasses the ORM type)
        raw = test_db.execute(
            text("SELECT password FROM switches WHERE id = :i"), {"i": sw.id}
        ).scalar_one()
        assert raw != "should-be-encrypted"
        assert "should-be-encrypted" not in raw

    def test_legacy_plaintext_row_is_readable(self, test_db, real_key):
        # Simulate a row written before encryption existed.
        # Postgres requires the boolean literal as TRUE/FALSE, not 1/0.
        is_active_literal = "true" if test_db.bind.dialect.name == "postgresql" else "1"
        test_db.execute(
            text(
                "INSERT INTO switches (name, ip_address, username, password, "
                "port, device_type, is_active) VALUES "
                "('Old', '10.0.0.9', 'admin', 'legacy-plain', 22, 'hp_comware', "
                f"{is_active_literal})"
            )
        )
        test_db.commit()
        sw = test_db.query(Switch).filter(Switch.ip_address == "10.0.0.9").one()
        assert sw.password == "legacy-plain"
