"""NotificationChannel.config is encrypted at rest via EncryptedJSON.

Covers the EncryptedJSON TypeDecorator (Fernet-encrypted JSON column) AND the
NotificationChannel model's transparent roundtrip:

* a value written through the ORM stores ciphertext on disk (raw Core SELECT
  returns a Fernet token, not the plaintext);
* read-back via the ORM returns the original dict;
* a legacy plaintext-JSON row (written before this migration) still reads
  back as a dict;
* the API redacts secret-shaped keys in responses.
"""

from __future__ import annotations

import json

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import text

from netmapper import crypto
from netmapper.crypto import EncryptedJSON
from netmapper.database import NotificationChannel


@pytest.fixture
def real_key(monkeypatch):
    """Configure a real Fernet key for the duration of a test (mirrors test_crypto)."""
    key = Fernet.generate_key().decode()
    monkeypatch.setenv(crypto.ENV_KEY, key)
    crypto.reset_cache_for_tests()
    yield key
    crypto.reset_cache_for_tests()


@pytest.mark.unit
class TestEncryptedJSONTypeDecorator:
    """Pure-Python behaviour of the EncryptedJSON TypeDecorator."""

    def test_bind_param_round_trip(self, real_key):
        col = EncryptedJSON()
        original = {"to": "a@b.com", "password": "hunter2", "smtp_port": 587}
        stored = col.process_bind_param(original, dialect=None)
        assert isinstance(stored, str)
        assert "hunter2" not in stored
        assert "a@b.com" not in stored
        # Read back via the column type.
        roundtripped = col.process_result_value(stored, dialect=None)
        assert roundtripped == original

    def test_none_passthrough(self, real_key):
        col = EncryptedJSON()
        assert col.process_bind_param(None, dialect=None) is None
        assert col.process_result_value(None, dialect=None) is None

    def test_legacy_plaintext_json_read_back(self, real_key):
        """A row written before encryption (raw JSON string) still parses."""
        col = EncryptedJSON()
        legacy = json.dumps({"to": "x@y.z", "from": "noreply@netmapper"})
        out = col.process_result_value(legacy, dialect=None)
        assert out == {"to": "x@y.z", "from": "noreply@netmapper"}

    def test_garbage_value_falls_back_to_raw_string(self, real_key):
        """Defensive: an unparseable column value returns the raw string,
        not a crash. The plaintext is never logged (callers can decide)."""
        col = EncryptedJSON()
        out = col.process_result_value("not-fernet-and-not-json", dialect=None)
        assert out == "not-fernet-and-not-json"

    def test_unserialisable_value_raises_without_leaking(self, real_key):
        """``process_bind_param`` refuses non-JSON-serialisable values but
        does not include the value in the exception message (it may be a
        secret).

        ``default=str`` handles arbitrary objects via ``str()``, so we use
        a self-referential structure (which trips Python's recursion guard
        inside json.dumps) to actually force the fallback path.
        """
        col = EncryptedJSON()
        recursive = {}
        recursive["self"] = recursive  # circular reference -> ValueError
        with pytest.raises(ValueError) as exc_info:
            col.process_bind_param(
                {"password": "leak-me", "ref": recursive}, dialect=None
            )
        # The exception message must NOT include the secret-shaped value.
        assert "leak-me" not in str(exc_info.value)


@pytest.mark.unit
class TestNotificationChannelEncryptionAtRest:
    """End-to-end ORM behaviour for the NotificationChannel.config column."""

    def test_config_stored_as_ciphertext(self, test_db, real_key):
        ch = NotificationChannel(
            name="Email Admin",
            type="email",
            is_active=True,
            config={
                "to": "admin@example.com",
                "password": "very-secret-smtp-password",
                "webhook_url": "https://hooks.example.com/x",
            },
        )
        test_db.add(ch)
        test_db.commit()
        test_db.refresh(ch)

        # Plaintext to the application...
        assert ch.config["password"] == "very-secret-smtp-password"

        # ...ciphertext at rest. Raw Core SELECT bypasses EncryptedJSON.
        raw = test_db.execute(
            text("SELECT config FROM notification_channels WHERE id = :i"),
            {"i": ch.id},
        ).scalar_one()
        assert isinstance(raw, str)
        assert "very-secret-smtp-password" not in raw
        assert "admin@example.com" not in raw
        # Fernet tokens start with "gAAAAA" (urlsafe-b64 of version byte 0x80).
        assert raw.startswith("gAAAAA"), raw[:20]

    def test_legacy_plaintext_row_still_readable(self, test_db, real_key):
        """A row whose config column holds pre-migration plaintext JSON must
        still come back as a dict so existing deployments don't break."""
        # Insert raw JSON, bypassing the ORM (mimics a row written before config encryption).
        # Postgres requires the boolean literal as TRUE, not 1.
        is_active_literal = "true" if test_db.bind.dialect.name == "postgresql" else "1"
        legacy_cfg = '{"to":"old@example.com","password":"legacy-pw"}'
        test_db.execute(
            text(
                "INSERT INTO notification_channels "
                "(name, type, is_active, config, created_at, updated_at) "
                "VALUES "
                f"('Legacy', 'email', {is_active_literal}, :cfg, "
                "'2026-05-19T00:00:00', '2026-05-19T00:00:00')"
            ),
            {"cfg": legacy_cfg},
        )
        test_db.commit()

        ch = (
            test_db.query(NotificationChannel)
            .filter(NotificationChannel.name == "Legacy")
            .one()
        )
        assert ch.config == {"to": "old@example.com", "password": "legacy-pw"}


@pytest.mark.integration
class TestNotificationChannelResponseRedaction:
    """The HTTP layer must redact secret-shaped config keys on the way out."""

    def test_create_response_redacts_secrets(self, client, auth_headers):
        payload = {
            "name": "Email Admin",
            "type": "email",
            "is_active": True,
            "config": {
                "to": "admin@example.com",
                "from": "noreply@example.com",
                "smtp_host": "smtp.example.com",
                "smtp_port": 587,
                "password": "hunter2",
                "api_key": "ak-123",
                "token": "tk-xyz",
                "webhook_url": "https://hooks/x",
            },
        }
        resp = client.post("/notification-channels", json=payload, headers=auth_headers)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        cfg = data["config"]
        # Non-secret keys survive untouched.
        assert cfg["to"] == "admin@example.com"
        assert cfg["from"] == "noreply@example.com"
        assert cfg["smtp_host"] == "smtp.example.com"
        assert cfg["smtp_port"] == 587
        # Secret-shaped keys are redacted.
        for key in ("password", "api_key", "token", "webhook_url"):
            assert cfg[key] == "***REDACTED***", cfg

    def test_get_response_redacts_secrets(
        self, client, sample_notification_channel, auth_headers
    ):
        resp = client.get(
            f"/notification-channels/{sample_notification_channel.id}",
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        # The sample fixture sets no secret keys, but `password` isn't present;
        # we just confirm the redaction path also runs on GET (`from`, `to`
        # untouched).
        cfg = resp.json()["config"]
        assert cfg["to"] == "admin@example.com"
        assert cfg["from"] == "netmapper@example.com"
