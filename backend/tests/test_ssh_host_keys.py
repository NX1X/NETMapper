"""SSH host key store and policy (netmapper/ssh_host_keys.py).

Covers:

1. Store branches: first use, match, changed (pending + audit once per new
   fingerprint), strict unknown, database failure (fail closed).
2. A two-thread race on a file SQLite database.
3. API helpers for the next PR: trust_pending, forget, stage_pending.
4. The known_hosts import (never replaces a trusted key that differs).
5. Policy resolution and the setting (auto-add is gone).
6. A loopback paramiko SSH server: a refused key means NO authentication
   attempt, for paramiko and for netmiko.
7. The netmiko contract open_netmiko relies on (auto_connect, key_policy,
   _open).
8. Migration 0059 up and down.
9. A guard that fails if AutoAddPolicy or WarningPolicy comes back.
"""

from __future__ import annotations

import importlib.util
import io
import pathlib
import socket
import threading
import time
from typing import Any, List
from unittest.mock import MagicMock

import paramiko
import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from sqlalchemy import create_engine, event
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker

from netmapper import ssh_host_keys as hk
from netmapper.database import AuditLog, SshHostKey, create_all_for_sqlite_tests

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]

KEY_A = b"\x00\x00\x00\x0bssh-ed25519" + b"A" * 32
KEY_B = b"\x00\x00\x00\x0bssh-ed25519" + b"B" * 32
KEY_C = b"\x00\x00\x00\x0bssh-ed25519" + b"C" * 32
FP_A = hk.fingerprint_sha256(KEY_A)
FP_B = hk.fingerprint_sha256(KEY_B)
FP_C = hk.fingerprint_sha256(KEY_C)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def hk_engine(tmp_path):
    """A file SQLite database in WAL mode, like a development install."""
    eng = create_engine(
        f"sqlite:///{tmp_path / 'hostkeys.db'}",
        connect_args={"check_same_thread": False, "timeout": 30},
    )

    @event.listens_for(eng, "connect")
    def _wal(dbapi_conn, _record):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA busy_timeout=30000")
        cur.close()

    create_all_for_sqlite_tests(bind=eng)
    yield eng
    eng.dispose()


@pytest.fixture
def session_factory(hk_engine):
    return sessionmaker(bind=hk_engine, autoflush=False, expire_on_commit=False)


def _store(session_factory, policy: str = hk.POLICY_ACCEPT_NEW) -> hk.HostKeyStore:
    return hk.HostKeyStore(session_factory=session_factory, policy=lambda: policy)


def _row(session_factory, host="10.0.0.1", port=22):
    with session_factory() as db:
        return hk.lookup(db, host, port)


def _audit(session_factory, action: str) -> List[AuditLog]:
    with session_factory() as db:
        return db.query(AuditLog).filter(AuditLog.action == action).all()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestHelpers:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("10.0.0.1", "10.0.0.1"),
            (" Switch-1.Example.COM. ", "switch-1.example.com"),
            ("[2001:DB8:0:0::1]", "2001:db8::1"),
            ("2001:0db8::0001", "2001:db8::1"),
        ],
    )
    def test_normalize_host(self, raw, expected):
        assert hk.normalize_host(raw) == expected

    def test_normalize_host_rejects_empty(self):
        with pytest.raises(ValueError):
            hk.normalize_host("  ")

    @pytest.mark.parametrize(
        "raw,expected", [(None, 22), ("", 22), (0, 22), (2222, 2222)]
    )
    def test_normalize_port(self, raw, expected):
        assert hk.normalize_port(raw) == expected

    def test_fingerprint_matches_openssh_format(self):
        # OpenSSH: base64 of the SHA-256 digest without "=" padding.
        fp = hk.fingerprint_sha256(b"abc")
        assert fp == "SHA256:ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0"

    def test_errors_are_scanner_errors_not_ssh_exceptions(self):
        from netmapper.exceptions import ScannerError

        for cls in (
            hk.HostKeyChangedError,
            hk.HostKeyUnknownError,
            hk.HostKeyStoreError,
        ):
            assert issubclass(cls, ScannerError)
            assert not issubclass(cls, paramiko.SSHException)
            assert cls.code in hk.ERROR_CODES

    def test_error_detail_shape(self):
        exc = hk.HostKeyChangedError(
            "msg",
            host="10.0.0.1",
            port=22,
            key_type="ssh-ed25519",
            fingerprint=FP_B,
            trusted_fingerprint=FP_A,
        )
        assert exc.as_detail() == {
            "code": "ssh_host_key_changed",
            "message": "msg",
            "host": "10.0.0.1",
            "port": 22,
            "key_type": "ssh-ed25519",
            "fingerprint": FP_B,
            "trusted_fingerprint": FP_A,
        }


# ---------------------------------------------------------------------------
# Store branches
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestStoreCheck:
    def test_first_use_is_trusted_and_audited(self, session_factory):
        store = _store(session_factory)
        assert store.check("10.0.0.1", 22, "ssh-ed25519", KEY_A) == (
            hk.OUTCOME_TRUSTED_FIRST_USE
        )
        row = _row(session_factory)
        assert row.trusted_fingerprint == FP_A
        assert row.trust_source == hk.TRUST_FIRST_USE
        assert row.pending_fingerprint is None
        audits = _audit(session_factory, hk.AUDIT_FIRST_USE_TRUSTED)
        assert len(audits) == 1
        assert audits[0].actor_username == "system"
        assert audits[0].target_type == "ssh_host_key"
        assert audits[0].context["fingerprint"] == FP_A
        assert audits[0].context["algorithm"] == "ssh-ed25519"

    def test_same_key_matches_without_new_audit(self, session_factory):
        store = _store(session_factory)
        store.check("10.0.0.1", 22, "ssh-ed25519", KEY_A)
        assert store.check("10.0.0.1", None, "ssh-ed25519", KEY_A) == (
            hk.OUTCOME_MATCHED
        )
        assert len(_audit(session_factory, hk.AUDIT_FIRST_USE_TRUSTED)) == 1

    def test_endpoint_is_host_and_port(self, session_factory):
        store = _store(session_factory)
        store.check("10.0.0.1", 22, "ssh-ed25519", KEY_A)
        # Another port of the same host is another endpoint.
        assert store.check("10.0.0.1", 2222, "ssh-ed25519", KEY_B) == (
            hk.OUTCOME_TRUSTED_FIRST_USE
        )

    def test_changed_key_is_refused_stored_pending_and_audited_once(
        self, session_factory
    ):
        store = _store(session_factory)
        store.check("10.0.0.1", 22, "ssh-ed25519", KEY_A)

        for _ in range(3):
            with pytest.raises(hk.HostKeyChangedError) as info:
                store.check("10.0.0.1", 22, "ssh-ed25519", KEY_B)
        exc = info.value
        assert exc.code == "ssh_host_key_changed"
        assert exc.fingerprint == FP_B
        assert exc.trusted_fingerprint == FP_A
        assert "did not log in" in str(exc)

        row = _row(session_factory)
        assert row.trusted_fingerprint == FP_A  # never replaced
        assert row.pending_fingerprint == FP_B
        assert row.pending_reason == hk.REASON_CHANGED
        assert row.pending_count == 3
        mismatches = _audit(session_factory, hk.AUDIT_MISMATCH)
        assert len(mismatches) == 1
        assert mismatches[0].context["trusted_fingerprint"] == FP_A

        # A third key is a new fingerprint: audited again, count restarts.
        with pytest.raises(hk.HostKeyChangedError):
            store.check("10.0.0.1", 22, "ssh-ed25519", KEY_C)
        assert len(_audit(session_factory, hk.AUDIT_MISMATCH)) == 2
        row = _row(session_factory)
        assert row.pending_fingerprint == FP_C
        assert row.pending_count == 1

    def test_changed_key_type_is_a_change(self, session_factory):
        store = _store(session_factory)
        store.check("10.0.0.1", 22, "ssh-ed25519", KEY_A)
        with pytest.raises(hk.HostKeyChangedError):
            store.check("10.0.0.1", 22, "ssh-rsa", KEY_A)

    def test_strict_unknown_is_refused_and_pending(self, session_factory):
        store = _store(session_factory, hk.POLICY_STRICT)
        for _ in range(2):
            with pytest.raises(hk.HostKeyUnknownError) as info:
                store.check("10.0.0.1", 22, "ssh-ed25519", KEY_A)
        assert info.value.code == "ssh_host_key_unknown"
        row = _row(session_factory)
        assert row.trusted_fingerprint is None
        assert row.pending_fingerprint == FP_A
        assert row.pending_reason == hk.REASON_UNKNOWN
        assert row.pending_count == 2
        assert len(_audit(session_factory, hk.AUDIT_UNKNOWN_REFUSED)) == 1

    def test_strict_matches_a_trusted_key(self, session_factory):
        _store(session_factory).check("10.0.0.1", 22, "ssh-ed25519", KEY_A)
        strict = _store(session_factory, hk.POLICY_STRICT)
        assert strict.check("10.0.0.1", 22, "ssh-ed25519", KEY_A) == (
            hk.OUTCOME_MATCHED
        )
        with pytest.raises(hk.HostKeyChangedError):
            strict.check("10.0.0.1", 22, "ssh-ed25519", KEY_B)

    def test_accept_new_trusts_a_strict_pending_endpoint(self, session_factory):
        with pytest.raises(hk.HostKeyUnknownError):
            _store(session_factory, hk.POLICY_STRICT).check(
                "10.0.0.1", 22, "ssh-ed25519", KEY_A
            )
        assert _store(session_factory).check("10.0.0.1", 22, "ssh-ed25519", KEY_A) == (
            hk.OUTCOME_TRUSTED_FIRST_USE
        )
        row = _row(session_factory)
        assert row.trusted_fingerprint == FP_A
        assert row.pending_fingerprint is None

    def test_database_error_fails_closed(self):
        def broken_session():
            raise OperationalError("SELECT 1", {}, Exception("db down"))

        store = hk.HostKeyStore(
            session_factory=broken_session, policy=lambda: "accept-new"
        )
        with pytest.raises(hk.HostKeyStoreError) as info:
            store.check("10.0.0.1", 22, "ssh-ed25519", KEY_A)
        assert info.value.code == "ssh_host_key_store_unavailable"

    def test_unexpected_error_fails_closed(self):
        def broken_session():
            raise RuntimeError("bug")

        store = hk.HostKeyStore(
            session_factory=broken_session, policy=lambda: "accept-new"
        )
        with pytest.raises(hk.HostKeyStoreError):
            store.check("10.0.0.1", 22, "ssh-ed25519", KEY_A)

    def test_policy_error_fails_closed(self, session_factory):
        def broken_policy():
            raise RuntimeError("settings unreadable")

        store = hk.HostKeyStore(session_factory=session_factory, policy=broken_policy)
        with pytest.raises(hk.HostKeyStoreError):
            store.check("10.0.0.1", 22, "ssh-ed25519", KEY_A)
        assert _row(session_factory) is None


# ---------------------------------------------------------------------------
# Race
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestRace:
    def _run_pair(self, store, keys):
        barrier = threading.Barrier(len(keys))
        results: List[Any] = [None] * len(keys)

        def worker(i, blob):
            barrier.wait()
            try:
                results[i] = store.check("10.9.9.9", 22, "ssh-ed25519", blob)
            except Exception as exc:  # noqa: BLE001
                results[i] = exc

        threads = [
            threading.Thread(target=worker, args=(i, blob))
            for i, blob in enumerate(keys)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        return results

    def test_two_threads_same_new_key(self, session_factory):
        results = self._run_pair(_store(session_factory), [KEY_A, KEY_A])
        assert sorted(results) == sorted(
            [hk.OUTCOME_TRUSTED_FIRST_USE, hk.OUTCOME_MATCHED]
        ), results
        with session_factory() as db:
            assert db.query(SshHostKey).count() == 1
        assert len(_audit(session_factory, hk.AUDIT_FIRST_USE_TRUSTED)) == 1

    def test_two_threads_different_new_keys(self, session_factory):
        results = self._run_pair(_store(session_factory), [KEY_A, KEY_B])
        trusted = [r for r in results if r == hk.OUTCOME_TRUSTED_FIRST_USE]
        refused = [r for r in results if isinstance(r, hk.HostKeyChangedError)]
        assert len(trusted) == 1 and len(refused) == 1, results
        row = _row(session_factory, "10.9.9.9")
        assert {row.trusted_fingerprint, row.pending_fingerprint} == {FP_A, FP_B}


@pytest.fixture
def pg_session_factory(test_db):
    """Sessions on the migrated Postgres test database (truncated after)."""
    return sessionmaker(
        bind=test_db.get_bind(), autoflush=False, expire_on_commit=False
    )


@pytest.mark.postgres_only
class TestPostgres:
    """The same store on PostgreSQL: row locks, the unique constraint and the
    conditional UPDATE behave as on SQLite."""

    def test_branches(self, pg_session_factory):
        store = _store(pg_session_factory)
        assert store.check("10.0.0.1", 22, "ssh-ed25519", KEY_A) == (
            hk.OUTCOME_TRUSTED_FIRST_USE
        )
        assert store.check("10.0.0.1", 22, "ssh-ed25519", KEY_A) == (hk.OUTCOME_MATCHED)
        for _ in range(2):
            with pytest.raises(hk.HostKeyChangedError):
                store.check("10.0.0.1", 22, "ssh-ed25519", KEY_B)
        assert len(_audit(pg_session_factory, hk.AUDIT_MISMATCH)) == 1
        with pytest.raises(hk.HostKeyUnknownError):
            _store(pg_session_factory, hk.POLICY_STRICT).check(
                "10.0.0.2", 22, "ssh-ed25519", KEY_A
            )
        with pg_session_factory() as db:
            with pytest.raises(hk.PendingKeyMismatchError):
                hk.trust_pending(
                    db, "10.0.0.1", 22, expected_fingerprint=FP_C, actor="a"
                )
            db.rollback()
            row = hk.trust_pending(
                db, "10.0.0.1", 22, expected_fingerprint=FP_B, actor="a"
            )
            db.commit()
            assert row.trusted_fingerprint == FP_B

    def test_race(self, pg_session_factory):
        race = TestRace()
        results = race._run_pair(_store(pg_session_factory), [KEY_A, KEY_A, KEY_A])
        assert sorted(results) == sorted(
            [hk.OUTCOME_TRUSTED_FIRST_USE, hk.OUTCOME_MATCHED, hk.OUTCOME_MATCHED]
        ), results
        assert len(_audit(pg_session_factory, hk.AUDIT_FIRST_USE_TRUSTED)) == 1


# ---------------------------------------------------------------------------
# API helpers (used by the router in the next PR)
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestApiHelpers:
    def _changed(self, session_factory):
        store = _store(session_factory)
        store.check("10.0.0.1", 22, "ssh-ed25519", KEY_A)
        with pytest.raises(hk.HostKeyChangedError):
            store.check("10.0.0.1", 22, "ssh-ed25519", KEY_B)

    def test_trust_pending_moves_pending_to_trusted(self, session_factory):
        self._changed(session_factory)
        with session_factory() as db:
            row = hk.trust_pending(
                db, "10.0.0.1", 22, expected_fingerprint=FP_B, actor="alice"
            )
            db.commit()
            assert row.trusted_fingerprint == FP_B
            assert row.trust_source == hk.TRUST_ADMIN
            assert row.trusted_by == "alice"
            assert row.pending_fingerprint is None
            assert row.pending_count == 0
        assert _store(session_factory).check("10.0.0.1", 22, "ssh-ed25519", KEY_B) == (
            hk.OUTCOME_MATCHED
        )

    def test_trust_pending_refuses_a_different_fingerprint(self, session_factory):
        self._changed(session_factory)
        with session_factory() as db:
            with pytest.raises(hk.PendingKeyMismatchError):
                hk.trust_pending(
                    db, "10.0.0.1", 22, expected_fingerprint=FP_C, actor="alice"
                )
            db.rollback()
        assert _row(session_factory).trusted_fingerprint == FP_A

    def test_forget_deletes_the_row(self, session_factory):
        self._changed(session_factory)
        with session_factory() as db:
            assert hk.forget(db, "10.0.0.1", 22) is True
            db.commit()
            assert hk.forget(db, "10.0.0.1", 22) is False
        # accept-new trusts the next key again.
        assert _store(session_factory).check("10.0.0.1", 22, "ssh-ed25519", KEY_B) == (
            hk.OUTCOME_TRUSTED_FIRST_USE
        )

    def test_stage_pending(self, session_factory):
        key_a = hk.PresentedKey.from_blob("ssh-ed25519", KEY_A)
        key_b = hk.PresentedKey.from_blob("ssh-ed25519", KEY_B)
        with session_factory() as db:
            row = hk.stage_pending(db, "10.0.0.5", 22, key_a)
            assert row.pending_reason == hk.REASON_UNKNOWN
            hk.trust_pending(db, "10.0.0.5", 22, expected_fingerprint=FP_A, actor="a")
            row = hk.stage_pending(db, "10.0.0.5", 22, key_a)
            assert row.pending_fingerprint is None  # already trusted
            row = hk.stage_pending(db, "10.0.0.5", 22, key_b)
            assert row.pending_reason == hk.REASON_CHANGED
            assert row.pending_fingerprint == FP_B


# ---------------------------------------------------------------------------
# known_hosts import
# ---------------------------------------------------------------------------


def _ed25519_key() -> paramiko.PKey:
    private = ed25519.Ed25519PrivateKey.generate()
    pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    ).decode("ascii")
    return paramiko.Ed25519Key.from_private_key(io.StringIO(pem))


def _ecdsa_key() -> paramiko.PKey:
    return paramiko.ECDSAKey.generate()


def _line(name: str, key: paramiko.PKey) -> str:
    return f"{name} {key.get_name()} {key.get_base64()}\n"


@pytest.mark.unit
class TestKnownHostsImport:
    def test_import_new_same_conflict_and_skipped(self, session_factory, tmp_path):
        ed_a = _ed25519_key()
        ed_b = _ed25519_key()
        ec = _ecdsa_key()
        path = tmp_path / "known_hosts"
        path.write_text(
            _line("10.1.0.1", ed_a)
            # Two key types for one endpoint: the type paramiko prefers wins.
            + _line("[10.1.0.2]:2222", ec)
            + _line("[10.1.0.2]:2222", ed_b)
            + _line("10.1.0.3", ed_b)
            + _line("|1|c2FsdA==|aGFzaA==", ed_a)  # hashed: cannot import
        )
        store = _store(session_factory)
        # 10.1.0.3 is already trusted with another key: kept.
        store.check("10.1.0.3", 22, ed_a.get_name(), ed_a.asbytes())

        counts = hk.import_known_hosts(str(path), store)
        assert counts == {"imported": 2, "same": 0, "conflict": 1, "skipped": 1}

        row = _row(session_factory, "10.1.0.2", 2222)
        assert row.trusted_key_type == "ssh-ed25519"
        assert row.trust_source == hk.TRUST_IMPORT
        assert _row(session_factory, "10.1.0.3").trusted_fingerprint == (
            hk.fingerprint_sha256(ed_a.asbytes())
        )
        assert len(_audit(session_factory, hk.AUDIT_IMPORTED)) == 2

        # Second run: nothing new.
        again = hk.import_known_hosts(str(path), store)
        assert again == {"imported": 0, "same": 2, "conflict": 1, "skipped": 1}

    def test_import_clears_matching_pending(self, session_factory, tmp_path):
        key = _ed25519_key()
        with pytest.raises(hk.HostKeyUnknownError):
            _store(session_factory, hk.POLICY_STRICT).check(
                "10.1.0.9", 22, key.get_name(), key.asbytes()
            )
        path = tmp_path / "known_hosts"
        path.write_text(_line("10.1.0.9", key))
        hk.import_known_hosts(str(path), _store(session_factory))
        row = _row(session_factory, "10.1.0.9")
        assert row.trust_source == hk.TRUST_IMPORT
        assert row.pending_fingerprint is None

    def test_startup_imports_and_warns(
        self, session_factory, tmp_path, monkeypatch, caplog
    ):
        key = _ed25519_key()
        path = tmp_path / "known_hosts"
        path.write_text(_line("10.1.0.7", key))
        monkeypatch.setenv(hk.ENV_KNOWN_HOSTS_FILE, str(path))
        monkeypatch.setenv(hk.ENV_POLICY, "auto-add")
        caplog.set_level("INFO", logger="netmapper.ssh_host_keys")
        hk.run_startup_checks(_store(session_factory))
        assert _row(session_factory, "10.1.0.7") is not None
        text = caplog.text
        assert "auto-add was removed" in text
        assert "deprecated" in text

    def test_startup_never_raises(self, tmp_path, monkeypatch):
        path = tmp_path / "known_hosts"
        path.write_text("garbage line without a key\n")
        monkeypatch.setenv(hk.ENV_KNOWN_HOSTS_FILE, str(path))

        def broken_session():
            raise RuntimeError("no database")

        hk.run_startup_checks(hk.HostKeyStore(session_factory=broken_session))

    def test_startup_without_env_is_a_no_op(self, monkeypatch):
        monkeypatch.delenv(hk.ENV_KNOWN_HOSTS_FILE, raising=False)
        monkeypatch.delenv(hk.ENV_POLICY, raising=False)
        store = MagicMock()
        hk.run_startup_checks(store)
        store.import_key.assert_not_called()


# ---------------------------------------------------------------------------
# Policy and the setting
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestPolicy:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("accept-new", "accept-new"),
            ("strict", "strict"),
            ("STRICT", "strict"),
            ("auto-add", "accept-new"),
            ("yolo", "strict"),
        ],
    )
    def test_env_values(self, monkeypatch, raw, expected):
        monkeypatch.setenv(hk.ENV_POLICY, raw)
        assert hk.current_policy() == expected

    def test_default_is_accept_new(self, monkeypatch):
        from netmapper import settings_registry as sr

        monkeypatch.delenv(hk.ENV_POLICY, raising=False)
        monkeypatch.setattr(sr, "_load_db_values", lambda db=None: {})
        assert hk.current_policy() == "accept-new"

    def test_stored_setting_is_used(self, monkeypatch):
        from netmapper import settings_registry as sr

        monkeypatch.delenv(hk.ENV_POLICY, raising=False)
        monkeypatch.setattr(
            sr, "_load_db_values", lambda db=None: {"ssh_host_key_policy": "strict"}
        )
        assert hk.current_policy() == "strict"

    @pytest.mark.parametrize("env", ["accept-new", "auto-add", "yolo"])
    def test_stored_setting_wins_over_env(self, monkeypatch, env):
        from netmapper import settings_registry as sr

        monkeypatch.delenv(sr.SETTINGS_ENV_LOCK_VAR, raising=False)
        monkeypatch.setenv(hk.ENV_POLICY, env)
        monkeypatch.setattr(
            sr, "_load_db_values", lambda db=None: {"ssh_host_key_policy": "strict"}
        )
        assert hk.current_policy() == "strict"

    def test_stored_accept_new_wins_over_strict_env(self, monkeypatch):
        from netmapper import settings_registry as sr

        monkeypatch.delenv(sr.SETTINGS_ENV_LOCK_VAR, raising=False)
        monkeypatch.setenv(hk.ENV_POLICY, "strict")
        monkeypatch.setattr(
            sr,
            "_load_db_values",
            lambda db=None: {"ssh_host_key_policy": "accept-new"},
        )
        assert hk.current_policy() == "accept-new"

    @pytest.mark.parametrize(
        "env,expected",
        [("accept-new", "accept-new"), ("auto-add", "accept-new"), ("yolo", "strict")],
    )
    def test_env_wins_over_stored_under_the_lock(self, monkeypatch, env, expected):
        from netmapper import settings_registry as sr

        monkeypatch.setenv(sr.SETTINGS_ENV_LOCK_VAR, "true")
        monkeypatch.setenv(hk.ENV_POLICY, env)
        monkeypatch.setattr(
            sr, "_load_db_values", lambda db=None: {"ssh_host_key_policy": "strict"}
        )
        assert hk.current_policy() == expected

    def test_registry_entry(self):
        from netmapper import settings_registry as sr

        setting = sr.BY_KEY["ssh_host_key_policy"]
        assert setting.env == "NETMAPPER_SSH_HOST_KEY_POLICY"
        assert setting.default == "accept-new"
        assert setting.choices == ("accept-new", "strict")

    def test_api_rejects_auto_add(self, test_db, monkeypatch):
        from netmapper import settings_registry as sr

        monkeypatch.delenv(hk.ENV_POLICY, raising=False)
        with pytest.raises(sr.SettingError):
            sr.set_values(test_db, {"ssh_host_key_policy": "auto-add"})
        assert sr.set_values(test_db, {"ssh_host_key_policy": "Strict"}) == {
            "ssh_host_key_policy": "strict"
        }

    def test_describe_lists_choices(self, test_db, monkeypatch):
        from netmapper import settings_registry as sr

        monkeypatch.delenv(hk.ENV_POLICY, raising=False)
        rows = {r["key"]: r for r in sr.describe_all(test_db)}
        assert rows["ssh_host_key_policy"]["choices"] == ["accept-new", "strict"]
        assert rows["ssh_host_key_policy"]["value"] == "accept-new"

    def test_permission_in_catalog_not_for_operator(self):
        from netmapper.permissions import (
            ALL_PERMISSION_KEYS,
            OPERATOR_PERMISSIONS,
            VIEWER_PERMISSIONS,
        )

        assert hk.PERMISSION_MANAGE in ALL_PERMISSION_KEYS
        assert hk.PERMISSION_MANAGE not in OPERATOR_PERMISSIONS
        assert hk.PERMISSION_MANAGE not in VIEWER_PERMISSIONS


# ---------------------------------------------------------------------------
# Loopback SSH server: no credentials to a refused key
# ---------------------------------------------------------------------------


class _RecordingServer(paramiko.ServerInterface):
    def __init__(self, attempts: List[str]) -> None:
        self.attempts = attempts

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_none(self, username):
        self.attempts.append(f"none:{username}")
        return paramiko.AUTH_FAILED

    def check_auth_password(self, username, password):
        self.attempts.append(f"password:{username}")
        return paramiko.AUTH_SUCCESSFUL

    def check_auth_publickey(self, username, key):
        self.attempts.append(f"publickey:{username}")
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_pty_request(self, *args):
        return True

    def check_channel_shell_request(self, channel):
        return True


class LoopbackSSH:
    """A paramiko SSH server on 127.0.0.1 that records auth attempts."""

    def __init__(self, host_key: paramiko.PKey) -> None:
        self.host_key = host_key
        self.auth_attempts: List[str] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._transports: List[paramiko.Transport] = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (socket.timeout, OSError):
                continue
            transport = paramiko.Transport(conn)
            transport.add_server_key(self.host_key)
            self._transports.append(transport)
            try:
                transport.start_server(server=_RecordingServer(self.auth_attempts))
            except Exception:  # noqa: BLE001 - client went away
                pass

    def close(self) -> None:
        self._stop.set()
        for t in self._transports:
            t.close()
        self._sock.close()
        self._thread.join(5)


@pytest.fixture(scope="module")
def server_key():
    return _ed25519_key()


@pytest.fixture
def ssh_server(server_key):
    server = LoopbackSSH(server_key)
    yield server
    server.close()


def _trust(session_factory, port, key: paramiko.PKey) -> None:
    with session_factory() as db:
        row = hk.stage_pending(
            db, "127.0.0.1", port, hk.PresentedKey.from_paramiko(key)
        )
        hk.trust_pending(
            db,
            "127.0.0.1",
            port,
            expected_fingerprint=row.pending_fingerprint,
            actor="test",
        )
        db.commit()


def _paramiko_connect(port: int, store: hk.HostKeyStore) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    hk.apply_host_key_policy(client, host="127.0.0.1", port=port, store=store)
    try:
        client.connect(
            "127.0.0.1",
            port=port,
            username="netmapper",
            password="secret-pw",
            timeout=5,
            banner_timeout=5,
            auth_timeout=5,
            look_for_keys=False,
            allow_agent=False,
        )
    except BaseException:
        client.close()
        raise
    return client


@pytest.mark.integration
class TestLoopback:
    def test_paramiko_mismatch_sends_no_credentials(self, ssh_server, session_factory):
        _trust(session_factory, ssh_server.port, _ed25519_key())  # another key
        with pytest.raises(hk.HostKeyChangedError) as info:
            _paramiko_connect(ssh_server.port, _store(session_factory))
        time.sleep(0.2)
        assert ssh_server.auth_attempts == []
        assert info.value.fingerprint == hk.fingerprint_sha256(
            ssh_server.host_key.asbytes()
        )

    def test_paramiko_strict_unknown_sends_no_credentials(
        self, ssh_server, session_factory
    ):
        with pytest.raises(hk.HostKeyUnknownError):
            _paramiko_connect(
                ssh_server.port, _store(session_factory, hk.POLICY_STRICT)
            )
        time.sleep(0.2)
        assert ssh_server.auth_attempts == []

    def test_paramiko_first_use_then_match_logs_in(self, ssh_server, session_factory):
        store = _store(session_factory)
        _paramiko_connect(ssh_server.port, store).close()
        _paramiko_connect(ssh_server.port, store).close()
        assert ssh_server.auth_attempts.count("password:netmapper") == 2
        row = _row(session_factory, "127.0.0.1", ssh_server.port)
        assert row.trusted_fingerprint == hk.fingerprint_sha256(
            ssh_server.host_key.asbytes()
        )

    def test_netmiko_mismatch_sends_no_credentials(self, ssh_server, session_factory):
        from netmiko import ConnectHandler

        _trust(session_factory, ssh_server.port, _ed25519_key())
        with pytest.raises(hk.HostKeyChangedError):
            hk.open_netmiko(
                ConnectHandler,
                {
                    "device_type": "cisco_ios",
                    "host": "127.0.0.1",
                    "port": ssh_server.port,
                    "username": "netmapper",
                    "password": "secret-pw",
                    "conn_timeout": 5,
                    "banner_timeout": 5,
                    "auth_timeout": 5,
                },
                store=_store(session_factory),
            )
        time.sleep(0.2)
        assert ssh_server.auth_attempts == []

    def test_probe_reads_the_key_without_login(self, ssh_server):
        key = hk.probe_host_key("127.0.0.1", ssh_server.port, timeout=5)
        assert key.key_type == "ssh-ed25519"
        assert key.fingerprint == hk.fingerprint_sha256(ssh_server.host_key.asbytes())
        time.sleep(0.2)
        assert ssh_server.auth_attempts == []


# ---------------------------------------------------------------------------
# netmiko contract
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestNetmikoContract:
    def test_real_netmiko_has_key_policy_and_open(self):
        """open_netmiko relies on these netmiko internals. If a netmiko
        upgrade renames them, this test fails before a scan silently runs
        without the store."""
        from netmiko import ConnectHandler

        conn = ConnectHandler(
            device_type="cisco_ios",
            host="192.0.2.1",
            username="u",
            password="p",
            auto_connect=False,
        )
        assert hasattr(conn, "key_policy")
        assert callable(getattr(conn, "_open"))
        policy = hk.DbHostKeyPolicy("192.0.2.1", 22, store=MagicMock())
        conn.key_policy = policy
        conn.system_host_keys = False
        conn.alt_host_keys = False
        client = conn._build_ssh_client()
        assert client._policy is policy
        assert len(client.get_host_keys()) == 0

    def test_open_netmiko_wires_policy_and_opens(self):
        conn = MagicMock()
        handler = MagicMock(return_value=conn)
        store = MagicMock()
        cfg = {"device_type": "cisco_ios", "host": "10.0.0.1", "port": 2222}
        result = hk.open_netmiko(handler, cfg, store=store)
        assert result is conn
        kwargs = handler.call_args.kwargs
        assert kwargs["auto_connect"] is False
        assert kwargs["system_host_keys"] is False
        assert kwargs["alt_host_keys"] is False
        assert "auto_connect" not in cfg  # caller's dict untouched
        assert isinstance(conn.key_policy, hk.DbHostKeyPolicy)
        assert conn.key_policy.host == "10.0.0.1"
        assert conn.key_policy.port == 2222
        conn._open.assert_called_once_with()

    def test_open_netmiko_cleans_up_on_refusal(self):
        conn = MagicMock()
        conn._open.side_effect = hk.HostKeyChangedError(
            "changed", host="10.0.0.1", port=22
        )
        with pytest.raises(hk.HostKeyChangedError):
            hk.open_netmiko(MagicMock(return_value=conn), {"host": "10.0.0.1"})
        conn.paramiko_cleanup.assert_called_once()

    def test_policy_calls_store_with_key_bytes(self):
        store = MagicMock()
        key = _ed25519_key()
        hk.DbHostKeyPolicy("10.0.0.1", None, store).missing_host_key(
            MagicMock(), "10.0.0.1", key
        )
        store.check.assert_called_once_with(
            "10.0.0.1", 22, "ssh-ed25519", key.asbytes()
        )

    def test_guarded_detect_uses_open_netmiko(self, monkeypatch):
        conn = MagicMock()
        calls = {}

        def fake_open(handler, kwargs, *, store=None, ssh_profile=None):
            calls["kwargs"] = kwargs
            calls["store"] = store
            calls["ssh_profile"] = ssh_profile
            return conn

        monkeypatch.setattr(hk, "open_netmiko", fake_open)
        monkeypatch.setattr(hk.time, "sleep", lambda _s: None)
        monkeypatch.setattr(
            hk.BaseConnection, "_test_channel_read", lambda self: "banner"
        )
        store = MagicMock()
        det = hk.GuardedSSHDetect(
            device_type="autodetect", host="10.0.0.1", host_key_store=store
        )
        assert det.connection is conn
        assert det.initial_buffer == "banner"
        assert calls["kwargs"]["global_cmd_verify"] is False
        assert calls["store"] is store
        # None means "default": resolved to the global default (strict).
        assert calls["ssh_profile"] == "strict"
        assert "ssh_profile" not in calls["kwargs"]
        hk.GuardedSSHDetect(
            device_type="autodetect", host="10.0.0.1", ssh_profile="compat"
        )
        assert calls["ssh_profile"] == "compat"
        with pytest.raises(ValueError):
            hk.GuardedSSHDetect(
                device_type="autodetect", host="10.0.0.1", ssh_profile="telnet"
            )
        with pytest.raises(ValueError):
            hk.GuardedSSHDetect(device_type="cisco_ios", host="10.0.0.1")


# ---------------------------------------------------------------------------
# Migration 0059
# ---------------------------------------------------------------------------

_MIGRATION = (
    BACKEND_DIR
    / "netmapper"
    / "alembic"
    / "versions"
    / "20261223_020000_0059_ssh_host_keys.py"
)


def _load_migration():
    spec = importlib.util.spec_from_file_location("mig_0059", _MIGRATION)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _pre_0059_schema(conn) -> None:
    conn.execute(sa.text("CREATE TABLE roles (id INTEGER PRIMARY KEY, name VARCHAR)"))
    conn.execute(
        sa.text(
            "CREATE TABLE role_permissions (role_id INTEGER, "
            "permission_key VARCHAR(64), PRIMARY KEY (role_id, permission_key))"
        )
    )
    conn.execute(sa.text("CREATE TABLE switches (id INTEGER PRIMARY KEY)"))
    conn.execute(sa.text("CREATE TABLE dhcp_sources (id INTEGER PRIMARY KEY)"))
    conn.execute(
        sa.text(
            "INSERT INTO roles (id, name) VALUES "
            "(1, 'admin'), (2, 'operator'), (3, 'viewer')"
        )
    )


@pytest.mark.unit
class TestMigration0059:
    def test_revision_chain(self):
        mod = _load_migration()
        assert mod.revision == "0059_ssh_host_keys"
        assert mod.down_revision == "0058_service_users_token_audit"
        assert len(mod.revision) <= 32

    def test_upgrade_and_downgrade(self):
        mod = _load_migration()
        engine = sa.create_engine("sqlite://")
        with engine.begin() as conn:
            _pre_0059_schema(conn)
            with Operations.context(MigrationContext.configure(conn)):
                mod.upgrade()
            insp = sa.inspect(conn)
            assert "ssh_host_keys" in insp.get_table_names()
            uniques = insp.get_unique_constraints("ssh_host_keys")
            assert any(set(u["column_names"]) == {"host", "port"} for u in uniques)
            assert "last_scan_error_code" in {
                c["name"] for c in insp.get_columns("switches")
            }
            assert "last_error_code" in {
                c["name"] for c in insp.get_columns("dhcp_sources")
            }
            grants = conn.execute(
                sa.text(
                    "SELECT r.name FROM role_permissions rp "
                    "JOIN roles r ON r.id = rp.role_id "
                    "WHERE rp.permission_key = 'ssh_host_keys:manage'"
                )
            ).scalars()
            assert list(grants) == ["admin"]

            with Operations.context(MigrationContext.configure(conn)):
                mod.downgrade()
            insp = sa.inspect(conn)
            assert "ssh_host_keys" not in insp.get_table_names()
            assert "last_scan_error_code" not in {
                c["name"] for c in insp.get_columns("switches")
            }
            assert "last_error_code" not in {
                c["name"] for c in insp.get_columns("dhcp_sources")
            }
            left = conn.execute(
                sa.text(
                    "SELECT COUNT(*) FROM role_permissions "
                    "WHERE permission_key = 'ssh_host_keys:manage'"
                )
            ).scalar()
            assert left == 0


# ---------------------------------------------------------------------------
# Guard
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_no_accept_any_key_policy_in_backend():
    """No code path may accept an unchecked SSH host key again."""
    offenders = []
    for path in (BACKEND_DIR / "netmapper").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        for name in ("AutoAddPolicy", "WarningPolicy"):
            if name in text:
                offenders.append(f"{path.relative_to(BACKEND_DIR)}: {name}")
    assert offenders == []
