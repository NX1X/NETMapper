"""API token format: ``nmt_`` marker, base62 body, CRC32 checksum.

Coverage:
1. generate_token() returns the new shape, a valid checksum and a
   12-character display prefix.
2. has_valid_checksum() / lookup_prefix() accept good tokens and reject
   bad shapes and bad checksums; legacy tokens keep the 8-char lookup.
3. Auth: a new token authenticates; a legacy (pre-0.2.0) token still
   authenticates; an ``nmt_`` token with a bad checksum gets 401 with no
   api_tokens query at all.
4. TOKEN_REGEX matches the pattern in .gitleaks.toml.
5. Migration 0057 widens token_prefix and its downgrade cuts prefixes back
   to 8 characters (SQLite).
"""

from __future__ import annotations

import importlib.util
import pathlib
import re
import secrets
import zlib

import pytest
import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations

from netmapper import api_tokens
from netmapper.api_tokens import (
    TOKEN_REGEX,
    generate_token,
    has_valid_checksum,
    hash_token,
    lookup_prefix,
)
from netmapper.database import ApiToken

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _flip_last_char(token: str) -> str:
    last = token[-1]
    return token[:-1] + ("0" if last != "0" else "1")


# ============================================
# Unit: generation and parsing
# ============================================


@pytest.mark.unit
@pytest.mark.api_tokens
class TestNewFormat:
    def test_shape(self):
        token, prefix = generate_token()
        assert len(token) == 42
        assert token.startswith("nmt_")
        assert TOKEN_REGEX.fullmatch(token)
        assert all(c in _BASE62 for c in token[4:])

    def test_checksum_is_crc32_of_body_in_base62(self):
        token, _ = generate_token()
        body, check = token[4:36], token[36:]
        value = 0
        for c in check:
            value = value * 62 + _BASE62.index(c)
        assert value == zlib.crc32(body.encode("ascii"))

    def test_generated_tokens_pass_the_checksum(self):
        for _ in range(50):
            token, _ = generate_token()
            assert has_valid_checksum(token)

    def test_display_prefix(self):
        token, prefix = generate_token()
        assert prefix == token[:12]
        assert len(prefix) == 12
        # Same number of secret characters as a legacy prefix (8).
        assert len(prefix) - len("nmt_") == 8
        assert lookup_prefix(token) == prefix

    def test_tokens_are_unique(self):
        assert len({generate_token()[0] for _ in range(20)}) == 20

    def test_bad_checksum_rejected(self):
        token, _ = generate_token()
        bad = _flip_last_char(token)
        assert not has_valid_checksum(bad)
        assert lookup_prefix(bad) is None

    def test_changed_body_rejected(self):
        token, _ = generate_token()
        c = token[10]
        bad = token[:10] + ("a" if c != "a" else "b") + token[11:]
        assert not has_valid_checksum(bad)
        assert lookup_prefix(bad) is None

    @pytest.mark.parametrize(
        "value",
        [
            "nmt_",
            "nmt_short",
            "nmt_" + "A" * 37,
            "nmt_" + "A" * 39,
            "nmt_" + "A" * 31 + "-" + "A" * 6,
            "nmt_" + "A" * 31 + "_" + "A" * 6,
            "NMT_" + "A" * 38,
        ],
    )
    def test_bad_shape_fails_checksum(self, value):
        assert not has_valid_checksum(value)

    @pytest.mark.parametrize("length", [4, 9, 31, 33, 41, 43, 100])
    def test_marker_with_wrong_length_rejected_before_lookup(self, length):
        value = "nmt_" + "A" * (length - 4)
        assert len(value) == length
        assert lookup_prefix(value) is None


@pytest.mark.unit
@pytest.mark.api_tokens
class TestLegacyFormat:
    def test_legacy_token_uses_first_8_chars(self):
        legacy = secrets.token_urlsafe(24)[:32]
        if legacy.startswith("nmt_"):  # pragma: no cover - 1 in 16.7 million
            legacy = "x" + legacy[1:]
        assert lookup_prefix(legacy) == legacy[:8]

    def test_legacy_token_that_starts_with_marker_still_works(self):
        # URL-safe base64 can start with "nmt_" by chance. A 32-char token
        # is always legacy, so it is looked up by its first 8 chars.
        legacy = "nmt_" + "a-b_" * 7
        assert len(legacy) == 32
        assert lookup_prefix(legacy) == legacy[:8]

    def test_too_short_rejected(self):
        assert lookup_prefix("abc") is None
        assert lookup_prefix("") is None


# ============================================
# Unit: scanner rule
# ============================================


@pytest.mark.unit
@pytest.mark.api_tokens
class TestScannerRule:
    def test_gitleaks_rule_matches_token_regex(self):
        config = (_REPO_ROOT / ".gitleaks.toml").read_text(encoding="utf-8")
        assert 'id = "netmapper-api-token"' in config
        assert TOKEN_REGEX.pattern in config

    def test_regex_finds_token_in_text(self):
        token, _ = generate_token()
        text = f'export NETMAPPER_TOKEN="{token}"\n'
        assert re.findall(TOKEN_REGEX.pattern, text) == [token]


# ============================================
# Integration: auth
# ============================================


def _store(db, user, plaintext: str, prefix: str) -> None:
    db.add(
        ApiToken(
            user_id=user.id,
            name="fmt",
            token_hash=hash_token(plaintext),
            token_prefix=prefix,
            scope="read",
        )
    )
    db.commit()


def _me(client, plaintext: str):
    client.cookies.clear()
    return client.get("/auth/me", headers={"Authorization": f"Bearer {plaintext}"})


@pytest.mark.integration
@pytest.mark.api_tokens
@pytest.mark.auth
class TestAuthWithFormats:
    def test_new_token_authenticates(self, client, test_db, admin_user):
        token, prefix = generate_token()
        _store(test_db, admin_user, token, prefix)
        resp = _me(client, token)
        assert resp.status_code == 200, resp.text
        assert resp.json()["auth_method"] == "api_token"

    def test_legacy_token_still_authenticates(self, client, test_db, admin_user):
        legacy = "Lg" + secrets.token_urlsafe(24)[:30]
        assert len(legacy) == 32
        _store(test_db, admin_user, legacy, legacy[:8])
        resp = _me(client, legacy)
        assert resp.status_code == 200, resp.text
        assert resp.json()["auth_method"] == "api_token"

    def test_bad_checksum_rejected_without_db_lookup(
        self, client, test_db, admin_user, monkeypatch
    ):
        token, prefix = generate_token()
        _store(test_db, admin_user, token, prefix)
        bad = _flip_last_char(token)

        calls: list[str] = []
        real = api_tokens.lookup_prefix

        def spy(value: str):
            result = real(value)
            calls.append("none" if result is None else "prefix")
            return result

        monkeypatch.setattr(api_tokens, "lookup_prefix", spy)

        statements: list[str] = []
        engine = test_db.get_bind()

        def record(conn, cursor, statement, *args):
            statements.append(statement)

        sa.event.listen(engine, "before_cursor_execute", record)
        try:
            resp = _me(client, bad)
        finally:
            sa.event.remove(engine, "before_cursor_execute", record)
        assert resp.status_code == 401
        assert calls == ["none"]
        assert not any("api_tokens" in s for s in statements)

    def test_good_token_queries_api_tokens(self, client, test_db, admin_user):
        # Control for the test above: the listener does see the lookup.
        token, prefix = generate_token()
        _store(test_db, admin_user, token, prefix)
        statements: list[str] = []
        engine = test_db.get_bind()

        def record(conn, cursor, statement, *args):
            statements.append(statement)

        sa.event.listen(engine, "before_cursor_execute", record)
        try:
            resp = _me(client, token)
        finally:
            sa.event.remove(engine, "before_cursor_execute", record)
        assert resp.status_code == 200, resp.text
        assert any("api_tokens" in s for s in statements)


# ============================================
# Migration 0057
# ============================================

_MIGRATION_PATH = (
    pathlib.Path(__file__).resolve().parent.parent
    / "netmapper"
    / "alembic"
    / "versions"
    / "20261220_010000_0057_api_token_prefix_12.py"
)


def _load_migration():
    spec = importlib.util.spec_from_file_location("mig_0057", _MIGRATION_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_0026_table(conn) -> None:
    conn.execute(
        sa.text(
            "CREATE TABLE api_tokens ("
            "id INTEGER PRIMARY KEY, "
            "token_prefix VARCHAR(8) NOT NULL)"
        )
    )
    conn.execute(
        sa.text("CREATE INDEX ix_api_tokens_token_prefix ON api_tokens (token_prefix)")
    )
    conn.execute(
        sa.text("INSERT INTO api_tokens (id, token_prefix) VALUES (1, 'abcd1234')")
    )


def _prefix_info(conn):
    cols = {c["name"]: c for c in sa.inspect(conn).get_columns("api_tokens")}
    rows = [
        r[0]
        for r in conn.execute(
            sa.text("SELECT token_prefix FROM api_tokens ORDER BY id")
        )
    ]
    return cols["token_prefix"]["type"].length, rows


@pytest.mark.unit
class TestMigration0057:
    def test_revision_chain(self):
        mod = _load_migration()
        assert mod.revision == "0057_api_token_prefix_12"
        assert mod.down_revision == "0056_alerts_rule_fk_setnull"
        assert len(mod.revision) <= 32

    def test_upgrade_widens_and_keeps_rows_and_index(self):
        mod = _load_migration()
        engine = sa.create_engine("sqlite://")
        with engine.begin() as conn:
            _make_0026_table(conn)
            with Operations.context(MigrationContext.configure(conn)):
                mod.upgrade()
            length, rows = _prefix_info(conn)
            assert length == 12
            assert rows == ["abcd1234"]
            indexes = {i["name"] for i in sa.inspect(conn).get_indexes("api_tokens")}
            assert "ix_api_tokens_token_prefix" in indexes

    def test_downgrade_cuts_prefixes_to_8(self):
        mod = _load_migration()
        engine = sa.create_engine("sqlite://")
        with engine.begin() as conn:
            _make_0026_table(conn)
            with Operations.context(MigrationContext.configure(conn)):
                mod.upgrade()
                conn.execute(
                    sa.text(
                        "INSERT INTO api_tokens (id, token_prefix) "
                        "VALUES (2, 'nmt_AbCd1234')"
                    )
                )
                mod.downgrade()
            length, rows = _prefix_info(conn)
            assert length == 8
            # The pre-0.2.0 lookup uses the first 8 chars of the bearer token.
            assert rows == ["abcd1234", "nmt_AbCd"]
