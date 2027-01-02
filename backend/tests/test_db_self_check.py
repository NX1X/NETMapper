"""Tests for db_self_check - startup schema drift detector.

Coverage:
  1. diff_schema returns empty list on an in-sync schema.
  2. diff_schema reports error on a missing column (simulated by manipulating
     a temporary copy of the ORM metadata).
  3. diff_schema reports error on a missing table (same technique).
  4. diff_schema warns (not errors) on a column in DB that is not in metadata.
  5. format_drift_report is non-empty for non-empty drift.
  6. run_self_check(strict=True) raises SystemExit(1) on error-severity drift.
  7. run_self_check(strict=False) only logs, does not raise.
  8. GET /admin/db/schema-check requires admin (403 for non-admin).
  9. GET /admin/db/schema-check returns the expected drift JSON shape.
 10. AuditLog row is written on each endpoint call.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import Column, Integer, MetaData, String, Table, create_engine
from sqlalchemy.pool import StaticPool

from netmapper.db_self_check import (
    SchemaDrift,
    check_alembic_revision_id_lengths,
    diff_schema,
    format_drift_report,
    run_self_check,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _fresh_engine():
    """Return an isolated in-memory SQLite engine."""
    return create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )


def _meta_with_table(table_name: str, *extra_cols) -> MetaData:
    """Build a MetaData that contains a single table."""
    meta = MetaData()
    cols = [Column("id", Integer, primary_key=True)] + list(extra_cols)
    Table(table_name, meta, *cols)
    return meta


# ---------------------------------------------------------------------------
# Unit tests - diff_schema
# ---------------------------------------------------------------------------


@pytest.mark.schema_check
class TestDiffSchema:
    def test_no_drift_when_schema_matches(self):
        """diff_schema returns empty list when ORM matches live DB exactly."""
        meta = _meta_with_table("gadgets", Column("name", String(64)))
        eng = _fresh_engine()
        meta.create_all(eng)

        drift = diff_schema(eng, meta)
        assert drift == []

    def test_missing_column_is_error(self):
        """A column present in ORM but absent from live table is severity=error."""
        # Create the live table without the column we will declare in metadata.
        live_meta = MetaData()
        Table("widgets", live_meta, Column("id", Integer, primary_key=True))
        eng = _fresh_engine()
        live_meta.create_all(eng)

        # ORM metadata declares an extra column 'label' that does not exist.
        orm_meta = MetaData()
        Table(
            "widgets",
            orm_meta,
            Column("id", Integer, primary_key=True),
            Column("label", String(128)),
        )

        drift = diff_schema(eng, orm_meta)
        errors = [d for d in drift if d.severity == "error"]

        assert any(
            d.table == "widgets" and d.column == "label" for d in errors
        ), f"Expected error for widgets.label, got: {drift}"

    def test_missing_table_is_error(self):
        """A table present in ORM but absent from the DB is severity=error."""
        # Empty database - no tables.
        eng = _fresh_engine()

        orm_meta = _meta_with_table("sprockets")

        drift = diff_schema(eng, orm_meta)
        errors = [d for d in drift if d.severity == "error"]

        assert any(
            d.table == "sprockets" and d.column is None for d in errors
        ), f"Expected error for missing table sprockets, got: {drift}"

    def test_extra_column_in_db_is_warn(self):
        """A column in DB but absent from ORM metadata is severity=warn."""
        # Create live table WITH an extra column the ORM does not know about.
        live_meta = MetaData()
        Table(
            "cogs",
            live_meta,
            Column("id", Integer, primary_key=True),
            Column("legacy_field", String(64)),
        )
        eng = _fresh_engine()
        live_meta.create_all(eng)

        # ORM metadata knows only about 'id'.
        orm_meta = _meta_with_table("cogs")

        drift = diff_schema(eng, orm_meta)
        warns = [d for d in drift if d.severity == "warn"]

        assert any(
            d.table == "cogs" and d.column == "legacy_field" for d in warns
        ), f"Expected warn for cogs.legacy_field, got: {drift}"

        # Must not be an error.
        errors = [d for d in drift if d.severity == "error"]
        assert not any(d.table == "cogs" and d.column == "legacy_field" for d in errors)

    def test_alembic_version_table_skipped(self):
        """alembic_version table in live DB does not appear in drift output."""
        # Create alembic_version as if Alembic left it there.
        live_meta = MetaData()
        Table(
            "alembic_version",
            live_meta,
            Column("version_num", String(32), primary_key=True),
        )
        eng = _fresh_engine()
        live_meta.create_all(eng)

        # ORM metadata knows nothing about alembic_version.
        orm_meta = MetaData()

        drift = diff_schema(eng, orm_meta)
        assert drift == [], f"Expected no drift (alembic_version skipped), got: {drift}"

    def test_extension_tables_skipped(self):
        """Extension tables and their version tables are not Core drift."""
        live_meta = MetaData()
        Table(
            "ext_sample_ext_items",
            live_meta,
            Column("id", Integer, primary_key=True),
        )
        Table(
            "alembic_version_ext_sample_ext",
            live_meta,
            Column("version_num", String(32), primary_key=True),
        )
        eng = _fresh_engine()
        live_meta.create_all(eng)

        assert diff_schema(eng, MetaData()) == []

    def test_reserved_migration_tables_not_reported(self):
        """Migration 0029 creates two tables with no Core model.

        Migration 0065 keeps them when they hold data, so they must not give
        a warning.
        """
        live_meta = MetaData()
        for name in ("license_records", "license_check_attempts"):
            Table(name, live_meta, Column("id", Integer, primary_key=True))
        eng = _fresh_engine()
        live_meta.create_all(eng)

        drift = diff_schema(eng, MetaData())
        assert drift == [], f"Reserved tables should not be reported, got: {drift}"

    def test_reserved_table_checked_when_mapped(self):
        """If the metadata maps a reserved table, its columns are checked."""
        live_meta = MetaData()
        Table("license_records", live_meta, Column("id", Integer, primary_key=True))
        eng = _fresh_engine()
        live_meta.create_all(eng)

        orm_meta = _meta_with_table("license_records", Column("key", String(64)))
        drift = diff_schema(eng, orm_meta)
        assert any(
            d.severity == "error" and d.table == "license_records" and d.column == "key"
            for d in drift
        ), f"Expected a missing-column error, got: {drift}"

    def test_partition_children_skipped(self):
        """Postgres partition-child tables are skipped (avoids a false positive).

        Stubs _partition_children to return a known set and verifies that
        children flagged by the helper are excluded from drift warnings.
        """
        from netmapper.db_self_check import (
            diff_schema as _ds,
        )  # local import for patch path

        live_meta = MetaData()
        Table(
            "device_observation",
            live_meta,
            Column("id", Integer, primary_key=True),
        )
        Table(
            "device_observation_2026_06",
            live_meta,
            Column("id", Integer, primary_key=True),
        )
        eng = _fresh_engine()
        live_meta.create_all(eng)

        orm_meta = MetaData()
        Table(
            "device_observation",
            orm_meta,
            Column("id", Integer, primary_key=True),
        )

        with patch(
            "netmapper.db_self_check._partition_children",
            return_value={"device_observation_2026_06"},
        ):
            drift = _ds(eng, orm_meta)

        # The partition child must not appear in any drift entry.
        assert not any(
            d.table == "device_observation_2026_06" for d in drift
        ), f"Partition child should be skipped, got: {drift}"


# ---------------------------------------------------------------------------
# Unit tests - format_drift_report
# ---------------------------------------------------------------------------


@pytest.mark.schema_check
class TestFormatDriftReport:
    def test_empty_drift_returns_ok_message(self):
        report = format_drift_report([])
        assert "OK" in report

    def test_non_empty_drift_contains_findings(self):
        items = [
            SchemaDrift(
                severity="error",
                table="gadgets",
                column="label",
                detail="Column 'gadgets.label' is missing.",
            ),
            SchemaDrift(
                severity="warn",
                table="widgets",
                column="old_col",
                detail="Column 'widgets.old_col' is stale.",
            ),
        ]
        report = format_drift_report(items)
        assert report  # non-empty
        assert "gadgets" in report
        assert "label" in report
        assert "old_col" in report

    def test_report_distinguishes_errors_from_warnings(self):
        items = [SchemaDrift(severity="error", table="t", column="c", detail="missing")]
        report = format_drift_report(items)
        assert "1 error" in report
        assert "0 warning" in report


# ---------------------------------------------------------------------------
# Unit tests - run_self_check
# ---------------------------------------------------------------------------


@pytest.mark.schema_check
class TestRunSelfCheck:
    def test_strict_mode_raises_on_error_drift(self):
        """run_self_check(strict=True) raises SystemExit(1) on error drift."""
        eng = _fresh_engine()

        # ORM says there should be a table 'missing_table' - it is absent.
        orm_meta = _meta_with_table("missing_table")

        with pytest.raises(SystemExit) as exc_info:
            run_self_check(eng, orm_meta, strict=True)
        assert exc_info.value.code == 1

    def test_soft_mode_does_not_raise(self):
        """run_self_check(strict=False) logs but does not raise even on errors."""
        eng = _fresh_engine()
        orm_meta = _meta_with_table("another_missing_table")

        # Should not raise.
        run_self_check(eng, orm_meta, strict=False)

    def test_clean_schema_does_not_raise_in_strict_mode(self):
        """run_self_check(strict=True) does not raise when schema is in sync."""
        meta = _meta_with_table("bolts", Column("kind", String(32)))
        eng = _fresh_engine()
        meta.create_all(eng)

        run_self_check(eng, meta, strict=True)  # must not raise

    def test_introspection_failure_does_not_raise(self):
        """run_self_check handles a broken engine gracefully (logs and returns)."""
        bad_eng = MagicMock(spec=[])
        orm_meta = MetaData()

        # Must not propagate the exception.
        run_self_check(bad_eng, orm_meta, strict=True)


# ---------------------------------------------------------------------------
# API endpoint tests
# ---------------------------------------------------------------------------


@pytest.mark.schema_check
@pytest.mark.integration
class TestSchemaCheckEndpoint:
    """GET /admin/db/schema-check - admin gating, response shape, audit trail."""

    def test_requires_admin_auth(self, client, viewer_headers):
        """Non-admin user receives 403."""
        resp = client.get(
            "/admin/db/schema-check",
            headers=viewer_headers,
        )
        assert resp.status_code == 403, resp.text

    def test_unauthenticated_receives_401(self, client):
        """Unauthenticated request receives 401."""
        resp = client.get("/admin/db/schema-check")
        assert resp.status_code in (401, 403), resp.text

    def test_admin_returns_schema_check_response(self, client, auth_headers):
        """Admin gets a well-formed SchemaCheckResponse."""
        resp = client.get(
            "/admin/db/schema-check",
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert "ok" in body
        assert "drift_count" in body
        assert "drift" in body
        assert isinstance(body["ok"], bool)
        assert isinstance(body["drift_count"], int)
        assert isinstance(body["drift"], list)

    def test_audit_log_written_on_endpoint_call(
        self, client, test_db, admin_user, auth_headers
    ):
        """AuditLog row with action='db.schema_check' is persisted."""
        from netmapper.database import AuditLog

        resp = client.get(
            "/admin/db/schema-check",
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text

        row = (
            test_db.query(AuditLog).filter(AuditLog.action == "db.schema_check").first()
        )
        assert row is not None, "Expected AuditLog row for db.schema_check"
        assert row.actor_username == admin_user.username

    def test_drift_items_have_correct_shape(self, client, auth_headers):
        """Each drift item in the response has severity, table, column, detail."""
        # Patch diff_schema to return a known item so we can assert on it.
        fake_drift = [
            SchemaDrift(
                severity="error",
                table="devices",
                column="tags_json",
                detail="Column 'devices.tags_json' is missing.",
            )
        ]

        with patch("netmapper.db_self_check.diff_schema", return_value=fake_drift):
            resp = client.get(
                "/admin/db/schema-check",
                headers=auth_headers,
            )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["ok"] is False
        assert body["drift_count"] == 1
        item = body["drift"][0]
        assert item["severity"] == "error"
        assert item["table"] == "devices"
        assert item["column"] == "tags_json"
        assert "tags_json" in item["detail"]


# ---------------------------------------------------------------------------
# Alembic revision-id length guard
# ---------------------------------------------------------------------------


@pytest.mark.schema_check
class TestAlembicRevisionIdLengths:
    """Static scan of backend/alembic/versions/*.py.

    Alembic's default alembic_version.version_num is VARCHAR(32). Any
    revision id over 32 chars sails through SQLite tests but crashes the
    container on Postgres with StringDataRightTruncation. The guard catches
    this BEFORE the engine ever opens.
    """

    def test_no_errors_for_directory_full_of_short_ids(self, tmp_path):
        """Every revision id is <= 32 chars -> empty error list."""
        for name, revision_id in [
            ("0001_init.py", "0001_init"),
            ("0002_users.py", "0002_users_and_sessions"),
            ("0003_index.py", "0003_devices_mac_index"),
        ]:
            (tmp_path / name).write_text(
                f'revision = "{revision_id}"\n' f"down_revision = None\n",
                encoding="utf-8",
            )
        assert check_alembic_revision_id_lengths(tmp_path) == []

    def test_flags_revision_id_over_32_chars(self, tmp_path):
        """A 34-char id is flagged with the file name + length + limit."""
        too_long = "0041_switch_credentials_rotated_at"  # 34 chars
        (tmp_path / "0041.py").write_text(
            f'revision = "{too_long}"\n', encoding="utf-8"
        )
        errors = check_alembic_revision_id_lengths(tmp_path)
        assert len(errors) == 1
        assert "0041.py" in errors[0]
        assert too_long in errors[0]
        assert "34 chars" in errors[0]
        assert "32" in errors[0]
        assert "Rename" in errors[0]

    def test_exactly_32_chars_is_allowed(self, tmp_path):
        """Boundary: exactly 32 chars is the limit, not an error."""
        boundary = "a" * 32
        (tmp_path / "0099.py").write_text(
            f'revision = "{boundary}"\n', encoding="utf-8"
        )
        assert check_alembic_revision_id_lengths(tmp_path) == []

    def test_thirty_three_chars_is_flagged(self, tmp_path):
        """Boundary: 33 chars (just over) IS an error."""
        over = "a" * 33
        (tmp_path / "0100.py").write_text(f'revision = "{over}"\n', encoding="utf-8")
        errors = check_alembic_revision_id_lengths(tmp_path)
        assert len(errors) == 1
        assert "33 chars" in errors[0]

    def test_ignores_files_without_revision_assignment(self, tmp_path):
        """Stray .py files in the dir (e.g. helpers) without a 'revision ='
        line are skipped, not errored."""
        (tmp_path / "_helpers.py").write_text(
            "# nothing alembic-shaped here\n", encoding="utf-8"
        )
        assert check_alembic_revision_id_lengths(tmp_path) == []

    def test_returns_empty_when_directory_does_not_exist(self, tmp_path):
        """Packaged distributions / minimal test trees may not ship the
        versions dir at all; that's not a hard error."""
        missing = tmp_path / "nonexistent"
        assert check_alembic_revision_id_lengths(missing) == []

    def test_default_directory_resolves_against_repo_layout(self):
        """Calling with no argument resolves
        ``<this-file>/alembic/versions`` and finds the repo's real files.

        This is the production code path. Today the repo head is
        0043_ai_prompt_templates (24 chars), so the live result should be
        an empty list. If a future migration crosses the limit, this test
        starts failing - which is exactly the safety net we want.
        """
        assert check_alembic_revision_id_lengths() == []

    def test_run_self_check_raises_systemexit_when_strict_and_revision_too_long(
        self, tmp_path, monkeypatch
    ):
        """run_self_check(strict=True) aborts on a too-long revision id."""
        from netmapper import db_self_check as _mod

        bad_dir = tmp_path
        too_long = "x" * (_mod._ALEMBIC_VERSION_NUM_LIMIT + 1)
        (bad_dir / "0042.py").write_text(f'revision = "{too_long}"\n', encoding="utf-8")
        # Capture the original function BEFORE patching so the redirect
        # doesn't call itself recursively.
        original = _mod.check_alembic_revision_id_lengths
        monkeypatch.setattr(
            _mod,
            "check_alembic_revision_id_lengths",
            lambda versions_dir=None: original(bad_dir),
        )
        eng = _fresh_engine()
        meta = _meta_with_table("bolts", Column("kind", String(32)))
        meta.create_all(eng)

        with pytest.raises(SystemExit):
            run_self_check(eng, meta, strict=True)

    def test_run_self_check_warns_but_doesnt_raise_in_soft_mode(
        self, tmp_path, monkeypatch
    ):
        """run_self_check(strict=False) only logs the revision-id error."""
        from netmapper import db_self_check as _mod

        bad_dir = tmp_path
        too_long = "y" * (_mod._ALEMBIC_VERSION_NUM_LIMIT + 1)
        (bad_dir / "0043.py").write_text(f'revision = "{too_long}"\n', encoding="utf-8")
        original = _mod.check_alembic_revision_id_lengths
        monkeypatch.setattr(
            _mod,
            "check_alembic_revision_id_lengths",
            lambda versions_dir=None: original(bad_dir),
        )
        eng = _fresh_engine()
        meta = _meta_with_table("nuts", Column("kind", String(32)))
        meta.create_all(eng)

        run_self_check(eng, meta, strict=False)  # MUST NOT raise
