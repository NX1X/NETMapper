"""Tests for T11 batch credential import.

Covers:

* The three parsers (CSV / JSON / YAML): valid, empty, malformed.
* ``_validate_row`` directly: required-field misses, port out of range,
  bad device_type, malformed ip.
* ``apply_import`` per-conflict-mode behaviour (skip / update / error).
* dry_run preserves DB state.
* The two endpoints end-to-end via TestClient:
    - 401 / 403 auth/RBAC gating.
    - 400 on bad mode, on_conflict, content-type, malformed body.
    - 200 with the documented response body shape.
    - Credentials never echo back in the response.
    - An AuditLog row lands ONLY on commit, never on dry_run.
"""

from __future__ import annotations

import json

import pytest
import yaml

from netmapper.database import AuditLog, Switch, User
from netmapper.security import hash_password
from netmapper.switch_import import (
    ImportAction,
    REQUIRED_FIELDS,
    _AUTO_DETECT_NOTE,
    _validate_row,
    apply_import,
    parse_csv,
    parse_json,
    parse_yaml,
)

# ---------------------------------------------------------------- helpers


def _admin(db, username="admin", password="OriginalPass123!"):
    u = User(
        username=username,
        hashed_password=hash_password(password),
        role="admin",
        is_active=True,
        is_superuser=True,
        must_change_password=False,
    )
    db.add(u)
    db.commit()
    db.refresh(u)
    return u


def _login(client, username, password):
    r = client.post(
        "/auth/login/json", json={"username": username, "password": password}
    )
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


VALID_ROW = {
    "name": "sw1",
    "ip_address": "10.0.0.1",
    "username": "admin",
    "password": "SecretP@ss123",
    "device_type": "nokia_srl",
    "port": 22,
}


# ---------------------------------------------------------------- parsers


@pytest.mark.unit
class TestParsers:
    def test_parse_csv_round_trip(self):
        csv = (
            "name,ip_address,username,password,device_type,port\n"
            "sw1,10.0.0.1,admin,p1,nokia_srl,22\n"
            "sw2,10.0.0.2,admin,p2,cisco_ios,2222\n"
        )
        rows = parse_csv(csv)
        assert len(rows) == 2
        assert rows[0]["name"] == "sw1"
        assert rows[0]["ip_address"] == "10.0.0.1"
        assert rows[1]["port"] == "2222"  # CSV strings, validator coerces

    def test_parse_csv_empty(self):
        assert parse_csv("name,ip_address\n") == []
        assert parse_csv("") == []

    def test_parse_json_round_trip(self):
        body = json.dumps([VALID_ROW, {**VALID_ROW, "name": "sw2"}])
        rows = parse_json(body)
        assert len(rows) == 2
        assert rows[0]["device_type"] == "nokia_srl"

    def test_parse_json_rejects_non_list(self):
        with pytest.raises(ValueError):
            parse_json(json.dumps({"name": "x"}))

    def test_parse_yaml_round_trip(self):
        body = yaml.safe_dump([VALID_ROW])
        rows = parse_yaml(body)
        assert rows[0]["ip_address"] == "10.0.0.1"

    def test_parse_yaml_rejects_non_list(self):
        with pytest.raises(ValueError):
            parse_yaml("name: just-a-dict")


# ---------------------------------------------------------------- validator


@pytest.mark.unit
class TestValidateRow:
    def test_happy_path(self):
        row = _validate_row(VALID_ROW, line_no=1)
        assert row.error is None
        assert row.name == "sw1"
        assert row.port == 22

    def test_missing_required_field(self):
        # device_type is optional (B3 auto-detect); all other REQUIRED_FIELDS
        # remain mandatory and must produce a validation error when absent.
        always_required = [f for f in REQUIRED_FIELDS if f != "device_type"]
        for field in always_required:
            broken = {k: v for k, v in VALID_ROW.items() if k != field}
            row = _validate_row(broken, line_no=1)
            assert row.error is not None, f"Expected error for missing {field!r}"
            assert field in row.error

    def test_missing_device_type_not_an_error(self):
        # device_type absent -> row passes validation with device_type=None
        # (auto-detect will handle it at apply time).
        no_dt = {k: v for k, v in VALID_ROW.items() if k != "device_type"}
        row = _validate_row(no_dt, line_no=1)
        assert row.error is None
        assert row.device_type is None

    def test_empty_device_type_not_an_error(self):
        # device_type present but empty string -> same as absent.
        row = _validate_row({**VALID_ROW, "device_type": ""}, line_no=1)
        assert row.error is None
        assert row.device_type is None

    def test_unknown_device_type_rejected(self):
        row = _validate_row(
            {**VALID_ROW, "device_type": "not_a_real_scanner"}, line_no=1
        )
        assert row.error is not None
        assert "device_type" in row.error.lower()

    def test_port_default_when_blank(self):
        # Missing port -> default 22
        bare = {k: v for k, v in VALID_ROW.items() if k != "port"}
        row = _validate_row(bare, line_no=1)
        assert row.error is None
        assert row.port == 22

    def test_port_out_of_range(self):
        row = _validate_row({**VALID_ROW, "port": "70000"}, line_no=1)
        assert row.error is not None
        assert "Port" in row.error

    def test_port_non_integer(self):
        row = _validate_row({**VALID_ROW, "port": "abc"}, line_no=1)
        assert row.error is not None
        assert "port" in row.error.lower()

    def test_invalid_ip_chars(self):
        row = _validate_row(
            {**VALID_ROW, "ip_address": "bad ip with spaces"}, line_no=1
        )
        assert row.error is not None
        assert "ip_address" in row.error.lower()


# ---------------------------------------------------------------- applier


@pytest.mark.unit
class TestApplyImport:
    def test_invalid_on_conflict_raises(self, test_db):
        with pytest.raises(ValueError):
            apply_import(test_db, [VALID_ROW], on_conflict="invalid")

    def test_dry_run_does_not_persist(self, test_db):
        summary = apply_import(test_db, [VALID_ROW], on_conflict="error", dry_run=True)
        assert summary.added == 1
        assert summary.total == 1
        # Nothing in the DB after a dry-run.
        assert test_db.query(Switch).count() == 0
        # Row marked as ADD even though no row was written.
        assert summary.rows[0].action == ImportAction.ADD

    def test_commit_persists(self, test_db):
        summary = apply_import(test_db, [VALID_ROW], on_conflict="error", dry_run=False)
        test_db.commit()
        assert summary.added == 1
        switches = test_db.query(Switch).all()
        assert len(switches) == 1
        assert switches[0].name == "sw1"

    def test_per_row_failure_does_not_abort_batch(self, test_db):
        rows = [
            VALID_ROW,
            {**VALID_ROW, "name": "", "ip_address": "10.0.0.2"},  # empty name
            {**VALID_ROW, "name": "sw3", "ip_address": "10.0.0.3"},
        ]
        summary = apply_import(test_db, rows, on_conflict="error", dry_run=True)
        assert summary.total == 3
        assert summary.added == 2
        assert summary.failed == 1
        assert summary.rows[1].error is not None

    def test_conflict_skip(self, test_db):
        test_db.add(
            Switch(
                name="existing",
                ip_address="10.0.0.1",
                username="u",
                password="p",
                device_type="nokia_srl",
            )
        )
        test_db.commit()

        summary = apply_import(test_db, [VALID_ROW], on_conflict="skip", dry_run=False)
        test_db.commit()
        assert summary.skipped == 1
        # Existing row unchanged (still "existing").
        assert (
            test_db.query(Switch).filter_by(ip_address="10.0.0.1").one().name
            == "existing"
        )

    def test_conflict_update(self, test_db):
        test_db.add(
            Switch(
                name="old-name",
                ip_address="10.0.0.1",
                username="u",
                password="p",
                device_type="nokia_srl",
            )
        )
        test_db.commit()

        summary = apply_import(
            test_db,
            [{**VALID_ROW, "name": "new-name", "port": 2222}],
            on_conflict="update",
            dry_run=False,
        )
        test_db.commit()
        assert summary.updated == 1
        row = test_db.query(Switch).filter_by(ip_address="10.0.0.1").one()
        assert row.name == "new-name"
        assert row.port == 2222

    def test_conflict_error(self, test_db):
        test_db.add(
            Switch(
                name="existing",
                ip_address="10.0.0.1",
                username="u",
                password="p",
                device_type="nokia_srl",
            )
        )
        test_db.commit()

        summary = apply_import(test_db, [VALID_ROW], on_conflict="error", dry_run=False)
        assert summary.failed == 1
        assert summary.rows[0].error is not None
        assert "already exists" in summary.rows[0].error

    def test_non_dict_row(self, test_db):
        summary = apply_import(
            test_db, [VALID_ROW, "not a dict", 42], on_conflict="error", dry_run=True
        )
        assert summary.total == 3
        assert summary.added == 1
        assert summary.failed == 2

    # ---- B3 auto-detect behaviour ----

    def test_dry_run_skips_auto_detect_and_annotates(self, test_db, mocker):
        """On dry-run, rows with no device_type are annotated, never SSH-probed."""
        mock_detect = mocker.patch(
            "netmapper.switch_import.ScannerFactory.auto_detect_device_type"
        )
        row_no_dt = {k: v for k, v in VALID_ROW.items() if k != "device_type"}

        summary = apply_import(test_db, [row_no_dt], on_conflict="error", dry_run=True)

        # auto-detect must NOT be called on a dry-run.
        mock_detect.assert_not_called()
        # Row should be provisionally accepted (add) with the annotation note.
        assert summary.added == 1
        assert summary.failed == 0
        assert summary.rows[0].action == ImportAction.ADD
        assert _AUTO_DETECT_NOTE in (summary.rows[0].error or "")

    def test_commit_calls_auto_detect_when_device_type_missing(self, test_db, mocker):
        """On commit, missing device_type triggers an SSH auto-detect probe."""
        mock_detect = mocker.patch(
            "netmapper.switch_import.ScannerFactory.auto_detect_device_type",
            return_value="cisco_ios",
        )
        row_no_dt = {k: v for k, v in VALID_ROW.items() if k != "device_type"}

        summary = apply_import(test_db, [row_no_dt], on_conflict="error", dry_run=False)
        test_db.commit()

        mock_detect.assert_called_once()
        assert summary.added == 1
        assert summary.failed == 0
        # The switch should have been persisted with the detected type.
        sw = test_db.query(Switch).filter_by(ip_address=row_no_dt["ip_address"]).one()
        assert sw.device_type == "cisco_ios"

    def test_commit_auto_detect_failure_counts_as_error(self, test_db, mocker):
        """When auto-detect returns None on commit, the row is an error."""
        mocker.patch(
            "netmapper.switch_import.ScannerFactory.auto_detect_device_type",
            return_value=None,
        )
        row_no_dt = {k: v for k, v in VALID_ROW.items() if k != "device_type"}

        summary = apply_import(test_db, [row_no_dt], on_conflict="error", dry_run=False)

        assert summary.failed == 1
        assert summary.added == 0
        assert "auto-detect" in summary.rows[0].error.lower()


# ---------------------------------------------------------------- endpoints


@pytest.mark.integration
class TestImportEndpoint:
    """End-to-end through the FastAPI test client."""

    def test_requires_auth(self, client):
        r = client.post(
            "/switches/import", data="x", headers={"content-type": "text/csv"}
        )
        assert r.status_code == 401

    def test_non_admin_forbidden(self, client, test_db):
        # A non-admin authenticated user gets 403.
        viewer = User(
            username="viewer",
            hashed_password=hash_password("Viewer!Pass123"),
            role="viewer",
            is_active=True,
            is_superuser=False,
            must_change_password=False,
        )
        test_db.add(viewer)
        test_db.commit()
        token = _login(client, "viewer", "Viewer!Pass123")
        r = client.post(
            "/switches/import",
            content="x",
            headers={
                "Authorization": f"Bearer {token}",
                "content-type": "text/csv",
            },
        )
        assert r.status_code == 403

    def test_rejects_unsupported_content_type(self, client, test_db):
        _admin(test_db)
        token = _login(client, "admin", "OriginalPass123!")
        r = client.post(
            "/switches/import",
            content="hello",
            headers={
                "Authorization": f"Bearer {token}",
                "content-type": "text/plain",
            },
        )
        assert r.status_code == 400
        assert "content-type" in r.json()["detail"].lower()

    def test_rejects_bad_mode(self, client, test_db):
        _admin(test_db)
        token = _login(client, "admin", "OriginalPass123!")
        body = "name,ip_address,username,password,device_type\nsw1,10.0.0.1,a,p,nokia_srl\n"
        r = client.post(
            "/switches/import?mode=bogus",
            content=body,
            headers={
                "Authorization": f"Bearer {token}",
                "content-type": "text/csv",
            },
        )
        assert r.status_code == 400

    def test_rejects_bad_on_conflict(self, client, test_db):
        _admin(test_db)
        token = _login(client, "admin", "OriginalPass123!")
        body = "name,ip_address,username,password,device_type\nsw1,10.0.0.1,a,p,nokia_srl\n"
        r = client.post(
            "/switches/import?on_conflict=destroy",
            content=body,
            headers={
                "Authorization": f"Bearer {token}",
                "content-type": "text/csv",
            },
        )
        assert r.status_code == 400

    def test_dry_run_does_not_persist_and_no_audit(self, client, test_db):
        _admin(test_db)
        token = _login(client, "admin", "OriginalPass123!")
        body = "name,ip_address,username,password,device_type\nsw1,10.0.0.1,a,p,nokia_srl\n"
        before_audit = test_db.query(AuditLog).count()

        r = client.post(
            "/switches/import?mode=dry_run",
            content=body,
            headers={
                "Authorization": f"Bearer {token}",
                "content-type": "text/csv",
            },
        )
        assert r.status_code == 200, r.text
        body_json = r.json()
        assert body_json["mode"] == "dry_run"
        assert body_json["summary"]["added"] == 1

        # No DB persistence (the test_db is the same session the request used).
        assert test_db.query(Switch).count() == 0
        # No audit row.
        assert test_db.query(AuditLog).count() == before_audit

    def test_commit_persists_and_audits(self, client, test_db):
        _admin(test_db)
        token = _login(client, "admin", "OriginalPass123!")
        body = (
            "name,ip_address,username,password,device_type,port\n"
            "sw1,10.0.0.1,admin,p1,nokia_srl,22\n"
            "sw2,10.0.0.2,admin,p2,cisco_ios,22\n"
        )
        before_audit = test_db.query(AuditLog).count()

        r = client.post(
            "/switches/import?mode=commit",
            content=body,
            headers={
                "Authorization": f"Bearer {token}",
                "content-type": "text/csv",
            },
        )
        assert r.status_code == 200, r.text
        body_json = r.json()
        assert body_json["summary"]["added"] == 2

        # Both switches landed.
        switches = test_db.query(Switch).all()
        assert {s.name for s in switches} == {"sw1", "sw2"}

        # Audit row landed.
        rows = test_db.query(AuditLog).all()
        assert len(rows) > before_audit
        # Find the import audit row.
        import_rows = [r for r in rows if r.action == "switches.import"]
        assert len(import_rows) == 1
        assert import_rows[0].context["added"] == 2

    def test_response_never_contains_password(self, client, test_db):
        _admin(test_db)
        token = _login(client, "admin", "OriginalPass123!")
        body = (
            "name,ip_address,username,password,device_type\n"
            "sw1,10.0.0.1,admin,SuperSecret123,nokia_srl\n"
        )
        r = client.post(
            "/switches/import?mode=dry_run",
            content=body,
            headers={
                "Authorization": f"Bearer {token}",
                "content-type": "text/csv",
            },
        )
        assert r.status_code == 200
        # The password literal must NOT appear anywhere in the response.
        assert "SuperSecret123" not in r.text

    def test_json_body(self, client, test_db):
        _admin(test_db)
        token = _login(client, "admin", "OriginalPass123!")
        body = json.dumps([{**VALID_ROW}])
        r = client.post(
            "/switches/import?mode=dry_run",
            content=body,
            headers={
                "Authorization": f"Bearer {token}",
                "content-type": "application/json",
            },
        )
        assert r.status_code == 200
        assert r.json()["summary"]["added"] == 1

    def test_yaml_body(self, client, test_db):
        _admin(test_db)
        token = _login(client, "admin", "OriginalPass123!")
        body = yaml.safe_dump([VALID_ROW])
        r = client.post(
            "/switches/import?mode=dry_run",
            content=body,
            headers={
                "Authorization": f"Bearer {token}",
                "content-type": "application/yaml",
            },
        )
        assert r.status_code == 200
        assert r.json()["summary"]["added"] == 1

    def test_per_row_outcomes_in_response(self, client, test_db):
        _admin(test_db)
        token = _login(client, "admin", "OriginalPass123!")
        body = (
            "name,ip_address,username,password,device_type\n"
            "sw1,10.0.0.1,admin,p1,nokia_srl\n"
            "sw2,10.0.0.2,admin,p2,bogus_vendor\n"  # bad device_type
            ",10.0.0.3,admin,p3,nokia_srl\n"  # empty name -> missing
        )
        r = client.post(
            "/switches/import?mode=dry_run",
            content=body,
            headers={
                "Authorization": f"Bearer {token}",
                "content-type": "text/csv",
            },
        )
        assert r.status_code == 200
        body_json = r.json()
        assert body_json["summary"]["added"] == 1
        assert body_json["summary"]["failed"] == 2
        # Per-row entries carry the action + error.
        actions = [r["action"] for r in body_json["rows"]]
        assert "add" in actions
        assert actions.count("error") == 2


# ---------------------------------------------------------------- template


@pytest.mark.integration
class TestTemplateEndpoint:
    def test_template_is_csv(self, client):
        r = client.get("/switches/import/template.csv")
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/csv")
        # Required header row present.
        assert "name,ip_address,username,password,device_type" in r.text
        # No real credentials.
        assert "REPLACE_ME" in r.text

    def test_template_is_public(self, client):
        # Public download = no Authorization header required.
        r = client.get("/switches/import/template.csv")
        assert r.status_code == 200
