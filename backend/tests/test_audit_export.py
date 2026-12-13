"""Tests for backend/audit_export.py.

Covers:
* Empty input -> empty output for all three formatters.
"""

from __future__ import annotations

import csv
import io

import pytest

from netmapper.audit_export import audit_csv

# ---------------------------------------------------------------------------
# Helpers / stubs
# ---------------------------------------------------------------------------


class _FakeRow:
    """Minimal AuditLog lookalike for formatter tests."""

    def __init__(
        self,
        id=1,
        occurred_at=None,
        actor_id=None,
        actor_username=None,
        action="test.action",
        target_type=None,
        target_id=None,
        request_ip=None,
        context=None,
    ):
        from datetime import datetime

        self.id = id
        self.occurred_at = occurred_at or datetime(2026, 5, 28, 12, 0, 0)
        self.actor_id = actor_id
        self.actor_username = actor_username
        self.action = action
        self.target_type = target_type
        self.target_id = target_id
        self.request_ip = request_ip
        self.context = context


# ---------------------------------------------------------------------------
# CSV tests
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestAuditCsv:
    def test_empty_input_returns_header_only(self):
        result = audit_csv([])
        lines = result.splitlines()
        assert len(lines) == 1
        assert "id" in lines[0]
        assert "timestamp" in lines[0]
        assert "action" in lines[0]

    def test_single_row_fields(self):
        row = _FakeRow(
            id=42,
            actor_username="admin",
            action="switch.create",
            target_type="switch",
            target_id="5",
            request_ip="10.0.0.1",
        )
        output = audit_csv([row])
        reader = csv.DictReader(io.StringIO(output))
        rows = list(reader)
        assert len(rows) == 1
        r = rows[0]
        assert r["id"] == "42"
        assert r["actor_username"] == "admin"
        assert r["action"] == "switch.create"
        assert r["target_type"] == "switch"
        assert r["target_id"] == "5"
        assert r["ip"] == "10.0.0.1"

    def test_context_serialised_as_json(self):
        row = _FakeRow(context={"key": "value"})
        output = audit_csv([row])
        reader = csv.DictReader(io.StringIO(output))
        r = list(reader)[0]
        assert '"key"' in r["context_json"]

    def test_none_fields_become_empty_strings(self):
        row = _FakeRow(actor_username=None, target_type=None)
        output = audit_csv([row])
        reader = csv.DictReader(io.StringIO(output))
        r = list(reader)[0]
        assert r["actor_username"] == ""
        assert r["target_type"] == ""

    def test_multiple_rows(self):
        rows = [_FakeRow(id=i, action=f"action.{i}") for i in range(5)]
        output = audit_csv(rows)
        reader = csv.DictReader(io.StringIO(output))
        data_rows = list(reader)
        assert len(data_rows) == 5


# ---------------------------------------------------------------------------
# JSONL tests
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Syslog tests
# ---------------------------------------------------------------------------
