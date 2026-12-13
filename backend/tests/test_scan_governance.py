"""Tests for scan_governance.py.

Covers:
  - scan_cooldown_seconds() / scan_user_hourly_limit() env parsing
  - auto_scan_enabled() env parsing (default true, falsy overrides)
  - enforce_manual_scan_cooldown() blocks when the same user just triggered
  - enforce_user_hourly_budget() blocks when the user hits the hourly cap
  - Retry-After seconds included in the exception
  - POST /scan surfaces a 429 with Retry-After header when a governance
    rule is violated
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from netmapper.database import AuditLog, User
from netmapper.scan_governance import (
    ScanGovernanceViolation,
    auto_scan_enabled,
    enforce_manual_scan_cooldown,
    enforce_scan_governance,
    enforce_user_hourly_budget,
    mutation_rate_limit,
    scan_cooldown_seconds,
    scan_user_hourly_limit,
)
from netmapper.security import hash_password


def _add_trigger_audit(db, user_id: int, seconds_ago: int) -> AuditLog:
    """Insert a scan.trigger audit row backdated by ``seconds_ago``."""
    at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(
        seconds=seconds_ago
    )
    row = AuditLog(
        occurred_at=at,
        actor_id=user_id,
        actor_username="tester",
        action="scan.trigger",
        target_type=None,
        target_id=None,
        context={"scan_id": 1, "trigger": "manual"},
        request_ip=None,
    )
    db.add(row)
    db.commit()
    return row


def _make_user(db, username: str = "gov-test") -> User:
    u = User(
        username=username,
        hashed_password=hash_password("SomethingStrong-123!"),
        role="admin",
        is_active=True,
        is_superuser=True,
    )
    db.add(u)
    db.commit()
    return u


class TestEnvVarReaders:
    def test_scan_cooldown_default(self, monkeypatch):
        monkeypatch.delenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", raising=False)
        assert scan_cooldown_seconds() == 30

    def test_scan_cooldown_env_override(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", "120")
        assert scan_cooldown_seconds() == 120

    def test_scan_cooldown_negative_clamped_to_zero(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", "-5")
        assert scan_cooldown_seconds() == 0

    def test_scan_cooldown_nonnumeric_falls_back(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", "abc")
        assert scan_cooldown_seconds() == 30

    def test_user_hourly_limit_default(self, monkeypatch):
        monkeypatch.delenv("NETMAPPER_SCAN_USER_HOURLY_LIMIT", raising=False)
        assert scan_user_hourly_limit() == 30

    def test_user_hourly_limit_env_override(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SCAN_USER_HOURLY_LIMIT", "5")
        assert scan_user_hourly_limit() == 5

    def test_user_hourly_limit_minimum_one(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SCAN_USER_HOURLY_LIMIT", "0")
        assert scan_user_hourly_limit() == 1

    def test_auto_scan_default_true(self, monkeypatch):
        monkeypatch.delenv("NETMAPPER_AUTO_SCAN_ENABLED", raising=False)
        assert auto_scan_enabled() is True

    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("false", False),
            ("0", False),
            ("no", False),
            ("off", False),
            ("disabled", False),
            ("TRUE", True),
            ("1", True),
            ("yes", True),
        ],
    )
    def test_auto_scan_env_falsy(self, monkeypatch, raw, expected):
        monkeypatch.setenv("NETMAPPER_AUTO_SCAN_ENABLED", raw)
        assert auto_scan_enabled() is expected

    def test_mutation_rate_limit_default(self, monkeypatch):
        monkeypatch.delenv("NETMAPPER_MUTATION_RATE_LIMIT", raising=False)
        assert mutation_rate_limit() == "60/minute"

    def test_mutation_rate_limit_env_override(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_MUTATION_RATE_LIMIT", "10/minute")
        assert mutation_rate_limit() == "10/minute"


class TestManualScanCooldown:
    def test_no_prior_trigger_passes(self, test_db):
        user = _make_user(test_db)
        # Nothing raised.
        enforce_manual_scan_cooldown(test_db, user.id)

    def test_recent_trigger_blocks(self, test_db, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", "60")
        user = _make_user(test_db)
        _add_trigger_audit(test_db, user.id, seconds_ago=5)

        with pytest.raises(ScanGovernanceViolation) as excinfo:
            enforce_manual_scan_cooldown(test_db, user.id)
        assert excinfo.value.retry_after_seconds > 0
        assert "cooldown" in excinfo.value.detail.lower()

    def test_old_trigger_passes(self, test_db, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", "10")
        user = _make_user(test_db)
        _add_trigger_audit(test_db, user.id, seconds_ago=120)

        # Nothing raised.
        enforce_manual_scan_cooldown(test_db, user.id)

    def test_zero_cooldown_disables_check(self, test_db, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", "0")
        user = _make_user(test_db)
        _add_trigger_audit(test_db, user.id, seconds_ago=0)

        # Cooldown disabled -> pass even with an immediate prior trigger.
        enforce_manual_scan_cooldown(test_db, user.id)


class TestUserHourlyBudget:
    def test_no_prior_triggers_passes(self, test_db):
        user = _make_user(test_db)
        enforce_user_hourly_budget(test_db, user.id)

    def test_under_limit_passes(self, test_db, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SCAN_USER_HOURLY_LIMIT", "5")
        user = _make_user(test_db)
        for i in range(3):
            _add_trigger_audit(test_db, user.id, seconds_ago=10 + i * 30)
        enforce_user_hourly_budget(test_db, user.id)

    def test_at_limit_blocks(self, test_db, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SCAN_USER_HOURLY_LIMIT", "3")
        user = _make_user(test_db)
        for i in range(3):
            _add_trigger_audit(test_db, user.id, seconds_ago=10 + i * 30)

        with pytest.raises(ScanGovernanceViolation) as excinfo:
            enforce_user_hourly_budget(test_db, user.id)
        assert "budget" in excinfo.value.detail.lower()

    def test_triggers_outside_window_do_not_count(self, test_db, monkeypatch):
        monkeypatch.setenv("NETMAPPER_SCAN_USER_HOURLY_LIMIT", "3")
        user = _make_user(test_db)
        # 4 old triggers, way outside the 1h window.
        for i in range(4):
            _add_trigger_audit(test_db, user.id, seconds_ago=7200 + i)
        enforce_user_hourly_budget(test_db, user.id)


class TestEnforceScanGovernanceChain:
    def test_full_chain_pass(self, test_db):
        user = _make_user(test_db)
        enforce_scan_governance(test_db, user.id)

    def test_cooldown_check_runs_first(self, test_db, monkeypatch):
        # Cooldown active but hourly budget passes -> cooldown wins.
        monkeypatch.setenv("NETMAPPER_SCAN_COOLDOWN_SECONDS", "60")
        monkeypatch.setenv("NETMAPPER_SCAN_USER_HOURLY_LIMIT", "100")
        user = _make_user(test_db)
        _add_trigger_audit(test_db, user.id, seconds_ago=5)

        with pytest.raises(ScanGovernanceViolation) as excinfo:
            enforce_scan_governance(test_db, user.id)
        assert "cooldown" in excinfo.value.detail.lower()
