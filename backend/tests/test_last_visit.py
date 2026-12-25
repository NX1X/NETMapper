""" "New since your last visit": throttled visit state, summary and RBAC."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from netmapper import last_visit
from netmapper.database import (
    Alert,
    AuditLog,
    Device,
    ScanHistory,
    Switch,
    UserViewPreference,
)

pytestmark = [pytest.mark.unit]


def _naive(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc).replace(tzinfo=None)


T0 = datetime(2026, 12, 20, 8, 0, 0)


def _row(db, user):
    return (
        db.query(UserViewPreference)
        .filter_by(user_id=user.id, kind=last_visit.PREF_KIND)
        .one_or_none()
    )


# ---------------------------------------------------------------------------
# Throttling and visit rules (unit, against the session)
# ---------------------------------------------------------------------------


def test_first_visit_has_no_previous(test_db, admin_user):
    state = last_visit.record_visit(test_db, admin_user, now=T0)
    assert state["previous_visit_at"] is None
    assert state["new_visit"] is True
    assert state["last_seen_at"] == T0
    assert _row(test_db, admin_user).value_json["last_seen_at"] == T0.isoformat()


def test_last_seen_written_at_most_once_per_interval(test_db, admin_user):
    last_visit.record_visit(test_db, admin_user, now=T0)
    row = _row(test_db, admin_user)
    first_updated = row.updated_at

    # 2 minutes later: no write.
    state = last_visit.record_visit(test_db, admin_user, now=T0 + timedelta(minutes=2))
    test_db.refresh(row)
    assert state["last_seen_at"] == T0
    assert row.value_json["last_seen_at"] == T0.isoformat()
    assert row.updated_at == first_updated

    # 6 minutes later: one write, same visit.
    t6 = T0 + timedelta(minutes=6)
    state = last_visit.record_visit(test_db, admin_user, now=t6)
    test_db.refresh(row)
    assert state["new_visit"] is False
    assert state["previous_visit_at"] is None
    assert row.value_json["last_seen_at"] == t6.isoformat()


def test_gap_starts_new_visit_with_old_last_seen(test_db, admin_user):
    last_visit.record_visit(test_db, admin_user, now=T0)
    later = T0 + timedelta(hours=5)
    state = last_visit.record_visit(test_db, admin_user, now=later)
    assert state["new_visit"] is True
    assert state["previous_visit_at"] == T0
    assert state["last_seen_at"] == later
    # The baseline stays for the rest of the visit.
    state = last_visit.record_visit(
        test_db, admin_user, now=later + timedelta(minutes=10)
    )
    assert state["previous_visit_at"] == T0


def test_corrupt_state_is_treated_as_first_visit(test_db, admin_user):
    test_db.add(
        UserViewPreference(
            user_id=admin_user.id, kind=last_visit.PREF_KIND, value_json="junk"
        )
    )
    test_db.commit()
    state = last_visit.record_visit(test_db, admin_user, now=T0)
    assert state["previous_visit_at"] is None
    assert isinstance(_row(test_db, admin_user).value_json, dict)


# ---------------------------------------------------------------------------
# Summary counts
# ---------------------------------------------------------------------------


def test_summary_counts_changes_since_previous_visit(test_db, admin_user):
    sw_up = Switch(
        name="a", ip_address="10.0.0.1", username="u", password="p", status="online"
    )
    sw_same = Switch(
        name="b", ip_address="10.0.0.2", username="u", password="p", status="online"
    )
    test_db.add_all([sw_up, sw_same])
    test_db.commit()

    now = _naive(datetime.now(timezone.utc))
    start = now - timedelta(hours=3)
    last_visit.record_visit(test_db, admin_user, now=start)

    # Changes after the visit.
    sw_up.status = "offline"
    test_db.add(Device(mac_address="aa:00:00:00:00:01", first_seen=now))
    test_db.add(
        Device(mac_address="aa:00:00:00:00:02", first_seen=start - timedelta(days=1))
    )
    test_db.add(Alert(alert_type="x", severity="info", title="n", message="m"))
    test_db.add(
        Alert(
            alert_type="x",
            severity="info",
            title="old",
            message="m",
            created_at=start - timedelta(days=2),
            is_acknowledged=True,
            acknowledged_at=now,
        )
    )
    test_db.add(
        ScanHistory(
            scan_id=1,
            started_at=now - timedelta(minutes=5),
            completed_at=now,
            status="success",
            trigger="manual",
        )
    )
    test_db.commit()

    state = last_visit.record_visit(test_db, admin_user, now=now)
    assert state["previous_visit_at"] == start
    summary = last_visit.summarize(
        test_db, admin_user, state["previous_visit_at"], state["baseline"]
    )
    assert summary.devices_new == 1
    assert summary.alerts_new == 1
    assert summary.alerts_resolved == 1
    assert summary.scans_finished == 1
    assert summary.switches_changed == 1
    assert summary.switch_ids_changed == [sw_up.id]


# ---------------------------------------------------------------------------
# HTTP routes
# ---------------------------------------------------------------------------


def test_post_visit_and_mark_seen(client, test_db, auth_headers, admin_user):
    resp = client.post("/me/visit", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["previous_visit_at"] is None
    assert body["new_visit"] is True
    assert body["summary"]["since"] is None
    assert body["summary"]["alerts_new"] == 0

    # Pretend the last visit was long ago, then a new alert arrives.
    row = _row(test_db, admin_user)
    old = (datetime.now(timezone.utc) - timedelta(days=1)).replace(tzinfo=None)
    row.value_json = {**row.value_json, "last_seen_at": old.isoformat()}
    test_db.commit()
    test_db.add(Alert(alert_type="x", severity="info", title="n", message="m"))
    test_db.commit()

    body = client.post("/me/visit", headers=auth_headers).json()
    assert body["new_visit"] is True
    assert body["previous_visit_at"].startswith(old.isoformat()[:16])
    assert body["summary"]["alerts_new"] == 1

    body = client.post("/me/visit/mark-seen", headers=auth_headers).json()
    assert body["summary"]["alerts_new"] == 0
    assert body["previous_visit_at"] is not None

    # Reads are not audited.
    actions = {a.action for a in test_db.query(AuditLog).all()}
    assert not any("visit" in a or "preferences" in a for a in actions)


def test_visit_requires_auth(client):
    assert client.post("/me/visit").status_code == 401
    assert client.post("/me/visit/mark-seen").status_code == 401


def test_counts_hidden_without_permission(client, viewer_headers, monkeypatch):
    real = last_visit.user_has_permission

    def no_alerts(user, key, db):
        return False if key == "alerts:read" else real(user, key, db)

    monkeypatch.setattr(last_visit, "user_has_permission", no_alerts)
    body = client.post("/me/visit", headers=viewer_headers).json()
    assert body["summary"]["alerts_new"] is None
    assert body["summary"]["alerts_resolved"] is None
    assert body["summary"]["devices_new"] == 0
