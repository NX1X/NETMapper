"""Deleting an alert rule that has already fired.

``alerts.alert_rule_id`` referenced ``alert_rules.id`` with no ON DELETE
rule, so the database refused to delete a rule while any alert pointed at
it. Postgres raised an IntegrityError and ``DELETE /alert-rules/{id}``
returned 500. SQLite hid the bug until the test suite turned on
``PRAGMA foreign_keys``.

An alert is a record of something that happened, so it must outlive its
rule, the same way it outlives a deleted device (``alerts.device_id`` is ON
DELETE SET NULL). The fix sets the FK to ON DELETE SET NULL in the model
and in migration 0056.
"""

import pytest

from netmapper.database import Alert, AlertRule


@pytest.mark.integration
@pytest.mark.alerting
def test_delete_rule_with_alerts_keeps_alerts(
    client, auth_headers, test_db, sample_alert_rule, sample_alert
):
    rule_id = sample_alert_rule.id
    alert_id = sample_alert.id

    resp = client.delete(f"/alert-rules/{rule_id}", headers=auth_headers)
    assert resp.status_code == 200, resp.text

    test_db.expire_all()
    assert test_db.get(AlertRule, rule_id) is None
    alert = test_db.get(Alert, alert_id)
    assert alert is not None
    assert alert.alert_rule_id is None
    assert alert.title == "New Device Detected"


@pytest.mark.integration
@pytest.mark.alerting
def test_alert_rule_fk_is_on_delete_set_null():
    fk = next(iter(Alert.__table__.c.alert_rule_id.foreign_keys))
    assert fk.column.table.name == "alert_rules"
    assert fk.ondelete == "SET NULL"
