"""Alert "why": stored at creation, returned by /alerts, sent in notifications."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

import pytest

from netmapper import alert_why
from netmapper.anomaly import _dispatch_scoring_alerts
from netmapper.database import Alert, Device, NotificationChannel, Switch
from netmapper.notifications import NotificationService

pytestmark = [pytest.mark.alerting]


# ---------------------------------------------------------------------------
# Builders (unit)
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestBuilders:
    def test_ewma_why_has_model_range_and_target(self):
        why = alert_why.why_for_score(
            "ewma",
            4.2,
            2.0,
            device_id=7,
            switch_id=3,
            switch_name="core-1",
            details={
                "expected": 20.0,
                "expected_low": 14.0,
                "expected_high": 26.0,
                "actual": 41.0,
                "value_unit": "devices",
            },
        )
        assert why["source"] == "anomaly_scoring"
        assert why["target"] == {
            "type": "switch",
            "id": 3,
            "name": "core-1",
            "port": None,
        }
        assert why["threshold"] == 2.0
        assert why["observed"] == 4.2
        assert why["window"] == "last 30 days"
        model = why["model"]
        assert model["name"] == "ewma"
        assert model["expected_low"] == 14.0
        assert model["expected_high"] == 26.0
        assert model["actual"] == 41.0
        assert "expected 14 to 26 devices, saw 41" in why["summary"]
        assert "core-1" in why["summary"]

    def test_changepoint_started_at_is_the_change_day(self):
        now = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
        why = alert_why.why_for_score(
            "changepoint",
            3.0,
            2.0,
            switch_id=1,
            details={
                "expected": 1.0,
                "expected_low": 0.0,
                "expected_high": 2.0,
                "actual": 6.0,
                "change_days_ago": 3,
            },
            now=now,
        )
        assert why["started_at"].startswith("2026-12-17")
        assert "from about 1 to 6" in why["summary"]

    def test_per_device_score_without_model_details(self):
        why = alert_why.why_for_score(
            "churn", 2.5, 2.0, device_id=9, device_name="printer-2"
        )
        assert why["target"]["type"] == "device"
        assert why["target"]["name"] == "printer-2"
        assert "2.5" in why["summary"] and "threshold 2" in why["summary"]

    def test_device_count_spike_finding(self):
        why = alert_why.why_for_finding(
            {
                "rule_name": "device_count_spike",
                "severity": "warning",
                "target_type": "device",
                "target_id": "all",
                "context": {
                    "baseline_count": 10,
                    "new_count": 5,
                    "total_count": 15,
                    "growth_pct": 50.0,
                    "threshold_pct": 20.0,
                    "window_hours": 24,
                },
            }
        )
        assert why["threshold"] == 20.0
        assert why["observed"] == 50.0
        assert why["unit"] == "%"
        assert why["window"] == "last 24 hours"
        assert why["rule"] == {"id": None, "name": "device_count_spike"}

    def test_missed_scans_finding_targets_switch(self):
        why = alert_why.why_for_finding(
            {
                "rule_name": "consecutive_missed_scans",
                "target_type": "switch",
                "target_id": "4",
                "context": {
                    "switch_name": "edge-4",
                    "consecutive_failures": 2,
                    "last_scan_at": "2026-12-20T10:00:00+00:00",
                },
            }
        )
        assert why["target"]["id"] == 4
        assert why["target"]["type"] == "switch"
        assert why["started_at"].startswith("2026-12-20T10:00")

    def test_why_line_and_get_why_tolerate_old_context(self):
        assert alert_why.get_why(None) is None
        assert alert_why.get_why({"mac": "aa"}) is None
        assert alert_why.get_why({"why": "text"}) is None
        assert alert_why.why_line({"why": {"summary": ""}}) is None
        line = alert_why.why_line({"why": {"summary": "x " * 400}})
        assert line is not None and line.startswith("Why: ")
        assert len(line) <= 305

    def test_strip_why_keeps_other_keys(self):
        ctx = {"a": 1, "why": {"summary": "s"}}
        assert alert_why.strip_why(ctx) == {"a": 1}
        same = {"a": 1}
        assert alert_why.strip_why(same) is same


# ---------------------------------------------------------------------------
# Stored at creation time
# ---------------------------------------------------------------------------


def test_scoring_alert_stores_why_in_context(test_db, monkeypatch):
    monkeypatch.setenv("NETMAPPER_ANOMALY_DISPATCH_ALERTS", "true")
    sw = Switch(name="core-1", ip_address="10.0.0.1", username="u", password="p")
    test_db.add(sw)
    test_db.commit()
    dev = Device(mac_address="aa:bb:cc:dd:ee:01", hostname="pc-1", switch_id=sw.id)
    test_db.add(dev)
    test_db.commit()

    _dispatch_scoring_alerts(
        test_db,
        [
            (
                dev.id,
                "ewma",
                3.4,
                {
                    "threshold": 2.0,
                    "switch_id": sw.id,
                    "model": {
                        "expected": 10.0,
                        "expected_low": 7.0,
                        "expected_high": 13.0,
                        "actual": 22.0,
                        "value_unit": "devices",
                    },
                },
            ),
            # Old 3-tuple shape still works.
            (dev.id, "churn", 2.2),
        ],
    )
    test_db.commit()
    alerts = test_db.query(Alert).order_by(Alert.id).all()
    assert len(alerts) == 2
    why = alerts[0].context["why"]
    assert why["target"]["name"] == "core-1"
    assert why["model"]["actual"] == 22.0
    assert alerts[0].context["scorer"] == "ewma"
    assert alerts[1].context["why"]["target"]["name"] == "pc-1"


# ---------------------------------------------------------------------------
# Returned by the API
# ---------------------------------------------------------------------------


def test_alerts_api_returns_why_and_null_for_old_alerts(test_db, client, auth_headers):
    why = alert_why.why_for_rule_test(5, "Core down")
    test_db.add(
        Alert(
            alert_type="x",
            severity="info",
            title="new",
            message="m",
            context={"why": why},
        )
    )
    test_db.add(
        Alert(
            alert_type="x",
            severity="info",
            title="old",
            message="m",
            context={"mac": "aa"},
        )
    )
    # A broken blob counts as "no details", it never breaks the list.
    test_db.add(
        Alert(
            alert_type="x",
            severity="info",
            title="bad",
            message="m",
            context={"why": {"summary": "s", "target": "not-an-object"}},
        )
    )
    test_db.commit()

    resp = client.get("/alerts", headers=auth_headers)
    assert resp.status_code == 200
    by_title = {a["title"]: a for a in resp.json()}
    assert by_title["new"]["why"]["rule"] == {"id": 5, "name": "Core down"}
    assert by_title["new"]["why"]["source"] == "rule_test"
    assert by_title["old"]["why"] is None
    assert by_title["bad"]["why"] is None

    one = client.get(f"/alerts/{by_title['new']['id']}", headers=auth_headers)
    assert one.json()["why"]["summary"].startswith("A user sent a test alert")


def test_anomaly_scan_endpoint_stores_why(test_db, client, auth_headers):
    finding = {
        "rule_name": "device_count_spike",
        "severity": "warning",
        "target_type": "device",
        "target_id": "all",
        "context": {
            "baseline_count": 10,
            "new_count": 5,
            "total_count": 15,
            "growth_pct": 50.0,
            "threshold_pct": 20.0,
            "window_hours": 24,
        },
    }
    with patch("netmapper.anomaly.run_all_detectors", return_value=[finding]):
        resp = client.post("/admin/anomaly/scan", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    alert = test_db.query(Alert).one()
    assert alert.context["growth_pct"] == 50.0
    assert alert.context["why"]["observed"] == 50.0


def test_rule_test_fire_stores_why(test_db, client, auth_headers):
    from netmapper.database import AlertRule

    ch = NotificationChannel(
        name="hook", type="webhook", is_active=True, config={"url": "http://x/h"}
    )
    test_db.add(ch)
    test_db.commit()
    rule = AlertRule(
        name="R1",
        alert_type="new_device",
        severity="info",
        is_active=True,
        notification_channel_ids=[ch.id],
    )
    test_db.add(rule)
    test_db.commit()
    with patch.object(
        NotificationService, "_post_json", new=AsyncMock(return_value=True)
    ) as post:
        resp = client.post(f"/alert-rules/{rule.id}/test", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    payload = post.call_args.args[1]
    assert payload["why"]["rule"]["name"] == "R1"
    assert "why" not in payload["context"]
    alert = test_db.query(Alert).one()
    assert alert.context["why"]["source"] == "rule_test"


# ---------------------------------------------------------------------------
# Notifications include the why line
# ---------------------------------------------------------------------------

_CTX = {"scorer": "ewma", "why": {"summary": "EWMA drift on switch core-1."}}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "channel_type,config",
    [
        ("slack", {"webhook_url": "https://hooks.slack.com/services/x"}),
        ("teams", {"webhook_url": "https://t.webhook.office.com/x"}),
        ("telegram", {"bot_token": "t", "chat_id": "1"}),
        ("mattermost", {"webhook_url": "https://mm/x"}),
    ],
)
async def test_text_channels_get_one_why_line(channel_type, config):
    with patch.object(
        NotificationService, "_post_json", new=AsyncMock(return_value=True)
    ) as post:
        ok = await NotificationService.send_notification(
            channel_type, config, "Subject", "Body", dict(_CTX)
        )
    assert ok is True
    text = repr(post.call_args.args[1])
    assert "Why: EWMA drift on switch core-1." in text
    assert text.count("Why:") == 1


@pytest.mark.asyncio
async def test_email_body_has_why_line_and_no_raw_blob():
    with patch.object(NotificationService, "_send_email_sync") as send:
        ok = await NotificationService.send_notification(
            "email", {"host": "smtp", "to": "a@b.c"}, "S", "Body", dict(_CTX)
        )
    assert ok is True
    _config, _subject, body, context = send.call_args.args
    assert body.endswith("Why: EWMA drift on switch core-1.")
    assert context == {"scorer": "ewma"}


@pytest.mark.asyncio
async def test_webhook_adds_why_field_and_keeps_old_shape():
    with patch.object(
        NotificationService, "_post_json", new=AsyncMock(return_value=True)
    ) as post:
        await NotificationService.send_notification(
            "webhook", {"url": "https://h/x"}, "S", "Body", dict(_CTX)
        )
    payload = post.call_args.args[1]
    assert payload["title"] == "S"
    assert payload["message"] == "Body"
    assert payload["context"] == {"scorer": "ewma"}
    assert payload["why"]["summary"] == "EWMA drift on switch core-1."


@pytest.mark.asyncio
async def test_webhook_without_why_is_unchanged():
    with patch.object(
        NotificationService, "_post_json", new=AsyncMock(return_value=True)
    ) as post:
        await NotificationService.send_notification(
            "webhook", {"url": "https://h/x"}, "S", "Body", {"a": 1}
        )
    assert post.call_args.args[1] == {
        "title": "S",
        "message": "Body",
        "context": {"a": 1},
    }
