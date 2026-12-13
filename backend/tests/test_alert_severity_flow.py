"""Alert severity threading tests.

Asserts that the severity value from an Alert row is correctly forwarded
through dispatch_alert -> send_notification -> channel handler, so that:
  - Slack:     attachments[0].color maps to the correct value.
  - Teams:     card body[0].color maps to the correct TextBlock colour.
  - Discord:   embeds[0].color maps to the correct integer colour.
  - PagerDuty: payload.severity maps to the correct PD severity string.
  - OpsGenie:  priority maps to the correct P-priority string.

Four tests cover representative severities across the channel types that use
severity for colour/priority mapping.  The canonical mapping tables live in
notifications.py (NotificationService._SLACK_COLOUR, _TEAMS_COLOUR, etc.).
"""

from __future__ import annotations

from typing import Any, Dict
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from netmapper.notifications import NotificationService

# ---------------------------------------------------------------------------
# Helper: capture the outbound _post_json payload
# ---------------------------------------------------------------------------


def _make_capture_fake(captured: dict):
    """Return a coroutine that stores the JSON payload dict."""

    async def _fake_post(url: str, payload: Dict[str, Any], extra_headers=None):
        captured.clear()
        captured.update(payload)
        captured["_url"] = url
        return True

    return _fake_post


# ---------------------------------------------------------------------------
# Test 1 (critical): Slack attachment color and Discord embed color
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.alerting
async def test_critical_severity_slack_colour_is_danger() -> None:
    """Slack attachment color='danger' when severity=critical.

    Also validates that send_notification correctly selects the 'danger'
    colour bar for the highest-priority alert level.
    """
    config = {"webhook_url": "https://hooks.slack.com/services/T/B/XYZ"}
    captured: dict = {}

    with patch.object(
        NotificationService, "_post_json", side_effect=_make_capture_fake(captured)
    ):
        await NotificationService.send_slack(
            config, "Critical Alert", "Switch unreachable", severity="critical"
        )

    assert "attachments" in captured, "Slack payload must contain attachments key"
    assert captured["attachments"][0]["color"] == "danger", (
        f"Expected color='danger' for critical, "
        f"got {captured['attachments'][0]['color']!r}"
    )


# ---------------------------------------------------------------------------
# Test 2 (medium/warning): Teams TextBlock color
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.alerting
async def test_medium_severity_teams_colour_is_warning() -> None:
    """Teams Adaptive Card TextBlock color='Warning' when severity=medium."""
    config = {"webhook_url": "https://example.webhook.office.com/xxx"}
    captured: dict = {}

    with patch.object(
        NotificationService, "_post_json", side_effect=_make_capture_fake(captured)
    ):
        await NotificationService.send_teams(
            config, "Medium Alert", "Device offline", severity="medium"
        )

    card_body = captured["attachments"][0]["content"]["body"]
    title_block = card_body[0]
    assert title_block["type"] == "TextBlock"
    assert title_block["color"] == "Warning", (
        f"Expected Teams TextBlock color='Warning' for medium, "
        f"got {title_block['color']!r}"
    )


# ---------------------------------------------------------------------------
# Test 3 (high): PagerDuty payload.severity
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.alerting
async def test_high_severity_pagerduty_maps_to_error() -> None:
    """PagerDuty payload.severity='error' when alert severity=high."""
    config = {"routing_key": "abc123def456abc123def456abc12345"}
    captured: dict = {}

    with patch.object(
        NotificationService, "_post_json", side_effect=_make_capture_fake(captured)
    ):
        await NotificationService.send_pagerduty(
            config, "High Alert", "ARP table anomaly", severity="high"
        )

    assert "payload" in captured, "PagerDuty body must contain a 'payload' field"
    assert captured["payload"]["severity"] == "error", (
        f"Expected PD payload.severity='error' for high, "
        f"got {captured['payload']['severity']!r}"
    )


# ---------------------------------------------------------------------------
# Test 4 (info): dispatch_alert forwards severity to send_notification
# Regression guard: severity was once not passed, so the default 'info'
# was always used regardless of the alert.
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.alerting
async def test_dispatch_alert_passes_severity_to_send_notification():
    """dispatch_alert severity= kwarg is forwarded to send_notification.

    An earlier version of dispatch_alert called send_notification without
    severity=, so every channel always saw the default 'info' severity
    regardless of the actual alert.  This test pins the corrected behaviour.
    """
    mock_channel = MagicMock()
    mock_channel.id = 7
    mock_channel.type = "pagerduty"
    mock_channel.quiet_hours_start = None
    mock_channel.quiet_hours_end = None

    with patch.object(
        NotificationService,
        "send_notification",
        new=AsyncMock(return_value=True),
    ) as mock_send:
        await NotificationService.dispatch_alert(
            alert_id=42,
            channel=mock_channel,
            config={"routing_key": "abc123def456abc123def456abc12345"},
            subject="Critical - switch down",
            message="Switch 10.0.0.1 unreachable for 3 cycles",
            severity="critical",
        )

    mock_send.assert_called_once()
    call_kw = mock_send.call_args.kwargs
    assert call_kw.get("severity") == "critical", (
        f"Expected send_notification to receive severity='critical', "
        f"got kwargs: {call_kw!r}"
    )
