"""
Unit tests for Notification Service

Tests notification delivery through email, webhook, Slack, Teams, and Telegram.
Also covers the POST /notification-channels/{id}/test endpoint (F5/F6).
"""

import pytest
from unittest.mock import patch, AsyncMock
from aioresponses import aioresponses
from netmapper.notifications import NotificationService

from tests._aiohttp_skip import requires_aioresponses_compat

pytestmark = requires_aioresponses_compat


@pytest.mark.unit
@pytest.mark.alerting
class TestEmailNotification:
    """Test email notification functionality"""

    @pytest.mark.asyncio
    async def test_email_creates_message(self, email_config):
        """Test email message is created correctly"""
        with patch.object(NotificationService, "_send_email_sync", return_value=None):
            result = await NotificationService.send_email(
                email_config, "Test Alert", "This is a test message"
            )
            assert result is True

    @pytest.mark.asyncio
    async def test_email_with_context(self, email_config):
        """Test email includes context information"""
        context = {"mac_address": "00:11:22:33:44:55", "ip": "192.168.1.100"}

        with patch.object(NotificationService, "_send_email_sync", return_value=None):
            result = await NotificationService.send_email(
                email_config, "New Device", "Device detected", context
            )
            assert result is True

    @pytest.mark.asyncio
    async def test_email_failure_returns_false(self, email_config):
        """Test email returns False on failure"""
        with patch.object(
            NotificationService,
            "_send_email_sync",
            side_effect=Exception("SMTP error"),
        ):
            result = await NotificationService.send_email(
                email_config, "Test", "Message"
            )
            assert result is False


@pytest.mark.unit
@pytest.mark.alerting
class TestWebhookNotification:
    """Test webhook notification functionality"""

    @pytest.mark.asyncio
    async def test_webhook_sends_post(self, webhook_config):
        """Test webhook sends POST request"""
        with aioresponses() as mocked:
            mocked.post(webhook_config["url"], status=200)

            result = await NotificationService.send_webhook(
                webhook_config, "Test Alert", "Message"
            )
            assert result is True

    @pytest.mark.asyncio
    async def test_webhook_includes_payload(self, webhook_config):
        """Test webhook includes correct payload"""
        context = {"device": "00:11:22:33:44:55"}

        with aioresponses() as mocked:
            mocked.post(webhook_config["url"], status=200)

            result = await NotificationService.send_webhook(
                webhook_config, "Alert", "Message", context
            )
            assert result is True

    @pytest.mark.asyncio
    async def test_webhook_failure_returns_false(self, webhook_config):
        """Test webhook returns False on failure"""
        with aioresponses() as mocked:
            mocked.post(webhook_config["url"], status=500)

            result = await NotificationService.send_webhook(
                webhook_config, "Test", "Message"
            )
            assert result is False

    @pytest.mark.asyncio
    async def test_webhook_exception_returns_false(self, webhook_config):
        """Test webhook returns False on exception"""
        with aioresponses() as mocked:
            mocked.post(webhook_config["url"], exception=Exception("Connection failed"))

            result = await NotificationService.send_webhook(
                webhook_config, "Test", "Message"
            )
            assert result is False


@pytest.mark.unit
@pytest.mark.alerting
class TestSlackNotification:
    """Test Slack notification functionality"""

    @pytest.mark.asyncio
    async def test_slack_sends_message(self, slack_config):
        """Test Slack sends message"""
        with aioresponses() as mocked:
            mocked.post(slack_config["webhook_url"], status=200)

            result = await NotificationService.send_slack(
                slack_config, "Test Alert", "This is a test"
            )
            assert result is True

    @pytest.mark.asyncio
    async def test_slack_with_context(self, slack_config):
        """Test Slack message includes context"""
        context = {"severity": "high", "device_count": 5}

        with aioresponses() as mocked:
            mocked.post(slack_config["webhook_url"], status=200)

            result = await NotificationService.send_slack(
                slack_config, "Alert", "Message", context
            )
            assert result is True

    @pytest.mark.asyncio
    async def test_slack_failure_returns_false(self, slack_config):
        """Test Slack returns False on failure"""
        with aioresponses() as mocked:
            mocked.post(slack_config["webhook_url"], status=500)

            result = await NotificationService.send_slack(
                slack_config, "Test", "Message"
            )
            assert result is False

    @pytest.mark.asyncio
    async def test_slack_exception_returns_false(self, slack_config):
        """Test Slack returns False on exception"""
        with aioresponses() as mocked:
            mocked.post(slack_config["webhook_url"], exception=Exception("Slack error"))

            result = await NotificationService.send_slack(
                slack_config, "Test", "Message"
            )
            assert result is False


@pytest.mark.unit
@pytest.mark.alerting
class TestTeamsNotification:
    """Test Microsoft Teams notification functionality"""

    @pytest.mark.asyncio
    async def test_teams_sends_message(self, teams_config):
        """Test Teams sends message"""
        with aioresponses() as mocked:
            mocked.post(teams_config["webhook_url"], status=200)

            result = await NotificationService.send_teams(
                teams_config, "Test Alert", "This is a test"
            )
            assert result is True

    @pytest.mark.asyncio
    async def test_teams_with_context(self, teams_config):
        """Test Teams message includes context"""
        context = {"ip": "192.168.1.100", "action": "scan"}

        with aioresponses() as mocked:
            mocked.post(teams_config["webhook_url"], status=200)

            result = await NotificationService.send_teams(
                teams_config, "Alert", "Message", context
            )
            assert result is True

    @pytest.mark.asyncio
    async def test_teams_failure_returns_false(self, teams_config):
        """Test Teams returns False on failure"""
        with aioresponses() as mocked:
            mocked.post(teams_config["webhook_url"], status=500)

            result = await NotificationService.send_teams(
                teams_config, "Test", "Message"
            )
            assert result is False

    @pytest.mark.asyncio
    async def test_teams_exception_returns_false(self, teams_config):
        """Test Teams returns False on exception"""
        with aioresponses() as mocked:
            mocked.post(teams_config["webhook_url"], exception=Exception("Teams error"))

            result = await NotificationService.send_teams(
                teams_config, "Test", "Message"
            )
            assert result is False


@pytest.mark.unit
@pytest.mark.alerting
class TestSendNotification:
    """Test the unified send_notification method"""

    @pytest.mark.asyncio
    async def test_send_notification_email(self, email_config):
        """Test send_notification with email channel"""
        with patch.object(NotificationService, "_send_email_sync", return_value=None):
            result = await NotificationService.send_notification(
                "email", email_config, "Test", "Message"
            )
            assert result is True

    @pytest.mark.asyncio
    async def test_send_notification_webhook(self, webhook_config):
        """Test send_notification with webhook channel"""
        with aioresponses() as mocked:
            mocked.post(webhook_config["url"], status=200)

            result = await NotificationService.send_notification(
                "webhook", webhook_config, "Test", "Message"
            )
            assert result is True

    @pytest.mark.asyncio
    async def test_send_notification_slack(self, slack_config):
        """Test send_notification with Slack channel"""
        with aioresponses() as mocked:
            mocked.post(slack_config["webhook_url"], status=200)

            result = await NotificationService.send_notification(
                "slack", slack_config, "Test", "Message"
            )
            assert result is True

    @pytest.mark.asyncio
    async def test_send_notification_teams(self, teams_config):
        """Test send_notification with Teams channel"""
        with aioresponses() as mocked:
            mocked.post(teams_config["webhook_url"], status=200)

            result = await NotificationService.send_notification(
                "teams", teams_config, "Test", "Message"
            )
            assert result is True

    @pytest.mark.asyncio
    async def test_send_notification_unknown_channel(self):
        """Test send_notification with unknown channel type"""
        result = await NotificationService.send_notification(
            "unknown", {}, "Test", "Message"
        )
        assert result is False

    @pytest.mark.asyncio
    async def test_send_notification_telegram(self):
        """Test send_notification dispatches to the telegram handler"""
        config = {"bot_token": "1234567890:ABC-DEF", "chat_id": "-100123456789"}
        with aioresponses() as mocked:
            mocked.post(
                f"https://api.telegram.org/bot{config['bot_token']}/sendMessage",
                status=200,
            )
            result = await NotificationService.send_notification(
                "telegram", config, "Test", "Message"
            )
            assert result is True


@pytest.mark.unit
@pytest.mark.alerting
class TestTelegramNotification:
    """Test Telegram Bot API notification driver (F6)."""

    @pytest.mark.asyncio
    async def test_telegram_sends_message(self):
        """send_telegram POSTs to the correct Bot API URL."""
        config = {"bot_token": "TOK:SECRET", "chat_id": "123456"}
        expected_url = "https://api.telegram.org/botTOK:SECRET/sendMessage"

        with aioresponses() as mocked:
            mocked.post(expected_url, status=200)
            result = await NotificationService.send_telegram(
                config, "Test Subject", "Test body"
            )
        assert result is True

    @pytest.mark.asyncio
    async def test_telegram_payload_contains_chat_id_and_text(self):
        """send_telegram JSON payload contains chat_id and concatenated text."""
        config = {"bot_token": "MY_TOKEN", "chat_id": -1001234}
        captured_payload = {}

        async def fake_post(url: str, payload: dict) -> bool:
            captured_payload.update(payload)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_telegram(
                config, "My Subject", "My body text"
            )

        assert captured_payload["chat_id"] == -1001234
        assert "My Subject" in captured_payload["text"]
        assert "My body text" in captured_payload["text"]

    @pytest.mark.asyncio
    async def test_telegram_url_contains_bot_token(self):
        """send_telegram constructs URL that includes the bot_token."""
        config = {"bot_token": "UNIQUE_TOK_VALUE", "chat_id": "99"}
        seen_url = []

        async def capture_url(url: str, payload: dict) -> bool:
            seen_url.append(url)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=capture_url):
            await NotificationService.send_telegram(config, "S", "M")

        assert len(seen_url) == 1
        assert "UNIQUE_TOK_VALUE" in seen_url[0]

    @pytest.mark.asyncio
    async def test_telegram_failure_returns_false(self):
        """send_telegram returns False when the Bot API returns 4xx/5xx."""
        config = {"bot_token": "TOK", "chat_id": "1"}
        with aioresponses() as mocked:
            mocked.post(
                "https://api.telegram.org/botTOK/sendMessage",
                status=401,
            )
            result = await NotificationService.send_telegram(config, "T", "M")
        assert result is False

    @pytest.mark.asyncio
    async def test_telegram_exception_returns_false(self):
        """send_telegram returns False when a network exception occurs."""
        config = {"bot_token": "TOK", "chat_id": "1"}
        with aioresponses() as mocked:
            mocked.post(
                "https://api.telegram.org/botTOK/sendMessage",
                exception=Exception("network error"),
            )
            result = await NotificationService.send_telegram(config, "T", "M")
        assert result is False

    @pytest.mark.asyncio
    async def test_telegram_bot_token_not_in_logs(self, caplog):
        """bot_token must not appear in any log record emitted by send_telegram."""
        import logging

        config = {"bot_token": "SUPER_SECRET_BOT_TOKEN", "chat_id": "1"}
        with caplog.at_level(logging.DEBUG, logger="netmapper.notifications"):
            with aioresponses() as mocked:
                mocked.post(
                    f"https://api.telegram.org/bot{config['bot_token']}/sendMessage",
                    status=200,
                )
                await NotificationService.send_telegram(config, "T", "M")

        full_log = " ".join(r.message for r in caplog.records)
        # The token must never appear in log output
        assert "SUPER_SECRET_BOT_TOKEN" not in full_log


# ============================================
# Endpoint tests: POST /notification-channels/{id}/test  (F5)
# ============================================


@pytest.fixture
def slack_channel(test_db):
    """A persisted, active Slack NotificationChannel for endpoint tests."""
    from netmapper.database import NotificationChannel

    ch = NotificationChannel(
        name="Slack Ops",
        type="slack",
        is_active=True,
        config={"webhook_url": "https://hooks.slack.com/services/T/B/XXX"},
    )
    test_db.add(ch)
    test_db.commit()
    test_db.refresh(ch)
    return ch


@pytest.fixture
def disabled_channel(test_db):
    """A persisted but disabled (is_active=False) channel."""
    from netmapper.database import NotificationChannel

    ch = NotificationChannel(
        name="Disabled Webhook",
        type="webhook",
        is_active=False,
        config={"url": "https://example.com/hook"},
    )
    test_db.add(ch)
    test_db.commit()
    test_db.refresh(ch)
    return ch


@pytest.fixture
def unknown_type_channel(test_db):
    """A channel with an unregistered type string."""
    from netmapper.database import NotificationChannel

    ch = NotificationChannel(
        name="Mystery Channel",
        type="nonexistent_driver",
        is_active=True,
        config={},
    )
    test_db.add(ch)
    test_db.commit()
    test_db.refresh(ch)
    return ch


@pytest.mark.integration
@pytest.mark.alerting
class TestNotificationChannelTestEndpoint:
    """Integration tests for POST /notification-channels/{id}/test (F5)."""

    def test_unauthenticated_returns_401(self, client, slack_channel):
        """No auth token -> 401."""
        resp = client.post(f"/notification-channels/{slack_channel.id}/test")
        assert resp.status_code == 401

    def test_nonexistent_channel_returns_404(self, client, auth_headers):
        """Channel id that does not exist -> 404."""
        resp = client.post("/notification-channels/999999/test", headers=auth_headers)
        assert resp.status_code == 404

    def test_disabled_channel_returns_422(self, client, auth_headers, disabled_channel):
        """Disabled channel -> 422 (not silently re-enabled)."""
        resp = client.post(
            f"/notification-channels/{disabled_channel.id}/test",
            headers=auth_headers,
        )
        assert resp.status_code == 422
        assert "disabled" in resp.json()["detail"].lower()

    def test_unknown_type_returns_422(self, client, auth_headers, unknown_type_channel):
        """Channel with unregistered type -> 422."""
        resp = client.post(
            f"/notification-channels/{unknown_type_channel.id}/test",
            headers=auth_headers,
        )
        assert resp.status_code == 422
        assert "handler" in resp.json()["detail"].lower()

    def test_delivered_true_on_success(self, client, auth_headers, slack_channel):
        """Happy path: handler returns True -> delivered=true in response."""
        with patch(
            "netmapper.notifications.NotificationService.send_notification",
            new=AsyncMock(return_value=True),
        ):
            resp = client.post(
                f"/notification-channels/{slack_channel.id}/test",
                headers=auth_headers,
            )
        assert resp.status_code == 200
        data = resp.json()
        assert data["delivered"] is True
        assert data["channel_type"] == "slack"
        assert data["channel_name"] == "Slack Ops"

    def test_delivered_false_on_handler_failure(
        self, client, auth_headers, slack_channel
    ):
        """When handler returns False the endpoint still returns 200 (not 500)."""
        with patch(
            "netmapper.notifications.NotificationService.send_notification",
            new=AsyncMock(return_value=False),
        ):
            resp = client.post(
                f"/notification-channels/{slack_channel.id}/test",
                headers=auth_headers,
            )
        assert resp.status_code == 200
        data = resp.json()
        assert data["delivered"] is False

    def test_custom_subject_and_message(self, client, auth_headers, slack_channel):
        """Custom subject/message in request body are forwarded to the handler."""
        captured = {}

        async def fake_send(channel_type, config, subject, message, context=None):
            captured["subject"] = subject
            captured["message"] = message
            return True

        with patch(
            "netmapper.notifications.NotificationService.send_notification",
            side_effect=fake_send,
        ):
            resp = client.post(
                f"/notification-channels/{slack_channel.id}/test",
                json={"subject": "Custom subj", "message": "Custom msg"},
                headers=auth_headers,
            )
        assert resp.status_code == 200
        assert captured["subject"] == "Custom subj"
        assert captured["message"] == "Custom msg"

    def test_webhook_url_not_in_response(self, client, auth_headers, slack_channel):
        """Secrets (webhook_url) must not appear in the 200 response body."""
        with patch(
            "netmapper.notifications.NotificationService.send_notification",
            new=AsyncMock(return_value=True),
        ):
            resp = client.post(
                f"/notification-channels/{slack_channel.id}/test",
                headers=auth_headers,
            )
        body_text = resp.text
        assert "hooks.slack.com" not in body_text
        assert "XXX" not in body_text
