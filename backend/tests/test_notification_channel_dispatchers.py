"""
First-class notification channel tests.

Covers: Slack (rich blocks), Teams (Adaptive Card), Discord (embed),
Mattermost (Slack-compat), PagerDuty (Events API v2), OpsGenie (Alert API v2).

Tests are grouped by kind:
  - Happy-path: mocked HTTP call accepted (aioresponses), return value True.
  - Reject-path: malformed config / bad URL, return value False or 422.
  - Payload-shape: verify specific fields in the outgoing JSON body.
  - Severity mapping: PagerDuty and OpsGenie priority/severity tables.
  - Routing: EU OpsGenie URL, discord.com webhook URL, etc.
  - Endpoint: POST /notification-channels/{id}/test picks up new kinds.
"""

import pytest
from unittest.mock import AsyncMock, patch
from aioresponses import aioresponses

from netmapper.notifications import NotificationService
from tests._aiohttp_skip import requires_aioresponses_compat

pytestmark = requires_aioresponses_compat

# ============================================================
# Slack (rich Block Kit)
# ============================================================


@pytest.mark.unit
@pytest.mark.notification_channels
class TestSlackRichBlocks:
    """Slack dispatcher emits Block Kit attachments with severity colour."""

    @pytest.mark.asyncio
    async def test_slack_happy_path_returns_true(self):
        """Valid Slack webhook URL -> True on 200."""
        config = {"webhook_url": "https://hooks.slack.com/services/T/B/XYZABC"}
        with aioresponses() as mocked:
            mocked.post(config["webhook_url"], status=200)
            result = await NotificationService.send_slack(
                config, "Test Alert", "Something happened", severity="critical"
            )
        assert result is True

    @pytest.mark.asyncio
    async def test_slack_payload_has_blocks_with_severity_colour(self) -> None:
        """Outgoing payload contains attachments with color=danger for critical."""
        config = {"webhook_url": "https://hooks.slack.com/services/T/B/XYZABC"}
        captured: dict = {}

        async def fake_post(url, payload, extra_headers=None):
            captured.update(payload)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_slack(
                config, "Critical Alert", "Disk full", severity="critical"
            )

        assert "attachments" in captured
        attachment = captured["attachments"][0]
        assert attachment["color"] == "danger"
        blocks = attachment["blocks"]
        # Must include at least a header block and section blocks
        types = [b["type"] for b in blocks]
        assert "header" in types
        assert "section" in types

    @pytest.mark.asyncio
    async def test_slack_info_severity_uses_good_colour(self) -> None:
        """info severity -> color=good."""
        config = {"webhook_url": "https://hooks.slack.com/services/T/B/XYZABC"}
        captured: dict = {}

        async def fake_post(url, payload, extra_headers=None):
            captured.update(payload)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_slack(
                config, "Info", "All good", severity="info"
            )

        assert captured["attachments"][0]["color"] == "good"

    @pytest.mark.asyncio
    async def test_slack_failure_on_4xx(self):
        """HTTP 403 from Slack -> False."""
        config = {"webhook_url": "https://hooks.slack.com/services/T/B/XYZABC"}
        with aioresponses() as mocked:
            mocked.post(config["webhook_url"], status=403)
            result = await NotificationService.send_slack(
                config, "Test", "Message", severity="info"
            )
        assert result is False

    @pytest.mark.asyncio
    async def test_slack_context_block_included(self) -> None:
        """Context dict adds a section block to the attachment."""
        config = {"webhook_url": "https://hooks.slack.com/services/T/B/XYZABC"}
        captured: dict = {}

        async def fake_post(url, payload, extra_headers=None):
            captured.update(payload)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_slack(
                config,
                "Alert",
                "Body text",
                context={"rule": "disk-full", "target": "server-1"},
                severity="medium",
            )

        # With context there should be more blocks (the context section was injected)
        blocks = captured["attachments"][0]["blocks"]
        assert len(blocks) >= 4


# ============================================================
# Teams (Adaptive Card v1.5)
# ============================================================


@pytest.mark.unit
@pytest.mark.notification_channels
class TestTeamsAdaptiveCard:
    """Teams dispatcher emits Adaptive Card v1.5 payload."""

    @pytest.mark.asyncio
    async def test_teams_happy_path_returns_true(self):
        """Valid Teams webhook URL -> True on 200."""
        config = {"webhook_url": "https://contoso.webhook.office.com/webhookb2/XXX/YYY"}
        with aioresponses() as mocked:
            mocked.post(config["webhook_url"], status=200)
            result = await NotificationService.send_teams(
                config, "Network Alert", "Switch unreachable", severity="high"
            )
        assert result is True

    @pytest.mark.asyncio
    async def test_teams_payload_is_adaptive_card(self) -> None:
        """Outgoing payload wraps an AdaptiveCard content block."""
        config = {"webhook_url": "https://contoso.webhook.office.com/webhookb2/XXX/YYY"}
        captured: dict = {}

        async def fake_post(url, payload, extra_headers=None):
            captured.update(payload)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_teams(
                config,
                "High Alert",
                "Packet loss detected",
                context={"switch": "core-sw-1", "loss": "15%"},
                severity="high",
            )

        assert captured["type"] == "message"
        attachments = captured["attachments"]
        assert len(attachments) == 1
        content = attachments[0]["content"]
        assert content["type"] == "AdaptiveCard"
        assert content["version"] == "1.5"
        body = content["body"]
        types = [b["type"] for b in body]
        assert "TextBlock" in types
        assert "FactSet" in types

    @pytest.mark.asyncio
    async def test_teams_critical_severity_colour_is_attention(self) -> None:
        """critical severity -> TextBlock color=Attention."""
        config = {"webhook_url": "https://contoso.webhook.office.com/webhookb2/XXX/YYY"}
        captured: dict = {}

        async def fake_post(url, payload, extra_headers=None):
            captured.update(payload)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_teams(
                config, "Critical", "System down", severity="critical"
            )

        title_block = captured["attachments"][0]["content"]["body"][0]
        assert title_block["color"] == "Attention"

    @pytest.mark.asyncio
    async def test_teams_failure_on_5xx(self):
        """HTTP 500 from Teams -> False."""
        config = {"webhook_url": "https://contoso.webhook.office.com/webhookb2/XXX/YYY"}
        with aioresponses() as mocked:
            mocked.post(config["webhook_url"], status=500)
            result = await NotificationService.send_teams(
                config, "Test", "Message", severity="info"
            )
        assert result is False


# ============================================================
# Discord (NEW)
# ============================================================


@pytest.mark.unit
@pytest.mark.notification_channels
class TestDiscordDispatcher:
    """Discord dispatcher emits rich embeds with colour mapping."""

    @pytest.mark.asyncio
    async def test_discord_happy_path_returns_true(self):
        """Valid Discord webhook URL -> True on 200."""
        config = {"webhook_url": "https://discord.com/api/webhooks/123456789/TOKEN"}
        with aioresponses() as mocked:
            mocked.post(config["webhook_url"], status=200)
            result = await NotificationService.send_discord(
                config, "Network Alert", "Port went down", severity="high"
            )
        assert result is True

    @pytest.mark.asyncio
    async def test_discord_embed_colour_red_for_critical(self) -> None:
        """critical severity -> embed.color == 0xFF0000."""
        config = {"webhook_url": "https://discord.com/api/webhooks/123456789/TOKEN"}
        captured: dict = {}

        async def fake_post(url, payload, extra_headers=None):
            captured.update(payload)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_discord(
                config, "Critical Alert", "CPU 100%", severity="critical"
            )

        embed = captured["embeds"][0]
        assert embed["color"] == 0xFF0000  # red

    @pytest.mark.asyncio
    async def test_discord_embed_colour_green_for_info(self) -> None:
        """info severity -> embed.color == 0x00AA00 (green)."""
        config = {"webhook_url": "https://discord.com/api/webhooks/123456789/TOKEN"}
        captured: dict = {}

        async def fake_post(url, payload, extra_headers=None):
            captured.update(payload)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_discord(
                config, "Info", "System OK", severity="info"
            )

        embed = captured["embeds"][0]
        assert embed["color"] == 0x00AA00

    @pytest.mark.asyncio
    async def test_discord_embed_has_title_description_footer(self) -> None:
        """Embed contains title, description, and NETMapper footer."""
        config = {"webhook_url": "https://discord.com/api/webhooks/123456789/TOKEN"}
        captured: dict = {}

        async def fake_post(url, payload, extra_headers=None):
            captured.update(payload)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_discord(
                config, "My Title", "My Description", severity="medium"
            )

        embed = captured["embeds"][0]
        assert embed["title"] == "My Title"
        assert embed["description"] == "My Description"
        assert embed["footer"]["text"] == "NETMapper"

    @pytest.mark.asyncio
    async def test_discord_context_becomes_embed_fields(self) -> None:
        """Context dict is mapped to embed.fields (max 4)."""
        config = {"webhook_url": "https://discord.com/api/webhooks/123456789/TOKEN"}
        captured: dict = {}

        async def fake_post(url, payload, extra_headers=None):
            captured.update(payload)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_discord(
                config,
                "Alert",
                "Body",
                context={"rule": "offline", "target": "sw-1", "vlan": "10"},
                severity="low",
            )

        embed = captured["embeds"][0]
        assert "fields" in embed
        assert len(embed["fields"]) == 3
        names = {f["name"] for f in embed["fields"]}
        assert "rule" in names
        assert "target" in names

    @pytest.mark.asyncio
    async def test_discord_failure_on_4xx(self):
        """HTTP 401 from Discord -> False."""
        config = {"webhook_url": "https://discord.com/api/webhooks/123456789/TOKEN"}
        with aioresponses() as mocked:
            mocked.post(config["webhook_url"], status=401)
            result = await NotificationService.send_discord(
                config, "Test", "Message", severity="info"
            )
        assert result is False


# ============================================================
# Mattermost (NEW)
# ============================================================


@pytest.mark.unit
@pytest.mark.notification_channels
class TestMattermostDispatcher:
    """Mattermost dispatcher: Slack-compatible payload shape."""

    @pytest.mark.asyncio
    async def test_mattermost_happy_path_returns_true(self):
        """Valid Mattermost webhook URL -> True on 200."""
        config = {"webhook_url": "https://mattermost.example.com/hooks/TOKENXYZ"}
        with aioresponses() as mocked:
            mocked.post(config["webhook_url"], status=200)
            result = await NotificationService.send_mattermost(
                config, "Test Alert", "Something happened", severity="medium"
            )
        assert result is True

    @pytest.mark.asyncio
    async def test_mattermost_payload_contains_text_key(self) -> None:
        """Payload has a 'text' key containing subject and message."""
        config = {"webhook_url": "https://mattermost.example.com/hooks/TOKENXYZ"}
        captured: dict = {}

        async def fake_post(url, payload, extra_headers=None):
            captured.update(payload)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_mattermost(
                config, "My Subject", "My Message", severity="info"
            )

        assert "text" in captured
        assert "My Subject" in captured["text"]
        assert "My Message" in captured["text"]

    @pytest.mark.asyncio
    async def test_mattermost_failure_on_network_error(self):
        """Network error -> False."""
        config = {"webhook_url": "https://mattermost.example.com/hooks/TOKENXYZ"}
        with aioresponses() as mocked:
            mocked.post(
                config["webhook_url"],
                exception=Exception("connection refused"),
            )
            result = await NotificationService.send_mattermost(
                config, "Test", "Message", severity="info"
            )
        assert result is False


# ============================================================
# PagerDuty (NEW)
# ============================================================


@pytest.mark.unit
@pytest.mark.notification_channels
class TestPagerDutyDispatcher:
    """PagerDuty Events API v2 dispatcher."""

    PD_URL = "https://events.pagerduty.com/v2/enqueue"

    @pytest.mark.asyncio
    async def test_pagerduty_happy_path_returns_true(self):
        """Valid routing_key -> True on 202 (PD returns 202 on enqueue)."""
        config = {"routing_key": "a" * 32}
        with aioresponses() as mocked:
            mocked.post(self.PD_URL, status=202)
            result = await NotificationService.send_pagerduty(
                config, "Test Alert", "Disk usage high", severity="high"
            )
        assert result is True

    @pytest.mark.asyncio
    async def test_pagerduty_severity_critical_maps_to_critical(self) -> None:
        """NETMapper 'critical' -> PD payload severity='critical'."""
        config = {"routing_key": "b" * 32}
        captured: dict = {}

        async def fake_post(url, payload, extra_headers=None):
            captured.update(payload)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_pagerduty(
                config, "Alert", "Body", severity="critical"
            )

        assert captured["payload"]["severity"] == "critical"

    @pytest.mark.asyncio
    async def test_pagerduty_severity_info_maps_to_info(self) -> None:
        """NETMapper 'info' -> PD payload severity='info'."""
        config = {"routing_key": "c" * 32}
        captured: dict = {}

        async def fake_post(url, payload, extra_headers=None):
            captured.update(payload)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_pagerduty(
                config, "Alert", "Body", severity="info"
            )

        assert captured["payload"]["severity"] == "info"

    @pytest.mark.asyncio
    async def test_pagerduty_severity_high_maps_to_error(self) -> None:
        """NETMapper 'high' -> PD payload severity='error'."""
        config = {"routing_key": "d" * 32}
        captured: dict = {}

        async def fake_post(url, payload, extra_headers=None):
            captured.update(payload)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_pagerduty(
                config, "Alert", "Body", severity="high"
            )

        assert captured["payload"]["severity"] == "error"

    @pytest.mark.asyncio
    async def test_pagerduty_dedup_key_includes_rule_and_target(self) -> None:
        """dedup_key is '<rule_id>:<target_id>' for auto-dedup."""
        config = {"routing_key": "e" * 32}
        captured: dict = {}

        async def fake_post(url, payload, extra_headers=None):
            captured.update(payload)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_pagerduty(
                config,
                "Alert",
                "Body",
                severity="medium",
                rule_id=42,
                target_id=7,
            )

        assert captured["dedup_key"] == "42:7"

    @pytest.mark.asyncio
    async def test_pagerduty_posts_to_correct_url(self) -> None:
        """Request is POSTed to https://events.pagerduty.com/v2/enqueue."""
        config = {"routing_key": "f" * 32}
        seen_urls: list = []

        async def fake_post(url, payload, extra_headers=None):
            seen_urls.append(url)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_pagerduty(
                config, "Alert", "Body", severity="info"
            )

        assert len(seen_urls) == 1
        assert seen_urls[0] == self.PD_URL

    @pytest.mark.asyncio
    async def test_pagerduty_failure_on_4xx(self):
        """HTTP 400 (bad routing key) -> False."""
        config = {"routing_key": "g" * 32}
        with aioresponses() as mocked:
            mocked.post(self.PD_URL, status=400)
            result = await NotificationService.send_pagerduty(
                config, "Test", "Message", severity="info"
            )
        assert result is False


# ============================================================
# OpsGenie (NEW)
# ============================================================


@pytest.mark.unit
@pytest.mark.notification_channels
class TestOpsGenieDispatcher:
    """OpsGenie Alert API v2 dispatcher."""

    OG_URL = "https://api.opsgenie.com/v2/alerts"
    OG_EU_URL = "https://api.eu.opsgenie.com/v2/alerts"

    @pytest.mark.asyncio
    async def test_opsgenie_happy_path_returns_true(self):
        """Valid api_key -> True on 202."""
        config = {"api_key": "MY_API_KEY_12345", "eu": False}
        with aioresponses() as mocked:
            mocked.post(self.OG_URL, status=202)
            result = await NotificationService.send_opsgenie(
                config, "Test Alert", "CPU spiking", severity="high"
            )
        assert result is True

    @pytest.mark.asyncio
    async def test_opsgenie_critical_maps_to_p1(self) -> None:
        """NETMapper 'critical' -> OpsGenie priority='P1'."""
        config = {"api_key": "KEY_CRIT", "eu": False}
        captured: dict = {}

        async def fake_post(url, payload, extra_headers=None):
            captured.update(payload)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_opsgenie(
                config, "Alert", "Body", severity="critical"
            )

        assert captured["priority"] == "P1"

    @pytest.mark.asyncio
    async def test_opsgenie_info_maps_to_p5(self) -> None:
        """NETMapper 'info' -> OpsGenie priority='P5'."""
        config = {"api_key": "KEY_INFO", "eu": False}
        captured: dict = {}

        async def fake_post(url, payload, extra_headers=None):
            captured.update(payload)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_opsgenie(
                config, "Alert", "Body", severity="info"
            )

        assert captured["priority"] == "P5"

    @pytest.mark.asyncio
    async def test_opsgenie_eu_routes_to_eu_endpoint(self) -> None:
        """eu=True routes request to api.eu.opsgenie.com."""
        config = {"api_key": "EU_KEY", "eu": True}
        seen_urls: list = []

        async def fake_post(url, payload, extra_headers=None):
            seen_urls.append(url)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_opsgenie(
                config, "Alert", "Body", severity="info"
            )

        assert len(seen_urls) == 1
        assert "eu.opsgenie.com" in seen_urls[0]

    @pytest.mark.asyncio
    async def test_opsgenie_non_eu_routes_to_global_endpoint(self) -> None:
        """eu=False (default) routes to api.opsgenie.com."""
        config = {"api_key": "GLOBAL_KEY"}  # eu not set -> defaults to False
        seen_urls: list = []

        async def fake_post(url, payload, extra_headers=None):
            seen_urls.append(url)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_opsgenie(
                config, "Alert", "Body", severity="medium"
            )

        assert "api.opsgenie.com" in seen_urls[0]
        assert "eu.opsgenie.com" not in seen_urls[0]

    @pytest.mark.asyncio
    async def test_opsgenie_authorization_header_set(self) -> None:
        """GenieKey auth header is set on the outgoing request."""
        config = {"api_key": "GENIE_SECRET", "eu": False}
        captured_headers: dict = {}

        async def fake_post(url, payload, extra_headers=None):
            if extra_headers:
                captured_headers.update(extra_headers)
            return True

        with patch.object(NotificationService, "_post_json", side_effect=fake_post):
            await NotificationService.send_opsgenie(
                config, "Alert", "Body", severity="info"
            )

        assert "Authorization" in captured_headers
        assert captured_headers["Authorization"] == "GenieKey GENIE_SECRET"

    @pytest.mark.asyncio
    async def test_opsgenie_failure_on_4xx(self):
        """HTTP 401 (bad API key) -> False."""
        config = {"api_key": "BAD_KEY", "eu": False}
        with aioresponses() as mocked:
            mocked.post(self.OG_URL, status=401)
            result = await NotificationService.send_opsgenie(
                config, "Test", "Message", severity="info"
            )
        assert result is False


# ============================================================
# Config validation (via _validate_channel_config in main.py)
# ============================================================


@pytest.mark.integration
@pytest.mark.notification_channels
class TestChannelConfigValidation:
    """Per-kind config validation is enforced on POST and PUT /notification-channels."""

    # -------- helpers --------

    def _admin_create(
        self, client, auth_headers, kind: str, config: dict, name: str | None = None
    ):
        payload = {
            "name": name or f"Test {kind}",
            "type": kind,
            "config": config,
            "is_active": True,
        }
        return client.post("/notification-channels", json=payload, headers=auth_headers)

    # -------- slack --------

    def test_slack_valid_webhook_url_accepted(self, client, auth_headers):
        """Valid Slack webhook URL passes validation (HTTP 200)."""
        resp = self._admin_create(
            client,
            auth_headers,
            "slack",
            {"webhook_url": "https://hooks.slack.com/services/T00/B00/XXXXXXXX"},
        )
        assert resp.status_code == 200, resp.text

    def test_slack_invalid_url_rejected_422(self, client, auth_headers):
        """Non-Slack webhook URL raises 422."""
        resp = self._admin_create(
            client,
            auth_headers,
            "slack",
            {"webhook_url": "https://example.com/not-slack"},
        )
        assert resp.status_code == 422
        assert "hooks.slack.com" in resp.json()["detail"]

    # -------- discord --------

    def test_discord_valid_webhook_url_accepted(self, client, auth_headers):
        """Valid Discord webhook URL passes validation."""
        resp = self._admin_create(
            client,
            auth_headers,
            "discord",
            {"webhook_url": "https://discord.com/api/webhooks/123/TOKEN"},
        )
        assert resp.status_code == 200, resp.text

    def test_discord_invalid_url_rejected_422(self, client, auth_headers):
        """Non-Discord URL raises 422."""
        resp = self._admin_create(
            client,
            auth_headers,
            "discord",
            {"webhook_url": "https://example.com/not-discord"},
        )
        assert resp.status_code == 422
        assert "discord.com" in resp.json()["detail"]

    # -------- mattermost --------

    def test_mattermost_https_url_accepted(self, client, auth_headers):
        """Any HTTPS URL is accepted for mattermost."""
        resp = self._admin_create(
            client,
            auth_headers,
            "mattermost",
            {"webhook_url": "https://mattermost.mycompany.com/hooks/TOKEN"},
        )
        assert resp.status_code == 200, resp.text

    def test_mattermost_missing_webhook_url_rejected_422(self, client, auth_headers):
        """Missing webhook_url raises 422."""
        resp = self._admin_create(
            client,
            auth_headers,
            "mattermost",
            {},
        )
        assert resp.status_code == 422

    # -------- pagerduty --------

    def test_pagerduty_valid_routing_key_accepted(self, client, auth_headers):
        """32-char routing_key passes validation."""
        resp = self._admin_create(
            client,
            auth_headers,
            "pagerduty",
            {"routing_key": "z" * 32},
        )
        assert resp.status_code == 200, resp.text

    def test_pagerduty_short_routing_key_rejected_422(self, client, auth_headers):
        """routing_key shorter than 32 chars raises 422."""
        resp = self._admin_create(
            client,
            auth_headers,
            "pagerduty",
            {"routing_key": "tooshort"},
        )
        assert resp.status_code == 422
        assert "32" in resp.json()["detail"]

    def test_pagerduty_missing_routing_key_rejected_422(self, client, auth_headers):
        """Missing routing_key raises 422."""
        resp = self._admin_create(
            client,
            auth_headers,
            "pagerduty",
            {},
        )
        assert resp.status_code == 422

    # -------- opsgenie --------

    def test_opsgenie_valid_api_key_accepted(self, client, auth_headers):
        """Non-empty api_key passes validation."""
        resp = self._admin_create(
            client,
            auth_headers,
            "opsgenie",
            {"api_key": "MY_REAL_API_KEY", "eu": False},
        )
        assert resp.status_code == 200, resp.text

    def test_opsgenie_empty_api_key_rejected_422(self, client, auth_headers):
        """Empty string api_key raises 422."""
        resp = self._admin_create(
            client,
            auth_headers,
            "opsgenie",
            {"api_key": ""},
        )
        assert resp.status_code == 422
        assert "api_key" in resp.json()["detail"]

    def test_unknown_kind_rejected_422(self, client, auth_headers):
        """Completely unknown kind raises 422."""
        resp = self._admin_create(
            client,
            auth_headers,
            "carrier_pigeon",
            {},
        )
        assert resp.status_code == 422

    # -------- test endpoint picks up new kinds --------

    def test_test_endpoint_accepts_discord_channel(self, client, auth_headers, test_db):
        """POST /notification-channels/{id}/test works for discord kind."""
        from netmapper.database import NotificationChannel

        ch = NotificationChannel(
            name="Discord Test",
            type="discord",
            is_active=True,
            config={"webhook_url": "https://discord.com/api/webhooks/999/TOKEN"},
        )
        test_db.add(ch)
        test_db.commit()
        test_db.refresh(ch)

        with patch(
            "netmapper.notifications.NotificationService.send_notification",
            new=AsyncMock(return_value=True),
        ):
            resp = client.post(
                f"/notification-channels/{ch.id}/test",
                headers=auth_headers,
            )
        assert resp.status_code == 200
        data = resp.json()
        assert data["delivered"] is True
        assert data["channel_type"] == "discord"

    def test_test_endpoint_accepts_pagerduty_channel(
        self, client, auth_headers, test_db
    ):
        """POST /notification-channels/{id}/test works for pagerduty kind."""
        from netmapper.database import NotificationChannel

        ch = NotificationChannel(
            name="PagerDuty Test",
            type="pagerduty",
            is_active=True,
            config={"routing_key": "h" * 32},
        )
        test_db.add(ch)
        test_db.commit()
        test_db.refresh(ch)

        with patch(
            "netmapper.notifications.NotificationService.send_notification",
            new=AsyncMock(return_value=True),
        ):
            resp = client.post(
                f"/notification-channels/{ch.id}/test",
                headers=auth_headers,
            )
        assert resp.status_code == 200
        assert resp.json()["delivered"] is True

    def test_test_endpoint_accepts_opsgenie_channel(
        self, client, auth_headers, test_db
    ):
        """POST /notification-channels/{id}/test works for opsgenie kind."""
        from netmapper.database import NotificationChannel

        ch = NotificationChannel(
            name="OpsGenie Test",
            type="opsgenie",
            is_active=True,
            config={"api_key": "SOME_KEY", "eu": False},
        )
        test_db.add(ch)
        test_db.commit()
        test_db.refresh(ch)

        with patch(
            "netmapper.notifications.NotificationService.send_notification",
            new=AsyncMock(return_value=True),
        ):
            resp = client.post(
                f"/notification-channels/{ch.id}/test",
                headers=auth_headers,
            )
        assert resp.status_code == 200
        assert resp.json()["delivered"] is True

    def test_test_endpoint_accepts_mattermost_channel(
        self, client, auth_headers, test_db
    ):
        """POST /notification-channels/{id}/test works for mattermost kind."""
        from netmapper.database import NotificationChannel

        ch = NotificationChannel(
            name="Mattermost Test",
            type="mattermost",
            is_active=True,
            config={"webhook_url": "https://mm.example.com/hooks/TOKEN"},
        )
        test_db.add(ch)
        test_db.commit()
        test_db.refresh(ch)

        with patch(
            "netmapper.notifications.NotificationService.send_notification",
            new=AsyncMock(return_value=True),
        ):
            resp = client.post(
                f"/notification-channels/{ch.id}/test",
                headers=auth_headers,
            )
        assert resp.status_code == 200
        assert resp.json()["delivered"] is True


# ============================================================
# send_notification dispatch table covers all new kinds
# ============================================================


@pytest.mark.unit
@pytest.mark.notification_channels
class TestSendNotificationNewKinds:
    """send_notification dispatches to each new kind's handler."""

    @pytest.mark.asyncio
    async def test_dispatch_discord(self):
        with patch.object(
            NotificationService, "send_discord", new=AsyncMock(return_value=True)
        ):
            result = await NotificationService.send_notification(
                "discord",
                {"webhook_url": "https://discord.com/api/webhooks/1/T"},
                "S",
                "M",
                severity="info",
            )
        assert result is True

    @pytest.mark.asyncio
    async def test_dispatch_mattermost(self):
        with patch.object(
            NotificationService, "send_mattermost", new=AsyncMock(return_value=True)
        ):
            result = await NotificationService.send_notification(
                "mattermost",
                {"webhook_url": "https://mm.example.com/hooks/T"},
                "S",
                "M",
                severity="info",
            )
        assert result is True

    @pytest.mark.asyncio
    async def test_dispatch_pagerduty(self):
        with patch.object(
            NotificationService, "send_pagerduty", new=AsyncMock(return_value=True)
        ):
            result = await NotificationService.send_notification(
                "pagerduty",
                {"routing_key": "k" * 32},
                "S",
                "M",
                severity="critical",
            )
        assert result is True

    @pytest.mark.asyncio
    async def test_dispatch_opsgenie(self):
        with patch.object(
            NotificationService, "send_opsgenie", new=AsyncMock(return_value=True)
        ):
            result = await NotificationService.send_notification(
                "opsgenie",
                {"api_key": "KEY", "eu": False},
                "S",
                "M",
                severity="high",
            )
        assert result is True
