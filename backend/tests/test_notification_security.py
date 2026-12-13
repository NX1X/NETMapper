"""Notification channels: outbound policy, secret handling and the test route.

Covers:
- _post_json: pinned connector, 10 s timeout, no redirects, safe log lines.
- Blocked URLs are not contacted.
- AlertDelivery.error_message is redacted.
- _validate_channel_config checks every URL field, and SMTP host and port.
- GET responses mask secrets for viewers; a masked value on edit keeps the
  stored value; PATCH works as an alias of PUT.
- POST /notification-channels/{id}/test needs notifications:manage, sends a
  fixed message and is rate limited.
"""

from __future__ import annotations

import asyncio
import logging
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from netmapper import notifications
from netmapper.notifications import NotificationService
from netmapper.redaction import REDACTED

SLACK_URL = "https://hooks.slack.com/services/T0001/B0001/SLACKSECRETVALUE"


class _FakeResp:
    def __init__(self, status):
        self.status = status

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False


class _FakeSession:
    last: dict = {}

    def __init__(self, *args, **kwargs):
        _FakeSession.last = {"init": kwargs}

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    def post(self, url, **kwargs):
        _FakeSession.last["post"] = (url, kwargs)
        if isinstance(_FakeSession.behaviour, Exception):
            raise _FakeSession.behaviour
        return _FakeResp(_FakeSession.behaviour)

    behaviour: object = 200


def _pin_ok():
    return patch(
        "netmapper.notifications._outbound.pinned_aiohttp_connector",
        new=AsyncMock(return_value=MagicMock()),
    )


@pytest.mark.unit
class TestPostJson:
    def test_timeout_and_no_redirects(self):
        _FakeSession.behaviour = 200
        with _pin_ok(), patch("aiohttp.ClientSession", _FakeSession):
            ok = asyncio.run(NotificationService._post_json(SLACK_URL, {"a": 1}))
        assert ok is True
        init = _FakeSession.last["init"]
        assert init["timeout"].total == notifications.HTTP_TIMEOUT_SECONDS == 10
        assert init["connector"] is not None
        _, kwargs = _FakeSession.last["post"]
        assert kwargs["allow_redirects"] is False

    def test_failure_log_has_host_and_type_only(self, caplog):
        _FakeSession.behaviour = RuntimeError(f"boom {SLACK_URL}")
        url = "https://api.telegram.org/bot123456:AAHsecretTOKEN/sendMessage"
        with caplog.at_level(logging.DEBUG, logger="netmapper.notifications"):
            with _pin_ok(), patch("aiohttp.ClientSession", _FakeSession):
                ok = asyncio.run(NotificationService._post_json(url, {}))
        assert ok is False
        text = caplog.text
        assert "AAHsecretTOKEN" not in text
        assert "SLACKSECRETVALUE" not in text
        assert "https://api.telegram.org" in text
        assert "RuntimeError" in text

    def test_non_2xx_logged_without_path(self, caplog):
        _FakeSession.behaviour = 500
        with caplog.at_level(logging.DEBUG, logger="netmapper.notifications"):
            with _pin_ok(), patch("aiohttp.ClientSession", _FakeSession):
                ok = asyncio.run(NotificationService._post_json(SLACK_URL, {}))
        assert ok is False
        assert "SLACKSECRETVALUE" not in caplog.text
        assert "HTTP 500" in caplog.text

    @pytest.mark.parametrize(
        "url",
        [
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8000/admin",
            "https://db:5432/",
            "ftp://example.com/x",
        ],
    )
    def test_blocked_url_not_contacted(self, url):
        with patch("aiohttp.ClientSession") as session:
            ok = asyncio.run(NotificationService._post_json(url, {}))
        assert ok is False
        session.assert_not_called()

    def test_name_resolving_to_metadata_blocked(self):
        import socket

        async def fake_gai(host, port, type=0):  # noqa: A002
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))]

        async def run():
            loop = asyncio.get_running_loop()
            with patch.object(loop, "getaddrinfo", side_effect=fake_gai):
                with patch("aiohttp.ClientSession") as session:
                    ok = await NotificationService._post_json(
                        "https://evil.example/hook", {}
                    )
                    return ok, session

        ok, session = asyncio.run(run())
        assert ok is False
        session.assert_not_called()

    def test_smtp_target_checks(self):
        assert notifications.check_smtp_target("smtp.example.com", "587") == (
            "smtp.example.com",
            587,
        )
        assert notifications.check_smtp_target("localhost", 25)[0] == "localhost"
        for host, port in [
            ("169.254.169.254", 25),
            ("db", 25),
            ("smtp.example.com", 0),
            ("smtp.example.com", 70000),
            ("smtp.example.com", "x"),
            ("bad host", 25),
            ("", 25),
        ]:
            with pytest.raises(ValueError):
                notifications.check_smtp_target(host, port)


@pytest.mark.unit
class TestDeliveryErrorRedacted:
    def test_error_message_is_redacted(self):
        channel = MagicMock(id=7, type="slack", quiet_hours_start=None)
        channel.quiet_hours_end = None
        captured = {}

        def fake_write(db, **kwargs):
            captured.update(kwargs)

        with patch.object(
            NotificationService,
            "send_notification",
            new=AsyncMock(side_effect=RuntimeError(f"failed POST {SLACK_URL}")),
        ), patch("netmapper.notifications.write_delivery", side_effect=fake_write):
            ok = asyncio.run(
                NotificationService.dispatch_alert(
                    alert_id=1,
                    channel=channel,
                    config={"webhook_url": SLACK_URL},
                    subject="s",
                    message="m",
                )
            )
        assert ok is False
        assert captured["status"] == "failed"
        assert "SLACKSECRETVALUE" not in captured["error_message"]
        assert captured["error_message"].startswith("RuntimeError")


@pytest.mark.integration
class TestChannelApi:
    def _create(self, client, headers, type_, config, name="ch"):
        return client.post(
            "/notification-channels",
            json={"name": name, "type": type_, "config": config, "is_active": True},
            headers=headers,
        )

    @pytest.mark.parametrize(
        "type_, config",
        [
            ("webhook", {"url": "http://169.254.169.254/latest"}),
            ("webhook", {"url": "https://user:pw@example.com/x"}),
            ("webhook", {"url": "ftp://example.com/"}),
            ("webhook", {}),
            ("teams", {"webhook_url": "https://127.0.0.1/x"}),
            ("teams", {"webhook_url": "http://contoso.webhook.office.com/x"}),
            ("mattermost", {"webhook_url": "https://backend:8000/hooks/x"}),
            ("email", {"to": "a@b.c", "smtp_host": "169.254.169.254", "smtp_port": 25}),
            ("email", {"to": "a@b.c", "smtp_host": "smtp.example.com", "smtp_port": 0}),
            ("email", {"to": "a@b.c", "host": "db", "port": 25}),
            # No recipient: delivery would always fail.
            ("email", {"smtp_host": "smtp.example.com", "smtp_port": 587}),
            ("email", {"to": "", "smtp_host": "smtp.example.com", "smtp_port": 587}),
            ("email", {"to": " , ", "smtp_host": "smtp.example.com", "smtp_port": 587}),
            ("email", {"to": [], "smtp_host": "smtp.example.com", "smtp_port": 587}),
            ("email", {"to": 5, "smtp_host": "smtp.example.com", "smtp_port": 587}),
            ("email", {"to": "not-an-address", "smtp_host": "smtp.example.com"}),
            # Header injection through the recipient or the sender.
            ("email", {"to": "a@b.c\r\nBcc: x@y.z", "smtp_host": "smtp.example.com"}),
            (
                "email",
                {
                    "to": "a@b.c",
                    "smtp_host": "smtp.example.com",
                    "smtp_from": "a@b.c\nBcc: x@y.z",
                },
            ),
            ("telegram", {"bot_token": "nope", "chat_id": "1"}),
        ],
    )
    def test_invalid_configs_rejected(self, client, auth_headers, type_, config):
        resp = self._create(client, auth_headers, type_, config)
        assert resp.status_code == 422, resp.text

    @pytest.mark.parametrize(
        "config",
        [
            # Settings page and wizard shape (canonical keys).
            {
                "smtp_host": "smtp.example.com",
                "smtp_port": 587,
                "smtp_from": "a@b.c",
                "to": "ops@example.com, noc@example.com",
            },
            # Older first-run wizard shape, still accepted.
            {"host": "10.0.0.25", "port": 25, "from_address": "a@b.c", "to": "a@b.c"},
            # A list of recipients.
            {"smtp_host": "smtp.example.com", "to": ["a@b.c", "d@e.f"]},
        ],
    )
    def test_email_shapes_accepted(self, client, auth_headers, config):
        resp = self._create(client, auth_headers, "email", config)
        assert resp.status_code == 200, resp.text
        assert resp.json()["config"]["to"] == config["to"]

    def test_email_send_uses_recipients_and_old_wizard_keys(self):
        """An old wizard row (host/port/from_address) delivers to every recipient."""
        sent = {}

        class _FakeSMTP:
            def __init__(self, host, port, timeout):
                sent["target"] = (host, port)

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def starttls(self):
                pass

            def login(self, *a):
                pass

            def send_message(self, msg):
                sent["to"] = msg["To"]
                sent["from"] = msg["From"]

        config = {
            "host": "10.0.0.25",
            "port": 2525,
            "from_address": "nm@example.com",
            "to": "a@b.c; d@e.f",
        }
        with patch.object(notifications.smtplib, "SMTP", _FakeSMTP), patch.object(
            notifications._outbound, "resolve_and_check", return_value=None
        ):
            NotificationService._send_email_sync(config, "subj", "body")
        assert sent == {
            "target": ("10.0.0.25", 2525),
            "to": "a@b.c, d@e.f",
            "from": "nm@example.com",
        }

    def test_email_send_without_recipient_fails(self):
        result = asyncio.run(
            NotificationService.send_email(
                {"smtp_host": "smtp.example.com", "smtp_port": 587}, "s", "m"
            )
        )
        assert result is False

    def test_valid_webhook_lan_target_allowed(self, client, auth_headers):
        resp = self._create(
            client,
            auth_headers,
            "webhook",
            {"url": "http://10.0.0.5:8080/hook", "hmac_secret": "s3cret"},
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["config"] == {"url": REDACTED, "hmac_secret": REDACTED}

    def test_viewer_sees_masked_config(self, client, auth_headers, viewer_headers):
        self._create(
            client,
            auth_headers,
            "telegram",
            {"bot_token": "123456:" + "A" * 30, "chat_id": "42"},
        )
        self._create(
            client,
            auth_headers,
            "pagerduty",
            {"routing_key": "r" * 32},
            name="pd",
        )
        resp = client.get("/notification-channels", headers=viewer_headers)
        assert resp.status_code == 200
        body = resp.text
        assert "AAAAAAAAAA" not in body
        assert "r" * 32 not in body
        configs = {c["type"]: c["config"] for c in resp.json()}
        assert configs["telegram"] == {"bot_token": REDACTED, "chat_id": "42"}
        assert configs["pagerduty"] == {"routing_key": REDACTED}

    @pytest.mark.parametrize("method", ["put", "patch"])
    def test_masked_value_keeps_stored_secret(
        self, client, test_db, auth_headers, method
    ):
        from netmapper.database import NotificationChannel

        created = self._create(
            client, auth_headers, "slack", {"webhook_url": SLACK_URL}
        ).json()
        resp = getattr(client, method)(
            f"/notification-channels/{created['id']}",
            json={
                "name": "renamed",
                "type": "slack",
                "config": created["config"],
                "is_active": True,
            },
            headers=auth_headers,
        )
        assert resp.status_code == 200, resp.text
        test_db.expire_all()
        row = test_db.get(NotificationChannel, created["id"])
        assert row.name == "renamed"
        assert row.config["webhook_url"] == SLACK_URL

    def test_masked_value_on_create_is_missing(self, client, auth_headers):
        resp = self._create(client, auth_headers, "slack", {"webhook_url": REDACTED})
        assert resp.status_code == 422

    def test_audit_row_masks_url(self, client, test_db, auth_headers):
        from netmapper.database import AuditLog

        self._create(
            client, auth_headers, "webhook", {"url": "https://example.com/SECRETPATH"}
        )
        rows = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "notification_channel.create")
            .all()
        )
        assert rows
        assert "SECRETPATH" not in str(rows[-1].context)


@pytest.mark.integration
class TestTestEndpoint:
    def _channel(self, test_db):
        from netmapper.database import NotificationChannel

        ch = NotificationChannel(
            name="t", type="slack", is_active=True, config={"webhook_url": SLACK_URL}
        )
        test_db.add(ch)
        test_db.commit()
        test_db.refresh(ch)
        return ch

    def test_requires_notifications_manage(self, client, test_db, operator_headers):
        ch = self._channel(test_db)
        resp = client.post(
            f"/notification-channels/{ch.id}/test", headers=operator_headers
        )
        assert resp.status_code == 403

    def test_fixed_message(self, client, test_db, auth_headers):
        ch = self._channel(test_db)
        send = AsyncMock(return_value=True)
        with patch(
            "netmapper.notifications.NotificationService.send_notification", new=send
        ):
            resp = client.post(
                f"/notification-channels/{ch.id}/test",
                json={"subject": "PHISH", "message": "click http://evil"},
                headers=auth_headers,
            )
        assert resp.status_code == 200
        kwargs = send.await_args.kwargs
        assert kwargs["subject"] == "NETMapper test notification"
        assert "PHISH" not in kwargs["message"] and "evil" not in kwargs["message"]

    def test_rate_limited(self, client, test_db, auth_headers):
        ch = self._channel(test_db)
        codes = []
        with patch(
            "netmapper.notifications.NotificationService.send_notification",
            new=AsyncMock(return_value=True),
        ):
            for _ in range(12):
                codes.append(
                    client.post(
                        f"/notification-channels/{ch.id}/test", headers=auth_headers
                    ).status_code
                )
        assert codes[:10] == [200] * 10
        assert 429 in codes[10:]
