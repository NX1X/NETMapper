"""
Unit tests for Alert Database Models

Tests NotificationChannel, AlertRule, and Alert models
"""

import pytest
from datetime import datetime, timezone
from netmapper.database import Alert, AlertRule, NotificationChannel


@pytest.mark.unit
@pytest.mark.alerting
class TestNotificationChannelModel:
    """Test NotificationChannel database model"""

    def test_create_email_channel(self, test_db):
        """Test creating an email notification channel"""
        channel = NotificationChannel(
            name="Email Admin",
            type="email",
            is_active=True,
            config={
                "to": "admin@example.com",
                "from": "netmapper@example.com",
                "smtp_host": "smtp.example.com",
                "smtp_port": 587,
            },
        )
        test_db.add(channel)
        test_db.commit()
        test_db.refresh(channel)

        assert channel.id is not None
        assert channel.name == "Email Admin"
        assert channel.type == "email"
        assert channel.is_active is True

    def test_create_webhook_channel(self, test_db):
        """Test creating a webhook notification channel"""
        channel = NotificationChannel(
            name="Webhook Alerts",
            type="webhook",
            is_active=True,
            config={
                "url": "https://example.com/webhook",
                "method": "POST",
                "headers": {"Authorization": "Bearer token"},
            },
        )
        test_db.add(channel)
        test_db.commit()
        test_db.refresh(channel)

        assert channel.type == "webhook"
        assert channel.config["url"] == "https://example.com/webhook"

    def test_create_slack_channel(self, test_db):
        """Test creating a Slack notification channel"""
        channel = NotificationChannel(
            name="Slack Alerts",
            type="slack",
            is_active=True,
            config={"webhook_url": "https://hooks.slack.com/services/T00/B00/XXX"},
        )
        test_db.add(channel)
        test_db.commit()
        test_db.refresh(channel)

        assert channel.type == "slack"
        assert "webhook_url" in channel.config

    def test_create_teams_channel(self, test_db):
        """Test creating a Teams notification channel"""
        channel = NotificationChannel(
            name="Teams Alerts",
            type="teams",
            is_active=True,
            config={"webhook_url": "https://outlook.office.com/webhook/..."},
        )
        test_db.add(channel)
        test_db.commit()
        test_db.refresh(channel)

        assert channel.type == "teams"

    def test_channel_timestamps(self, test_db):
        """Test notification channel has timestamps"""
        channel = NotificationChannel(
            name="Test Channel",
            type="email",
            config={"to": "test@example.com"},
        )
        test_db.add(channel)
        test_db.commit()
        test_db.refresh(channel)

        assert isinstance(channel.created_at, datetime)
        assert isinstance(channel.updated_at, datetime)

    def test_deactivate_channel(self, test_db, sample_notification_channel):
        """Test deactivating a notification channel"""
        sample_notification_channel.is_active = False
        test_db.commit()
        test_db.refresh(sample_notification_channel)

        assert sample_notification_channel.is_active is False

    def test_query_active_channels(self, test_db):
        """Test querying only active notification channels"""
        active = NotificationChannel(
            name="Active",
            type="email",
            is_active=True,
            config={"to": "active@example.com"},
        )
        inactive = NotificationChannel(
            name="Inactive",
            type="email",
            is_active=False,
            config={"to": "inactive@example.com"},
        )
        test_db.add_all([active, inactive])
        test_db.commit()

        active_channels = (
            test_db.query(NotificationChannel)
            .filter(NotificationChannel.is_active)
            .all()
        )
        assert len(active_channels) == 1
        assert active_channels[0].name == "Active"

    def test_query_channels_by_type(self, test_db):
        """Test querying channels by type"""
        email = NotificationChannel(
            name="Email", type="email", config={"to": "email@example.com"}
        )
        webhook = NotificationChannel(
            name="Webhook", type="webhook", config={"url": "https://example.com"}
        )
        test_db.add_all([email, webhook])
        test_db.commit()

        email_channels = (
            test_db.query(NotificationChannel)
            .filter(NotificationChannel.type == "email")
            .all()
        )
        assert len(email_channels) == 1
        assert email_channels[0].name == "Email"


@pytest.mark.unit
@pytest.mark.alerting
class TestAlertRuleModel:
    """Test AlertRule database model"""

    def test_create_alert_rule(self, test_db, sample_notification_channel):
        """Test creating an alert rule"""
        rule = AlertRule(
            name="New Device Alert",
            description="Alert when new device detected",
            alert_type="new_device",
            severity="info",
            is_active=True,
            notification_channel_ids=[sample_notification_channel.id],
        )
        test_db.add(rule)
        test_db.commit()
        test_db.refresh(rule)

        assert rule.id is not None
        assert rule.name == "New Device Alert"
        assert rule.alert_type == "new_device"
        assert rule.severity == "info"
        assert rule.is_active is True

    def test_alert_rule_multiple_channels(self, test_db):
        """Test alert rule with multiple notification channels"""
        channel1 = NotificationChannel(
            name="Email", type="email", config={"to": "test@example.com"}
        )
        channel2 = NotificationChannel(
            name="Slack",
            type="slack",
            config={"webhook_url": "https://hooks.slack.com/..."},
        )
        test_db.add_all([channel1, channel2])
        test_db.commit()

        rule = AlertRule(
            name="Multi-Channel Alert",
            alert_type="new_device",
            severity="warning",
            notification_channel_ids=[channel1.id, channel2.id],
        )
        test_db.add(rule)
        test_db.commit()
        test_db.refresh(rule)

        assert len(rule.notification_channel_ids) == 2
        assert channel1.id in rule.notification_channel_ids
        assert channel2.id in rule.notification_channel_ids

    def test_alert_rule_with_conditions(self, test_db, sample_notification_channel):
        """Test alert rule with conditions"""
        rule = AlertRule(
            name="Offline Alert",
            alert_type="device_offline",
            severity="critical",
            notification_channel_ids=[sample_notification_channel.id],
            conditions={"minutes_offline": 30},
        )
        test_db.add(rule)
        test_db.commit()
        test_db.refresh(rule)

        assert rule.conditions["minutes_offline"] == 30

    def test_alert_rule_timestamps(self, test_db, sample_notification_channel):
        """Test alert rule has timestamps"""
        rule = AlertRule(
            name="Test Rule",
            alert_type="new_device",
            severity="info",
            notification_channel_ids=[sample_notification_channel.id],
        )
        test_db.add(rule)
        test_db.commit()
        test_db.refresh(rule)

        assert isinstance(rule.created_at, datetime)
        assert isinstance(rule.updated_at, datetime)

    def test_deactivate_alert_rule(self, test_db, sample_alert_rule):
        """Test deactivating an alert rule"""
        sample_alert_rule.is_active = False
        test_db.commit()
        test_db.refresh(sample_alert_rule)

        assert sample_alert_rule.is_active is False

    def test_query_active_rules(self, test_db, sample_notification_channel):
        """Test querying only active alert rules"""
        active = AlertRule(
            name="Active",
            alert_type="new_device",
            severity="info",
            is_active=True,
            notification_channel_ids=[sample_notification_channel.id],
        )
        inactive = AlertRule(
            name="Inactive",
            alert_type="new_device",
            severity="info",
            is_active=False,
            notification_channel_ids=[sample_notification_channel.id],
        )
        test_db.add_all([active, inactive])
        test_db.commit()

        active_rules = test_db.query(AlertRule).filter(AlertRule.is_active).all()
        assert len(active_rules) == 1
        assert active_rules[0].name == "Active"

    def test_query_rules_by_type(self, test_db, sample_notification_channel):
        """Test querying rules by alert type"""
        new_device = AlertRule(
            name="New Device",
            alert_type="new_device",
            severity="info",
            notification_channel_ids=[sample_notification_channel.id],
        )
        offline = AlertRule(
            name="Offline",
            alert_type="device_offline",
            severity="warning",
            notification_channel_ids=[sample_notification_channel.id],
        )
        test_db.add_all([new_device, offline])
        test_db.commit()

        new_device_rules = (
            test_db.query(AlertRule).filter(AlertRule.alert_type == "new_device").all()
        )
        assert len(new_device_rules) == 1
        assert new_device_rules[0].name == "New Device"


@pytest.mark.unit
@pytest.mark.alerting
class TestAlertModel:
    """Test Alert database model"""

    def test_create_alert(self, test_db, sample_alert_rule):
        """Test creating an alert"""
        alert = Alert(
            alert_rule_id=sample_alert_rule.id,
            alert_type="new_device",
            severity="info",
            title="New Device Detected",
            message="A new device was found",
            is_acknowledged=False,
        )
        test_db.add(alert)
        test_db.commit()
        test_db.refresh(alert)

        assert alert.id is not None
        assert alert.title == "New Device Detected"
        assert alert.is_acknowledged is False

    def test_alert_with_context(self, test_db, sample_alert_rule):
        """Test alert with context data"""
        context = {
            "mac_address": "00:11:22:33:44:55",
            "ip_address": "192.168.1.100",
            "vendor": "HP",
        }
        alert = Alert(
            alert_rule_id=sample_alert_rule.id,
            alert_type="new_device",
            severity="info",
            title="New Device",
            message="Device detected",
            context=context,
        )
        test_db.add(alert)
        test_db.commit()
        test_db.refresh(alert)

        assert alert.context["mac_address"] == "00:11:22:33:44:55"
        assert alert.context["ip_address"] == "192.168.1.100"

    def test_alert_with_device_id(self, test_db, sample_alert_rule, sample_device):
        """Test alert linked to a device"""
        alert = Alert(
            alert_rule_id=sample_alert_rule.id,
            device_id=sample_device.id,
            alert_type="new_device",
            severity="info",
            title="New Device",
            message="Device detected",
        )
        test_db.add(alert)
        test_db.commit()
        test_db.refresh(alert)

        assert alert.device_id == sample_device.id

    def test_alert_timestamps(self, test_db, sample_alert_rule):
        """Test alert has timestamp"""
        alert = Alert(
            alert_rule_id=sample_alert_rule.id,
            alert_type="new_device",
            severity="info",
            title="Test",
            message="Test",
        )
        test_db.add(alert)
        test_db.commit()
        test_db.refresh(alert)

        assert isinstance(alert.created_at, datetime)

    def test_acknowledge_alert(self, test_db, sample_alert):
        """Test acknowledging an alert"""
        sample_alert.is_acknowledged = True
        sample_alert.acknowledged_at = datetime.now(timezone.utc)
        sample_alert.acknowledged_by = "admin"
        test_db.commit()
        test_db.refresh(sample_alert)

        assert sample_alert.is_acknowledged is True
        assert sample_alert.acknowledged_at is not None
        assert sample_alert.acknowledged_by == "admin"

    def test_query_unacknowledged_alerts(self, test_db, sample_alert_rule):
        """Test querying unacknowledged alerts"""
        unacked = Alert(
            alert_rule_id=sample_alert_rule.id,
            alert_type="new_device",
            severity="info",
            title="Unacked",
            message="Test",
            is_acknowledged=False,
        )
        acked = Alert(
            alert_rule_id=sample_alert_rule.id,
            alert_type="new_device",
            severity="info",
            title="Acked",
            message="Test",
            is_acknowledged=True,
            acknowledged_at=datetime.now(timezone.utc),
        )
        test_db.add_all([unacked, acked])
        test_db.commit()

        unacked_alerts = (
            test_db.query(Alert).filter(Alert.is_acknowledged.is_(False)).all()
        )
        assert len(unacked_alerts) == 1
        assert unacked_alerts[0].title == "Unacked"

    def test_query_alerts_by_severity(self, test_db, sample_alert_rule):
        """Test querying alerts by severity"""
        info = Alert(
            alert_rule_id=sample_alert_rule.id,
            alert_type="new_device",
            severity="info",
            title="Info",
            message="Test",
        )
        critical = Alert(
            alert_rule_id=sample_alert_rule.id,
            alert_type="device_offline",
            severity="critical",
            title="Critical",
            message="Test",
        )
        test_db.add_all([info, critical])
        test_db.commit()

        critical_alerts = (
            test_db.query(Alert).filter(Alert.severity == "critical").all()
        )
        assert len(critical_alerts) == 1
        assert critical_alerts[0].title == "Critical"

    def test_query_alerts_by_type(self, test_db, sample_alert_rule):
        """Test querying alerts by type"""
        new_device = Alert(
            alert_rule_id=sample_alert_rule.id,
            alert_type="new_device",
            severity="info",
            title="New Device",
            message="Test",
        )
        offline = Alert(
            alert_rule_id=sample_alert_rule.id,
            alert_type="device_offline",
            severity="warning",
            title="Offline",
            message="Test",
        )
        test_db.add_all([new_device, offline])
        test_db.commit()

        new_device_alerts = (
            test_db.query(Alert).filter(Alert.alert_type == "new_device").all()
        )
        assert len(new_device_alerts) == 1

    def test_alert_ordering(self, test_db, sample_alert_rule):
        """Test alerts are ordered by creation time"""
        import time

        alert1 = Alert(
            alert_rule_id=sample_alert_rule.id,
            alert_type="new_device",
            severity="info",
            title="First",
            message="Test",
        )
        test_db.add(alert1)
        test_db.commit()

        time.sleep(0.1)

        alert2 = Alert(
            alert_rule_id=sample_alert_rule.id,
            alert_type="new_device",
            severity="info",
            title="Second",
            message="Test",
        )
        test_db.add(alert2)
        test_db.commit()

        alerts = test_db.query(Alert).order_by(Alert.created_at.desc()).all()
        assert alerts[0].title == "Second"
