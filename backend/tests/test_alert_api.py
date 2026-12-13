"""
Integration tests for Alert API Endpoints

Tests notification channel, alert rule, and alert API endpoints
"""

import pytest


@pytest.mark.integration
@pytest.mark.alerting
class TestNotificationChannelEndpoints:
    """Test notification channel API endpoints"""

    def test_list_channels_empty(self, client, auth_headers):
        """Test listing channels when none exist (notifications:read required)"""
        response = client.get("/notification-channels", headers=auth_headers)
        assert response.status_code == 200
        assert response.json() == []

    def test_create_email_channel(self, client, auth_headers):
        """Test creating an email notification channel"""
        channel_data = {
            "name": "Email Admin",
            "type": "email",
            "is_active": True,
            "config": {
                "to": "admin@example.com",
                "from": "netmapper@example.com",
                "smtp_host": "smtp.example.com",
                "smtp_port": 587,
            },
        }

        response = client.post(
            "/notification-channels", json=channel_data, headers=auth_headers
        )

        assert response.status_code == 200
        data = response.json()
        assert data["name"] == "Email Admin"
        assert data["type"] == "email"
        assert data["is_active"] is True

    def test_create_webhook_channel(self, client, auth_headers):
        """Test creating a webhook notification channel"""
        channel_data = {
            "name": "Webhook Alerts",
            "type": "webhook",
            "is_active": True,
            "config": {
                "url": "https://example.com/webhook",
                "method": "POST",
            },
        }

        response = client.post(
            "/notification-channels", json=channel_data, headers=auth_headers
        )

        assert response.status_code == 200
        data = response.json()
        assert data["type"] == "webhook"

    def test_list_channels(self, client, sample_notification_channel, auth_headers):
        """Test listing notification channels (notifications:read required)"""
        response = client.get("/notification-channels", headers=auth_headers)

        assert response.status_code == 200
        data = response.json()
        assert len(data) >= 1
        assert data[0]["name"] == "Email Admin"

    def test_get_channel(self, client, sample_notification_channel, auth_headers):
        """Test getting a specific notification channel (notifications:read required)"""
        response = client.get(
            f"/notification-channels/{sample_notification_channel.id}",
            headers=auth_headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert data["id"] == sample_notification_channel.id
        assert data["name"] == "Email Admin"

    def test_get_nonexistent_channel(self, client, auth_headers):
        """Test getting non-existent notification channel (notifications:read required)"""
        response = client.get("/notification-channels/9999", headers=auth_headers)
        assert response.status_code == 404

    def test_update_channel(self, client, sample_notification_channel, auth_headers):
        """Test updating a notification channel"""
        # API requires full object for update
        update_data = {
            "name": "Updated Name",
            "type": "email",
            "is_active": False,
            "config": {
                "to": "updated@example.com",
                "from": "netmapper@example.com",
                "smtp_host": "smtp.example.com",
                "smtp_port": 587,
            },
        }

        response = client.put(
            f"/notification-channels/{sample_notification_channel.id}",
            json=update_data,
            headers=auth_headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert data["name"] == "Updated Name"
        assert data["is_active"] is False

    def test_delete_channel(self, client, sample_notification_channel, auth_headers):
        """Test deleting a notification channel"""
        response = client.delete(
            f"/notification-channels/{sample_notification_channel.id}",
            headers=auth_headers,
        )

        assert response.status_code == 200

        # Verify deletion (notifications:read required)
        response = client.get(
            f"/notification-channels/{sample_notification_channel.id}",
            headers=auth_headers,
        )
        assert response.status_code == 404


@pytest.mark.integration
@pytest.mark.alerting
class TestAlertRuleEndpoints:
    """Test alert rule API endpoints"""

    def test_list_rules_empty(self, client, auth_headers):
        """Test listing alert rules when none exist (alert_rules:read required)"""
        response = client.get("/alert-rules", headers=auth_headers)
        assert response.status_code == 200
        assert response.json() == []

    def test_create_alert_rule(self, client, sample_notification_channel, auth_headers):
        """Test creating an alert rule"""
        rule_data = {
            "name": "New Device Alert",
            "description": "Alert when new device detected",
            "alert_type": "new_device",
            "severity": "info",
            "is_active": True,
            "notification_channel_ids": [sample_notification_channel.id],
        }

        response = client.post("/alert-rules", json=rule_data, headers=auth_headers)

        assert response.status_code == 200
        data = response.json()
        assert data["name"] == "New Device Alert"
        assert data["alert_type"] == "new_device"
        assert data["severity"] == "info"

    def test_list_alert_rules(self, client, sample_alert_rule, auth_headers):
        """Test listing alert rules (alert_rules:read required)"""
        response = client.get("/alert-rules", headers=auth_headers)

        assert response.status_code == 200
        data = response.json()
        assert len(data) >= 1
        assert data[0]["name"] == "New Device Alert"

    def test_get_alert_rule(self, client, sample_alert_rule, auth_headers):
        """Test getting a specific alert rule (alert_rules:read required)"""
        response = client.get(
            f"/alert-rules/{sample_alert_rule.id}", headers=auth_headers
        )

        assert response.status_code == 200
        data = response.json()
        assert data["id"] == sample_alert_rule.id
        assert data["name"] == "New Device Alert"

    def test_get_nonexistent_rule(self, client, auth_headers):
        """Test getting non-existent alert rule (alert_rules:read required)"""
        response = client.get("/alert-rules/9999", headers=auth_headers)
        assert response.status_code == 404

    def test_update_alert_rule(
        self, client, sample_alert_rule, sample_notification_channel, auth_headers
    ):
        """Test updating an alert rule"""
        # API requires full object for update
        update_data = {
            "name": "Updated Rule",
            "description": "Updated description",
            "alert_type": "new_device",
            "severity": "warning",
            "is_active": False,
            "notification_channel_ids": [sample_notification_channel.id],
        }

        response = client.put(
            f"/alert-rules/{sample_alert_rule.id}",
            json=update_data,
            headers=auth_headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert data["name"] == "Updated Rule"
        assert data["is_active"] is False

    def test_delete_alert_rule(self, client, sample_alert_rule, auth_headers):
        """Test deleting an alert rule"""
        response = client.delete(
            f"/alert-rules/{sample_alert_rule.id}", headers=auth_headers
        )

        assert response.status_code == 200

        # Verify deletion (alert_rules:read required)
        response = client.get(
            f"/alert-rules/{sample_alert_rule.id}", headers=auth_headers
        )
        assert response.status_code == 404


@pytest.mark.integration
@pytest.mark.alerting
class TestAlertEndpoints:
    """Test alert API endpoints"""

    def test_list_alerts_empty(self, client, auth_headers):
        """Test listing alerts when none exist (alerts:read required)"""
        response = client.get("/alerts", headers=auth_headers)
        assert response.status_code == 200
        assert response.json() == []

    def test_list_alerts(self, client, sample_alert, auth_headers):
        """Test listing alerts (alerts:read required)"""
        response = client.get("/alerts", headers=auth_headers)

        assert response.status_code == 200
        data = response.json()
        assert len(data) >= 1
        assert data[0]["title"] == "New Device Detected"

    def test_get_alert_detail(self, client, sample_alert, auth_headers):
        """Test getting specific alert details (alerts:read required)"""
        response = client.get(f"/alerts/{sample_alert.id}", headers=auth_headers)

        assert response.status_code == 200
        data = response.json()
        assert data["id"] == sample_alert.id
        assert data["alert_type"] == "new_device"

    def test_get_nonexistent_alert(self, client, auth_headers):
        """Test getting non-existent alert (alerts:read required)"""
        response = client.get("/alerts/9999", headers=auth_headers)
        assert response.status_code == 404

    def test_acknowledge_alert(self, client, sample_alert, test_db, auth_headers):
        """Test acknowledging an alert.

        H6 (identity-spoof fix): the recorded acknowledger is ALWAYS the
        authenticated user (here ``test-admin``), even when the client
        supplies an ``acknowledged_by`` query arg. The query arg is accepted
        for backwards-compatibility with Alerts.tsx but is now ignored.
        """
        from netmapper.database import Alert

        # acknowledged_by is the legacy query parameter; it must be ignored.
        response = client.post(
            f"/alerts/{sample_alert.id}/acknowledge?acknowledged_by=somebody-else",
            headers=auth_headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert "acknowledged" in data["message"].lower()

        # The persisted row records the authenticated user, NOT the query arg.
        test_db.expire_all()
        persisted = test_db.query(Alert).filter(Alert.id == sample_alert.id).one()
        assert persisted.acknowledged_by == "test-admin"
        assert persisted.is_acknowledged is True
        assert persisted.acknowledged_at is not None
        # And the message echoes the authenticated user too.
        assert "test-admin" in data["message"]

    def test_delete_alert(self, client, sample_alert, auth_headers):
        """Test deleting an alert"""
        response = client.delete(f"/alerts/{sample_alert.id}", headers=auth_headers)

        assert response.status_code == 200

        # Verify deletion (alerts:read required)
        response = client.get(f"/alerts/{sample_alert.id}", headers=auth_headers)
        assert response.status_code == 404

    def test_filter_alerts_by_type(
        self, client, test_db, sample_alert_rule, auth_headers
    ):
        """Test filtering alerts by type (alerts:read required)"""
        from netmapper.database import Alert

        alert = Alert(
            alert_rule_id=sample_alert_rule.id,
            alert_type="new_device",
            severity="info",
            title="Test",
            message="Test",
        )
        test_db.add(alert)
        test_db.commit()

        response = client.get("/alerts?alert_type=new_device", headers=auth_headers)

        assert response.status_code == 200
        data = response.json()
        for alert in data:
            assert alert["alert_type"] == "new_device"

    def test_filter_alerts_by_severity(
        self, client, test_db, sample_alert_rule, auth_headers
    ):
        """Test filtering alerts by severity (alerts:read required)"""
        from netmapper.database import Alert

        alert = Alert(
            alert_rule_id=sample_alert_rule.id,
            alert_type="device_offline",
            severity="critical",
            title="Critical Alert",
            message="Test",
        )
        test_db.add(alert)
        test_db.commit()

        response = client.get("/alerts?severity=critical", headers=auth_headers)

        assert response.status_code == 200
        data = response.json()
        for alert in data:
            assert alert["severity"] == "critical"


@pytest.mark.integration
@pytest.mark.alerting
class TestAlertAPIValidation:
    """Test alert API validation"""

    def test_create_channel_missing_name(self, client, auth_headers):
        """Test creating channel without name"""
        channel_data = {
            "type": "email",
            "config": {"to": "test@example.com"},
        }

        response = client.post(
            "/notification-channels", json=channel_data, headers=auth_headers
        )
        assert response.status_code == 422

    def test_create_channel_missing_type(self, client, auth_headers):
        """Test creating channel without type"""
        channel_data = {
            "name": "Test",
            "config": {"to": "test@example.com"},
        }

        response = client.post(
            "/notification-channels", json=channel_data, headers=auth_headers
        )
        assert response.status_code == 422

    def test_create_channel_missing_config(self, client, auth_headers):
        """Test creating channel without config"""
        channel_data = {
            "name": "Test",
            "type": "email",
        }

        response = client.post(
            "/notification-channels", json=channel_data, headers=auth_headers
        )
        assert response.status_code == 422

    def test_create_rule_missing_name(
        self, client, sample_notification_channel, auth_headers
    ):
        """Test creating rule without name"""
        rule_data = {
            "alert_type": "new_device",
            "severity": "info",
            "notification_channel_ids": [sample_notification_channel.id],
        }

        response = client.post("/alert-rules", json=rule_data, headers=auth_headers)
        assert response.status_code == 422

    def test_create_rule_missing_type(
        self, client, sample_notification_channel, auth_headers
    ):
        """Test creating rule without alert type"""
        rule_data = {
            "name": "Test",
            "severity": "info",
            "notification_channel_ids": [sample_notification_channel.id],
        }

        response = client.post("/alert-rules", json=rule_data, headers=auth_headers)
        assert response.status_code == 422

    def test_create_rule_missing_channels(self, client, auth_headers):
        """Test creating rule without notification channels"""
        rule_data = {
            "name": "Test",
            "alert_type": "new_device",
            "severity": "info",
        }

        response = client.post("/alert-rules", json=rule_data, headers=auth_headers)
        assert response.status_code == 422

    def test_update_nonexistent_channel(self, client, auth_headers):
        """Test updating non-existent channel"""
        # API requires full object for update
        update_data = {
            "name": "Updated",
            "type": "email",
            "is_active": True,
            "config": {"to": "test@example.com"},
        }
        response = client.put(
            "/notification-channels/9999", json=update_data, headers=auth_headers
        )
        assert response.status_code == 404

    def test_update_nonexistent_rule(self, client, auth_headers):
        """Test updating non-existent rule"""
        # API requires full object for update
        update_data = {
            "name": "Updated",
            "alert_type": "new_device",
            "severity": "info",
            "notification_channel_ids": [1],
        }
        response = client.put(
            "/alert-rules/9999", json=update_data, headers=auth_headers
        )
        assert response.status_code == 404

    def test_delete_nonexistent_channel(self, client, auth_headers):
        """Test deleting non-existent channel"""
        response = client.delete("/notification-channels/9999", headers=auth_headers)
        assert response.status_code == 404

    def test_delete_nonexistent_rule(self, client, auth_headers):
        """Test deleting non-existent rule"""
        response = client.delete("/alert-rules/9999", headers=auth_headers)
        assert response.status_code == 404

    def test_acknowledge_nonexistent_alert(self, client, auth_headers):
        """Test acknowledging non-existent alert"""
        response = client.post(
            "/alerts/9999/acknowledge?acknowledged_by=admin",
            headers=auth_headers,
        )
        assert response.status_code == 404
