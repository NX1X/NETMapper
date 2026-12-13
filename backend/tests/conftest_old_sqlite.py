"""
Pytest configuration and shared fixtures

This file contains pytest fixtures that are available to all test modules.
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from netmapper.database import Base, get_db, create_all_for_sqlite_tests
from netmapper.main import app

# ============================================
# Database Fixtures
# ============================================


@pytest.fixture(scope="function")
def test_db():
    """
    Create a fresh in-memory SQLite database for each test

    This ensures test isolation - each test gets a clean database.
    """
    # Create in-memory SQLite database
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    # Create all tables via the SQLite-only helper. This keeps the
    # Base.metadata.create_all entry point centralised in database.py - prod
    # Postgres uses Alembic and would refuse this call by design.
    create_all_for_sqlite_tests(bind=engine)

    # Create session factory
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    # Create session
    session = TestingSessionLocal()

    try:
        yield session
    finally:
        session.close()
        # Drop all tables after test
        Base.metadata.drop_all(bind=engine)


@pytest.fixture(scope="function")
def client(test_db):
    """
    Create a test client for FastAPI with test database

    This fixture overrides the database dependency to use the test database.

    slowapi's in-process Limiter is a global singleton, so a test that
    issues many logins would leak its budget into the next test. We reset
    the limiter on the way in AND out so every test starts with the full
    NETMAPPER_LOGIN_RATELIMIT budget.
    """
    # Reset slowapi state up-front so a previous test's logins don't bleed in.
    try:
        from netmapper.auth import reset_login_rate_limiter

        reset_login_rate_limiter()
    except Exception:  # noqa: BLE001 - never block a test on this
        pass

    def override_get_db():
        try:
            yield test_db
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as test_client:
        yield test_client

    # Clean up: clear overrides AND reset slowapi for the next test.
    app.dependency_overrides.clear()
    try:
        from netmapper.auth import reset_login_rate_limiter

        reset_login_rate_limiter()
    except Exception:  # noqa: BLE001
        pass


# ============================================
# Auth / RBAC Fixtures (T4)
# ============================================
#
# The mutating endpoints are protected after T4 (RBAC rollout). These
# fixtures mint a user directly in the test DB and hand back a ready-to-use
# Authorization header so existing tests can authenticate with one extra
# kwarg. GET/read tests stay unauthenticated and unchanged.


def _create_user(db, username, password, role):
    """Insert a User with a bcrypt-hashed password into the test DB."""
    from netmapper.database import User
    from netmapper.security import hash_password

    user = User(
        username=username,
        hashed_password=hash_password(password),
        role=role,
        is_superuser=(role == "admin"),
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@pytest.fixture
def admin_user(test_db):
    """A persisted admin user (role='admin', is_superuser=True)."""
    return _create_user(test_db, "test-admin", "admin-pw", "admin")


@pytest.fixture
def viewer_user(test_db):
    """A persisted non-admin user (role='viewer') for 403 negative tests."""
    return _create_user(test_db, "test-viewer", "viewer-pw", "viewer")


def _token_for(client, username, password):
    resp = client.post("/auth/login", data={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


@pytest.fixture
def admin_token(client, admin_user):
    """A valid bearer token string for the admin user."""
    return _token_for(client, "test-admin", "admin-pw")


@pytest.fixture
def auth_headers(admin_token):
    """Authorization header dict for an admin user.

    Pass to any protected request, e.g.
    ``client.post("/switches", json=..., headers=auth_headers)``.
    """
    return {"Authorization": f"Bearer {admin_token}"}


@pytest.fixture
def viewer_headers(client, viewer_user):
    """Authorization header dict for a NON-admin user (403 on admin routes)."""
    token = _token_for(client, "test-viewer", "viewer-pw")
    return {"Authorization": f"Bearer {token}"}


# ============================================
# Mock Data Fixtures
# ============================================


@pytest.fixture
def sample_mac_table_output():
    """
    Sample MAC address table output from HPE Comware
    """
    return """
MAC Address      VLAN ID   State          Port/Nickname        Aging
0011-2233-4455   1         Learned        GE1/0/1              Y
0011-2233-4466   1         Learned        GE1/0/2              Y
aabb-ccdd-eeff   10        Learned        GE1/0/3              Y
1122-3344-5566   1         Learned        GE1/0/1              Y
"""


@pytest.fixture
def sample_arp_table_output():
    """
    Sample ARP table output from HPE Comware
    """
    return """
IP Address      MAC Address     VLAN ID  Interface          Aging
192.168.1.10    0011-2233-4455  1        Vlan-interface1    20
192.168.1.20    0011-2233-4466  1        Vlan-interface1    15
192.168.1.30    aabb-ccdd-eeff  10       Vlan-interface10   10
"""


@pytest.fixture
def sample_switch_data():
    """
    Sample switch configuration for testing.

    ``device_type`` is included so POST /switches does not attempt SSH
    auto-detection (B3) during API tests that use this fixture.
    """
    return {
        "name": "Test Switch",
        "ip_address": "192.168.1.1",
        "username": "admin",
        "password": "testpass",
        "device_type": "hp_comware",
        "port": 22,
    }


@pytest.fixture
def sample_device_data():
    """
    Sample device data for testing
    """
    return {
        "mac_address": "00:11:22:33:44:55",
        "ip_address": "192.168.1.100",
        "vendor": "Cisco Systems",
        "port": "GE1/0/1",
        "vlan": "1",
    }


# ============================================
# Mock Network Device Fixtures
# ============================================


@pytest.fixture
def mock_ssh_connection(mocker):
    """
    Mock SSH connection to prevent actual network calls

    Returns a mock ConnectHandler that can be configured for different scenarios.
    """
    mock_conn = mocker.MagicMock()
    mock_conn.send_command_timing = mocker.MagicMock()
    mock_conn.disconnect = mocker.MagicMock()

    return mock_conn


@pytest.fixture
def mock_successful_scanner(mocker, sample_mac_table_output, sample_arp_table_output):
    """
    Mock a successful scanner that returns sample data
    """

    def create_mock_scanner(host, username, password, port=22):
        scanner = mocker.MagicMock()
        scanner.connect = mocker.MagicMock(return_value=True)
        scanner.disconnect = mocker.MagicMock()
        scanner.get_mac_address_table = mocker.MagicMock(
            return_value=[
                {
                    "mac_address": "00:11:22:33:44:55",
                    "vlan": "1",
                    "port": "GE1/0/1",
                    "ip_address": None,
                },
                {
                    "mac_address": "00:11:22:33:44:66",
                    "vlan": "1",
                    "port": "GE1/0/2",
                    "ip_address": None,
                },
            ]
        )
        scanner.get_arp_table = mocker.MagicMock(
            return_value=[
                {"ip_address": "192.168.1.10", "mac_address": "00:11:22:33:44:55"}
            ]
        )
        scanner.scan = mocker.MagicMock(
            return_value=[
                {
                    "mac_address": "00:11:22:33:44:55",
                    "vlan": "1",
                    "port": "GE1/0/1",
                    "ip_address": "192.168.1.10",
                },
                {
                    "mac_address": "00:11:22:33:44:66",
                    "vlan": "1",
                    "port": "GE1/0/2",
                    "ip_address": None,
                },
            ]
        )
        return scanner

    return create_mock_scanner


# ============================================
# Alerting Fixtures
# ============================================


@pytest.fixture
def sample_device(test_db):
    """A persisted Device row for alert-linking tests"""
    from netmapper.database import Device

    device = Device(
        mac_address="00:11:22:33:44:55",
        ip_address="192.168.1.100",
        vendor="HP",
        port="GE1/0/1",
        vlan="1",
    )
    test_db.add(device)
    test_db.commit()
    test_db.refresh(device)
    return device


@pytest.fixture
def sample_notification_channel(test_db):
    """A persisted email NotificationChannel named 'Email Admin'"""
    from netmapper.database import NotificationChannel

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
    return channel


@pytest.fixture
def sample_alert_rule(test_db, sample_notification_channel):
    """A persisted AlertRule named 'New Device Alert'"""
    from netmapper.database import AlertRule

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
    return rule


@pytest.fixture
def sample_alert(test_db, sample_alert_rule):
    """A persisted unacknowledged Alert titled 'New Device Detected'"""
    from netmapper.database import Alert

    alert = Alert(
        alert_rule_id=sample_alert_rule.id,
        alert_type="new_device",
        severity="info",
        title="New Device Detected",
        message="A new device was found on the network",
        is_acknowledged=False,
    )
    test_db.add(alert)
    test_db.commit()
    test_db.refresh(alert)
    return alert


@pytest.fixture
def email_config():
    """Email channel config for NotificationService tests"""
    return {
        "to": "admin@example.com",
        "from": "netmapper@example.com",
        "smtp_host": "smtp.example.com",
        "smtp_port": 587,
        "username": "netmapper",
        "password": "secret",
        "use_tls": True,
    }


@pytest.fixture
def webhook_config():
    """Generic webhook channel config"""
    return {"url": "https://example.com/webhook", "method": "POST"}


@pytest.fixture
def slack_config():
    """Slack incoming-webhook channel config"""
    return {"webhook_url": "https://hooks.slack.com/services/T00/B00/XXX"}


@pytest.fixture
def teams_config():
    """Microsoft Teams incoming-webhook channel config"""
    return {"webhook_url": "https://outlook.office.com/webhook/test-channel"}
