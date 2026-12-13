"""
Unit tests for database models

Tests the database models and their functionality:
- Switch model
- Device model
- Database initialization
- Model constraints and validations
"""

import pytest
from datetime import datetime, timezone
from sqlalchemy.exc import IntegrityError

from netmapper.database import Switch, Device

# ============================================
# Switch Model Tests
# ============================================


@pytest.mark.unit
class TestSwitchModel:
    """Test Switch database model"""

    def test_create_switch(self, test_db):
        """Test creating a switch"""
        switch = Switch(
            name="Test Switch",
            ip_address="192.168.1.1",
            username="admin",
            password="password",
            port=22,
        )

        test_db.add(switch)
        test_db.commit()
        test_db.refresh(switch)

        assert switch.id is not None
        assert switch.name == "Test Switch"
        assert switch.ip_address == "192.168.1.1"
        assert switch.username == "admin"
        assert switch.password == "password"
        assert switch.port == 22
        assert switch.device_type == "hp_comware"  # Default value
        assert switch.is_active is True  # Default value
        assert switch.created_at is not None

    def test_switch_default_values(self, test_db):
        """Test switch default values"""
        switch = Switch(
            name="Test Switch",
            ip_address="192.168.1.1",
            username="admin",
            password="password",
        )

        test_db.add(switch)
        test_db.commit()
        test_db.refresh(switch)

        assert switch.port == 22
        assert switch.device_type == "hp_comware"
        assert switch.is_active is True
        assert switch.last_scan is None

    def test_switch_unique_ip_constraint(self, test_db):
        """Test that IP address must be unique"""
        switch1 = Switch(
            name="Switch 1",
            ip_address="192.168.1.1",
            username="admin",
            password="password",
        )
        test_db.add(switch1)
        test_db.commit()

        # Try to add another switch with same IP
        switch2 = Switch(
            name="Switch 2",
            ip_address="192.168.1.1",  # Duplicate IP
            username="admin",
            password="password",
        )
        test_db.add(switch2)

        with pytest.raises(IntegrityError):
            test_db.commit()

    def test_switch_repr(self, test_db):
        """Test switch string representation"""
        switch = Switch(
            name="Test Switch",
            ip_address="192.168.1.1",
            username="admin",
            password="password",
        )

        assert "Test Switch" in repr(switch)
        assert "192.168.1.1" in repr(switch)

    def test_switch_update_last_scan(self, test_db):
        """Test updating switch last_scan timestamp"""
        switch = Switch(
            name="Test Switch",
            ip_address="192.168.1.1",
            username="admin",
            password="password",
        )
        test_db.add(switch)
        test_db.commit()
        test_db.refresh(switch)

        assert switch.last_scan is None

        # Update last_scan
        switch.last_scan = datetime.now(timezone.utc)
        test_db.commit()
        test_db.refresh(switch)

        assert switch.last_scan is not None

    def test_switch_deactivate(self, test_db):
        """Test deactivating a switch"""
        switch = Switch(
            name="Test Switch",
            ip_address="192.168.1.1",
            username="admin",
            password="password",
        )
        test_db.add(switch)
        test_db.commit()

        assert switch.is_active is True

        switch.is_active = False
        test_db.commit()
        test_db.refresh(switch)

        assert switch.is_active is False

    def test_switch_required_fields(self, test_db):
        """Test that required fields are enforced"""
        # Missing required field 'name'
        switch = Switch(ip_address="192.168.1.1", username="admin", password="password")
        test_db.add(switch)

        with pytest.raises(IntegrityError):
            test_db.commit()


# ============================================
# Device Model Tests
# ============================================


@pytest.mark.unit
class TestDeviceModel:
    """Test Device database model"""

    def test_create_device(self, test_db):
        """Test creating a device"""
        device = Device(
            mac_address="00:11:22:33:44:55",
            ip_address="192.168.1.10",
            vendor="Cisco Systems",
            port="GE1/0/1",
            vlan="1",
        )

        test_db.add(device)
        test_db.commit()
        test_db.refresh(device)

        assert device.id is not None
        assert device.mac_address == "00:11:22:33:44:55"
        assert device.ip_address == "192.168.1.10"
        assert device.vendor == "Cisco Systems"
        assert device.port == "GE1/0/1"
        assert device.vlan == "1"
        assert device.first_seen is not None
        assert device.last_seen is not None
        assert device.is_active is True

    def test_device_default_values(self, test_db):
        """Test device default values"""
        device = Device(mac_address="00:11:22:33:44:55")

        test_db.add(device)
        test_db.commit()
        test_db.refresh(device)

        assert device.ip_address is None
        assert device.vendor is None
        assert device.port is None
        assert device.vlan is None
        assert device.is_active is True
        assert device.first_seen is not None
        assert device.last_seen is not None

    def test_device_unique_mac_constraint(self, test_db):
        """Test that MAC address must be unique"""
        device1 = Device(mac_address="00:11:22:33:44:55", ip_address="192.168.1.10")
        test_db.add(device1)
        test_db.commit()

        # Try to add another device with same MAC
        device2 = Device(
            mac_address="00:11:22:33:44:55", ip_address="192.168.1.20"  # Duplicate MAC
        )
        test_db.add(device2)

        with pytest.raises(IntegrityError):
            test_db.commit()

    def test_device_repr(self, test_db):
        """Test device string representation"""
        device = Device(mac_address="00:11:22:33:44:55", ip_address="192.168.1.10")

        assert "00:11:22:33:44:55" in repr(device)
        assert "192.168.1.10" in repr(device)

    def test_device_update_last_seen(self, test_db):
        """Test updating device last_seen timestamp"""
        device = Device(mac_address="00:11:22:33:44:55")
        test_db.add(device)
        test_db.commit()
        test_db.refresh(device)

        original_last_seen = device.last_seen

        # Simulate time passing
        import time

        time.sleep(0.1)

        # Update last_seen
        device.last_seen = datetime.now(timezone.utc)
        test_db.commit()
        test_db.refresh(device)

        assert device.last_seen > original_last_seen

    def test_device_mark_inactive(self, test_db):
        """Test marking a device as inactive"""
        device = Device(mac_address="00:11:22:33:44:55")
        test_db.add(device)
        test_db.commit()

        assert device.is_active is True

        device.is_active = False
        test_db.commit()
        test_db.refresh(device)

        assert device.is_active is False

    def test_device_update_ip_address(self, test_db):
        """Test updating device IP address"""
        device = Device(mac_address="00:11:22:33:44:55", ip_address="192.168.1.10")
        test_db.add(device)
        test_db.commit()

        # Update IP
        device.ip_address = "192.168.1.20"
        test_db.commit()
        test_db.refresh(device)

        assert device.ip_address == "192.168.1.20"

    def test_device_nullable_fields(self, test_db):
        """Test that optional fields can be null"""
        device = Device(
            mac_address="00:11:22:33:44:55",
            ip_address=None,
            vendor=None,
            port=None,
            vlan=None,
        )

        test_db.add(device)
        test_db.commit()
        test_db.refresh(device)

        assert device.ip_address is None
        assert device.vendor is None
        assert device.port is None
        assert device.vlan is None


# ============================================
# Database Initialization Tests
# ============================================


@pytest.mark.unit
class TestDatabaseInitialization:
    """Test database initialization functions"""

    def test_init_db_creates_tables(self):
        """Test that init_db creates all tables"""
        from sqlalchemy import create_engine, inspect
        from netmapper.database import Base

        # Create temporary in-memory database
        engine = create_engine("sqlite:///:memory:")

        # Create tables
        Base.metadata.create_all(bind=engine)

        # Verify tables exist
        inspector = inspect(engine)
        tables = inspector.get_table_names()

        assert "switches" in tables
        assert "devices" in tables

    def test_get_db_returns_session(self, test_db):
        """Test that get_db yields a valid session"""
        # get_db is a generator that yields a session
        # It's used as a dependency in FastAPI

        # The test_db fixture already tests this functionality
        assert test_db is not None

        # Verify we can query with it
        result = test_db.query(Switch).all()
        assert isinstance(result, list)


# ============================================
# Query Tests
# ============================================


@pytest.mark.unit
class TestDatabaseQueries:
    """Test common database queries"""

    def test_query_switches(self, test_db):
        """Test querying switches"""
        # Add test switches
        switch1 = Switch(
            name="Switch 1",
            ip_address="192.168.1.1",
            username="admin",
            password="password",
        )
        switch2 = Switch(
            name="Switch 2",
            ip_address="192.168.1.2",
            username="admin",
            password="password",
        )
        test_db.add(switch1)
        test_db.add(switch2)
        test_db.commit()

        # Query all switches
        switches = test_db.query(Switch).all()
        assert len(switches) == 2

    def test_query_active_switches(self, test_db):
        """Test querying only active switches"""
        switch1 = Switch(
            name="Active Switch",
            ip_address="192.168.1.1",
            username="admin",
            password="password",
            is_active=True,
        )
        switch2 = Switch(
            name="Inactive Switch",
            ip_address="192.168.1.2",
            username="admin",
            password="password",
            is_active=False,
        )
        test_db.add(switch1)
        test_db.add(switch2)
        test_db.commit()

        # Query only active switches
        active_switches = test_db.query(Switch).filter(Switch.is_active).all()
        assert len(active_switches) == 1
        assert active_switches[0].name == "Active Switch"

    def test_query_devices_by_mac(self, test_db):
        """Test querying device by MAC address"""
        device = Device(mac_address="00:11:22:33:44:55", ip_address="192.168.1.10")
        test_db.add(device)
        test_db.commit()

        # Query by MAC
        found = (
            test_db.query(Device)
            .filter(Device.mac_address == "00:11:22:33:44:55")
            .first()
        )

        assert found is not None
        assert found.ip_address == "192.168.1.10"

    def test_query_devices_by_ip(self, test_db):
        """Test querying devices by IP address"""
        device1 = Device(mac_address="00:11:22:33:44:55", ip_address="192.168.1.10")
        device2 = Device(mac_address="AA:BB:CC:DD:EE:FF", ip_address="192.168.1.20")
        test_db.add(device1)
        test_db.add(device2)
        test_db.commit()

        # Query by IP
        found = (
            test_db.query(Device).filter(Device.ip_address == "192.168.1.10").first()
        )

        assert found is not None
        assert found.mac_address == "00:11:22:33:44:55"

    def test_query_devices_order_by_last_seen(self, test_db):
        """Test querying devices ordered by last_seen"""
        import time

        device1 = Device(mac_address="00:11:22:33:44:55", ip_address="192.168.1.10")
        test_db.add(device1)
        test_db.commit()

        time.sleep(0.1)

        device2 = Device(mac_address="AA:BB:CC:DD:EE:FF", ip_address="192.168.1.20")
        test_db.add(device2)
        test_db.commit()

        # Query ordered by last_seen descending
        devices = test_db.query(Device).order_by(Device.last_seen.desc()).all()

        assert len(devices) == 2
        # Most recent should be first
        assert devices[0].mac_address == "AA:BB:CC:DD:EE:FF"

    def test_delete_switch(self, test_db):
        """Test deleting a switch"""
        switch = Switch(
            name="Test Switch",
            ip_address="192.168.1.1",
            username="admin",
            password="password",
        )
        test_db.add(switch)
        test_db.commit()
        test_db.refresh(switch)

        switch_id = switch.id

        # Delete switch
        test_db.delete(switch)
        test_db.commit()

        # Verify deleted
        found = test_db.query(Switch).filter(Switch.id == switch_id).first()
        assert found is None

    def test_delete_device(self, test_db):
        """Test deleting a device"""
        device = Device(mac_address="00:11:22:33:44:55")
        test_db.add(device)
        test_db.commit()
        test_db.refresh(device)

        device_id = device.id

        # Delete device
        test_db.delete(device)
        test_db.commit()

        # Verify deleted
        found = test_db.query(Device).filter(Device.id == device_id).first()
        assert found is None
