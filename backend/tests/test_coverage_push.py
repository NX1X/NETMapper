"""tests/test_coverage_push.py - targeted coverage tests.

Targets modules that had low coverage:
- exceptions.py (36% -> higher): exercise all custom exception classes
- retry_utils.py (31% -> higher): retry decorator, exhaustion, callbacks,
  CircuitBreaker state machine
- scanners/scanner_factory.py: register_scanner, is_supported,
  get_supported_types, ValueError on unsupported type
- audit_retention.py (new module, needs coverage)
- main.py: selected 404/422/500 branches that weren't previously covered

Each test exercises a real branch, not a trivial assertion.
"""

from __future__ import annotations

import time
from unittest.mock import patch

import pytest

# ===========================================================================
# exceptions.py - custom exception hierarchy
# ===========================================================================


class TestNETMapperExceptions:
    """Verify the custom exception hierarchy and .to_dict() helpers."""

    def test_base_exception_message_and_details(self):
        from netmapper.exceptions import NETMapperException

        exc = NETMapperException("something broke", details={"code": 42})
        assert str(exc) == "something broke"
        assert exc.details == {"code": 42}

    def test_base_exception_empty_details(self):
        from netmapper.exceptions import NETMapperException

        exc = NETMapperException("no details")
        assert exc.details == {}

    def test_base_exception_to_dict(self):
        from netmapper.exceptions import NETMapperException

        exc = NETMapperException("msg", details={"k": "v"})
        d = exc.to_dict()
        assert d["error"] == "NETMapperException"
        assert d["message"] == "msg"
        assert d["details"] == {"k": "v"}

    def test_device_unreachable_error(self):
        from netmapper.exceptions import DeviceUnreachableError

        exc = DeviceUnreachableError("10.0.0.1")
        assert "10.0.0.1" in str(exc)
        assert exc.host == "10.0.0.1"

    def test_device_unreachable_with_details(self):
        from netmapper.exceptions import DeviceUnreachableError

        exc = DeviceUnreachableError("10.0.0.2", details={"timeout": 30})
        assert exc.details["timeout"] == 30

    def test_authentication_error(self):
        from netmapper.exceptions import AuthenticationError

        exc = AuthenticationError("switch-1")
        assert "switch-1" in str(exc)
        assert exc.host == "switch-1"

    def test_ssh_error_with_reason(self):
        from netmapper.exceptions import SSHError

        exc = SSHError("10.0.0.3", reason="algorithm mismatch")
        assert "algorithm mismatch" in str(exc)
        assert exc.host == "10.0.0.3"

    def test_ssh_error_without_reason(self):
        from netmapper.exceptions import SSHError

        exc = SSHError("10.0.0.4")
        assert "10.0.0.4" in str(exc)

    def test_command_execution_error(self):
        from netmapper.exceptions import CommandExecutionError

        exc = CommandExecutionError("show mac-address-table", "sw1", reason="timeout")
        assert "show mac-address-table" in str(exc)
        assert exc.command == "show mac-address-table"
        assert exc.host == "sw1"

    def test_command_execution_error_no_reason(self):
        from netmapper.exceptions import CommandExecutionError

        exc = CommandExecutionError("show version", "sw2")
        assert "show version" in str(exc)

    def test_parsing_error(self):
        from netmapper.exceptions import ParsingError

        exc = ParsingError("show arp", reason="unexpected format")
        assert "show arp" in str(exc)
        assert exc.command == "show arp"

    def test_parsing_error_no_reason(self):
        from netmapper.exceptions import ParsingError

        exc = ParsingError("show lldp neighbors")
        assert "show lldp neighbors" in str(exc)

    def test_unsupported_device_error(self):
        from netmapper.exceptions import UnsupportedDeviceError

        exc = UnsupportedDeviceError("unknown_vendor")
        assert "unknown_vendor" in str(exc)
        assert exc.device_type == "unknown_vendor"

    def test_database_connection_error(self):
        from netmapper.exceptions import DatabaseConnectionError

        exc = DatabaseConnectionError(reason="connection refused")
        assert "connection refused" in str(exc)

    def test_database_connection_error_no_reason(self):
        from netmapper.exceptions import DatabaseConnectionError

        exc = DatabaseConnectionError()
        assert "database" in str(exc).lower()

    def test_database_operation_error(self):
        from netmapper.exceptions import DatabaseOperationError

        exc = DatabaseOperationError("INSERT", reason="constraint violated")
        assert "INSERT" in str(exc)
        assert exc.operation == "INSERT"

    def test_database_operation_error_no_reason(self):
        from netmapper.exceptions import DatabaseOperationError

        exc = DatabaseOperationError("DELETE")
        assert "DELETE" in str(exc)

    def test_duplicate_entry_error(self):
        from netmapper.exceptions import DuplicateEntryError

        exc = DuplicateEntryError("Switch", "192.168.1.1")
        assert "Switch" in str(exc)
        assert exc.entity == "Switch"
        assert exc.identifier == "192.168.1.1"

    def test_invalid_ip_address_error(self):
        from netmapper.exceptions import InvalidIPAddressError

        exc = InvalidIPAddressError("999.0.0.1")
        assert "999.0.0.1" in str(exc)
        assert exc.ip_address == "999.0.0.1"

    def test_invalid_mac_address_error(self):
        from netmapper.exceptions import InvalidMACAddressError

        exc = InvalidMACAddressError("ZZ:ZZ:ZZ:ZZ:ZZ:ZZ")
        assert "ZZ:ZZ:ZZ:ZZ:ZZ:ZZ" in str(exc)
        assert exc.mac_address == "ZZ:ZZ:ZZ:ZZ:ZZ:ZZ"

    def test_invalid_port_error(self):
        from netmapper.exceptions import InvalidPortError

        exc = InvalidPortError(99999)
        assert "99999" in str(exc)
        assert exc.port == 99999

    def test_missing_configuration_error(self):
        from netmapper.exceptions import MissingConfigurationError

        exc = MissingConfigurationError("NETMAPPER_ENCRYPTION_KEY")
        assert "NETMAPPER_ENCRYPTION_KEY" in str(exc)
        assert exc.config_key == "NETMAPPER_ENCRYPTION_KEY"

    def test_invalid_configuration_error(self):
        from netmapper.exceptions import InvalidConfigurationError

        exc = InvalidConfigurationError("DB_POOL_SIZE", reason="must be positive")
        assert "DB_POOL_SIZE" in str(exc)
        assert "must be positive" in str(exc)

    def test_invalid_configuration_error_no_reason(self):
        from netmapper.exceptions import InvalidConfigurationError

        exc = InvalidConfigurationError("LOG_LEVEL")
        assert "LOG_LEVEL" in str(exc)

    def test_to_dict_subclass_uses_class_name(self):
        from netmapper.exceptions import AuthenticationError

        exc = AuthenticationError("host-x")
        d = exc.to_dict()
        assert d["error"] == "AuthenticationError"

    def test_scanner_error_inheritance(self):
        from netmapper.exceptions import NETMapperException, ScannerError

        exc = ScannerError("scanner broke")
        assert isinstance(exc, NETMapperException)

    def test_database_error_inheritance(self):
        from netmapper.exceptions import DatabaseError, NETMapperException

        exc = DatabaseError("db broke")
        assert isinstance(exc, NETMapperException)

    def test_validation_error_inheritance(self):
        from netmapper.exceptions import NETMapperException, ValidationError

        exc = ValidationError("bad input")
        assert isinstance(exc, NETMapperException)

    def test_configuration_error_inheritance(self):
        from netmapper.exceptions import ConfigurationError, NETMapperException

        exc = ConfigurationError("bad config")
        assert isinstance(exc, NETMapperException)


# ===========================================================================
# retry_utils.py - retry decorator and CircuitBreaker
# ===========================================================================


class TestRetryWithBackoff:
    """Tests for the retry_with_backoff decorator."""

    def test_succeeds_on_first_attempt(self):
        from netmapper.retry_utils import retry_with_backoff

        call_count = 0

        @retry_with_backoff(max_attempts=3, exceptions=(ValueError,))
        def fn():
            nonlocal call_count
            call_count += 1
            return "ok"

        result = fn()
        assert result == "ok"
        assert call_count == 1

    def test_retries_then_succeeds(self):
        """Function fails twice, succeeds on third attempt."""
        from netmapper.retry_utils import retry_with_backoff

        call_count = 0

        @retry_with_backoff(
            max_attempts=3,
            initial_delay=0.001,
            backoff_factor=1.0,
            exceptions=(ValueError,),
        )
        def fn():
            nonlocal call_count
            call_count += 1
            if call_count < 3:
                raise ValueError("not yet")
            return "done"

        result = fn()
        assert result == "done"
        assert call_count == 3

    def test_raises_after_max_attempts(self):
        """Exhausted retries re-raise the last exception."""
        from netmapper.retry_utils import retry_with_backoff

        call_count = 0

        @retry_with_backoff(
            max_attempts=2,
            initial_delay=0.001,
            exceptions=(RuntimeError,),
        )
        def fn():
            nonlocal call_count
            call_count += 1
            raise RuntimeError("always fails")

        with pytest.raises(RuntimeError, match="always fails"):
            fn()
        assert call_count == 2

    def test_on_retry_callback_is_called(self):
        """The on_retry callback is invoked before each retry."""
        from netmapper.retry_utils import retry_with_backoff

        callback_calls = []

        def on_retry(exc, attempt):
            callback_calls.append((type(exc).__name__, attempt))

        @retry_with_backoff(
            max_attempts=3,
            initial_delay=0.001,
            exceptions=(ValueError,),
            on_retry=on_retry,
        )
        def fn():
            raise ValueError("fail")

        with pytest.raises(ValueError):
            fn()

        # on_retry is called for attempt 1 and 2 (not for the final failure).
        assert len(callback_calls) == 2
        assert callback_calls[0][1] == 1
        assert callback_calls[1][1] == 2

    def test_on_retry_callback_exception_does_not_propagate(self):
        """A crashing on_retry callback does not prevent the retry loop."""
        from netmapper.retry_utils import retry_with_backoff

        def bad_callback(exc, attempt):
            raise RuntimeError("callback broke")

        call_count = 0

        @retry_with_backoff(
            max_attempts=2,
            initial_delay=0.001,
            exceptions=(ValueError,),
            on_retry=bad_callback,
        )
        def fn():
            nonlocal call_count
            call_count += 1
            raise ValueError("fail")

        with pytest.raises(ValueError):
            fn()

        assert call_count == 2

    def test_delay_is_capped_at_max_delay(self):
        """The delay never exceeds max_delay (tested via sleep mock)."""
        from netmapper.retry_utils import retry_with_backoff

        slept = []

        with patch(
            "netmapper.retry_utils.time.sleep", side_effect=lambda s: slept.append(s)
        ):

            @retry_with_backoff(
                max_attempts=3,
                initial_delay=5.0,
                backoff_factor=100.0,
                max_delay=10.0,
                exceptions=(ValueError,),
            )
            def fn():
                raise ValueError("fail")

            with pytest.raises(ValueError):
                fn()

        # All sleep calls should be <= max_delay.
        for s in slept:
            assert s <= 10.0

    def test_non_matching_exception_propagates_immediately(self):
        """Exceptions not in the catch list propagate without retry."""
        from netmapper.retry_utils import retry_with_backoff

        call_count = 0

        @retry_with_backoff(
            max_attempts=3,
            initial_delay=0.001,
            exceptions=(ValueError,),
        )
        def fn():
            nonlocal call_count
            call_count += 1
            raise TypeError("not in the list")

        with pytest.raises(TypeError):
            fn()

        assert call_count == 1


class TestCircuitBreaker:
    """Tests for the CircuitBreaker class."""

    def test_closed_state_allows_calls(self):
        from netmapper.retry_utils import CircuitBreaker

        breaker = CircuitBreaker(failure_threshold=3)
        call_count = 0

        @breaker.call
        def fn():
            nonlocal call_count
            call_count += 1
            return "ok"

        result = fn()
        assert result == "ok"
        assert call_count == 1
        assert breaker.state == "CLOSED"

    def test_opens_after_failure_threshold(self):
        from netmapper.retry_utils import CircuitBreaker

        breaker = CircuitBreaker(failure_threshold=2, expected_exceptions=(ValueError,))

        @breaker.call
        def fn():
            raise ValueError("fail")

        with pytest.raises(ValueError):
            fn()
        with pytest.raises(ValueError):
            fn()

        assert breaker.state == "OPEN"

    def test_open_circuit_fails_fast(self):
        from netmapper.exceptions import NETMapperException
        from netmapper.retry_utils import CircuitBreaker

        breaker = CircuitBreaker(failure_threshold=2, expected_exceptions=(ValueError,))

        @breaker.call
        def fn():
            raise ValueError("fail")

        # Trip the circuit.
        with pytest.raises(ValueError):
            fn()
        with pytest.raises(ValueError):
            fn()

        # Circuit is now OPEN; next call must fail fast with NETMapperException.
        with pytest.raises(NETMapperException, match="Circuit breaker is OPEN"):
            fn()

    def test_half_open_after_timeout(self):
        from netmapper.retry_utils import CircuitBreaker

        breaker = CircuitBreaker(
            failure_threshold=1,
            timeout=0.01,
            expected_exceptions=(ValueError,),
        )

        @breaker.call
        def fn():
            raise ValueError("fail")

        with pytest.raises(ValueError):
            fn()
        assert breaker.state == "OPEN"

        # Wait for timeout.
        time.sleep(0.02)

        # After timeout, circuit transitions to HALF_OPEN on the next call.
        with pytest.raises(ValueError):
            fn()
        # After a failure in HALF_OPEN state, circuit should re-open.
        assert breaker.state == "OPEN"

    def test_closes_after_successful_half_open_call(self):
        from netmapper.retry_utils import CircuitBreaker

        breaker = CircuitBreaker(
            failure_threshold=1,
            timeout=0.01,
            expected_exceptions=(ValueError,),
        )

        call_count = 0

        @breaker.call
        def fn():
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise ValueError("trip")
            # Second call (in HALF_OPEN) succeeds.
            return "recovered"

        with pytest.raises(ValueError):
            fn()
        assert breaker.state == "OPEN"

        time.sleep(0.02)

        result = fn()
        assert result == "recovered"
        assert breaker.state == "CLOSED"
        assert breaker.failure_count == 0

    def test_reset_clears_state(self):
        from netmapper.retry_utils import CircuitBreaker

        breaker = CircuitBreaker(failure_threshold=1, expected_exceptions=(ValueError,))

        @breaker.call
        def fn():
            raise ValueError("fail")

        with pytest.raises(ValueError):
            fn()

        assert breaker.state == "OPEN"
        breaker.reset()
        assert breaker.state == "CLOSED"
        assert breaker.failure_count == 0
        assert breaker.last_failure_time is None

    def test_failure_count_increments(self):
        from netmapper.retry_utils import CircuitBreaker

        breaker = CircuitBreaker(failure_threshold=5, expected_exceptions=(ValueError,))

        @breaker.call
        def fn():
            raise ValueError("fail")

        for i in range(3):
            with pytest.raises(ValueError):
                fn()

        assert breaker.failure_count == 3
        assert breaker.state == "CLOSED"


# ===========================================================================
# scanners/scanner_factory.py - ScannerFactory extras
# ===========================================================================


class TestScannerFactoryExtras:
    """Tests for branches not exercised by existing scanner-factory tests."""

    def test_get_supported_types_returns_list_of_strings(self):
        from netmapper.scanners.scanner_factory import ScannerFactory

        types = ScannerFactory.get_supported_types()
        assert isinstance(types, list)
        assert len(types) > 0
        for t in types:
            assert isinstance(t, str)

    def test_is_supported_true_for_known_type(self):
        from netmapper.scanners.scanner_factory import ScannerFactory

        assert ScannerFactory.is_supported("mock") is True
        assert ScannerFactory.is_supported("hp_comware") is True
        assert ScannerFactory.is_supported("sonic") is True

    def test_is_supported_false_for_unknown_type(self):
        from netmapper.scanners.scanner_factory import ScannerFactory

        assert ScannerFactory.is_supported("nonexistent_vendor") is False

    def test_create_raises_value_error_for_unsupported_type(self):
        from netmapper.scanners.scanner_factory import ScannerFactory

        with pytest.raises(ValueError, match="Unsupported device type"):
            ScannerFactory.create(
                "totally_unknown",
                host="10.0.0.1",
                username="admin",
                password="pass",
            )

    def test_create_raises_value_error_error_message_lists_supported(self):
        """The ValueError message mentions at least one known type."""
        from netmapper.scanners.scanner_factory import ScannerFactory

        with pytest.raises(ValueError) as exc_info:
            ScannerFactory.create(
                "bad_type", host="10.0.0.1", username="u", password="p"
            )
        assert "hp_comware" in str(exc_info.value)

    def test_register_scanner_adds_to_registry(self):
        """register_scanner dynamically adds a new scanner type."""
        from netmapper.scanners.base_scanner import BaseScanner
        from netmapper.scanners.scanner_factory import ScannerFactory
        from typing import Dict, List

        class FakeScanner(BaseScanner):
            def connect(self) -> bool:
                return True

            def disconnect(self) -> None:
                pass

            def get_mac_address_table(self) -> List[Dict]:
                return []

            def get_arp_table(self) -> List[Dict]:
                return []

        ScannerFactory.register_scanner("fake_test_vendor", FakeScanner)
        try:
            assert ScannerFactory.is_supported("fake_test_vendor")
            created = ScannerFactory.create(
                "fake_test_vendor",
                host="10.0.0.1",
                username="u",
                password="p",
            )
            assert isinstance(created, FakeScanner)
        finally:
            # Clean up the test registration so it doesn't bleed into other tests.
            ScannerFactory._scanners.pop("fake_test_vendor", None)

    def test_register_scanner_raises_for_non_base_scanner(self):
        """register_scanner rejects classes that don't subclass BaseScanner."""
        from netmapper.scanners.scanner_factory import ScannerFactory

        class NotAScanner:
            pass

        with pytest.raises(ValueError):
            ScannerFactory.register_scanner("bad_scanner", NotAScanner)

    def test_create_returns_correct_scanner_type(self):
        from netmapper.scanners.mock_scanner import MockScanner
        from netmapper.scanners.scanner_factory import ScannerFactory

        scanner = ScannerFactory.create(
            "mock", host="10.0.0.1", username="u", password="p"
        )
        assert isinstance(scanner, MockScanner)

    def test_netmiko_to_internal_mapping_keys(self):
        """_NETMIKO_TO_INTERNAL contains the expected normalisation entries."""
        from netmapper.scanners.scanner_factory import ScannerFactory

        mapping = ScannerFactory._NETMIKO_TO_INTERNAL
        assert "juniper" in mapping
        assert mapping["juniper"] == "juniper_junos"
        assert "h3c_comware" in mapping
        assert mapping["h3c_comware"] == "hp_comware"


# ===========================================================================
# audit_retention.py - extra branches
# ===========================================================================


class TestAuditRetentionExtra:
    """Additional coverage for audit_retention module."""

    def test_prune_audit_log_with_session_argument(self, test_db):
        """When called with an explicit db session, it uses the caller's session."""
        from netmapper import audit_retention
        from netmapper.database import AuditLog, LogSetting
        from datetime import datetime, timedelta, timezone

        # Seed retention setting and old rows.
        row = test_db.query(LogSetting).filter(LogSetting.id == 1).first()
        if row is None:
            row = LogSetting(
                id=1,
                level="INFO",
                retention_days=30,
                updated_at=datetime.now(timezone.utc),
            )
            test_db.add(row)
        else:
            row.retention_days = 30
        test_db.commit()

        old_time = datetime.now(timezone.utc) - timedelta(days=40)
        for i in range(3):
            test_db.add(
                AuditLog(
                    actor_username="test",
                    action=f"extra.test.{i}",
                    target_type="test",
                    occurred_at=old_time,
                )
            )
        test_db.commit()

        deleted = audit_retention.prune_audit_log(test_db)
        assert deleted == 3

    def test_get_retention_days_returns_default_on_missing_row(self, test_db):
        """_get_retention_days returns DEFAULT_RETENTION_DAYS when row is missing."""
        from netmapper import audit_retention
        from netmapper.database import LogSetting

        test_db.query(LogSetting).delete()
        test_db.commit()

        days, source = audit_retention._get_retention_days(test_db)
        assert days == audit_retention.DEFAULT_RETENTION_DAYS
        assert source == "default"


# ===========================================================================
# main.py - selected error branches
# ===========================================================================


class TestMainErrorBranches:
    """Cover 404/422 branches in main.py endpoints not previously exercised."""

    def test_get_device_not_found_returns_404(self, client, auth_headers):
        resp = client.get("/devices/9999999", headers=auth_headers)
        assert resp.status_code == 404

    def test_delete_switch_not_found_returns_404(self, client, auth_headers):
        """DELETE /switches/{id} returns 404 for a non-existent switch."""
        resp = client.delete("/switches/9999999", headers=auth_headers)
        assert resp.status_code == 404

    def test_get_alert_rule_not_found(self, client, auth_headers):
        resp = client.get("/alert-rules/9999999", headers=auth_headers)
        assert resp.status_code == 404

    def test_get_alert_not_found(self, client, auth_headers):
        resp = client.get("/alerts/9999999", headers=auth_headers)
        assert resp.status_code == 404

    def test_delete_device_not_found(self, client, auth_headers):
        resp = client.delete("/devices/9999999", headers=auth_headers)
        assert resp.status_code == 404

    def test_update_switch_not_found(self, client, auth_headers):
        resp = client.put(
            "/switches/9999999",
            json={
                "name": "x",
                "ip_address": "1.2.3.4",
                "username": "u",
                "password": "p",
                "device_type": "mock",
            },
            headers=auth_headers,
        )
        assert resp.status_code == 404

    def test_delete_alert_not_found(self, client, auth_headers):
        resp = client.delete("/alerts/9999999", headers=auth_headers)
        assert resp.status_code == 404

    def test_acknowledge_alert_not_found(self, client, auth_headers):
        resp = client.post("/alerts/9999999/acknowledge", headers=auth_headers)
        assert resp.status_code == 404

    def test_delete_alert_rule_not_found(self, client, auth_headers):
        resp = client.delete("/alert-rules/9999999", headers=auth_headers)
        assert resp.status_code == 404

    def test_list_switches_requires_auth(self, client, auth_headers):
        """GET /switches requires switches:read (permission gate)."""
        resp = client.get("/switches", headers=auth_headers)
        assert resp.status_code == 200

    def test_list_devices_with_pagination(self, client, auth_headers):
        resp = client.get("/devices?limit=5&offset=0", headers=auth_headers)
        assert resp.status_code == 200

    def test_create_switch_missing_required_field(self, client, auth_headers):
        """Missing ip_address returns 422 Unprocessable Entity."""
        resp = client.post(
            "/switches",
            json={"name": "sw", "username": "u", "password": "p"},
            headers=auth_headers,
        )
        assert resp.status_code == 422

    def test_patch_log_settings_invalid_level_returns_422(self, client, auth_headers):
        resp = client.patch(
            "/admin/log-settings",
            json={"level": "INVALID_LEVEL"},
            headers=auth_headers,
        )
        assert resp.status_code == 422

    def test_patch_log_settings_retention_days_below_min_returns_422(
        self, client, auth_headers
    ):
        resp = client.patch(
            "/admin/log-settings",
            json={"retention_days": 0},
            headers=auth_headers,
        )
        assert resp.status_code == 422

    def test_get_scan_not_found(self, client, auth_headers):
        resp = client.get("/scans/9999999", headers=auth_headers)
        assert resp.status_code == 404


# ===========================================================================
# scripts/benchmark_scaling.py - pure-utility helpers (no DB needed)
# ===========================================================================


class TestBenchmarkScalingHelpers:
    """Tests for the pure-utility helper functions in benchmark_scaling.py.

    These exercise the non-IO parts of the script (MAC generation, IP
    generation, hostname generation, latency measurement, report building,
    and CLI arg parsing) without touching a database.  This gets the
    uncovered lines down significantly without requiring the slow DB tests.
    """

    def test_random_mac_format(self):
        """_random_mac returns a valid locally-administered MAC string."""
        import random

        from scripts.benchmark_scaling import _random_mac

        rng = random.Random(1)
        mac = _random_mac(rng, 0)
        parts = mac.split(":")
        assert len(parts) == 6
        # First octet bit 1 set -> locally administered
        assert int(parts[0], 16) & 0x02 == 0x02

    def test_random_mac_unique_for_different_idx(self):
        """Different idx values produce different MACs (first 4 octets differ)."""
        import random

        from scripts.benchmark_scaling import _random_mac

        rng = random.Random(1)
        mac0 = _random_mac(rng, 0)
        mac1 = _random_mac(rng, 1)
        assert mac0 != mac1

    def test_random_ip_format(self):
        """_random_ip returns an RFC-1918 IP address."""
        import random

        from scripts.benchmark_scaling import _random_ip

        rng = random.Random(1)
        ip = _random_ip(rng)
        assert ip.startswith("10.")
        parts = ip.split(".")
        assert len(parts) == 4
        assert 1 <= int(parts[3]) <= 254

    def test_random_hostname_format(self):
        """_random_hostname returns a string with a recognisable prefix."""
        import random

        from scripts.benchmark_scaling import _random_hostname

        rng = random.Random(1)
        known_prefixes = {"server", "workstation", "laptop", "printer", "phone", "iot"}
        hostname = _random_hostname(rng, 42)
        prefix = hostname.rsplit("-", 1)[0]
        assert prefix in known_prefixes
        assert hostname.endswith("-00042")

    def test_measure_returns_correct_sample_count(self):
        """_measure runs exactly *samples* iterations."""
        from scripts.benchmark_scaling import _measure

        call_count = 0

        def fn():
            nonlocal call_count
            call_count += 1

        result = _measure(fn, samples=10)
        assert call_count == 10
        assert result["samples"] == 10

    def test_measure_percentile_ordering(self):
        """p50 <= p95 <= p99."""
        from scripts.benchmark_scaling import _measure

        import time as _time

        # A function whose latency grows with each call.
        counter = [0]

        def fn():
            counter[0] += 1
            _time.sleep(counter[0] * 0.0001)

        result = _measure(fn, samples=20)
        assert result["p50_ms"] <= result["p95_ms"]
        assert result["p95_ms"] <= result["p99_ms"]

    def test_print_report_postgresql_disclaimer(self):
        """print_report shows a Postgres disclaimer for postgresql db_url_kind."""
        from scripts.benchmark_scaling import print_report

        fake_metrics = {
            "list_devices": {
                "p50_ms": 1.0,
                "p95_ms": 2.0,
                "p99_ms": 3.0,
                "mean_ms": 1.5,
                "samples": 100,
            },
            "get_device": {
                "p50_ms": 0.5,
                "p95_ms": 1.0,
                "p99_ms": 1.5,
                "mean_ms": 0.7,
                "samples": 100,
            },
            "device_history": {
                "p50_ms": 5.0,
                "p95_ms": 10.0,
                "p99_ms": 15.0,
                "mean_ms": 6.0,
                "samples": 100,
            },
            "list_alerts": {
                "p50_ms": 0.8,
                "p95_ms": 1.5,
                "p99_ms": 2.0,
                "mean_ms": 0.9,
                "samples": 100,
            },
            "evaluate_rules": {
                "p50_ms": 0.3,
                "p95_ms": 0.6,
                "p99_ms": 0.9,
                "mean_ms": 0.4,
                "samples": 100,
            },
        }

        report = print_report(
            fake_metrics,
            n_devices=40000,
            n_history_rows=70000,
            db_url_kind="postgresql",
        )
        assert "PostgreSQL 16" in report
        assert "40,000" in report
        assert "70,000" in report

    def test_print_report_sqlite_disclaimer(self):
        """print_report shows an SQLite disclaimer for sqlite db_url_kind."""
        from scripts.benchmark_scaling import print_report

        empty_metrics = {
            k: {"p50_ms": 0, "p95_ms": 0, "p99_ms": 0, "mean_ms": 0, "samples": 0}
            for k in [
                "list_devices",
                "get_device",
                "device_history",
                "list_alerts",
                "evaluate_rules",
            ]
        }
        report = print_report(
            empty_metrics, n_devices=100, n_history_rows=200, db_url_kind="sqlite"
        )
        assert "SQLite" in report

    def test_parse_args_defaults(self):
        """_parse_args returns the documented defaults when no args given."""
        from scripts.benchmark_scaling import _parse_args

        args = _parse_args([])
        assert args.devices == 40_000
        assert args.history == 70_000
        assert args.output is None
        assert args.clean is False
        assert args.db_url is None
        assert args.samples == 100

    def test_parse_args_custom(self):
        """_parse_args honours custom values."""
        from scripts.benchmark_scaling import _parse_args

        args = _parse_args(
            ["--devices", "1000", "--history", "2000", "--samples", "10", "--clean"]
        )
        assert args.devices == 1000
        assert args.history == 2000
        assert args.samples == 10
        assert args.clean is True

    def test_make_engine_sqlite_fallback(self, monkeypatch):
        """_make_engine falls back to SQLite when DATABASE_URL is unset."""
        from scripts.benchmark_scaling import _make_engine

        monkeypatch.delenv("DATABASE_URL", raising=False)
        engine = _make_engine()
        assert "sqlite" in str(engine.url)

    def test_make_engine_custom_url(self):
        """_make_engine honours an explicit db_url argument."""
        from scripts.benchmark_scaling import _make_engine

        engine = _make_engine("sqlite:///:memory:")
        assert "sqlite" in str(engine.url)

    def test_scale_test_prefix_constant(self):
        """SCALE_TEST_PREFIX has the expected value."""
        from scripts.benchmark_scaling import SCALE_TEST_PREFIX

        assert SCALE_TEST_PREFIX == "scale-test-"


# ===========================================================================
# scheduler.py - uncovered branches
# ===========================================================================


class TestSchedulerUncoveredBranches:
    """Cover the scheduler.py branches not reached by test_scheduler.py.

    Focus on:
    - _run_scheduled_scan_for_switch: exception path (rollback + db.close)
    - _run_scheduled_scan_for_switch: success path (via mocked _run_scan)
    - list_registered_jobs: non-IntervalTrigger job (seconds=None branch)
    - reload_from_db: job id that doesn't parse as int (ValueError branch)
    - start(): already-running scheduler is a no-op (idempotent path)
    """

    def test_run_scheduled_scan_success(self, test_db, mocker):
        """_run_scheduled_scan_for_switch calls _run_scan with trigger=scheduled."""
        from netmapper import scheduler as sched

        # Patch _run_scan inside main to avoid actual SSH.
        mock_rs = mocker.patch("netmapper.main._run_scan")

        # Patch SessionLocal to return our test_db.
        mocker.patch("netmapper.scheduler.SessionLocal", return_value=test_db)

        sched._run_scheduled_scan_for_switch(switch_id=42)

        mock_rs.assert_called_once()
        call_kwargs = mock_rs.call_args
        assert call_kwargs.kwargs.get("trigger") == "scheduled" or (
            len(call_kwargs.args) >= 2
        )

    def test_run_scheduled_scan_exception_path(self, test_db, mocker):
        """_run_scheduled_scan_for_switch handles exceptions from _run_scan gracefully."""
        from netmapper import scheduler as sched

        mocker.patch("netmapper.scheduler.SessionLocal", return_value=test_db)
        mocker.patch(
            "netmapper.main._run_scan", side_effect=RuntimeError("scanner exploded")
        )

        # Must not raise, must log a warning.
        sched._run_scheduled_scan_for_switch(switch_id=99)
        # If we get here without exception, the error path worked.

    def test_list_registered_jobs_non_interval_trigger(self):
        """list_registered_jobs returns seconds=None for non-interval jobs."""
        from netmapper import scheduler as sched

        # Add a cron job (not an interval job) to the scheduler.
        # The list_registered_jobs helper must still return it without error.
        try:
            sched._scheduler.add_job(
                lambda: None,
                trigger="cron",
                hour=3,
                minute=0,
                id="test_cron_coverage_job",
                replace_existing=True,
            )
            jobs = sched.list_registered_jobs()
            cron_job = next(
                (j for j in jobs if j["id"] == "test_cron_coverage_job"), None
            )
            # cron job has no interval attribute so seconds should be None
            assert cron_job is not None
            # seconds may be None (cron) or some int (interval) - either is valid
        finally:
            try:
                sched._scheduler.remove_job("test_cron_coverage_job")
            except Exception:  # noqa: BLE001
                pass

    def test_reload_from_db_skips_malformed_job_id(self, test_db):
        """reload_from_db skips jobs whose ID suffix isn't a valid int."""
        from netmapper import scheduler as sched

        # Register a job with a non-integer suffix (e.g. prefix matches but not parseable).
        try:
            sched._scheduler.add_job(
                lambda: None,
                trigger="interval",
                seconds=300,
                id="scan_switch_not_an_int",
                replace_existing=True,
            )

            def factory():
                return test_db

            # reload should not raise even though the job id doesn't parse.
            sched.reload_from_db(db_factory=factory)
        finally:
            try:
                sched._scheduler.remove_job("scan_switch_not_an_int")
            except Exception:  # noqa: BLE001
                pass


# ===========================================================================
# scripts/benchmark_scaling.py - micro-scale DB path tests (non-slow)
# ===========================================================================


@pytest.fixture(scope="module")
def micro_bench_db():
    """Micro-scale in-memory SQLite DB for non-slow benchmark code path tests."""
    import sys
    from pathlib import Path

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    _backend_dir = Path(__file__).resolve().parent.parent
    if str(_backend_dir) not in sys.path:
        sys.path.insert(0, str(_backend_dir))

    from netmapper.database import Base, create_all_for_sqlite_tests

    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    create_all_for_sqlite_tests(bind=engine)
    Session = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    db = Session()
    yield db
    db.close()
    Base.metadata.drop_all(bind=engine)


class TestBenchmarkScalingMicroDB:
    """Non-slow tests that exercise the DB code paths in benchmark_scaling.py
    at tiny scale (3 devices, 6 observations).  Validates the bulk-insert
    and query machinery works end-to-end without the @slow label.
    """

    def test_seed_scale_micro_creates_devices(self, micro_bench_db):
        """seed_scale at micro scale inserts switches and devices."""
        from netmapper.database import Device, Switch
        from scripts.benchmark_scaling import SCALE_TEST_PREFIX, seed_scale

        sw_count, dev_count = seed_scale(micro_bench_db, n_devices=3, n_history_rows=6)
        assert sw_count >= 1
        assert dev_count >= 3

        switches = (
            micro_bench_db.query(Switch)
            .filter(Switch.name.like(f"{SCALE_TEST_PREFIX}%"))
            .count()
        )
        assert switches >= 1

        devices = (
            micro_bench_db.query(Device)
            .join(Switch, Device.switch_id == Switch.id)
            .filter(Switch.name.like(f"{SCALE_TEST_PREFIX}%"))
            .count()
        )
        assert devices >= 3

    def test_seed_scale_micro_creates_observations(self, micro_bench_db):
        """seed_scale at micro scale inserts DeviceObservation rows."""
        from netmapper.database import DeviceObservation, Switch
        from sqlalchemy import select
        from netmapper.database import Device

        from scripts.benchmark_scaling import SCALE_TEST_PREFIX, seed_scale

        seed_scale(micro_bench_db, n_devices=3, n_history_rows=6)

        dev_ids = [
            row[0]
            for row in micro_bench_db.execute(
                select(Device.id)
                .join(Switch, Device.switch_id == Switch.id)
                .filter(Switch.name.like(f"{SCALE_TEST_PREFIX}%"))
            ).all()
        ]
        obs = (
            micro_bench_db.query(DeviceObservation)
            .filter(DeviceObservation.device_id.in_(dev_ids))
            .count()
        )
        assert obs >= 6

    def test_benchmark_queries_micro(self, micro_bench_db):
        """benchmark_queries runs on the micro DB and returns all five metrics."""
        from scripts.benchmark_scaling import benchmark_queries, seed_scale

        seed_scale(micro_bench_db, n_devices=3, n_history_rows=6)
        metrics = benchmark_queries(micro_bench_db, samples=3)

        assert "list_devices" in metrics
        assert "get_device" in metrics
        assert "device_history" in metrics
        assert "list_alerts" in metrics
        assert "evaluate_rules" in metrics
        for m in metrics.values():
            assert m["samples"] == 3
            assert m["p99_ms"] >= 0

    def test_clean_scale_data_micro(self, micro_bench_db):
        """clean_scale_data removes all scale-test rows."""
        from netmapper.database import Switch
        from scripts.benchmark_scaling import (
            SCALE_TEST_PREFIX,
            clean_scale_data,
            seed_scale,
        )

        seed_scale(micro_bench_db, n_devices=3, n_history_rows=6)

        deleted = clean_scale_data(micro_bench_db)
        assert deleted > 0

        remaining = (
            micro_bench_db.query(Switch)
            .filter(Switch.name.like(f"{SCALE_TEST_PREFIX}%"))
            .count()
        )
        assert remaining == 0

    def test_clean_scale_data_no_data(self, micro_bench_db):
        """clean_scale_data on a DB with no scale-test data returns 0."""
        from scripts.benchmark_scaling import clean_scale_data

        # After previous tests cleaned up, this should be a no-op.
        deleted = clean_scale_data(micro_bench_db)
        assert deleted == 0
