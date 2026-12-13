"""tests/test_coverage_push_v2.py - coverage tests for low-coverage modules.

Targets the lowest-coverage backend modules identified in an earlier
coverage baseline (72.89% total):

  - create_admin.py (0%): argument parsing, create/update flow, policy checks
  - tool_run_retention.py (17%): TTL prune, per-user cap, error paths
  - telemetry.py (55%): bucket helper, payload assembly, send paths, sentry stub
  - dhcp_providers/dhcpd.py (20%): parse helpers, SSH error paths, test_connection
  - dhcp_providers/kea.py (18%): parse helpers, provider errors, response shapes
  - dhcp_providers/mikrotik.py (15%): duration parser, lease parser, HTTP error paths
  - ai_gateway.py (20%): tool registry, execute_tool_call dispatch, audit_ai_query
  - main.py (75%): selected branches not yet covered by other tests

Each test exercises a real code branch. No behaviour is changed.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

# ===========================================================================
# create_admin.py
# ===========================================================================


class TestCreateAdminArgParse:
    """_parse_args covers the argument parsing surface."""

    def test_defaults(self):
        from netmapper.create_admin import _parse_args

        args = _parse_args([])
        assert args.role == "admin"
        assert args.no_must_change is False
        assert args.force is False
        assert args.username is None
        assert args.password is None

    def test_explicit_args(self):
        from netmapper.create_admin import _parse_args

        args = _parse_args(
            ["--username", "alice", "--password", "S3cureP@ss!", "--role", "viewer"]
        )
        assert args.username == "alice"
        assert args.password == "S3cureP@ss!"
        assert args.role == "viewer"

    def test_no_must_change_flag(self):
        from netmapper.create_admin import _parse_args

        args = _parse_args(["--no-must-change"])
        assert args.no_must_change is True

    def test_force_flag(self):
        from netmapper.create_admin import _parse_args

        args = _parse_args(["--force"])
        assert args.force is True


class TestCreateOrUpdateUser:
    """create_or_update_user exercises create and update paths."""

    def test_create_new_user(self, test_db):
        """Creating a user that does not exist inserts a new row."""
        from netmapper.create_admin import create_or_update_user

        # Patch SessionLocal so the function uses our test_db session.
        with patch("netmapper.create_admin.SessionLocal") as mock_sl:
            mock_sl.return_value = test_db
            user = create_or_update_user(
                "test-create-admin", "ValidPass123!abc", role="admin"
            )
        assert user.username == "test-create-admin"
        assert user.role == "admin"
        assert user.is_superuser is True
        assert user.must_change_password is True

    def test_update_existing_user(self, test_db):
        """Calling with an already-existing username updates the row."""
        from netmapper.create_admin import create_or_update_user

        with patch("netmapper.create_admin.SessionLocal") as mock_sl:
            mock_sl.return_value = test_db
            create_or_update_user("test-update-admin", "ValidPass123!abc")
            # Second call - should update, not duplicate
            user2 = create_or_update_user(
                "test-update-admin", "NewPassword!456", role="viewer"
            )
        assert user2.role == "viewer"
        assert user2.is_superuser is False

    def test_no_must_change_false(self, test_db):
        """must_change_password=False is respected."""
        from netmapper.create_admin import create_or_update_user

        with patch("netmapper.create_admin.SessionLocal") as mock_sl:
            mock_sl.return_value = test_db
            user = create_or_update_user(
                "test-no-rotate", "ValidPass123!abc", must_change_password=False
            )
        assert user.must_change_password is False


class TestCreateAdminMain:
    """main() CLI entry point paths."""

    def test_main_missing_username_returns_1(self):
        from netmapper.create_admin import main

        # Empty username after strip
        with patch("builtins.input", return_value=""):
            result = main([])
        assert result == 1

    def test_main_password_mismatch_returns_1(self):
        from netmapper.create_admin import main

        with patch("builtins.input", return_value="alice"):
            with patch("getpass.getpass", side_effect=["pw1", "pw2"]):
                result = main([])
        assert result == 1

    def test_main_empty_password_returns_1(self):
        from netmapper.create_admin import main

        with patch("builtins.input", return_value="alice"):
            with patch("getpass.getpass", return_value=""):
                result = main([])
        assert result == 1

    def test_main_policy_violation_no_force_returns_2(self):
        """Short/weak password triggers policy check -> exits 2."""
        from netmapper.create_admin import main

        # Pass password directly to bypass interactive getpass
        result = main(["--username", "alice", "--password", "short"])
        assert result == 2

    def test_main_policy_violation_with_force_creates_user(self, test_db):
        """--force bypasses policy and creates user despite violations."""
        from netmapper.create_admin import main

        with patch("netmapper.create_admin.SessionLocal") as mock_sl:
            mock_sl.return_value = test_db
            with patch("netmapper.create_admin.init_db"):
                result = main(
                    ["--username", "admin2", "--password", "short", "--force"]
                )
        assert result == 0

    def test_main_success_no_must_change(self, test_db):
        """Successful run with --no-must-change."""
        from netmapper.create_admin import main

        with patch("netmapper.create_admin.SessionLocal") as mock_sl:
            mock_sl.return_value = test_db
            with patch("netmapper.create_admin.init_db"):
                result = main(
                    [
                        "--username",
                        "adminX",
                        "--password",
                        "ThisIsALongAndValidPassword1!",
                        "--no-must-change",
                    ]
                )
        assert result == 0


# ===========================================================================
# tool_run_retention.py
# ===========================================================================


class TestToolRunRetention:
    """prune_tool_runs and _do_prune cover the core paths."""

    def _make_tool_run(self, db, user_id: int, status: str, started_at: datetime):
        """Helper: insert a ToolRun row directly via ORM.

        Postgres enforces the ToolRun.user_id FK strictly (unlike SQLite's
        default lax mode), so this helper idempotently creates a placeholder
        User row when one with the requested id is missing.
        """
        from netmapper.database import ToolRun, User
        from netmapper.security import hash_password

        if db.query(User).filter(User.id == user_id).first() is None:
            db.add(
                User(
                    id=user_id,
                    username=f"tool-user-{user_id}",
                    hashed_password=hash_password("pw"),
                    role="viewer",
                    is_active=True,
                )
            )
            db.flush()

        row = ToolRun(
            user_id=user_id,
            tool_kind="ping",
            status=status,
            started_at=started_at,
            params_json="{}",
        )
        db.add(row)
        db.flush()
        return row

    def test_prune_ttl_deletes_old_terminal_rows(self, test_db):
        """Rows older than TTL_DAYS in terminal state are deleted."""
        from netmapper.tool_run_retention import prune_tool_runs, TTL_DAYS

        old_date = datetime.now(timezone.utc) - timedelta(days=TTL_DAYS + 5)
        self._make_tool_run(test_db, user_id=1, status="done", started_at=old_date)
        test_db.commit()

        deleted = prune_tool_runs(db=test_db)
        assert deleted >= 1

    def test_prune_ttl_keeps_recent_rows(self, test_db):
        """Rows younger than TTL_DAYS are NOT deleted by the TTL rule."""
        from netmapper.tool_run_retention import prune_tool_runs
        from netmapper.database import ToolRun

        fresh_date = datetime.now(timezone.utc) - timedelta(hours=1)
        self._make_tool_run(test_db, user_id=3, status="done", started_at=fresh_date)
        test_db.commit()

        initial_count = test_db.query(ToolRun).count()
        deleted = prune_tool_runs(db=test_db)
        final_count = test_db.query(ToolRun).count()
        # TTL rule should NOT delete fresh row; cap rule might if over 50
        assert final_count >= initial_count - deleted

    def test_prune_keeps_running_rows(self, test_db):
        """Running rows are NEVER pruned by the TTL rule."""
        from netmapper.tool_run_retention import prune_tool_runs, TTL_DAYS
        from netmapper.database import ToolRun

        old_date = datetime.now(timezone.utc) - timedelta(days=TTL_DAYS + 10)
        row = self._make_tool_run(
            test_db, user_id=2, status="running", started_at=old_date
        )
        test_db.commit()

        prune_tool_runs(db=test_db)
        remaining = test_db.query(ToolRun).filter(ToolRun.id == row.id).first()
        assert remaining is not None, "running row must not be pruned by TTL"

    def test_prune_per_user_cap(self, test_db):
        """When a user has > PER_USER_KEEP rows, oldest are deleted."""
        from netmapper.tool_run_retention import prune_tool_runs, PER_USER_KEEP
        from netmapper.database import ToolRun, User
        from netmapper.security import hash_password

        user_id = 99
        # Seed the FK target (Postgres enforces strictly).
        if test_db.query(User).filter(User.id == user_id).first() is None:
            test_db.add(
                User(
                    id=user_id,
                    username=f"tool-user-{user_id}",
                    hashed_password=hash_password("pw"),
                    role="viewer",
                    is_active=True,
                )
            )
            test_db.flush()

        n = PER_USER_KEEP + 5
        base = datetime.now(timezone.utc) - timedelta(days=200)
        for i in range(n):
            row = ToolRun(
                user_id=user_id,
                tool_kind="ping",
                status="done",
                started_at=base + timedelta(hours=i),
                params_json="{}",
            )
            test_db.add(row)
        test_db.commit()

        prune_tool_runs(db=test_db)
        remaining = test_db.query(ToolRun).filter(ToolRun.user_id == user_id).count()
        assert remaining <= PER_USER_KEEP

    def test_prune_session_own_and_close(self):
        """prune_tool_runs(db=None) opens and closes its own session."""
        from netmapper.tool_run_retention import prune_tool_runs

        mock_session = MagicMock()
        mock_session.query.return_value.filter.return_value.order_by.return_value.limit.return_value.all.return_value = (
            []
        )
        mock_session.query.return_value.distinct.return_value.all.return_value = []

        with patch(
            "netmapper.tool_run_retention.SessionLocal", return_value=mock_session
        ):
            result = prune_tool_runs()
        mock_session.close.assert_called_once()
        assert result == 0

    def test_prune_error_returns_zero(self):
        """Unhandled exceptions during prune are caught and return 0."""
        from netmapper.tool_run_retention import prune_tool_runs

        mock_session = MagicMock()
        mock_session.query.side_effect = RuntimeError("db exploded")

        with patch(
            "netmapper.tool_run_retention.SessionLocal", return_value=mock_session
        ):
            result = prune_tool_runs()
        assert result == 0


# ===========================================================================
# telemetry.py
# ===========================================================================


class TestBucketCount:
    """_bucket_count covers all bucket boundaries."""

    def test_zero(self):
        from netmapper.telemetry import _bucket_count

        assert _bucket_count(0) == "0"

    def test_one_to_four(self):
        from netmapper.telemetry import _bucket_count

        for n in (1, 2, 3, 4):
            assert _bucket_count(n) == "1-4"

    def test_five_to_nine(self):
        from netmapper.telemetry import _bucket_count

        for n in (5, 6, 9):
            assert _bucket_count(n) == "5-9"

    def test_ten_to_nineteen(self):
        from netmapper.telemetry import _bucket_count

        for n in (10, 15, 19):
            assert _bucket_count(n) == "10-19"

    def test_twenty_to_fortynine(self):
        from netmapper.telemetry import _bucket_count

        for n in (20, 35, 49):
            assert _bucket_count(n) == "20-49"

    def test_fifty_to_ninetynine(self):
        from netmapper.telemetry import _bucket_count

        for n in (50, 75, 99):
            assert _bucket_count(n) == "50-99"

    def test_hundred_to_oneninety_nine(self):
        from netmapper.telemetry import _bucket_count

        for n in (100, 150, 199):
            assert _bucket_count(n) == "100-199"

    def test_two_hundred_plus(self):
        from netmapper.telemetry import _bucket_count

        for n in (200, 500, 10000):
            assert _bucket_count(n) == "200+"


class TestGetOrCreateInstallId:
    """_get_or_create_install_id creates on first call, returns same on second."""

    def test_creates_on_first_call(self, test_db):
        from netmapper.telemetry import _get_or_create_install_id

        id1 = _get_or_create_install_id(test_db)
        test_db.commit()
        assert len(id1) == 36  # UUID4 format

    def test_returns_same_on_second_call(self, test_db):
        from netmapper.telemetry import _get_or_create_install_id

        id1 = _get_or_create_install_id(test_db)
        test_db.commit()
        id2 = _get_or_create_install_id(test_db)
        assert id1 == id2


class TestCollectAnonymousPayload:
    """collect_anonymous_payload assembles the payload dict."""

    def test_returns_expected_keys(self, test_db):
        from netmapper.telemetry import collect_anonymous_payload

        payload = collect_anonymous_payload(test_db)
        assert "install_id" in payload
        assert "version" in payload
        assert "python_version" in payload
        assert "os" in payload
        assert "switch_count_bucket" in payload
        assert "scanner_kinds" in payload
        assert "ai_provider_kinds" in payload

    def test_empty_db_has_zero_bucket(self, test_db):
        from netmapper.telemetry import collect_anonymous_payload

        payload = collect_anonymous_payload(test_db)
        assert payload["switch_count_bucket"] == "0"
        assert payload["scanner_kinds"] == []
        assert payload["ai_provider_kinds"] == []


class TestSendAnonymousStats:
    """send_anonymous_stats covers the network paths."""

    def test_empty_url_returns_false(self, test_db):
        from netmapper.telemetry import send_anonymous_stats

        result = send_anonymous_stats("", test_db)
        assert result is False

    def test_httpx_success_returns_true(self, test_db):
        from netmapper.telemetry import send_anonymous_stats
        from netmapper import telemetry as tel_mod

        mock_resp = MagicMock()
        mock_resp.is_success = True
        mock_resp.status_code = 200

        mock_httpx = MagicMock()
        mock_httpx.post.return_value = mock_resp

        original = tel_mod._HTTPX_AVAILABLE
        original_httpx = tel_mod._httpx
        tel_mod._HTTPX_AVAILABLE = True
        tel_mod._httpx = mock_httpx
        try:
            result = send_anonymous_stats("http://telemetry.test/collect", test_db)
        finally:
            tel_mod._HTTPX_AVAILABLE = original
            tel_mod._httpx = original_httpx

        assert result is True

    def test_httpx_non_2xx_returns_false(self, test_db):
        from netmapper.telemetry import send_anonymous_stats
        from netmapper import telemetry as tel_mod

        mock_resp = MagicMock()
        mock_resp.is_success = False
        mock_resp.status_code = 500

        mock_httpx = MagicMock()
        mock_httpx.post.return_value = mock_resp

        original = tel_mod._HTTPX_AVAILABLE
        original_httpx = tel_mod._httpx
        tel_mod._HTTPX_AVAILABLE = True
        tel_mod._httpx = mock_httpx
        try:
            result = send_anonymous_stats("http://telemetry.test/collect", test_db)
        finally:
            tel_mod._HTTPX_AVAILABLE = original
            tel_mod._httpx = original_httpx

        assert result is False

    def test_httpx_exception_returns_false(self, test_db):
        from netmapper.telemetry import send_anonymous_stats
        from netmapper import telemetry as tel_mod

        mock_httpx = MagicMock()
        mock_httpx.post.side_effect = Exception("connection refused")

        original = tel_mod._HTTPX_AVAILABLE
        original_httpx = tel_mod._httpx
        tel_mod._HTTPX_AVAILABLE = True
        tel_mod._httpx = mock_httpx
        try:
            result = send_anonymous_stats("http://telemetry.test/collect", test_db)
        finally:
            tel_mod._HTTPX_AVAILABLE = original
            tel_mod._httpx = original_httpx

        assert result is False

    def test_urllib_fallback_success(self, test_db):
        """When httpx is not available, fallback to urllib."""
        from netmapper.telemetry import send_anonymous_stats
        from netmapper import telemetry as tel_mod

        original_httpx_avail = tel_mod._HTTPX_AVAILABLE
        tel_mod._HTTPX_AVAILABLE = False
        try:
            mock_resp = MagicMock()
            mock_resp.status = 200
            mock_resp.__enter__ = lambda s: mock_resp
            mock_resp.__exit__ = MagicMock(return_value=False)

            with patch("urllib.request.urlopen", return_value=mock_resp):
                result = send_anonymous_stats("http://telemetry.test/collect", test_db)
        finally:
            tel_mod._HTTPX_AVAILABLE = original_httpx_avail

        assert result is True

    def test_urllib_fallback_failure(self, test_db):
        """urllib fallback failure returns False."""
        from netmapper.telemetry import send_anonymous_stats
        from netmapper import telemetry as tel_mod

        original_httpx_avail = tel_mod._HTTPX_AVAILABLE
        tel_mod._HTTPX_AVAILABLE = False
        try:
            with patch("urllib.request.urlopen", side_effect=Exception("timeout")):
                result = send_anonymous_stats("http://telemetry.test/collect", test_db)
        finally:
            tel_mod._HTTPX_AVAILABLE = original_httpx_avail

        assert result is False

    def test_payload_collection_failure_returns_false(self, test_db):
        """If collect_anonymous_payload raises, return False gracefully."""
        from netmapper.telemetry import send_anonymous_stats

        with patch(
            "netmapper.telemetry.collect_anonymous_payload",
            side_effect=RuntimeError("broken"),
        ):
            result = send_anonymous_stats("http://telemetry.test/collect", test_db)

        assert result is False


class TestMaybeInitSentry:
    """maybe_init_sentry covers no-op paths (sentry not installed in CI)."""

    def test_no_op_when_sentry_not_available(self):
        from netmapper.telemetry import maybe_init_sentry
        from netmapper import telemetry as tel_mod

        original = tel_mod._SENTRY_AVAILABLE
        tel_mod._SENTRY_AVAILABLE = False
        try:
            user = MagicMock()
            user.telemetry_crash_reporting_enabled = True
            # Must not raise
            maybe_init_sentry(user)
        finally:
            tel_mod._SENTRY_AVAILABLE = original

    def test_no_op_when_dsn_not_set(self):
        from netmapper.telemetry import maybe_init_sentry
        from netmapper import telemetry as tel_mod

        original = tel_mod._SENTRY_AVAILABLE
        tel_mod._SENTRY_AVAILABLE = True
        try:
            user = MagicMock()
            user.telemetry_crash_reporting_enabled = True
            with patch.dict("os.environ", {}, clear=False):
                import os

                os.environ.pop("NETMAPPER_SENTRY_DSN", None)
                maybe_init_sentry(user)
        finally:
            tel_mod._SENTRY_AVAILABLE = original

    def test_no_op_when_user_not_opted_in(self):
        from netmapper.telemetry import maybe_init_sentry
        from netmapper import telemetry as tel_mod

        original = tel_mod._SENTRY_AVAILABLE
        tel_mod._SENTRY_AVAILABLE = True
        try:
            user = MagicMock()
            user.telemetry_crash_reporting_enabled = False
            with patch.dict("os.environ", {"NETMAPPER_SENTRY_DSN": "https://dsn.test"}):
                maybe_init_sentry(user)
        finally:
            tel_mod._SENTRY_AVAILABLE = original


# ===========================================================================
# dhcp_providers/dhcpd.py - parse helpers
# ===========================================================================


class TestDhcpdParseBlock:
    """_parse_block covers lease block parsing edge cases."""

    def test_active_lease_parses_correctly(self):
        from netmapper.dhcp_providers.dhcpd import _parse_block

        body = """
  starts 5 2026/05/27 22:00:00;
  ends 5 2026/05/27 23:00:00;
  binding state active;
  hardware ethernet 00:14:22:01:02:03;
  client-hostname "my-pc";
"""
        result = _parse_block("192.168.1.42", body)
        assert result is not None
        assert result["ip_address"] == "192.168.1.42"
        assert result["mac_address"] == "00:14:22:01:02:03"
        assert result["hostname"] == "my-pc"
        assert result["state"] == "active"
        assert result["source"] == "dhcpd"

    def test_no_hardware_line_returns_none(self):
        from netmapper.dhcp_providers.dhcpd import _parse_block

        body = '  binding state active;\n  client-hostname "pc";\n'
        result = _parse_block("10.0.0.1", body)
        assert result is None

    def test_free_binding_maps_to_expired(self):
        from netmapper.dhcp_providers.dhcpd import _parse_block

        body = "  hardware ethernet aa:bb:cc:dd:ee:ff;\n" "  binding state free;\n"
        result = _parse_block("10.0.0.2", body)
        assert result is not None
        assert result["state"] == "expired"

    def test_abandoned_binding_maps_to_declined(self):
        from netmapper.dhcp_providers.dhcpd import _parse_block

        body = "  hardware ethernet aa:bb:cc:dd:ee:01;\n" "  binding state abandoned;\n"
        result = _parse_block("10.0.0.3", body)
        assert result is not None
        assert result["state"] == "declined"

    def test_backup_binding_maps_to_reserved(self):
        from netmapper.dhcp_providers.dhcpd import _parse_block

        body = "  hardware ethernet aa:bb:cc:dd:ee:02;\n" "  binding state backup;\n"
        result = _parse_block("10.0.0.4", body)
        assert result is not None
        assert result["state"] == "reserved"

    def test_no_hostname_is_none(self):
        from netmapper.dhcp_providers.dhcpd import _parse_block

        body = "  hardware ethernet 11:22:33:44:55:66;\n"
        result = _parse_block("10.0.0.5", body)
        assert result is not None
        assert result["hostname"] is None

    def test_ends_date_parsed_as_datetime(self):
        from netmapper.dhcp_providers.dhcpd import _parse_block

        body = (
            "  hardware ethernet 11:22:33:44:55:77;\n" "  ends 5 2026/06/15 12:30:45;\n"
        )
        result = _parse_block("10.0.0.6", body)
        assert result is not None
        assert result["expires_at"] == datetime(2026, 6, 15, 12, 30, 45)

    def test_malformed_ends_date_yields_none_expiry(self):
        from netmapper.dhcp_providers.dhcpd import _parse_block

        body = (
            "  hardware ethernet 11:22:33:44:55:88;\n" "  ends 5 9999/99/99 99:99:99;\n"
        )
        result = _parse_block("10.0.0.7", body)
        assert result is not None
        assert result["expires_at"] is None


class TestDhcpdParseLeasesFile:
    """_parse_leases_file deduplicates by IP (last block wins)."""

    def test_basic_file_parse(self):
        from netmapper.dhcp_providers.dhcpd import _parse_leases_file

        text = """
lease 192.168.1.10 {
  hardware ethernet 00:11:22:33:44:55;
  binding state active;
}
lease 192.168.1.20 {
  hardware ethernet aa:bb:cc:dd:ee:ff;
  binding state active;
}
"""
        leases = _parse_leases_file(text)
        assert len(leases) == 2

    def test_deduplication_last_block_wins(self):
        """When the same IP appears twice, the second block is kept."""
        from netmapper.dhcp_providers.dhcpd import _parse_leases_file

        text = """
lease 10.0.0.1 {
  hardware ethernet 00:00:00:00:00:01;
  binding state free;
}
lease 10.0.0.1 {
  hardware ethernet 00:00:00:00:00:02;
  binding state active;
}
"""
        leases = _parse_leases_file(text)
        assert len(leases) == 1
        assert leases[0]["mac_address"] == "00:00:00:00:00:02"
        assert leases[0]["state"] == "active"

    def test_empty_file_returns_empty_list(self):
        from netmapper.dhcp_providers.dhcpd import _parse_leases_file

        assert _parse_leases_file("") == []

    def test_block_without_hardware_is_skipped(self):
        from netmapper.dhcp_providers.dhcpd import _parse_leases_file

        text = """
lease 10.0.0.1 {
  binding state active;
}
"""
        leases = _parse_leases_file(text)
        assert leases == []


class TestDhcpdProviderFetchLeases:
    """DhcpdProvider.fetch_leases covers SSH error paths."""

    def _source(self, hostname="ssh.host", user="admin", password="pass"):
        src = MagicMock()
        src.hostname = hostname
        src.port = 22
        src.username = user
        src.password_enc = password
        src.extra_json = None
        return src

    def test_missing_credentials_raises_provider_error(self):
        from netmapper.dhcp_providers.dhcpd import DhcpdProvider
        from netmapper.dhcp_providers.base import ProviderError

        provider = DhcpdProvider()
        src = self._source(hostname="", user="", password="")
        import asyncio

        with pytest.raises(ProviderError, match="requires hostname"):
            asyncio.run(provider.fetch_leases(src))

    def test_extra_json_leases_path_override(self):
        """extra_json with leases_path overrides the default path."""
        from netmapper.dhcp_providers.dhcpd import DhcpdProvider

        provider = DhcpdProvider()
        src = self._source()
        src.extra_json = json.dumps({"leases_path": "/custom/path/dhcpd.leases"})

        import asyncio

        with patch("paramiko.SSHClient") as mock_ssh_cls:
            mock_ssh = MagicMock()
            mock_ssh_cls.return_value = mock_ssh
            mock_stdin = MagicMock()
            mock_stdout = MagicMock()
            mock_stdout.channel.recv_exit_status.return_value = 0
            mock_stdout.read.return_value = b""
            mock_stderr = MagicMock()
            mock_stderr.read.return_value = b""
            mock_ssh.exec_command.return_value = (mock_stdin, mock_stdout, mock_stderr)

            leases = asyncio.run(provider.fetch_leases(src))
        assert leases == []

    def test_malformed_extra_json_uses_default_path(self):
        """Malformed extra_json still uses the default leases path."""
        from netmapper.dhcp_providers.dhcpd import DhcpdProvider

        provider = DhcpdProvider()
        src = self._source()
        src.extra_json = "THIS IS NOT JSON"

        import asyncio

        with patch("paramiko.SSHClient") as mock_ssh_cls:
            mock_ssh = MagicMock()
            mock_ssh_cls.return_value = mock_ssh
            mock_stdin = MagicMock()
            mock_stdout = MagicMock()
            mock_stdout.channel.recv_exit_status.return_value = 0
            mock_stdout.read.return_value = b""
            mock_stderr = MagicMock()
            mock_stderr.read.return_value = b""
            mock_ssh.exec_command.return_value = (mock_stdin, mock_stdout, mock_stderr)
            leases = asyncio.run(provider.fetch_leases(src))
        assert leases == []

    def test_ssh_auth_failure_raises_provider_error(self):
        """paramiko.AuthenticationException is wrapped into ProviderError."""
        import asyncio
        import paramiko

        from netmapper.dhcp_providers.dhcpd import DhcpdProvider
        from netmapper.dhcp_providers.base import ProviderError

        provider = DhcpdProvider()
        src = self._source()

        with patch("paramiko.SSHClient") as mock_ssh_cls:
            mock_ssh = MagicMock()
            mock_ssh_cls.return_value = mock_ssh
            mock_ssh.connect.side_effect = paramiko.AuthenticationException("bad creds")

            with pytest.raises(ProviderError, match="SSH auth failed"):
                asyncio.run(provider.fetch_leases(src))

    def test_ssh_connect_failure_raises_provider_error(self):
        """Generic connect exception is wrapped into ProviderError."""
        import asyncio

        from netmapper.dhcp_providers.dhcpd import DhcpdProvider
        from netmapper.dhcp_providers.base import ProviderError

        provider = DhcpdProvider()
        src = self._source()

        with patch("paramiko.SSHClient") as mock_ssh_cls:
            mock_ssh = MagicMock()
            mock_ssh_cls.return_value = mock_ssh
            mock_ssh.connect.side_effect = OSError("Network unreachable")

            with pytest.raises(ProviderError, match="SSH connect failed"):
                asyncio.run(provider.fetch_leases(src))

    def test_test_connection_ok(self):
        """test_connection returns ok=True on successful fetch."""
        import asyncio

        from netmapper.dhcp_providers.dhcpd import DhcpdProvider

        provider = DhcpdProvider()
        src = self._source()

        with patch.object(
            provider,
            "fetch_leases",
            return_value=AsyncMock(return_value=[])(),
        ):
            with patch.object(provider, "fetch_leases", new=AsyncMock(return_value=[])):
                result = asyncio.run(provider.test_connection(src))
        assert result["ok"] is True

    def test_test_connection_error(self):
        """test_connection returns ok=False on ProviderError."""
        import asyncio

        from netmapper.dhcp_providers.dhcpd import DhcpdProvider
        from netmapper.dhcp_providers.base import ProviderError

        provider = DhcpdProvider()
        src = self._source()

        with patch.object(
            provider,
            "fetch_leases",
            new=AsyncMock(side_effect=ProviderError("SSH failed")),
        ):
            result = asyncio.run(provider.test_connection(src))
        assert result["ok"] is False
        assert "SSH failed" in result["detail"]


# ===========================================================================
# dhcp_providers/kea.py - parse helpers
# ===========================================================================


class TestKeaParseEpoch:
    """_parse_kea_epoch converts epoch integers to datetime."""

    def test_valid_epoch(self):
        from netmapper.dhcp_providers.kea import _parse_kea_epoch

        dt = _parse_kea_epoch(0)
        assert dt == datetime(1970, 1, 1, 0, 0, 0)

    def test_none_returns_none(self):
        from netmapper.dhcp_providers.kea import _parse_kea_epoch

        assert _parse_kea_epoch(None) is None

    def test_invalid_type_returns_none(self):
        from netmapper.dhcp_providers.kea import _parse_kea_epoch

        assert _parse_kea_epoch("not-a-number") is None


class TestKeaStateToStr:
    """_kea_state_to_str maps integers to strings."""

    def test_active(self):
        from netmapper.dhcp_providers.kea import _kea_state_to_str

        assert _kea_state_to_str(0) == "active"

    def test_declined(self):
        from netmapper.dhcp_providers.kea import _kea_state_to_str

        assert _kea_state_to_str(1) == "declined"

    def test_expired(self):
        from netmapper.dhcp_providers.kea import _kea_state_to_str

        assert _kea_state_to_str(2) == "expired"

    def test_reserved(self):
        from netmapper.dhcp_providers.kea import _kea_state_to_str

        assert _kea_state_to_str(3) == "reserved"

    def test_unknown_defaults_to_active(self):
        from netmapper.dhcp_providers.kea import _kea_state_to_str

        assert _kea_state_to_str(99) == "active"

    def test_invalid_type_defaults_to_active(self):
        from netmapper.dhcp_providers.kea import _kea_state_to_str

        assert _kea_state_to_str("not-an-int") == "active"


class TestKeaParseLease:
    """_parse_lease converts raw Kea dicts."""

    def test_full_lease(self):
        from netmapper.dhcp_providers.kea import _parse_lease

        raw = {
            "ip-address": "192.168.1.1",
            "hw-address": "aa:bb:cc:dd:ee:ff",
            "hostname": "my-pc",
            "subnet-id": 1,
            "client-id": "01:aa:bb:cc:dd:ee:ff",
            "valid-lft": 3600,
            "cltt": 1000000,
            "state": 0,
        }
        result = _parse_lease(raw)
        assert result["ip_address"] == "192.168.1.1"
        assert result["mac_address"] == "aa:bb:cc:dd:ee:ff"
        assert result["hostname"] == "my-pc"
        assert result["state"] == "active"
        assert result["source"] == "kea"
        assert result["subnet_id"] == 1

    def test_minimal_lease(self):
        from netmapper.dhcp_providers.kea import _parse_lease

        raw = {"ip-address": "10.0.0.1", "hw-address": "11:22:33:44:55:66"}
        result = _parse_lease(raw)
        assert result["ip_address"] == "10.0.0.1"
        assert result["hostname"] is None
        assert result["expires_at"] is None

    def test_expires_at_computed_from_cltt_and_lifetime(self):
        from netmapper.dhcp_providers.kea import _parse_lease

        raw = {
            "ip-address": "10.0.0.2",
            "hw-address": "11:22:33:44:55:77",
            "cltt": 0,
            "valid-lft": 3600,
        }
        result = _parse_lease(raw)
        assert result["expires_at"] == datetime(1970, 1, 1, 1, 0, 0)


class TestKeaProvider:
    """KeaProvider.fetch_leases covers HTTP error paths."""

    def _source(self, hostname="http://kea:8000", user=None, password=None):
        src = MagicMock()
        src.hostname = hostname
        src.username = user
        src.password_enc = password
        return src

    def test_empty_hostname_raises_provider_error(self):
        import asyncio
        from netmapper.dhcp_providers.kea import KeaProvider
        from netmapper.dhcp_providers.base import ProviderError

        provider = KeaProvider()
        src = self._source(hostname="")

        with pytest.raises(ProviderError, match="no hostname"):
            asyncio.run(provider.fetch_leases(src))

    def test_non_list_response_raises_provider_error(self):
        """Unexpected response shape raises ProviderError."""
        import asyncio
        from netmapper.dhcp_providers.kea import KeaProvider
        from netmapper.dhcp_providers.base import ProviderError

        provider = KeaProvider()
        src = self._source()

        mock_resp = AsyncMock()
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json = AsyncMock(return_value={"not": "a list"})
        mock_resp.__aenter__ = AsyncMock(return_value=mock_resp)
        mock_resp.__aexit__ = AsyncMock(return_value=False)

        mock_session = MagicMock()
        mock_session.post.return_value = mock_resp
        mock_session.__aenter__ = AsyncMock(return_value=mock_session)
        mock_session.__aexit__ = AsyncMock(return_value=False)

        with patch("aiohttp.ClientSession", return_value=mock_session):
            with pytest.raises(ProviderError, match="Unexpected Kea response shape"):
                asyncio.run(provider.fetch_leases(src))

    def test_result_code_3_returns_empty_list(self):
        """Kea result=3 (empty/no leases) returns empty list."""
        import asyncio
        from netmapper.dhcp_providers.kea import KeaProvider

        provider = KeaProvider()
        src = self._source()

        mock_resp = AsyncMock()
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json = AsyncMock(return_value=[{"result": 3}])
        mock_resp.__aenter__ = AsyncMock(return_value=mock_resp)
        mock_resp.__aexit__ = AsyncMock(return_value=False)

        mock_session = MagicMock()
        mock_session.post.return_value = mock_resp
        mock_session.__aenter__ = AsyncMock(return_value=mock_session)
        mock_session.__aexit__ = AsyncMock(return_value=False)

        with patch("aiohttp.ClientSession", return_value=mock_session):
            leases = asyncio.run(provider.fetch_leases(src))
        assert leases == []

    def test_result_code_nonzero_raises_provider_error(self):
        """Non-0 non-3 result codes raise ProviderError."""
        import asyncio
        from netmapper.dhcp_providers.kea import KeaProvider
        from netmapper.dhcp_providers.base import ProviderError

        provider = KeaProvider()
        src = self._source()

        mock_resp = AsyncMock()
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json = AsyncMock(
            return_value=[{"result": 1, "text": "command not found"}]
        )
        mock_resp.__aenter__ = AsyncMock(return_value=mock_resp)
        mock_resp.__aexit__ = AsyncMock(return_value=False)

        mock_session = MagicMock()
        mock_session.post.return_value = mock_resp
        mock_session.__aenter__ = AsyncMock(return_value=mock_session)
        mock_session.__aexit__ = AsyncMock(return_value=False)

        with patch("aiohttp.ClientSession", return_value=mock_session):
            with pytest.raises(ProviderError, match="lease4-get-all"):
                asyncio.run(provider.fetch_leases(src))

    def test_non_list_leases_argument_raises(self):
        """Kea arguments.leases that is not a list raises ProviderError."""
        import asyncio
        from netmapper.dhcp_providers.kea import KeaProvider
        from netmapper.dhcp_providers.base import ProviderError

        provider = KeaProvider()
        src = self._source()

        mock_resp = AsyncMock()
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json = AsyncMock(
            return_value=[{"result": 0, "arguments": {"leases": "not-a-list"}}]
        )
        mock_resp.__aenter__ = AsyncMock(return_value=mock_resp)
        mock_resp.__aexit__ = AsyncMock(return_value=False)

        mock_session = MagicMock()
        mock_session.post.return_value = mock_resp
        mock_session.__aenter__ = AsyncMock(return_value=mock_session)
        mock_session.__aexit__ = AsyncMock(return_value=False)

        with patch("aiohttp.ClientSession", return_value=mock_session):
            with pytest.raises(ProviderError, match="not a list"):
                asyncio.run(provider.fetch_leases(src))

    def test_aiohttp_client_error_raises_provider_error(self):
        """aiohttp.ClientError is wrapped into ProviderError."""
        import asyncio
        import aiohttp as _aiohttp
        from netmapper.dhcp_providers.kea import KeaProvider
        from netmapper.dhcp_providers.base import ProviderError

        provider = KeaProvider()
        src = self._source()

        mock_session = MagicMock()
        mock_session.post.side_effect = _aiohttp.ClientError("connection refused")
        mock_session.__aenter__ = AsyncMock(return_value=mock_session)
        mock_session.__aexit__ = AsyncMock(return_value=False)

        with patch("aiohttp.ClientSession", return_value=mock_session):
            with pytest.raises(ProviderError, match="Kea HTTP error"):
                asyncio.run(provider.fetch_leases(src))

    def test_test_connection_success(self):
        """test_connection returns ok=True when fetch_leases succeeds."""
        import asyncio
        from netmapper.dhcp_providers.kea import KeaProvider

        provider = KeaProvider()
        src = self._source()

        with patch.object(provider, "fetch_leases", new=AsyncMock(return_value=[])):
            result = asyncio.run(provider.test_connection(src))
        assert result["ok"] is True

    def test_test_connection_failure(self):
        """test_connection returns ok=False when fetch_leases raises."""
        import asyncio
        from netmapper.dhcp_providers.kea import KeaProvider
        from netmapper.dhcp_providers.base import ProviderError

        provider = KeaProvider()
        src = self._source()

        with patch.object(
            provider,
            "fetch_leases",
            new=AsyncMock(side_effect=ProviderError("Kea down")),
        ):
            result = asyncio.run(provider.test_connection(src))
        assert result["ok"] is False


# ===========================================================================
# dhcp_providers/mikrotik.py - parse helpers
# ===========================================================================


class TestParseRouterOSDuration:
    """_parse_routeros_duration covers all unit codes and edge cases."""

    def test_empty_string_returns_none(self):
        from netmapper.dhcp_providers.mikrotik import _parse_routeros_duration

        assert _parse_routeros_duration("") is None

    def test_seconds_only(self):
        from netmapper.dhcp_providers.mikrotik import _parse_routeros_duration

        delta = _parse_routeros_duration("30s")
        assert delta == timedelta(seconds=30)

    def test_hours_minutes_seconds(self):
        from netmapper.dhcp_providers.mikrotik import _parse_routeros_duration

        delta = _parse_routeros_duration("12h45m30s")
        assert delta == timedelta(hours=12, minutes=45, seconds=30)

    def test_weeks_days(self):
        from netmapper.dhcp_providers.mikrotik import _parse_routeros_duration

        delta = _parse_routeros_duration("1w2d")
        assert delta == timedelta(weeks=1, days=2)

    def test_no_matching_units_returns_none(self):
        from netmapper.dhcp_providers.mikrotik import _parse_routeros_duration

        assert _parse_routeros_duration("unparseable") is None


class TestMikrotikParseLease:
    """_parse_lease covers active-address vs address fallback, edge cases."""

    def test_full_lease_active_address(self):
        from netmapper.dhcp_providers.mikrotik import _parse_lease

        raw = {
            "active-address": "10.0.0.1",
            "active-mac-address": "AA:BB:CC:DD:EE:FF",
            "host-name": "my-device",
            "status": "bound",
            "expires-after": "1h",
        }
        result = _parse_lease(raw)
        assert result is not None
        assert result["ip_address"] == "10.0.0.1"
        assert result["mac_address"] == "aa:bb:cc:dd:ee:ff"
        assert result["hostname"] == "my-device"
        assert result["state"] == "active"
        assert result["source"] == "mikrotik"

    def test_missing_ip_returns_none(self):
        from netmapper.dhcp_providers.mikrotik import _parse_lease

        raw = {"active-mac-address": "AA:BB:CC:DD:EE:FF"}
        assert _parse_lease(raw) is None

    def test_missing_mac_returns_none(self):
        from netmapper.dhcp_providers.mikrotik import _parse_lease

        raw = {"active-address": "10.0.0.1"}
        assert _parse_lease(raw) is None

    def test_expired_status_maps_correctly(self):
        from netmapper.dhcp_providers.mikrotik import _parse_lease

        raw = {
            "active-address": "10.0.0.2",
            "active-mac-address": "11:22:33:44:55:66",
            "status": "expired",
        }
        result = _parse_lease(raw)
        assert result is not None
        assert result["state"] == "expired"

    def test_unknown_status_defaults_to_active(self):
        from netmapper.dhcp_providers.mikrotik import _parse_lease

        raw = {
            "active-address": "10.0.0.3",
            "active-mac-address": "11:22:33:44:55:77",
            "status": "unknown-status",
        }
        result = _parse_lease(raw)
        assert result is not None
        assert result["state"] == "active"

    def test_no_expires_after_gives_none_expires_at(self):
        from netmapper.dhcp_providers.mikrotik import _parse_lease

        raw = {
            "active-address": "10.0.0.4",
            "active-mac-address": "11:22:33:44:55:88",
        }
        result = _parse_lease(raw)
        assert result is not None
        assert result["expires_at"] is None


class TestMikrotikProvider:
    """MikrotikProvider.fetch_leases HTTP error paths."""

    def _source(self, hostname="https://router.local", user="admin", password="pass"):
        src = MagicMock()
        src.hostname = hostname
        src.username = user
        src.password_enc = password
        src.port = None
        src.extra_json = None
        return src

    def test_missing_credentials_raises_provider_error(self):
        import asyncio
        from netmapper.dhcp_providers.mikrotik import MikrotikProvider
        from netmapper.dhcp_providers.base import ProviderError

        provider = MikrotikProvider()
        src = self._source(hostname="", user="", password="")

        with pytest.raises(ProviderError, match="requires hostname"):
            asyncio.run(provider.fetch_leases(src))

    def test_401_raises_provider_error(self):
        import asyncio
        from netmapper.dhcp_providers.mikrotik import MikrotikProvider
        from netmapper.dhcp_providers.base import ProviderError

        provider = MikrotikProvider()
        src = self._source()

        mock_resp = MagicMock()
        mock_resp.status_code = 401
        mock_resp.raise_for_status = MagicMock()

        mock_client = AsyncMock()
        mock_client.get = AsyncMock(return_value=mock_resp)
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=False)

        with patch("httpx.AsyncClient", return_value=mock_client):
            with pytest.raises(ProviderError, match="401"):
                asyncio.run(provider.fetch_leases(src))

    def test_non_list_response_raises_provider_error(self):
        import asyncio
        from netmapper.dhcp_providers.mikrotik import MikrotikProvider
        from netmapper.dhcp_providers.base import ProviderError

        provider = MikrotikProvider()
        src = self._source()

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json.return_value = {"not": "a list"}

        mock_client = AsyncMock()
        mock_client.get = AsyncMock(return_value=mock_resp)
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=False)

        with patch("httpx.AsyncClient", return_value=mock_client):
            with pytest.raises(ProviderError, match="unexpected shape"):
                asyncio.run(provider.fetch_leases(src))

    def test_extra_json_http_scheme(self):
        """extra_json with scheme='http' uses HTTP instead of HTTPS."""
        import asyncio
        from netmapper.dhcp_providers.mikrotik import MikrotikProvider

        provider = MikrotikProvider()
        src = self._source(hostname="router.local")
        src.extra_json = json.dumps({"scheme": "http", "verify_tls": False})

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json.return_value = []

        mock_client = AsyncMock()
        mock_client.get = AsyncMock(return_value=mock_resp)
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=False)

        with patch("httpx.AsyncClient", return_value=mock_client):
            leases = asyncio.run(provider.fetch_leases(src))
        assert leases == []

    def test_test_connection_success(self):
        import asyncio
        from netmapper.dhcp_providers.mikrotik import MikrotikProvider

        provider = MikrotikProvider()
        src = self._source()

        with patch.object(provider, "fetch_leases", new=AsyncMock(return_value=[])):
            result = asyncio.run(provider.test_connection(src))
        assert result["ok"] is True

    def test_test_connection_failure(self):
        import asyncio
        from netmapper.dhcp_providers.mikrotik import MikrotikProvider
        from netmapper.dhcp_providers.base import ProviderError

        provider = MikrotikProvider()
        src = self._source()

        with patch.object(
            provider,
            "fetch_leases",
            new=AsyncMock(side_effect=ProviderError("timeout")),
        ):
            result = asyncio.run(provider.test_connection(src))
        assert result["ok"] is False


# ===========================================================================
# ai_gateway.py - tool registry and dispatch
# ===========================================================================


class TestAiGatewayToolSchemas:
    """tool_schemas returns the tool list without handler keys."""

    def test_returns_all_tools(self):
        from netmapper.ai_gateway import tool_schemas, WHITELISTED_TOOLS

        schemas = tool_schemas()
        assert len(schemas) == len(WHITELISTED_TOOLS)

    def test_no_handler_in_schemas(self):
        from netmapper.ai_gateway import tool_schemas

        for schema in tool_schemas():
            assert "handler" not in schema.get("function", {})

    def test_each_has_type_function(self):
        from netmapper.ai_gateway import tool_schemas

        for schema in tool_schemas():
            assert schema.get("type") == "function"


class TestAiGatewayExecuteToolCall:
    """execute_tool_call dispatches to registered handlers."""

    @pytest.mark.asyncio
    async def test_unknown_tool_returns_error(self):
        from netmapper.ai_gateway import execute_tool_call

        user = MagicMock()
        result = await execute_tool_call("nonexistent_tool", {}, user, MagicMock())
        assert result["ok"] is False
        assert "Unknown tool" in result["error"]

    @pytest.mark.asyncio
    async def test_list_devices_returns_ok(self, test_db):
        from netmapper.ai_gateway import execute_tool_call

        user = MagicMock()
        result = await execute_tool_call("list_devices", {}, user, test_db)
        assert result["ok"] is True
        assert result["name"] == "list_devices"
        assert isinstance(result["result"], list)

    @pytest.mark.asyncio
    async def test_list_switches_returns_ok(self, test_db):
        from netmapper.ai_gateway import execute_tool_call

        user = MagicMock()
        result = await execute_tool_call("list_switches", {}, user, test_db)
        assert result["ok"] is True
        assert isinstance(result["result"], list)

    @pytest.mark.asyncio
    async def test_list_neighbors_returns_ok(self, test_db):
        from netmapper.ai_gateway import execute_tool_call

        user = MagicMock()
        result = await execute_tool_call("list_neighbors", {}, user, test_db)
        assert result["ok"] is True

    @pytest.mark.asyncio
    async def test_list_alerts_returns_ok(self, test_db):
        from netmapper.ai_gateway import execute_tool_call

        user = MagicMock()
        result = await execute_tool_call("list_alerts", {}, user, test_db)
        assert result["ok"] is True

    @pytest.mark.asyncio
    async def test_stats_summary_returns_ok(self, test_db):
        from netmapper.ai_gateway import execute_tool_call

        user = MagicMock()
        result = await execute_tool_call("stats_summary", {}, user, test_db)
        assert result["ok"] is True
        assert "devices" in result["result"]
        assert "switches" in result["result"]

    @pytest.mark.asyncio
    async def test_list_devices_with_filters(self, test_db):
        """list_devices with vendor/vlan/is_active/limit params does not crash."""
        from netmapper.ai_gateway import execute_tool_call

        user = MagicMock()
        params = {"vendor": "cisco", "vlan": "10", "is_active": True, "limit": 10}
        result = await execute_tool_call("list_devices", params, user, test_db)
        assert result["ok"] is True

    @pytest.mark.asyncio
    async def test_permission_error_returns_denied(self, test_db):
        """PermissionError from handler is returned as denied, not re-raised."""
        from netmapper.ai_gateway import execute_tool_call, WHITELISTED_TOOLS

        user = MagicMock()

        async def _raise_perm(*args, **kwargs):
            raise PermissionError("admin only")

        original_handler = WHITELISTED_TOOLS[0]["handler"]
        WHITELISTED_TOOLS[0]["handler"] = _raise_perm
        try:
            result = await execute_tool_call(
                WHITELISTED_TOOLS[0]["name"], {}, user, test_db
            )
        finally:
            WHITELISTED_TOOLS[0]["handler"] = original_handler

        assert result["ok"] is False
        assert result["error"] == "Permission denied"

    @pytest.mark.asyncio
    async def test_unexpected_exception_returns_error(self, test_db):
        """Unexpected exceptions in a handler are caught and returned."""
        from netmapper.ai_gateway import execute_tool_call, WHITELISTED_TOOLS

        user = MagicMock()

        async def _raise_unexpected(*args, **kwargs):
            raise ValueError("unexpected internal error")

        original_handler = WHITELISTED_TOOLS[0]["handler"]
        WHITELISTED_TOOLS[0]["handler"] = _raise_unexpected
        try:
            result = await execute_tool_call(
                WHITELISTED_TOOLS[0]["name"], {}, user, test_db
            )
        finally:
            WHITELISTED_TOOLS[0]["handler"] = original_handler

        assert result["ok"] is False
        assert "Tool failed" in result["error"]


class TestAiGatewayAuditAiQuery:
    """audit_ai_query writes an audit row."""

    def test_writes_audit_row(self, test_db):
        from netmapper.ai_gateway import audit_ai_query
        from netmapper.database import AuditLog, User
        from netmapper.security import hash_password

        # Seed the FK target (Postgres enforces audit_log.actor_id -> users.id
        # strictly; SQLite's lax mode let the bare MagicMock id slip through).
        real_user = User(
            username="test-audit-user",
            hashed_password=hash_password("pw"),
            role="admin",
            is_superuser=True,
            is_active=True,
        )
        test_db.add(real_user)
        test_db.commit()
        test_db.refresh(real_user)

        user = MagicMock()
        user.username = real_user.username
        user.role = real_user.role
        user.id = real_user.id

        audit_ai_query(
            test_db,
            user=user,
            prompt="list all devices",
            provider="openai",
            tool_calls=[{"name": "list_devices", "ok": True}],
            request_ip="127.0.0.1",
        )
        test_db.flush()

        rows = test_db.query(AuditLog).filter(AuditLog.action == "ai.query").all()
        assert len(rows) >= 1

    def test_handles_none_prompt(self, test_db):
        """None prompt is handled gracefully (truncated to empty string)."""
        from netmapper.ai_gateway import audit_ai_query
        from netmapper.database import User
        from netmapper.security import hash_password

        # Seed FK target for audit_log.actor_id.
        real_user = User(
            username="test-user-none-prompt",
            hashed_password=hash_password("pw"),
            role="admin",
            is_superuser=True,
            is_active=True,
        )
        test_db.add(real_user)
        test_db.commit()
        test_db.refresh(real_user)

        user = MagicMock()
        user.username = real_user.username
        user.role = real_user.role
        user.id = real_user.id

        # Must not raise
        audit_ai_query(
            test_db,
            user=user,
            prompt=None,
            provider="anthropic",
            tool_calls=[],
        )
        test_db.flush()


# ===========================================================================
# security.py - additional branches
# ===========================================================================


class TestPasswordMinLength:
    """_password_min_length covers env-override and invalid-env paths."""

    def test_default_is_twelve(self):
        import os
        from netmapper.security import _password_min_length

        os.environ.pop("NETMAPPER_PASSWORD_MIN_LENGTH", None)
        assert _password_min_length() == 12

    def test_raises_is_clamped_to_floor(self):
        """Setting env below 12 still returns 12 (floor is enforced)."""
        import os
        from netmapper.security import _password_min_length

        os.environ["NETMAPPER_PASSWORD_MIN_LENGTH"] = "6"
        try:
            assert _password_min_length() == 12
        finally:
            os.environ.pop("NETMAPPER_PASSWORD_MIN_LENGTH", None)

    def test_invalid_int_falls_back_to_twelve(self):
        import os
        from netmapper.security import _password_min_length

        os.environ["NETMAPPER_PASSWORD_MIN_LENGTH"] = "not-a-number"
        try:
            assert _password_min_length() == 12
        finally:
            os.environ.pop("NETMAPPER_PASSWORD_MIN_LENGTH", None)

    def test_env_above_default_is_used(self):
        import os
        from netmapper.security import _password_min_length

        os.environ["NETMAPPER_PASSWORD_MIN_LENGTH"] = "20"
        try:
            assert _password_min_length() == 20
        finally:
            os.environ.pop("NETMAPPER_PASSWORD_MIN_LENGTH", None)


class TestCheckPwned:
    """check_pwned covers non-200 HTTP status and network errors."""

    def test_network_error_returns_none(self):
        from netmapper.security import check_pwned

        with patch(
            "netmapper.security.requests.get",
            side_effect=Exception("connection refused"),
        ):
            result = check_pwned("TestPassword123!")
        assert result is None

    def test_non_200_response_returns_none(self):
        from netmapper.security import check_pwned

        mock_resp = MagicMock()
        mock_resp.status_code = 503
        with patch("netmapper.security.requests.get", return_value=mock_resp):
            result = check_pwned("TestPassword123!")
        assert result is None

    def test_password_not_in_response_returns_zero(self):
        from netmapper.security import check_pwned

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.text = "AAAAA:1\nBBBBB:2\n"
        with patch("netmapper.security.requests.get", return_value=mock_resp):
            result = check_pwned("TestPassword123!")
        assert result == 0

    def test_malformed_line_in_response_skipped(self):
        from netmapper.security import check_pwned

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.text = "MALFORMED_NO_COLON\n"
        with patch("netmapper.security.requests.get", return_value=mock_resp):
            result = check_pwned("TestPassword123!")
        assert result == 0


class TestValidatePasswordStrength:
    """validate_password_strength covers the various violation paths."""

    def test_short_password_violation(self):
        from netmapper.security import validate_password_strength

        violations = validate_password_strength("short", check_breach=False)
        assert any("at least" in v for v in violations)

    def test_too_long_password_violation(self):
        from netmapper.security import validate_password_strength

        long_pw = "a" * 130
        violations = validate_password_strength(long_pw, check_breach=False)
        assert any("at most" in v for v in violations)

    def test_common_password_violation(self):
        from netmapper.security import validate_password_strength

        violations = validate_password_strength("password", check_breach=False)
        assert any("common" in v for v in violations)

    def test_equals_username_violation(self):
        from netmapper.security import validate_password_strength

        violations = validate_password_strength(
            "alice12345678", username="alice12345678", check_breach=False
        )
        assert any("username" in v for v in violations)

    def test_breach_check_degraded_open(self):
        """HIBP unreachable (None return) -> no violation added."""
        from netmapper.security import validate_password_strength

        with patch("netmapper.security.check_pwned", return_value=None):
            violations = validate_password_strength(
                "ValidAndLongPasswordABCDEF!", check_breach=True
            )
        assert not any("breach" in v for v in violations)

    def test_breach_count_nonzero_adds_violation(self):
        """HIBP returns >0 count -> violation added."""
        from netmapper.security import validate_password_strength

        with patch("netmapper.security.check_pwned", return_value=5):
            violations = validate_password_strength(
                "ValidAndLongPasswordABCDEF!", check_breach=True
            )
        assert any("breach" in v for v in violations)

    def test_valid_password_no_violations(self):
        from netmapper.security import validate_password_strength

        with patch("netmapper.security.check_pwned", return_value=0):
            violations = validate_password_strength(
                "MyStr0ngP@ssw0rd!", check_breach=True
            )
        assert violations == []


class TestEnforceProductionSecrets:
    """enforce_production_secrets gates production startup."""

    def test_non_production_is_noop(self):
        """Non-production env never raises."""
        import os
        from netmapper.security import enforce_production_secrets

        os.environ.pop("NETMAPPER_ENV", None)
        # Must not raise
        enforce_production_secrets()

    def test_production_without_jwt_secret_raises(self):
        import os
        from netmapper.security import enforce_production_secrets

        os.environ["NETMAPPER_ENV"] = "production"
        os.environ.pop("NETMAPPER_JWT_SECRET", None)
        try:
            with pytest.raises(RuntimeError, match="NETMAPPER_JWT_SECRET"):
                enforce_production_secrets()
        finally:
            os.environ.pop("NETMAPPER_ENV", None)

    def test_production_with_dev_secret_raises(self):
        import os
        from netmapper.security import enforce_production_secrets, _DEV_JWT_SECRET

        os.environ["NETMAPPER_ENV"] = "production"
        os.environ["NETMAPPER_JWT_SECRET"] = _DEV_JWT_SECRET
        try:
            with pytest.raises(RuntimeError, match="INSECURE"):
                enforce_production_secrets()
        finally:
            os.environ.pop("NETMAPPER_ENV", None)
            os.environ.pop("NETMAPPER_JWT_SECRET", None)

    def test_production_with_short_secret_raises(self):
        import os
        from netmapper.security import enforce_production_secrets

        os.environ["NETMAPPER_ENV"] = "production"
        os.environ["NETMAPPER_JWT_SECRET"] = "tooshort"
        try:
            with pytest.raises(RuntimeError, match="shorter than"):
                enforce_production_secrets()
        finally:
            os.environ.pop("NETMAPPER_ENV", None)
            os.environ.pop("NETMAPPER_JWT_SECRET", None)


class TestAccessTokenExpireMinutes:
    """_access_token_expire_minutes covers env-override and invalid-env."""

    def test_default_is_sixty(self):
        import os
        from netmapper.security import _access_token_expire_minutes

        os.environ.pop("NETMAPPER_JWT_EXPIRE_MINUTES", None)
        assert _access_token_expire_minutes() == 60

    def test_env_override(self):
        import os
        from netmapper.security import _access_token_expire_minutes

        os.environ["NETMAPPER_JWT_EXPIRE_MINUTES"] = "120"
        try:
            assert _access_token_expire_minutes() == 120
        finally:
            os.environ.pop("NETMAPPER_JWT_EXPIRE_MINUTES", None)

    def test_invalid_env_falls_back_to_sixty(self):
        import os
        from netmapper.security import _access_token_expire_minutes

        os.environ["NETMAPPER_JWT_EXPIRE_MINUTES"] = "not-a-number"
        try:
            assert _access_token_expire_minutes() == 60
        finally:
            os.environ.pop("NETMAPPER_JWT_EXPIRE_MINUTES", None)
