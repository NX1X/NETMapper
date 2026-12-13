"""
C3 - HIBP k-anonymity breach check for password validation.

Tests for:
  - ``security.check_pwned`` (network call mock, correct request construction,
    count parsing, error handling, no-credential-logging guarantee)
  - ``security.validate_password_strength`` with breach check wired in
    (hit, miss, degrade-open on network failure, check_breach=False skip)
  - ``security.password_policy_description`` mentions breach/HIBP
  - Integration: POST /auth/change-password rejects a known-pwned password
    (mocked HIBP so no real network call)

All network calls to HIBP are mocked - this suite must NOT require network
access (it would be tagged ``network`` and skipped in CI otherwise).
"""

from __future__ import annotations

import hashlib
import logging

import pytest
import requests

from netmapper import security as sec
from netmapper.security import (
    HIBP_API_URL,
    _HIBP_USER_AGENT,
    check_pwned,
    password_policy_description,
    validate_password_strength,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_PASSWORD_UNDER_TEST = "password"
_SHA1_PASSWORD = hashlib.sha1(_PASSWORD_UNDER_TEST.encode()).hexdigest().upper()
_PREFIX_PASSWORD = _SHA1_PASSWORD[:5]  # 5BAA6
_SUFFIX_PASSWORD = _SHA1_PASSWORD[5:]  # 1E4C9B93F3F0682250B6CF8331B7EE68FD8

# A long random-ish password that is not in the built-in common set and will
# not appear in any realistic HIBP response.
_CLEAN_PASSWORD = "Xq9!mTv2#Lp7@nK4$wZ8"


def _make_hibp_body(suffix: str, count: int, extra_lines: str = "") -> str:
    """Build a minimal HIBP API response body containing ``suffix:count``."""
    body = f"{suffix}:{count}\r\n"
    if extra_lines:
        body += extra_lines
    return body


def _make_mock_response(mocker, status_code: int, text: str):
    """Return a mock requests.Response-like object."""
    mock_resp = mocker.MagicMock()
    mock_resp.status_code = status_code
    mock_resp.text = text
    return mock_resp


# ---------------------------------------------------------------------------
# check_pwned - core protocol tests
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestCheckPwned:
    def test_returns_count_when_hit(self, mocker):
        """Mock a 200 with the suffix present; expect the breach count back."""
        body = _make_hibp_body(_SUFFIX_PASSWORD, 9659365)
        mocker.patch(
            "requests.get",
            return_value=_make_mock_response(mocker, 200, body),
        )
        result = check_pwned(_PASSWORD_UNDER_TEST)
        assert result == 9659365

    def test_returns_zero_when_miss(self, mocker):
        """Mock a 200 whose body does NOT contain our suffix; expect 0."""
        # Use a body with a different suffix so ours is absent.
        body = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:1\r\n"
        mocker.patch(
            "requests.get",
            return_value=_make_mock_response(mocker, 200, body),
        )
        result = check_pwned(_PASSWORD_UNDER_TEST)
        assert result == 0

    def test_returns_none_on_timeout(self, mocker, caplog):
        """Timeout raises requests.exceptions.Timeout; expect None + WARNING."""
        mocker.patch(
            "requests.get",
            side_effect=requests.exceptions.Timeout("timed out"),
        )
        with caplog.at_level(logging.WARNING, logger="netmapper.security"):
            result = check_pwned(_PASSWORD_UNDER_TEST)
        assert result is None
        assert any("Timeout" in r.message for r in caplog.records)

    def test_returns_none_on_connection_error(self, mocker, caplog):
        """Any requests exception returns None + WARNING."""
        mocker.patch(
            "requests.get",
            side_effect=requests.exceptions.ConnectionError("DNS fail"),
        )
        with caplog.at_level(logging.WARNING, logger="netmapper.security"):
            result = check_pwned(_PASSWORD_UNDER_TEST)
        assert result is None
        assert any(record.levelno == logging.WARNING for record in caplog.records)

    def test_returns_none_on_non_200(self, mocker, caplog):
        """A 500 response from HIBP means indeterminate; expect None."""
        mocker.patch(
            "requests.get",
            return_value=_make_mock_response(mocker, 500, "Internal Server Error"),
        )
        with caplog.at_level(logging.WARNING, logger="netmapper.security"):
            result = check_pwned(_PASSWORD_UNDER_TEST)
        assert result is None
        assert any("500" in r.message for r in caplog.records)

    def test_sends_correct_url_and_headers(self, mocker):
        """Verify prefix-based URL, Add-Padding header, and User-Agent."""
        mock_get = mocker.patch(
            "requests.get",
            return_value=_make_mock_response(mocker, 200, ""),
        )
        check_pwned(_PASSWORD_UNDER_TEST)
        mock_get.assert_called_once()
        call_args = mock_get.call_args
        # Positional URL argument
        url_arg = call_args[0][0] if call_args[0] else call_args[1].get("url", "")
        assert url_arg == f"{HIBP_API_URL}{_PREFIX_PASSWORD}"
        headers = call_args[1].get("headers", {}) or (
            call_args[0][1] if len(call_args[0]) > 1 else {}
        )
        assert headers.get("Add-Padding") == "true"
        assert headers.get("User-Agent") == _HIBP_USER_AGENT

    def test_never_logs_password(self, mocker, caplog):
        """On network failure the password string must not appear in any log record."""
        secret_pw = "super-secret-password-12345"
        mocker.patch(
            "requests.get",
            side_effect=requests.exceptions.Timeout("timed out"),
        )
        with caplog.at_level(logging.DEBUG, logger="netmapper.security"):
            check_pwned(secret_pw)
        for record in caplog.records:
            assert (
                secret_pw not in record.getMessage()
            ), f"Password leaked into log record: {record.getMessage()!r}"

    def test_never_logs_hash(self, mocker, caplog):
        """The SHA-1 hash must not appear in any log record on failure."""
        secret_pw = "super-secret-password-12345"
        full_hash = hashlib.sha1(secret_pw.encode()).hexdigest().upper()
        mocker.patch(
            "requests.get",
            side_effect=requests.exceptions.Timeout("timed out"),
        )
        with caplog.at_level(logging.DEBUG, logger="netmapper.security"):
            check_pwned(secret_pw)
        for record in caplog.records:
            assert (
                full_hash not in record.getMessage()
            ), f"Hash leaked into log record: {record.getMessage()!r}"

    def test_suffix_matching_is_case_insensitive(self, mocker):
        """HIBP may return lower-case suffixes; match must still work."""
        # Build a body where the suffix is lower-cased
        body = f"{_SUFFIX_PASSWORD.lower()}:42\r\n"
        mocker.patch(
            "requests.get",
            return_value=_make_mock_response(mocker, 200, body),
        )
        result = check_pwned(_PASSWORD_UNDER_TEST)
        assert result == 42

    def test_padded_bogus_lines_ignored(self, mocker):
        """Padding entries (bogus suffixes) do not affect the result."""
        bogus = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ:0\r\n" * 5
        body = _make_hibp_body(_SUFFIX_PASSWORD, 123, bogus)
        mocker.patch(
            "requests.get",
            return_value=_make_mock_response(mocker, 200, body),
        )
        assert check_pwned(_PASSWORD_UNDER_TEST) == 123

    def test_uses_two_second_timeout(self, mocker):
        """Timeout kwarg must be exactly _HIBP_TIMEOUT (2 seconds)."""
        mock_get = mocker.patch(
            "requests.get",
            return_value=_make_mock_response(mocker, 200, ""),
        )
        check_pwned(_PASSWORD_UNDER_TEST)
        timeout = mock_get.call_args[1].get("timeout")
        assert timeout == sec._HIBP_TIMEOUT


# ---------------------------------------------------------------------------
# validate_password_strength with breach check
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestValidatePasswordStrengthBreach:
    def test_rejects_pwned_password(self, mocker):
        """When check_pwned returns a large count, a 'breaches' violation is added."""
        mocker.patch("netmapper.security.check_pwned", return_value=3_500_000)
        # Use a long password that passes all other checks
        violations = validate_password_strength(_CLEAN_PASSWORD, check_breach=True)
        assert any("breaches" in v for v in violations), violations

    def test_violation_includes_formatted_count(self, mocker):
        """The violation string must include the comma-formatted breach count."""
        mocker.patch("netmapper.security.check_pwned", return_value=9_659_365)
        violations = validate_password_strength(_CLEAN_PASSWORD, check_breach=True)
        assert any("9,659,365" in v for v in violations), violations

    def test_passes_clean_password(self, mocker):
        """check_pwned returning 0 adds no violation."""
        mocker.patch("netmapper.security.check_pwned", return_value=0)
        violations = validate_password_strength(_CLEAN_PASSWORD, check_breach=True)
        assert violations == [], violations

    def test_degrades_open_on_hibp_failure(self, mocker, caplog):
        """check_pwned returning None must NOT add a violation (degrade open)."""
        mocker.patch("netmapper.security.check_pwned", return_value=None)
        with caplog.at_level(logging.WARNING, logger="netmapper.security"):
            violations = validate_password_strength(_CLEAN_PASSWORD, check_breach=True)
        assert violations == [], f"Expected empty violations but got: {violations}"
        assert any(
            record.levelno == logging.WARNING for record in caplog.records
        ), "Expected a WARNING log entry for HIBP degradation"

    def test_check_breach_false_skips_network(self, mocker):
        """With check_breach=False, check_pwned must not be called at all."""
        mock_cp = mocker.patch(
            "netmapper.security.check_pwned",
            side_effect=AssertionError("check_pwned was called unexpectedly"),
        )
        # Must not raise AssertionError
        violations = validate_password_strength(_CLEAN_PASSWORD, check_breach=False)
        mock_cp.assert_not_called()
        # No breach-related violations
        assert not any("breach" in v for v in violations), violations

    def test_other_violations_still_apply_when_breach_disabled(self, mocker):
        """Length + common-password checks work even with check_breach=False."""
        violations = validate_password_strength("short", check_breach=False)
        assert any("characters" in v for v in violations), violations

    def test_common_password_blocked_regardless_of_breach_check(self, mocker):
        """'password' hits the common-password tripwire before breach check runs."""
        # Even if check_pwned says 0, 'password' is in _COMMON_PASSWORDS
        mocker.patch("netmapper.security.check_pwned", return_value=0)
        violations = validate_password_strength("password", check_breach=True)
        assert any("common" in v.lower() for v in violations), violations


# ---------------------------------------------------------------------------
# password_policy_description
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestPasswordPolicyDescription:
    def test_mentions_breach_check(self):
        desc = password_policy_description()
        assert (
            "breach" in desc.lower() or "HIBP" in desc
        ), f"Expected 'breach' or 'HIBP' in description: {desc!r}"

    def test_is_one_line(self):
        desc = password_policy_description()
        assert "\n" not in desc, "Description should be a single line"

    def test_mentions_hibp_explicitly(self):
        desc = password_policy_description()
        assert "HIBP" in desc, f"Expected 'HIBP' in description: {desc!r}"


# ---------------------------------------------------------------------------
# Integration: /auth/change-password endpoint rejects pwned passwords
# ---------------------------------------------------------------------------


@pytest.mark.integration
class TestChangePasswordHIBPIntegration:
    """End-to-end: the change-password endpoint rejects a known-pwned password.

    HIBP is mocked so no real network call is made.
    """

    def _create_user(self, db, username="tester", password="OldPass-secure99!"):
        from netmapper.database import User
        from netmapper.security import hash_password

        user = User(
            username=username,
            hashed_password=hash_password(password),
            role="viewer",
            is_superuser=False,
            is_active=True,
            must_change_password=False,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        return user

    def _login(self, client, username, password):
        resp = client.post(
            "/auth/login",
            data={"username": username, "password": password},
        )
        assert resp.status_code == 200, resp.text
        return resp.json()["access_token"]

    def test_change_password_rejects_pwned(self, client, test_db, mocker):
        """POST /auth/change-password returns 422 when new password is in HIBP."""
        old_pw = "OldPass-secure99!"
        new_pw = _CLEAN_PASSWORD  # long/random - passes all other checks

        self._create_user(test_db, "tester", old_pw)
        token = self._login(client, "tester", old_pw)

        # Mock HIBP to say the new password appears 1_000_000 times
        mocker.patch("netmapper.security.check_pwned", return_value=1_000_000)

        resp = client.post(
            "/auth/change-password",
            json={"old_password": old_pw, "new_password": new_pw},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 422, resp.text
        body = resp.json()
        detail = body.get("detail", {})
        violations = detail.get("violations", []) if isinstance(detail, dict) else []
        assert any(
            "breach" in v for v in violations
        ), f"Expected a breach violation in {violations!r}"

    def test_change_password_accepts_clean(self, client, test_db, mocker):
        """POST /auth/change-password returns 200 when HIBP says password is clean."""
        old_pw = "OldPass-secure99!"
        new_pw = _CLEAN_PASSWORD

        self._create_user(test_db, "tester2", old_pw)
        token = self._login(client, "tester2", old_pw)

        # Mock HIBP: not pwned
        mocker.patch("netmapper.security.check_pwned", return_value=0)

        resp = client.post(
            "/auth/change-password",
            json={"old_password": old_pw, "new_password": new_pw},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200, resp.text

    def test_change_password_degrades_open_on_hibp_failure(
        self, client, test_db, mocker
    ):
        """POST /auth/change-password returns 200 even when HIBP is unreachable.

        Rationale: blocking password rotation because a third-party service is
        down is a denial-of-service vector. We degrade open.
        """
        old_pw = "OldPass-secure99!"
        new_pw = _CLEAN_PASSWORD

        self._create_user(test_db, "tester3", old_pw)
        token = self._login(client, "tester3", old_pw)

        # Mock HIBP: unreachable (returns None)
        mocker.patch("netmapper.security.check_pwned", return_value=None)

        resp = client.post(
            "/auth/change-password",
            json={"old_password": old_pw, "new_password": new_pw},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200, resp.text
