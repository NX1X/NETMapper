"""test_update_check.py - Tests for the auto-update check (notify-only).

Covers:
  - check_for_update: success, 404 (no releases), rate-limited (403),
    network error, unexpected status code.
  - SemVer comparison: is_newer handles 'v' prefix, pre-release suffixes,
    equal versions, older versions.
  - GET /update-check: auth required, returns cached result shape.
  - get_cached_result: returns consistent shape even before first check.
  - _run_check_sync: updates module cache on success.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from netmapper import extensions, update_check


@pytest.fixture(autouse=True)
def _update_check_enabled(monkeypatch):
    """These tests cover Core's own check. An installed plugin may turn it
    off, so pin it on; TestDisabledByPlugin turns it off again."""
    extensions.load_plugins()
    monkeypatch.setattr(extensions, "_update_check_disabled_reason", None)


# ============================================
# SemVer helpers
# ============================================


@pytest.mark.unit
@pytest.mark.update_check
class TestSemVer:
    def test_is_newer_simple(self):
        assert update_check.is_newer("1.0.1", "1.0.0") is True

    def test_is_newer_false_for_same(self):
        assert update_check.is_newer("1.0.0", "1.0.0") is False

    def test_is_newer_false_for_older(self):
        assert update_check.is_newer("0.9.0", "1.0.0") is False

    def test_is_newer_strips_leading_v(self):
        assert update_check.is_newer("v1.1.0", "v1.0.0") is True
        assert update_check.is_newer("v1.0.0", "v1.0.0") is False

    def test_is_newer_prerelease_treated_equal(self):
        """v1.0.0-rc1 normalises to 1.0.0 - not newer than 1.0.0."""
        assert update_check.is_newer("1.0.0-rc1", "1.0.0") is False

    def test_is_newer_minor_bump(self):
        assert update_check.is_newer("1.1.0", "1.0.9") is True

    def test_is_newer_major_bump(self):
        assert update_check.is_newer("2.0.0", "1.99.99") is True

    def test_strip_semver_removes_v(self):
        assert update_check._strip_semver("v1.2.3") == "1.2.3"

    def test_strip_semver_removes_prerelease(self):
        assert update_check._strip_semver("1.2.3-alpha.1") == "1.2.3"

    def test_strip_semver_removes_build_meta(self):
        assert update_check._strip_semver("1.2.3+build.5") == "1.2.3"

    def test_version_tuple_normalises(self):
        assert update_check._version_tuple("1.2.3") == (1, 2, 3)
        assert update_check._version_tuple("1.2") == (1, 2, 0)
        assert update_check._version_tuple("1") == (1, 0, 0)


# ============================================
# check_for_update - mocked aiohttp
# ============================================


@pytest.mark.asyncio
@pytest.mark.update_check
class TestCheckForUpdate:
    async def _mock_session(self, status, json_data=None):
        mock_resp = AsyncMock()
        mock_resp.status = status
        mock_resp.json = AsyncMock(return_value=json_data or {})
        mock_ctx = MagicMock()
        mock_ctx.__aenter__ = AsyncMock(return_value=mock_resp)
        mock_ctx.__aexit__ = AsyncMock(return_value=False)
        mock_session = MagicMock()
        mock_session.get = MagicMock(return_value=mock_ctx)
        mock_session.__aenter__ = AsyncMock(return_value=mock_session)
        mock_session.__aexit__ = AsyncMock(return_value=False)
        return mock_session

    async def test_success_newer_version(self):
        dockerhub_response = {
            "results": [{"name": "1.0.0"}, {"name": "latest"}],
        }
        mock_session = await self._mock_session(200, dockerhub_response)
        with patch("aiohttp.ClientSession", return_value=mock_session):
            result = await update_check.check_for_update("0.1.0")

        assert result is not None
        assert result["latest_version"] == "1.0.0"
        assert result["is_newer"] is True
        assert "release_url" in result
        assert "release_notes" in result

    async def test_success_same_version(self):
        dockerhub_response = {
            "results": [{"name": "0.1.0"}, {"name": "latest"}],
        }
        mock_session = await self._mock_session(200, dockerhub_response)
        with patch("aiohttp.ClientSession", return_value=mock_session):
            result = await update_check.check_for_update("0.1.0")

        assert result is not None
        assert result["is_newer"] is False

    async def test_404_returns_none(self):
        """Private / missing Docker Hub repo -> return None."""
        mock_session = await self._mock_session(404, {})
        with patch("aiohttp.ClientSession", return_value=mock_session):
            result = await update_check.check_for_update("0.1.0")
        assert result is None

    async def test_403_rate_limited_returns_none(self):
        mock_session = await self._mock_session(403, {})
        with patch("aiohttp.ClientSession", return_value=mock_session):
            result = await update_check.check_for_update("0.1.0")
        assert result is None

    async def test_network_error_returns_none(self):
        import aiohttp

        mock_session = MagicMock()
        mock_session.get = MagicMock(
            side_effect=aiohttp.ClientConnectorError(
                MagicMock(), OSError("connection refused")
            )
        )
        mock_session.__aenter__ = AsyncMock(return_value=mock_session)
        mock_session.__aexit__ = AsyncMock(return_value=False)

        with patch("aiohttp.ClientSession", return_value=mock_session):
            result = await update_check.check_for_update("0.1.0")
        assert result is None

    async def test_unexpected_status_returns_none(self):
        mock_session = await self._mock_session(500, {})
        with patch("aiohttp.ClientSession", return_value=mock_session):
            result = await update_check.check_for_update("0.1.0")
        assert result is None

    async def test_no_version_tags_returns_none(self):
        """Only a 'latest' tag (no version tags) -> return None."""
        dockerhub_response = {"results": [{"name": "latest"}]}
        mock_session = await self._mock_session(200, dockerhub_response)
        with patch("aiohttp.ClientSession", return_value=mock_session):
            result = await update_check.check_for_update("0.1.0")
        assert result is None

    async def test_prerelease_tag_handled(self):
        """v1.0.0-rc1 tag normalised correctly."""
        dockerhub_response = {
            "results": [{"name": "v1.0.0-rc1"}, {"name": "latest"}],
        }
        mock_session = await self._mock_session(200, dockerhub_response)
        with patch("aiohttp.ClientSession", return_value=mock_session):
            result = await update_check.check_for_update("0.1.0")
        assert result is not None
        # 1.0.0-rc1 normalises to 1.0.0 which IS newer than 0.1.0
        assert result["latest_version"] == "1.0.0"
        assert result["is_newer"] is True

    async def test_multiple_tags_picks_highest(self):
        """Out-of-order version tags -> the highest semver wins."""
        dockerhub_response = {
            "results": [
                {"name": "0.2.0"},
                {"name": "1.3.0"},
                {"name": "0.9.0"},
                {"name": "latest"},
            ],
        }
        mock_session = await self._mock_session(200, dockerhub_response)
        with patch("aiohttp.ClientSession", return_value=mock_session):
            result = await update_check.check_for_update("0.1.0")
        assert result is not None
        assert result["latest_version"] == "1.3.0"
        assert result["is_newer"] is True


# ============================================
# get_cached_result - always returns consistent shape
# ============================================


@pytest.mark.unit
@pytest.mark.update_check
class TestGetCachedResult:
    def test_returns_dict_before_any_check(self):
        """Before any check, get_cached_result never returns None."""
        # Reset module state.
        update_check._LAST_RESULT = None
        update_check._LAST_CHECKED_AT = None

        result = update_check.get_cached_result()
        assert isinstance(result, dict)
        assert "result" in result
        assert "checked_at" in result
        assert "current_version" in result
        assert result["result"] is None
        assert result["checked_at"] is None

    def test_returns_cached_result_after_check(self):
        """After _run_check_sync sets the cache, get_cached_result returns it."""
        fake_result = {
            "latest_version": "1.0.0",
            "release_url": "https://github.com/...",
            "release_notes": "",
            "is_newer": True,
        }
        from datetime import datetime  # timezone unused in this scope

        update_check._LAST_RESULT = fake_result
        update_check._LAST_CHECKED_AT = datetime(2026, 5, 26, 12, 0, 0)

        cached = update_check.get_cached_result()
        assert cached["result"] == fake_result
        assert cached["checked_at"] == "2026-05-26T12:00:00"

        # Reset for other tests.
        update_check._LAST_RESULT = None
        update_check._LAST_CHECKED_AT = None


# ============================================
# _run_check_sync - updates module cache
# ============================================


@pytest.mark.unit
@pytest.mark.update_check
class TestRunCheckSync:
    def test_updates_cache_on_success(self):
        fake_result = {
            "latest_version": "1.0.0",
            "release_url": "https://github.com/...",
            "release_notes": "",
            "is_newer": True,
        }

        async def _fake_check(version):
            return fake_result

        with patch("netmapper.update_check.check_for_update", side_effect=_fake_check):
            with patch(
                "netmapper.update_check._get_current_version", return_value="0.1.0"
            ):
                update_check._LAST_RESULT = None
                update_check._run_check_sync()

        assert update_check._LAST_RESULT == fake_result
        assert update_check._LAST_CHECKED_AT is not None
        # Reset.
        update_check._LAST_RESULT = None
        update_check._LAST_CHECKED_AT = None

    def test_handles_exception_gracefully(self):
        """_run_check_sync never raises even when check_for_update raises."""

        async def _raise(*args):
            raise RuntimeError("simulated failure")

        with patch("netmapper.update_check.check_for_update", side_effect=_raise):
            # Should not raise.
            update_check._run_check_sync()


# ============================================
# GET /update-check endpoint
# ============================================


@pytest.mark.integration
@pytest.mark.update_check
class TestUpdateCheckEndpoint:
    def test_401_without_auth(self, client):
        resp = client.get("/update-check")
        assert resp.status_code == 401

    def test_returns_cached_shape(self, client, auth_headers):
        update_check._LAST_RESULT = None
        update_check._LAST_CHECKED_AT = None

        resp = client.get("/update-check", headers=auth_headers)
        assert resp.status_code == 200
        body = resp.json()
        assert "result" in body
        assert "checked_at" in body
        assert "current_version" in body

    def test_returns_newer_flag_when_available(self, client, auth_headers):
        update_check._LAST_RESULT = {
            "latest_version": "99.0.0",
            "release_url": "https://github.com/NX1X/NETMapper/releases/tag/v99.0.0",
            "release_notes": "Huge update",
            "is_newer": True,
        }
        from datetime import datetime, timezone

        update_check._LAST_CHECKED_AT = datetime.now(timezone.utc)

        resp = client.get("/update-check", headers=auth_headers)
        assert resp.status_code == 200
        body = resp.json()
        assert body["result"]["is_newer"] is True
        assert body["result"]["latest_version"] == "99.0.0"

        # Reset.
        update_check._LAST_RESULT = None
        update_check._LAST_CHECKED_AT = None


def _mock_session(status, json_data=None):
    """Module-level aiohttp session mock (Docker Hub tags shape)."""
    mock_resp = AsyncMock()
    mock_resp.status = status
    mock_resp.json = AsyncMock(return_value=json_data or {})
    mock_ctx = MagicMock()
    mock_ctx.__aenter__ = AsyncMock(return_value=mock_resp)
    mock_ctx.__aexit__ = AsyncMock(return_value=False)
    mock_session = MagicMock()
    mock_session.get = MagicMock(return_value=mock_ctx)
    mock_session.__aenter__ = AsyncMock(return_value=mock_session)
    mock_session.__aexit__ = AsyncMock(return_value=False)
    return mock_session


@pytest.mark.asyncio
@pytest.mark.update_check
class TestCheckForUpdateEdgeCases:
    """Docker Hub source edge cases added with the GitHub -> Docker Hub switch."""

    async def test_429_rate_limited_returns_none(self):
        with patch("aiohttp.ClientSession", return_value=_mock_session(429, {})):
            result = await update_check.check_for_update("0.1.0")
        assert result is None

    async def test_missing_results_key_returns_none(self):
        """A 200 body with no 'results' key -> None (no candidates)."""
        with patch("aiohttp.ClientSession", return_value=_mock_session(200, {})):
            result = await update_check.check_for_update("0.1.0")
        assert result is None

    async def test_null_and_nameless_entries_skipped(self):
        """None entries / entries without a name must not crash the parser."""
        body = {"results": [None, {}, {"name": ""}, {"name": "1.2.0"}]}
        with patch("aiohttp.ClientSession", return_value=_mock_session(200, body)):
            result = await update_check.check_for_update("0.1.0")
        assert result is not None
        assert result["latest_version"] == "1.2.0"

    async def test_non_semver_tags_skipped(self):
        """Tags like 'edge' / 'stable' that are not versions are ignored."""
        body = {"results": [{"name": "edge"}, {"name": "stable"}, {"name": "latest"}]}
        with patch("aiohttp.ClientSession", return_value=_mock_session(200, body)):
            result = await update_check.check_for_update("0.1.0")
        assert result is None

    async def test_release_url_points_at_dockerhub(self):
        body = {"results": [{"name": "2.0.0"}]}
        with patch("aiohttp.ClientSession", return_value=_mock_session(200, body)):
            result = await update_check.check_for_update("0.1.0")
        assert result is not None
        assert result["release_url"] == (
            "https://hub.docker.com/r/nx1x/netmapper-backend/tags"
        )

    async def test_env_override_repo_used_in_url(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_UPDATE_DOCKERHUB_REPO", "acme/widget")
        body = {"results": [{"name": "3.1.4"}]}
        with patch("aiohttp.ClientSession", return_value=_mock_session(200, body)):
            result = await update_check.check_for_update("0.1.0")
        assert result is not None
        assert "acme/widget" in result["release_url"]


@pytest.mark.unit
@pytest.mark.update_check
class TestScheduleUpdateCheck:
    """schedule_update_check registers the startup + daily jobs."""

    def test_registers_startup_and_daily_jobs(self):
        added = []

        class _FakeScheduler:
            def add_job(self, func, **kwargs):
                added.append(kwargs.get("id"))

        update_check.schedule_update_check(_FakeScheduler())
        assert "update_check_startup" in added
        assert "update_check_daily" in added

    def test_add_job_failure_is_swallowed(self):
        """A scheduler that raises on add_job must not propagate."""

        class _BoomScheduler:
            def add_job(self, func, **kwargs):
                raise RuntimeError("scheduler down")

        # Should not raise.
        update_check.schedule_update_check(_BoomScheduler())


@pytest.mark.unit
@pytest.mark.update_check
class TestDisabledByPlugin:
    """A plugin on another release channel turns the check off."""

    @pytest.fixture(autouse=True)
    def _disabled(self, monkeypatch):
        monkeypatch.setattr(
            extensions, "_update_check_disabled_reason", "other release channel"
        )

    def test_no_jobs_scheduled(self, caplog):
        added = []

        class _FakeScheduler:
            def add_job(self, func, **kwargs):
                added.append(kwargs.get("id"))

        with caplog.at_level("INFO", logger="netmapper.update_check"):
            update_check.schedule_update_check(_FakeScheduler())
        assert added == []
        assert "other release channel" in caplog.text

    def test_run_check_makes_no_request(self, monkeypatch):
        called = []

        async def _fake_check(version):
            called.append(version)
            return {"latest_version": "9.9.9", "is_newer": True}

        monkeypatch.setattr(update_check, "check_for_update", _fake_check)
        monkeypatch.setattr(update_check, "_LAST_RESULT", None)
        update_check._run_check_sync()
        assert called == []
        assert update_check.get_cached_result()["result"] is None
