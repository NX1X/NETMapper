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

import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from netmapper import extensions, update_check


@pytest.fixture(autouse=True)
def _update_check_enabled(monkeypatch):
    """These tests cover Core's own check. An installed plugin may turn it
    off, so pin it on; TestDisabledByPlugin turns it off again."""
    extensions.load_plugins()
    monkeypatch.setattr(extensions, "_update_check_disabled_reason", None)


# The real GitHub fetch, kept before the autouse fixture below replaces the
# module attribute, so TestFetchReleaseDetails can still call it.
_REAL_FETCH_RELEASE_DETAILS = update_check.fetch_release_details


@pytest.fixture(autouse=True)
def _no_github(monkeypatch):
    """No test reaches GitHub: _run_check_sync gets an offline fake."""

    async def _offline(version):
        raise update_check.ReleaseFetchError("offline in tests")

    monkeypatch.setattr(update_check, "fetch_release_details", _offline)
    monkeypatch.setattr(update_check, "_LAST_MANUAL_AT", None)
    monkeypatch.setattr(update_check, "_LAST_DETAILS", None)
    monkeypatch.setattr(update_check, "_LAST_DETAILS_ERROR", None)
    monkeypatch.setattr(update_check, "_LAST_ERROR", None)
    monkeypatch.setattr(update_check, "_LAST_RESULT", None)
    monkeypatch.setattr(update_check, "_LAST_CHECKED_AT", None)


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

    def test_admin_view_says_off_without_the_reason(self):
        cached = update_check.get_cached_result(include_details=True)
        assert cached["enabled"] is False
        assert "other release channel" not in str(cached)

    def test_refresh_now_refuses(self):
        with pytest.raises(update_check.UpdateCheckDisabled):
            update_check.refresh_now()


# ============================================
# GitHub release details (Updates page)
# ============================================

DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64
DIGEST_C = "sha256:" + "c" * 64
ASSET_URL = "https://github.com/NX1X/NETMapper/releases/download/v0.5.0/release.env"


def _release_env(version="0.5.0"):
    return (
        f"NETMAPPER_VERSION={version}\n"
        f"NETMAPPER_BACKEND_DIGEST={DIGEST_A}\n"
        f"NETMAPPER_FRONTEND_DIGEST={DIGEST_B}\n"
        f"NETMAPPER_POSTGRES_DIGEST={DIGEST_C}\n"
    )


def _release(version, body="", assets=None, **extra):
    rel = {
        "tag_name": f"v{version}",
        "draft": False,
        "prerelease": False,
        "html_url": f"https://github.com/NX1X/NETMapper/releases/tag/v{version}",
        "published_at": "2026-12-20T10:00:00Z",
        "body": body,
        "assets": assets if assets is not None else [],
    }
    rel.update(extra)
    return rel


def _asset():
    return [{"name": "release.env", "browser_download_url": ASSET_URL}]


@pytest.mark.unit
@pytest.mark.update_check
class TestParseReleaseEnv:
    def test_valid_file(self):
        values = update_check.parse_release_env(_release_env(), "0.5.0")
        assert values == {
            "NETMAPPER_VERSION": "0.5.0",
            "NETMAPPER_BACKEND_DIGEST": DIGEST_A,
            "NETMAPPER_FRONTEND_DIGEST": DIGEST_B,
            "NETMAPPER_POSTGRES_DIGEST": DIGEST_C,
        }

    def test_unknown_keys_and_comments_dropped(self):
        text = "# comment\nEVIL=1\nPATH=/tmp\n" + _release_env()
        values = update_check.parse_release_env(text, "0.5.0")
        assert set(values) == set(update_check.RELEASE_ENV_KEYS)

    def test_invalid_digests_dropped(self):
        text = (
            "NETMAPPER_VERSION=0.5.0\n"
            "NETMAPPER_BACKEND_DIGEST=sha256:" + "A" * 64 + "\n"  # upper case
            "NETMAPPER_FRONTEND_DIGEST=sha256:abc\n"  # too short
            f"NETMAPPER_POSTGRES_DIGEST={DIGEST_C}; rm -rf /\n"  # trailing junk
        )
        values = update_check.parse_release_env(text, "0.5.0")
        assert values == {"NETMAPPER_VERSION": "0.5.0"}

    def test_version_mismatch_drops_everything(self):
        assert update_check.parse_release_env(_release_env("0.4.9"), "0.5.0") == {}

    def test_non_semver_version_drops_everything(self):
        text = _release_env().replace("=0.5.0", "=0.5.0-rc1")
        assert update_check.parse_release_env(text, "0.5.0") == {}

    def test_duplicate_key_dropped(self):
        text = _release_env() + f"NETMAPPER_BACKEND_DIGEST={DIGEST_C}\n"
        values = update_check.parse_release_env(text, "0.5.0")
        assert "NETMAPPER_BACKEND_DIGEST" not in values
        assert values["NETMAPPER_FRONTEND_DIGEST"] == DIGEST_B


@pytest.mark.unit
@pytest.mark.update_check
class TestAllowedUrl:
    @pytest.mark.parametrize(
        "url",
        [
            "https://api.github.com/repos/NX1X/NETMapper/releases",
            ASSET_URL,
            "https://objects.githubusercontent.com/x",
            "https://release-assets.githubusercontent.com/x",
        ],
    )
    def test_allowed(self, url):
        assert update_check._allowed_url(url) is True

    @pytest.mark.parametrize(
        "url",
        [
            "http://github.com/NX1X/NETMapper",
            "https://evil.example/release.env",
            "https://github.com.evil.example/x",
            "https://github.com:8443/x",
            "https://user:pw@github.com/x",
            "file:///etc/passwd",
            "",
        ],
    )
    def test_blocked(self, url):
        assert update_check._allowed_url(url) is False


class _FakeResp:
    def __init__(self, status, body=b"", headers=None):
        self.status = status
        self.headers = headers or {}
        self.content = MagicMock()
        self.content.read = AsyncMock(side_effect=lambda n: body[:n])

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _FakeSession:
    """Answers by URL; records every URL requested."""

    def __init__(self, routes):
        self.routes = routes
        self.requested = []

    def get(self, url, headers=None, allow_redirects=True):
        assert allow_redirects is False
        self.requested.append(url)
        return self.routes[url]()


@pytest.mark.asyncio
@pytest.mark.update_check
class TestHttpsGet:
    async def test_follows_redirect_to_asset_host(self):
        target = "https://release-assets.githubusercontent.com/file"
        session = _FakeSession(
            {
                ASSET_URL: lambda: _FakeResp(302, headers={"Location": target}),
                target: lambda: _FakeResp(200, b"ok"),
            }
        )
        body = await update_check._https_get(
            session, ASSET_URL, max_bytes=100, accept="application/octet-stream"
        )
        assert body == b"ok"
        assert session.requested == [ASSET_URL, target]

    async def test_redirect_outside_github_blocked(self):
        session = _FakeSession(
            {
                ASSET_URL: lambda: _FakeResp(
                    302, headers={"Location": "https://evil.example/x"}
                ),
            }
        )
        with pytest.raises(update_check.ReleaseFetchError, match="blocked"):
            await update_check._https_get(
                session, ASSET_URL, max_bytes=100, accept="*/*"
            )
        assert session.requested == [ASSET_URL]

    async def test_too_many_redirects(self):
        session = _FakeSession(
            {ASSET_URL: lambda: _FakeResp(302, headers={"Location": ASSET_URL})}
        )
        with pytest.raises(update_check.ReleaseFetchError, match="too often"):
            await update_check._https_get(
                session, ASSET_URL, max_bytes=100, accept="*/*"
            )
        assert len(session.requested) == update_check.MAX_REDIRECTS + 1

    async def test_rate_limit_reason(self):
        session = _FakeSession({ASSET_URL: lambda: _FakeResp(403)})
        with pytest.raises(update_check.ReleaseFetchError, match="HTTP 403"):
            await update_check._https_get(
                session, ASSET_URL, max_bytes=100, accept="*/*"
            )

    async def test_body_too_large(self):
        session = _FakeSession({ASSET_URL: lambda: _FakeResp(200, b"x" * 50)})
        with pytest.raises(update_check.ReleaseFetchError, match="too large"):
            await update_check._https_get(
                session, ASSET_URL, max_bytes=10, accept="*/*"
            )


def _fake_get(releases, env_text=None, env_error=None):
    """A stand-in for _https_get: the releases list, then release.env."""
    calls = []

    async def _get(session, url, *, max_bytes, accept):
        calls.append(url)
        if url == update_check.RELEASES_API_URL:
            if isinstance(releases, bytes):
                return releases
            return json.dumps(releases).encode()
        if url == ASSET_URL:
            if env_error:
                raise update_check.ReleaseFetchError(env_error)
            return (env_text or "").encode()
        raise AssertionError(f"unexpected URL {url}")

    return _get, calls


@pytest.mark.asyncio
@pytest.mark.update_check
class TestFetchReleaseDetails:
    async def test_newer_release_with_skipped_versions_and_breaking(self, monkeypatch):
        notes = "## Changes\n\n**Upgrade notes (Breaking):** read this first."
        releases = [
            _release("0.5.0", body=notes, assets=_asset()),
            _release("0.4.2"),
            _release("0.4.1"),
            _release("0.4.0"),
            _release("0.3.0"),
        ]
        get, calls = _fake_get(releases, env_text=_release_env())
        monkeypatch.setattr(update_check, "_https_get", get)

        details = await _REAL_FETCH_RELEASE_DETAILS("0.4.0")

        assert details["latest_version"] == "0.5.0"
        assert details["is_newer"] is True
        assert details["release_date"] == "2026-12-20T10:00:00Z"
        assert details["release_url"].endswith("/releases/tag/v0.5.0")
        assert details["release_notes"] == notes
        assert details["release_notes_truncated"] is False
        assert details["breaking"] is True
        assert details["skipped_versions"] == ["0.4.1", "0.4.2"]
        assert details["skipped_versions_complete"] is True
        assert details["release_env"]["NETMAPPER_VERSION"] == "0.5.0"
        assert len(details["release_env"]) == 4
        assert details["release_env_error"] is None
        # One list request plus one release.env download, nothing else.
        assert calls == [update_check.RELEASES_API_URL, ASSET_URL]

    async def test_up_to_date_makes_one_request(self, monkeypatch):
        get, calls = _fake_get([_release("0.4.0", body="Small fixes.")])
        monkeypatch.setattr(update_check, "_https_get", get)
        details = await _REAL_FETCH_RELEASE_DETAILS("0.4.0")
        assert details["is_newer"] is False
        assert details["breaking"] is False
        assert details["skipped_versions"] == []
        assert details["release_env"] == {}
        assert calls == [update_check.RELEASES_API_URL]

    async def test_breaking_word_detected(self, monkeypatch):
        get, _ = _fake_get(
            [_release("0.5.0", body="## Breaking changes\n- x", assets=_asset())],
            env_text=_release_env(),
        )
        monkeypatch.setattr(update_check, "_https_get", get)
        details = await _REAL_FETCH_RELEASE_DETAILS("0.4.0")
        assert details["breaking"] is True

    async def test_drafts_prereleases_and_odd_tags_ignored(self, monkeypatch):
        releases = [
            _release("9.0.0", draft=True),
            _release("8.0.0", prerelease=True),
            {"tag_name": "nightly", "draft": False, "prerelease": False},
            "not a dict",
            _release("0.4.0"),
        ]
        get, _ = _fake_get(releases)
        monkeypatch.setattr(update_check, "_https_get", get)
        details = await _REAL_FETCH_RELEASE_DETAILS("0.4.0")
        assert details["latest_version"] == "0.4.0"
        assert details["is_newer"] is False

    async def test_notes_capped(self, monkeypatch):
        long_notes = "x" * (update_check.NOTES_MAX_CHARS + 10)
        get, _ = _fake_get([_release("0.4.0", body=long_notes)])
        monkeypatch.setattr(update_check, "_https_get", get)
        details = await _REAL_FETCH_RELEASE_DETAILS("0.4.0")
        assert len(details["release_notes"]) == update_check.NOTES_MAX_CHARS
        assert details["release_notes_truncated"] is True

    async def test_foreign_urls_and_bad_date_replaced(self, monkeypatch):
        rel = _release(
            "0.5.0",
            html_url="https://evil.example/release",
            published_at="<script>",
            assets=[
                {
                    "name": "release.env",
                    "browser_download_url": "https://evil.example/release.env",
                }
            ],
        )
        get, calls = _fake_get([rel])
        monkeypatch.setattr(update_check, "_https_get", get)
        details = await _REAL_FETCH_RELEASE_DETAILS("0.4.0")
        assert details["release_url"] == (
            "https://github.com/NX1X/NETMapper/releases/tag/v0.5.0"
        )
        assert details["release_date"] is None
        assert details["release_env"] == {}
        assert "no release.env" in details["release_env_error"]
        assert calls == [update_check.RELEASES_API_URL]

    async def test_release_env_download_failure_is_reported(self, monkeypatch):
        get, _ = _fake_get(
            [_release("0.5.0", assets=_asset())], env_error="GitHub answered HTTP 500."
        )
        monkeypatch.setattr(update_check, "_https_get", get)
        details = await _REAL_FETCH_RELEASE_DETAILS("0.4.0")
        assert details["release_env"] == {}
        assert "HTTP 500" in details["release_env_error"]

    async def test_incomplete_release_env_is_reported(self, monkeypatch):
        text = f"NETMAPPER_VERSION=0.5.0\nNETMAPPER_BACKEND_DIGEST={DIGEST_A}\n"
        get, _ = _fake_get([_release("0.5.0", assets=_asset())], env_text=text)
        monkeypatch.setattr(update_check, "_https_get", get)
        details = await _REAL_FETCH_RELEASE_DETAILS("0.4.0")
        assert len(details["release_env"]) == 2
        assert "incomplete" in details["release_env_error"]

    async def test_skipped_list_marked_incomplete(self, monkeypatch):
        get, _ = _fake_get(
            [_release("0.5.0", assets=_asset()), _release("0.4.5")],
            env_text=_release_env(),
        )
        monkeypatch.setattr(update_check, "_https_get", get)
        details = await _REAL_FETCH_RELEASE_DETAILS("0.1.0")
        assert details["skipped_versions"] == ["0.4.5"]
        assert details["skipped_versions_complete"] is False

    async def test_no_published_release(self, monkeypatch):
        get, _ = _fake_get([])
        monkeypatch.setattr(update_check, "_https_get", get)
        with pytest.raises(update_check.ReleaseFetchError, match="no published"):
            await _REAL_FETCH_RELEASE_DETAILS("0.4.0")

    async def test_invalid_json(self, monkeypatch):
        get, _ = _fake_get(b"<html>")
        monkeypatch.setattr(update_check, "_https_get", get)
        with pytest.raises(update_check.ReleaseFetchError, match="could not be read"):
            await _REAL_FETCH_RELEASE_DETAILS("0.4.0")

    async def test_network_error(self, monkeypatch):
        import aiohttp

        async def _boom(*args, **kwargs):
            raise aiohttp.ClientConnectionError("refused")

        monkeypatch.setattr(update_check, "_https_get", _boom)
        with pytest.raises(update_check.ReleaseFetchError, match="Could not reach"):
            await _REAL_FETCH_RELEASE_DETAILS("0.4.0")


@pytest.mark.unit
@pytest.mark.update_check
class TestRunCheckStoresDetails:
    def test_details_and_errors_cached(self, monkeypatch):
        async def _no_tags(version):
            update_check._CHECK_FAILURE = "Docker Hub answered HTTP 500."
            return None

        async def _details(version):
            return {"latest_version": "0.5.0", "is_newer": True}

        monkeypatch.setattr(update_check, "check_for_update", _no_tags)
        monkeypatch.setattr(update_check, "fetch_release_details", _details)
        update_check._run_check_sync()

        cached = update_check.get_cached_result(include_details=True)
        assert cached["enabled"] is True
        assert cached["error"] == "Docker Hub answered HTTP 500."
        assert cached["details"]["latest_version"] == "0.5.0"
        assert cached["details_error"] is None

    def test_details_error_cached(self):
        update_check._run_check_sync()
        cached = update_check.get_cached_result(include_details=True)
        assert cached["details"] is None
        assert cached["details_error"] == "offline in tests"

    def test_non_admin_view_has_no_details(self):
        cached = update_check.get_cached_result()
        assert set(cached) == {"result", "checked_at", "current_version"}

    def test_refresh_cooldown(self, monkeypatch):
        async def _fake_check(version):
            return None

        monkeypatch.setattr(update_check, "check_for_update", _fake_check)
        first = update_check.refresh_now()
        assert first["next_refresh_at"] is not None
        with pytest.raises(update_check.RefreshCooldown) as exc:
            update_check.refresh_now()
        assert (
            1 <= exc.value.retry_after <= update_check.MANUAL_REFRESH_COOLDOWN_SECONDS
        )


@pytest.mark.integration
@pytest.mark.update_check
class TestUpdateCheckAdminEndpoints:
    @pytest.fixture(autouse=True)
    def _cached_details(self, monkeypatch):
        monkeypatch.setattr(
            update_check,
            "_LAST_DETAILS",
            {"latest_version": "0.5.0", "is_newer": True, "release_env": {}},
        )

        async def _fake_check(version):
            return None

        monkeypatch.setattr(update_check, "check_for_update", _fake_check)

    def test_admin_gets_details(self, client, auth_headers):
        body = client.get("/update-check", headers=auth_headers).json()
        assert body["details"]["latest_version"] == "0.5.0"
        assert body["enabled"] is True
        assert "refresh_cooldown_seconds" in body

    def test_viewer_gets_minimal_shape(self, client, viewer_headers):
        body = client.get("/update-check", headers=viewer_headers).json()
        assert set(body) == {"result", "checked_at", "current_version"}

    def test_refresh_needs_admin(self, client, viewer_headers):
        resp = client.post("/update-check/refresh", headers=viewer_headers)
        assert resp.status_code == 403

    def test_refresh_needs_auth(self, client):
        assert client.post("/update-check/refresh").status_code == 401

    def test_refresh_needs_csrf_on_cookie_session(self, client, admin_session_headers):
        assert client.post("/update-check/refresh").status_code == 403
        resp = client.post("/update-check/refresh", headers=admin_session_headers)
        assert resp.status_code == 200

    def test_refresh_runs_audits_and_cools_down(self, client, auth_headers, test_db):
        from netmapper.database import AuditLog

        resp = client.post("/update-check/refresh", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        # The fake check is offline, so the details fail with a reason.
        assert body["details"] is None
        assert body["details_error"] == "offline in tests"
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "update_check.refresh")
            .one()
        )
        assert row.actor_username == "test-admin"

        again = client.post("/update-check/refresh", headers=auth_headers)
        assert again.status_code == 429
        assert int(again.headers["Retry-After"]) >= 1

    def test_refresh_when_disabled(self, client, auth_headers, monkeypatch):
        monkeypatch.setattr(extensions, "_update_check_disabled_reason", "x")
        resp = client.post("/update-check/refresh", headers=auth_headers)
        assert resp.status_code == 409
