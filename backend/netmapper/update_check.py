"""update_check.py - Notify-only auto-update check.

Polls the Docker Hub tags API for a newer version of the NETMapper backend
image and exposes the result via ``GET /update-check``.  No self-update:
only notify-only.  Most installs run the published Docker image, so this
check treats the Docker Hub tags of that image as the source for "what
version is published".

Design:
  - ``check_for_update()`` makes one HTTPS GET to the Docker Hub tags API.
    Returns a structured dict on success, None on failure (offline, rate-limited,
    private repo / 404).
  - The result is cached in ``_LAST_RESULT`` for ``UPDATE_CHECK_CACHE_SECONDS``
    (default 3600 - 1 hour) to avoid hammering the Docker Hub API.
  - An APScheduler job (``schedule_update_check``) runs the check once at
    startup and then once daily.
  - SemVer comparison is stdlib-only (split on '.', compare int tuples).
    Pre-release suffixes (1.0.0-rc1) are stripped before comparison so they
    sort equal to the release and are conservatively not reported as "newer".

Environment:
  - ``NETMAPPER_UPDATE_DOCKERHUB_REPO`` overrides the polled image repo
    (default ``nx1x/netmapper-backend``).
  - The current version is imported from ``main.app.version`` (or the fallback
    ``"0.1.0"`` constant if the import is unavailable - avoids circular import
    at module-load time).

Plugins:
  - A plugin whose builds ship on another release channel can turn the check
    off with ``extensions.disable_update_check(reason)``. Then no job is
    scheduled, no request leaves the process, and ``GET /update-check``
    always returns ``result: null``.

Release details (Updates page, admins only):
  - ``fetch_release_details()`` makes one list request to the GitHub
    releases API of the Core repository and, when a newer release exists,
    one download of its ``release.env`` asset. Every request is HTTPS to a
    fixed host allowlist (GitHub and its release asset hosts). Redirects are
    followed by hand and each hop is checked against the same allowlist.
  - The release notes are capped at ``NOTES_MAX_CHARS``. The ``release.env``
    values are validated strictly (version ``X.Y.Z``, digests ``sha256:`` and
    64 hex digits); anything else is dropped.
  - The app never runs an upgrade. It only shows the values that the admin
    passes to ``scripts/upgrade.sh``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import threading
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urljoin, urlsplit

import aiohttp

from netmapper import extensions as _extensions
from netmapper import settings_registry as _settings

logger = logging.getLogger(__name__)

# Docker Hub repo (namespace/image) whose tags are polled for newer versions.
# Overridable via env so a fork / private mirror can repoint it without a code
# change.  Read again at call time in check_for_update so runtime overrides and
# test monkeypatching both take effect.
DOCKERHUB_REPO = os.getenv("NETMAPPER_UPDATE_DOCKERHUB_REPO", "nx1x/netmapper-backend")
UPDATE_CHECK_CACHE_SECONDS = 3600  # 1 hour

# Module-level cache: result dict or None, plus a timestamp.
_LAST_RESULT: Optional[dict] = None
_LAST_CHECKED_AT: Optional[datetime] = None

# Current application version - resolved lazily at first check to avoid
# importing main at module-load time (circular import risk).
_CURRENT_VERSION: Optional[str] = None

# Why the last image-tag check returned None (shown to admins), and the
# release details of the last check plus why they are missing, if they are.
_LAST_ERROR: Optional[str] = None
_LAST_DETAILS: Optional[dict] = None
_LAST_DETAILS_ERROR: Optional[str] = None
# Set by check_for_update when it returns None (copied into _LAST_ERROR).
_CHECK_FAILURE: Optional[str] = None

# Manual "Check now" (POST /update-check/refresh): one run at a time, and a
# short cooldown so the unauthenticated GitHub API limit (60 an hour per
# address) is not used up by repeated clicks.
MANUAL_REFRESH_COOLDOWN_SECONDS = 60
_LAST_MANUAL_AT: Optional[datetime] = None
_RUN_LOCK = threading.Lock()

# GitHub source of the release details. Fixed on purpose: the details feed
# the upgrade command that an admin copies, so they come only from the Core
# repository on GitHub.
GITHUB_REPO = "NX1X/NETMapper"
RELEASES_API_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases?per_page=30"
RELEASE_PAGE_PREFIX = f"https://github.com/{GITHUB_REPO}/releases/"
RELEASE_ASSET_PREFIX = f"https://github.com/{GITHUB_REPO}/releases/download/"
# Hosts a request (or a redirect hop) may reach. GitHub serves release
# assets from github.com with a redirect to its asset hosts.
ALLOWED_HOSTS = frozenset(
    {
        "api.github.com",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)
MAX_REDIRECTS = 3
RELEASES_MAX_BYTES = 2 * 1024 * 1024
RELEASE_ENV_MAX_BYTES = 4096
NOTES_MAX_CHARS = 20000

_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
_TAG_RE = re.compile(r"^v?(\d+\.\d+\.\d+)$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
RELEASE_ENV_KEYS = (
    "NETMAPPER_VERSION",
    "NETMAPPER_BACKEND_DIGEST",
    "NETMAPPER_FRONTEND_DIGEST",
    "NETMAPPER_POSTGRES_DIGEST",
)
_BREAKING_RE = re.compile(r"\*\*Upgrade notes \(Breaking\):\*\*|\bBreaking\b")


# ============================================
# SemVer helpers
# ============================================


def _strip_semver(raw: str) -> str:
    """Normalise a version string for comparison.

    Strips a leading 'v', then takes only the numeric-dot prefix so that
    '1.0.0-rc1' and '1.0.0+build.5' both reduce to '1.0.0'.
    """
    raw = raw.strip().lstrip("v")
    # Take only the part matching M.N.P (stop at the first non-digit/non-dot).
    m = re.match(r"[\d.]+", raw)
    return m.group(0) if m else raw


def _version_tuple(v: str) -> tuple[int, ...]:
    """Convert '1.2.3' to (1, 2, 3). Non-integer parts become 0."""
    parts = []
    for part in v.split("."):
        try:
            parts.append(int(part))
        except ValueError:
            parts.append(0)
    # Normalise to at least 3 components.
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def is_newer(latest: str, current: str) -> bool:
    """Return True iff *latest* is strictly newer than *current*.

    Both strings are normalised via ``_strip_semver`` before comparison.
    """
    return _version_tuple(_strip_semver(latest)) > _version_tuple(
        _strip_semver(current)
    )


# ============================================
# Docker Hub API client
# ============================================


async def check_for_update(current_version: str) -> Optional[dict[str, Any]]:
    """Poll the Docker Hub tags API for the latest published NETMapper image.

    Args:
        current_version: The running application version string (e.g. '0.1.0').

    Returns:
        A dict with keys ``latest_version``, ``release_url``, ``release_notes``,
        ``is_newer`` (bool) - or ``None`` when the API call fails (offline,
        rate-limited, private repo / 404) or no version tags are published.
    """
    # Resolve the repo at call time so a runtime env override (or a test
    # monkeypatch) is honoured rather than frozen at import.
    # Settings registry: env wins, then Settings > Advanced, then the default.
    # DOCKERHUB_REPO stays as the module-level fallback that tests monkeypatch.
    global _CHECK_FAILURE  # noqa: PLW0603
    _CHECK_FAILURE = None
    repo = _settings.get_str("update_dockerhub_repo") or DOCKERHUB_REPO
    tags_url = f"https://hub.docker.com/v2/repositories/{repo}/tags?page_size=100"

    headers = {
        "Accept": "application/json",
        "User-Agent": "NETMapper-UpdateCheck/1",
    }
    timeout = aiohttp.ClientTimeout(total=10)
    try:
        async with aiohttp.ClientSession(headers=headers, timeout=timeout) as session:
            async with session.get(tags_url) as resp:
                if resp.status == 404:
                    # Repo not found or private - nothing to report.
                    logger.debug(
                        "update_check: Docker Hub 404 - repo %s not found", repo
                    )
                    _CHECK_FAILURE = f"Docker Hub has no image repository {repo}."
                    return None
                if resp.status in (403, 429):
                    # Rate-limited or forbidden.
                    logger.warning(
                        "update_check: Docker Hub rate-limited (%s); skipping",
                        resp.status,
                    )
                    _CHECK_FAILURE = (
                        f"Docker Hub refused the request (HTTP {resp.status}, "
                        "rate limit). Try again later."
                    )
                    return None
                if resp.status != 200:
                    logger.warning(
                        "update_check: Docker Hub API returned %s; skipping",
                        resp.status,
                    )
                    _CHECK_FAILURE = f"Docker Hub answered HTTP {resp.status}."
                    return None
                data = await resp.json()
    except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
        logger.warning("update_check: network error - %s", exc)
        _CHECK_FAILURE = "Could not reach Docker Hub (network error or timeout)."
        return None
    except Exception as exc:  # noqa: BLE001
        logger.warning("update_check: unexpected error - %s", exc)
        _CHECK_FAILURE = "The Docker Hub answer could not be read."
        return None

    results = data.get("results") or []
    candidates: list[str] = []
    for entry in results:
        name = ((entry or {}).get("name") or "").strip()
        if not name or name.lower() == "latest":
            continue
        stripped = _strip_semver(name)
        if re.match(r"^\d+\.\d+", stripped):
            candidates.append(stripped)

    if not candidates:
        logger.debug("update_check: no version tags on %s; skipping", repo)
        _CHECK_FAILURE = f"Docker Hub lists no version tags for {repo}."
        return None

    latest = max(candidates, key=_version_tuple)
    newer = is_newer(latest, current_version)

    return {
        "latest_version": latest,
        "release_url": f"https://hub.docker.com/r/{repo}/tags",
        "release_notes": "",
        "is_newer": newer,
    }


# ============================================
# GitHub release details (Updates page)
# ============================================


class ReleaseFetchError(Exception):
    """A release-details request failed. The message is shown to admins, so
    it stays short and never carries a response body."""


def _allowed_url(url: str) -> bool:
    """True if ``url`` is HTTPS to a host in ALLOWED_HOSTS on the default port."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return False
    return (
        parts.scheme == "https"
        and (parts.hostname or "").lower() in ALLOWED_HOSTS
        and port in (None, 443)
        and not parts.username
        and not parts.password
    )


async def _https_get(session, url: str, *, max_bytes: int, accept: str) -> bytes:
    """GET ``url`` and return at most ``max_bytes`` of its body.

    Redirects are followed by hand, at most MAX_REDIRECTS times, and every
    hop must pass ``_allowed_url``. Raises ReleaseFetchError on any failure.
    """
    for _hop in range(MAX_REDIRECTS + 1):
        if not _allowed_url(url):
            raise ReleaseFetchError(
                "A release request pointed outside GitHub and was blocked."
            )
        async with session.get(
            url, headers={"Accept": accept}, allow_redirects=False
        ) as resp:
            if resp.status in (301, 302, 303, 307, 308):
                url = urljoin(url, resp.headers.get("Location") or "")
                continue
            if resp.status in (403, 429):
                raise ReleaseFetchError(
                    f"GitHub refused the request (HTTP {resp.status}, rate limit). "
                    "Try again later."
                )
            if resp.status != 200:
                raise ReleaseFetchError(f"GitHub answered HTTP {resp.status}.")
            body = await resp.content.read(max_bytes + 1)
            if len(body) > max_bytes:
                raise ReleaseFetchError("The GitHub answer was too large.")
            return body
    raise ReleaseFetchError("GitHub redirected the request too often.")


def _published_releases(data: Any) -> list[tuple[str, dict]]:
    """``(version, release)`` for every published (not draft, not pre-release)
    release whose tag is ``X.Y.Z`` or ``vX.Y.Z``."""
    if not isinstance(data, list):
        raise ReleaseFetchError("The GitHub answer could not be read.")
    out: list[tuple[str, dict]] = []
    for rel in data:
        if not isinstance(rel, dict) or rel.get("draft") or rel.get("prerelease"):
            continue
        tag = rel.get("tag_name")
        if not isinstance(tag, str):
            continue
        m = _TAG_RE.fullmatch(tag.strip())
        if m:
            out.append((m.group(1), rel))
    return out


def parse_release_env(text: str, expected_version: str) -> dict[str, str]:
    """Return the valid ``release.env`` values, in RELEASE_ENV_KEYS order.

    Only the four known keys are kept. NETMAPPER_VERSION must be ``X.Y.Z``
    and the digests ``sha256:`` plus 64 lowercase hex digits. A key that is
    given twice is dropped. When NETMAPPER_VERSION is missing or is not
    ``expected_version``, nothing is returned.
    """
    found: dict[str, str] = {}
    seen_twice: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if key not in RELEASE_ENV_KEYS:
            continue
        if key in found or key in seen_twice:
            seen_twice.add(key)
            found.pop(key, None)
            continue
        pattern = _SEMVER_RE if key == "NETMAPPER_VERSION" else _DIGEST_RE
        if pattern.fullmatch(value):
            found[key] = value
    if found.get("NETMAPPER_VERSION") != expected_version:
        return {}
    return {k: found[k] for k in RELEASE_ENV_KEYS if k in found}


async def _fetch_release_env(
    session, release: dict, version: str
) -> tuple[dict[str, str], Optional[str]]:
    """Download and validate the ``release.env`` asset of ``release``.

    Returns ``(values, error)``. ``error`` is None when all four values are
    there and valid."""
    url = None
    for asset in release.get("assets") or []:
        if not isinstance(asset, dict) or asset.get("name") != "release.env":
            continue
        candidate = asset.get("browser_download_url")
        if isinstance(candidate, str) and candidate.startswith(RELEASE_ASSET_PREFIX):
            url = candidate
            break
    if url is None:
        return {}, "The release has no release.env file. Use the release notes."
    try:
        raw = await _https_get(
            session,
            url,
            max_bytes=RELEASE_ENV_MAX_BYTES,
            accept="application/octet-stream",
        )
        text = raw.decode("utf-8")
    except ReleaseFetchError as exc:
        return {}, f"release.env could not be downloaded: {exc}"
    except UnicodeDecodeError:
        return {}, "release.env could not be read."
    values = parse_release_env(text, version)
    if len(values) != len(RELEASE_ENV_KEYS):
        return values, (
            "release.env is incomplete or has invalid values. "
            "Use the values in the release notes."
        )
    return values, None


async def fetch_release_details(current_version: str) -> dict[str, Any]:
    """Read the latest published Core release from GitHub.

    One list request to the releases API, plus one download of the
    ``release.env`` asset when the latest release is newer than
    ``current_version``. Raises ReleaseFetchError when the list cannot be
    read; a ``release.env`` problem is reported in ``release_env_error``.

    The returned dict has ``latest_version``, ``is_newer``, ``release_date``,
    ``release_url``, ``release_notes`` (capped at NOTES_MAX_CHARS),
    ``release_notes_truncated``, ``breaking``, ``skipped_versions`` (the
    published versions between current and latest, oldest first),
    ``skipped_versions_complete`` (False when the list may miss older
    versions), ``release_env`` and ``release_env_error``.
    """
    headers = {
        "User-Agent": "NETMapper-UpdateCheck/1",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    timeout = aiohttp.ClientTimeout(total=15)
    try:
        async with aiohttp.ClientSession(headers=headers, timeout=timeout) as session:
            raw = await _https_get(
                session,
                RELEASES_API_URL,
                max_bytes=RELEASES_MAX_BYTES,
                accept="application/vnd.github+json",
            )
            try:
                data = json.loads(raw)
            except ValueError as exc:
                raise ReleaseFetchError("The GitHub answer could not be read.") from exc
            releases = _published_releases(data)
            if not releases:
                raise ReleaseFetchError("GitHub lists no published release.")
            latest_version, latest = max(releases, key=lambda r: _version_tuple(r[0]))
            current = _strip_semver(current_version)
            newer = is_newer(latest_version, current)
            release_env: dict[str, str] = {}
            release_env_error: Optional[str] = None
            if newer:
                release_env, release_env_error = await _fetch_release_env(
                    session, latest, latest_version
                )
    except ReleaseFetchError:
        raise
    except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
        raise ReleaseFetchError(
            "Could not reach GitHub (network error or timeout)."
        ) from exc

    skipped = sorted(
        {
            v
            for v, _ in releases
            if is_newer(v, current) and is_newer(latest_version, v)
        },
        key=_version_tuple,
    )
    # The list holds the 30 newest releases. If none of them is the running
    # version or older, versions between may be missing from it.
    complete = any(not is_newer(v, current) for v, _ in releases)

    body = latest.get("body")
    notes = body if isinstance(body, str) else ""
    published = latest.get("published_at")
    html_url = latest.get("html_url")
    if not (isinstance(html_url, str) and html_url.startswith(RELEASE_PAGE_PREFIX)):
        html_url = f"{RELEASE_PAGE_PREFIX}tag/v{latest_version}"

    return {
        "latest_version": latest_version,
        "is_newer": newer,
        "release_date": (
            published
            if isinstance(published, str) and _ISO_DATE_RE.fullmatch(published)
            else None
        ),
        "release_url": html_url,
        "release_notes": notes[:NOTES_MAX_CHARS],
        "release_notes_truncated": len(notes) > NOTES_MAX_CHARS,
        "breaking": bool(_BREAKING_RE.search(notes)),
        "skipped_versions": skipped if newer else [],
        "skipped_versions_complete": complete,
        "release_env": release_env,
        "release_env_error": release_env_error,
    }


# ============================================
# Cached check + background job
# ============================================


def _get_current_version() -> str:
    """Lazily resolve the running app version.

    Reads ``metrics.APP_VERSION``, which ``scripts/check-version.sh`` keeps
    equal to the FastAPI app version in ``main.py``. Importing ``main``
    here would make an import cycle (``main`` imports this module).
    """
    global _CURRENT_VERSION  # noqa: PLW0603
    if _CURRENT_VERSION is None:
        from netmapper.metrics import APP_VERSION  # noqa: PLC0415

        _CURRENT_VERSION = APP_VERSION
    return _CURRENT_VERSION


def get_cached_result(include_details: bool = False) -> dict[str, Any]:
    """Return the last check result plus metadata.

    Always returns a dict (never None) so ``GET /update-check`` can always
    respond with a consistent shape.  The ``checked_at`` field is null when
    no check has run yet.

    With ``include_details`` (admins only) the dict also has ``enabled``
    (False when a plugin turned the check off), ``error`` (why the last
    image-tag check failed), ``details`` (the GitHub release details, see
    ``fetch_release_details``), ``details_error``, and
    ``refresh_cooldown_seconds`` / ``next_refresh_at`` for "Check now".
    """
    out: dict[str, Any] = {
        "result": _LAST_RESULT,
        "checked_at": _LAST_CHECKED_AT.isoformat() if _LAST_CHECKED_AT else None,
        "current_version": _get_current_version(),
    }
    if include_details:
        next_at = None
        if _LAST_MANUAL_AT is not None:
            ready = _LAST_MANUAL_AT.timestamp() + MANUAL_REFRESH_COOLDOWN_SECONDS
            if ready > datetime.now(timezone.utc).timestamp():
                next_at = datetime.fromtimestamp(ready, timezone.utc).isoformat()
        out.update(
            {
                # The plugin's reason stays in the log only.
                "enabled": _extensions.update_check_disabled_reason() is None,
                "error": _LAST_ERROR,
                "details": _LAST_DETAILS,
                "details_error": _LAST_DETAILS_ERROR,
                "refresh_cooldown_seconds": MANUAL_REFRESH_COOLDOWN_SECONDS,
                "next_refresh_at": next_at,
            }
        )
    return out


class UpdateCheckDisabled(Exception):
    """A plugin turned the update check off."""


class RefreshCooldown(Exception):
    """A manual check ran less than MANUAL_REFRESH_COOLDOWN_SECONDS ago."""

    def __init__(self, retry_after: int) -> None:
        super().__init__(f"retry after {retry_after} s")
        self.retry_after = retry_after


_MANUAL_LOCK = threading.Lock()


def refresh_now() -> dict[str, Any]:
    """Run the check now, for ``POST /update-check/refresh`` (admin "Check now").

    Raises UpdateCheckDisabled when a plugin turned the check off (no request
    leaves the process) and RefreshCooldown within the cooldown. Returns the
    admin view of ``get_cached_result``.
    """
    global _LAST_MANUAL_AT  # noqa: PLW0603
    if _extensions.update_check_disabled_reason() is not None:
        raise UpdateCheckDisabled()
    now = datetime.now(timezone.utc)
    with _MANUAL_LOCK:
        if _LAST_MANUAL_AT is not None:
            waited = (now - _LAST_MANUAL_AT).total_seconds()
            if waited < MANUAL_REFRESH_COOLDOWN_SECONDS:
                raise RefreshCooldown(
                    max(1, int(MANUAL_REFRESH_COOLDOWN_SECONDS - waited + 0.999))
                )
        _LAST_MANUAL_AT = now
    _run_check_sync()
    return get_cached_result(include_details=True)


def _run_check_sync() -> None:
    """Synchronous wrapper called by APScheduler's BackgroundScheduler thread.

    APScheduler jobs run in a thread pool (not on the event loop), so we
    create a fresh event loop for the async check and close it immediately.
    The manual "Check now" also calls it; ``_RUN_LOCK`` keeps one run at a
    time.
    """
    if _extensions.update_check_disabled_reason() is not None:
        return
    with _RUN_LOCK:
        _run_check_locked()


def _run_check_locked() -> None:
    global _LAST_RESULT, _LAST_CHECKED_AT, _LAST_ERROR  # noqa: PLW0603
    global _LAST_DETAILS, _LAST_DETAILS_ERROR  # noqa: PLW0603
    try:
        version = _get_current_version()
        loop = asyncio.new_event_loop()
        try:
            result = loop.run_until_complete(check_for_update(version))
            try:
                details = loop.run_until_complete(fetch_release_details(version))
                details_error = None
            except ReleaseFetchError as exc:
                details, details_error = None, str(exc)
            except Exception:  # noqa: BLE001
                logger.warning("update_check: release details failed", exc_info=True)
                details, details_error = None, "The release details could not be read."
        finally:
            loop.close()
        _LAST_RESULT = result
        _LAST_ERROR = None if result is not None else _CHECK_FAILURE
        _LAST_DETAILS = details
        _LAST_DETAILS_ERROR = details_error
        _LAST_CHECKED_AT = datetime.now(timezone.utc)
        if result and result.get("is_newer"):
            logger.info(
                "update_check: newer version available: %s (current: %s)",
                result["latest_version"],
                version,
            )
        else:
            logger.debug(
                "update_check: current=%s is up-to-date (latest=%s)",
                version,
                result["latest_version"] if result else "unknown",
            )
    except Exception:  # noqa: BLE001
        logger.warning("update_check: check failed", exc_info=True)
        _LAST_ERROR = "The update check failed. See the backend log."


def schedule_update_check(scheduler) -> None:
    """Register the daily update-check job on ``scheduler``.

    Runs once immediately (at schedule time) and then every 24 hours.
    Safe to call when ``NETMAPPER_SCHEDULER_ENABLED`` is off; the job is
    added to the scheduler object but the scheduler is not started.

    The immediate first-run is done via a separate one-off 'date' job so
    the startup path is not delayed by the (up to 10 s) Docker Hub API call.
    """
    import datetime as _dt  # local import to avoid shadowing the module-level name

    reason = _extensions.update_check_disabled_reason()
    if reason is not None:
        logger.info("update_check: disabled by a plugin: %s", reason)
        return

    # One-off job: run as soon as possible after startup.
    try:
        scheduler.add_job(
            _run_check_sync,
            trigger="date",
            run_date=_dt.datetime.now() + _dt.timedelta(seconds=5),
            id="update_check_startup",
            replace_existing=True,
        )
    except Exception:  # noqa: BLE001
        logger.debug("update_check: failed to register startup job", exc_info=True)

    # Recurring daily job.
    try:
        scheduler.add_job(
            _run_check_sync,
            trigger="interval",
            hours=24,
            id="update_check_daily",
            replace_existing=True,
        )
        logger.info("update_check: daily check job registered")
    except Exception:  # noqa: BLE001
        logger.debug("update_check: failed to register daily job", exc_info=True)
