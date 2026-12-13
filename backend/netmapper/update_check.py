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
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
from datetime import datetime, timezone
from typing import Any, Optional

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
                    return None
                if resp.status in (403, 429):
                    # Rate-limited or forbidden.
                    logger.warning(
                        "update_check: Docker Hub rate-limited (%s); skipping",
                        resp.status,
                    )
                    return None
                if resp.status != 200:
                    logger.warning(
                        "update_check: Docker Hub API returned %s; skipping",
                        resp.status,
                    )
                    return None
                data = await resp.json()
    except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
        logger.warning("update_check: network error - %s", exc)
        return None
    except Exception as exc:  # noqa: BLE001
        logger.warning("update_check: unexpected error - %s", exc)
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
# Cached check + background job
# ============================================


def _get_current_version() -> str:
    """Lazily resolve the running app version.

    Tries to import ``main.app.version`` (FastAPI app metadata) first.
    Falls back to the hard-coded constant so the module is still functional
    when main.py is not importable (e.g. unit tests that import only this
    module).
    """
    global _CURRENT_VERSION  # noqa: PLW0603
    if _CURRENT_VERSION is None:
        try:
            from netmapper.main import app as _app  # noqa: PLC0415

            _CURRENT_VERSION = _app.version
        except Exception:  # noqa: BLE001
            _CURRENT_VERSION = "0.1.0"
    return _CURRENT_VERSION


def get_cached_result() -> dict[str, Any]:
    """Return the last check result plus metadata.

    Always returns a dict (never None) so ``GET /update-check`` can always
    respond with a consistent shape.  The ``checked_at`` field is null when
    no check has run yet.
    """
    return {
        "result": _LAST_RESULT,
        "checked_at": _LAST_CHECKED_AT.isoformat() if _LAST_CHECKED_AT else None,
        "current_version": _get_current_version(),
    }


def _run_check_sync() -> None:
    """Synchronous wrapper called by APScheduler's BackgroundScheduler thread.

    APScheduler jobs run in a thread pool (not on the event loop), so we
    create a fresh event loop for the async check and close it immediately.
    """
    global _LAST_RESULT, _LAST_CHECKED_AT  # noqa: PLW0603
    if _extensions.update_check_disabled_reason() is not None:
        return
    try:
        version = _get_current_version()
        loop = asyncio.new_event_loop()
        try:
            result = loop.run_until_complete(check_for_update(version))
        finally:
            loop.close()
        _LAST_RESULT = result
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
