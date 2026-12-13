"""Device OS / vendor classification.

``classify_device`` takes a Device ORM row and the latest DeviceObservation
(or None) and returns a best-effort classification dict:

    {
        "os_family":    str | None,   # "windows" | "linux" | "macos" | "ios" |
                                       # "android" | "embedded" | "unknown"
        "os_label":     str | None,   # human-readable e.g. "Dell workstation"
        "vendor_label": str | None,   # OUI-derived manufacturer string
    }

Classification signals (in decreasing reliability):
  1. OUI vendor string from ``oui_lookup.get_vendor_from_mac`` (Dell, Apple, ...).
  2. Hostname patterns: ``*-printer*``, ``*-cam*``, ``dell-*``, etc.
  3. TTL fingerprint from the observation row's ``context`` field (if available).
     Windows typically uses TTL=128; Linux/Android=64; BSD/macOS=64;
     embedded devices vary wildly (often 64 or 255).
  4. DHCP option-55 parameter request list (PRL) fingerprint if stored in
     observation context (future; NETMapper does not capture DHCP PRL yet -
     included as a TODO placeholder).

Confidence approach:
  - At least two agreeing signals are required to assign a non-unknown os_family.
  - A single weak signal alone produces os_family="unknown" to avoid noisy labels.
  - vendor_label is always populated from OUI (single-signal, high confidence).

TODO (separate ops task):
  - Populate the OUI database: download from https://standards-oui.ieee.org/oui/oui.txt
    and cache under ``backend/data/oui.txt``. Until it is populated,
    ``oui_lookup.get_vendor_from_mac`` returns "Unknown" for every MAC.
  - Add DHCP PRL capture to the scan pipeline so the option-55 fingerprint
    signal can be used here.
"""

from __future__ import annotations

import logging
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from netmapper.oui_lookup import get_vendor_from_mac

logger = logging.getLogger(__name__)

# Hints live in a YAML file so operators can grow the OS classifier
# without editing Python. Path is overridable via NETMAPPER_HINTS_YAML so
# the test suite can point at a fixture. Default: backend/config/vendor_os_hints.yaml.
_HINTS_YAML_PATH = Path(
    os.environ.get(
        "NETMAPPER_HINTS_YAML",
        str(Path(__file__).resolve().parent / "config" / "vendor_os_hints.yaml"),
    )
)

# ---------------------------------------------------------------------------
# YAML-loaded hint tables.
#
# Vendor hints are (substring, os_family, os_label) tuples; first match wins.
# Hostname hints are (compiled_regex, os_family, os_label) tuples; first
# match wins.
#
# The lists are loaded lazily on first use AND cached on the module - if the
# YAML changes, restart the process to pick it up. (The tables are queried
# once per device-classified, which is hot; we don't re-read from disk on
# every call.)
# ---------------------------------------------------------------------------
_VENDOR_OS_HINTS: List[Tuple[str, str, str]] = []
_HOSTNAME_OS_HINTS: List[Tuple[re.Pattern[str], str, str]] = []
_HINTS_LOADED: bool = False


def _load_hints_yaml() -> None:
    """Populate `_VENDOR_OS_HINTS` and `_HOSTNAME_OS_HINTS` from YAML.

    On any error (missing file, malformed YAML, missing required keys) we
    log a warning and leave the lists empty. An empty hint set causes every
    device to classify as os_family="unknown" until the file is fixed -
    which is preferable to silently shipping a default hint set the user
    didn't curate.
    """
    global _HINTS_LOADED  # noqa: PLW0603 - module-level cache flag
    _VENDOR_OS_HINTS.clear()
    _HOSTNAME_OS_HINTS.clear()
    try:
        with open(_HINTS_YAML_PATH, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except FileNotFoundError:
        logger.warning(
            "classification: hints YAML not found at %s; classifier will "
            "assign os_family=unknown to every device until the file is "
            "created.",
            _HINTS_YAML_PATH,
        )
        _HINTS_LOADED = True
        return
    except Exception:  # noqa: BLE001
        logger.warning(
            "classification: failed to parse hints YAML at %s; classifier "
            "will assign os_family=unknown to every device until the file "
            "is fixed.",
            _HINTS_YAML_PATH,
            exc_info=True,
        )
        _HINTS_LOADED = True
        return

    vendor_rows = data.get("vendor_hints") or []
    for row in vendor_rows:
        try:
            substring = str(row["match"]).lower()
            family = str(row["os_family"])
            label = str(row["os_label"])
        except (TypeError, KeyError):
            logger.warning(
                "classification: skipping malformed vendor_hints row: %r", row
            )
            continue
        _VENDOR_OS_HINTS.append((substring, family, label))

    hostname_rows = data.get("hostname_hints") or []
    for row in hostname_rows:
        try:
            pattern = str(row["pattern"])
            family = str(row["os_family"])
            label = str(row["os_label"])
            compiled = re.compile(pattern, re.IGNORECASE)
        except (TypeError, KeyError):
            logger.warning(
                "classification: skipping malformed hostname_hints row: %r", row
            )
            continue
        except re.error as exc:
            logger.warning(
                "classification: invalid hostname_hints regex %r: %s",
                row.get("pattern"),
                exc,
            )
            continue
        _HOSTNAME_OS_HINTS.append((compiled, family, label))

    _HINTS_LOADED = True
    logger.info(
        "classification: loaded %d vendor hint(s) + %d hostname hint(s) from %s",
        len(_VENDOR_OS_HINTS),
        len(_HOSTNAME_OS_HINTS),
        _HINTS_YAML_PATH,
    )


def _ensure_hints_loaded() -> None:
    """Lazy-load the YAML on first classifier call."""
    if not _HINTS_LOADED:
        _load_hints_yaml()


def reload_hints() -> None:
    """Force a re-read of the YAML file.

    Useful from a test fixture or an admin endpoint that wants to apply
    YAML edits without a process restart. NOT wired to an HTTP endpoint
    yet - call from a Python shell or test.
    """
    global _HINTS_LOADED  # noqa: PLW0603
    _HINTS_LOADED = False
    _load_hints_yaml()


# ---------------------------------------------------------------------------
# TTL fingerprint -> os_family hint (weak signal alone; needs corroboration).
# Common baseline TTLs (after N hops the actual observed TTL is lower).
# ---------------------------------------------------------------------------
_TTL_OS_HINTS: dict[int, str] = {
    128: "windows",  # Windows default
    64: "linux",  # Linux / Android / BSD / macOS (ambiguous with BSD/macOS)
    255: "embedded",  # Cisco IOS, Solaris, etc.
    32: "embedded",  # older embedded stacks
}


def _ttl_to_os_family(ttl: Optional[int]) -> Optional[str]:
    """Best-effort OS family from observed TTL. Returns None if unknown or ambiguous."""
    if ttl is None:
        return None
    # Round up to the next power-of-two baseline (handles 1-hop decrements)
    for baseline in (32, 64, 128, 255):
        if ttl <= baseline:
            return _TTL_OS_HINTS.get(baseline)
    return None


def _vendor_hints(vendor_string: str) -> tuple[Optional[str], Optional[str]]:
    """Return (os_family, os_label) from an OUI vendor string. None if no match."""
    # Load the YAML here as well as in classify_device, so this helper is
    # correct when called on its own. Without it the hint tables stay empty
    # until something else classifies a device, which made the unit tests
    # pass only in whole-suite order.
    _ensure_hints_loaded()
    if not vendor_string or vendor_string.lower() == "unknown":
        return None, None
    v = vendor_string.lower()
    for key, os_family, os_label in _VENDOR_OS_HINTS:
        if key in v:
            return os_family, os_label
    return None, None


def _hostname_hints(hostname: str) -> tuple[Optional[str], Optional[str]]:
    """Return (os_family, os_label) from a hostname. None if no pattern matches.

    Patterns are pre-compiled re.Pattern objects loaded from the YAML at
    startup; case-insensitivity is baked into the compiled flag so we don't
    pay the cost on every call.
    """
    _ensure_hints_loaded()
    if not hostname:
        return None, None
    for compiled, os_family, os_label in _HOSTNAME_OS_HINTS:
        if compiled.search(hostname):
            return os_family, os_label
    return None, None


def classify_device(
    device: Any,
    observation: Optional[Any] = None,
) -> Dict[str, Optional[str]]:
    """Classify a Device row using multiple weak signals.

    Args:
        device: A ``database.Device`` ORM row (or any object with
            ``mac_address``, ``hostname``, ``vendor`` attributes).
        observation: The most recent ``database.DeviceObservation`` row for
            this device (or None). Used to extract TTL and DHCP option-55
            context if available.

    Returns:
        A dict with keys ``os_family``, ``os_label``, ``vendor_label``.
        All values are strings or None. ``vendor_label`` is always attempted
        (from OUI); ``os_family``/``os_label`` default to "unknown" when
        signals are insufficient or contradictory.
    """
    # Lazy-load the YAML hint tables on first classification call.
    _ensure_hints_loaded()

    mac = getattr(device, "mac_address", "") or ""
    hostname = getattr(device, "hostname", "") or ""

    # Signal 1: OUI vendor lookup.
    raw_vendor = get_vendor_from_mac(mac)
    vendor_label: Optional[str] = None if raw_vendor == "Unknown" else raw_vendor
    vendor_os, vendor_os_label = _vendor_hints(raw_vendor)

    # Signal 2: hostname pattern.
    host_os, host_os_label = _hostname_hints(hostname)

    # Signal 3: TTL fingerprint from observation context.
    ttl_os: Optional[str] = None
    if observation is not None:
        context = getattr(observation, "context", None) or {}
        if isinstance(context, dict):
            ttl = context.get("ttl")
            if isinstance(ttl, int):
                ttl_os = _ttl_to_os_family(ttl)

    # Signal 4: DHCP option-55 PRL fingerprint.
    # TODO: NETMapper does not capture DHCP PRL in scan observations yet.
    # When it does, parse context["dhcp_prl"] here to produce an os_family hint.
    dhcp_os: Optional[str] = None

    # Confidence aggregation: require at least two agreeing signals for a
    # non-unknown assignment. vendor_os alone is medium confidence; hostname
    # alone is medium; TTL alone is low. Two agreeing signals = high confidence.
    signals = [s for s in [vendor_os, host_os, ttl_os, dhcp_os] if s is not None]

    os_family: Optional[str] = "unknown"
    os_label: Optional[str] = None

    if len(signals) >= 2:
        # Majority vote: pick the most common signal value.
        from collections import Counter

        counts = Counter(signals)
        best, best_count = counts.most_common(1)[0]
        if best_count >= 2:
            os_family = best
            # Pick the most descriptive label from the winning signals.
            if host_os == best and host_os_label:
                os_label = host_os_label
            elif vendor_os == best and vendor_os_label:
                os_label = vendor_os_label
    elif len(signals) == 1:
        # Single signal: use it but keep confidence low by labelling "unknown"
        # unless it is vendor-derived (OUI has very high specificity).
        if vendor_os is not None:
            os_family = vendor_os
            os_label = vendor_os_label
        # hostname or TTL alone is too weak - stay "unknown".

    return {
        "os_family": os_family,
        "os_label": os_label,
        "vendor_label": vendor_label,
    }


def classify_all_devices(db: Any) -> int:
    """Re-classify all Device rows in the database.

    Args:
        db: SQLAlchemy session.

    Returns:
        Number of rows updated.
    """
    from netmapper.database import Device, DeviceObservation

    count = 0
    devices = db.query(Device).all()
    for device in devices:
        # Fetch the most recent observation for this device (if any).
        observation = (
            db.query(DeviceObservation)
            .filter(DeviceObservation.device_id == device.id)
            .order_by(DeviceObservation.observed_at.desc())
            .first()
        )
        result = classify_device(device, observation)
        device.os_family = result["os_family"]
        device.os_label = result["os_label"]
        device.vendor_label = result["vendor_label"]
        device.classified_at = datetime.now(timezone.utc)
        count += 1

    db.flush()
    logger.info("classify_all_devices: classified %d devices", count)
    return count
