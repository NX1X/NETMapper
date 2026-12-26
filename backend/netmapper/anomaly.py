"""anomaly.py - Rule-based anomaly detectors and statistical scoring.

Rule-based detectors
--------------------
Each detector function accepts a SQLAlchemy session (and optional
tuning parameters) and returns a list of finding dicts.  The caller
(``POST /admin/anomaly/scan``) collects the findings and creates
``Alert`` rows for any non-empty results.

Finding dict schema::

    {
        "rule_name": str,       # Detector identifier
        "severity": str,        # "info" | "warning" | "critical"
        "target_type": str,     # "switch" | "device" | "scan" | ...
        "target_id": str,       # String representation of target PK
        "context": dict,        # Extra detail; no secrets
    }

All detectors are pure DB-query functions with no side effects.

Statistical scoring (stdlib)
----------------------------
Statistical scoring functions compute z-scores (or flat categorical scores)
over device-event history and write ``AnomalyResult`` rows via
``run_anomaly_scoring``.

Algorithms are pure Python stdlib (``statistics`` module) - no numpy,
no scikit-learn.  Each scorer returns ``Optional[float]`` (per-device) or
``List[Tuple[int, float]]`` (population-level).

The batch runner ``run_anomaly_scoring`` deletes stale rows per-kind before
writing so the table is always a current-snapshot view, not a cumulative
history.

Time-series scoring (numpy, scipy)
---------------------------------
Three additional statistical scorers use numpy + scipy (the change-point
scorer through ``netmapper.changepoint``) for
richer time-series anomaly detection on per-switch daily device counts
and daily alert-rate series.

They share the same ``List[Tuple[int, float]]`` return type as the stdlib
population scorers, but the integer is a ``switch_id`` rather than a
``device_id``.  The ``_replace_kind_switch`` helper in ``run_anomaly_scoring``
maps switch-level results to AnomalyResult rows by storing the ``switch_id``
in the ``details`` JSON and using the first active device seen on that switch
as the ``device_id`` FK (required by the existing schema).  When a switch has
no associated device the result is silently skipped.

Scoring threshold
-----------------
``NETMAPPER_ANOMALY_THRESHOLD`` env var controls the minimum score before
a row is written.

- Z-score algorithms: default 2.0 (roughly 2 standard deviations above mean).
- Categorical algorithms (unknown): always writes at score=1.0 (ignored by
  the env threshold; the caller uses a fixed CATEGORICAL_THRESHOLD=1.0).

Enable gate
-----------
``NETMAPPER_ANOMALY_SCORING_ENABLED`` (default ``true``) gates the scheduled
job.  Set to ``false`` in CI / single-container evaluation mode if you do not
want background scoring.

Time-series tuning env vars
---------------------------
``NETMAPPER_ANOMALY_EWMA_K_SIGMAS`` (default 3.0) - how many residual-sigma
units above the EWMA before a switch is flagged by score_ewma_drift.

``NETMAPPER_ANOMALY_STL_K_SIGMAS`` (default 3.0) - residual sigma cutoff for
score_stl_seasonality_break.

``NETMAPPER_ANOMALY_CHANGEPOINT_PEN`` (default 10) - PELT penalty
parameter for score_changepoint.

``NETMAPPER_ANOMALY_CHANGEPOINT_RECENT_DAYS`` (default 7) - only flag a
switch if its most recently detected changepoint falls within this many days
of the present.
"""

from __future__ import annotations

import logging
import statistics
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from netmapper import settings_registry as _settings

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Statistical scoring constants
# ---------------------------------------------------------------------------

CATEGORICAL_THRESHOLD = 1.0  # flat score for unknown-ghost anomalies

# ---------------------------------------------------------------------------
# Time-series scoring constants
# ---------------------------------------------------------------------------

# The NETMAPPER_ANOMALY_* environment variable names live with their
# defaults in ``settings_registry``.

_EWMA_HALFLIFE_DAYS = 7  # half-life used for EWMA weight decay


# Every tunable below resolves through the settings registry: environment
# variable first, then the value stored from Settings > Advanced, then the
# default. The defaults are unchanged from when these read os.environ.


def _zscore_threshold() -> float:
    """Return the configured z-score threshold (default 2.0)."""
    return _settings.get_float("anomaly_threshold")


def scoring_enabled() -> bool:
    """Return True iff anomaly scoring is enabled (default true)."""
    return _settings.get_bool("anomaly_scoring_enabled")


def dispatch_alerts_enabled() -> bool:
    """Return True iff anomaly scoring should fire notification channels (default true).

    Turn it off in Settings > Advanced, or set
    ``NETMAPPER_ANOMALY_DISPATCH_ALERTS=false``, to record anomaly rows
    without triggering any notification channels (useful in evaluation mode or
    while tuning the thresholds).
    """
    return _settings.get_bool("anomaly_dispatch_alerts")


def _severity_from_score(score: float) -> str:
    """Map a numeric anomaly score to an Alert severity string.

    >= 3.0 -> high, >= 2.0 -> medium, else -> low.
    Categorical scores (always 1.0) map to low.
    """
    if score >= 3.0:
        return "high"
    if score >= 2.0:
        return "medium"
    return "low"


# Type alias for clarity.
Finding = Dict[str, Any]


def device_count_spike(
    db,
    threshold_pct: float = 20.0,
    window_hours: int = 24,
) -> List[Finding]:
    """Detect a sudden spike in device count.

    Compares the current active-device count against the count at the
    start of the look-back window (``now - window_hours``).  Returns a
    finding if growth exceeds ``threshold_pct`` percent.

    Uses ``Device.first_seen`` as a proxy for "device count over time":
    new rows first_seen inside the window minus those seen before it.

    Args:
        db: SQLAlchemy session.
        threshold_pct: Percentage growth that triggers a finding.
            Default 20%.
        window_hours: Look-back window in hours.  Default 24.

    Returns:
        List with zero or one finding dict.
    """
    from netmapper.database import Device  # local import to keep module lightweight

    now = datetime.now(timezone.utc)
    window_start = now - timedelta(hours=window_hours)

    # Count devices that were already present before the window.
    baseline_count = db.query(Device).filter(Device.first_seen < window_start).count()
    # Count devices first seen inside the window (new arrivals).
    new_count = (
        db.query(Device)
        .filter(Device.first_seen >= window_start)
        .filter(Device.retired_at.is_(None))
        .count()
    )

    total_now = baseline_count + new_count
    if baseline_count == 0:
        # No baseline to compare against; skip.
        return []

    growth_pct = (new_count / baseline_count) * 100.0
    if growth_pct <= threshold_pct:
        return []

    logger.info(
        "anomaly.device_count_spike: baseline=%d new=%d growth=%.1f%% threshold=%.1f%%",
        baseline_count,
        new_count,
        growth_pct,
        threshold_pct,
    )
    return [
        {
            "rule_name": "device_count_spike",
            "severity": "warning",
            "target_type": "device",
            "target_id": "all",
            "context": {
                "baseline_count": baseline_count,
                "new_count": new_count,
                "total_count": total_now,
                "growth_pct": round(growth_pct, 2),
                "threshold_pct": threshold_pct,
                "window_hours": window_hours,
            },
        }
    ]


def new_mac_oui_in_restricted_vlan(
    db,
    restricted_vlans: Optional[List[str]] = None,
) -> List[Finding]:
    """Detect MAC OUIs that have not been seen before in restricted VLANs.

    For each VLAN in ``restricted_vlans`` (default empty - caller must
    supply), finds Device rows whose ``vlan`` matches and whose OUI (first
    6 hex chars of ``mac_address``) was not present before the most recent
    scan cycle.

    "Not previously seen" is approximated by checking whether the OUI
    exists in ANY earlier Device row for that VLAN (first_seen before the
    most recent first_seen for that VLAN).

    Args:
        db: SQLAlchemy session.
        restricted_vlans: List of VLAN id strings to inspect.
            If None or empty, returns no findings.

    Returns:
        One finding per novel OUI/VLAN combination found.
    """
    if not restricted_vlans:
        return []

    from netmapper.database import Device  # local import

    findings: List[Finding] = []

    for vlan in restricted_vlans:
        # Gather all devices in this VLAN, newest first.
        devices_in_vlan = (
            db.query(Device)
            .filter(Device.vlan == vlan)
            .filter(Device.retired_at.is_(None))
            .order_by(Device.first_seen.desc())
            .all()
        )

        if not devices_in_vlan:
            continue

        # The most recent first_seen in this VLAN is our "current scan" epoch.
        most_recent_fs = devices_in_vlan[0].first_seen

        # OUIs from before the current scan epoch.
        known_ouis: set = set()
        new_ouis: Dict[str, Any] = {}

        for dev in devices_in_vlan:
            mac = (
                (dev.mac_address or "")
                .replace(":", "")
                .replace("-", "")
                .replace(".", "")
            )
            if len(mac) < 6:
                continue
            oui = mac[:6].upper()
            if dev.first_seen < most_recent_fs:
                known_ouis.add(oui)
            elif oui not in known_ouis:
                # Seen for the first time (or in the most recent batch).
                new_ouis[oui] = {
                    "mac_address": dev.mac_address,
                    "device_id": dev.id,
                    "vendor": dev.vendor,
                    "vlan": vlan,
                }

        for oui, info in new_ouis.items():
            if oui in known_ouis:
                continue
            logger.info(
                "anomaly.new_mac_oui_in_restricted_vlan: vlan=%s oui=%s mac=%s",
                vlan,
                oui,
                info["mac_address"],
            )
            findings.append(
                {
                    "rule_name": "new_mac_oui_in_restricted_vlan",
                    "severity": "warning",
                    "target_type": "device",
                    "target_id": str(info["device_id"]),
                    "context": {
                        "oui": oui,
                        "mac_address": info["mac_address"],
                        "vendor": info["vendor"],
                        "vlan": vlan,
                    },
                }
            )

    return findings


def _scan_covers_switch(scope: Any, switch_id: int) -> bool:
    """True when a scan with this ``switch_ids`` scope included the switch.

    None (or an empty value) is a scan of all active switches.
    """
    if not scope:
        return True
    try:
        return switch_id in {int(i) for i in scope}
    except (TypeError, ValueError):
        return True


def consecutive_missed_scans(
    db,
    switch,
    n: int = 2,
) -> List[Finding]:
    """Detect a switch with N consecutive failed scans.

    Looks at the most recent ``n`` ScanHistory rows for ``switch.id``
    (newest first) and returns a finding if all of them have
    ``status='failure'``.

    Args:
        db: SQLAlchemy session.
        switch: A ``Switch`` ORM instance.
        n: Number of consecutive failures required.  Default 2.

    Returns:
        List with zero or one finding dict.
    """
    from netmapper.database import ScanHistory  # local import

    recent_rows = (
        db.query(ScanHistory)
        .filter(
            ScanHistory.switch_count.isnot(None)
        )  # only multi-switch scans would confuse; filter for relevant rows
        .order_by(ScanHistory.started_at.desc())
        .limit(n * 20)  # fetch more; we'll filter by switch below
        .all()
    )

    # ScanHistory has no switch_id FK. ``switch_ids`` holds the scope of a
    # partial scan (None = all active switches). A scan that did not
    # include this switch says nothing about it, so only scans whose scope
    # covers the switch count. Without this, two failed scans of one other
    # switch would flag every switch.
    recent = [r for r in recent_rows if _scan_covers_switch(r.switch_ids, switch.id)]

    # A failed scan here means every switch in its scope failed. Look at
    # the n most recent scans that covered this switch.
    failures = [r for r in recent if r.status == "failure"]
    if len(failures) < n:
        return []

    # Check that the last n scans are ALL failures (no success in between).
    recent_n = sorted(recent, key=lambda r: r.started_at, reverse=True)[:n]
    if not all(r.status == "failure" for r in recent_n):
        return []

    logger.info(
        "anomaly.consecutive_missed_scans: switch_id=%d n=%d consecutive failures",
        switch.id,
        n,
    )
    return [
        {
            "rule_name": "consecutive_missed_scans",
            "severity": "critical",
            "target_type": "switch",
            "target_id": str(switch.id),
            "context": {
                "switch_name": switch.name,
                "switch_ip": switch.ip_address,
                "consecutive_failures": n,
                "last_scan_at": (
                    recent_n[0].started_at.isoformat()
                    if recent_n and recent_n[0].started_at
                    else None
                ),
            },
        }
    ]


def run_all_detectors(
    db, restricted_vlans: Optional[List[str]] = None
) -> List[Finding]:
    """Run all anomaly detectors and return the combined findings list.

    This is the entry point called by ``POST /admin/anomaly/scan``.

    Args:
        db: SQLAlchemy session.
        restricted_vlans: Passed to ``new_mac_oui_in_restricted_vlan``.

    Returns:
        Flat list of all findings from all detectors.
    """
    from netmapper.database import Switch  # local import

    all_findings: List[Finding] = []

    # 1. Device count spike.
    try:
        all_findings.extend(device_count_spike(db))
    except Exception:  # noqa: BLE001
        logger.warning("anomaly: device_count_spike failed", exc_info=True)

    # 2. New MAC OUI in restricted VLAN.
    try:
        all_findings.extend(new_mac_oui_in_restricted_vlan(db, restricted_vlans or []))
    except Exception:  # noqa: BLE001
        logger.warning("anomaly: new_mac_oui_in_restricted_vlan failed", exc_info=True)

    # 3. Consecutive missed scans - run for every active switch.
    try:
        switches = (
            db.query(Switch)
            .filter(
                Switch.is_active.is_(True),
                Switch.retired_at.is_(None),
            )
            .all()
        )
        for sw in switches:
            try:
                all_findings.extend(consecutive_missed_scans(db, sw))
            except Exception:  # noqa: BLE001
                logger.warning(
                    "anomaly: consecutive_missed_scans failed for switch_id=%d",
                    sw.id,
                    exc_info=True,
                )
    except Exception:  # noqa: BLE001
        logger.warning("anomaly: switch query for missed_scans failed", exc_info=True)

    return all_findings


# ===========================================================================
# Statistical anomaly scoring
# ===========================================================================


def _safe_stdev(values: Sequence[float]) -> float:
    """Return population stdev or 0.0 when there are fewer than 2 values."""
    if len(values) < 2:
        return 0.0
    return statistics.pstdev(values)


def _zscore(value: float, mean: float, stdev: float) -> float:
    """Return the z-score of *value* given *mean* and *stdev*.

    Returns 0.0 when stdev is 0 (degenerate population - every device is
    identical; no anomaly signal).
    """
    if stdev == 0.0:
        return 0.0
    return (value - mean) / stdev


def score_device_churn(
    db,
    device,
    lookback_days: int = 30,
) -> Optional[float]:
    """Z-score how unstable a device's online/offline event pattern is.

    Counts DeviceObservation rows for *device* in the lookback window
    (event_type in ``online`` / ``offline`` / ``new``). Computes the z-score
    of this device's event count against the mean across all devices in the
    same window.

    Args:
        db:            SQLAlchemy session.
        device:        A ``Device`` ORM instance (only ``device.id`` is used).
        lookback_days: How far back to look. Default 30 days.

    Returns:
        Float z-score, or ``None`` if there is insufficient signal (fewer than
        2 devices have any events in the window).
    """
    from netmapper.database import DeviceObservation  # local import

    cutoff = datetime.now(timezone.utc) - timedelta(days=lookback_days)
    churn_event_types = ("online", "offline", "new")

    # Count per-device within the window.
    rows = (
        db.query(DeviceObservation.device_id)
        .filter(
            DeviceObservation.observed_at >= cutoff,
            DeviceObservation.event_type.in_(churn_event_types),
            DeviceObservation.device_id.isnot(None),
        )
        .all()
    )

    if not rows:
        return None

    # Build a count map: device_id -> number of events.
    counts: Dict[int, int] = {}
    for (dev_id,) in rows:
        counts[dev_id] = counts.get(dev_id, 0) + 1

    if len(counts) < 2:
        return None

    values = list(counts.values())
    mean = statistics.mean(values)
    stdev = _safe_stdev(values)

    device_count = counts.get(device.id, 0)
    return _zscore(device_count, mean, stdev)


def score_device_ip_churn(
    db,
    device,
    lookback_days: int = 30,
) -> Optional[float]:
    """Z-score how many distinct IPs a device has had in the lookback window.

    Looks at DeviceObservation rows for *device* in the window; counts distinct
    non-null ``ip_address`` values. Computes the z-score against the
    population mean (all devices that appear in the same window).

    Args:
        db:            SQLAlchemy session.
        device:        A ``Device`` ORM instance.
        lookback_days: How far back to look. Default 30 days.

    Returns:
        Float z-score, or ``None`` if insufficient signal.
    """
    from netmapper.database import DeviceObservation  # local import

    cutoff = datetime.now(timezone.utc) - timedelta(days=lookback_days)

    rows = (
        db.query(DeviceObservation.device_id, DeviceObservation.ip_address)
        .filter(
            DeviceObservation.observed_at >= cutoff,
            DeviceObservation.device_id.isnot(None),
            DeviceObservation.ip_address.isnot(None),
        )
        .all()
    )

    if not rows:
        return None

    # Build per-device set of distinct IPs.
    ip_sets: Dict[int, set] = {}
    for dev_id, ip in rows:
        if dev_id not in ip_sets:
            ip_sets[dev_id] = set()
        ip_sets[dev_id].add(ip)

    if len(ip_sets) < 2:
        return None

    values = [len(s) for s in ip_sets.values()]
    mean = statistics.mean(values)
    stdev = _safe_stdev(values)

    device_ip_count = len(ip_sets.get(device.id, set()))
    return _zscore(device_ip_count, mean, stdev)


def score_vlan_outliers(
    db,
    lookback_days: int = 7,
) -> List[Tuple[int, float]]:
    """Identify devices that appeared in a VLAN that hosts < 5% of population.

    For each VLAN seen in the ``DeviceObservation`` window, compute the
    fraction of total population that VLAN represents. Devices in VLANs
    below 5% are scored by rarity: ``score = 1 - (vlan_count / total)``.

    Args:
        db:            SQLAlchemy session.
        lookback_days: How far back to look. Default 7 days.

    Returns:
        List of ``(device_id, score)`` tuples. Empty list when no signal.
    """
    from netmapper.database import DeviceObservation  # local import

    cutoff = datetime.now(timezone.utc) - timedelta(days=lookback_days)

    rows = (
        db.query(DeviceObservation.device_id, DeviceObservation.vlan)
        .filter(
            DeviceObservation.observed_at >= cutoff,
            DeviceObservation.device_id.isnot(None),
            DeviceObservation.vlan.isnot(None),
        )
        .all()
    )

    if not rows:
        return []

    # Unique device_id per VLAN (avoid counting one device multiple times
    # in the same VLAN within the window).
    vlan_devices: Dict[str, set] = {}
    for dev_id, vlan in rows:
        if vlan not in vlan_devices:
            vlan_devices[vlan] = set()
        vlan_devices[vlan].add(dev_id)

    total_unique = sum(len(s) for s in vlan_devices.values())
    if total_unique == 0:
        return []

    results: List[Tuple[int, float]] = []
    for vlan, device_set in vlan_devices.items():
        fraction = len(device_set) / total_unique
        if fraction < 0.05:
            score = 1.0 - fraction
            for dev_id in device_set:
                results.append((dev_id, score))

    return results


def score_new_unknown_devices(
    db,
    lookback_hours: int = 24,
) -> List[Tuple[int, float]]:
    """Identify "unknown ghost" devices that appeared recently with no context.

    A ghost device satisfies ALL of:
    - First seen within the last *lookback_hours* hours.
    - No vendor classification (``Device.vendor`` is NULL or empty).
    - No DHCP lease with a matching MAC address.
    - No Neighbor row that references its IP address (no LLDP/CDP identity).

    Score is a flat 1.0 (categorical anomaly - it either is or is not a ghost).

    Args:
        db:             SQLAlchemy session.
        lookback_hours: Recency window. Default 24 hours.

    Returns:
        List of ``(device_id, 1.0)`` pairs. Empty when no ghosts.
    """
    from netmapper.database import Device, DhcpLease, Neighbor  # local import

    cutoff = datetime.now(timezone.utc) - timedelta(hours=lookback_hours)

    new_devices = (
        db.query(Device)
        .filter(
            Device.first_seen >= cutoff,
            Device.retired_at.is_(None),
        )
        .all()
    )

    if not new_devices:
        return []

    results: List[Tuple[int, float]] = []
    for dev in new_devices:
        # Must have no vendor classification.
        if dev.vendor or dev.vendor_label:
            continue

        # Must have no DHCP lease for this MAC.
        mac_norm = (dev.mac_address or "").lower()
        has_dhcp = (
            db.query(DhcpLease.id).filter(DhcpLease.mac_address == mac_norm).first()
        )
        if has_dhcp:
            continue

        # Must have no neighbor (LLDP/CDP) reference by IP address.
        if dev.ip_address:
            has_neighbor = (
                db.query(Neighbor.id)
                .filter(Neighbor.neighbor_ip == dev.ip_address)
                .first()
            )
            if has_neighbor:
                continue

        results.append((dev.id, CATEGORICAL_THRESHOLD))

    return results


# ===========================================================================
# EWMA / STL / Bayesian change-point scorers
# ===========================================================================


def _ewma_k_sigmas() -> float:
    return _settings.get_float("anomaly_ewma_k_sigmas")


def _stl_k_sigmas() -> float:
    return _settings.get_float("anomaly_stl_k_sigmas")


def _cp_pen() -> float:
    return _settings.get_float("anomaly_changepoint_pen")


def _cp_recent_days() -> int:
    return _settings.get_int("anomaly_changepoint_recent_days")


def _build_switch_daily_series(db, lookback_days: int) -> "Dict[int, List[float]]":
    """Return a mapping of switch_id -> list of daily device counts.

    Counts distinct device observations per switch per calendar day over the
    last *lookback_days* days.  Days with no observations are filled with 0.
    The list is ordered chronologically (oldest first).

    Requires DeviceObservation to have switch_id populated (it is nullable;
    rows without a switch_id are excluded).
    """
    from netmapper.database import DeviceObservation  # local import

    cutoff = datetime.now(timezone.utc) - timedelta(days=lookback_days)

    rows = (
        db.query(
            DeviceObservation.switch_id,
            DeviceObservation.device_id,
            DeviceObservation.observed_at,
        )
        .filter(
            DeviceObservation.observed_at >= cutoff,
            DeviceObservation.switch_id.isnot(None),
            DeviceObservation.device_id.isnot(None),
        )
        .all()
    )

    if not rows:
        return {}

    # Build per-switch per-day unique device sets.
    # day key = ISO date string "YYYY-MM-DD"
    from collections import defaultdict

    switch_day_devices: Dict[int, Dict[str, set]] = defaultdict(
        lambda: defaultdict(set)
    )
    for sw_id, dev_id, obs_at in rows:
        day_key = obs_at.strftime("%Y-%m-%d")
        switch_day_devices[sw_id][day_key].add(dev_id)

    now_date = datetime.now(timezone.utc).date()
    all_days = [
        (now_date - timedelta(days=i)).strftime("%Y-%m-%d")
        for i in range(lookback_days - 1, -1, -1)
    ]

    result: Dict[int, List[float]] = {}
    for sw_id, day_map in switch_day_devices.items():
        series = [float(len(day_map.get(d, set()))) for d in all_days]
        result[sw_id] = series

    return result


def _build_switch_daily_alert_series(
    db, lookback_days: int
) -> "Dict[int, List[float]]":
    """Return a mapping of switch_id -> list of daily alert counts.

    Counts Alert rows whose context JSON contains a device_id that maps to a
    device on that switch, grouped by calendar day.  This is an approximation:
    we join Alert.device_id -> Device.switch_id.

    Days with no alerts are filled with 0.0.
    """
    from netmapper.database import Alert, Device  # local import

    cutoff = datetime.now(timezone.utc) - timedelta(days=lookback_days)

    rows = (
        db.query(Alert.device_id, Alert.created_at)
        .filter(
            Alert.created_at >= cutoff,
            Alert.device_id.isnot(None),
        )
        .all()
    )

    if not rows:
        return {}

    # Map device_id -> switch_id by loading relevant devices once.
    device_ids = {r[0] for r in rows}
    dev_switch_map: Dict[int, int] = {}
    for dev in (
        db.query(Device)
        .filter(
            Device.id.in_(device_ids),
            Device.switch_id.isnot(None),
        )
        .all()
    ):
        dev_switch_map[dev.id] = dev.switch_id

    from collections import defaultdict

    switch_day_counts: Dict[int, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for dev_id, created_at in rows:
        sw_id = dev_switch_map.get(dev_id)
        if sw_id is None:
            continue
        day_key = created_at.strftime("%Y-%m-%d")
        switch_day_counts[sw_id][day_key] += 1

    now_date = datetime.now(timezone.utc).date()
    all_days = [
        (now_date - timedelta(days=i)).strftime("%Y-%m-%d")
        for i in range(lookback_days - 1, -1, -1)
    ]

    result: Dict[int, List[float]] = {}
    for sw_id, day_map in switch_day_counts.items():
        series = [float(day_map.get(d, 0)) for d in all_days]
        result[sw_id] = series

    return result


def score_ewma_drift(
    db,
    lookback_days: int = 30,
    details_out: Optional[Dict[int, Dict[str, Any]]] = None,
) -> List[Tuple[int, float]]:
    """EWMA drift detector - flags per-switch device-count step changes.

    For each switch builds a daily device-count series over the lookback
    window using DeviceObservation rows.  Computes an exponentially-weighted
    moving average with a 7-day half-life (configurable via the module
    constant _EWMA_HALFLIFE_DAYS).  Flags the switch when today's observed
    count deviates from the EWMA by more than
    ``NETMAPPER_ANOMALY_EWMA_K_SIGMAS`` (default 3.0) standard deviations of
    the residual series.

    Args:
        db:            SQLAlchemy session.
        lookback_days: How far back to look. Default 30 days.
        details_out:   Optional dict, filled with switch_id -> expected range
                       and actual value for each flagged switch (the alert
                       "why").

    Returns:
        List of ``(switch_id, score)`` where score is the absolute z-score
        of the most recent residual.  Only switches above the k-sigma
        threshold are included.
    """
    try:
        import numpy as np  # noqa: PLC0415
    except ImportError:
        logger.warning("score_ewma_drift: numpy not installed; skipping")
        return []

    k = _ewma_k_sigmas()
    series_map = _build_switch_daily_series(db, lookback_days)
    if not series_map:
        return []

    results: List[Tuple[int, float]] = []
    halflife = float(_EWMA_HALFLIFE_DAYS)

    for sw_id, series in series_map.items():
        arr = np.array(series, dtype=float)
        n = len(arr)
        if n < 3:
            # Too short to compute meaningful residuals.
            continue

        # EWMA decay rate: lambda = ln(2) / half_life.
        decay = np.log(2.0) / halflife

        # Rolling EWMA via cumulative weighted sum (causal - each position
        # uses only past observations including itself).
        ewma = np.zeros(n)
        ewma[0] = arr[0]
        alpha = 1.0 - np.exp(-decay)
        for i in range(1, n):
            ewma[i] = alpha * arr[i] + (1.0 - alpha) * ewma[i - 1]

        residuals = arr - ewma
        # Exclude the last point from residual statistics so the
        # anomaly score is not self-referential.
        hist_residuals = residuals[:-1]
        if len(hist_residuals) < 2:
            continue

        sigma = float(np.std(hist_residuals, ddof=1))
        if sigma == 0.0:
            continue

        last_residual = float(residuals[-1])
        z = abs(last_residual) / sigma
        if z >= k:
            results.append((sw_id, z))
            if details_out is not None:
                # The alert "why": normal range is the EWMA +/- k sigma.
                expected = float(ewma[-1])
                details_out[sw_id] = {
                    "expected": expected,
                    "expected_low": max(0.0, expected - k * sigma),
                    "expected_high": expected + k * sigma,
                    "actual": float(arr[-1]),
                    "value_unit": "devices",
                }

    return results


def score_stl_seasonality_break(
    db,
    lookback_days: int = 90,
    details_out: Optional[Dict[int, Dict[str, Any]]] = None,
) -> List[Tuple[int, float]]:
    """STL-inspired seasonality break detector for per-switch device counts.

    For each switch with >= 60 days of history, decomposes the daily
    device-count series into a trend component (scipy.signal.detrend) and a
    seasonal component (weekly average profile).  Computes the residual as
    observed minus trend minus seasonal.  Flags a switch when the most recent
    residual exceeds ``NETMAPPER_ANOMALY_STL_K_SIGMAS`` (default 3.0) sigma
    of the historical residual series.

    Implementation note: a full LOESS-based STL (statsmodels) is not in the
    dep closure.  The approach here uses scipy.signal.detrend for the linear
    trend and a 7-period empirical seasonal profile for the weekly pattern.
    This is a simplified STL that captures the same drift-vs-seasonality
    separation without adding statsmodels as a dependency.

    Minimum history: 60 days (8+ full weeks).  Shorter series are skipped.

    Args:
        db:            SQLAlchemy session.
        lookback_days: How far back to look. Default 90 days.
        details_out:   Optional dict, filled with switch_id -> expected range
                       and actual value for each flagged switch.

    Returns:
        List of ``(switch_id, score)`` pairs for switches above the threshold.
    """
    try:
        from scipy.signal import detrend  # noqa: PLC0415
        from scipy.stats import (  # noqa: PLC0415
            zscore as scipy_zscore,  # noqa: F401  # reserved for future STL residual z-scoring path
        )
        import numpy as np  # noqa: PLC0415
    except ImportError:
        logger.warning(
            "score_stl_seasonality_break: scipy/numpy not installed; skipping"
        )
        return []

    k = _stl_k_sigmas()
    series_map = _build_switch_daily_series(db, lookback_days)
    if not series_map:
        return []

    results: List[Tuple[int, float]] = []

    for sw_id, series in series_map.items():
        arr = np.array(series, dtype=float)
        n = len(arr)

        # Require at least 60 days with actual observations (non-zero
        # device counts) so that the seasonal profile is well-estimated.
        # The series spans lookback_days elements; early slots are often
        # zero if the switch was not yet active.
        nonzero_days = int(np.count_nonzero(arr))
        if nonzero_days < 60:
            continue

        # Step 1: Remove linear trend.
        trend_removed = detrend(arr, type="linear")

        # Step 2: Build a weekly seasonal profile (7 buckets, 0=Mon by
        # convention here; we use position mod 7 since we just need a
        # consistent period).
        period = 7
        seasonal = np.zeros(n)
        for p in range(period):
            indices = np.arange(p, n, period)
            if len(indices) == 0:
                continue
            seasonal[indices] = float(np.mean(trend_removed[indices]))

        # Step 3: Residual = detrended - seasonal.
        residuals = trend_removed - seasonal

        # Exclude the last point from the reference distribution.
        hist_residuals = residuals[:-1]
        if len(hist_residuals) < 2:
            continue

        sigma = float(np.std(hist_residuals, ddof=1))
        if sigma == 0.0:
            continue

        last_residual = float(residuals[-1])
        z = abs(last_residual) / sigma
        if z >= k:
            results.append((sw_id, z))
            if details_out is not None:
                # Expected = trend + weekly pattern; normal range +/- k sigma.
                expected = float(arr[-1]) - last_residual
                details_out[sw_id] = {
                    "expected": expected,
                    "expected_low": max(0.0, expected - k * sigma),
                    "expected_high": expected + k * sigma,
                    "actual": float(arr[-1]),
                    "value_unit": "devices",
                }

    return results


def score_changepoint(
    db,
    lookback_days: int = 60,
    details_out: Optional[Dict[int, Dict[str, Any]]] = None,
) -> List[Tuple[int, float]]:
    """Change-point detector for per-switch daily alert-rate series.

    Uses PELT with the RBF kernel cost (``netmapper.changepoint.pelt_rbf``,
    same results as ``ruptures.Pelt(model="rbf")`` 1.1.10) with penalty
    ``NETMAPPER_ANOMALY_CHANGEPOINT_PEN`` (default 10) to detect change-points
    in each switch's daily alert count series.  Flags a switch where:

    1. A change-point was detected within the last
       ``NETMAPPER_ANOMALY_CHANGEPOINT_RECENT_DAYS`` (default 7) days, AND
    2. The post-change segment mean differs from the pre-change segment mean
       by more than 2 standard deviations of the global residual.

    Score = abs(post_mean - pre_mean) / global_sigma.

    When no alerts exist for a switch or the series is flat, returns nothing.

    Args:
        db:            SQLAlchemy session.
        lookback_days: How far back to build the alert-rate series. Default 60.
        details_out:   Optional dict, filled with switch_id -> pre and post
                       change alert rates and the change day.

    Returns:
        List of ``(switch_id, score)`` pairs for switches with a recent,
        significant change-point.
    """
    try:
        import numpy as np  # noqa: PLC0415

        from netmapper.changepoint import pelt_rbf  # noqa: PLC0415
    except ImportError:
        logger.warning("score_changepoint: numpy/scipy not installed; skipping")
        return []

    pen = _cp_pen()
    recent_days = _cp_recent_days()
    series_map = _build_switch_daily_alert_series(db, lookback_days)
    if not series_map:
        return []

    results: List[Tuple[int, float]] = []

    for sw_id, series in series_map.items():
        arr = np.array(series, dtype=float)
        n = len(arr)
        if n < 4:
            continue

        if np.std(arr) == 0.0:
            # Flat series - no changepoints possible.
            continue

        try:
            breakpoints = pelt_rbf(arr, pen, min_size=2, jump=1)
        except Exception:  # noqa: BLE001
            logger.warning(
                "score_changepoint: change-point detection failed for switch_id=%d",
                sw_id,
                exc_info=True,
            )
            continue

        # breakpoints includes the sentinel end index (n); remove it.
        change_indices = [bp for bp in breakpoints if bp < n]
        if not change_indices:
            continue

        # Check whether the most recent changepoint falls in the recency window.
        last_cp = max(change_indices)
        days_ago = n - 1 - last_cp
        if days_ago > recent_days:
            continue

        # Compute global sigma of residuals (within-segment deviations).
        global_residuals: List[float] = []
        seg_start = 0
        for bp in breakpoints:
            seg_end = min(bp, n)
            seg = arr[seg_start:seg_end]
            if len(seg) >= 2:
                seg_mean = float(np.mean(seg))
                global_residuals.extend([float(v) - seg_mean for v in seg])
            seg_start = seg_end

        if len(global_residuals) < 2:
            continue

        global_sigma = float(np.std(global_residuals, ddof=1))
        if global_sigma == 0.0:
            continue

        # Compare the pre-change and post-change segment means.
        pre_seg = arr[:last_cp]
        post_seg = arr[last_cp:]
        if len(pre_seg) == 0 or len(post_seg) == 0:
            continue

        pre_mean = float(np.mean(pre_seg))
        post_mean = float(np.mean(post_seg))
        score = abs(post_mean - pre_mean) / global_sigma

        if score >= 2.0:
            results.append((sw_id, score))
            if details_out is not None:
                # Expected range: the old level +/- 2 sigma (the flag limit).
                details_out[sw_id] = {
                    "expected": pre_mean,
                    "expected_low": max(0.0, pre_mean - 2.0 * global_sigma),
                    "expected_high": pre_mean + 2.0 * global_sigma,
                    "actual": post_mean,
                    "value_unit": "alerts per day",
                    "change_days_ago": int(days_ago),
                }

    return results


def run_anomaly_scoring(
    db,
    write_audit_row: bool = True,
) -> Dict[str, int]:
    """Run all statistical scorers and persist ``AnomalyResult`` rows.

    For each scorer:
    1. Delete existing rows for that ``kind`` (so the table is a current
       snapshot, not cumulative history).
    2. Run the scorer over all relevant devices/switches.
    3. Write a new row for each device/switch whose score meets the threshold.

    Thresholds:
    - Z-score algorithms (churn, ip_churn, vlan, ewma, stl, changepoint):
      ``NETMAPPER_ANOMALY_THRESHOLD`` (default 2.0).
    - Categorical (unknown): always CATEGORICAL_THRESHOLD=1.0 (flat).

    An AuditLog row with action ``anomaly.run`` is written in the same
    session when ``write_audit_row=True``.  The caller is responsible for
    committing.

    Args:
        db:              SQLAlchemy session.
        write_audit_row: When True (default) write an AuditLog row.

    Returns:
        Dict with keys ``churn``, ``ip_churn``, ``vlan``, ``unknown``,
        ``ewma``, ``stl``, ``changepoint``, each mapping to the count of
        anomaly rows written for that kind.
    """
    from netmapper.database import AnomalyResult, Device  # local import

    threshold = _zscore_threshold()
    summary: Dict[str, int] = {
        "churn": 0,
        "ip_churn": 0,
        "vlan": 0,
        "unknown": 0,
        "ewma": 0,
        "stl": 0,
        "changepoint": 0,
    }

    # Collects (device_id, kind, score, extra) for all rows written this run.
    # ``extra`` carries the threshold, the switch id and the model details
    # for the alert "why". Used by the dispatch bridge at the end when
    # dispatch_alerts_enabled().
    _written_rows: List[Tuple[Any, ...]] = []

    # --------------------------------------------------------------------------
    # Helper: delete all existing rows for a given kind, then write new ones.
    # Pairs are (device_id, score) - used by per-device scorers.
    # --------------------------------------------------------------------------

    def _replace_kind(
        kind: str, pairs: List[Tuple[int, float]], score_threshold: float
    ) -> int:
        """Delete stale rows for *kind*, insert new ones above threshold."""
        db.query(AnomalyResult).filter(AnomalyResult.kind == kind).delete(
            synchronize_session=False
        )
        now = datetime.now(timezone.utc)
        count = 0
        for dev_id, score in pairs:
            if score < score_threshold:
                continue
            row = AnomalyResult(
                device_id=dev_id,
                kind=kind,
                score=score,
                details={"score": score},
                created_at=now,
            )
            db.add(row)
            _written_rows.append((dev_id, kind, score, {"threshold": score_threshold}))
            count += 1
        db.flush()
        return count

    # --------------------------------------------------------------------------
    # Helper: delete all existing rows for a given kind, then write new ones.
    # Pairs are (switch_id, score) - used by per-switch scorers.
    #
    # AnomalyResult.device_id is NOT NULL so we map each switch to its first
    # active device.  Results for switches with no devices are dropped.
    # The switch_id is preserved in the details JSON for downstream consumers.
    # --------------------------------------------------------------------------

    def _replace_kind_switch(
        kind: str,
        pairs: List[Tuple[int, float]],
        score_threshold: float,
        details: Optional[Dict[int, Dict[str, Any]]] = None,
    ) -> int:
        """Delete stale rows for *kind*, insert new switch-level rows."""
        db.query(AnomalyResult).filter(AnomalyResult.kind == kind).delete(
            synchronize_session=False
        )
        if not pairs:
            db.flush()
            return 0

        # Build switch_id -> first_device_id map for relevant switches.
        sw_ids = [sw_id for sw_id, _ in pairs]
        rep_devices: Dict[int, int] = {}
        for dev in (
            db.query(Device)
            .filter(
                Device.switch_id.in_(sw_ids),
                Device.retired_at.is_(None),
            )
            .order_by(Device.id)
            .all()
        ):
            if dev.switch_id not in rep_devices:
                rep_devices[dev.switch_id] = dev.id

        now = datetime.now(timezone.utc)
        count = 0
        for sw_id, score in pairs:
            if score < score_threshold:
                continue
            dev_id = rep_devices.get(sw_id)
            if dev_id is None:
                logger.debug(
                    "anomaly_scoring: no device for switch_id=%d kind=%s; skipping",
                    sw_id,
                    kind,
                )
                continue
            row = AnomalyResult(
                device_id=dev_id,
                kind=kind,
                score=score,
                details={"score": score, "switch_id": sw_id},
                created_at=now,
            )
            db.add(row)
            _written_rows.append(
                (
                    dev_id,
                    kind,
                    score,
                    {
                        "threshold": score_threshold,
                        "switch_id": sw_id,
                        "model": (details or {}).get(sw_id) or {},
                    },
                )
            )
            count += 1
        db.flush()
        return count

    # Load all active (non-retired) devices once - shared by churn + ip_churn.
    try:
        devices = db.query(Device).filter(Device.retired_at.is_(None)).all()
    except Exception:  # noqa: BLE001
        logger.warning(
            "anomaly_scoring: failed to query devices; skipping per-device scorers",
            exc_info=True,
        )
        devices = []

    # --------------------------------------------------------------------------
    # 1. Device churn scorer (per-device z-score)
    # --------------------------------------------------------------------------
    try:
        churn_pairs: List[Tuple[int, float]] = []
        for dev in devices:
            score = score_device_churn(db, dev)
            if score is not None:
                churn_pairs.append((dev.id, score))
        summary["churn"] = _replace_kind("churn", churn_pairs, threshold)
        logger.info(
            "anomaly_scoring: churn scored %d device(s) above threshold",
            summary["churn"],
        )
    except Exception:  # noqa: BLE001
        logger.warning("anomaly_scoring: churn scorer failed", exc_info=True)

    # --------------------------------------------------------------------------
    # 2. IP churn scorer (per-device z-score)
    # --------------------------------------------------------------------------
    try:
        ip_churn_pairs: List[Tuple[int, float]] = []
        for dev in devices:
            score = score_device_ip_churn(db, dev)
            if score is not None:
                ip_churn_pairs.append((dev.id, score))
        summary["ip_churn"] = _replace_kind("ip_churn", ip_churn_pairs, threshold)
        logger.info(
            "anomaly_scoring: ip_churn scored %d device(s) above threshold",
            summary["ip_churn"],
        )
    except Exception:  # noqa: BLE001
        logger.warning("anomaly_scoring: ip_churn scorer failed", exc_info=True)

    # --------------------------------------------------------------------------
    # 3. VLAN outlier scorer (population-level).
    # The scorer already embeds the significance filter (< 5% VLAN fraction).
    # Scores are fraction-based in [0, 1] so the z-score threshold does not
    # apply; pass 0.0 so every qualifying device is written.
    # --------------------------------------------------------------------------
    try:
        vlan_pairs = score_vlan_outliers(db)
        summary["vlan"] = _replace_kind("vlan", vlan_pairs, 0.0)
        logger.info(
            "anomaly_scoring: vlan scored %d device(s) above threshold",
            summary["vlan"],
        )
    except Exception:  # noqa: BLE001
        logger.warning("anomaly_scoring: vlan scorer failed", exc_info=True)

    # --------------------------------------------------------------------------
    # 4. Unknown ghost scorer (categorical; threshold is always 1.0)
    # --------------------------------------------------------------------------
    try:
        unknown_pairs = score_new_unknown_devices(db)
        summary["unknown"] = _replace_kind(
            "unknown", unknown_pairs, CATEGORICAL_THRESHOLD
        )
        logger.info(
            "anomaly_scoring: unknown scored %d device(s)",
            summary["unknown"],
        )
    except Exception:  # noqa: BLE001
        logger.warning("anomaly_scoring: unknown scorer failed", exc_info=True)

    # --------------------------------------------------------------------------
    # 5. EWMA drift scorer (per-switch device-count drift)
    # --------------------------------------------------------------------------
    try:
        ewma_details: Dict[int, Dict[str, Any]] = {}
        ewma_pairs = score_ewma_drift(db, details_out=ewma_details)
        summary["ewma"] = _replace_kind_switch(
            "ewma", ewma_pairs, threshold, ewma_details
        )
        logger.info(
            "anomaly_scoring: ewma scored %d switch(es) above threshold",
            summary["ewma"],
        )
    except Exception:  # noqa: BLE001
        logger.warning("anomaly_scoring: ewma scorer failed", exc_info=True)

    # --------------------------------------------------------------------------
    # 6. STL seasonality-break scorer (per-switch weekly pattern)
    # --------------------------------------------------------------------------
    try:
        stl_details: Dict[int, Dict[str, Any]] = {}
        stl_pairs = score_stl_seasonality_break(db, details_out=stl_details)
        summary["stl"] = _replace_kind_switch("stl", stl_pairs, threshold, stl_details)
        logger.info(
            "anomaly_scoring: stl scored %d switch(es) above threshold",
            summary["stl"],
        )
    except Exception:  # noqa: BLE001
        logger.warning("anomaly_scoring: stl scorer failed", exc_info=True)

    # --------------------------------------------------------------------------
    # 7. Change-point scorer (PELT with RBF cost on alert-rate)
    # --------------------------------------------------------------------------
    try:
        cp_details: Dict[int, Dict[str, Any]] = {}
        cp_pairs = score_changepoint(db, details_out=cp_details)
        summary["changepoint"] = _replace_kind_switch(
            "changepoint", cp_pairs, threshold, cp_details
        )
        logger.info(
            "anomaly_scoring: changepoint scored %d switch(es) above threshold",
            summary["changepoint"],
        )
    except Exception:  # noqa: BLE001
        logger.warning("anomaly_scoring: changepoint scorer failed", exc_info=True)

    # --------------------------------------------------------------------------
    # Audit log row
    # --------------------------------------------------------------------------
    if write_audit_row:
        try:
            from netmapper.audit import write_audit  # noqa: PLC0415

            write_audit(
                db,
                actor=None,
                actor_username="system",
                action="anomaly.run",
                target_type=None,
                context={
                    "churn": summary["churn"],
                    "ip_churn": summary["ip_churn"],
                    "vlan": summary["vlan"],
                    "unknown": summary["unknown"],
                    "ewma": summary["ewma"],
                    "stl": summary["stl"],
                    "changepoint": summary["changepoint"],
                    "threshold": threshold,
                },
            )
        except Exception:  # noqa: BLE001
            logger.warning("anomaly_scoring: failed to write audit row", exc_info=True)

    # --------------------------------------------------------------------------
    # Dispatch bridge: create Alert rows and fire notification channels.
    # Gated by NETMAPPER_ANOMALY_DISPATCH_ALERTS (default true).
    # Runs after the audit row so the session already holds all written rows.
    # The caller must commit after this function returns.
    # --------------------------------------------------------------------------
    if _written_rows and dispatch_alerts_enabled():
        _dispatch_scoring_alerts(db, _written_rows)

    return summary


def _target_names(db, written_rows: List[Tuple[Any, ...]]) -> Dict[str, Dict[int, str]]:
    """Return display names for the devices and switches in *written_rows*.

    Used for the alert "why" text. A failed lookup returns empty maps; the
    why then names the object by id.
    """
    out: Dict[str, Dict[int, str]] = {"devices": {}, "switches": {}}
    try:
        from netmapper.database import Device, Switch  # noqa: PLC0415

        dev_ids = {r[0] for r in written_rows if r[0] is not None}
        sw_ids = {
            r[3].get("switch_id")
            for r in written_rows
            if len(r) > 3 and r[3] and r[3].get("switch_id") is not None
        }
        if dev_ids:
            for d in db.query(Device).filter(Device.id.in_(dev_ids)).all():
                out["devices"][d.id] = d.hostname or d.ip_address or d.mac_address
        if sw_ids:
            for s in db.query(Switch).filter(Switch.id.in_(sw_ids)).all():
                out["switches"][s.id] = s.name or s.ip_address
    except Exception:  # noqa: BLE001
        logger.debug("anomaly_scoring: name lookup for alert why failed", exc_info=True)
    return out


def _dispatch_scoring_alerts(
    db,
    written_rows: List[Tuple[Any, ...]],
) -> None:
    """Create Alert rows for scored anomalies and fire notification channels.

    Called only when NETMAPPER_ANOMALY_DISPATCH_ALERTS is true (default).
    Each (device_id, kind, score[, extra]) tuple above threshold produces one
    Alert row.  ``extra`` (optional) carries the threshold, switch id and
    model details; they go into ``Alert.context["why"]``.  All active
    NotificationChannel rows receive the dispatch.

    Alert.alert_type is set to "anomaly" to distinguish from rule-based alerts.
    Severity is derived from score: >= 3.0 -> high, >= 2.0 -> medium, else -> low.

    This function is synchronous.  When called from the APScheduler background
    thread there is no running asyncio loop, so we build a fresh one.  When
    called from the FastAPI async path the loop is already running; we use
    asyncio.get_event_loop() with a fallback to avoid the "no current event loop"
    error on Python 3.10+.

    All dispatch errors are caught and logged; a single failing channel never
    blocks the rest.
    """
    import asyncio  # noqa: PLC0415

    try:
        from netmapper.database import Alert, NotificationChannel  # noqa: PLC0415
        from netmapper.notifications import NotificationService as _NS  # noqa: PLC0415
    except Exception:  # noqa: BLE001
        logger.warning("anomaly_scoring: dispatch bridge import failed", exc_info=True)
        return

    from netmapper import alert_why as _why  # noqa: PLC0415

    names = _target_names(db, written_rows)

    # Build Alert rows for each written anomaly.
    new_alerts: List[Any] = []
    for row in written_rows:
        dev_id, kind, score = row[0], row[1], row[2]
        extra: Dict[str, Any] = row[3] if len(row) > 3 and row[3] else {}
        severity = _severity_from_score(score)
        switch_id = extra.get("switch_id")
        context: Dict[str, Any] = {"scorer": kind, "device_id": dev_id, "score": score}
        try:
            why = _why.why_for_score(
                kind,
                score,
                extra.get("threshold"),
                device_id=dev_id,
                device_name=names["devices"].get(dev_id),
                switch_id=switch_id,
                switch_name=(
                    names["switches"].get(switch_id) if switch_id is not None else None
                ),
                details=extra.get("model"),
            )
            context = _why.attach_why(context, why)
        except Exception:  # noqa: BLE001 - the alert still fires without a why
            logger.warning("anomaly_scoring: could not build alert why", exc_info=True)
        alert = Alert(
            alert_type="anomaly",
            severity=severity,
            title=f"Anomaly score: {kind}",
            message=(
                f"Statistical anomaly detected: scorer={kind!r} "
                f"device_id={dev_id} score={score:.3f}"
            ),
            context=context,
            device_id=dev_id,
        )
        db.add(alert)
        new_alerts.append(alert)

    if not new_alerts:
        return

    try:
        db.flush()  # Populate alert.id for AlertDelivery FK.
    except Exception:  # noqa: BLE001
        logger.warning("anomaly_scoring: dispatch bridge flush failed", exc_info=True)
        return

    # Fetch active channels once for all alerts.
    try:
        active_channels = (
            db.query(NotificationChannel)
            .filter(NotificationChannel.is_active.is_(True))
            .all()
        )
    except Exception:  # noqa: BLE001
        logger.warning(
            "anomaly_scoring: dispatch bridge channel query failed", exc_info=True
        )
        return

    if not active_channels:
        return

    async def _run_dispatch() -> None:
        for alert in new_alerts:
            for ch in active_channels:
                try:
                    await _NS.dispatch_alert(
                        alert_id=alert.id,
                        channel=ch,
                        config=ch.config or {},
                        subject=alert.title,
                        message=alert.message,
                        context=alert.context,
                        rule_id=None,
                        throttle_per_minute=None,
                        db=db,
                        severity=alert.severity,
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.warning(
                        "anomaly_scoring: dispatch bridge error alert_id=%s "
                        "channel_id=%s: %s",
                        alert.id,
                        getattr(ch, "id", None),
                        exc,
                    )

    # Run in whatever loop context is available.
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            # Called from inside an async context (e.g. FastAPI endpoint's
            # background task or test with asyncio_mode=auto). Schedule as a
            # coroutine on the running loop.
            fut = asyncio.ensure_future(_run_dispatch())
            # We cannot await here (we are in a sync function). The coroutine
            # will run on the loop that is already running. This is intentional:
            # the caller's commit will happen after this function returns, and
            # the dispatch runs concurrently. In the scheduler path, the loop is
            # NOT running, so the else branch below handles that case.
            _ = fut  # noqa: F841 - fire-and-forget
        else:
            loop.run_until_complete(_run_dispatch())
    except RuntimeError:
        # Python 3.10+: get_event_loop() raises RuntimeError when there is no
        # current event loop in a non-main thread (the scheduler's executor
        # thread). Create a fresh loop for this call.
        try:
            new_loop = asyncio.new_event_loop()
            try:
                new_loop.run_until_complete(_run_dispatch())
            finally:
                new_loop.close()
        except Exception:  # noqa: BLE001
            logger.warning(
                "anomaly_scoring: dispatch bridge async run failed", exc_info=True
            )
    except Exception:  # noqa: BLE001
        logger.warning("anomaly_scoring: dispatch bridge failed", exc_info=True)
