"""Alert rule evaluator.

Before this module existed, ``AlertRule`` rows were stored and shown in the
UI, but nothing ever checked them: a user who created a rule got no alert.
This module checks the active rules after each scan and creates one
``Alert`` per match, then sends it to the rule's own notification channels.

When rules run
--------------
* ``evaluate_scan`` runs after a scan has committed (``_run_scan_inner``).
  It reads the scan's ``DeviceObservation`` rows, the switches that failed,
  and the finished ``ScanHistory`` row.
* ``evaluate_scan_crash`` runs when a scan raised before it finished (for
  example a stored credential that does not decrypt). It covers
  ``scan.failed`` and ``credential.decrypt_failed``.
* ``check_offline_rules`` covers ``device.offline`` rules with
  ``minutes_offline``. That condition depends on time, not on a scan, so the
  scheduler runs it once a minute (``offline_check_job``). Rules without
  ``minutes_offline`` fire at the scan that saw the device go offline.

Every entry point catches its own errors. A rule problem never fails a scan.

Safety limits
-------------
* At most ``MAX_ALERTS_PER_RULE_PER_RUN`` alerts per rule per run. Extra
  matches become one summary alert ("and N more"). For the once-a-minute
  ``minutes_offline`` check, one summary per outage wave: while an
  unacknowledged summary of the rule covers the devices still waiting,
  later runs send their alerts (still capped) without a new summary.
* ``arp.growth`` compares the scan's ARP entry count with the previous
  successful scan of the same scope. Scans with an unknown count (a switch
  failed) are not compared.
* ``device.new`` does not fire on the first successful scan: on that scan
  every device is new, and the user would get one alert per device.
  The same holds per switch: the first successful scan that covers a
  switch is its baseline (a scoped first scan, or a switch added later),
  so the devices found on it in that scan do not fire ``device.new``.
* ``switch.unreachable`` fires when a switch changes to failed, not on every
  failed scan of the same switch.
* ``scan.failed`` and ``credential.decrypt_failed`` fire again only after
  the earlier alert of the same rule is acknowledged.
* ``device.offline`` with ``minutes_offline`` fires once per offline period,
  and only for periods that started after the rule was created.
"""

from __future__ import annotations

import asyncio
import logging
import math
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Set

from sqlalchemy import func
from sqlalchemy.orm import Session

from netmapper import alert_why as _why
from netmapper.database import (
    Alert,
    AlertRule,
    Device,
    DeviceObservation,
    NotificationChannel,
    ScanHistory,
    Switch,
)

logger = logging.getLogger(__name__)

# At most this many alerts per rule per run; the rest become one summary.
MAX_ALERTS_PER_RULE_PER_RUN = 50

# How often the scheduler runs the minutes_offline check.
OFFLINE_CHECK_INTERVAL_SECONDS = 60

# ---------------------------------------------------------------------------
# Supported types
# ---------------------------------------------------------------------------

_DEVICE_CONDITIONS = ["vlans", "switch_ids", "vendor"]

#: Canonical rule types the evaluator understands. Keep this list in step
#: with ``SUPPORTED_ALERT_RULE_TYPES`` in the frontend
#: (``frontend/src/pages/alertRuleTypes.ts``).
SUPPORTED_ALERT_TYPES: Dict[str, Dict[str, Any]] = {
    "device.new": {
        "label": "New device",
        "description": "A device is seen for the first time.",
        "conditions": list(_DEVICE_CONDITIONS),
    },
    "device.offline": {
        "label": "Device offline",
        "description": "A known device is no longer seen on any switch.",
        "conditions": list(_DEVICE_CONDITIONS) + ["minutes_offline"],
    },
    "device.online": {
        "label": "Device back online",
        "description": "A device that was offline is seen again.",
        "conditions": list(_DEVICE_CONDITIONS),
    },
    "device.moved": {
        "label": "Device moved to another switch",
        "description": "A device is seen on a different switch.",
        "conditions": list(_DEVICE_CONDITIONS),
    },
    "device.moved_port": {
        "label": "Device moved to another port",
        "description": "A device is seen on a different port of the same switch.",
        "conditions": list(_DEVICE_CONDITIONS),
    },
    "device.ip_changed": {
        "label": "Device IP address changed",
        "description": "A device is seen with a different IP address.",
        "conditions": list(_DEVICE_CONDITIONS),
    },
    "scan.failed": {
        "label": "Scan failed",
        "description": "A scan failed for every switch, or stopped with an error.",
        "conditions": ["include_partial"],
    },
    "switch.unreachable": {
        "label": "Switch unreachable",
        "description": "NETMapper could not connect to a switch (timeout, refused or failed login).",
        "conditions": ["switch_ids"],
    },
    "credential.decrypt_failed": {
        "label": "Stored credentials do not decrypt",
        "description": "A scan stopped because a stored switch secret could not be decrypted.",
        "conditions": [],
    },
    "arp.growth": {
        "label": "ARP table growth",
        "description": (
            "The ARP table grew by more than N% compared with the previous "
            "successful scan of the same switches."
        ),
        "conditions": ["growth_pct"],
    },
}

# Default for the ``growth_pct`` condition of ``arp.growth``.
DEFAULT_ARP_GROWTH_PCT = 10.0

# How many earlier scans ``arp.growth`` reads to find the previous scan of
# the same scope.
_ARP_PREVIOUS_SCAN_LOOKBACK = 200

# Other names accepted for the canonical types (template names, older rows).
_EXTRA_ALIASES: Dict[str, str] = {
    "new_device": "device.new",
    "device_offline": "device.offline",
    "device_online": "device.online",
    "device_back_online": "device.online",
    "device_moved": "device.moved",
    "mac_moved": "device.moved",
    "mac_moved_switch": "device.moved",
    "device_moved_switch": "device.moved",
    "device_moved_port": "device.moved_port",
    "mac_moved_port": "device.moved_port",
    "ip_changed": "device.ip_changed",
    "device_ip_changed": "device.ip_changed",
    "scan_failed": "scan.failed",
    "scan_failure": "scan.failed",
    "switch_unreachable": "switch.unreachable",
    "credential_decrypt_failed": "credential.decrypt_failed",
    "decrypt_failed": "credential.decrypt_failed",
    "arp_table_growth": "arp.growth",
}


def _normalise(alert_type: Any) -> str:
    return str(alert_type or "").strip().lower().replace("-", "_")


_ALIASES: Dict[str, str] = {}
for _canonical in SUPPORTED_ALERT_TYPES:
    _ALIASES[_canonical] = _canonical
    _ALIASES[_canonical.replace(".", "_")] = _canonical
for _alias, _canonical in _EXTRA_ALIASES.items():
    _ALIASES[_normalise(_alias)] = _canonical


def canonical_type(alert_type: Any) -> Optional[str]:
    """Return the canonical type for *alert_type*, or None if unsupported."""
    return _ALIASES.get(_normalise(alert_type))


def is_supported(alert_type: Any) -> bool:
    """True when the evaluator can fire a rule of this type."""
    return canonical_type(alert_type) is not None


def supported_types() -> List[Dict[str, Any]]:
    """The supported types for ``GET /alert-rule-types``."""
    aliases: Dict[str, List[str]] = {k: [] for k in SUPPORTED_ALERT_TYPES}
    for alias, canonical in sorted(_ALIASES.items()):
        if alias != canonical:
            aliases[canonical].append(alias)
    return [
        {
            "type": key,
            "label": info["label"],
            "description": info["description"],
            "conditions": list(info["conditions"]),
            "aliases": aliases[key],
        }
        for key, info in SUPPORTED_ALERT_TYPES.items()
    ]


# ---------------------------------------------------------------------------
# Inputs from the scan
# ---------------------------------------------------------------------------


@dataclass
class FailedSwitch:
    """A switch that failed in a scan, as the evaluator needs it."""

    switch_id: int
    name: str
    error: Optional[str] = None
    code: Optional[str] = None
    # ``last_scan_status`` before this scan: "success", "failure" or None.
    previous_status: Optional[str] = None


@dataclass
class _Event:
    kind: str
    device_id: Optional[int]
    mac: Optional[str]
    ip: Optional[str]
    vlan: Any
    switch_id: Optional[int]
    port: Optional[str]
    vendor: Optional[str]
    name: str
    prev: Dict[str, Any] = field(default_factory=dict)


# Words in a switch error that mean "could not connect".
_UNREACHABLE_MARKERS = (
    "could not connect",
    "timed out",
    "timeout",
    "unreachable",
    "no route to host",
    "connection refused",
)


def is_unreachable_error(error: Optional[str], code: Optional[str] = None) -> bool:
    """True when a switch failure means NETMapper could not connect.

    Host key refusals carry a code and are not "unreachable". The base
    scanner raises "Could not connect ..." for a timeout, a refused
    connection and a failed login alike, so all three count.
    """
    if code or not error:
        return False
    text = error.lower()
    return any(marker in text for marker in _UNREACHABLE_MARKERS)


# ---------------------------------------------------------------------------
# Conditions
# ---------------------------------------------------------------------------


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _int_set(values: Iterable[Any]) -> Set[int]:
    out: Set[int] = set()
    for v in values:
        try:
            out.add(int(v))
        except (TypeError, ValueError):
            logger.debug("alert_rules: ignoring non-integer switch id %r", v)
    return out


def _unknown_vendor(vendor: Optional[str]) -> bool:
    return not vendor or vendor.strip().lower() in {"unknown", "none", "-"}


def _conditions(rule: AlertRule, canonical: str) -> Dict[str, Any]:
    """The rule's conditions that apply to its type. Others are logged."""
    raw = rule.conditions if isinstance(rule.conditions, Mapping) else {}
    allowed = set(SUPPORTED_ALERT_TYPES[canonical]["conditions"])
    out: Dict[str, Any] = {}
    for key, value in raw.items():
        if key in allowed:
            out[key] = value
        else:
            logger.debug(
                "alert_rules: rule id=%s ignores unknown condition %r for type %s",
                rule.id,
                key,
                canonical,
            )
    return out


def _matches(
    conds: Mapping[str, Any],
    *,
    vlan: Any = None,
    switch_id: Optional[int] = None,
    vendor: Optional[str] = None,
) -> bool:
    """Apply the ``vlans``, ``switch_ids`` and ``vendor`` filters."""
    if "vlans" in conds and conds["vlans"] not in (None, []):
        wanted = {str(v).strip() for v in _as_list(conds["vlans"])}
        if vlan is None or str(vlan).strip() not in wanted:
            return False
    if "switch_ids" in conds and conds["switch_ids"] not in (None, []):
        if switch_id is None or switch_id not in _int_set(
            _as_list(conds["switch_ids"])
        ):
            return False
    if "vendor" in conds:
        want = conds["vendor"]
        if want is None:
            # Template "new-unknown-vendor": only devices without a vendor.
            if not _unknown_vendor(vendor):
                return False
        elif str(want).strip():
            if not vendor or str(want).strip().lower() not in vendor.lower():
                return False
    return True


def _minutes_offline(conds: Mapping[str, Any]) -> int:
    try:
        return max(0, int(conds.get("minutes_offline") or 0))
    except (TypeError, ValueError):
        return 0


# ---------------------------------------------------------------------------
# Alert building
# ---------------------------------------------------------------------------


def _device_name(device: Optional[Device], mac: Optional[str]) -> str:
    if device is not None:
        return device.hostname or device.ip_address or device.mac_address or "?"
    return mac or "?"


def _where(sw_names: Mapping[int, str], switch_id: Optional[int], port: Any) -> str:
    parts = []
    if switch_id is not None:
        parts.append(f"switch {sw_names.get(switch_id, f'#{switch_id}')}")
    if port:
        parts.append(f"port {port}")
    return " ".join(parts) if parts else "an unknown place"


def _device_alert(
    rule: AlertRule,
    ev: _Event,
    *,
    scan_id: Optional[int],
    sw_names: Mapping[int, str],
    minutes: int = 0,
    observed_minutes: Optional[int] = None,
    started_at: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Title, message and context for one device event."""
    where = _where(sw_names, ev.switch_id, ev.port)
    vlan_txt = f", VLAN {ev.vlan}" if ev.vlan not in (None, "") else ""
    ip_txt = f", IP {ev.ip}" if ev.ip else ""
    vendor_txt = ev.vendor if not _unknown_vendor(ev.vendor) else "unknown vendor"
    prev_where = _where(sw_names, ev.prev.get("switch_id"), ev.prev.get("port"))
    observed: Any = None
    threshold: Any = None
    unit: Optional[str] = None

    if ev.kind == "device.new":
        title = f"New device: {ev.name}"
        message = f"New device {ev.mac} ({vendor_txt}) on {where}{vlan_txt}{ip_txt}."
        summary = (
            f"Device {ev.mac} ({vendor_txt}) was seen for the first time on {where}."
        )
    elif ev.kind == "device.offline":
        title = f"Device offline: {ev.name}"
        if minutes:
            seen = max(minutes, observed_minutes or 0)
            message = (
                f"Device {ev.mac} has not been seen for {seen} minutes. "
                f"It was last seen on {where}{vlan_txt}{ip_txt}."
            )
            summary = (
                f"Device {ev.mac} has been offline for {seen} minutes; "
                f"the rule fires after {minutes} minutes."
            )
            observed, threshold, unit = seen, minutes, "minutes"
        else:
            message = (
                f"Device {ev.mac} was not seen in the last scan. "
                f"It was last seen on {where}{vlan_txt}{ip_txt}."
            )
            summary = f"Device {ev.mac} was not seen on any switch in the last scan."
    elif ev.kind == "device.online":
        title = f"Device back online: {ev.name}"
        message = f"Device {ev.mac} is back online on {where}{vlan_txt}{ip_txt}."
        summary = f"Device {ev.mac} was offline and is seen again on {where}."
    elif ev.kind == "device.moved":
        title = f"Device moved to another switch: {ev.name}"
        message = f"Device {ev.mac} moved from {prev_where} to {where}."
        summary = f"Device {ev.mac} was on {prev_where} and is now on {where}."
    elif ev.kind == "device.moved_port":
        title = f"Device moved to another port: {ev.name}"
        message = (
            f"Device {ev.mac} moved from port {ev.prev.get('port') or '?'} "
            f"to port {ev.port or '?'} on {_where(sw_names, ev.switch_id, None)}."
        )
        summary = (
            f"Device {ev.mac} changed port on the same switch, from "
            f"{ev.prev.get('port') or '?'} to {ev.port or '?'}."
        )
    else:  # device.ip_changed
        title = f"Device IP address changed: {ev.name}"
        message = (
            f"Device {ev.mac} changed IP address from "
            f"{ev.prev.get('ip') or 'none'} to {ev.ip or 'none'}."
        )
        summary = (
            f"Device {ev.mac} had IP address {ev.prev.get('ip') or 'none'} "
            f"and now has {ev.ip or 'none'}."
        )
        observed = ev.ip

    context: Dict[str, Any] = {
        "rule_id": rule.id,
        "rule_name": rule.name,
        "event": ev.kind,
        "scan_id": scan_id,
        "device_id": ev.device_id,
        "mac_address": ev.mac,
        "ip_address": ev.ip,
        "vlan": ev.vlan,
        "switch_id": ev.switch_id,
        "port": ev.port,
        "vendor": ev.vendor,
    }
    if ev.prev:
        context["previous"] = dict(ev.prev)
    why = _why.build_why(
        summary=summary,
        source="alert_rule",
        rule_id=rule.id,
        rule_name=rule.name,
        condition=SUPPORTED_ALERT_TYPES[ev.kind]["description"],
        threshold=threshold,
        observed=observed,
        unit=unit,
        window=(
            f"at least {minutes} minutes offline"
            if minutes
            else ("scan " + str(scan_id) if scan_id is not None else None)
        ),
        target_type="device",
        target_id=ev.device_id,
        target_name=ev.name,
        port=ev.port,
        started_at=started_at,
    )
    return {
        "device_id": ev.device_id,
        "title": title,
        "message": message,
        "context": _why.attach_why(context, why),
    }


def _summary_alert(
    rule: AlertRule,
    canonical: str,
    extra: int,
    total: int,
    scan_id: Optional[int],
    wave_started_at: Optional[datetime] = None,
) -> Dict[str, Any]:
    where = f" in scan {scan_id}" if scan_id is not None else ""
    message = (
        f"Rule {rule.name} matched {total} times{where}. NETMapper created "
        f"{MAX_ALERTS_PER_RULE_PER_RUN} alerts and this summary for the other {extra}."
    )
    why_summary = (
        f"Rule {rule.name} matched {total} times; {extra} matches have no "
        "alert of their own."
    )
    if wave_started_at is not None:
        # minutes_offline check: the other devices get their own alerts in
        # the next checks, but no further summary for this outage.
        message += (
            " The other devices get their own alerts in the next checks, "
            "without another summary while this one is not acknowledged."
        )
        why_summary = (
            f"Rule {rule.name} matched {total} times; {extra} matches get "
            "their own alerts in later checks."
        )
    why = _why.build_why(
        summary=why_summary,
        source="alert_rule",
        rule_id=rule.id,
        rule_name=rule.name,
        condition=SUPPORTED_ALERT_TYPES[canonical]["description"],
        threshold=MAX_ALERTS_PER_RULE_PER_RUN,
        observed=total,
        unit="matches",
        target_type="network",
        target_name="all devices",
    )
    context: Dict[str, Any] = {
        "rule_id": rule.id,
        "rule_name": rule.name,
        "event": canonical,
        "scan_id": scan_id,
        "summary": True,
        "not_shown": extra,
        "total": total,
    }
    if wave_started_at is not None:
        context["wave_started_at"] = _aware(wave_started_at).isoformat()
    return {
        "device_id": None,
        "title": f"{rule.name}: and {extra} more",
        "message": message,
        "context": _why.attach_why(context, why),
    }


def _capped(
    rule: AlertRule,
    canonical: str,
    items: List[Dict[str, Any]],
    scan_id: Optional[int],
    *,
    with_summary: bool = True,
    wave_started_at: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """At most ``MAX_ALERTS_PER_RULE_PER_RUN`` items, plus one summary.

    ``with_summary=False`` keeps the cap but adds no summary (an open
    summary already covers these matches).
    """
    if len(items) <= MAX_ALERTS_PER_RULE_PER_RUN:
        return items
    kept = items[:MAX_ALERTS_PER_RULE_PER_RUN]
    if not with_summary:
        return kept
    extra = len(items) - MAX_ALERTS_PER_RULE_PER_RUN
    return kept + [
        _summary_alert(rule, canonical, extra, len(items), scan_id, wave_started_at)
    ]


def _has_open_wave_summary(db: Session, rule: AlertRule, since: datetime) -> bool:
    """True when the rule has an unacknowledged summary from this outage wave.

    The wave started at *since*: the earliest offline time of the devices
    still waiting for an alert. A summary created at or after it already
    counted those devices.
    """
    for created, context in db.query(Alert.created_at, Alert.context).filter(
        Alert.alert_rule_id == rule.id,
        Alert.device_id.is_(None),
        Alert.is_acknowledged.is_(False),
    ):
        if not (isinstance(context, Mapping) and context.get("summary")):
            continue
        if created is not None and _aware(created) >= _aware(since):
            return True
    return False


def _add_alerts(
    db: Session, rule: AlertRule, canonical: str, items: List[Dict[str, Any]]
) -> List[Alert]:
    created: List[Alert] = []
    for item in items:
        alert = Alert(
            alert_rule_id=rule.id,
            device_id=item.get("device_id"),
            alert_type=canonical,
            severity=rule.severity or "info",
            title=item["title"][:500],
            message=item["message"],
            context=item["context"],
        )
        db.add(alert)
        created.append(alert)
    return created


def _has_open_alert(db: Session, rule: AlertRule, **filters: Any) -> bool:
    q = db.query(Alert.id).filter(
        Alert.alert_rule_id == rule.id, Alert.is_acknowledged.is_(False)
    )
    for key, value in filters.items():
        q = q.filter(getattr(Alert, key) == value)
    return q.first() is not None


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------


def _run_coro(factory: Callable[[], Any]) -> None:
    """Run a coroutine to completion from sync code.

    The scan worker and the scheduler run on threads without an event loop,
    so ``asyncio.run`` works there. If a loop already runs on this thread,
    run the coroutine on a helper thread and wait for it.
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        asyncio.run(factory())
        return
    errors: List[BaseException] = []

    def _target() -> None:
        try:
            asyncio.run(factory())
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    worker = threading.Thread(target=_target, name="alert-rule-dispatch", daemon=True)
    worker.start()
    worker.join()
    if errors:
        raise errors[0]


def dispatch(db: Session, pairs: List[tuple]) -> None:
    """Send each ``(rule, alert)`` pair to the rule's active channels only.

    Passes ``rule_id`` and the rule's throttle so the per-rule throttle
    works, and the session so ``AlertDelivery`` rows are written.
    """
    if not pairs:
        return
    from netmapper.notifications import NotificationService as _NS  # noqa: PLC0415

    wanted: Set[int] = set()
    for rule, _alert in pairs:
        wanted |= _int_set(_as_list(rule.notification_channel_ids))
    if not wanted:
        return
    try:
        channels = {
            ch.id: ch
            for ch in db.query(NotificationChannel)
            .filter(
                NotificationChannel.id.in_(wanted),
                NotificationChannel.is_active.is_(True),
            )
            .all()
        }
    except Exception:  # noqa: BLE001 - a channel config that does not decrypt
        logger.warning(
            "alert_rules: could not load notification channels", exc_info=True
        )
        return

    async def _send() -> None:
        for rule, alert in pairs:
            for ch_id in sorted(_int_set(_as_list(rule.notification_channel_ids))):
                ch = channels.get(ch_id)
                if ch is None:
                    continue
                try:
                    await _NS.dispatch_alert(
                        alert_id=alert.id,
                        channel=ch,
                        config=ch.config or {},
                        subject=alert.title,
                        message=alert.message,
                        context=alert.context,
                        rule_id=rule.id,
                        throttle_per_minute=rule.throttle_per_minute,
                        db=db,
                        severity=alert.severity,
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.warning(
                        "alert_rules: dispatch failed alert_id=%s channel_id=%s: %s",
                        alert.id,
                        ch_id,
                        exc,
                    )

    try:
        _run_coro(_send)
    except Exception:  # noqa: BLE001
        logger.warning("alert_rules: dispatch run failed", exc_info=True)


def _commit_and_dispatch(db: Session, pairs: List[tuple]) -> int:
    if not pairs:
        return 0
    db.commit()
    dispatch(db, pairs)
    return len(pairs)


# ---------------------------------------------------------------------------
# Rule loading
# ---------------------------------------------------------------------------


def _active_rules(db: Session, kinds: Optional[Set[str]] = None) -> List[tuple]:
    """Active rules as ``(rule, canonical)``; unsupported ones are skipped."""
    out: List[tuple] = []
    for rule in (
        db.query(AlertRule)
        .filter(AlertRule.is_active.is_(True))
        .order_by(AlertRule.id)
        .all()
    ):
        canonical = canonical_type(rule.alert_type)
        if canonical is None:
            logger.debug(
                "alert_rules: rule id=%s has unsupported type %r; it never fires",
                rule.id,
                rule.alert_type,
            )
            continue
        if kinds is None or canonical in kinds:
            out.append((rule, canonical))
    return out


def _switch_names(db: Session) -> Dict[int, str]:
    return {
        sid: (name or ip or f"#{sid}")
        for sid, name, ip in db.query(Switch.id, Switch.name, Switch.ip_address).all()
    }


def _is_first_scan(db: Session, history: ScanHistory) -> bool:
    """True when no earlier scan finished with success and real work."""
    earlier = (
        db.query(ScanHistory.id)
        .filter(
            ScanHistory.id != history.id,
            ScanHistory.status == "success",
            ScanHistory.switch_count > 0,
        )
        .first()
    )
    return earlier is None


def _baseline_switch_ids(
    db: Session,
    scan_id: int,
    events: Iterable["_Event"],
    previously_ok_switch_ids: Iterable[int],
) -> Set[int]:
    """Switches for which this scan is their first successful covered scan.

    A switch is already baselined when its last scan before this one
    succeeded (``previously_ok_switch_ids``), or when an earlier scan left a
    change event on it (it succeeded once, then failed). Only switches with
    a ``device.new`` event in this scan are checked.
    """
    known_ok = set(previously_ok_switch_ids)
    candidates = {
        ev.switch_id
        for ev in events
        if ev.kind == "device.new"
        and ev.switch_id is not None
        and ev.switch_id not in known_ok
    }
    if not candidates:
        return set()
    seen_before = {
        sid
        for (sid,) in db.query(DeviceObservation.switch_id)
        .filter(
            DeviceObservation.switch_id.in_(candidates),
            DeviceObservation.scan_id != scan_id,
        )
        .distinct()
        .all()
    }
    return candidates - seen_before


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------


def _scan_events(
    db: Session, scan_id: int, previous_state: Mapping[int, Mapping[str, Any]]
) -> List[_Event]:
    obs_rows = (
        db.query(DeviceObservation)
        .filter(DeviceObservation.scan_id == scan_id)
        .order_by(DeviceObservation.id)
        .all()
    )
    dev_ids = {o.device_id for o in obs_rows if o.device_id is not None}
    devices = (
        {d.id: d for d in db.query(Device).filter(Device.id.in_(dev_ids)).all()}
        if dev_ids
        else {}
    )
    events: List[_Event] = []
    for o in obs_rows:
        dev = devices.get(o.device_id) if o.device_id is not None else None
        prev = dict(previous_state.get(o.device_id, {})) if o.device_id else {}
        switch_id = o.switch_id
        if o.event_type == "new":
            kind = "device.new"
        elif o.event_type == "offline":
            kind = "device.offline"
            # An offline row has no switch; use the last known one.
            switch_id = dev.switch_id if dev is not None else None
        elif o.event_type == "online":
            kind = "device.online"
        elif o.event_type == "ip_changed":
            kind = "device.ip_changed"
        elif o.event_type == "moved":
            same_switch = (
                "switch_id" in prev
                and prev.get("switch_id") is not None
                and prev.get("switch_id") == o.switch_id
            )
            kind = "device.moved_port" if same_switch else "device.moved"
        else:
            continue
        events.append(
            _Event(
                kind=kind,
                device_id=o.device_id,
                mac=o.mac_address,
                ip=o.ip_address,
                vlan=o.vlan,
                switch_id=switch_id,
                port=o.port,
                vendor=dev.vendor if dev is not None else None,
                name=_device_name(dev, o.mac_address),
                prev=prev,
            )
        )
    return events


def evaluate_scan(
    db: Session,
    *,
    scan_id: int,
    history: ScanHistory,
    failed_switches: Optional[List[FailedSwitch]] = None,
    previous_state: Optional[Mapping[int, Mapping[str, Any]]] = None,
    previously_ok_switch_ids: Optional[Iterable[int]] = None,
) -> int:
    """Check the active rules against a finished scan.

    Call after the scan's commit. Creates the alerts, commits, then sends
    them. Returns the number of alerts created. Raises on database errors;
    use ``run_after_scan`` for the never-raises wrapper.

    ``previously_ok_switch_ids`` lists the switches whose last scan before
    this one succeeded. When given, ``device.new`` also skips the switches
    that this scan covers for the first time (see ``_baseline_switch_ids``).
    """
    rules = _active_rules(db)
    if not rules:
        return 0
    failed_switches = failed_switches or []
    previous_state = previous_state or {}
    sw_names = _switch_names(db)

    device_kinds = {k for k in SUPPORTED_ALERT_TYPES if k.startswith("device.")}
    events: List[_Event] = []
    if any(c in device_kinds for _r, c in rules):
        events = _scan_events(db, scan_id, previous_state)
    first_scan = any(c == "device.new" for _r, c in rules) and _is_first_scan(
        db, history
    )
    if first_scan:
        logger.info(
            "alert_rules: scan_id=%s is the first successful scan; "
            "device.new rules do not fire on it",
            scan_id,
        )
    baseline_switches: Set[int] = set()
    if (
        not first_scan
        and previously_ok_switch_ids is not None
        and any(c == "device.new" for _r, c in rules)
    ):
        baseline_switches = _baseline_switch_ids(
            db, scan_id, events, previously_ok_switch_ids
        )
        if baseline_switches:
            logger.info(
                "alert_rules: scan_id=%s is the first successful scan of "
                "switch ids %s; device.new rules do not fire for them",
                scan_id,
                sorted(baseline_switches),
            )

    pairs: List[tuple] = []
    for rule, canonical in rules:
        conds = _conditions(rule, canonical)
        items: List[Dict[str, Any]] = []

        if canonical in device_kinds:
            if canonical == "device.new" and first_scan:
                continue
            if canonical == "device.offline" and _minutes_offline(conds) > 0:
                continue  # handled by check_offline_rules
            for ev in events:
                if ev.kind != canonical:
                    continue
                if canonical == "device.new" and ev.switch_id in baseline_switches:
                    continue
                if not _matches(
                    conds, vlan=ev.vlan, switch_id=ev.switch_id, vendor=ev.vendor
                ):
                    continue
                items.append(
                    _device_alert(rule, ev, scan_id=scan_id, sw_names=sw_names)
                )

        elif canonical == "scan.failed":
            partial = bool(conds.get("include_partial"))
            failed = history.status == "failure" or (
                partial and bool(history.error_message)
            )
            if failed and not _has_open_alert(db, rule, alert_type=canonical):
                items.append(_scan_failed_alert(rule, scan_id, history.error_message))

        elif canonical == "switch.unreachable":
            for fs in failed_switches:
                if not is_unreachable_error(fs.error, fs.code):
                    continue
                if fs.previous_status == "failure":
                    continue  # still down; it fired when it went down
                if not _matches(conds, switch_id=fs.switch_id):
                    continue
                items.append(_switch_alert(rule, fs, scan_id))

        elif canonical == "arp.growth":
            item = _arp_growth_item(db, rule, conds, history, scan_id)
            if item is not None:
                items.append(item)

        # credential.decrypt_failed fires from evaluate_scan_crash only.

        if items:
            for alert in _add_alerts(
                db, rule, canonical, _capped(rule, canonical, items, scan_id)
            ):
                pairs.append((rule, alert))

    return _commit_and_dispatch(db, pairs)


def _growth_pct(conds: Mapping[str, Any]) -> float:
    """The ``growth_pct`` condition; the default when missing or invalid."""
    raw = conds.get("growth_pct")
    if raw is None or isinstance(raw, bool):
        return DEFAULT_ARP_GROWTH_PCT
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return DEFAULT_ARP_GROWTH_PCT
    if math.isnan(value) or value < 0:
        return DEFAULT_ARP_GROWTH_PCT
    return value


def _scope_key(switch_ids: Any) -> Optional[tuple]:
    """Scan scope as a comparable value. None means "all active switches"."""
    if switch_ids is None:
        return None
    return tuple(sorted(_int_set(_as_list(switch_ids))))


def _previous_arp_scan(db: Session, history: ScanHistory) -> Optional[ScanHistory]:
    """The latest earlier successful scan of the same scope with an ARP count."""
    scope = _scope_key(history.switch_ids)
    q = db.query(ScanHistory).filter(
        ScanHistory.status == "success",
        ScanHistory.arp_entry_count.isnot(None),
    )
    if history.id is not None:
        q = q.filter(ScanHistory.id < history.id)
    for row in (
        q.order_by(ScanHistory.id.desc()).limit(_ARP_PREVIOUS_SCAN_LOOKBACK).all()
    ):
        if _scope_key(row.switch_ids) == scope:
            return row
    return None


def _arp_growth_item(
    db: Session,
    rule: AlertRule,
    conds: Mapping[str, Any],
    history: ScanHistory,
    scan_id: Optional[int],
) -> Optional[Dict[str, Any]]:
    """An ``arp.growth`` alert when this scan's ARP count grew enough.

    Compares with the previous successful scan of the same scope. No alert
    when either count is unknown (a switch failed), or when the previous
    count is 0 (a percentage of 0 has no meaning).
    """
    current = history.arp_entry_count
    if history.status != "success" or current is None:
        return None
    previous = _previous_arp_scan(db, history)
    if previous is None or not previous.arp_entry_count:
        return None
    before = int(previous.arp_entry_count)
    threshold = _growth_pct(conds)
    growth = (current - before) * 100.0 / before
    if growth <= threshold:
        return None
    pct_txt = f"{growth:.1f}".rstrip("0").rstrip(".")
    thr_txt = f"{threshold:.1f}".rstrip("0").rstrip(".")
    message = (
        f"The ARP table grew by {pct_txt}% from {before} to {current} entries "
        f"since scan {previous.scan_id}. The rule fires above {thr_txt}%."
    )
    why = _why.build_why(
        summary=(
            f"The ARP table has {current} entries; the previous scan of the "
            f"same switches had {before}."
        ),
        source="alert_rule",
        rule_id=rule.id,
        rule_name=rule.name,
        condition=SUPPORTED_ALERT_TYPES["arp.growth"]["description"],
        threshold=threshold,
        observed=round(growth, 1),
        unit="percent",
        window=(
            f"scan {previous.scan_id} to scan {scan_id}"
            if scan_id is not None
            else None
        ),
        target_type="network",
        target_name="ARP table",
    )
    return {
        "device_id": None,
        "title": f"ARP table grew by {pct_txt}%",
        "message": message,
        "context": _why.attach_why(
            {
                "rule_id": rule.id,
                "rule_name": rule.name,
                "event": "arp.growth",
                "scan_id": scan_id,
                "previous_scan_id": previous.scan_id,
                "arp_entry_count": current,
                "previous_arp_entry_count": before,
                "growth_pct": round(growth, 1),
                "threshold_pct": threshold,
            },
            why,
        ),
    }


def _scan_failed_alert(
    rule: AlertRule, scan_id: Optional[int], error: Optional[str]
) -> Dict[str, Any]:
    detail = error or "The scan stopped with an error."
    scan_txt = f"Scan {scan_id}" if scan_id is not None else "A scheduled scan"
    why = _why.build_why(
        summary=f"{scan_txt} failed: {detail}",
        source="alert_rule",
        rule_id=rule.id,
        rule_name=rule.name,
        condition=SUPPORTED_ALERT_TYPES["scan.failed"]["description"],
        window=f"scan {scan_id}" if scan_id is not None else None,
        target_type="network",
        target_name="scan",
    )
    return {
        "device_id": None,
        "title": "Scan failed",
        "message": f"{scan_txt} failed. {detail}",
        "context": _why.attach_why(
            {
                "rule_id": rule.id,
                "rule_name": rule.name,
                "event": "scan.failed",
                "scan_id": scan_id,
                "error": error,
            },
            why,
        ),
    }


def _switch_alert(
    rule: AlertRule, fs: FailedSwitch, scan_id: Optional[int]
) -> Dict[str, Any]:
    error = (fs.error or "").strip()[:500]
    why = _why.build_why(
        summary=f"NETMapper could not connect to switch {fs.name}: {error}",
        source="alert_rule",
        rule_id=rule.id,
        rule_name=rule.name,
        condition=SUPPORTED_ALERT_TYPES["switch.unreachable"]["description"],
        window=f"scan {scan_id}" if scan_id is not None else None,
        target_type="switch",
        target_id=fs.switch_id,
        target_name=fs.name,
    )
    return {
        "device_id": None,
        "title": f"Switch unreachable: {fs.name}",
        "message": f"NETMapper could not connect to switch {fs.name}. {error}",
        "context": _why.attach_why(
            {
                "rule_id": rule.id,
                "rule_name": rule.name,
                "event": "switch.unreachable",
                "scan_id": scan_id,
                "switch_id": fs.switch_id,
                "switch_name": fs.name,
                "error": error,
            },
            why,
        ),
    }


def evaluate_scan_crash(
    db: Session, *, scan_id: Optional[int], error: BaseException
) -> int:
    """Fire ``scan.failed`` and ``credential.decrypt_failed`` for a crashed scan.

    Never raises. Call after the crash has been rolled back and recorded.
    """
    try:
        from netmapper.crypto import DecryptionError  # noqa: PLC0415

        decrypt = isinstance(error, DecryptionError)
        rules = _active_rules(db, {"scan.failed", "credential.decrypt_failed"})
        pairs: List[tuple] = []
        for rule, canonical in rules:
            if canonical == "credential.decrypt_failed" and not decrypt:
                continue
            if _has_open_alert(db, rule, alert_type=canonical):
                continue
            if canonical == "scan.failed":
                item = _scan_failed_alert(rule, scan_id, str(error)[:1000])
            else:
                item = _decrypt_alert(rule, scan_id, str(error)[:1000])
            for alert in _add_alerts(db, rule, canonical, [item]):
                pairs.append((rule, alert))
        return _commit_and_dispatch(db, pairs)
    except Exception:  # noqa: BLE001
        logger.warning("alert_rules: crash evaluation failed", exc_info=True)
        try:
            db.rollback()
        except Exception:  # noqa: BLE001
            pass
        return 0


def _decrypt_alert(
    rule: AlertRule, scan_id: Optional[int], error: str
) -> Dict[str, Any]:
    why = _why.build_why(
        summary=(
            "A scan stopped because a stored switch secret could not be decrypted "
            "with the configured key."
        ),
        source="alert_rule",
        rule_id=rule.id,
        rule_name=rule.name,
        condition=SUPPORTED_ALERT_TYPES["credential.decrypt_failed"]["description"],
        window=f"scan {scan_id}" if scan_id is not None else None,
        target_type="network",
        target_name="stored credentials",
    )
    return {
        "device_id": None,
        "title": "Stored credentials could not be decrypted",
        "message": (
            "A scan stopped because a stored switch secret could not be decrypted. "
            f"{error}"
        ),
        "context": _why.attach_why(
            {
                "rule_id": rule.id,
                "rule_name": rule.name,
                "event": "credential.decrypt_failed",
                "scan_id": scan_id,
            },
            why,
        ),
    }


def run_after_scan(db: Session, **kwargs: Any) -> int:
    """``evaluate_scan`` that never raises. Returns alerts created (0 on error)."""
    try:
        return evaluate_scan(db, **kwargs)
    except Exception:  # noqa: BLE001 - a rule problem must never fail a scan
        logger.warning("alert_rules: evaluation after scan failed", exc_info=True)
        try:
            db.rollback()
        except Exception:  # noqa: BLE001
            pass
        return 0


def check_offline_rules(db: Session, now: Optional[datetime] = None) -> int:
    """Fire ``device.offline`` rules that have ``minutes_offline``.

    A device matches when it is still offline and its latest ``offline``
    observation is at least N minutes old. It fires once per offline
    period: an alert of the same rule for the same device created after the
    device went offline stops a second one. Offline periods that started
    before the rule was created are skipped, so a new rule does not report
    every device that went offline long ago.
    """
    now = now or datetime.now(timezone.utc)
    rules = [
        (rule, conds)
        for rule, canonical in _active_rules(db, {"device.offline"})
        for conds in [_conditions(rule, canonical)]
        if _minutes_offline(conds) > 0
    ]
    if not rules:
        return 0
    sw_names = _switch_names(db)
    latest = (
        db.query(
            DeviceObservation.device_id.label("device_id"),
            func.max(DeviceObservation.observed_at).label("offline_at"),
        )
        .filter(
            DeviceObservation.event_type == "offline",
            DeviceObservation.device_id.isnot(None),
        )
        .group_by(DeviceObservation.device_id)
        .subquery()
    )
    pairs: List[tuple] = []
    for rule, conds in rules:
        minutes = _minutes_offline(conds)
        cutoff = now - timedelta(minutes=minutes)
        q = (
            db.query(Device, latest.c.offline_at)
            .join(latest, latest.c.device_id == Device.id)
            .filter(Device.is_active.is_(False), latest.c.offline_at <= cutoff)
        )
        if rule.created_at is not None:
            q = q.filter(latest.c.offline_at >= rule.created_at)
        rows = q.order_by(latest.c.offline_at, Device.id).all()
        if not rows:
            continue
        min_offline = min(r[1] for r in rows)
        fired: Dict[int, List[Any]] = {}
        for dev_id, created in (
            db.query(Alert.device_id, Alert.created_at)
            .filter(
                Alert.alert_rule_id == rule.id,
                Alert.device_id.in_([r[0].id for r in rows]),
                Alert.created_at >= min_offline,
            )
            .all()
        ):
            fired.setdefault(dev_id, []).append(created)

        items: List[Dict[str, Any]] = []
        wave_start: Optional[datetime] = None
        for dev, offline_at in rows:
            if any(_aware(c) >= _aware(offline_at) for c in fired.get(dev.id, [])):
                continue
            if not _matches(
                conds, vlan=dev.vlan, switch_id=dev.switch_id, vendor=dev.vendor
            ):
                continue
            ev = _Event(
                kind="device.offline",
                device_id=dev.id,
                mac=dev.mac_address,
                ip=dev.ip_address,
                vlan=dev.vlan,
                switch_id=dev.switch_id,
                port=dev.port,
                vendor=dev.vendor,
                name=_device_name(dev, dev.mac_address),
            )
            item = _device_alert(
                rule,
                ev,
                scan_id=None,
                sw_names=sw_names,
                minutes=minutes,
                observed_minutes=int(
                    (_aware(now) - _aware(offline_at)).total_seconds() // 60
                ),
                started_at=_aware(offline_at),
            )
            item["context"]["offline_since"] = _aware(offline_at).isoformat()
            items.append(item)
            if wave_start is None or _aware(offline_at) < wave_start:
                wave_start = _aware(offline_at)
        if items:
            # The check runs every minute. Over the cap, only the first run
            # of an outage wave adds the "and N more" summary; later runs
            # send the devices left over without a new summary.
            with_summary = True
            if (
                len(items) > MAX_ALERTS_PER_RULE_PER_RUN
                and wave_start is not None
                and _has_open_wave_summary(db, rule, wave_start)
            ):
                with_summary = False
            capped = _capped(
                rule,
                "device.offline",
                items,
                None,
                with_summary=with_summary,
                wave_started_at=wave_start,
            )
            for alert in _add_alerts(db, rule, "device.offline", capped):
                pairs.append((rule, alert))
    return _commit_and_dispatch(db, pairs)


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def offline_check_job() -> None:
    """APScheduler job: run ``check_offline_rules`` in its own session."""
    from netmapper.database import SessionLocal  # noqa: PLC0415

    db = SessionLocal()
    try:
        created = check_offline_rules(db)
        if created:
            logger.info("alert_rules: offline check created %d alerts", created)
    except Exception:  # noqa: BLE001
        logger.warning("alert_rules: offline check failed", exc_info=True)
        try:
            db.rollback()
        except Exception:  # noqa: BLE001
            pass
    finally:
        db.close()
