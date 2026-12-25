"""Plain-language "why" for alerts.

Every alert that NETMapper creates stores a small ``why`` object under
``Alert.context["why"]``. It says, in plain words, why the alert fired:

- ``summary``: one sentence, used as the "Why:" line in notifications.
- ``source``: what created the alert (``anomaly_scoring``,
  ``anomaly_detector``, ``alert_rule``, ``rule_test``).
- ``rule``: the alert rule (id and name) when a rule fired it.
- ``condition``, ``threshold``, ``observed``, ``unit``, ``window``: the
  check, the limit, the value seen and the time window it looked at.
- ``target``: the device, switch or port the alert is about.
- ``started_at``: when the condition started (ISO 8601, UTC).
- ``model``: for statistical anomalies, the model (EWMA, STL,
  change-point and others), its reason, and the expected range against the
  actual value.

The object lives in the existing JSON ``context`` column, so no schema
change is needed and alerts from before this change simply have no
``why``. Readers must treat every field as optional.
"""

from __future__ import annotations

import math
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Mapping, Optional

WHY_KEY = "why"
WHY_VERSION = 1

# One notification line stays short; the full object is in the app.
_WHY_LINE_MAX = 300


def _num(value: Any) -> Any:
    """Return a JSON-safe, rounded number (numpy floats included)."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    try:
        f = float(value)
    except (TypeError, ValueError):
        return value
    if math.isnan(f) or math.isinf(f):
        return None
    return round(f, 2)


def _iso(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _fmt(value: Any) -> str:
    """Format a number for a sentence: 3.0 -> "3", 2.456 -> "2.46"."""
    v = _num(value)
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)


def build_why(
    *,
    summary: str,
    source: str,
    rule_id: Optional[int] = None,
    rule_name: Optional[str] = None,
    condition: Optional[str] = None,
    threshold: Any = None,
    observed: Any = None,
    unit: Optional[str] = None,
    window: Optional[str] = None,
    target_type: Optional[str] = None,
    target_id: Any = None,
    target_name: Optional[str] = None,
    port: Optional[str] = None,
    started_at: Optional[datetime] = None,
    model: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Build the ``why`` object stored in ``Alert.context["why"]``.

    Extensions that create alerts can call this too, so their alerts
    explain themselves the same way.
    """
    why: Dict[str, Any] = {
        "version": WHY_VERSION,
        "summary": summary.strip()[:1000],
        "source": source,
        "rule": (
            {"id": rule_id, "name": rule_name}
            if rule_id is not None or rule_name
            else None
        ),
        "condition": condition,
        "threshold": _num(threshold),
        "observed": _num(observed),
        "unit": unit,
        "window": window,
        "target": (
            {
                "type": target_type,
                "id": target_id,
                "name": target_name,
                "port": port,
            }
            if target_type
            else None
        ),
        "started_at": _iso(started_at or datetime.now(timezone.utc)),
        "model": None,
    }
    if model:
        why["model"] = {
            k: (_num(v) if k in _MODEL_NUMBER_KEYS else v) for k, v in model.items()
        }
    return why


_MODEL_NUMBER_KEYS = {"expected", "expected_low", "expected_high", "actual", "score"}


def attach_why(
    context: Optional[Mapping[str, Any]], why: Mapping[str, Any]
) -> Dict[str, Any]:
    """Return a copy of *context* with the ``why`` object added."""
    out: Dict[str, Any] = dict(context or {})
    out[WHY_KEY] = dict(why)
    return out


def get_why(context: Any) -> Optional[Dict[str, Any]]:
    """Return the stored ``why`` object, or None for old alerts."""
    if not isinstance(context, Mapping):
        return None
    why = context.get(WHY_KEY)
    if not isinstance(why, Mapping):
        return None
    summary = why.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        return None
    return dict(why)


def strip_why(context: Any) -> Any:
    """Return *context* without the ``why`` key (same object if absent)."""
    if isinstance(context, Mapping) and WHY_KEY in context:
        return {k: v for k, v in context.items() if k != WHY_KEY}
    return context


def why_line(context: Any) -> Optional[str]:
    """Return the one-line "Why: ..." text for a notification, or None."""
    why = get_why(context)
    if why is None:
        return None
    text = " ".join(str(why["summary"]).split())
    if len(text) > _WHY_LINE_MAX:
        text = text[: _WHY_LINE_MAX - 3].rstrip() + "..."
    return f"Why: {text}"


# ---------------------------------------------------------------------------
# Builders for the alerts NETMapper Core creates
# ---------------------------------------------------------------------------

# Labels and plain descriptions per statistical scorer kind.
_SCORER_INFO: Dict[str, Dict[str, str]] = {
    "churn": {
        "label": "Device churn (z-score)",
        "condition": (
            "The device went online and offline much more often than the "
            "average device"
        ),
        "window": "last 30 days",
        "unit": "standard deviations",
    },
    "ip_churn": {
        "label": "IP address churn (z-score)",
        "condition": "The device used many more IP addresses than the average device",
        "window": "last 30 days",
        "unit": "standard deviations",
    },
    "vlan": {
        "label": "Rare VLAN",
        "condition": "The device is in a VLAN that holds less than 5% of all devices",
        "window": "last 7 days",
        "unit": "rarity score (0 to 1)",
    },
    "unknown": {
        "label": "Unknown new device",
        "condition": (
            "A new device has no vendor, no DHCP lease and no LLDP or CDP neighbor"
        ),
        "window": "last 24 hours",
        "unit": "match (1 = yes)",
    },
    "ewma": {
        "label": "EWMA drift",
        "condition": (
            "The number of devices on the switch moved away from its "
            "exponentially weighted average"
        ),
        "window": "last 30 days",
        "unit": "standard deviations",
    },
    "stl": {
        "label": "STL seasonality break",
        "condition": (
            "The number of devices on the switch broke its usual weekly pattern"
        ),
        "window": "last 90 days",
        "unit": "standard deviations",
    },
    "changepoint": {
        "label": "Change-point (PELT)",
        "condition": "The daily alert rate on the switch changed level recently",
        "window": "last 60 days",
        "unit": "standard deviations",
    },
}


def why_for_score(
    kind: str,
    score: float,
    threshold: Optional[float],
    *,
    device_id: Optional[int] = None,
    device_name: Optional[str] = None,
    switch_id: Optional[int] = None,
    switch_name: Optional[str] = None,
    details: Optional[Mapping[str, Any]] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Build the ``why`` for an alert from the statistical anomaly scorers."""
    info = _SCORER_INFO.get(
        kind,
        {
            "label": kind,
            "condition": f"The {kind} anomaly score is above the threshold",
            "window": None,
            "unit": "score",
        },
    )
    details = dict(details or {})
    now = now or datetime.now(timezone.utc)
    is_switch = switch_id is not None and kind in {"ewma", "stl", "changepoint"}

    if is_switch:
        target_type, target_id = "switch", switch_id
        target_name = switch_name or f"switch #{switch_id}"
    else:
        target_type, target_id = "device", device_id
        target_name = device_name or (
            f"device #{device_id}" if device_id is not None else None
        )

    model: Dict[str, Any] = {
        "name": kind,
        "label": info["label"],
        "score": score,
    }
    started_at = now
    for key in ("expected", "expected_low", "expected_high", "actual"):
        if details.get(key) is not None:
            model[key] = details[key]
    if details.get("value_unit"):
        model["unit"] = details["value_unit"]
    if details.get("change_days_ago") is not None:
        try:
            started_at = now - timedelta(days=int(details["change_days_ago"]))
        except (TypeError, ValueError):
            started_at = now

    model["reason"] = _model_reason(kind, score, threshold, model)

    where = f" on {target_type} {target_name}" if target_name else ""
    summary = f"{info['label']}{where}: {model['reason']}"

    return build_why(
        summary=summary,
        source="anomaly_scoring",
        condition=info["condition"],
        threshold=threshold,
        observed=score,
        unit=info["unit"],
        window=info["window"],
        target_type=target_type,
        target_id=target_id,
        target_name=target_name,
        started_at=started_at,
        model=model,
    )


def _model_reason(
    kind: str, score: float, threshold: Optional[float], model: Mapping[str, Any]
) -> str:
    """One plain sentence on what the model saw."""
    lo, hi, actual = (
        model.get("expected_low"),
        model.get("expected_high"),
        model.get("actual"),
    )
    unit = model.get("unit") or ""
    unit_txt = f" {unit}" if unit else ""
    if lo is not None and hi is not None and actual is not None:
        if kind == "changepoint":
            return (
                f"the alert rate moved from about {_fmt(model.get('expected'))} "
                f"to {_fmt(actual)}{unit_txt}, outside the expected range "
                f"{_fmt(lo)} to {_fmt(hi)} (score {_fmt(score)})."
            )
        return (
            f"expected {_fmt(lo)} to {_fmt(hi)}{unit_txt}, saw {_fmt(actual)} "
            f"(score {_fmt(score)})."
        )
    if kind == "unknown":
        return "a new device appeared with no vendor, DHCP lease or neighbor."
    if threshold is not None:
        return f"score {_fmt(score)} is at or above the threshold {_fmt(threshold)}."
    return f"score {_fmt(score)}."


def why_for_finding(
    finding: Mapping[str, Any], now: Optional[datetime] = None
) -> Dict[str, Any]:
    """Build the ``why`` for an alert from ``anomaly.run_all_detectors``."""
    now = now or datetime.now(timezone.utc)
    rule_name = str(finding.get("rule_name") or "anomaly")
    ctx: Dict[str, Any] = dict(finding.get("context") or {})
    target_type = finding.get("target_type")
    raw_id = finding.get("target_id")
    target_id: Any = int(raw_id) if str(raw_id).isdigit() else raw_id

    if rule_name == "device_count_spike":
        observed = ctx.get("growth_pct")
        threshold = ctx.get("threshold_pct")
        hours = ctx.get("window_hours")
        return build_why(
            summary=(
                f"{ctx.get('new_count')} new devices in the last {hours} hours, "
                f"{_fmt(observed)}% growth over {ctx.get('baseline_count')} known "
                f"devices; the limit is {_fmt(threshold)}%."
            ),
            source="anomaly_detector",
            rule_name=rule_name,
            condition="New devices grew faster than the allowed percentage",
            threshold=threshold,
            observed=observed,
            unit="%",
            window=f"last {hours} hours" if hours is not None else None,
            target_type="network",
            target_id=None,
            target_name="all devices",
            started_at=now,
        )
    if rule_name == "new_mac_oui_in_restricted_vlan":
        vlan = ctx.get("vlan")
        mac = ctx.get("mac_address")
        oui = ctx.get("oui")
        vendor = ctx.get("vendor")
        vendor_txt = f" ({vendor})" if vendor else ""
        return build_why(
            summary=(
                f"Device {mac} with a new vendor prefix {oui}{vendor_txt} "
                f"appeared in restricted VLAN {vlan}."
            ),
            source="anomaly_detector",
            rule_name=rule_name,
            condition="A MAC vendor prefix not seen before appeared in a restricted VLAN",
            observed=oui,
            window="since the previous scan",
            target_type="device",
            target_id=target_id,
            target_name=mac,
            started_at=now,
        )
    if rule_name == "consecutive_missed_scans":
        n = ctx.get("consecutive_failures")
        name = ctx.get("switch_name") or f"switch #{target_id}"
        last = ctx.get("last_scan_at")
        started: Optional[datetime] = None
        if isinstance(last, str):
            try:
                started = datetime.fromisoformat(last)
            except ValueError:
                started = None
        return build_why(
            summary=f"The last {n} scans of switch {name} failed.",
            source="anomaly_detector",
            rule_name=rule_name,
            condition="Several scans in a row failed",
            threshold=n,
            observed=n,
            unit="failed scans in a row",
            window=f"last {n} scans",
            target_type="switch",
            target_id=target_id,
            target_name=name,
            started_at=started or now,
        )
    # Unknown detector (for example one added by an extension).
    return build_why(
        summary=f"Anomaly detector {rule_name} flagged {target_type} {raw_id}.",
        source="anomaly_detector",
        rule_name=rule_name,
        condition=f"The {rule_name} detector found a match",
        target_type=str(target_type) if target_type else None,
        target_id=target_id,
        started_at=now,
    )


def why_for_rule_test(
    rule_id: int, rule_name: str, now: Optional[datetime] = None
) -> Dict[str, Any]:
    """Build the ``why`` for a test alert sent from an alert rule."""
    return build_why(
        summary=f"A user sent a test alert for rule {rule_name}. No condition was checked.",
        source="rule_test",
        rule_id=rule_id,
        rule_name=rule_name,
        condition="Test fire from the Alerting settings",
        started_at=now,
    )
