"""Reachability probe scheduler.

Runs a TCP connect probe against every active switch's SSH port on an
APScheduler tick. Records one ``ProbeHistory`` row per attempt and
updates ``Switch.status`` independently of the scan cycle, so the SPA
status chip is always fresh (not stuck at ``online`` for a switch that
went silent between scans).

Design choices
--------------
- **TCP connect probe**, not ICMP ping, is the default. Raw ICMP
  requires ``CAP_NET_RAW`` which most Docker deployments do not have.
  A TCP SYN + RST-or-SYN-ACK against the SSH port (or whatever
  ``Switch.port`` was configured) proves the box is up AND the SSH
  service is listening, which is exactly what "does NETMapper's scan
  path reach this switch" wants to know.
- Optional ICMP mode gated behind ``NETMAPPER_REACHABILITY_ICMP=1``.
  If enabled we still fall back to TCP when the ICMP call raises
  (e.g. permission error).
- **Non-blocking**: probes run in a ThreadPoolExecutor so a slow
  switch does not delay the rest of the fleet.
- **Bounded storage**: rows older than
  ``NETMAPPER_PROBE_RETENTION_HOURS`` (default 24) are pruned at the
  end of every cycle. The oldest probe is what feeds the "packet loss
  in the last hour" metric so 24h retention gives a full day of
  history for the health panel plus some headroom.

Environment variables
---------------------
- ``NETMAPPER_REACHABILITY_ENABLED`` (default ``false``) - master
  switch. Off by default so the pytest suite does not fire probes
  against real IPs.
- ``NETMAPPER_REACHABILITY_INTERVAL_SECONDS`` (default 60) - how
  often the scheduler tick runs.
- ``NETMAPPER_REACHABILITY_TIMEOUT_MS`` (default 2000) - TCP connect
  timeout in milliseconds. A probe that exceeds this is recorded as
  ``ok=False`` with ``error="timeout"``.
- ``NETMAPPER_REACHABILITY_ICMP`` (default ``false``) - reserved
  for a future ICMP path; today the code only implements TCP.
- ``NETMAPPER_PROBE_RETENTION_HOURS`` (default 24) - rows older than
  this are pruned.
"""

from __future__ import annotations

import logging
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy.orm import Session

from netmapper import settings_registry as _settings

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Environment readers
# ---------------------------------------------------------------------------

ENV_ENABLED = "NETMAPPER_REACHABILITY_ENABLED"
ENV_INTERVAL_SECONDS = "NETMAPPER_REACHABILITY_INTERVAL_SECONDS"
ENV_TIMEOUT_MS = "NETMAPPER_REACHABILITY_TIMEOUT_MS"
ENV_ICMP = "NETMAPPER_REACHABILITY_ICMP"
ENV_RETENTION_HOURS = "NETMAPPER_PROBE_RETENTION_HOURS"

_DEFAULT_INTERVAL = 60
_DEFAULT_TIMEOUT_MS = 2000
_DEFAULT_RETENTION_HOURS = 24
_MAX_PARALLEL_PROBES = 32


# All four resolve through the settings registry: environment variable first,
# then the value stored from Settings > Advanced, then the default.


def is_enabled() -> bool:
    return _settings.get_bool("reachability_enabled")


def interval_seconds() -> int:
    return _settings.get_int("reachability_interval_seconds")


def timeout_ms() -> int:
    return _settings.get_int("reachability_timeout_ms")


def retention_hours() -> int:
    return _settings.get_int("probe_retention_hours")


# ---------------------------------------------------------------------------
# Core probe
# ---------------------------------------------------------------------------


@dataclass
class ProbeResult:
    ok: bool
    latency_ms: Optional[int]
    error: Optional[str]
    method: str = "tcp"


def probe_switch_tcp(host: str, port: int, timeout_ms_val: int) -> ProbeResult:
    """Perform a single TCP connect probe. Returns a ProbeResult.

    The socket is closed after the connect attempt. Latency is measured
    from just before ``connect`` to just after; DNS resolution time is
    included because that is user-visible latency.
    """
    timeout_s = timeout_ms_val / 1000.0
    started = time.monotonic()
    sock: Optional[socket.socket] = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout_s)
        elapsed_ms = int((time.monotonic() - started) * 1000)
        return ProbeResult(ok=True, latency_ms=elapsed_ms, error=None)
    except socket.timeout:
        return ProbeResult(ok=False, latency_ms=None, error="timeout")
    except ConnectionRefusedError:
        return ProbeResult(ok=False, latency_ms=None, error="refused")
    except OSError as exc:
        # Includes "host unreachable" (EHOSTUNREACH), "network unreachable"
        # (ENETUNREACH), and DNS failures.
        return ProbeResult(ok=False, latency_ms=None, error=str(exc)[:255])
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# DB writes
# ---------------------------------------------------------------------------


def record_probe(db: Session, switch_id: int, result: ProbeResult) -> None:
    """Insert one ProbeHistory row and update the switch status.

    A probe result is authoritative for ``Switch.status``:
      - ok=True  -> stored status becomes ``online``.
      - ok=False -> stored status becomes ``offline``.

    Response-layer ``@model_validator`` upgrades stale ``online`` to
    ``warning`` based on ``Switch.last_scan`` age; that path is
    unchanged.
    """
    from netmapper.database import ProbeHistory, Switch  # local import (circular)

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    db.add(
        ProbeHistory(
            switch_id=switch_id,
            probed_at=now,
            method=result.method,
            ok=result.ok,
            latency_ms=result.latency_ms,
            error=result.error,
        )
    )
    switch = db.query(Switch).filter(Switch.id == switch_id).first()
    if switch is not None:
        switch.status = "online" if result.ok else "offline"


def prune_old_probes(db: Session, older_than: datetime) -> int:
    """Delete probe_history rows older than ``older_than``. Returns count."""
    from netmapper.database import ProbeHistory  # local import

    deleted = (
        db.query(ProbeHistory)
        .filter(ProbeHistory.probed_at < older_than)
        .delete(synchronize_session=False)
    )
    return int(deleted or 0)


# ---------------------------------------------------------------------------
# Cycle - all switches in parallel
# ---------------------------------------------------------------------------


def run_probe_cycle() -> None:
    """One tick of the scheduler.

    Fetches every active + non-retired switch, TCP-probes each in a
    thread pool, writes results, and prunes old rows. Fresh
    ``SessionLocal`` per call (matches ``scheduler.py`` convention).
    """
    if not is_enabled():
        return
    from netmapper.database import SessionLocal, Switch  # local imports

    db = SessionLocal()
    try:
        switches = (
            db.query(Switch)
            .filter(Switch.is_active.is_(True))
            .filter(Switch.retired_at.is_(None))
            .all()
        )
        if not switches:
            return

        # Snapshot the fields we need so worker threads do NOT touch the
        # SQLAlchemy session (which is not thread-safe).
        targets = [(sw.id, sw.ip_address, sw.port) for sw in switches]

        timeout = timeout_ms()

        results: list[tuple[int, ProbeResult]] = []
        with ThreadPoolExecutor(
            max_workers=min(_MAX_PARALLEL_PROBES, len(targets))
        ) as pool:
            future_to_id = {
                pool.submit(probe_switch_tcp, host, port or 22, timeout): sw_id
                for sw_id, host, port in targets
            }
            for future in as_completed(future_to_id):
                sw_id = future_to_id[future]
                try:
                    results.append((sw_id, future.result()))
                except Exception as exc:  # noqa: BLE001 - defensive
                    logger.error(
                        "reachability_probe: worker crashed for switch_id=%s: %s",
                        sw_id,
                        exc,
                    )

        for sw_id, result in results:
            record_probe(db, sw_id, result)

        # Prune rows older than the retention window.
        cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(
            hours=retention_hours()
        )
        pruned = prune_old_probes(db, cutoff)

        db.commit()

        online = sum(1 for _, r in results if r.ok)
        offline = len(results) - online
        logger.info(
            "reachability_probe: cycle done switches=%d online=%d offline=%d pruned=%d",
            len(results),
            online,
            offline,
            pruned,
        )
    except Exception as exc:  # noqa: BLE001
        logger.exception("reachability_probe: cycle failed: %s", exc)
        db.rollback()
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Per-switch health summary (used by the SPA panel)
# ---------------------------------------------------------------------------


@dataclass
class SwitchHealthSummary:
    switch_id: int
    window_minutes: int
    probes_count: int
    success_count: int
    failure_count: int
    packet_loss_pct: float
    avg_latency_ms: Optional[float]
    last_probe_at: Optional[datetime]
    last_probe_ok: Optional[bool]


def compute_switch_health(
    db: Session, switch_id: int, window_minutes: int = 60
) -> SwitchHealthSummary:
    """Aggregate probe_history rows for a switch over the last N minutes."""
    from netmapper.database import ProbeHistory  # local import

    since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(
        minutes=window_minutes
    )
    rows = (
        db.query(ProbeHistory)
        .filter(ProbeHistory.switch_id == switch_id)
        .filter(ProbeHistory.probed_at >= since)
        .order_by(ProbeHistory.probed_at.asc())
        .all()
    )

    total = len(rows)
    successes = [r for r in rows if r.ok]
    failures = [r for r in rows if not r.ok]
    latencies = [r.latency_ms for r in successes if r.latency_ms is not None]
    avg_latency = round(sum(latencies) / len(latencies), 1) if latencies else None
    packet_loss_pct = round((len(failures) / total) * 100.0, 1) if total else 0.0
    last = rows[-1] if rows else None
    return SwitchHealthSummary(
        switch_id=switch_id,
        window_minutes=window_minutes,
        probes_count=total,
        success_count=len(successes),
        failure_count=len(failures),
        packet_loss_pct=packet_loss_pct,
        avg_latency_ms=avg_latency,
        last_probe_at=last.probed_at if last else None,
        last_probe_ok=bool(last.ok) if last else None,
    )
