#!/usr/bin/env python3
"""
benchmark_scaling.py - NETMapper DB scaling validation benchmark.

Run against a Postgres instance with the prod-equivalent settings.
SQLite can be used for a quick smoke but the latencies are not representative.

Usage:
    python backend/scripts/benchmark_scaling.py [options]

Options:
    --devices INT       Number of Device rows to seed (default: 40000)
    --history INT       Number of DeviceObservation rows to seed (default: 70000)
    --output PATH       Write the markdown report to this file
    --clean             Delete all scale-test data and exit
    --db-url URL        Override DATABASE_URL for the benchmark connection
    --samples INT       Number of query samples per measurement (default: 100)

Example (full scale against Postgres):
    DATABASE_URL=postgresql+psycopg://netmapper:pw@localhost/netmapper \\
        python backend/scripts/benchmark_scaling.py \\
        --devices 40000 --history 70000 \\
        --output docs/scaling-validation-2026-05-26.md

Example (quick smoke on SQLite, non-representative latencies):
    python backend/scripts/benchmark_scaling.py --devices 1000 --history 2000
"""

from __future__ import annotations

import argparse
import os
import random
import statistics
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Bootstrap: make sure we can import the backend modules from the repo root.
# ---------------------------------------------------------------------------
_SCRIPT_DIR = Path(__file__).resolve().parent  # backend/scripts/
_BACKEND_DIR = _SCRIPT_DIR.parent  # backend/
sys.path.insert(0, str(_BACKEND_DIR))

from sqlalchemy import CursorResult, delete, insert, select  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import Session, sessionmaker  # noqa: E402

from netmapper.database import (  # noqa: E402
    Alert,
    AlertRule,
    Device,
    DeviceObservation,
    Switch,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SCALE_TEST_PREFIX = "scale-test-"  # Prefix used on switch.name for detection
_BATCH = 500  # Bulk-insert batch size for seeding
_PRUNE_BATCH = 10_000  # Rows per DELETE during --clean

# The set of fake event types that mirror the production enum.
_EVENT_TYPES = ["new", "moved", "ip_changed", "offline", "online"]

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_engine(db_url: Optional[str] = None):
    """Build a SQLAlchemy engine from *db_url* or DATABASE_URL env var.

    Falls back to a local SQLite file ``netmapper_bench.db`` so the script
    runs without any config when doing a quick smoke test.
    """
    url = db_url or os.environ.get("DATABASE_URL", "sqlite:///netmapper_bench.db")
    return create_engine(url, echo=False, future=True)


def _session_factory(engine) -> sessionmaker:
    return sessionmaker(bind=engine, autocommit=False, autoflush=False)


# ---------------------------------------------------------------------------
# Seed helpers
# ---------------------------------------------------------------------------


def _random_mac(rng: random.Random, idx: int) -> str:
    """Return a stable locally-administered MAC for *idx*."""
    # Locally-administered bit set (bit 1 of first octet) ensures no OUI clash.
    return "02:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}".format(
        (idx >> 24) & 0xFF,
        (idx >> 16) & 0xFF,
        (idx >> 8) & 0xFF,
        idx & 0xFF,
        rng.randint(0, 255),
    )


def _random_ip(rng: random.Random) -> str:
    """Return a plausible RFC-1918 IP address."""
    return f"10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def _random_hostname(rng: random.Random, idx: int) -> str:
    prefixes = ["server", "workstation", "laptop", "printer", "phone", "iot"]
    return f"{rng.choice(prefixes)}-{idx:05d}"


def seed_scale(
    db: Session,
    n_devices: int = 40_000,
    n_history_rows: int = 70_000,
    *,
    rng_seed: int = 42,
) -> Tuple[int, int]:
    """Bulk-insert synthetic Device and DeviceObservation rows.

    Creates synthetic Switch rows named with the ``scale-test-`` prefix for
    later detection / clean-up, then bulk-inserts Device rows spread across
    those switches, then bulk-inserts DeviceObservation rows distributed over
    the past 90 days.

    Uses ``session.execute(insert(Model), [...])`` (SQLAlchemy
    Core bulk path) - NOT ORM-per-row, which would take hours at 70K+ rows.

    Returns:
        (switch_count, device_count) - counts after seeding.

    Note:
        Inserts plaintext "bench_placeholder" for Switch.password because
        no SSH scan is performed. Production imports MUST go through the ORM
        + EncryptedString path to honour the credential-encryption rule.
    """
    rng = random.Random(rng_seed)

    # Aim for ~50 switches regardless of device count; floor at 1.
    n_switches = max(1, min(50, n_devices // 800))

    existing_sw = (
        db.query(Switch).filter(Switch.name.like(f"{SCALE_TEST_PREFIX}%")).all()
    )

    new_switch_rows = []
    for i in range(len(existing_sw), n_switches):
        new_switch_rows.append(
            {
                "name": f"{SCALE_TEST_PREFIX}sw-{i:03d}",
                "ip_address": f"192.168.{200 + i // 256}.{i % 256}",
                "username": "bench",
                "password": "bench_placeholder",
                "port": 22,
                "device_type": "mock",
                "is_active": True,
            }
        )

    if new_switch_rows:
        db.execute(insert(Switch), new_switch_rows)
        db.flush()

    all_sw = db.query(Switch).filter(Switch.name.like(f"{SCALE_TEST_PREFIX}%")).all()
    sw_ids = [s.id for s in all_sw]

    # ---- Bulk-insert Device rows ----
    existing_dev_count = (
        db.query(Device)
        .join(Switch, Device.switch_id == Switch.id)
        .filter(Switch.name.like(f"{SCALE_TEST_PREFIX}%"))
        .count()
    )
    devices_needed = max(0, n_devices - existing_dev_count)

    for batch_start in range(0, devices_needed, _BATCH):
        batch_size = min(_BATCH, devices_needed - batch_start)
        batch = []
        for j in range(batch_size):
            idx = existing_dev_count + batch_start + j
            batch.append(
                {
                    "mac_address": _random_mac(rng, idx),
                    "ip_address": _random_ip(rng),
                    "hostname": _random_hostname(rng, idx),
                    "switch_id": rng.choice(sw_ids),
                    "port": f"GigabitEthernet0/0/{rng.randint(1, 48)}",
                    "vlan": str(rng.randint(1, 200)),
                    "is_active": True,
                    "first_seen": datetime.now(timezone.utc)
                    - timedelta(days=rng.randint(1, 90)),
                    "last_seen": datetime.now(timezone.utc)
                    - timedelta(seconds=rng.randint(0, 3600)),
                }
            )
        db.execute(insert(Device), batch)
        db.flush()

    # Reload all device IDs for the observation seeding step.
    device_ids = [
        row[0]
        for row in db.execute(
            select(Device.id)
            .join(Switch, Device.switch_id == Switch.id)
            .filter(Switch.name.like(f"{SCALE_TEST_PREFIX}%"))
        ).all()
    ]

    if not device_ids:
        db.commit()
        return len(sw_ids), 0

    # ---- Bulk-insert DeviceObservation rows ----
    existing_obs = (
        db.query(DeviceObservation)
        .filter(DeviceObservation.device_id.in_(device_ids))
        .count()
    )
    obs_needed = max(0, n_history_rows - existing_obs)

    now = datetime.now(timezone.utc)
    for batch_start in range(0, obs_needed, _BATCH):
        batch_size = min(_BATCH, obs_needed - batch_start)
        batch = []
        for _ in range(batch_size):
            batch.append(
                {
                    "device_id": rng.choice(device_ids),
                    "mac_address": "02:00:00:00:00:00",
                    "switch_id": rng.choice(sw_ids),
                    "port": f"GigabitEthernet0/0/{rng.randint(1, 48)}",
                    "vlan": str(rng.randint(1, 200)),
                    "ip_address": _random_ip(rng),
                    "event_type": rng.choice(_EVENT_TYPES),
                    "observed_at": now - timedelta(seconds=rng.randint(0, 90 * 86400)),
                }
            )
        db.execute(insert(DeviceObservation), batch)
        db.flush()

    db.commit()
    return len(sw_ids), len(device_ids)


# ---------------------------------------------------------------------------
# Measurement helpers
# ---------------------------------------------------------------------------


def _measure(fn: Callable[[], Any], samples: int) -> Dict[str, float]:
    """Run *fn* *samples* times and return p50/p95/p99 latencies in ms."""
    times_ms: List[float] = []
    for _ in range(samples):
        t0 = time.perf_counter()
        fn()
        times_ms.append((time.perf_counter() - t0) * 1000.0)
    times_ms.sort()
    n = len(times_ms)
    return {
        "p50_ms": times_ms[n // 2],
        "p95_ms": times_ms[int(n * 0.95)],
        "p99_ms": times_ms[int(n * 0.99)],
        "mean_ms": statistics.mean(times_ms),
        "samples": n,
    }


def benchmark_queries(
    db: Session,
    samples: int = 100,
) -> Dict[str, Dict[str, float]]:
    """Run representative query samples and return latency percentiles.

    Each metric name maps to a dict with keys:
        p50_ms, p95_ms, p99_ms, mean_ms, samples

    Queries modelled on the real NETMapper endpoints:
    - ``list_devices``:      SELECT ... FROM devices ORDER BY last_seen DESC LIMIT 100
    - ``get_device``:        SELECT ... FROM devices WHERE id = ?  (random sample id)
    - ``device_history``:    SELECT ... FROM device_observation WHERE device_id = ?
                             AND observed_at > 90-days-ago ORDER BY observed_at DESC
    - ``list_alerts``:       SELECT ... FROM alerts ORDER BY created_at DESC LIMIT 100
    - ``evaluate_rules``:    Load all active AlertRule rows (proxy for the fan-out
                             step that POST /scan invokes to evaluate notifications)
    """
    sample_device_ids = [
        row[0]
        for row in db.execute(
            select(Device.id)
            .join(Switch, Device.switch_id == Switch.id)
            .filter(Switch.name.like(f"{SCALE_TEST_PREFIX}%"))
            .limit(samples)
        ).all()
    ]
    if not sample_device_ids:
        sample_device_ids = [1]

    cutoff_90d = datetime.now(timezone.utc) - timedelta(days=90)
    rng = random.Random(99)

    def _list_devices():
        db.execute(select(Device).order_by(Device.last_seen.desc()).limit(100)).all()

    def _get_device():
        dev_id = rng.choice(sample_device_ids)
        db.execute(select(Device).where(Device.id == dev_id)).first()

    def _device_history():
        dev_id = rng.choice(sample_device_ids)
        db.execute(
            select(DeviceObservation)
            .where(DeviceObservation.device_id == dev_id)
            .where(DeviceObservation.observed_at >= cutoff_90d)
            .order_by(DeviceObservation.observed_at.desc())
            .limit(200)
        ).all()

    def _list_alerts():
        db.execute(select(Alert).order_by(Alert.created_at.desc()).limit(100)).all()

    def _evaluate_rules():
        db.execute(
            select(AlertRule).where(AlertRule.is_active == True)  # noqa: E712
        ).all()

    metrics: Dict[str, Dict[str, float]] = {}
    metrics["list_devices"] = _measure(_list_devices, samples)
    metrics["get_device"] = _measure(_get_device, samples)
    metrics["device_history"] = _measure(_device_history, samples)
    metrics["list_alerts"] = _measure(_list_alerts, samples)
    metrics["evaluate_rules"] = _measure(_evaluate_rules, samples)

    return metrics


# ---------------------------------------------------------------------------
# Report formatting
# ---------------------------------------------------------------------------

_METRIC_LABELS = {
    "list_devices": "GET /devices (order by last_seen DESC LIMIT 100)",
    "get_device": "GET /devices/{id}",
    "device_history": "GET /devices/{id}/history (90-day filter)",
    "list_alerts": "GET /alerts (order by created_at DESC LIMIT 100)",
    "evaluate_rules": "Alert rule evaluation (load all active rules)",
}


def print_report(
    metrics: Dict[str, Dict[str, float]],
    *,
    n_devices: int,
    n_history_rows: int,
    db_url_kind: str,
    format: str = "markdown",
) -> str:
    """Build a report string from benchmark results.

    Args:
        metrics:        Dict from ``benchmark_queries``.
        n_devices:      Device row count at measurement time.
        n_history_rows: DeviceObservation row count at measurement time.
        db_url_kind:    "sqlite" or "postgresql" (for the header note).
        format:         Reserved for future "text" format (currently only
                        "markdown" is produced).

    Returns:
        Formatted report as a string (also prints to stdout).
    """
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    disclaimer = (
        "SQLite - latencies are NOT representative of production Postgres"
        if db_url_kind == "sqlite"
        else "PostgreSQL 16 (prod-equivalent)"
    )

    lines = [
        "# NETMapper Scaling Validation Report",
        "",
        f"**Generated:** {timestamp}",
        f"**Database:** {disclaimer}",
        f"**Scale:** {n_devices:,} Device rows, {n_history_rows:,} DeviceObservation rows",
        "",
        "## Query Latency Percentiles",
        "",
        "| Query | p50 (ms) | p95 (ms) | p99 (ms) | mean (ms) | samples |",
        "|-------|----------|----------|----------|-----------|---------|",
    ]

    for key, label in _METRIC_LABELS.items():
        m = metrics.get(key, {})
        lines.append(
            f"| {label} "
            f"| {m.get('p50_ms', 0):.2f} "
            f"| {m.get('p95_ms', 0):.2f} "
            f"| {m.get('p99_ms', 0):.2f} "
            f"| {m.get('mean_ms', 0):.2f} "
            f"| {m.get('samples', 0)} |"
        )

    lines += [
        "",
        "## Notes",
        "",
        "- All queries run without warm-up against the seeded dataset.",
        "- `device_history` uses a 90-day observed_at filter matching the",
        "  production `GET /devices/{id}/history` endpoint behaviour.",
        "- `evaluate_rules` is a proxy: it loads all active AlertRule rows,",
        "  mirroring the fan-out step that POST /scan would invoke.",
        "- The benchmark seeds up to 50 synthetic switches named `scale-test-sw-NNN`.",
        "  Run `--clean` to remove all scale-test data after benchmarking.",
        "",
        "## Acceptance Criteria",
        "",
        "| Metric | Gate |",
        "|--------|------|",
        "| list_devices p99 | < 200 ms on Postgres |",
        "| get_device p99 | < 50 ms on Postgres |",
        "| device_history p99 | < 500 ms on Postgres |",
        "| list_alerts p99 | < 200 ms on Postgres |",
        "| evaluate_rules p99 | < 100 ms on Postgres |",
    ]

    report = "\n".join(lines)
    print(report)
    return report


# ---------------------------------------------------------------------------
# Clean-up
# ---------------------------------------------------------------------------


def clean_scale_data(db: Session) -> int:
    """Delete all rows seeded by ``seed_scale``.

    Runs in batches of ``_PRUNE_BATCH`` rows to avoid long-running
    transactions on Postgres. Returns the total number of rows deleted.
    """
    total_deleted = 0

    sw_ids = [
        row[0]
        for row in db.execute(
            select(Switch.id).where(Switch.name.like(f"{SCALE_TEST_PREFIX}%"))
        ).all()
    ]

    if not sw_ids:
        print("No scale-test data found.")
        return 0

    dev_ids = [
        row[0]
        for row in db.execute(
            select(Device.id).where(Device.switch_id.in_(sw_ids))
        ).all()
    ]

    # Delete DeviceObservation rows in batches.
    if dev_ids:
        for batch_start in range(0, len(dev_ids), _PRUNE_BATCH):
            batch = dev_ids[batch_start : batch_start + _PRUNE_BATCH]
            result = db.execute(
                delete(DeviceObservation).where(DeviceObservation.device_id.in_(batch))
            )
            assert isinstance(result, CursorResult)
            total_deleted += result.rowcount
            db.flush()

    # Delete Device rows.
    if dev_ids:
        for batch_start in range(0, len(dev_ids), _PRUNE_BATCH):
            batch = dev_ids[batch_start : batch_start + _PRUNE_BATCH]
            result = db.execute(delete(Device).where(Device.id.in_(batch)))
            assert isinstance(result, CursorResult)
            total_deleted += result.rowcount
            db.flush()

    # Delete Switch rows.
    result = db.execute(delete(Switch).where(Switch.id.in_(sw_ids)))
    assert isinstance(result, CursorResult)
    total_deleted += result.rowcount
    db.commit()

    print(f"Deleted {total_deleted} total rows (observations + devices + switches).")
    return total_deleted


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


def _parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="NETMapper DB scaling validation benchmark",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "--devices",
        type=int,
        default=40_000,
        metavar="N",
        help="Number of Device rows to seed (default: 40000)",
    )
    p.add_argument(
        "--history",
        type=int,
        default=70_000,
        metavar="N",
        help="Number of DeviceObservation rows to seed (default: 70000)",
    )
    p.add_argument(
        "--output",
        type=str,
        default=None,
        metavar="PATH",
        help="Write the markdown report to this file",
    )
    p.add_argument(
        "--clean",
        action="store_true",
        help="Delete all scale-test data and exit",
    )
    p.add_argument(
        "--db-url",
        type=str,
        default=None,
        metavar="URL",
        help="Override DATABASE_URL for the benchmark connection",
    )
    p.add_argument(
        "--samples",
        type=int,
        default=100,
        metavar="N",
        help="Number of query samples per measurement (default: 100)",
    )
    return p.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> None:
    args = _parse_args(argv)

    engine = _make_engine(args.db_url)
    SessionLocal = _session_factory(engine)
    db = SessionLocal()

    db_url = args.db_url or os.environ.get(
        "DATABASE_URL", "sqlite:///netmapper_bench.db"
    )
    db_url_kind = "postgresql" if "postgresql" in db_url.lower() else "sqlite"

    try:
        if args.clean:
            clean_scale_data(db)
            return

        existing_sw = (
            db.query(Switch).filter(Switch.name.like(f"{SCALE_TEST_PREFIX}%")).count()
        )
        if existing_sw > 0:
            print(
                f"[info] Found {existing_sw} existing scale-test switch(es). "
                "Reusing existing rows; missing rows will be seeded."
            )
        else:
            print(
                f"[info] Seeding {args.devices:,} devices and "
                f"{args.history:,} observation rows ..."
            )

        t_seed_start = time.perf_counter()
        sw_count, dev_count = seed_scale(
            db,
            n_devices=args.devices,
            n_history_rows=args.history,
        )
        t_seed_end = time.perf_counter()
        print(
            f"[info] Seeded {sw_count} switches, {dev_count} devices "
            f"in {t_seed_end - t_seed_start:.1f}s"
        )

        actual_devices = db.query(Device).count()
        actual_obs = db.query(DeviceObservation).count()
        print(
            f"[info] DB totals: {actual_devices:,} devices, {actual_obs:,} observations"
        )

        print(f"[info] Running {args.samples} samples per query ...")
        metrics = benchmark_queries(db, samples=args.samples)

        report = print_report(
            metrics,
            n_devices=actual_devices,
            n_history_rows=actual_obs,
            db_url_kind=db_url_kind,
        )

        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(report + "\n", encoding="utf-8")
            print(f"\n[info] Report written to {out_path}")

    finally:
        db.close()


if __name__ == "__main__":
    main()
