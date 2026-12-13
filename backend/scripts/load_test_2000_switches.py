#!/usr/bin/env python3
"""load_test_2000_switches.py - 2000-switch scale validation for NETMapper.

Run from the backend/ directory with the venv active:

    source .venv/bin/activate          # Linux/macOS
    source .venv/Scripts/activate      # Windows Git Bash
    python scripts/load_test_2000_switches.py --switches 2000 --devices-per-switch 100 --runs 5

What this script does
---------------------
1. Opens a **temporary SQLite file** (not the application database).
2. Creates the full NETMapper schema in that file.
3. Seeds:
   - ``--switches`` Switch rows (default 2000)
   - ``--devices-per-switch`` Device rows per switch (default 100)
   - 5 Neighbor rows per switch (default behaviour)
   - 50 Alert rows
4. Measures latency percentiles over ``--runs`` samples per query for:
   - GET /devices?limit=200 proxy (SELECT ... FROM devices LIMIT 200)
   - GET /switches?limit=200 proxy (SELECT ... FROM switches LIMIT 200)
   - GET /stats/summary proxy (device + switch counts, active counts)
   - GET /devices?vendor=cisco proxy (ilike filter, LIMIT 200)
5. Prints a comparison table with per-target pass/fail annotation.
6. Exits 0 when all acceptance criteria are met, non-zero on any regression.
7. Deletes the temporary SQLite file on exit (unless --keep-db is passed).

Acceptance criteria (SQLite; Postgres targets are noted but not enforced here)
-------------------------------------------------------------------------------
  GET /devices?limit=200        p95 < 500 ms
  GET /switches?limit=200       p95 < 200 ms
  GET /stats/summary            p95 < 1500 ms
  GET /devices?vendor=cisco     p95 < 600 ms

These are calibrated for a developer laptop running SQLite (which is slower
than production Postgres for analytics but fast for OLTP queries). They are
NOT the production SLOs - the production SLOs are in docs/scaling-*.md.
"""

from __future__ import annotations

import argparse
import os
import random
import statistics
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Bootstrap: make sure we can import the backend modules from this script's
# parent directory.
# ---------------------------------------------------------------------------
_SCRIPT_DIR = Path(__file__).resolve().parent  # backend/scripts/
_BACKEND_DIR = _SCRIPT_DIR.parent  # backend/
sys.path.insert(0, str(_BACKEND_DIR))

from sqlalchemy import create_engine, insert, select  # noqa: E402
from sqlalchemy.orm import Session, sessionmaker  # noqa: E402

from netmapper.database import (  # noqa: E402
    Alert,
    Device,
    Neighbor,
    Switch,
    create_all_for_sqlite_tests,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
_BATCH = 500  # rows per bulk-insert flush
_NEIGHBOR_PER_SWITCH = 5
_ALERT_COUNT = 50
_VENDORS = ["Cisco Systems", "Juniper Networks", "HP Inc.", "Dell Inc.", "Unknown"]
_DEVICE_TYPES = ["hp_comware", "cisco_ios", "cisco_nxos", "juniper_junos", "mock"]

# Acceptance criteria (SQLite): p95 must be below this threshold in ms.
_TARGETS: Dict[str, float] = {
    "list_devices_200": 500.0,
    "list_switches_200": 200.0,
    "stats_summary": 1500.0,
    "devices_vendor_filter": 600.0,
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _rand_mac(rng: random.Random, idx: int) -> str:
    """Locally-administered MAC (bit 1 of octet 0 set)."""
    return "02:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}".format(
        (idx >> 24) & 0xFF,
        (idx >> 16) & 0xFF,
        (idx >> 8) & 0xFF,
        idx & 0xFF,
        rng.randint(0, 255),
    )


def _rand_ip(rng: random.Random) -> str:
    return f"10.{rng.randint(0,255)}.{rng.randint(0,255)}.{rng.randint(1,254)}"


def _rand_hostname(rng: random.Random, idx: int) -> str:
    prefixes = ["server", "workstation", "laptop", "printer", "phone"]
    return f"{rng.choice(prefixes)}-{idx:06d}"


# ---------------------------------------------------------------------------
# Seed
# ---------------------------------------------------------------------------


def seed_database(
    db: Session,
    n_switches: int = 2000,
    devices_per_switch: int = 100,
    *,
    rng_seed: int = 42,
) -> Tuple[int, int, int, int]:
    """Seed the database and return (switches, devices, neighbors, alerts) counts.

    Uses SQLAlchemy Core bulk-insert (not ORM-per-row) for speed.

    NOTE: Switch.password is inserted as plaintext ``'loadtest_placeholder'``
    because no SSH scan is run and EncryptedString requires the app context
    with NETMAPPER_ENCRYPTION_KEY configured. For benchmark purposes only.
    The credential-encryption rule applies to production imports
    which MUST go through the ORM + EncryptedString path.
    """
    rng = random.Random(rng_seed)
    t0 = time.perf_counter()

    # ---- Switches ----
    print(f"[seed] Inserting {n_switches:,} switches ...", flush=True)
    switch_rows = []
    for i in range(n_switches):
        switch_rows.append(
            {
                "name": f"lt-sw-{i:06d}",
                "ip_address": f"192.168.{i // 256}.{i % 256}",
                "username": "bench",
                "password": "loadtest_placeholder",
                "port": 22,
                "device_type": rng.choice(_DEVICE_TYPES),
                "is_active": True,
                "created_at": datetime.now(timezone.utc),
            }
        )
        if len(switch_rows) >= _BATCH:
            db.execute(insert(Switch), switch_rows)
            db.flush()
            switch_rows.clear()
    if switch_rows:
        db.execute(insert(Switch), switch_rows)
        db.flush()

    sw_ids = [row[0] for row in db.execute(select(Switch.id)).all()]
    print(f"[seed] {len(sw_ids):,} switch rows inserted.", flush=True)

    # ---- Devices ----
    n_devices = n_switches * devices_per_switch
    print(f"[seed] Inserting {n_devices:,} devices ...", flush=True)
    dev_rows = []
    for i in range(n_devices):
        sw_id = sw_ids[i % len(sw_ids)]
        dev_rows.append(
            {
                "mac_address": _rand_mac(rng, i),
                "ip_address": _rand_ip(rng),
                "hostname": _rand_hostname(rng, i),
                "vendor": rng.choice(_VENDORS),
                "vendor_label": rng.choice(_VENDORS),
                "switch_id": sw_id,
                "port": f"GigabitEthernet0/0/{rng.randint(1, 48)}",
                "vlan": str(rng.randint(1, 200)),
                "is_active": rng.random() > 0.1,
                "first_seen": datetime.now(timezone.utc)
                - timedelta(days=rng.randint(1, 90)),
                "last_seen": datetime.now(timezone.utc)
                - timedelta(seconds=rng.randint(0, 3600)),
            }
        )
        if len(dev_rows) >= _BATCH:
            db.execute(insert(Device), dev_rows)
            db.flush()
            dev_rows.clear()
    if dev_rows:
        db.execute(insert(Device), dev_rows)
        db.flush()

    dev_count = db.query(Device).count()
    print(f"[seed] {dev_count:,} device rows inserted.", flush=True)

    # ---- Neighbors ----
    print(
        f"[seed] Inserting {_NEIGHBOR_PER_SWITCH * n_switches:,} neighbor rows ...",
        flush=True,
    )
    nbr_rows = []
    for sw_id in sw_ids:
        for j in range(_NEIGHBOR_PER_SWITCH):
            nbr_rows.append(
                {
                    "switch_id": sw_id,
                    "local_port": f"GigabitEthernet0/0/{j + 1}",
                    "neighbor_device": f"peer-{sw_id}-{j}",
                    "neighbor_port": "GigabitEthernet0/0/1",
                    "neighbor_platform": "Cisco IOS",
                    "neighbor_ip": _rand_ip(rng),
                    "discovered_at": datetime.now(timezone.utc),
                    "last_seen": datetime.now(timezone.utc),
                }
            )
            if len(nbr_rows) >= _BATCH:
                db.execute(insert(Neighbor), nbr_rows)
                db.flush()
                nbr_rows.clear()
    if nbr_rows:
        db.execute(insert(Neighbor), nbr_rows)
        db.flush()

    nbr_count = db.query(Neighbor).count()

    # ---- Alerts ----
    alert_rows = []
    for k in range(_ALERT_COUNT):
        alert_rows.append(
            {
                "alert_type": rng.choice(
                    ["new_device", "device_offline", "port_change"]
                ),
                "severity": rng.choice(["info", "warning", "critical"]),
                "title": f"Alert {k}",
                "message": f"Synthetic alert {k} for load test",
                "is_acknowledged": rng.random() > 0.5,
                "created_at": datetime.now(timezone.utc)
                - timedelta(hours=rng.randint(0, 720)),
            }
        )
    db.execute(insert(Alert), alert_rows)
    db.commit()

    t1 = time.perf_counter()
    print(f"[seed] Done in {t1 - t0:.1f}s.", flush=True)
    return len(sw_ids), dev_count, nbr_count, _ALERT_COUNT


# ---------------------------------------------------------------------------
# Measurement helpers
# ---------------------------------------------------------------------------


def _measure(fn: Callable[[], None], runs: int) -> Dict[str, float]:
    """Run fn *runs* times and return latency percentiles in ms."""
    times: List[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn()
        times.append((time.perf_counter() - t0) * 1000.0)
    times.sort()
    n = len(times)
    return {
        "p50": times[n // 2],
        "p95": times[int(n * 0.95)],
        "p99": times[int(n * 0.99)],
        "mean": statistics.mean(times),
        "min": times[0],
        "max": times[-1],
    }


# ---------------------------------------------------------------------------
# Queries
# ---------------------------------------------------------------------------


def _build_queries(db: Session) -> Dict[str, Callable[[], None]]:
    """Return named zero-arg callables for each measured query."""

    def list_devices_200():
        db.execute(select(Device).order_by(Device.last_seen.desc()).limit(200)).all()

    def list_switches_200():
        db.execute(select(Switch).order_by(Switch.name.asc()).limit(200)).all()

    def stats_summary():
        db.query(Device).count()
        db.query(Device).filter(Device.is_active.is_(True)).count()
        db.query(Switch).count()
        db.query(Switch).filter(Switch.is_active.is_(True)).count()

    def devices_vendor_filter():
        db.execute(
            select(Device)
            .where(Device.vendor_label.ilike("%cisco%"))
            .order_by(Device.last_seen.desc())
            .limit(200)
        ).all()

    return {
        "list_devices_200": list_devices_200,
        "list_switches_200": list_switches_200,
        "stats_summary": stats_summary,
        "devices_vendor_filter": devices_vendor_filter,
    }


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------


def _print_table(
    results: Dict[str, Dict[str, float]],
    targets: Dict[str, float],
    n_switches: int,
    n_devices: int,
    n_neighbors: int,
) -> bool:
    """Print comparison table; return True if all targets passed."""
    print()
    print("=" * 80)
    print("NETMapper 2000-Switch Load Test Results")
    print(
        f"Scale: {n_switches:,} switches, {n_devices:,} devices, {n_neighbors:,} neighbors"
    )
    print("=" * 80)
    print(
        f"{'Query':<30} {'p50 ms':>8} {'p95 ms':>8} {'p99 ms':>8} "
        f"{'mean ms':>9} {'target ms':>10} {'pass':>5}"
    )
    print("-" * 80)

    all_pass = True
    _LABEL = {
        "list_devices_200": "GET /devices?limit=200",
        "list_switches_200": "GET /switches?limit=200",
        "stats_summary": "GET /stats/summary",
        "devices_vendor_filter": "GET /devices?vendor=cisco",
    }

    for key, label in _LABEL.items():
        m = results.get(key, {})
        target = targets.get(key, float("inf"))
        p95 = m.get("p95", float("inf"))
        passed = p95 <= target
        if not passed:
            all_pass = False
        tick = "PASS" if passed else "FAIL"
        print(
            f"{label:<30} {m.get('p50', 0):>8.2f} {p95:>8.2f} "
            f"{m.get('p99', 0):>8.2f} {m.get('mean', 0):>9.2f} "
            f"{target:>10.0f} {tick:>5}"
        )

    print("-" * 80)
    if all_pass:
        print("ALL TARGETS MET")
    else:
        print("ONE OR MORE TARGETS MISSED (see FAIL rows above)")
    print("=" * 80)
    print()
    return all_pass


# ---------------------------------------------------------------------------
# argparse
# ---------------------------------------------------------------------------


def _parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="NETMapper 2000-switch load test (SQLite)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument(
        "--switches",
        type=int,
        default=2000,
        metavar="N",
        help="Number of Switch rows to seed (default: 2000)",
    )
    p.add_argument(
        "--devices-per-switch",
        type=int,
        default=100,
        metavar="N",
        help="Devices per switch (default: 100)",
    )
    p.add_argument(
        "--runs",
        type=int,
        default=5,
        metavar="N",
        help="Query samples per measurement (default: 5)",
    )
    p.add_argument(
        "--keep-db",
        action="store_true",
        help="Do not delete the temporary SQLite file after the run",
    )
    p.add_argument(
        "--db-path",
        type=str,
        default=None,
        metavar="PATH",
        help="Path for the temporary SQLite file (default: auto tempfile)",
    )
    return p.parse_args(argv)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main(argv: Optional[List[str]] = None) -> int:
    args = _parse_args(argv)

    # Create temp SQLite file
    if args.db_path:
        db_path = args.db_path
        cleanup = False
    else:
        fd, db_path = tempfile.mkstemp(suffix=".db", prefix="netmapper_loadtest_")
        os.close(fd)
        cleanup = not args.keep_db

    db_url = f"sqlite:///{db_path}"
    print(f"[init] Using SQLite database: {db_path}", flush=True)

    try:
        engine = create_engine(
            db_url,
            connect_args={"check_same_thread": False, "timeout": 60},
            echo=False,
        )
        # Create full schema
        create_all_for_sqlite_tests(bind=engine)
        SessionFactory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
        db = SessionFactory()

        try:
            t_seed_start = time.perf_counter()
            n_sw, n_dev, n_nbr, n_alerts = seed_database(
                db,
                n_switches=args.switches,
                devices_per_switch=args.devices_per_switch,
            )
            t_seed_end = time.perf_counter()
            seed_secs = t_seed_end - t_seed_start

            print(
                f"[bench] Seeded {n_sw:,} switches, {n_dev:,} devices, "
                f"{n_nbr:,} neighbors, {n_alerts} alerts "
                f"in {seed_secs:.1f}s",
                flush=True,
            )

            if seed_secs > 30.0:
                print(
                    f"[warn] Bulk insert took {seed_secs:.1f}s (target: < 30s). "
                    "This may indicate slow storage or a very large dataset.",
                    flush=True,
                )
            else:
                print(
                    f"[bench] Bulk insert time: {seed_secs:.1f}s (target: < 30s) PASS",
                    flush=True,
                )

            print(f"[bench] Running {args.runs} samples per query ...", flush=True)
            queries = _build_queries(db)
            results: Dict[str, Dict[str, float]] = {}
            for name, fn in queries.items():
                results[name] = _measure(fn, args.runs)
                p95 = results[name]["p95"]
                target = _TARGETS.get(name, float("inf"))
                status = "PASS" if p95 <= target else "FAIL"
                print(
                    f"[bench] {name}: p95={p95:.1f}ms "
                    f"(target {target:.0f}ms) {status}",
                    flush=True,
                )

            all_pass = _print_table(results, _TARGETS, n_sw, n_dev, n_nbr)

        finally:
            db.close()
            engine.dispose()

    finally:
        if cleanup and os.path.exists(db_path):
            os.unlink(db_path)
            print(f"[cleanup] Removed {db_path}", flush=True)

    return 0 if all_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
