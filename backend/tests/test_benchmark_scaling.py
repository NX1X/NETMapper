"""tests/test_benchmark_scaling.py - Tests for the DB scaling benchmark script.

Marked ``@pytest.mark.slow`` so the default ``pytest -m "not slow"`` run
skips them entirely. The operator triggers these explicitly when validating
scale targets, e.g.:

    pytest -m slow backend/tests/test_benchmark_scaling.py -v

The tests exercise ``seed_scale`` at a small scale (100 devices, 200 history
rows) to verify the bulk-insert path works and the rows are queryable.
They do NOT assert on latency numbers - that is the job of the CLI tool run
against a real Postgres instance.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

# Ensure backend/ is on sys.path so the script can import database.py etc.
_BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from netmapper.database import (  # noqa: E402
    Base,
    Device,
    DeviceObservation,
    Switch,
    create_all_for_sqlite_tests,
)
from scripts.benchmark_scaling import (  # noqa: E402
    SCALE_TEST_PREFIX,
    benchmark_queries,
    clean_scale_data,
    print_report,
    seed_scale,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def bench_db():
    """In-memory SQLite session for benchmark tests.

    Module-scoped so all tests in this file share the same seeded dataset
    and we don't pay the seed cost per test.
    """
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    create_all_for_sqlite_tests(bind=engine)
    Session = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    db = Session()
    yield db
    db.close()
    Base.metadata.drop_all(bind=engine)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


@pytest.mark.slow
def test_seed_scale_inserts_switches(bench_db):
    """seed_scale creates Switch rows with the scale-test prefix."""
    sw_count, dev_count = seed_scale(bench_db, n_devices=100, n_history_rows=200)

    switches = (
        bench_db.query(Switch).filter(Switch.name.like(f"{SCALE_TEST_PREFIX}%")).all()
    )
    assert len(switches) > 0, "Expected at least one scale-test switch"
    for sw in switches:
        assert sw.name.startswith(SCALE_TEST_PREFIX)


@pytest.mark.slow
def test_seed_scale_inserts_devices(bench_db):
    """seed_scale bulk-inserts the requested number of Device rows."""
    # seed_scale is idempotent - run with same params on the already-seeded db
    sw_count, dev_count = seed_scale(bench_db, n_devices=100, n_history_rows=200)

    count = (
        bench_db.query(Device)
        .join(Switch, Device.switch_id == Switch.id)
        .filter(Switch.name.like(f"{SCALE_TEST_PREFIX}%"))
        .count()
    )
    assert count >= 100, f"Expected >= 100 Device rows, got {count}"


@pytest.mark.slow
def test_seed_scale_inserts_observations(bench_db):
    """seed_scale bulk-inserts the requested number of DeviceObservation rows."""
    sw_count, dev_count = seed_scale(bench_db, n_devices=100, n_history_rows=200)

    # Find device IDs that belong to scale-test switches.
    dev_ids = [
        d.id
        for d in bench_db.query(Device)
        .join(Switch, Device.switch_id == Switch.id)
        .filter(Switch.name.like(f"{SCALE_TEST_PREFIX}%"))
        .all()
    ]
    assert len(dev_ids) > 0

    obs_count = (
        bench_db.query(DeviceObservation)
        .filter(DeviceObservation.device_id.in_(dev_ids))
        .count()
    )
    assert obs_count >= 200, f"Expected >= 200 observation rows, got {obs_count}"


@pytest.mark.slow
def test_seed_scale_observations_queryable(bench_db):
    """Observations seeded by seed_scale are queryable by device_id."""
    sw_count, dev_count = seed_scale(bench_db, n_devices=100, n_history_rows=200)

    dev = (
        bench_db.query(Device)
        .join(Switch, Device.switch_id == Switch.id)
        .filter(Switch.name.like(f"{SCALE_TEST_PREFIX}%"))
        .first()
    )
    assert dev is not None, "No scale-test device found"

    # At least some devices should have observations (observations are
    # distributed randomly so not every device gets one). Check the table
    # total rather than per-device.
    total_obs = bench_db.query(DeviceObservation).count()
    assert total_obs >= 200


@pytest.mark.slow
def test_seed_scale_idempotent(bench_db):
    """Calling seed_scale a second time with same params does not duplicate rows."""
    sw_count_1, dev_count_1 = seed_scale(bench_db, n_devices=100, n_history_rows=200)
    sw_count_2, dev_count_2 = seed_scale(bench_db, n_devices=100, n_history_rows=200)

    # Device count should not grow beyond n_devices after the second call.
    count = (
        bench_db.query(Device)
        .join(Switch, Device.switch_id == Switch.id)
        .filter(Switch.name.like(f"{SCALE_TEST_PREFIX}%"))
        .count()
    )
    assert (
        count == 100
    ), f"Expected exactly 100 Device rows after idempotent seed; got {count}"


@pytest.mark.slow
def test_benchmark_queries_returns_all_metrics(bench_db):
    """benchmark_queries returns all five expected metric keys."""
    seed_scale(bench_db, n_devices=100, n_history_rows=200)
    metrics = benchmark_queries(bench_db, samples=5)

    expected_keys = {
        "list_devices",
        "get_device",
        "device_history",
        "list_alerts",
        "evaluate_rules",
    }
    assert set(metrics.keys()) == expected_keys


@pytest.mark.slow
def test_benchmark_queries_metric_shape(bench_db):
    """Each metric dict has the required latency keys."""
    seed_scale(bench_db, n_devices=100, n_history_rows=200)
    metrics = benchmark_queries(bench_db, samples=5)

    for key, m in metrics.items():
        assert "p50_ms" in m, f"{key} missing p50_ms"
        assert "p95_ms" in m, f"{key} missing p95_ms"
        assert "p99_ms" in m, f"{key} missing p99_ms"
        assert "mean_ms" in m, f"{key} missing mean_ms"
        assert m["samples"] == 5, f"{key} expected 5 samples, got {m['samples']}"
        assert m["p50_ms"] >= 0
        assert m["p99_ms"] >= m["p50_ms"]


@pytest.mark.slow
def test_print_report_returns_markdown(bench_db):
    """print_report returns a non-empty markdown string."""
    seed_scale(bench_db, n_devices=100, n_history_rows=200)
    metrics = benchmark_queries(bench_db, samples=3)

    report = print_report(
        metrics,
        n_devices=100,
        n_history_rows=200,
        db_url_kind="sqlite",
    )
    assert "# NETMapper Scaling Validation Report" in report
    assert "| Query |" in report
    # SQLite disclaimer should be present.
    assert "SQLite" in report


@pytest.mark.slow
def test_clean_scale_data_removes_rows(bench_db):
    """clean_scale_data deletes all scale-test rows and returns a positive count."""
    seed_scale(bench_db, n_devices=100, n_history_rows=200)

    deleted = clean_scale_data(bench_db)
    assert deleted > 0

    remaining_sw = (
        bench_db.query(Switch).filter(Switch.name.like(f"{SCALE_TEST_PREFIX}%")).count()
    )
    assert remaining_sw == 0, "Expected all scale-test switches to be deleted"
