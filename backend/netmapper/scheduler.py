"""scheduler.py - In-process APScheduler wrapper for scheduled scans.

Design choices:

* **BackgroundScheduler (not AsyncIOScheduler).** APScheduler 3.x's
  ``BackgroundScheduler`` runs jobs on a dedicated daemon thread pool and is
  independent of the FastAPI / uvicorn event loop. That matters because the
  existing ``_run_scan`` worker is synchronous (it calls netmiko / SQLAlchemy
  Session operations that block the thread), and putting those calls on
  ``AsyncIOScheduler`` would block the request loop too. The BackgroundScheduler
  isolates them on its own thread, and the request loop is never starved.

* **Two separate gates.** ``NETMAPPER_SCHEDULER_ENABLED`` (on by default)
  controls whether *scan schedules* fire. It does NOT control whether the scheduler
  runs, because the same APScheduler also carries maintenance jobs that have
  nothing to do with scanning: the daily telemetry ping, audit-log and
  tool-run pruning, anomaly scoring, the weekly IEEE vendor refresh and the
  reachability probe. Gating the whole scheduler on the scan flag meant that
  turning scheduled scans off silently turned all of those off too.

  ``NETMAPPER_TESTING=1`` is what keeps the pytest suite (which imports
  ``main`` and runs its startup event) from launching a real background
  ticker. ``tests/conftest.py`` sets it. Both gates are checked at
  ``start()`` time, NOT at import, so tests can ``import scheduler`` for unit
  assertions without triggering anything.

* **Session ownership.** Each scheduler job opens its OWN SQLAlchemy session
  (via ``SessionLocal``) rather than borrowing the request session - there is
  no request at scheduled-fire time. The session is closed at the end of the
  job, mirroring the ``get_db`` dependency's contract.

* **Floor on interval.** ``MIN_INTERVAL_SECONDS = 60`` so a fat-finger
  ``interval_seconds=1`` cannot DoS the switch fleet. The API validator also
  enforces this floor on writes; the scheduler enforces it defensively when
  the row arrives from ``reload_from_db``.

* **target_all_switches.** A schedule with ``target_all_switches=True``
  fires a single ``_run_scan`` call with ``switch_ids=None`` (scans all active,
  non-deleted switches). The job id for such schedules uses the prefix
  ``scan_all_<schedule_id>`` instead of ``scan_switch_<switch_id>`` so both
  types can coexist in the scheduler without collision. The
  ``schedule_target`` log field shows ``"all"`` or ``"<switch_id>"``
  for operational observability.

* **Active-active leader election.** When
  ``NETMAPPER_ACTIVE_ACTIVE_ENABLED=true``, the scheduler only starts on the
  instance that wins a Postgres advisory lock (see ``leader_election.py``).
  The non-leader skips the scheduler but continues to serve reads + writes.
  A background polling timer retries ``try_acquire()`` every 30 seconds; if
  the current leader dies and drops its connection, Postgres releases the
  advisory lock and the next poller wins. Default is ``false`` for
  backwards-compatibility - single-host installs are unaffected.

The scheduler is a singleton at module scope so ``register_switch`` from
the CRUD endpoints can mutate the running scheduler without re-instantiating.
"""

from __future__ import annotations

import logging
import os


from apscheduler.schedulers.background import BackgroundScheduler

from netmapper import extensions as _extensions
from netmapper.database import ScanSchedule, SessionLocal
from netmapper.redaction import log_safe

from netmapper import settings_registry as _settings

logger = logging.getLogger(__name__)

ENV_SCHEDULER_ENABLED = "NETMAPPER_SCHEDULER_ENABLED"
ENV_ACTIVE_ACTIVE = "NETMAPPER_ACTIVE_ACTIVE_ENABLED"
ENV_TESTING = "NETMAPPER_TESTING"
MIN_INTERVAL_SECONDS = 60  # see module docstring

# Singleton APScheduler instance. Construction is cheap so we eagerly build
# it at import; ``start()`` is what actually puts it in the running state.
_scheduler: BackgroundScheduler = BackgroundScheduler(daemon=True)


def is_testing() -> bool:
    """Return True iff ``NETMAPPER_TESTING`` is a truthy string.

    This is the gate that keeps the pytest suite from launching a real
    background ticker. ``tests/conftest.py`` sets it.
    """
    return os.environ.get(ENV_TESTING, "").strip().lower() in (
        "true",
        "1",
        "yes",
    )


def is_enabled() -> bool:
    """Return True iff scan schedules should be registered.

    Resolved through the settings registry: the value stored from Settings >
    Advanced wins, then ``NETMAPPER_SCHEDULER_ENABLED``, then the default
    (on). With ``NETMAPPER_SETTINGS_ENV_LOCK`` on, the environment variable
    wins. A change in the UI applies on the next restart, which is why the
    setting is flagged ``restart_required``.

    This answers "should scan schedules fire?", not "should the scheduler
    run?". See the module docstring: maintenance jobs run either way.
    """
    return _settings.get_bool("scheduler_enabled")


def is_active_active_enabled() -> bool:
    """Return True iff ``NETMAPPER_ACTIVE_ACTIVE_ENABLED`` is a truthy string.

    Default is False for backwards-compatibility. Single-host installs are
    unaffected when this is unset.
    """
    return os.environ.get(ENV_ACTIVE_ACTIVE, "").strip().lower() in (
        "true",
        "1",
        "yes",
    )


def _job_id_for_switch(switch_id: int) -> str:
    """Stable APScheduler job id for a per-switch scheduled scan."""
    return f"scan_switch_{switch_id}"


def _job_id_for_all(schedule_id: int) -> str:
    """Stable APScheduler job id for a target_all_switches scheduled scan."""
    return f"scan_all_{schedule_id}"


def _run_scheduled_scan_for_switch(switch_id: int) -> None:
    """APScheduler job target: scan ONE switch and persist the side-effects.

    Opens its own DB session, calls the shared ``_run_scan`` worker with
    ``trigger='scheduled'`` and ``actor=None`` (the scheduler is not a user),
    and is responsible for closing the session whether the scan succeeds or
    raises.

    Errors are caught and logged. A scheduled job that raises into
    APScheduler internals is fine, but we want a structured WARNING in the
    application log and a clean session close - so we wrap.

    The schedule_target field in the log line is ``"<switch_id>"`` for
    this per-switch path and ``"all"`` for ``_run_scheduled_scan_for_all``.
    """
    # Auto-scan kill switch. If the operator has set
    # ``NETMAPPER_AUTO_SCAN_ENABLED=false``, every scheduled tick
    # short-circuits without minting a scan row. Manual UI triggers are
    # unaffected.
    from netmapper.scan_governance import auto_scan_enabled  # noqa: PLC0415

    if not auto_scan_enabled():
        logger.info(
            "scheduler: auto-scan kill switch is set; skipping switch_id=%s",
            switch_id,
        )
        return

    # Lazy import of ``_run_scan`` to avoid a circular import at module
    # load time (main.py imports this module to call start/stop).
    from netmapper.main import _run_scan  # noqa: PLC0415

    db = SessionLocal()
    try:
        logger.info(
            "scheduler: firing scheduled scan schedule_target=%s switch_id=%s",
            switch_id,
            switch_id,
        )
        _run_scan(
            db,
            actor=None,
            trigger="scheduled",
            request_ip=None,
            switch_ids=[switch_id],
        )
    except (
        Exception
    ) as exc:  # noqa: BLE001 - never let APScheduler's executor swallow this silently
        logger.warning(
            "scheduler: scheduled scan for switch_id=%s raised",
            switch_id,
            exc_info=True,
        )
        try:
            db.rollback()
        except Exception:  # noqa: BLE001
            pass
        _scan_crash_alerts(db, exc)
    finally:
        db.close()


def _run_scheduled_scan_for_all(schedule_id: int) -> None:
    """APScheduler job target: scan ALL active switches.

    Called when a ScanSchedule row has ``target_all_switches=True``. Opens
    its own DB session, queries for all non-deleted (``deleted_at IS NULL``)
    AND active switches, and dispatches a single ``_run_scan`` call with
    ``switch_ids=None`` (the _run_scan worker already queries all active
    switches when switch_ids is not provided).

    The ``schedule_target=all`` field appears in the log line so operators
    can distinguish "fired for all" from "fired for a named switch".

    Note: Switch.deleted_at does not exist in the current schema (there is
    no soft-delete flag). The current schema uses Switch.is_active
    instead. We filter on ``Switch.is_active`` for portability; if a
    soft-delete column lands later, update the filter here.
    """
    # Auto-scan kill switch. See docstring on
    # ``_run_scheduled_scan_for_switch``.
    from netmapper.scan_governance import auto_scan_enabled  # noqa: PLC0415

    if not auto_scan_enabled():
        logger.info(
            "scheduler: auto-scan kill switch is set; "
            "skipping all-switches schedule_id=%s",
            schedule_id,
        )
        return

    from netmapper.main import _run_scan  # noqa: PLC0415

    db = SessionLocal()
    try:
        logger.info(
            "scheduler: firing scheduled scan schedule_target=all schedule_id=%s",
            schedule_id,
        )
        _run_scan(
            db,
            actor=None,
            trigger="scheduled",
            request_ip=None,
            switch_ids=None,  # None = all active switches
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "scheduler: scheduled all-switch scan for schedule_id=%s raised",
            schedule_id,
            exc_info=True,
        )
        try:
            db.rollback()
        except Exception:  # noqa: BLE001
            pass
        _scan_crash_alerts(db, exc)
    finally:
        db.close()


def _scan_crash_alerts(db, exc: BaseException) -> None:
    """Fire scan.failed and credential.decrypt_failed rules for a crashed run.

    The crashed run's scan record was rolled back, so there is no scan id.
    ``evaluate_scan_crash`` never raises; the guard is for the import.
    """
    try:
        from netmapper import alert_rules  # noqa: PLC0415

        alert_rules.evaluate_scan_crash(db, scan_id=None, error=exc)
    except Exception:  # noqa: BLE001
        logger.warning(
            "scheduler: alert rules for a crashed scan failed", exc_info=True
        )


def _start_scheduler_as_leader() -> None:
    """Internal: start the BackgroundScheduler unconditionally.

    Called only after leader election has been won (or when active-active is
    disabled). Never called directly by application code; use ``start()``
    which handles the env gate and the election handshake.
    """
    if _scheduler.running:
        return
    _scheduler.start()
    logger.info("scheduler.start: BackgroundScheduler running")

    # Reachability probe. Registered on leader promotion
    # so a follower does not double-probe. Idempotent: replace_existing
    # lets a re-promotion overwrite the prior job instead of duplicating.
    try:
        from netmapper import reachability_probe as _rp  # noqa: PLC0415

        if _rp.is_enabled():
            _scheduler.add_job(
                _rp.run_probe_cycle,
                trigger="interval",
                seconds=_rp.interval_seconds(),
                id="reachability-probe",
                replace_existing=True,
                max_instances=1,
                coalesce=True,
            )
            logger.info(
                "scheduler: registered reachability-probe every %ds",
                _rp.interval_seconds(),
            )
    except Exception as exc:  # noqa: BLE001
        logger.exception("scheduler: failed to register reachability-probe: %s", exc)


def start(engine=None) -> None:
    """Start the APScheduler unless we are running under pytest.

    Deliberately NOT gated on ``NETMAPPER_SCHEDULER_ENABLED``: that flag says
    whether scan schedules fire, and the same scheduler carries maintenance
    jobs (telemetry, pruning, anomaly scoring, the vendor refresh, the
    reachability probe) that must run regardless. Scan jobs are gated at
    their registration site in ``main.py``, which checks ``is_enabled()``.

    Single-node by default: every process that calls ``start()`` runs the
    scheduler. When an edition plugin has registered a scheduler coordinator
    (``netmapper.extensions.set_scheduler_coordinator``; an extension can
    ship Postgres advisory-lock leader election for active-active replicas),
    the coordinator decides whether and when this process starts it.

    ``engine`` is the SQLAlchemy Engine handed to the coordinator. If not
    provided, it is imported from ``database`` at call time.

    Idempotent: calling ``start()`` on an already-running scheduler is a
    no-op. Tests should NOT call this directly; the gate keeps things safe
    if they do.
    """
    if is_testing():
        logger.info(
            "scheduler.start: %s is set; scheduler NOT started",
            ENV_TESTING,
        )
        return
    if _scheduler.running:
        return

    coordinator = _extensions.scheduler_coordinator()
    if coordinator is not None:
        logger.info(
            "scheduler.start: coordinator %s.%s decides which replica runs jobs",
            type(coordinator).__module__,
            type(coordinator).__qualname__,
        )
        coordinator.start(_resolve_engine(engine), _start_scheduler_as_leader)
        return
    logger.info("scheduler.start: no coordinator installed (single-node mode)")

    if is_active_active_enabled():
        logger.warning(
            "scheduler.start: %s is set, but active-active leader election is a "
            "an extension feature and no coordinator is installed. "
            "Starting the scheduler on this process; with more than one replica "
            "every replica will run scheduled jobs.",
            ENV_ACTIVE_ACTIVE,
        )
    _start_scheduler_as_leader()


def _resolve_engine(engine):
    if engine is not None:
        return engine
    try:
        from netmapper.database import engine as _db_engine  # noqa: PLC0415

        return _db_engine
    except Exception:  # noqa: BLE001
        return None


def stop(wait: bool = False, engine=None) -> None:
    """Shut the scheduler down if running and let the coordinator clean up. Idempotent."""
    coordinator = _extensions.scheduler_coordinator()
    if coordinator is not None:
        # First, so a pending leadership retry cannot restart the scheduler.
        coordinator.cancel_pending()

    if _scheduler.running:
        _scheduler.shutdown(wait=wait)
        logger.info("scheduler.stop: BackgroundScheduler shut down")

    if coordinator is not None:
        coordinator.stop(_resolve_engine(engine))


def register_switch(switch_id: int, interval_seconds: int) -> None:
    """Add or replace the APScheduler job for ``switch_id``.

    Replaces any existing job for the same switch (``replace_existing=True``)
    so a CRUD update of the interval takes effect on the next tick.

    Refuses ``interval_seconds < MIN_INTERVAL_SECONDS`` (defensive: the API
    validator catches this earlier, but a hand-edited DB row should not be
    able to DoS the switch).
    """
    if interval_seconds < MIN_INTERVAL_SECONDS:
        logger.warning(
            "scheduler.register_switch: refusing interval_seconds=%s "
            "for switch_id=%s (floor is %s)",
            log_safe(interval_seconds),
            log_safe(switch_id),
            MIN_INTERVAL_SECONDS,
        )
        return
    # APScheduler's ``replace_existing=True`` only takes effect when the
    # scheduler is running. With a stopped scheduler the new job is added
    # "tentatively" alongside the old one (we observe two job rows for the
    # same id). Defensively remove any existing job first so the
    # idempotent-update semantics hold even in tests where we deliberately
    # never call ``.start()``.
    try:
        _scheduler.remove_job(_job_id_for_switch(switch_id))
    except Exception:  # noqa: BLE001 - no existing job is fine
        pass
    _scheduler.add_job(
        _run_scheduled_scan_for_switch,
        trigger="interval",
        seconds=interval_seconds,
        id=_job_id_for_switch(switch_id),
        args=[switch_id],
        replace_existing=True,
        max_instances=1,  # serialise overlapping ticks for the same switch
        coalesce=True,  # merge missed ticks into one
    )
    logger.info(
        "scheduler.register_switch: switch_id=%s every %ss schedule_target=%s",
        log_safe(switch_id),
        log_safe(interval_seconds),
        log_safe(switch_id),
    )


def register_all_switches(schedule_id: int, interval_seconds: int) -> None:
    """Add or replace the APScheduler job for a target_all_switches schedule.

    ``schedule_id`` is the PK from the ``scan_schedules`` table and is used as
    the stable job identifier (``scan_all_<schedule_id>``).  Each fire queries
    the live switch list so switches added after the schedule was created are
    automatically included without any schedule CRUD.

    Refuses ``interval_seconds < MIN_INTERVAL_SECONDS`` for the same reason as
    ``register_switch``.
    """
    if interval_seconds < MIN_INTERVAL_SECONDS:
        logger.warning(
            "scheduler.register_all_switches: refusing interval_seconds=%s "
            "for schedule_id=%s (floor is %s)",
            log_safe(interval_seconds),
            log_safe(schedule_id),
            MIN_INTERVAL_SECONDS,
        )
        return
    try:
        _scheduler.remove_job(_job_id_for_all(schedule_id))
    except Exception:  # noqa: BLE001
        pass
    _scheduler.add_job(
        _run_scheduled_scan_for_all,
        trigger="interval",
        seconds=interval_seconds,
        id=_job_id_for_all(schedule_id),
        args=[schedule_id],
        replace_existing=True,
        max_instances=1,
        coalesce=True,
    )
    logger.info(
        "scheduler.register_all_switches: schedule_id=%s every %ss schedule_target=all",
        log_safe(schedule_id),
        log_safe(interval_seconds),
    )


def unregister_switch(switch_id: int) -> None:
    """Remove the job for ``switch_id`` if present. Idempotent."""
    job_id = _job_id_for_switch(switch_id)
    try:
        _scheduler.remove_job(job_id)
        logger.info(
            "scheduler.unregister_switch: removed job for switch_id=%s",
            log_safe(switch_id),
        )
    except Exception:  # noqa: BLE001 - apscheduler raises JobLookupError, just shrug
        logger.debug(
            "scheduler.unregister_switch: no job for switch_id=%s",
            log_safe(switch_id),
        )


def unregister_all_switches(schedule_id: int) -> None:
    """Remove the all-switches job for ``schedule_id`` if present. Idempotent."""
    job_id = _job_id_for_all(schedule_id)
    try:
        _scheduler.remove_job(job_id)
        logger.info(
            "scheduler.unregister_all_switches: removed all-switches job "
            "for schedule_id=%s",
            log_safe(schedule_id),
        )
    except Exception:  # noqa: BLE001
        logger.debug(
            "scheduler.unregister_all_switches: no job for schedule_id=%s",
            log_safe(schedule_id),
        )


def remove_extension_jobs(extension_id: str, scheduler=None) -> int:
    """Remove the ``ext.<extension_id>.*`` jobs. Returns how many. Idempotent."""
    target = scheduler if scheduler is not None else _scheduler
    prefix = f"ext.{extension_id}."
    removed = 0
    for job in list(target.get_jobs()):
        if not job.id.startswith(prefix):
            continue
        try:
            target.remove_job(job.id)
        except Exception:  # noqa: BLE001 - it ran out or another thread removed it
            continue
        removed += 1
    if removed:
        logger.info(
            "scheduler: removed %d jobs of extension %s",
            removed,
            log_safe(extension_id),
        )
    return removed


def reload_from_db(db_factory=SessionLocal) -> int:
    """Re-sync the live scheduler against the ``scan_schedules`` table.

    Called once at startup (after ``start()``) and any time a CRUD endpoint
    mutates the table. Returns the count of jobs registered. Disabled rows
    are skipped, and any previously-registered jobs for switches no longer
    in the table (or now disabled) are unregistered.

    Handles both ``target_all_switches=True`` rows (uses
    ``register_all_switches``) and the existing per-switch rows (uses
    ``register_switch``). Job ids are prefixed differently (``scan_all_*``
    vs ``scan_switch_*``) so both types can coexist safely.

    Args:
        db_factory: Callable returning a Session. When the default
            ``SessionLocal`` is used, we create-and-close (production
            path). When a test passes a factory that returns an EXISTING
            session, we never close it - close-detection is by whether
            the returned object came from ``SessionLocal``.
    """
    db = db_factory()
    owns_session = db_factory is SessionLocal
    try:
        rows = db.query(ScanSchedule).filter(ScanSchedule.enabled.is_(True)).all()
    finally:
        if owns_session:
            db.close()

    # Build the set of desired job ids from the live rows.
    desired_job_ids: set[str] = set()
    for row in rows:
        if row.target_all_switches:
            desired_job_ids.add(_job_id_for_all(row.id))
        else:
            desired_job_ids.add(_job_id_for_switch(row.switch_id))

    # Drop any job whose backing row is no longer present / enabled.
    for job in list(_scheduler.get_jobs()):
        if not (job.id.startswith("scan_switch_") or job.id.startswith("scan_all_")):
            continue
        if job.id not in desired_job_ids:
            _scheduler.remove_job(job.id)

    # (Re-)register everything desired. Both register_* functions are idempotent.
    for row in rows:
        if row.target_all_switches:
            register_all_switches(row.id, row.interval_seconds)
        else:
            register_switch(row.switch_id, row.interval_seconds)

    return len(rows)


def list_registered_jobs() -> list[dict]:
    """Test/operational helper: dump the live jobs as ``{id, seconds}`` dicts.

    Used by ``tests/test_scheduler.py`` to assert that ``register_switch``
    and ``unregister_switch`` actually mutate the scheduler state without
    booting a real ticker.
    """
    out: list[dict] = []
    for job in _scheduler.get_jobs():
        trigger = getattr(job, "trigger", None)
        seconds = None
        # IntervalTrigger exposes the interval as a timedelta on .interval.
        try:
            interval = getattr(trigger, "interval", None)
            if interval is not None:
                seconds = int(interval.total_seconds())
        except Exception:  # noqa: BLE001
            pass
        out.append({"id": job.id, "seconds": seconds})
    return out
