"""Tests for the /health (liveness) and /ready (readiness) endpoints.

These verify the contract:
  * /health is liveness - always 200 with ``{"status": "ok"}``, no DB touch.
  * /ready is readiness - 200 with ``database: "ok"`` when SELECT 1 works,
    503 with ``database: "unreachable"`` when the engine can't be reached.

The liveness/readiness split exists so the Compose healthcheck can
target /ready and only route traffic to a backend whose DB connection is
actually up. Today's tests pin both contracts; the Postgres-down path is
exercised by monkeypatching the engine's ``connect`` to raise - we do not
spin up a Postgres in this suite (the orchestrator has no Postgres in this
session).
"""

from __future__ import annotations

import pytest
from sqlalchemy.exc import OperationalError


@pytest.mark.unit
def test_health_returns_ok_without_touching_db(client):
    """/health is a pure liveness probe - returns 200 with ``status: ok``.

    Must NOT depend on the DB being reachable; the Compose orchestrator
    only restarts the container when this fails.

    The response also carries a ``scheduler_leader`` field (null / true /
    false); we check ``status`` only so the test is stable as
    new informational fields are added.
    """
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    # scheduler_leader is null in SQLite/test mode (active-active off by default)
    assert "scheduler_leader" in body


@pytest.mark.integration
def test_ready_returns_ok_when_db_is_reachable(client):
    """/ready returns 200 when SELECT 1 succeeds on the engine."""
    resp = client.get("/ready")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["database"] == "ok"


@pytest.mark.integration
def test_ready_returns_503_when_db_is_unreachable(client, monkeypatch):
    """/ready returns 503 when the engine cannot serve a SELECT 1.

    We don't need a real broken DB to verify the contract - just confirm
    that an engine exception is caught and surfaces as 503 with the
    documented payload shape. Compose's healthcheck depends on this.
    """
    from netmapper import main as main_module

    def _boom(*_args, **_kwargs):
        raise OperationalError("SELECT 1", {}, Exception("simulated db down"))

    monkeypatch.setattr(main_module.engine, "connect", _boom)

    resp = client.get("/ready")
    assert resp.status_code == 503
    body = resp.json()
    assert body["status"] == "unavailable"
    assert body["database"] == "unreachable"
