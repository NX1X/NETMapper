"""Reachability probe tests.

Covers:
  - Env-var readers (enabled/interval/timeout/retention).
  - probe_switch_tcp against a live listening socket -> ok=True.
  - probe_switch_tcp against a closed port -> ok=False with error="refused"
    (or "timeout"/OSError depending on the OS reject path; either is a
    valid failure signal for the SPA chip).
  - record_probe writes a row AND updates switch status.
  - prune_old_probes drops old rows.
  - compute_switch_health aggregation math.
  - run_probe_cycle is a no-op when disabled.
"""

from __future__ import annotations

import socket
from datetime import datetime, timedelta, timezone

import pytest

from netmapper.database import ProbeHistory, Switch
from netmapper import reachability_probe as rp


class TestEnvReaders:
    def test_disabled_by_default(self, monkeypatch):
        monkeypatch.delenv(rp.ENV_ENABLED, raising=False)
        assert rp.is_enabled() is False

    @pytest.mark.parametrize("raw", ["true", "1", "yes", "TRUE", "Yes"])
    def test_enabled_truthy(self, monkeypatch, raw):
        monkeypatch.setenv(rp.ENV_ENABLED, raw)
        assert rp.is_enabled() is True

    @pytest.mark.parametrize("raw", ["false", "0", "no", "off", ""])
    def test_enabled_falsy(self, monkeypatch, raw):
        monkeypatch.setenv(rp.ENV_ENABLED, raw)
        assert rp.is_enabled() is False

    def test_interval_default(self, monkeypatch):
        monkeypatch.delenv(rp.ENV_INTERVAL_SECONDS, raising=False)
        assert rp.interval_seconds() == 60

    def test_interval_clamped_low(self, monkeypatch):
        monkeypatch.setenv(rp.ENV_INTERVAL_SECONDS, "1")
        assert rp.interval_seconds() == 10

    def test_timeout_default(self, monkeypatch):
        monkeypatch.delenv(rp.ENV_TIMEOUT_MS, raising=False)
        assert rp.timeout_ms() == 2000

    def test_timeout_clamped_low(self, monkeypatch):
        monkeypatch.setenv(rp.ENV_TIMEOUT_MS, "50")
        assert rp.timeout_ms() == 100

    def test_retention_default(self, monkeypatch):
        monkeypatch.delenv(rp.ENV_RETENTION_HOURS, raising=False)
        assert rp.retention_hours() == 24

    def test_retention_clamped_low(self, monkeypatch):
        monkeypatch.setenv(rp.ENV_RETENTION_HOURS, "0")
        assert rp.retention_hours() == 1


class TestProbeSwitchTcp:
    def test_success_against_local_listener(self):
        # Bring up a temp listener on an ephemeral port, probe it.
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            result = rp.probe_switch_tcp("127.0.0.1", port, 500)
            assert result.ok is True
            assert result.latency_ms is not None
            assert result.latency_ms >= 0
            assert result.method == "tcp"
        finally:
            srv.close()

    def test_refused_against_closed_port(self):
        # Bind + immediately close to get a known-closed port.
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.close()
        result = rp.probe_switch_tcp("127.0.0.1", port, 500)
        assert result.ok is False
        # error can be "refused" (Linux) or something else on other OSs.
        assert result.latency_ms is None
        assert result.error is not None

    def test_timeout_against_black_hole(self):
        # 203.0.113.0/24 is TEST-NET-3 - guaranteed unroutable.
        result = rp.probe_switch_tcp("203.0.113.1", 22, 100)
        assert result.ok is False


def _make_switch(db, ip="127.0.0.1", port=22, name="probe-target"):
    from netmapper.security import hash_password  # noqa: PLC0415

    sw = Switch(
        name=name,
        ip_address=ip,
        username="admin",
        password=hash_password("pw"),
        port=port,
        device_type="hp_comware",
        is_active=True,
        status="unknown",
        auth_method="password",
    )
    db.add(sw)
    db.commit()
    db.refresh(sw)
    return sw


class TestRecordProbe:
    def test_success_writes_row_and_marks_online(self, test_db):
        sw = _make_switch(test_db)
        rp.record_probe(
            test_db,
            sw.id,
            rp.ProbeResult(ok=True, latency_ms=12, error=None),
        )
        test_db.commit()
        rows = test_db.query(ProbeHistory).filter(ProbeHistory.switch_id == sw.id).all()
        assert len(rows) == 1
        assert rows[0].ok is True
        assert rows[0].latency_ms == 12
        test_db.refresh(sw)
        assert sw.status == "online"

    def test_failure_writes_row_and_marks_offline(self, test_db):
        sw = _make_switch(test_db)
        rp.record_probe(
            test_db,
            sw.id,
            rp.ProbeResult(ok=False, latency_ms=None, error="timeout"),
        )
        test_db.commit()
        rows = test_db.query(ProbeHistory).filter(ProbeHistory.switch_id == sw.id).all()
        assert rows[0].ok is False
        assert rows[0].error == "timeout"
        test_db.refresh(sw)
        assert sw.status == "offline"


class TestPruneAndAggregate:
    def test_prune_drops_old_rows(self, test_db):
        sw = _make_switch(test_db)
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        # Two old, one recent.
        for i, dt in enumerate(
            [
                now - timedelta(hours=48),
                now - timedelta(hours=25),
                now - timedelta(minutes=5),
            ]
        ):
            test_db.add(
                ProbeHistory(
                    switch_id=sw.id,
                    probed_at=dt,
                    method="tcp",
                    ok=True,
                    latency_ms=10 + i,
                    error=None,
                )
            )
        test_db.commit()
        cutoff = now - timedelta(hours=24)
        deleted = rp.prune_old_probes(test_db, cutoff)
        test_db.commit()
        assert deleted == 2
        remaining = (
            test_db.query(ProbeHistory).filter(ProbeHistory.switch_id == sw.id).all()
        )
        assert len(remaining) == 1

    def test_compute_switch_health(self, test_db):
        sw = _make_switch(test_db)
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        # 4 successes (latencies 10,20,30,40 -> avg 25) + 1 failure = 20% loss.
        for i, lat in enumerate([10, 20, 30, 40]):
            test_db.add(
                ProbeHistory(
                    switch_id=sw.id,
                    probed_at=now - timedelta(minutes=10 - i),
                    method="tcp",
                    ok=True,
                    latency_ms=lat,
                    error=None,
                )
            )
        test_db.add(
            ProbeHistory(
                switch_id=sw.id,
                probed_at=now - timedelta(minutes=1),
                method="tcp",
                ok=False,
                latency_ms=None,
                error="timeout",
            )
        )
        test_db.commit()

        summary = rp.compute_switch_health(test_db, sw.id, window_minutes=60)
        assert summary.probes_count == 5
        assert summary.success_count == 4
        assert summary.failure_count == 1
        assert summary.packet_loss_pct == 20.0
        assert summary.avg_latency_ms == 25.0
        assert summary.last_probe_ok is False


class TestCycle:
    def test_no_op_when_disabled(self, test_db, monkeypatch):
        monkeypatch.delenv(rp.ENV_ENABLED, raising=False)
        sw = _make_switch(test_db)
        # Should return without touching probe_history.
        rp.run_probe_cycle()
        rows = test_db.query(ProbeHistory).filter(ProbeHistory.switch_id == sw.id).all()
        assert rows == []

    def test_health_response_shape(self, client, auth_headers, test_db):
        # Endpoint smoke: create a switch, hit /switches/{id}/health.
        sw = _make_switch(test_db)
        resp = client.get(f"/switches/{sw.id}/health", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["switch_id"] == sw.id
        assert body["window_minutes"] == 60
        assert body["probes_count"] == 0
        assert body["packet_loss_pct"] == 0.0

    def test_health_404_when_switch_missing(self, client, auth_headers):
        resp = client.get("/switches/999999/health", headers=auth_headers)
        assert resp.status_code == 404
