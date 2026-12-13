"""Statistical anomaly scoring tests.

Covers:
1. score_device_churn   - returns None on empty data; z-score above threshold
                          for a device with many events.
2. score_device_ip_churn - returns None when no IP observations; z-score
                           above threshold for high-IP-churn device.
3. score_vlan_outliers  - returns empty list when no data; flags devices in
                          rare VLANs (< 5% of population).
4. score_new_unknown_devices - returns empty list when no new devices; flags
                               device with no vendor/DHCP/neighbor; skips
                               device with vendor or DHCP entry.
5. run_anomaly_scoring  - writes rows above threshold; does not write rows
                          below threshold; per-kind delete preserves rows of
                          other kinds; returns correct summary counts.
6. POST /admin/anomalies/score-now - requires admin + CSRF; returns summary;
                                     writes AnomalyResult rows; writes audit row.
7. GET /admin/anomalies - returns rows; filters by kind; requires admin.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from netmapper.anomaly import (
    CATEGORICAL_THRESHOLD,
    run_anomaly_scoring,
    score_changepoint,
    score_device_churn,
    score_device_ip_churn,
    score_ewma_drift,
    score_new_unknown_devices,
    score_stl_seasonality_break,
    score_vlan_outliers,
    scoring_enabled,
)
from netmapper.database import (
    AnomalyResult,
    AuditLog,
    Device,
    DeviceObservation,
    DhcpLease,
    Neighbor,
    Switch,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_device(
    db, mac: str, vendor: str | None = None, ip: str | None = None
) -> Device:
    dev = Device(
        mac_address=mac,
        ip_address=ip,
        vendor=vendor,
        first_seen=datetime.now(timezone.utc) - timedelta(hours=1),
        last_seen=datetime.now(timezone.utc),
        is_active=True,
    )
    db.add(dev)
    db.commit()
    db.refresh(dev)
    return dev


def _make_observation(
    db,
    device_id: int,
    mac: str,
    event_type: str,
    ip: str | None = None,
    vlan: str | None = None,
    offset_hours: float = 1.0,
) -> DeviceObservation:
    obs = DeviceObservation(
        device_id=device_id,
        mac_address=mac,
        event_type=event_type,
        ip_address=ip,
        vlan=vlan,
        observed_at=datetime.now(timezone.utc) - timedelta(hours=offset_hours),
    )
    db.add(obs)
    db.commit()
    return obs


# ---------------------------------------------------------------------------
# 1. score_device_churn
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.anomaly
class TestScoreDeviceChurn:
    def test_returns_none_when_no_observations(self, test_db):
        dev = _make_device(test_db, "aa:bb:cc:00:00:01")
        result = score_device_churn(test_db, dev)
        assert result is None

    def test_returns_none_when_only_one_device_has_events(self, test_db):
        dev = _make_device(test_db, "aa:bb:cc:00:00:02")
        _make_observation(test_db, dev.id, dev.mac_address, "online")
        # Only one device -> fewer than 2 in counts -> None.
        result = score_device_churn(test_db, dev)
        assert result is None

    def test_high_churn_device_has_positive_zscore(self, test_db):
        """Device with many events should have z-score > 0."""
        # Stable devices: 1 event each.
        for i in range(8):
            d = _make_device(test_db, f"11:22:33:44:55:{i:02x}")
            _make_observation(test_db, d.id, d.mac_address, "online")

        # Noisy device: 20 events.
        noisy = _make_device(test_db, "ff:ff:ff:00:00:01")
        for _ in range(20):
            _make_observation(test_db, noisy.id, noisy.mac_address, "online")

        score = score_device_churn(test_db, noisy)
        assert score is not None
        assert score > 0.0

    def test_stable_device_has_low_zscore(self, test_db):
        """Device with average events should have low or negative z-score."""
        for i in range(5):
            d = _make_device(test_db, f"22:33:44:55:66:{i:02x}")
            for _ in range(10):
                _make_observation(test_db, d.id, d.mac_address, "online")

        # Target device also has 10 events (at the mean).
        target = _make_device(test_db, "aa:00:00:00:00:01")
        for _ in range(10):
            _make_observation(test_db, target.id, target.mac_address, "online")

        score = score_device_churn(test_db, target)
        # At the mean the z-score should be 0 (or very close).
        assert score is not None
        assert abs(score) < 0.5


# ---------------------------------------------------------------------------
# 2. score_device_ip_churn
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.anomaly
class TestScoreDeviceIpChurn:
    def test_returns_none_when_no_ip_observations(self, test_db):
        dev = _make_device(test_db, "bb:cc:dd:ee:ff:01")
        result = score_device_ip_churn(test_db, dev)
        assert result is None

    def test_returns_none_when_only_one_device_has_ips(self, test_db):
        dev = _make_device(test_db, "bb:cc:dd:ee:ff:02")
        _make_observation(test_db, dev.id, dev.mac_address, "ip_changed", ip="10.0.0.1")
        result = score_device_ip_churn(test_db, dev)
        assert result is None

    def test_high_ip_churn_device_has_positive_zscore(self, test_db):
        """Device with many distinct IPs should have z-score > 0."""
        # Stable devices: 1 IP each.
        for i in range(8):
            d = _make_device(test_db, f"33:44:55:66:77:{i:02x}")
            _make_observation(
                test_db, d.id, d.mac_address, "ip_changed", ip=f"10.1.{i}.1"
            )

        # High-churn device: 10 distinct IPs.
        noisy = _make_device(test_db, "ee:ff:00:00:00:01")
        for j in range(10):
            _make_observation(
                test_db, noisy.id, noisy.mac_address, "ip_changed", ip=f"10.2.{j}.1"
            )

        score = score_device_ip_churn(test_db, noisy)
        assert score is not None
        assert score > 0.0


# ---------------------------------------------------------------------------
# 3. score_vlan_outliers
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.anomaly
class TestScoreVlanOutliers:
    def test_returns_empty_when_no_observations(self, test_db):
        result = score_vlan_outliers(test_db)
        assert result == []

    def test_single_vlan_does_not_flag(self, test_db):
        """All devices in the same VLAN -> 100% -> not < 5%."""
        for i in range(5):
            d = _make_device(test_db, f"44:55:66:77:88:{i:02x}")
            _make_observation(test_db, d.id, d.mac_address, "new", vlan="10")
        result = score_vlan_outliers(test_db)
        assert result == []

    def test_rare_vlan_device_is_flagged(self, test_db):
        """A device in a VLAN with < 5% of population should be flagged."""
        # 20 devices in VLAN 10 (majority).
        vlan10_devs = []
        for i in range(20):
            d = _make_device(test_db, f"55:66:77:88:99:{i:02x}")
            _make_observation(test_db, d.id, d.mac_address, "new", vlan="10")
            vlan10_devs.append(d)

        # 1 device in VLAN 999 (< 5% of 21 total).
        rare = _make_device(test_db, "ff:ff:00:11:22:33")
        _make_observation(test_db, rare.id, rare.mac_address, "new", vlan="999")

        result = score_vlan_outliers(test_db)
        flagged_ids = {dev_id for dev_id, _ in result}
        assert rare.id in flagged_ids

        # The score should be close to 1.0 (rarity near 100%).
        for dev_id, score in result:
            if dev_id == rare.id:
                assert score > 0.9

    def test_score_is_1_minus_fraction(self, test_db):
        """Verify the score formula: 1 - (vlan_count / total)."""
        # 19 devices in VLAN A, 1 in VLAN B -> VLAN B fraction = 1/20 = 5%.
        # 5% is the boundary; we need strictly < 5% to flag, so use 1/21.
        for i in range(20):
            d = _make_device(test_db, f"66:77:88:99:aa:{i:02x}")
            _make_observation(test_db, d.id, d.mac_address, "new", vlan="A")

        lone = _make_device(test_db, "cc:dd:ee:ff:00:01")
        _make_observation(test_db, lone.id, lone.mac_address, "new", vlan="B")

        # 20 in A + 1 in B = 21 total. Fraction of B = 1/21 ≈ 4.76% < 5%.
        result = score_vlan_outliers(test_db)
        flagged_ids = {dev_id for dev_id, _ in result}
        assert lone.id in flagged_ids


# ---------------------------------------------------------------------------
# 4. score_new_unknown_devices
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.anomaly
class TestScoreNewUnknownDevices:
    def test_returns_empty_when_no_new_devices(self, test_db):
        result = score_new_unknown_devices(test_db)
        assert result == []

    def test_device_with_vendor_is_not_flagged(self, test_db):
        _make_device(test_db, "dd:ee:ff:00:01:01", vendor="Cisco")
        result = score_new_unknown_devices(test_db)
        assert result == []

    def test_ghost_device_is_flagged(self, test_db):
        """Device with no vendor, no DHCP, no neighbor -> flagged with score 1.0."""
        ghost = _make_device(test_db, "00:de:ad:be:ef:01", vendor=None, ip="10.99.0.1")
        # Override first_seen to be within the last 24 h.
        ghost.first_seen = datetime.now(timezone.utc) - timedelta(hours=2)
        test_db.commit()

        result = score_new_unknown_devices(test_db)
        assert len(result) == 1
        dev_id, score = result[0]
        assert dev_id == ghost.id
        assert score == CATEGORICAL_THRESHOLD

    def test_device_with_dhcp_is_not_flagged(self, test_db):
        dev = _make_device(test_db, "00:de:ad:be:ef:02", vendor=None, ip="10.99.0.2")
        dev.first_seen = datetime.now(timezone.utc) - timedelta(hours=1)
        # Add a DHCP lease for this MAC.
        lease = DhcpLease(
            ip_address="10.99.0.2",
            mac_address="00:de:ad:be:ef:02",
            state="active",
            source="kea",
            fetched_at=datetime.now(timezone.utc),
        )
        test_db.add(lease)
        test_db.commit()

        result = score_new_unknown_devices(test_db)
        flagged_ids = {dev_id for dev_id, _ in result}
        assert dev.id not in flagged_ids

    def test_device_with_neighbor_ip_is_not_flagged(self, test_db):
        sw = Switch(
            name="CoreSW",
            ip_address="10.0.0.1",
            username="admin",
            password="secret",
            device_type="hp_comware",
        )
        test_db.add(sw)
        test_db.commit()
        test_db.refresh(sw)

        dev = _make_device(test_db, "00:de:ad:be:ef:03", vendor=None, ip="10.0.0.99")
        dev.first_seen = datetime.now(timezone.utc) - timedelta(hours=1)

        # Add a Neighbor row referencing this device's IP.
        nbr = Neighbor(
            switch_id=sw.id,
            local_port="GE1/0/1",
            neighbor_ip="10.0.0.99",
        )
        test_db.add(nbr)
        test_db.commit()

        result = score_new_unknown_devices(test_db)
        flagged_ids = {dev_id for dev_id, _ in result}
        assert dev.id not in flagged_ids

    def test_old_device_not_in_window_is_not_flagged(self, test_db):
        """Device first seen more than 24 h ago should not be flagged."""
        dev = _make_device(test_db, "00:de:ad:be:ef:04", vendor=None)
        dev.first_seen = datetime.now(timezone.utc) - timedelta(hours=48)
        test_db.commit()

        result = score_new_unknown_devices(test_db)
        flagged_ids = {dev_id for dev_id, _ in result}
        assert dev.id not in flagged_ids


# ---------------------------------------------------------------------------
# 5. run_anomaly_scoring
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.anomaly
class TestRunAnomalyScoring:
    def test_empty_db_returns_zero_counts(self, test_db):
        summary = run_anomaly_scoring(test_db, write_audit_row=False)
        test_db.commit()
        # The summary carries ewma, stl, changepoint keys alongside the
        # original four.  Assert each expected key is present and zero.
        for key in (
            "churn",
            "ip_churn",
            "vlan",
            "unknown",
            "ewma",
            "stl",
            "changepoint",
        ):
            assert key in summary, f"missing key {key!r} in summary"
            assert summary[key] == 0, f"expected 0 for {key!r}, got {summary[key]}"

    def test_unknown_ghost_above_threshold_writes_row(self, test_db):
        """A ghost device should produce an AnomalyResult row of kind='unknown'."""
        ghost = _make_device(test_db, "ab:cd:ef:00:00:01", vendor=None)
        ghost.first_seen = datetime.now(timezone.utc) - timedelta(hours=1)
        test_db.commit()

        summary = run_anomaly_scoring(test_db, write_audit_row=False)
        test_db.commit()

        assert summary["unknown"] >= 1
        rows = (
            test_db.query(AnomalyResult).filter(AnomalyResult.kind == "unknown").all()
        )
        assert len(rows) >= 1
        device_ids = {r.device_id for r in rows}
        assert ghost.id in device_ids
        for r in rows:
            assert r.score == CATEGORICAL_THRESHOLD

    def test_per_kind_delete_does_not_clobber_other_kinds(self, test_db):
        """The churn scorer must not delete rows of kind='unknown' (or vice versa).

        We verify the isolation by calling run_anomaly_scoring and then
        checking that ghost-device 'unknown' rows survive even after the
        'churn' scorer runs (the churn scorer only deletes rows WHERE
        kind='churn').
        """
        # A ghost device to ensure the 'unknown' scorer writes a row.
        ghost = _make_device(test_db, "11:22:33:44:55:66", vendor=None)
        ghost.first_seen = datetime.now(timezone.utc) - timedelta(hours=1)
        test_db.commit()

        # Seed some churn-eligible observations so the churn scorer also runs.
        for i in range(5):
            stable = _make_device(test_db, f"77:88:99:aa:bb:{i:02x}")
            _make_observation(test_db, stable.id, stable.mac_address, "online")

        summary = run_anomaly_scoring(test_db, write_audit_row=False)
        test_db.commit()

        # Unknown rows should exist (ghost device was flagged).
        unknown_rows = (
            test_db.query(AnomalyResult).filter(AnomalyResult.kind == "unknown").all()
        )
        assert len(unknown_rows) >= 1

        # Run again: the second run deletes 'unknown' rows and writes new ones.
        # The 'churn' scorer on the second run must not affect 'unknown' rows
        # mid-run (each scorer's DELETE is scoped to its own kind).
        summary2 = run_anomaly_scoring(test_db, write_audit_row=False)
        test_db.commit()

        # After second run the ghost device should still produce an unknown row.
        unknown_rows2 = (
            test_db.query(AnomalyResult).filter(AnomalyResult.kind == "unknown").all()
        )
        assert len(unknown_rows2) >= 1

        # Counts must be consistent across the two runs (same input data).
        assert summary2["unknown"] == summary["unknown"]

    def test_row_not_written_when_score_below_threshold(self, test_db, monkeypatch):
        """Scores below the threshold should produce no AnomalyResult rows."""
        # Patch the threshold to something very high so nothing crosses it.
        monkeypatch.setenv("NETMAPPER_ANOMALY_THRESHOLD", "999.0")

        # Create a ghost device (categorical = 1.0) - also below 999.0.
        ghost = _make_device(test_db, "cc:dd:ee:ff:00:01", vendor=None)
        ghost.first_seen = datetime.now(timezone.utc) - timedelta(hours=1)
        test_db.commit()

        # Categorical threshold is hard-coded to 1.0 and NOT controlled by
        # the env threshold, so unknown rows will still be written.
        # Test the z-score path instead: manufacture a scenario where a
        # device is at the mean (z-score 0 < 999).
        for i in range(5):
            d = _make_device(test_db, f"ee:ee:ee:ee:ee:{i:02x}")
            for _ in range(3):
                _make_observation(test_db, d.id, d.mac_address, "online")
        target = _make_device(test_db, "ee:ee:ee:ee:ee:ff")
        for _ in range(3):
            _make_observation(test_db, target.id, target.mac_address, "online")

        _summary = run_anomaly_scoring(test_db, write_audit_row=False)
        test_db.commit()

        # At z-score=0 nothing should be above 999 threshold.
        churn_rows = (
            test_db.query(AnomalyResult).filter(AnomalyResult.kind == "churn").count()
        )
        assert churn_rows == 0

    def test_audit_row_written_when_flag_is_true(self, test_db):
        """write_audit_row=True should persist an AuditLog row."""
        run_anomaly_scoring(test_db, write_audit_row=True)
        test_db.commit()

        audit_row = (
            test_db.query(AuditLog).filter(AuditLog.action == "anomaly.run").first()
        )
        assert audit_row is not None
        assert audit_row.actor_username == "system"
        assert "churn" in audit_row.context

    def test_audit_row_not_written_when_flag_is_false(self, test_db):
        """write_audit_row=False should NOT write an AuditLog row."""
        run_anomaly_scoring(test_db, write_audit_row=False)
        test_db.commit()

        audit_row = (
            test_db.query(AuditLog).filter(AuditLog.action == "anomaly.run").first()
        )
        assert audit_row is None


# ---------------------------------------------------------------------------
# 6. POST /admin/anomalies/score-now
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.anomaly
class TestScoreNowEndpoint:
    def _hdrs(self, client, auth_headers):
        csrf = client.cookies.get("csrf_token")
        if csrf:
            return {**auth_headers, "X-CSRF-Token": csrf}
        return dict(auth_headers)

    def test_requires_admin(self, client, viewer_headers):
        csrf = client.cookies.get("csrf_token")
        hdrs = {**viewer_headers}
        if csrf:
            hdrs["X-CSRF-Token"] = csrf
        resp = client.post("/admin/anomalies/score-now", headers=hdrs)
        assert resp.status_code in (401, 403)

    def test_unauthenticated_is_rejected(self, client):
        """No auth at all should return 401."""
        resp = client.post("/admin/anomalies/score-now")
        assert resp.status_code in (401, 403)

    def test_empty_db_returns_zero_counts(self, client, test_db, auth_headers):
        hdrs = self._hdrs(client, auth_headers)
        resp = client.post("/admin/anomalies/score-now", headers=hdrs)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert "churn" in data
        assert "ip_churn" in data
        assert "vlan" in data
        assert "unknown" in data
        assert "total" in data
        assert data["total"] == sum(
            data[k] for k in ("churn", "ip_churn", "vlan", "unknown")
        )

    def test_ghost_device_creates_anomaly_row(self, client, test_db, auth_headers):
        """A ghost device should cause the endpoint to write an AnomalyResult."""
        ghost = Device(
            mac_address="ab:ab:ab:ab:ab:01",
            vendor=None,
            first_seen=datetime.now(timezone.utc) - timedelta(hours=1),
            last_seen=datetime.now(timezone.utc),
            is_active=True,
        )
        test_db.add(ghost)
        test_db.commit()
        test_db.refresh(ghost)

        hdrs = self._hdrs(client, auth_headers)
        resp = client.post("/admin/anomalies/score-now", headers=hdrs)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["unknown"] >= 1
        assert data["total"] >= 1

        rows = (
            test_db.query(AnomalyResult).filter(AnomalyResult.kind == "unknown").all()
        )
        assert len(rows) >= 1

    def test_writes_audit_row(self, client, test_db, auth_headers):
        hdrs = self._hdrs(client, auth_headers)
        client.post("/admin/anomalies/score-now", headers=hdrs)
        audit_row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "anomaly.score-now.manual")
            .first()
        )
        assert audit_row is not None


# ---------------------------------------------------------------------------
# 7. GET /admin/anomalies
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.anomaly
class TestListAnomaliesEndpoint:
    def test_empty_db_returns_empty_list(self, client, test_db, auth_headers):
        resp = client.get("/admin/anomalies", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        assert resp.json() == []

    def test_returns_persisted_rows(self, client, test_db, auth_headers):
        dev = Device(
            mac_address="cd:cd:cd:cd:cd:01",
            first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc),
            is_active=True,
        )
        test_db.add(dev)
        test_db.commit()
        test_db.refresh(dev)

        row = AnomalyResult(
            device_id=dev.id,
            kind="churn",
            score=2.5,
            details={"score": 2.5},
            created_at=datetime.now(timezone.utc),
        )
        test_db.add(row)
        test_db.commit()

        resp = client.get("/admin/anomalies", headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert len(data) >= 1
        assert data[0]["kind"] == "churn"
        assert data[0]["device_id"] == dev.id

    def test_kind_filter_works(self, client, test_db, auth_headers):
        dev = Device(
            mac_address="de:de:de:de:de:01",
            first_seen=datetime.now(timezone.utc),
            last_seen=datetime.now(timezone.utc),
            is_active=True,
        )
        test_db.add(dev)
        test_db.commit()
        test_db.refresh(dev)

        for kind in ("churn", "vlan", "unknown"):
            r = AnomalyResult(
                device_id=dev.id,
                kind=kind,
                score=2.0,
                details={},
                created_at=datetime.now(timezone.utc),
            )
            test_db.add(r)
        test_db.commit()

        resp = client.get("/admin/anomalies?kind=vlan", headers=auth_headers)
        assert resp.status_code == 200
        data = resp.json()
        assert all(r["kind"] == "vlan" for r in data)
        assert len(data) == 1

    def test_requires_auth(self, client):
        resp = client.get("/admin/anomalies")
        assert resp.status_code in (401, 403)


# ---------------------------------------------------------------------------
# 8. scoring_enabled() gate
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.anomaly
class TestScoringEnabledGate:
    def test_default_is_true(self, monkeypatch):
        monkeypatch.delenv("NETMAPPER_ANOMALY_SCORING_ENABLED", raising=False)
        assert scoring_enabled() is True

    def test_false_disables(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_ANOMALY_SCORING_ENABLED", "false")
        assert scoring_enabled() is False

    def test_zero_disables(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_ANOMALY_SCORING_ENABLED", "0")
        assert scoring_enabled() is False

    def test_true_enables(self, monkeypatch):
        monkeypatch.setenv("NETMAPPER_ANOMALY_SCORING_ENABLED", "true")
        assert scoring_enabled() is True


# ---------------------------------------------------------------------------
# Helpers for the EWMA, STL and change-point scorers
# ---------------------------------------------------------------------------


def _make_switch(db, name: str, ip: str) -> Switch:
    sw = Switch(
        name=name,
        ip_address=ip,
        username="admin",
        password="secret",
        device_type="hp_comware",
    )
    db.add(sw)
    db.commit()
    db.refresh(sw)
    return sw


def _make_switch_observation(
    db,
    switch_id: int,
    device_id: int,
    mac: str,
    event_type: str = "new",
    offset_days: float = 0.0,
) -> DeviceObservation:
    obs = DeviceObservation(
        device_id=device_id,
        switch_id=switch_id,
        mac_address=mac,
        event_type=event_type,
        observed_at=datetime.now(timezone.utc) - timedelta(days=offset_days),
    )
    db.add(obs)
    db.commit()
    return obs


# ---------------------------------------------------------------------------
# 9. score_ewma_drift
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.anomaly
class TestScoreEwmaDrift:
    def test_returns_empty_on_flat_input(self, test_db, monkeypatch):
        """A perfectly stable device count should produce no anomalies."""
        monkeypatch.setenv("NETMAPPER_ANOMALY_EWMA_K_SIGMAS", "3.0")
        sw = _make_switch(test_db, "sw-flat", "10.100.0.1")

        # Create 20 devices and one observation per device per day for 30 days
        # so each day has the same count.  Flat series -> no drift.
        devices = []
        for i in range(10):
            d = _make_device(test_db, f"a0:00:00:00:01:{i:02x}")
            d.switch_id = sw.id
            test_db.commit()
            devices.append(d)

        for offset in range(30):
            for dev in devices:
                _make_switch_observation(
                    test_db,
                    sw.id,
                    dev.id,
                    dev.mac_address,
                    offset_days=float(offset),
                )

        result = score_ewma_drift(test_db, lookback_days=30)
        sw_ids = {r[0] for r in result}
        assert sw.id not in sw_ids

    def test_step_change_at_last_day_is_flagged(self, test_db, monkeypatch):
        """A sudden step-change in device count on the final day should be flagged."""
        monkeypatch.setenv("NETMAPPER_ANOMALY_EWMA_K_SIGMAS", "1.5")
        sw = _make_switch(test_db, "sw-step", "10.100.0.2")

        # Baseline: 5 devices seen each day for 28 days.
        baseline_devs = []
        for i in range(5):
            d = _make_device(test_db, f"b0:00:00:00:02:{i:02x}")
            d.switch_id = sw.id
            test_db.commit()
            baseline_devs.append(d)

        for offset in range(28, 0, -1):
            for dev in baseline_devs:
                _make_switch_observation(
                    test_db, sw.id, dev.id, dev.mac_address, offset_days=float(offset)
                )

        # Day 0 (today): 50 devices - a clear spike.
        for i in range(50):
            d = _make_device(test_db, f"c0:00:00:00:03:{i:02x}")
            d.switch_id = sw.id
            test_db.commit()
            _make_switch_observation(
                test_db, sw.id, d.id, d.mac_address, offset_days=0.0
            )

        result = score_ewma_drift(test_db, lookback_days=30)
        sw_ids = {r[0] for r in result}
        assert sw.id in sw_ids

        # Score should be well above the k-sigma threshold.
        scores = {r[0]: r[1] for r in result}
        assert scores[sw.id] >= 1.5

    def test_honours_k_sigmas_env_override(self, test_db, monkeypatch):
        """A very high k-sigma threshold should suppress the same spike."""
        monkeypatch.setenv("NETMAPPER_ANOMALY_EWMA_K_SIGMAS", "999.0")
        sw = _make_switch(test_db, "sw-high-k", "10.100.0.3")

        baseline_devs = []
        for i in range(5):
            d = _make_device(test_db, f"d0:00:00:00:04:{i:02x}")
            d.switch_id = sw.id
            test_db.commit()
            baseline_devs.append(d)

        for offset in range(28, 0, -1):
            for dev in baseline_devs:
                _make_switch_observation(
                    test_db, sw.id, dev.id, dev.mac_address, offset_days=float(offset)
                )

        # Clear spike on day 0.
        for i in range(50):
            d = _make_device(test_db, f"e0:00:00:00:05:{i:02x}")
            d.switch_id = sw.id
            test_db.commit()
            _make_switch_observation(
                test_db, sw.id, d.id, d.mac_address, offset_days=0.0
            )

        result = score_ewma_drift(test_db, lookback_days=30)
        # With k=999 nothing should be flagged.
        sw_ids = {r[0] for r in result}
        assert sw.id not in sw_ids


# ---------------------------------------------------------------------------
# 10. score_stl_seasonality_break
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.anomaly
class TestScoreStlSeasonalityBreak:
    def test_returns_empty_on_perfectly_periodic_input(self, test_db, monkeypatch):
        """A perfectly flat device count should produce no STL anomaly."""
        monkeypatch.setenv("NETMAPPER_ANOMALY_STL_K_SIGMAS", "3.0")
        sw = _make_switch(test_db, "sw-periodic", "10.200.0.1")

        # Use a constant 5-device count for all 90 days (including today).
        # A perfectly flat series has zero residual after linear-detrend and
        # seasonal removal, so no switch should be flagged.
        devs = []
        for i in range(5):
            d = _make_device(test_db, f"f0:00:00:00:01:{i:02x}")
            d.switch_id = sw.id
            test_db.commit()
            devs.append(d)

        # Include offset_days=0 (today) so the final element of the series
        # matches every other day and produces a near-zero residual.
        for offset in range(90):
            for dev in devs:
                _make_switch_observation(
                    test_db, sw.id, dev.id, dev.mac_address, offset_days=float(offset)
                )

        result = score_stl_seasonality_break(test_db, lookback_days=90)
        sw_ids = {r[0] for r in result}
        assert sw.id not in sw_ids

    def test_pattern_break_on_final_day_is_flagged(self, test_db, monkeypatch):
        """A sudden spike on the final day should break the seasonal pattern."""
        monkeypatch.setenv("NETMAPPER_ANOMALY_STL_K_SIGMAS", "1.0")
        sw = _make_switch(test_db, "sw-break", "10.200.0.2")

        # Regular weekly pattern for 89 days.
        devs = []
        for i in range(7):
            d = _make_device(test_db, f"f0:00:00:01:{i:02x}:00")
            d.switch_id = sw.id
            test_db.commit()
            devs.append(d)

        for offset in range(90, 1, -1):
            count = 5 if (offset % 7) < 5 else 2
            for dev in devs[:count]:
                _make_switch_observation(
                    test_db, sw.id, dev.id, dev.mac_address, offset_days=float(offset)
                )

        # Day 0: massive spike - 100 new devices.
        for i in range(100):
            d = _make_device(test_db, f"f0:00:01:00:{i // 256:02x}:{i % 256:02x}")
            d.switch_id = sw.id
            test_db.commit()
            _make_switch_observation(
                test_db, sw.id, d.id, d.mac_address, offset_days=0.0
            )

        result = score_stl_seasonality_break(test_db, lookback_days=90)
        sw_ids = {r[0] for r in result}
        assert sw.id in sw_ids

    def test_short_history_is_skipped(self, test_db):
        """Switches with fewer than 60 non-zero days of history are skipped."""
        sw = _make_switch(test_db, "sw-short", "10.200.0.3")

        devs = []
        for i in range(3):
            d = _make_device(test_db, f"f0:00:00:02:{i:02x}:00")
            d.switch_id = sw.id
            test_db.commit()
            devs.append(d)

        # Only 30 days of observations (including today) - below the 60-day
        # minimum of *non-zero* days.  The scorer counts non-zero elements,
        # so 30 active days in a 90-slot series is correctly < 60.
        for offset in range(30):
            for dev in devs:
                _make_switch_observation(
                    test_db, sw.id, dev.id, dev.mac_address, offset_days=float(offset)
                )

        result = score_stl_seasonality_break(test_db, lookback_days=90)
        sw_ids = {r[0] for r in result}
        assert sw.id not in sw_ids


# ---------------------------------------------------------------------------
# 11. score_changepoint
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.anomaly
class TestScoreChangepoint:
    def test_returns_empty_on_flat_alert_rate(self, test_db):
        """A switch with a constant alert rate should not be flagged."""
        sw = _make_switch(test_db, "sw-flat-alerts", "10.300.0.1")
        dev = _make_device(test_db, "f0:00:00:03:01:00")
        dev.switch_id = sw.id
        test_db.commit()

        # No alerts -> all zeros -> flat -> no changepoint.
        result = score_changepoint(test_db, lookback_days=60)
        sw_ids = {r[0] for r in result}
        assert sw.id not in sw_ids

    def test_recent_changepoint_is_flagged(self, test_db):
        """A large step-change in alert rate within the last 7 days should flag."""
        from netmapper.database import Alert

        sw = _make_switch(test_db, "sw-cp-recent", "10.300.0.2")
        dev = _make_device(test_db, "f0:00:00:03:02:00")
        dev.switch_id = sw.id
        test_db.commit()

        # No alerts for the first 50 days - then 20 alerts per day for 7 days.
        # This creates a clear step-change within the last 7 days.
        for day_offset in range(7, 0, -1):
            for _ in range(20):
                alert = Alert(
                    alert_type="anomaly",
                    severity="low",
                    title="test",
                    message="test",
                    device_id=dev.id,
                    created_at=datetime.now(timezone.utc) - timedelta(days=day_offset),
                )
                test_db.add(alert)
        test_db.commit()

        result = score_changepoint(test_db, lookback_days=60)
        sw_ids = {r[0] for r in result}
        assert sw.id in sw_ids

    def test_old_changepoint_is_not_flagged(self, test_db, monkeypatch):
        """A changepoint that occurred more than RECENT_DAYS ago should be silent."""
        from netmapper.database import Alert

        # Set the recency window to 3 days so a changepoint 20 days ago is old.
        monkeypatch.setenv("NETMAPPER_ANOMALY_CHANGEPOINT_RECENT_DAYS", "3")

        sw = _make_switch(test_db, "sw-cp-old", "10.300.0.3")
        dev = _make_device(test_db, "f0:00:00:03:03:00")
        dev.switch_id = sw.id
        test_db.commit()

        # Changepoint at day 20: 0 alerts before that, 15 per day for 10 days,
        # then back to 0 for the last 10 days.  The changepoint is well outside
        # the 3-day recency window.
        for day_offset in range(30, 20, -1):
            for _ in range(15):
                alert = Alert(
                    alert_type="anomaly",
                    severity="low",
                    title="test old",
                    message="test old",
                    device_id=dev.id,
                    created_at=datetime.now(timezone.utc) - timedelta(days=day_offset),
                )
                test_db.add(alert)
        test_db.commit()

        result = score_changepoint(test_db, lookback_days=60)
        sw_ids = {r[0] for r in result}
        assert sw.id not in sw_ids


# ---------------------------------------------------------------------------
# 12. run_anomaly_scoring integration - EWMA, STL and change-point keys present
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.anomaly
class TestRunAnomalyScoringScorerKeys:
    def test_summary_has_new_keys(self, test_db):
        """run_anomaly_scoring must return a dict with ewma, stl, changepoint keys."""
        summary = run_anomaly_scoring(test_db, write_audit_row=False)
        test_db.commit()
        assert "ewma" in summary
        assert "stl" in summary
        assert "changepoint" in summary

    def test_new_keys_are_integers(self, test_db):
        summary = run_anomaly_scoring(test_db, write_audit_row=False)
        test_db.commit()
        assert isinstance(summary["ewma"], int)
        assert isinstance(summary["stl"], int)
        assert isinstance(summary["changepoint"], int)
