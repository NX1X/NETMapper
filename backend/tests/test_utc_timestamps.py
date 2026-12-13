"""Every datetime the API emits carries an explicit UTC offset.

The DB holds naive UTC. A zoneless ISO string is parsed by browsers as local
time, so the API must serialise with a ``Z`` / ``+00:00`` suffix.
"""

from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi.encoders import jsonable_encoder
from pydantic import BaseModel as PlainBaseModel

from netmapper.api_datetime import ApiModel, as_utc, iso_utc
from netmapper.database import AuditLog, Device, ScanHistory, Switch


def _aware(value) -> datetime:
    """Parse an API timestamp and assert it carries a zone."""
    assert isinstance(value, str), value
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    assert parsed.tzinfo is not None, f"zoneless timestamp: {value}"
    assert parsed.utcoffset() == timedelta(0), value
    return parsed


class TestHelpers:
    def test_iso_utc_naive_is_treated_as_utc(self):
        assert iso_utc(datetime(2026, 12, 12, 18, 41, 46)) == "2026-12-12T18:41:46Z"

    def test_iso_utc_converts_other_zone(self):
        tz = timezone(timedelta(hours=2))
        assert iso_utc(datetime(2026, 12, 12, 20, 41, 46, tzinfo=tz)) == (
            "2026-12-12T18:41:46Z"
        )

    def test_iso_utc_none(self):
        assert iso_utc(None) is None

    def test_as_utc_keeps_wall_clock_for_naive(self):
        assert as_utc(datetime(2026, 1, 1, 5, 0)).hour == 5

    def test_api_model_serialises_naive_as_utc(self):
        class M(ApiModel):
            at: datetime
            maybe: Optional[datetime] = None
            many: List[datetime] = []

        naive = datetime(2026, 12, 12, 18, 41, 46)
        out = M(at=naive, many=[naive]).model_dump(mode="json")
        assert out["at"] == "2026-12-12T18:41:46Z"
        assert out["maybe"] is None
        assert out["many"] == ["2026-12-12T18:41:46Z"]

    def test_api_model_nested(self):
        class Inner(ApiModel):
            at: datetime

        class Outer(ApiModel):
            inner: Inner

        out = Outer(inner=Inner(at=datetime(2026, 1, 2, 3, 4, 5))).model_dump(
            mode="json"
        )
        assert out["inner"]["at"] == "2026-01-02T03:04:05Z"

    def test_input_accepts_with_and_without_zone(self):
        class M(ApiModel):
            at: datetime

        assert M.model_validate({"at": "2026-12-12T18:41:46"}).at.tzinfo is None
        assert M.model_validate({"at": "2026-12-12T18:41:46Z"}).at.tzinfo is not None
        assert M.model_validate({"at": "2026-12-12T20:41:46+02:00"}).at.tzinfo

    def test_plain_dict_goes_through_jsonable_encoder(self):
        # Importing netmapper.main installs the encoder override.
        import netmapper.main  # noqa: F401

        out = jsonable_encoder({"at": datetime(2026, 12, 12, 18, 41, 46)})
        assert out["at"] == "2026-12-12T18:41:46Z"

    def test_plain_pydantic_model_unaffected(self):
        class P(PlainBaseModel):
            at: datetime

        # Sanity check that the plain base keeps its own behaviour.
        assert P(at=datetime(2026, 1, 1)).model_dump(mode="json")["at"] == (
            "2026-01-01T00:00:00"
        )


class TestEndpoints:
    def test_switches_list(self, client, test_db, auth_headers, sample_switch_data):
        sw = Switch(**sample_switch_data)
        sw.last_scan = datetime(2026, 12, 12, 18, 41, 46)  # naive UTC
        test_db.add(sw)
        test_db.commit()

        resp = client.get("/switches", headers=auth_headers)
        assert resp.status_code == 200
        row = resp.json()[0]
        assert _aware(row["last_scan"]) == datetime(
            2026, 12, 12, 18, 41, 46, tzinfo=timezone.utc
        )

    def test_devices_list(self, client, test_db, auth_headers):
        test_db.add(
            Device(
                mac_address="00:11:22:33:44:55",
                ip_address="192.168.1.100",
                vendor="HP",
                port="GE1/0/1",
                vlan="1",
                first_seen=datetime(2026, 12, 12, 10, 0, 0),
                last_seen=datetime(2026, 12, 12, 18, 41, 46),
            )
        )
        test_db.commit()

        resp = client.get("/devices", headers=auth_headers)
        assert resp.status_code == 200
        row = resp.json()[0]
        assert _aware(row["last_seen"]).hour == 18
        assert _aware(row["first_seen"]).hour == 10

    def test_scan_history_and_scan_status(self, client, test_db, auth_headers):
        test_db.add(
            ScanHistory(
                scan_id=1234567890123,
                started_at=datetime(2026, 12, 12, 18, 40, 0),
                completed_at=datetime(2026, 12, 12, 18, 41, 46),
                status="success",
                trigger="manual",
                switch_count=1,
                switches_done=1,
            )
        )
        test_db.commit()

        resp = client.get("/scan-history", headers=auth_headers)
        assert resp.status_code == 200
        row = resp.json()[0]
        assert _aware(row["started_at"]).minute == 40
        assert _aware(row["completed_at"]).minute == 41

        resp = client.get("/scans/1234567890123", headers=auth_headers)
        assert resp.status_code == 200
        body = resp.json()
        assert _aware(body["started_at"]).minute == 40
        assert _aware(body["completed_at"]).minute == 41

    def test_audit_log(self, client, test_db, auth_headers):
        test_db.add(
            AuditLog(
                actor_username="alice",
                action="switch.create",
                target_type="switch",
                target_id="1",
                occurred_at=datetime(2026, 12, 12, 18, 41, 46),
            )
        )
        test_db.commit()

        resp = client.get("/audit-log?actor_username=alice", headers=auth_headers)
        assert resp.status_code == 200
        rows = resp.json()
        assert rows
        for row in rows:
            assert _aware(row["occurred_at"]).hour == 18
