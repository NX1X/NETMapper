"""Deleting a switch must not 500 when it has LLDP neighbour rows.

The neighbours FK has carried ON DELETE CASCADE since migration 0011, but the
ORM relationship had no cascade, so SQLAlchemy tried to orphan the children
first with `UPDATE neighbors SET switch_id = NULL`. switch_id is NOT NULL, so
the delete failed with an IntegrityError and the endpoint returned 500.

Nothing caught it because no mock scanner reported neighbours, so a scan in
the test suite never created a row to cascade. Any real deployment scanning a
switch that speaks LLDP and then removing it would have hit it.
"""

from __future__ import annotations

import pytest

from netmapper.database import Neighbor, Switch


def _switch_with_neighbor(db, name="sw-cascade", ip="10.90.0.1"):
    sw = Switch(
        name=name,
        ip_address=ip,
        username="lab",
        password="lab-pw",
        device_type="mock",
    )
    db.add(sw)
    db.commit()
    db.refresh(sw)
    db.add(
        Neighbor(
            switch_id=sw.id,
            local_port="Uplink1",
            neighbor_device="mock-10-90-0-2",
            neighbor_port="Downlink1",
        )
    )
    db.commit()
    return sw


@pytest.mark.integration
class TestSwitchDeleteCascadesNeighbors:
    def test_orm_delete_removes_the_neighbour_rows(self, test_db):
        sw = _switch_with_neighbor(test_db)
        assert test_db.query(Neighbor).filter(Neighbor.switch_id == sw.id).count() == 1

        test_db.delete(sw)
        test_db.commit()

        assert test_db.query(Switch).filter(Switch.id == sw.id).count() == 0
        assert test_db.query(Neighbor).filter(Neighbor.switch_id == sw.id).count() == 0

    def test_delete_endpoint_succeeds(self, client, test_db, auth_headers):
        sw = _switch_with_neighbor(test_db, name="sw-api-cascade", ip="10.90.0.2")
        csrf = client.cookies.get("csrf_token")
        headers = {**auth_headers, **({"X-CSRF-Token": csrf} if csrf else {})}

        res = client.delete(f"/switches/{sw.id}", headers=headers)
        assert res.status_code in (200, 204), res.text
        assert test_db.query(Neighbor).filter(Neighbor.switch_id == sw.id).count() == 0
