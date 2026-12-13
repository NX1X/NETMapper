"""Tests for the VLAN-aware ARP source priority resolver.

Covers:
  - arp_resolver.resolve_arp_for_vlan: priority-based selection.
  - Fallback to most-recent when no priority is configured.
  - Composite priority + recency tiebreaker.
  - Empty candidates -> None.
  - Single candidate shortcut -> returned unchanged.
  - Admin endpoints: require auth + CSRF; happy path; audit row written.
  - Conflict detection: 409 on duplicate (vlan_id, source_kind).
  - 404 on DELETE non-existent rule.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from netmapper.arp_resolver import ArpEntry, resolve_arp_for_vlan
from netmapper.database import AuditLog, VlanArpSourcePriority

# ===========================================================================
# Resolver unit tests (no HTTP, use the test_db session directly)
# ===========================================================================

pytestmark = pytest.mark.vlan_arp


class TestResolveArpForVlan:
    def test_empty_candidates_returns_none(self, test_db):
        result = resolve_arp_for_vlan(test_db, vlan_id=100, candidates=[])
        assert result is None

    def test_single_candidate_returned_directly(self, test_db):
        entry = ArpEntry(
            mac_address="aa:bb:cc:dd:ee:ff",
            ip_address="10.0.0.1",
            vlan_id=100,
            source_kind="switch:core01",
        )
        result = resolve_arp_for_vlan(test_db, vlan_id=100, candidates=[entry])
        assert result is entry

    def test_no_priority_fallback_most_recent(self, test_db):
        """Without priority config, the entry with the latest observed_at wins."""
        older = ArpEntry(
            mac_address="aa:bb:cc:dd:ee:ff",
            ip_address="10.0.0.1",
            vlan_id=200,
            source_kind="switch:core01",
            observed_at=datetime(2026, 1, 1),
        )
        newer = ArpEntry(
            mac_address="aa:bb:cc:dd:ee:ff",
            ip_address="10.0.0.99",
            vlan_id=200,
            source_kind="firewall:fw01",
            observed_at=datetime(2026, 6, 1),
        )
        result = resolve_arp_for_vlan(test_db, vlan_id=200, candidates=[older, newer])
        assert result is newer

    def test_priority_overrides_recency(self, test_db):
        """Even if the lower-priority source is newer, the higher-priority one wins."""
        # Insert: switch:core01 has priority=1 (wins), firewall has priority=2
        test_db.add(
            VlanArpSourcePriority(
                vlan_id=300,
                source_kind="switch:core01",
                priority=1,
                created_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc),
            )
        )
        test_db.add(
            VlanArpSourcePriority(
                vlan_id=300,
                source_kind="firewall:fw01",
                priority=2,
                created_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc),
            )
        )
        test_db.commit()

        high_priority_but_older = ArpEntry(
            mac_address="11:22:33:44:55:66",
            ip_address="192.168.1.1",
            vlan_id=300,
            source_kind="switch:core01",
            observed_at=datetime(2026, 1, 1),  # older
        )
        low_priority_but_newer = ArpEntry(
            mac_address="11:22:33:44:55:66",
            ip_address="192.168.1.99",
            vlan_id=300,
            source_kind="firewall:fw01",
            observed_at=datetime(2026, 6, 1),  # newer
        )
        result = resolve_arp_for_vlan(
            test_db,
            vlan_id=300,
            candidates=[high_priority_but_older, low_priority_but_newer],
        )
        # Priority wins: switch:core01 (priority=1) beats firewall:fw01 (priority=2)
        assert result is high_priority_but_older

    def test_unconfigured_source_loses_to_configured(self, test_db):
        """A source not in the priority table is treated as last-resort."""
        test_db.add(
            VlanArpSourcePriority(
                vlan_id=400,
                source_kind="switch:core01",
                priority=1,
                created_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc),
            )
        )
        test_db.commit()

        configured = ArpEntry(
            mac_address="aa:aa:aa:aa:aa:aa",
            ip_address="172.16.0.1",
            vlan_id=400,
            source_kind="switch:core01",
            observed_at=datetime(2026, 1, 1),
        )
        unconfigured = ArpEntry(
            mac_address="aa:aa:aa:aa:aa:aa",
            ip_address="172.16.0.2",
            vlan_id=400,
            source_kind="random_source:new",
            observed_at=datetime(2026, 6, 1),  # newer, but not configured
        )
        result = resolve_arp_for_vlan(
            test_db, vlan_id=400, candidates=[configured, unconfigured]
        )
        assert result is configured

    def test_tiebreaker_same_priority_most_recent(self, test_db):
        """Two sources with the same priority rank: most-recent wins."""
        test_db.add(
            VlanArpSourcePriority(
                vlan_id=500,
                source_kind="switch:a",
                priority=5,
                created_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc),
            )
        )
        test_db.add(
            VlanArpSourcePriority(
                vlan_id=500,
                source_kind="switch:b",
                priority=5,
                created_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc),
            )
        )
        test_db.commit()

        older = ArpEntry(
            mac_address="ff:ff:ff:ff:ff:ff",
            ip_address="10.10.10.1",
            vlan_id=500,
            source_kind="switch:a",
            observed_at=datetime(2026, 1, 1),
        )
        newer = ArpEntry(
            mac_address="ff:ff:ff:ff:ff:ff",
            ip_address="10.10.10.2",
            vlan_id=500,
            source_kind="switch:b",
            observed_at=datetime(2026, 6, 1),
        )
        result = resolve_arp_for_vlan(test_db, vlan_id=500, candidates=[older, newer])
        # Same priority; newest wins.
        assert result is newer


# ===========================================================================
# Admin endpoint tests (require client fixture + auth + CSRF)
# ===========================================================================


def _login_admin(client):
    """Helper: log in as the admin user and return (token, csrf_token)."""
    resp = client.post(
        "/auth/login", data={"username": "test-admin", "password": "admin-pw"}
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    access_token = body["access_token"]
    csrf_token = body.get("csrf_token", "")
    return access_token, csrf_token


def _auth_headers(access_token: str, csrf_token: str) -> dict:
    return {
        "Authorization": f"Bearer {access_token}",
        "X-CSRF-Token": csrf_token,
    }


class TestVlanArpPriorityEndpoints:
    def test_list_requires_auth(self, client):
        resp = client.get("/admin/vlan-arp-priority")
        assert resp.status_code == 401

    def test_create_requires_auth(self, client):
        resp = client.post(
            "/admin/vlan-arp-priority",
            json={"vlan_id": 100, "source_kind": "switch:x", "priority": 1},
        )
        assert resp.status_code == 401

    def test_delete_requires_auth(self, client):
        resp = client.delete("/admin/vlan-arp-priority/1")
        assert resp.status_code == 401

    def test_create_and_list(self, client, admin_user):
        token, csrf = _login_admin(client)
        headers = _auth_headers(token, csrf)

        # Create
        resp = client.post(
            "/admin/vlan-arp-priority",
            json={"vlan_id": 100, "source_kind": "switch:core01", "priority": 1},
            headers=headers,
        )
        assert resp.status_code == 201, resp.text
        body = resp.json()
        assert body["vlan_id"] == 100
        assert body["source_kind"] == "switch:core01"
        assert body["priority"] == 1
        rule_id = body["id"]

        # List
        resp2 = client.get(
            "/admin/vlan-arp-priority", headers={"Authorization": f"Bearer {token}"}
        )
        assert resp2.status_code == 200
        rules = resp2.json()
        assert any(r["id"] == rule_id for r in rules)

    def test_create_writes_audit_row(self, client, admin_user, test_db):
        token, csrf = _login_admin(client)
        headers = _auth_headers(token, csrf)

        # Count audit rows before
        before = test_db.query(AuditLog).count()

        client.post(
            "/admin/vlan-arp-priority",
            json={"vlan_id": 101, "source_kind": "firewall:fw01", "priority": 2},
            headers=headers,
        )

        after = test_db.query(AuditLog).count()
        assert after > before, "Expected at least one new audit row after create"

        # Find the audit row for this action
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "vlan_arp_priority.create")
            .order_by(AuditLog.occurred_at.desc())
            .first()
        )
        assert row is not None
        assert row.target_type == "vlan_arp_priority"

    def test_conflict_409_on_duplicate(self, client, admin_user):
        token, csrf = _login_admin(client)
        headers = _auth_headers(token, csrf)

        payload = {"vlan_id": 200, "source_kind": "switch:dup", "priority": 1}
        r1 = client.post("/admin/vlan-arp-priority", json=payload, headers=headers)
        assert r1.status_code == 201

        r2 = client.post("/admin/vlan-arp-priority", json=payload, headers=headers)
        assert r2.status_code == 409

    def test_delete_rule(self, client, admin_user):
        token, csrf = _login_admin(client)
        headers = _auth_headers(token, csrf)

        # Create
        r = client.post(
            "/admin/vlan-arp-priority",
            json={"vlan_id": 300, "source_kind": "switch:del_me", "priority": 1},
            headers=headers,
        )
        assert r.status_code == 201
        rule_id = r.json()["id"]

        # Delete
        del_resp = client.delete(f"/admin/vlan-arp-priority/{rule_id}", headers=headers)
        assert del_resp.status_code == 204

        # Confirm gone from list
        list_resp = client.get(
            "/admin/vlan-arp-priority",
            headers={"Authorization": f"Bearer {token}"},
        )
        ids = [r["id"] for r in list_resp.json()]
        assert rule_id not in ids

    def test_delete_nonexistent_returns_404(self, client, admin_user):
        token, csrf = _login_admin(client)
        headers = _auth_headers(token, csrf)
        resp = client.delete("/admin/vlan-arp-priority/999999", headers=headers)
        assert resp.status_code == 404

    def test_delete_writes_audit_row(self, client, admin_user, test_db):
        token, csrf = _login_admin(client)
        headers = _auth_headers(token, csrf)

        # Create first
        r = client.post(
            "/admin/vlan-arp-priority",
            json={"vlan_id": 400, "source_kind": "switch:audit_del", "priority": 1},
            headers=headers,
        )
        rule_id = r.json()["id"]

        before = test_db.query(AuditLog).count()
        client.delete(f"/admin/vlan-arp-priority/{rule_id}", headers=headers)
        after = test_db.query(AuditLog).count()

        assert after > before
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "vlan_arp_priority.delete")
            .order_by(AuditLog.occurred_at.desc())
            .first()
        )
        assert row is not None
        assert row.target_id == str(rule_id)

    def test_create_csrf_bypass_for_bearer(self, client, admin_user):
        """Bearer token auth bypasses the CSRF double-submit check.

        The CSRF check is only enforced for cookie-based sessions; Bearer
        tokens are not CSRF-attackable because they cannot be injected by a
        cross-site form.  This test documents the bypass is intentional.
        """
        token, _ = _login_admin(client)
        # Bearer token with NO X-CSRF-Token header - must succeed (bypass).
        resp = client.post(
            "/admin/vlan-arp-priority",
            json={
                "vlan_id": 500,
                "source_kind": "switch:csrf_bypass_test",
                "priority": 1,
            },
            headers={"Authorization": f"Bearer {token}"},
        )
        # 201 because Bearer bypasses CSRF; the endpoint itself is auth-gated.
        assert resp.status_code == 201
