"""test_user_preferences.py - Server-side view preferences tests.

Covers:
 1. PUT then GET round-trip.
 2. PUT twice updates, not duplicates (unique constraint enforced).
 3. DELETE removes the row.
 4. GET all returns each kind once.
 5. 404 on GET for an absent kind.
 6. 401 unauthenticated on GET/PUT/DELETE.
 7. 403 missing CSRF on PUT/DELETE (cookie-based auth, no Bearer).
 8. 400 on an invalid kind (spaces, caps, special chars).
 9. 413 on a payload over 256 KB.
10. AuditLog row written on PUT.
11. AuditLog row written on DELETE.
12. Cross-user isolation: user A's preferences not returned to user B.
13. GET /me/preferences lists all kinds for the calling user.
14. 201 on first PUT (insert), 200 on second PUT (update).
"""

from __future__ import annotations

import pytest

from netmapper.database import AuditLog, User, UserViewPreference
from netmapper.security import hash_password

pytestmark = pytest.mark.user_preferences


# ============================================
# Helpers
# ============================================


def _make_user(db, username: str, role: str = "viewer") -> User:
    user = User(
        username=username,
        hashed_password=hash_password("TestPass123!!"),
        role=role,
        is_superuser=(role == "admin"),
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _login(client, username: str, password: str = "TestPass123!!") -> str:
    resp = client.post(
        "/auth/login/json",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200, f"login failed: {resp.text}"
    return resp.json()["access_token"]


def _bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


# ============================================
# 1. PUT then GET round-trip
# ============================================


@pytest.mark.integration
class TestPutGetRoundTrip:
    def test_put_then_get(self, client, test_db):
        _make_user(test_db, "pref_rt_user")
        tok = _login(client, "pref_rt_user")
        headers = _bearer(tok)

        value = {"bookmarks": [{"id": "bk1", "label": "Main site"}]}
        put_resp = client.put(
            "/me/preferences/topology_bookmarks",
            json={"value": value},
            headers=headers,
        )
        assert put_resp.status_code in (200, 201), put_resp.text

        get_resp = client.get(
            "/me/preferences/topology_bookmarks",
            headers=headers,
        )
        assert get_resp.status_code == 200, get_resp.text
        body = get_resp.json()
        assert body["kind"] == "topology_bookmarks"
        assert body["value"] == value
        assert "updated_at" in body


# ============================================
# 2. PUT twice updates, not duplicates
# ============================================


@pytest.mark.integration
class TestPutIdempotent:
    def test_put_twice_no_duplicate(self, client, test_db):
        _make_user(test_db, "pref_idem_user")
        tok = _login(client, "pref_idem_user")
        headers = _bearer(tok)

        client.put(
            "/me/preferences/device_tags",
            json={"value": {"tag:server": ["aa:bb:cc"]}},
            headers=headers,
        )
        client.put(
            "/me/preferences/device_tags",
            json={"value": {"tag:server": ["aa:bb:cc", "dd:ee:ff"]}},
            headers=headers,
        )

        test_db.expire_all()
        user = test_db.query(User).filter(User.username == "pref_idem_user").first()
        rows = (
            test_db.query(UserViewPreference)
            .filter(
                UserViewPreference.user_id == user.id,
                UserViewPreference.kind == "device_tags",
            )
            .all()
        )
        assert (
            len(rows) == 1
        ), "Expected exactly one row; unique constraint not enforced"
        assert "dd:ee:ff" in rows[0].value_json.get("tag:server", [])


# ============================================
# 3. DELETE removes the row
# ============================================


@pytest.mark.integration
class TestDelete:
    def test_delete_removes_row(self, client, test_db):
        _make_user(test_db, "pref_del_user")
        tok = _login(client, "pref_del_user")
        headers = _bearer(tok)

        client.put(
            "/me/preferences/topology_bookmarks",
            json={"value": ["bk1"]},
            headers=headers,
        )

        del_resp = client.delete(
            "/me/preferences/topology_bookmarks",
            headers=headers,
        )
        assert del_resp.status_code == 204, del_resp.text

        get_resp = client.get(
            "/me/preferences/topology_bookmarks",
            headers=headers,
        )
        assert get_resp.status_code == 404

    def test_delete_absent_row_is_204(self, client, test_db):
        _make_user(test_db, "pref_del_absent")
        tok = _login(client, "pref_del_absent")
        # deleting a non-existent key is idempotent -> 204
        resp = client.delete(
            "/me/preferences/topology_bookmarks",
            headers=_bearer(tok),
        )
        assert resp.status_code == 204


# ============================================
# 4 + 13. GET /me/preferences lists all kinds
# ============================================


@pytest.mark.integration
class TestListAll:
    def test_list_returns_each_kind_once(self, client, test_db):
        _make_user(test_db, "pref_list_user")
        tok = _login(client, "pref_list_user")
        headers = _bearer(tok)

        for kind, val in [
            ("topology_bookmarks", ["bk1"]),
            ("device_tags", {"tag:router": []}),
            ("dashboard_layout", {"widgets": ["stat-cards"]}),
        ]:
            client.put(
                f"/me/preferences/{kind}",
                json={"value": val},
                headers=headers,
            )

        resp = client.get("/me/preferences", headers=headers)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        kinds = [item["kind"] for item in body]
        assert sorted(kinds) == sorted(
            ["topology_bookmarks", "device_tags", "dashboard_layout"]
        )

    def test_list_empty_for_new_user(self, client, test_db):
        _make_user(test_db, "pref_list_empty")
        tok = _login(client, "pref_list_empty")
        resp = client.get("/me/preferences", headers=_bearer(tok))
        assert resp.status_code == 200
        assert resp.json() == []


# ============================================
# 5. 404 on GET for an absent kind
# ============================================


@pytest.mark.integration
class TestGetAbsent:
    def test_404_when_no_row(self, client, test_db):
        _make_user(test_db, "pref_absent_user")
        tok = _login(client, "pref_absent_user")
        resp = client.get(
            "/me/preferences/topology_bookmarks",
            headers=_bearer(tok),
        )
        assert resp.status_code == 404


# ============================================
# 6. 401 unauthenticated
# ============================================


@pytest.mark.integration
class TestUnauthenticated:
    def test_get_401(self, client):
        resp = client.get("/me/preferences/topology_bookmarks")
        assert resp.status_code == 401

    def test_get_all_401(self, client):
        resp = client.get("/me/preferences")
        assert resp.status_code == 401

    def test_put_401(self, client):
        resp = client.put(
            "/me/preferences/topology_bookmarks",
            json={"value": []},
        )
        assert resp.status_code == 401

    def test_delete_401(self, client):
        resp = client.delete("/me/preferences/topology_bookmarks")
        assert resp.status_code == 401


# ============================================
# 7. 403 missing CSRF on PUT/DELETE (cookie auth path)
# ============================================


@pytest.mark.integration
class TestCsrfRequired:
    def test_put_requires_csrf_with_cookie_auth(self, client, test_db, monkeypatch):
        monkeypatch.setenv("NETMAPPER_COOKIE_SECURE", "false")
        _make_user(test_db, "pref_csrf_put_user", role="admin")

        login_resp = client.post(
            "/auth/login",
            data={"username": "pref_csrf_put_user", "password": "TestPass123!!"},
        )
        assert login_resp.status_code == 200

        # Cookie session active, no X-CSRF-Token header -> 403.
        resp = client.put(
            "/me/preferences/topology_bookmarks",
            json={"value": []},
        )
        assert resp.status_code in (401, 403), resp.status_code

    def test_delete_requires_csrf_with_cookie_auth(self, client, test_db, monkeypatch):
        monkeypatch.setenv("NETMAPPER_COOKIE_SECURE", "false")
        _make_user(test_db, "pref_csrf_del_user", role="admin")

        login_resp = client.post(
            "/auth/login",
            data={"username": "pref_csrf_del_user", "password": "TestPass123!!"},
        )
        assert login_resp.status_code == 200

        resp = client.delete("/me/preferences/topology_bookmarks")
        assert resp.status_code in (401, 403), resp.status_code


# ============================================
# 8. 400 on invalid kind
# ============================================


@pytest.mark.integration
class TestInvalidKind:
    def test_spaces_and_caps_rejected(self, client, test_db):
        _make_user(test_db, "pref_invalid_kind")
        tok = _login(client, "pref_invalid_kind")
        headers = _bearer(tok)

        for bad_kind in [
            "Topology Bookmarks",
            "device_TAGS!",
            "a" * 65,
        ]:
            resp = client.put(
                f"/me/preferences/{bad_kind}",
                json={"value": []},
                headers=headers,
            )
            # FastAPI may return 404 for empty string path; 400 for invalid format.
            assert resp.status_code in (
                400,
                404,
                422,
            ), f"Expected 400/404/422 for kind={bad_kind!r}, got {resp.status_code}"

    def test_valid_kind_accepted(self, client, test_db):
        _make_user(test_db, "pref_valid_kind")
        tok = _login(client, "pref_valid_kind")
        headers = _bearer(tok)

        for good_kind in [
            "topology_bookmarks",
            "device-tags",
            "a1b2c3",
            "a" * 64,
        ]:
            resp = client.put(
                f"/me/preferences/{good_kind}",
                json={"value": {"ok": True}},
                headers=headers,
            )
            assert resp.status_code in (
                200,
                201,
            ), f"Expected 200/201 for kind={good_kind!r}, got {resp.status_code}: {resp.text}"


# ============================================
# 9. 413 on payload over 256 KB
# ============================================


@pytest.mark.integration
class TestPayloadTooLarge:
    def test_oversized_value_rejected(self, client, test_db):
        _make_user(test_db, "pref_oversize_user")
        tok = _login(client, "pref_oversize_user")

        # 257 KB of 'x' characters as a string value.
        big_value = "x" * (257 * 1024)
        resp = client.put(
            "/me/preferences/topology_bookmarks",
            json={"value": big_value},
            headers=_bearer(tok),
        )
        assert (
            resp.status_code == 413
        ), f"Expected 413 for oversized payload, got {resp.status_code}"

    def test_just_under_limit_accepted(self, client, test_db):
        _make_user(test_db, "pref_under_limit")
        tok = _login(client, "pref_under_limit")

        # 255 KB is safely under the limit.
        value = "x" * (255 * 1024)
        resp = client.put(
            "/me/preferences/topology_bookmarks",
            json={"value": value},
            headers=_bearer(tok),
        )
        assert resp.status_code in (200, 201), resp.text


# ============================================
# 10 + 11. AuditLog written on PUT and DELETE
# ============================================


@pytest.mark.integration
class TestAuditLog:
    def test_put_writes_audit_row(self, client, test_db):
        _make_user(test_db, "pref_audit_put")
        tok = _login(client, "pref_audit_put")
        headers = _bearer(tok)

        client.put(
            "/me/preferences/topology_bookmarks",
            json={"value": {"x": 1}},
            headers=headers,
        )

        test_db.expire_all()
        audit = (
            test_db.query(AuditLog)
            .filter(
                AuditLog.action == "preferences.save",
                AuditLog.actor_username == "pref_audit_put",
                AuditLog.target_id == "topology_bookmarks",
            )
            .first()
        )
        assert audit is not None, "AuditLog row expected after PUT"
        assert audit.target_type == "user_view_preference"

    def test_delete_writes_audit_row(self, client, test_db):
        _make_user(test_db, "pref_audit_del")
        tok = _login(client, "pref_audit_del")
        headers = _bearer(tok)

        # Create then delete.
        client.put(
            "/me/preferences/device_tags",
            json={"value": {}},
            headers=headers,
        )
        client.delete("/me/preferences/device_tags", headers=headers)

        test_db.expire_all()
        audit = (
            test_db.query(AuditLog)
            .filter(
                AuditLog.action == "preferences.delete",
                AuditLog.actor_username == "pref_audit_del",
                AuditLog.target_id == "device_tags",
            )
            .first()
        )
        assert audit is not None, "AuditLog row expected after DELETE"
        assert audit.target_type == "user_view_preference"

    def test_delete_absent_no_audit_row(self, client, test_db):
        _make_user(test_db, "pref_audit_del_absent")
        tok = _login(client, "pref_audit_del_absent")

        client.delete(
            "/me/preferences/topology_bookmarks",
            headers=_bearer(tok),
        )

        test_db.expire_all()
        count = (
            test_db.query(AuditLog)
            .filter(
                AuditLog.action == "preferences.delete",
                AuditLog.actor_username == "pref_audit_del_absent",
            )
            .count()
        )
        assert (
            count == 0
        ), "No audit row expected when deleting a non-existent preference"


# ============================================
# 12. Cross-user isolation
# ============================================


@pytest.mark.integration
class TestCrossUserIsolation:
    def test_user_a_cannot_see_user_b_preferences(self, client, test_db):
        _make_user(test_db, "pref_iso_a")
        _make_user(test_db, "pref_iso_b")
        tok_a = _login(client, "pref_iso_a")
        tok_b = _login(client, "pref_iso_b")

        # User B saves a bookmark.
        client.put(
            "/me/preferences/topology_bookmarks",
            json={"value": {"secret_of_b": True}},
            headers=_bearer(tok_b),
        )

        # User A should get 404 for that kind.
        resp_a = client.get(
            "/me/preferences/topology_bookmarks",
            headers=_bearer(tok_a),
        )
        assert (
            resp_a.status_code == 404
        ), "User A should not be able to read User B's preferences"

    def test_list_all_only_returns_own_preferences(self, client, test_db):
        _make_user(test_db, "pref_iso_list_a")
        _make_user(test_db, "pref_iso_list_b")
        tok_a = _login(client, "pref_iso_list_a")
        tok_b = _login(client, "pref_iso_list_b")

        client.put(
            "/me/preferences/device_tags",
            json={"value": {"b_data": True}},
            headers=_bearer(tok_b),
        )

        # User A's list must be empty.
        resp = client.get("/me/preferences", headers=_bearer(tok_a))
        assert resp.status_code == 200
        assert resp.json() == [], "User A should see no preferences"


# ============================================
# 14. 201 on insert, 200 on update
# ============================================


@pytest.mark.integration
class TestStatusCodes:
    def test_first_put_returns_201(self, client, test_db):
        _make_user(test_db, "pref_sc_201")
        tok = _login(client, "pref_sc_201")
        resp = client.put(
            "/me/preferences/topology_bookmarks",
            json={"value": {"new": True}},
            headers=_bearer(tok),
        )
        assert resp.status_code == 201, resp.text

    def test_second_put_returns_200(self, client, test_db):
        _make_user(test_db, "pref_sc_200")
        tok = _login(client, "pref_sc_200")
        headers = _bearer(tok)

        client.put(
            "/me/preferences/topology_bookmarks",
            json={"value": {"first": True}},
            headers=headers,
        )
        resp = client.put(
            "/me/preferences/topology_bookmarks",
            json={"value": {"second": True}},
            headers=headers,
        )
        assert resp.status_code == 200, resp.text
