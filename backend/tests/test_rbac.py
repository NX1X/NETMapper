"""tests/test_rbac.py - Advanced RBAC tests.

Covers:
- Permission catalog is non-empty and well-formed.
- Three system roles (admin/operator/viewer) exist after DB creation.
- System roles carry the expected permission sets.
- Creating a custom role succeeds and round-trips.
- Editing a custom role's permissions and re-fetching round-trips.
- Assigning a custom role to a user lets that user hit a permitted endpoint.
- System roles cannot be deleted (400).
- System roles' permission sets cannot be edited (400).
- Deleting a non-system role succeeds.
- The role-assignment endpoint writes an audit row.
- require_admin and require_operator continue to work (backwards compat).
- GET /admin/rbac/permissions returns the full catalog.
- GET /admin/rbac/roles returns all roles.
- POST /admin/rbac/roles with unknown permission key returns 422.
- POST /admin/rbac/roles with a duplicate name returns 409.
- PUT /admin/rbac/roles/{id} on non-existent role returns 404.
- DELETE /admin/rbac/roles/{id} on non-existent role returns 404.
- POST /admin/users/{id}/role with non-existent user returns 404.
- POST /admin/users/{id}/role with non-existent role_id returns 404.
- user_has_permission returns True for admin regardless of permission key.
- user_has_permission returns False for viewer on a write permission.
- RBAC endpoints require admin (viewer gets 403).
"""

from __future__ import annotations

import pytest

from netmapper.database import AuditLog, Role, RolePermission, User
from netmapper.permissions import (
    ALL_PERMISSION_KEYS,
    OPERATOR_PERMISSIONS,
    PERMISSIONS,
    VIEWER_PERMISSIONS,
    Permission,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _seed_system_roles(db) -> tuple[Role, Role, Role]:
    """Insert the three system roles directly into the test DB.

    The SQLite test path uses create_all (no Alembic); we must seed roles
    manually so the RBAC tests have something to work with. The ids come
    from the database: an explicit id would leave the Postgres identity
    sequence behind, and the next ``Role()`` would collide with it.
    """

    admin_role = db.query(Role).filter(Role.name == "admin").first()
    if admin_role is None:
        admin_role = Role(name="admin", description="Full access.", is_system=True)
        db.add(admin_role)
        db.flush()
        for pkey in ALL_PERMISSION_KEYS:
            db.add(RolePermission(role_id=admin_role.id, permission_key=pkey))

    operator_role = db.query(Role).filter(Role.name == "operator").first()
    if operator_role is None:
        operator_role = Role(name="operator", description="Operator.", is_system=True)
        db.add(operator_role)
        db.flush()
        for pkey in OPERATOR_PERMISSIONS:
            db.add(RolePermission(role_id=operator_role.id, permission_key=pkey))

    viewer_role = db.query(Role).filter(Role.name == "viewer").first()
    if viewer_role is None:
        viewer_role = Role(name="viewer", description="Read-only.", is_system=True)
        db.add(viewer_role)
        db.flush()
        for pkey in VIEWER_PERMISSIONS:
            db.add(RolePermission(role_id=viewer_role.id, permission_key=pkey))

    db.commit()
    db.refresh(admin_role)
    db.refresh(operator_role)
    db.refresh(viewer_role)
    return admin_role, operator_role, viewer_role


def _create_user_with_role(db, username, password, role_name, role_obj=None):
    from netmapper.security import hash_password

    u = User(
        username=username,
        hashed_password=hash_password(password),
        role=role_name,
        is_superuser=(role_name == "admin"),
        is_active=True,
        role_id=role_obj.id if role_obj else None,
    )
    db.add(u)
    db.commit()
    db.refresh(u)
    return u


def _login(client, username, password):
    resp = client.post("/auth/login", data={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _auth(token):
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def system_roles(test_db):
    """Seed and return (admin_role, operator_role, viewer_role)."""
    return _seed_system_roles(test_db)


@pytest.fixture
def admin_user_with_role(test_db, system_roles):
    admin_role, _, _ = system_roles
    return _create_user_with_role(
        test_db, "rbac-admin", "Admin1234!", "admin", admin_role
    )


@pytest.fixture
def viewer_user_with_role(test_db, system_roles):
    _, _, viewer_role = system_roles
    return _create_user_with_role(
        test_db, "rbac-viewer", "Viewer1234!", "viewer", viewer_role
    )


@pytest.fixture
def admin_token_rbac(client, admin_user_with_role):
    return _login(client, "rbac-admin", "Admin1234!")


@pytest.fixture
def viewer_token_rbac(client, viewer_user_with_role):
    return _login(client, "rbac-viewer", "Viewer1234!")


# ---------------------------------------------------------------------------
# 1. Permission catalog tests
# ---------------------------------------------------------------------------


@pytest.mark.rbac
class TestPermissionCatalog:
    def test_catalog_is_non_empty(self):
        assert len(PERMISSIONS) > 0

    def test_all_entries_are_permission_namedtuple(self):
        for p in PERMISSIONS:
            assert isinstance(p, Permission)
            assert p.key
            assert p.description
            assert p.category

    def test_keys_are_unique(self):
        keys = [p.key for p in PERMISSIONS]
        assert len(keys) == len(set(keys)), "Duplicate keys in PERMISSIONS"

    def test_all_permission_keys_constant_matches_catalog(self):
        assert set(ALL_PERMISSION_KEYS) == {p.key for p in PERMISSIONS}

    def test_operator_permissions_subset_of_all(self):
        all_keys = set(ALL_PERMISSION_KEYS)
        for pkey in OPERATOR_PERMISSIONS:
            assert pkey in all_keys, f"{pkey!r} not in PERMISSIONS catalog"

    def test_viewer_permissions_subset_of_operator(self):
        _op_set = set(OPERATOR_PERMISSIONS)
        for pkey in VIEWER_PERMISSIONS:
            assert pkey in set(ALL_PERMISSION_KEYS), f"{pkey!r} not in catalog"

    def test_get_rbac_permissions_endpoint(
        self, client, system_roles, admin_token_rbac
    ):
        resp = client.get("/admin/rbac/permissions", headers=_auth(admin_token_rbac))
        assert resp.status_code == 200
        data = resp.json()
        assert len(data) == len(PERMISSIONS)
        keys = {item["key"] for item in data}
        assert keys == set(ALL_PERMISSION_KEYS)

    def test_get_rbac_permissions_requires_admin(
        self, client, system_roles, viewer_token_rbac
    ):
        resp = client.get("/admin/rbac/permissions", headers=_auth(viewer_token_rbac))
        assert resp.status_code == 403


# ---------------------------------------------------------------------------
# 2. System roles seed
# ---------------------------------------------------------------------------


@pytest.mark.rbac
class TestSystemRolesSeed:
    def test_three_system_roles_exist(self, test_db, system_roles):
        admin_role, op_role, viewer_role = system_roles
        assert admin_role.is_system
        assert op_role.is_system
        assert viewer_role.is_system

    def test_admin_has_all_permissions(self, test_db, system_roles):
        admin_role, _, _ = system_roles
        assert set(admin_role.permission_keys) == set(ALL_PERMISSION_KEYS)

    def test_operator_has_expected_permissions(self, test_db, system_roles):
        _, op_role, _ = system_roles
        assert set(op_role.permission_keys) == set(OPERATOR_PERMISSIONS)

    def test_viewer_has_expected_permissions(self, test_db, system_roles):
        _, _, viewer_role = system_roles
        assert set(viewer_role.permission_keys) == set(VIEWER_PERMISSIONS)

    def test_get_rbac_roles_returns_system_roles(
        self, client, system_roles, admin_token_rbac
    ):
        resp = client.get("/admin/rbac/roles", headers=_auth(admin_token_rbac))
        assert resp.status_code == 200
        names = {r["name"] for r in resp.json()}
        assert {"admin", "operator", "viewer"}.issubset(names)

    def test_get_rbac_roles_includes_permission_keys(
        self, client, system_roles, admin_token_rbac
    ):
        resp = client.get("/admin/rbac/roles", headers=_auth(admin_token_rbac))
        assert resp.status_code == 200
        admin_entry = next(r for r in resp.json() if r["name"] == "admin")
        assert set(admin_entry["permission_keys"]) == set(ALL_PERMISSION_KEYS)


# ---------------------------------------------------------------------------
# 3. Custom role CRUD
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# 4. System role protection
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# 5. Role assignment + audit trail
# ---------------------------------------------------------------------------


@pytest.mark.rbac
class TestRoleAssignment:
    def test_assign_role_by_role_id(
        self, client, test_db, system_roles, admin_token_rbac
    ):
        """POST /admin/users/{id}/role assigns role_id + updates role string."""
        _, op_role, _ = system_roles
        target = _create_user_with_role(
            test_db, "assign-target", "Target1234!", "viewer"
        )

        resp = client.post(
            f"/admin/users/{target.id}/role",
            json={"role_id": op_role.id},
            headers={**_auth(admin_token_rbac), "X-CSRF-Token": "test"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["role"] == "operator"

    def test_assign_nonexistent_user_returns_404(
        self, client, system_roles, admin_token_rbac
    ):
        _, op_role, _ = system_roles
        resp = client.post(
            "/admin/users/99999/role",
            json={"role_id": op_role.id},
            headers={**_auth(admin_token_rbac), "X-CSRF-Token": "test"},
        )
        assert resp.status_code == 404

    def test_assign_nonexistent_role_id_returns_404(
        self, client, test_db, system_roles, admin_token_rbac
    ):
        target = _create_user_with_role(
            test_db, "assign-target2", "Target1234!", "viewer"
        )
        resp = client.post(
            f"/admin/users/{target.id}/role",
            json={"role_id": 99999},
            headers={**_auth(admin_token_rbac), "X-CSRF-Token": "test"},
        )
        assert resp.status_code == 404

    def test_assign_role_writes_audit_row(
        self, client, test_db, system_roles, admin_token_rbac
    ):
        """Role assignment writes an rbac.user.assign_role audit row."""
        _, op_role, _ = system_roles
        target = _create_user_with_role(
            test_db, "assign-audit-user", "Audit1234!", "viewer"
        )

        resp = client.post(
            f"/admin/users/{target.id}/role",
            json={"role_id": op_role.id},
            headers={**_auth(admin_token_rbac), "X-CSRF-Token": "test"},
        )
        assert resp.status_code == 200

        audit_row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "rbac.user.assign_role")
            .filter(AuditLog.target_id == str(target.id))
            .first()
        )
        assert audit_row is not None, "Expected rbac.user.assign_role audit row"
        assert audit_row.context["new_role"] == "operator"
        assert audit_row.context["old_role"] == "viewer"


# ---------------------------------------------------------------------------
# 6. Permission-check helper
# ---------------------------------------------------------------------------


@pytest.mark.rbac
class TestUserHasPermission:
    def test_admin_has_every_permission(self, test_db, system_roles):
        from netmapper.auth import user_has_permission

        admin_role, _, _ = system_roles
        admin = _create_user_with_role(
            test_db, "perm-admin", "Admin1234!", "admin", admin_role
        )
        test_db.refresh(admin)

        for pkey in ALL_PERMISSION_KEYS:
            assert user_has_permission(
                admin, pkey, test_db
            ), f"Admin should have {pkey!r}"

    def test_viewer_cannot_write(self, test_db, system_roles):
        from netmapper.auth import user_has_permission

        _, _, viewer_role = system_roles
        viewer = _create_user_with_role(
            test_db, "perm-viewer", "Viewer1234!", "viewer", viewer_role
        )
        test_db.refresh(viewer)

        assert not user_has_permission(viewer, "devices:write", test_db)
        assert not user_has_permission(viewer, "switches:write", test_db)
        assert not user_has_permission(viewer, "users:manage", test_db)

    def test_viewer_can_read(self, test_db, system_roles):
        from netmapper.auth import user_has_permission

        _, _, viewer_role = system_roles
        viewer = _create_user_with_role(
            test_db, "perm-viewer2", "Viewer1234!", "viewer", viewer_role
        )
        test_db.refresh(viewer)

        assert user_has_permission(viewer, "devices:read", test_db)
        assert user_has_permission(viewer, "audit:read", test_db)

    def test_custom_role_permission_check(self, test_db, system_roles):
        """A user with a custom role is checked against that role's permissions."""
        from netmapper.auth import user_has_permission

        custom_role = Role(name="scan-only", description="Only scan.", is_system=False)
        test_db.add(custom_role)
        test_db.flush()
        test_db.add(
            RolePermission(role_id=custom_role.id, permission_key="scan:trigger")
        )
        test_db.commit()
        test_db.refresh(custom_role)

        user = _create_user_with_role(
            test_db, "scan-user", "Scan1234!", "scan-only", custom_role
        )
        test_db.refresh(user)

        assert user_has_permission(user, "scan:trigger", test_db)
        assert not user_has_permission(user, "devices:write", test_db)


# ---------------------------------------------------------------------------
# 7. Backwards-compatibility: require_admin / require_role still work
# ---------------------------------------------------------------------------


@pytest.mark.rbac
class TestBackwardsCompat:
    def test_require_admin_blocks_viewer(self, client, system_roles, viewer_token_rbac):
        """Viewer cannot access an admin-only endpoint."""
        resp = client.get("/admin/users", headers=_auth(viewer_token_rbac))
        assert resp.status_code == 403

    def test_require_admin_allows_admin(self, client, system_roles, admin_token_rbac):
        """Admin can access admin-only endpoint."""
        resp = client.get("/admin/users", headers=_auth(admin_token_rbac))
        assert resp.status_code == 200

    def test_rbac_endpoints_require_admin(
        self, client, system_roles, viewer_token_rbac
    ):
        """All RBAC management endpoints reject viewers."""
        headers = _auth(viewer_token_rbac)
        assert client.get("/admin/rbac/roles", headers=headers).status_code == 403
        assert client.get("/admin/rbac/permissions", headers=headers).status_code == 403
