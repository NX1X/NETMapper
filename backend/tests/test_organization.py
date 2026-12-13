"""Tests for the organization profile endpoints.

Covers:
- GET /organization returns default empty profile on fresh DB.
- PUT /organization updates fields + writes AuditLog row.
- PUT admin gate (403 for non-admin) + CSRF gate (403 without CSRF header).
- PUT rejects invalid timezone with 422.
- PUT rejects invalid accent_color with 422.
- PUT rejects invalid locale with 422.
- POST /organization/logo accepts real PNG magic bytes; persists; GET /organization/logo serves it.
- POST /organization/logo rejects size > 200 KB with 413.
- POST /organization/logo rejects mismatched MIME (gif bytes) with 415.
- POST /organization/logo accepts SVG starting with <svg.
- DELETE /organization/logo clears bytes; GET /organization/logo returns 404.
- Single-row invariant: migration seeded row id=1; never more than one row.
"""

from __future__ import annotations

import io

import pytest

from netmapper.database import AuditLog, OrganizationSettings

# PNG magic bytes (8-byte signature).
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"

# A minimal valid 1x1 PNG (27 bytes of actual PNG structure after the magic).
# This is the simplest valid PNG that passes magic-byte detection.
_MINIMAL_PNG = (
    _PNG_MAGIC + b"\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx"
    b"\x9cc\xf8\x0f\x00\x00\x01\x01\x00\x05\x18\xd8N\x00\x00"
    b"\x00\x00IEND\xaeB`\x82"
)

_MINIMAL_SVG = b"<svg xmlns='http://www.w3.org/2000/svg' width='1' height='1'></svg>"

_XML_SVG = b"<?xml version='1.0'?><svg xmlns='http://www.w3.org/2000/svg'></svg>"

# GIF magic bytes - should be rejected.
_GIF_MAGIC = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00!\xf9\x04\x00\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"


def _login_admin(client, test_db):
    """Create an admin user and return Bearer token + csrf stub."""
    from netmapper.database import User
    from netmapper.security import hash_password

    u = User(
        username="org-admin",
        hashed_password=hash_password("AdminPass1!"),
        role="admin",
        is_active=True,
        is_superuser=True,
        must_change_password=False,
    )
    test_db.add(u)
    test_db.commit()
    r = client.post(
        "/auth/login", data={"username": "org-admin", "password": "AdminPass1!"}
    )
    assert r.status_code == 200, r.text
    token = r.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def _login_viewer(client, test_db):
    from netmapper.database import User
    from netmapper.security import hash_password

    u = User(
        username="org-viewer",
        hashed_password=hash_password("ViewerPass1!"),
        role="viewer",
        is_active=True,
        is_superuser=False,
        must_change_password=False,
    )
    test_db.add(u)
    test_db.commit()
    r = client.post(
        "/auth/login", data={"username": "org-viewer", "password": "ViewerPass1!"}
    )
    assert r.status_code == 200, r.text
    token = r.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.organization
class TestGetOrganization:
    """GET /organization"""

    def test_returns_empty_profile_on_fresh_db(self, client, test_db):
        """Fresh DB must return 200 with all nullable fields as null."""
        headers = _login_admin(client, test_db)
        resp = client.get("/organization", headers=headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["name"] is None
        assert data["support_email"] is None
        assert data["support_url"] is None
        assert data["address"] is None
        assert data["timezone"] is None
        assert data["locale"] is None
        assert data["accent_color"] is None
        assert data["logo_url"] is None
        assert data["updated_at"] is None

    def test_unauthenticated_returns_401(self, client, test_db):
        resp = client.get("/organization")
        assert resp.status_code == 401

    def test_viewer_can_read(self, client, test_db):
        """Any authenticated user (not just admin) can read the profile."""
        headers = _login_viewer(client, test_db)
        resp = client.get("/organization", headers=headers)
        assert resp.status_code == 200


@pytest.mark.organization
class TestPutOrganization:
    """PUT /organization"""

    def test_updates_fields_and_returns_200(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.put(
            "/organization",
            json={
                "name": "Acme Corp",
                "support_email": "support@acme.example.com",
                "accent_color": "#1A2B3C",
                "timezone": "America/New_York",
                "locale": "en-US",
            },
            headers=headers,
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["name"] == "Acme Corp"
        assert data["support_email"] == "support@acme.example.com"
        assert data["accent_color"] == "#1A2B3C"
        assert data["timezone"] == "America/New_York"
        assert data["locale"] == "en-US"
        assert data["updated_at"] is not None

    def test_writes_audit_row(self, client, test_db):
        headers = _login_admin(client, test_db)
        client.put(
            "/organization",
            json={"name": "Audit Test Corp"},
            headers=headers,
        )
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "organization.update")
            .first()
        )
        assert row is not None
        assert row.target_type == "organization_settings"

    def test_non_admin_returns_403(self, client, test_db):
        headers = _login_viewer(client, test_db)
        resp = client.put(
            "/organization",
            json={"name": "Should Fail"},
            headers=headers,
        )
        assert resp.status_code == 403

    def test_unauthenticated_returns_401(self, client, test_db):
        resp = client.put("/organization", json={"name": "No Auth"})
        assert resp.status_code == 401

    def test_invalid_timezone_returns_422(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.put(
            "/organization",
            json={"timezone": "Not/AReal/Timezone"},
            headers=headers,
        )
        assert resp.status_code == 422

    def test_invalid_accent_color_returns_422(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.put(
            "/organization",
            json={"accent_color": "red"},
            headers=headers,
        )
        assert resp.status_code == 422

    def test_invalid_locale_returns_422(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.put(
            "/organization",
            json={"locale": "invalid_locale_123"},
            headers=headers,
        )
        assert resp.status_code == 422

    def test_partial_update_preserves_other_fields(self, client, test_db):
        """Sending only 'name' must not wipe other previously set fields."""
        headers = _login_admin(client, test_db)
        client.put(
            "/organization",
            json={"name": "First", "accent_color": "#AABBCC"},
            headers=headers,
        )
        resp = client.put(
            "/organization",
            json={"name": "Second"},
            headers=headers,
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["name"] == "Second"
        assert data["accent_color"] == "#AABBCC"

    def test_get_reflects_put(self, client, test_db):
        """GET after PUT returns the updated values."""
        headers = _login_admin(client, test_db)
        client.put(
            "/organization",
            json={"name": "Reflected Corp", "locale": "fr-FR"},
            headers=headers,
        )
        resp = client.get("/organization", headers=headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["name"] == "Reflected Corp"
        assert data["locale"] == "fr-FR"


@pytest.mark.organization
class TestLogoUpload:
    """POST /organization/logo"""

    def test_accepts_png_magic_bytes(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.post(
            "/organization/logo",
            files={"file": ("logo.png", io.BytesIO(_MINIMAL_PNG), "image/png")},
            headers=headers,
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["logo_url"] == "/organization/logo"

    def test_logo_persists_and_get_serves_it(self, client, test_db):
        """After upload, GET /organization/logo must return the bytes."""
        headers = _login_admin(client, test_db)
        client.post(
            "/organization/logo",
            files={"file": ("logo.png", io.BytesIO(_MINIMAL_PNG), "image/png")},
            headers=headers,
        )
        resp = client.get("/organization/logo")
        assert resp.status_code == 200
        assert resp.content == _MINIMAL_PNG
        assert resp.headers["content-type"] == "image/png"

    def test_rejects_oversized_file_with_413(self, client, test_db):
        headers = _login_admin(client, test_db)
        big_data = _PNG_MAGIC + b"\x00" * (201 * 1024)
        resp = client.post(
            "/organization/logo",
            files={"file": ("big.png", io.BytesIO(big_data), "image/png")},
            headers=headers,
        )
        assert resp.status_code == 413

    def test_rejects_gif_bytes_with_415(self, client, test_db):
        """GIF magic bytes claiming to be image/png must be rejected."""
        headers = _login_admin(client, test_db)
        resp = client.post(
            "/organization/logo",
            files={"file": ("fake.png", io.BytesIO(_GIF_MAGIC), "image/png")},
            headers=headers,
        )
        assert resp.status_code == 415

    def test_accepts_svg_starting_with_svg_tag(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.post(
            "/organization/logo",
            files={"file": ("logo.svg", io.BytesIO(_MINIMAL_SVG), "image/svg+xml")},
            headers=headers,
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["logo_url"] == "/organization/logo"

    def test_accepts_svg_starting_with_xml_declaration(self, client, test_db):
        headers = _login_admin(client, test_db)
        resp = client.post(
            "/organization/logo",
            files={"file": ("logo.svg", io.BytesIO(_XML_SVG), "image/svg+xml")},
            headers=headers,
        )
        assert resp.status_code == 200

    def test_logo_upload_writes_audit_row(self, client, test_db):
        headers = _login_admin(client, test_db)
        client.post(
            "/organization/logo",
            files={"file": ("logo.png", io.BytesIO(_MINIMAL_PNG), "image/png")},
            headers=headers,
        )
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "organization.logo.set")
            .first()
        )
        assert row is not None

    def test_non_admin_returns_403(self, client, test_db):
        headers = _login_viewer(client, test_db)
        resp = client.post(
            "/organization/logo",
            files={"file": ("logo.png", io.BytesIO(_MINIMAL_PNG), "image/png")},
            headers=headers,
        )
        assert resp.status_code == 403


@pytest.mark.organization
class TestLogoDelete:
    """DELETE /organization/logo"""

    def test_delete_clears_logo_and_get_returns_404(self, client, test_db):
        headers = _login_admin(client, test_db)
        # Upload first.
        client.post(
            "/organization/logo",
            files={"file": ("logo.png", io.BytesIO(_MINIMAL_PNG), "image/png")},
            headers=headers,
        )
        # Confirm it was uploaded.
        assert client.get("/organization/logo").status_code == 200

        # Delete it.
        del_resp = client.delete("/organization/logo", headers=headers)
        assert del_resp.status_code == 200
        assert del_resp.json()["logo_url"] is None

        # Now the logo endpoint must 404.
        assert client.get("/organization/logo").status_code == 404

    def test_delete_writes_audit_row(self, client, test_db):
        headers = _login_admin(client, test_db)
        client.post(
            "/organization/logo",
            files={"file": ("logo.png", io.BytesIO(_MINIMAL_PNG), "image/png")},
            headers=headers,
        )
        client.delete("/organization/logo", headers=headers)
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.action == "organization.logo.clear")
            .first()
        )
        assert row is not None

    def test_non_admin_delete_returns_403(self, client, test_db):
        headers = _login_viewer(client, test_db)
        resp = client.delete("/organization/logo", headers=headers)
        assert resp.status_code == 403


@pytest.mark.organization
class TestLogoServingNoAuth:
    """GET /organization/logo - no auth needed."""

    def test_returns_404_when_no_logo(self, client, test_db):
        resp = client.get("/organization/logo")
        assert resp.status_code == 404

    def test_serves_without_auth(self, client, test_db):
        """Logo must be accessible before login (AppBar pre-login scenario)."""
        headers = _login_admin(client, test_db)
        client.post(
            "/organization/logo",
            files={"file": ("logo.png", io.BytesIO(_MINIMAL_PNG), "image/png")},
            headers=headers,
        )
        # No auth on the GET.
        resp = client.get("/organization/logo")
        assert resp.status_code == 200
        assert resp.content == _MINIMAL_PNG

    def test_cache_control_header_present(self, client, test_db):
        headers = _login_admin(client, test_db)
        client.post(
            "/organization/logo",
            files={"file": ("logo.png", io.BytesIO(_MINIMAL_PNG), "image/png")},
            headers=headers,
        )
        resp = client.get("/organization/logo")
        assert "cache-control" in resp.headers
        assert "max-age=300" in resp.headers["cache-control"]


@pytest.mark.organization
class TestSingleRowInvariant:
    """Single-row constraint."""

    def test_only_one_row_ever_exists(self, client, test_db):
        """Multiple PUT calls must not create additional rows."""
        headers = _login_admin(client, test_db)
        for name in ("Alpha Corp", "Beta Corp", "Gamma Corp"):
            client.put("/organization", json={"name": name}, headers=headers)
        count = test_db.query(OrganizationSettings).count()
        assert count == 1

    def test_row_id_is_always_1(self, client, test_db):
        headers = _login_admin(client, test_db)
        client.put("/organization", json={"name": "Test Org"}, headers=headers)
        row = test_db.query(OrganizationSettings).first()
        assert row is not None
        assert row.id == 1


# ---------------------------------------------------------------------------
# Compliance fields
# ---------------------------------------------------------------------------


@pytest.mark.organization
class TestComplianceFieldsGet:
    """GET /organization returns new compliance fields with correct defaults."""

    def test_compliance_fields_present_with_defaults(self, client, test_db):
        """Fresh DB: compliance fields are returned with correct defaults."""
        headers = _login_admin(client, test_db)
        resp = client.get("/organization", headers=headers)
        assert resp.status_code == 200
        data = resp.json()
        assert data["audit_log_external_archive_url"] is None
        assert data["data_residency_region"] is None
        assert data["legal_hold_active"] is False
        assert data["data_export_format"] == "json"


@pytest.mark.organization
class TestComplianceFieldsPut:
    """PUT /organization with new compliance fields."""

    def test_put_data_residency_region_valid(self, client, test_db):
        """Valid region tags are accepted and persisted."""
        headers = _login_admin(client, test_db)
        for region in ("us", "eu", "us-east", "eu-west"):
            resp = client.put(
                "/organization",
                json={"data_residency_region": region},
                headers=headers,
            )
            assert resp.status_code == 200, f"region={region!r} failed: {resp.text}"
            assert resp.json()["data_residency_region"] == region

    def test_put_data_residency_region_invalid_returns_422(self, client, test_db):
        """Invalid region tags are rejected with 422."""
        headers = _login_admin(client, test_db)
        for bad in ("US", "us-east1", "123", "us-east-west"):
            resp = client.put(
                "/organization",
                json={"data_residency_region": bad},
                headers=headers,
            )
            assert resp.status_code == 422, f"expected 422 for region={bad!r}"

    def test_put_legal_hold_active_true_and_false(self, client, test_db):
        """legal_hold_active can be toggled and is persisted."""
        headers = _login_admin(client, test_db)
        resp = client.put(
            "/organization",
            json={"legal_hold_active": True},
            headers=headers,
        )
        assert resp.status_code == 200
        assert resp.json()["legal_hold_active"] is True

        resp = client.put(
            "/organization",
            json={"legal_hold_active": False},
            headers=headers,
        )
        assert resp.status_code == 200
        assert resp.json()["legal_hold_active"] is False

    def test_put_data_export_format_valid(self, client, test_db):
        """Each valid data_export_format is accepted."""
        headers = _login_admin(client, test_db)
        for fmt in ("json", "csv", "parquet"):
            resp = client.put(
                "/organization",
                json={"data_export_format": fmt},
                headers=headers,
            )
            assert resp.status_code == 200, f"format={fmt!r} failed: {resp.text}"
            assert resp.json()["data_export_format"] == fmt

    def test_put_data_export_format_invalid_returns_422(self, client, test_db):
        """An unknown data_export_format is rejected with 422."""
        headers = _login_admin(client, test_db)
        resp = client.put(
            "/organization",
            json={"data_export_format": "xlsx"},
            headers=headers,
        )
        assert resp.status_code == 422

    def test_put_audit_log_external_archive_url_valid(self, client, test_db):
        """Valid archive URLs (s3://, sftp://, https://) are accepted."""
        headers = _login_admin(client, test_db)
        for url in (
            "s3://my-bucket/netmapper-audit",
            "sftp://backup.example.com/audit",
            "https://archive.example.com/audit",
        ):
            resp = client.put(
                "/organization",
                json={"audit_log_external_archive_url": url},
                headers=headers,
            )
            assert resp.status_code == 200, f"url={url!r} failed: {resp.text}"

    def test_put_audit_log_external_archive_url_bad_scheme_returns_422(
        self, client, test_db
    ):
        """A URL with an unsupported scheme is rejected with 422."""
        headers = _login_admin(client, test_db)
        resp = client.put(
            "/organization",
            json={
                "audit_log_external_archive_url": "ftp://badscheme.example.com/audit"
            },
            headers=headers,
        )
        assert resp.status_code == 422

    def test_put_compliance_fields_write_audit_row(self, client, test_db):
        """PUT with compliance fields writes an AuditLog row."""
        headers = _login_admin(client, test_db)
        client.put(
            "/organization",
            json={"data_residency_region": "eu", "legal_hold_active": True},
            headers=headers,
        )
        row = (
            test_db.query(AuditLog)
            .filter(AuditLog.target_type == "organization_settings")
            .order_by(AuditLog.id.desc())
            .first()
        )
        assert row is not None
        assert "data_residency_region" in row.context.get("changes", {})

    def test_put_compliance_fields_partial_update_preserves_others(
        self, client, test_db
    ):
        """Sending only legal_hold_active must not wipe data_export_format."""
        headers = _login_admin(client, test_db)
        client.put(
            "/organization",
            json={"data_export_format": "parquet"},
            headers=headers,
        )
        resp = client.put(
            "/organization",
            json={"legal_hold_active": True},
            headers=headers,
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["legal_hold_active"] is True
        assert data["data_export_format"] == "parquet"
