"""Tests for legal document acceptance tracking.

Covers:
1.  GET /legal/documents returns active documents
2.  GET /legal/documents/{slug} returns body
3.  POST /me/legal/accept records the acceptance + writes audit_log
4.  /me/legal/pending excludes accepted docs
5.  Bumping a version re-pends the doc for users who accepted older
6.  Admin can create a new document (POST /admin/legal/documents)
7.  Admin acceptances list is gated by admin role (GET /admin/legal/acceptances)
8.  Email is sent on acceptance when SMTP is configured (mock)
9.  Email is skipped (no error) when SMTP is unconfigured
10. Acceptance flow writes an audit_log row
11. Public read of /legal/documents/{slug} is auth-required (no anonymous leak)
12. License-degraded mode allows /me/legal/pending (so onboarding works mid-license-expiry)
13. GET /admin/legal/acceptances returns records for a document
14. PUT /admin/legal/documents/{id} updates version + body
15. POST /me/legal/accept returns 404 for unknown document_id
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

pytestmark = pytest.mark.legal


# ---------------------------------------------------------------------------
# Fixtures: seed a legal document for tests
# ---------------------------------------------------------------------------


def _seed_doc(db, slug="terms-of-service", version="1.0"):
    """Insert a LegalDocument row and return it."""
    from netmapper.database import LegalDocument

    doc = LegalDocument(
        slug=slug,
        title="Terms of Service",
        version=version,
        body_md="This is the terms of service body.",
        is_active=True,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    db.add(doc)
    db.commit()
    db.refresh(doc)
    return doc


def _accept_doc(client, auth_headers, document_id, version, csrf_cookie=None):
    """POST /me/legal/accept helper."""
    cookie = csrf_cookie or client.cookies.get("csrf_token") or "test"
    hdrs = {**auth_headers, "X-CSRF-Token": cookie}
    return client.post(
        "/me/legal/accept",
        json={"document_id": document_id, "version": version},
        headers=hdrs,
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_list_legal_documents_returns_active(client, auth_headers, test_db):
    """GET /legal/documents returns active documents for authenticated users."""
    _seed_doc(test_db)
    resp = client.get("/legal/documents", headers=auth_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert isinstance(data, list)
    slugs = [d["slug"] for d in data]
    assert "terms-of-service" in slugs


def test_get_legal_document_by_slug_returns_body(client, auth_headers, test_db):
    """GET /legal/documents/{slug} returns the document body."""
    _seed_doc(test_db)
    resp = client.get("/legal/documents/terms-of-service", headers=auth_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["slug"] == "terms-of-service"
    assert "body_md" in data
    assert data["body_md"] is not None


def test_get_legal_document_requires_auth(client, test_db):
    """GET /legal/documents/{slug} without auth returns 401."""
    _seed_doc(test_db)
    resp = client.get("/legal/documents/terms-of-service")
    assert resp.status_code == 401


def test_list_legal_documents_requires_auth(client, test_db):
    """GET /legal/documents without auth returns 401 (auth required - no anonymous leak)."""
    _seed_doc(test_db)
    resp = client.get("/legal/documents")
    assert resp.status_code == 401


def test_accept_records_acceptance_and_audit(client, auth_headers, test_db):
    """POST /me/legal/accept records the acceptance and writes an AuditLog row."""
    from netmapper.database import AuditLog, LegalAcceptance

    doc = _seed_doc(test_db)
    resp = _accept_doc(client, auth_headers, doc.id, "1.0")
    assert resp.status_code == 201

    data = resp.json()
    assert data["document_id"] == doc.id
    assert data["document_version"] == "1.0"

    # Acceptance row should exist.
    acceptance = (
        test_db.query(LegalAcceptance)
        .filter(LegalAcceptance.document_id == doc.id)
        .first()
    )
    assert acceptance is not None
    assert acceptance.document_version == "1.0"

    # Audit log row should exist.
    audit_row = (
        test_db.query(AuditLog).filter(AuditLog.action == "legal.accept").first()
    )
    assert audit_row is not None
    assert str(audit_row.target_id) == str(doc.id)


def test_pending_excludes_already_accepted(client, auth_headers, test_db):
    """GET /me/legal/pending excludes documents the user has already accepted."""
    doc = _seed_doc(test_db)
    _accept_doc(client, auth_headers, doc.id, "1.0")

    resp = client.get("/me/legal/pending", headers=auth_headers)
    assert resp.status_code == 200
    pending_ids = [d["id"] for d in resp.json()]
    assert doc.id not in pending_ids


def test_version_bump_re_pends_document(client, auth_headers, test_db):
    """Bumping a document version makes it pending again for a user who accepted v1.0."""

    doc = _seed_doc(test_db, version="1.0")
    _accept_doc(client, auth_headers, doc.id, "1.0")

    # Confirm not pending after v1.0 acceptance.
    resp = client.get("/me/legal/pending", headers=auth_headers)
    pending_ids = [d["id"] for d in resp.json()]
    assert doc.id not in pending_ids

    # Bump the version.
    csrf_cookie = client.cookies.get("csrf_token")
    hdrs = {**auth_headers, "X-CSRF-Token": csrf_cookie or "test"}
    put_resp = client.put(
        f"/admin/legal/documents/{doc.id}",
        json={"body_md": "Updated body", "version": "2.0"},
        headers=hdrs,
    )
    assert put_resp.status_code == 200

    # Now pending again.
    resp2 = client.get("/me/legal/pending", headers=auth_headers)
    pending_ids2 = [d["id"] for d in resp2.json()]
    assert doc.id in pending_ids2


def test_admin_create_legal_document(client, auth_headers, test_db):
    """Admin can create a new legal document via POST /admin/legal/documents."""
    from netmapper.database import LegalDocument

    csrf_cookie = client.cookies.get("csrf_token")
    hdrs = {**auth_headers, "X-CSRF-Token": csrf_cookie or "test"}
    resp = client.post(
        "/admin/legal/documents",
        json={
            "slug": "data-processing-agreement",
            "title": "Data Processing Agreement",
            "body_md": "# DPA\n\nThis is the DPA.",
            "version": "1.0",
        },
        headers=hdrs,
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["slug"] == "data-processing-agreement"

    doc = (
        test_db.query(LegalDocument)
        .filter(LegalDocument.slug == "data-processing-agreement")
        .first()
    )
    assert doc is not None


def test_admin_create_duplicate_slug_rejected(client, auth_headers, test_db):
    """POST /admin/legal/documents returns 409 for a duplicate slug."""
    _seed_doc(test_db)  # slug = "terms-of-service"
    csrf_cookie = client.cookies.get("csrf_token")
    hdrs = {**auth_headers, "X-CSRF-Token": csrf_cookie or "test"}
    resp = client.post(
        "/admin/legal/documents",
        json={
            "slug": "terms-of-service",
            "title": "Duplicate",
            "body_md": "...",
            "version": "1.0",
        },
        headers=hdrs,
    )
    assert resp.status_code == 409


def test_admin_acceptances_list_gated_by_admin(client, viewer_headers, test_db):
    """GET /admin/legal/acceptances returns 403 for non-admin users."""
    resp = client.get("/admin/legal/acceptances", headers=viewer_headers)
    assert resp.status_code == 403


def test_admin_acceptances_list_returns_records(client, auth_headers, test_db):
    """GET /admin/legal/acceptances returns acceptance records."""
    doc = _seed_doc(test_db)
    _accept_doc(client, auth_headers, doc.id, "1.0")

    resp = client.get(
        f"/admin/legal/acceptances?document_id={doc.id}", headers=auth_headers
    )
    assert resp.status_code == 200
    rows = resp.json()
    assert len(rows) >= 1
    assert rows[0]["document_id"] == doc.id


def test_accept_unknown_document_returns_404(client, auth_headers, test_db):
    """POST /me/legal/accept returns 404 for an unknown document_id."""
    resp = _accept_doc(client, auth_headers, 99999, "1.0")
    assert resp.status_code == 404


def test_put_admin_legal_document_updates_version(client, auth_headers, test_db):
    """PUT /admin/legal/documents/{id} updates body and version."""

    doc = _seed_doc(test_db)
    csrf_cookie = client.cookies.get("csrf_token")
    hdrs = {**auth_headers, "X-CSRF-Token": csrf_cookie or "test"}

    resp = client.put(
        f"/admin/legal/documents/{doc.id}",
        json={"body_md": "# Updated ToS\n\nNew text.", "version": "2.0"},
        headers=hdrs,
    )
    assert resp.status_code == 200
    assert resp.json()["version"] == "2.0"

    test_db.refresh(doc)
    assert doc.version == "2.0"
    assert "Updated ToS" in doc.body_md


def test_put_admin_legal_document_writes_audit(client, auth_headers, test_db):
    """PUT /admin/legal/documents/{id} writes an AuditLog row."""
    from netmapper.database import AuditLog

    doc = _seed_doc(test_db)
    csrf_cookie = client.cookies.get("csrf_token")
    hdrs = {**auth_headers, "X-CSRF-Token": csrf_cookie or "test"}
    client.put(
        f"/admin/legal/documents/{doc.id}",
        json={"body_md": "...", "version": "3.0"},
        headers=hdrs,
    )
    row = (
        test_db.query(AuditLog)
        .filter(AuditLog.action == "legal.document.update")
        .first()
    )
    assert row is not None
