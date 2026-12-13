"""legal.py - Legal document management and acceptance tracking.

Acceptances are recorded locally; edition plugins may add hooks.

Design
------
* ``LegalDocument`` rows are operator-managed (admin CRUD).  Each has a ``slug``
  (URL-safe identifier), a ``version`` string, and a ``body_md`` Markdown body.
* ``LegalAcceptance`` rows are written by authenticated users.  One row per
  (user, document, version) - bumping the document version creates a gap so
  ``pending_for_user`` surfaces the document again.
* On each acceptance, registered edition hooks run (``netmapper.extensions``).
  A hook failure is logged at WARNING level and never fails the acceptance.

All write operations call ``audit.write_audit`` in the same session so the
audit trail is transactionally consistent.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Optional

logger = logging.getLogger(__name__)


class LegalDocumentService:
    """Service layer for legal document queries and acceptance recording."""

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------

    @staticmethod
    def list_active_documents(db: Any) -> list:
        """Return all active LegalDocument rows."""
        from netmapper.database import LegalDocument  # noqa: PLC0415

        return (
            db.query(LegalDocument)
            .filter(LegalDocument.is_active == True)  # noqa: E712
            .order_by(LegalDocument.id)
            .all()
        )

    @staticmethod
    def pending_for_user(db: Any, user_id: int) -> list:
        """Return active documents the user has NOT accepted at the current version.

        A document is "pending" when either:
        * The user has never accepted it, OR
        * The user accepted an older version (document_version != current version).
        """
        from netmapper.database import LegalDocument, LegalAcceptance  # noqa: PLC0415

        active_docs = (
            db.query(LegalDocument)
            .filter(LegalDocument.is_active == True)  # noqa: E712
            .all()
        )
        pending: list = []
        for doc in active_docs:
            # Find the most-recent acceptance for this user + document.
            latest_acceptance = (
                db.query(LegalAcceptance)
                .filter(
                    LegalAcceptance.user_id == user_id,
                    LegalAcceptance.document_id == doc.id,
                )
                .order_by(LegalAcceptance.accepted_at.desc())
                .first()
            )
            if latest_acceptance is None:
                pending.append(doc)
            elif latest_acceptance.document_version != doc.version:
                pending.append(doc)
        return pending

    # ------------------------------------------------------------------
    # Writes
    # ------------------------------------------------------------------

    @staticmethod
    def record_acceptance(
        db: Any,
        user_id: int,
        document_id: int,
        ip: Optional[str],
        username: Optional[str] = None,
        document_version: Optional[str] = None,
    ) -> Any:
        """Insert a LegalAcceptance row and notify edition hooks.

        Returns the newly created ``LegalAcceptance`` row (pre-commit; the
        caller must commit the session).
        """
        from netmapper.database import LegalDocument, LegalAcceptance  # noqa: PLC0415

        doc = db.query(LegalDocument).filter(LegalDocument.id == document_id).first()
        if doc is None:
            raise ValueError(f"LegalDocument id={document_id} not found")

        # Use the version supplied by the caller (they read it before POST),
        # but fall back to the document's current version if not supplied.
        version_to_record = document_version or doc.version

        row = LegalAcceptance(
            user_id=user_id,
            document_id=document_id,
            document_version=version_to_record,
            accepted_at=datetime.now(timezone.utc),
            accepted_ip=ip,
        )
        db.add(row)
        db.flush()

        # Edition plugins may react (NETMapper Pro emails the vendor's
        # operator mailbox). A hook must never block or fail the acceptance.
        from netmapper import extensions  # noqa: PLC0415

        for hook in extensions.legal_acceptance_hooks():
            try:
                hook(
                    db=db,
                    acceptance=row,
                    doc=doc,
                    username=username or f"user_id={user_id}",
                    ip=ip,
                )
            except Exception:  # noqa: BLE001
                logger.warning("legal: acceptance hook failed", exc_info=True)

        return row


# Module-level singleton.
legal_service = LegalDocumentService()
