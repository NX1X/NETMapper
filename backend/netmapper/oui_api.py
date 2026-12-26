"""HTTP API for the IEEE vendor tables (see ``netmapper.oui_lookup``).

Routes (admin + CSRF; the read is ``GET /system/oui-stats`` in main.py):

``POST /system/oui/upload``              upload oui.txt, mam.txt, oui36.txt
                                         or a CSV version of one of them
``DELETE /system/oui/upload/{registry}`` drop an uploaded table
``POST /system/oui/refresh``             download all three from the IEEE

An uploaded table wins over a downloaded one, and a downloaded one over the
snapshot that ships with NETMapper. Upload is how a host with no internet
gets newer tables than the snapshot.

Each route writes an audit row. The upload and the removal write it in the
same transaction that the file change commits with: the row is flushed
first, the file is swapped in, then the row commits. A failed file change
rolls the row back.
"""

from __future__ import annotations

import logging
import re
from typing import List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from pydantic import BaseModel
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from netmapper import oui_lookup
from netmapper.audit import write_audit
from netmapper.auth import require_admin, require_csrf
from netmapper.database import User, get_db
from netmapper.request_utils import _request_ip

logger = logging.getLogger(__name__)

router = APIRouter(tags=["system"])

# Largest upload accepted. Matches client_max_body_size in the bundled nginx
# configs. oui.txt, the largest IEEE file, is about 6.7 MB.
MAX_UPLOAD_BYTES = 10 * 1024 * 1024

AUDIT_TARGET_TYPE = "oui_table"
AUDIT_UPLOADED = "oui_table.upload"
AUDIT_UPLOAD_REMOVED = "oui_table.upload_remove"
AUDIT_REFRESHED = "oui_table.refresh"

_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]")


class OuiTableStatus(BaseModel):
    registry: str
    prefix_bits: int
    source: str  # uploaded | downloaded | bundled | none
    entries: int
    updated_at: Optional[str] = None
    file_name: Optional[str] = None
    has_upload: bool
    downloaded_at: Optional[str] = None
    bundled_date: Optional[str] = None
    ieee_url: str


class OuiUploadResponse(BaseModel):
    registry: str
    entries: int
    tables: List[OuiTableStatus]


class OuiRefreshResult(BaseModel):
    registry: str
    ok: bool
    message: str


class OuiRefreshResponse(BaseModel):
    results: List[OuiRefreshResult]
    tables: List[OuiTableStatus]


class OuiTablesResponse(BaseModel):
    tables: List[OuiTableStatus]


def _tables() -> List[OuiTableStatus]:
    return [OuiTableStatus(**row) for row in oui_lookup.get_table_status()]


def _safe_file_name(name: Optional[str]) -> str:
    base = (name or "").replace("\\", "/").rsplit("/", 1)[-1]
    return _SAFE_NAME.sub("_", base)[:100] or "upload"


async def _read_capped(file: UploadFile) -> bytes:
    chunks: List[bytes] = []
    size = 0
    while True:
        chunk = await file.read(65536)
        if not chunk:
            break
        size += len(chunk)
        if size > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"File exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit.",
            )
        chunks.append(chunk)
    return b"".join(chunks)


_BUSY = HTTPException(
    status_code=409,
    detail="Another vendor table update is running. Try again in a minute.",
)


@router.post(
    "/system/oui/upload",
    response_model=OuiUploadResponse,
    summary="Upload an IEEE vendor table (oui.txt, mam.txt, oui36.txt or CSV)",
)
async def upload_oui_table(
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
) -> OuiUploadResponse:
    """Replace one vendor table with an uploaded IEEE file.

    The registry (MA-L, MA-M or MA-S) is read from the content. The parse is
    strict: a malformed record, a mix of registries, or fewer entries than a
    complete IEEE file has rejects the file with 422. Max 10 MB (413).
    Admin + CSRF. Audit action ``oui_table.upload``.
    """
    data = await _read_capped(file)
    file_name = _safe_file_name(file.filename)
    try:
        result = await run_in_threadpool(oui_lookup.check_uploaded_file, data)
    except oui_lookup.OuiFileError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None

    write_audit(
        db,
        actor=current_user,
        action=AUDIT_UPLOADED,
        target_type=AUDIT_TARGET_TYPE,
        target_id=result.registry,
        context={
            "registry": result.registry,
            "entries": len(result.entries),
            "file_name": file_name,
            "size_bytes": len(data),
        },
        request_ip=_request_ip(request),
    )
    db.flush()
    try:
        table = await run_in_threadpool(
            oui_lookup.install_checked_table,
            result,
            file_name,
            current_user.username,
        )
    except RuntimeError:
        db.rollback()
        raise _BUSY from None
    except OSError as exc:
        db.rollback()
        logger.error("oui: could not store the uploaded table: %s", exc)
        raise HTTPException(
            status_code=500, detail="Could not store the uploaded table."
        ) from None
    db.commit()
    return OuiUploadResponse(
        registry=table.registry, entries=len(table.entries), tables=_tables()
    )


@router.delete(
    "/system/oui/upload/{registry}",
    response_model=OuiTablesResponse,
    summary="Remove an uploaded vendor table",
)
def remove_oui_upload(
    registry: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
) -> OuiTablesResponse:
    """Drop the uploaded table of MA-L, MA-M or MA-S.

    Lookups then use the downloaded table, or the bundled snapshot. 404 when
    that registry has no upload. Admin + CSRF. Audit action
    ``oui_table.upload_remove``.
    """
    name = registry.upper()
    if name not in oui_lookup.REGISTRIES:
        raise HTTPException(status_code=404, detail="Unknown registry.")
    write_audit(
        db,
        actor=current_user,
        action=AUDIT_UPLOAD_REMOVED,
        target_type=AUDIT_TARGET_TYPE,
        target_id=name,
        context={"registry": name},
        request_ip=_request_ip(request),
    )
    db.flush()
    try:
        removed = oui_lookup.remove_uploaded_table(name)
    except RuntimeError:
        db.rollback()
        raise _BUSY from None
    if not removed:
        db.rollback()
        raise HTTPException(status_code=404, detail=f"No uploaded {name} table.")
    db.commit()
    return OuiTablesResponse(tables=_tables())


@router.post(
    "/system/oui/refresh",
    response_model=OuiRefreshResponse,
    summary="Download the vendor tables from the IEEE now",
)
def refresh_oui_tables(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(require_csrf),
) -> OuiRefreshResponse:
    """Download MA-L, MA-M and MA-S from standards-oui.ieee.org.

    A failed download keeps the current table and is reported per registry.
    An uploaded table still wins over a fresh download. 409 when another
    update is running. Admin + CSRF. Audit action ``oui_table.refresh``.
    """
    results = oui_lookup.try_refresh_oui_database()
    if results is None:
        raise _BUSY
    rows = [
        OuiRefreshResult(registry=name, ok=r["ok"], message=r["message"])
        for name, r in results.items()
    ]
    write_audit(
        db,
        actor=current_user,
        action=AUDIT_REFRESHED,
        target_type=AUDIT_TARGET_TYPE,
        target_id="all",
        context={r.registry: r.ok for r in rows},
        request_ip=_request_ip(request),
    )
    db.commit()
    return OuiRefreshResponse(results=rows, tables=_tables())
