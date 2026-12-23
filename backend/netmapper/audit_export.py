"""AuditLog CSV export.

``audit_csv`` converts a list of ``AuditLog`` ORM rows to an RFC 4180 CSV
string with a header row. It is a pure function (no DB calls); the endpoint
that calls it lives in ``main.py``. Edition plugins register further formats
through ``netmapper.extensions.register_audit_export_format``.
"""

from __future__ import annotations

import csv
import io
import json
import logging

from netmapper.redaction import csv_safe_row, mask_mapping

logger = logging.getLogger(__name__)

# CSV header column order.
_CSV_HEADERS = [
    "id",
    "timestamp",
    "actor_id",
    "actor_username",
    "action",
    "target_type",
    "target_id",
    "ip",
    "context_json",
    # Added in 0.2.0, last so existing column positions do not move.
    "api_token_id",
]


def _iso_or_nil(dt) -> str:
    """Return ISO 8601 UTC string or RFC 5424 NILVALUE '-'."""
    if dt is None:
        return "-"
    try:
        return dt.strftime("%Y-%m-%dT%H:%M:%S") + "Z"
    except Exception:  # noqa: BLE001
        return "-"


def audit_csv(rows: list) -> str:
    """Serialise AuditLog rows as RFC 4180 CSV.

    Args:
        rows: List of ``AuditLog`` ORM instances.

    Returns:
        A string containing a header row followed by one data row per
        AuditLog entry.  Uses CRLF line endings per RFC 4180.

    The context is masked again with the shared sensitive-key policy (rows
    written before the policy grew are covered too), and every cell goes
    through ``csv_safe_cell`` so a value such as ``=cmd|...`` cannot run as
    a spreadsheet formula.
    """
    buf = io.StringIO()
    writer = csv.writer(buf, dialect="excel")
    writer.writerow(_CSV_HEADERS)
    for row in rows:
        ctx = row.context
        try:
            if isinstance(ctx, dict):
                ctx = mask_mapping(ctx)
            ctx_json = json.dumps(ctx, separators=(",", ":")) if ctx is not None else ""
        except Exception:  # noqa: BLE001
            ctx_json = ""
        writer.writerow(
            csv_safe_row(
                [
                    row.id,
                    _iso_or_nil(getattr(row, "occurred_at", None)),
                    row.actor_id if row.actor_id is not None else "",
                    row.actor_username or "",
                    row.action or "",
                    row.target_type or "",
                    row.target_id or "",
                    row.request_ip or "",
                    ctx_json,
                    (
                        ""
                        if getattr(row, "api_token_id", None) is None
                        else row.api_token_id
                    ),
                ]
            )
        )
    return buf.getvalue()
