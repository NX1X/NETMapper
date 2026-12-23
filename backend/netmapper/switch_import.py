"""switch_import.py - Batch credential import for switches.

Backs ``POST /switches/import`` and ``GET /switches/import/template.csv``.
The operator uploads a CSV / JSON / YAML payload listing the switches
they want to add or update; the endpoint validates each row
independently, optionally previews the result (``mode=dry_run``), and
either commits the changes or rolls them back.

Design choices:

* **Per-row independence.** A single malformed row does NOT abort the
  rest of the batch. Each row gets its own ``action`` (``add`` /
  ``update`` / ``skip`` / ``error``) and ``error`` message. This lets
  the operator paste a 200-switch CSV, see exactly which rows failed,
  fix those, and re-run.
* **on_conflict semantics on ``ip_address``.**
    - ``skip`` -> existing row left alone, ``ImportAction.SKIP``.
    - ``update`` -> existing row's fields overwritten in place.
    - ``error`` -> existing row counts as a per-row failure (no DB write).
  Default is ``error`` so a careless re-upload cannot silently overwrite.
* **dry_run.** Runs every validator + every DB lookup but rolls back
  before returning. The response shape is identical to a commit run, so
  the SPA can render the same preview table either way and add a
  "Commit" button on top of a dry-run result.
* **Credentials never leave the validator unredacted.** ``ImportRow``
  carries username/password during processing, but the API serializer
  strips them before returning - the response body shows what got
  imported (name, ip, device_type, port, action, error) but not who
  the credentials are for.
* **Audit log: one row per import, not per switch.** ``switches.import``
  with the totals (added / updated / skipped / failed / on_conflict /
  content_type). Per-row detail lives in the response body the
  operator already sees; the audit row is the durable summary.
* **dry-run runs do NOT audit.** They are read-only and don't change
  state, so writing an audit row for a dry-run would be log spam.
* **Device type auto-detect.** ``device_type`` is optional. When absent or empty
  the validator records ``device_type=None`` and the row passes. On
  dry-run the row's ``error`` field is annotated with
  ``"device_type missing - will auto-detect on commit"`` so the UI can
  show a preview note. On commit ``apply_import`` calls
  ``ScannerFactory.auto_detect_device_type`` (one SSH probe per row,
  sequential). Rows where auto-detect also fails are counted as errors.
  Auto-detect is NEVER called on dry-run.

The module is intentionally engine-agnostic: it works against any
SQLAlchemy session that exposes the ``Switch`` model. The endpoint
glue (request body decoding, content-type routing, response shaping)
lives in ``main.py``.
"""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Dict, List, Optional

import yaml

from netmapper.database import Switch
from netmapper.scanners.scanner_factory import ScannerFactory
from netmapper.ssh_host_keys import (
    CODE_CHANGED,
    CODE_STORE_UNAVAILABLE,
    CODE_UNKNOWN,
    HostKeyError,
)

# Row messages for a refused SSH host key during auto-detect. Fixed text per
# code: the device received no credentials in every case.
_HOST_KEY_IMPORT_MESSAGES = {
    CODE_CHANGED: (
        "SSH host key has changed since it was trusted; the device received "
        "no credentials. Review the key on the switch page, then import again."
    ),
    CODE_UNKNOWN: (
        "SSH host key is not trusted yet (strict policy); the device received "
        "no credentials. Trust the key, then import again."
    ),
    CODE_STORE_UNAVAILABLE: (
        "SSH host key store could not be read; the device received no "
        "credentials. Try again later."
    ),
}

# ---------------------------------------------------------------- enums + dto


class ImportAction(str, Enum):
    """What happened (or would happen) for a single row."""

    ADD = "add"
    UPDATE = "update"
    SKIP = "skip"
    ERROR = "error"


@dataclass
class ImportRow:
    """One row's parsed state + outcome.

    ``username``/``password`` are read so the apply phase can write
    them, but the API serializer in main.py strips them from the
    response - they never echo back to the caller.
    """

    line_no: int
    name: Optional[str] = None
    ip_address: Optional[str] = None
    device_type: Optional[str] = None
    port: Optional[int] = None
    username: Optional[str] = field(default=None, repr=False)
    password: Optional[str] = field(default=None, repr=False)
    action: ImportAction = ImportAction.ERROR
    error: Optional[str] = None
    # Machine-readable reason, for example "ssh_host_key_changed".
    error_code: Optional[str] = None


@dataclass
class ImportSummary:
    """Batch-level counts + the per-row outcomes."""

    total: int
    added: int = 0
    updated: int = 0
    skipped: int = 0
    failed: int = 0
    rows: List[ImportRow] = field(default_factory=list)


# ---------------------------------------------------------------- parsers


REQUIRED_FIELDS = ("name", "ip_address", "username", "password", "device_type")
# Fields that are mandatory and have no fallback (unlike device_type which can
# be auto-detected). Used by _validate_row.
_ALWAYS_REQUIRED = ("name", "ip_address", "username", "password")
DEFAULT_PORT = 22
VALID_CONFLICT_MODES = frozenset({"skip", "update", "error"})
VALID_MODES = frozenset({"dry_run", "commit"})


def parse_csv(content: str) -> List[dict]:
    """Parse a CSV with a header row. Returns list of column-name -> value dicts.

    DictReader treats the first row as headers and rejects nothing - a
    missing required column shows up as a ``None`` value in the row dict
    and gets caught by the validator below.
    """
    reader = csv.DictReader(io.StringIO(content))
    return [dict(row) for row in reader]


def parse_json(content: str) -> List[dict]:
    """Parse a JSON array of objects. Anything else is a 400."""
    data = json.loads(content)
    if not isinstance(data, list):
        raise ValueError(
            "JSON payload must be an array of switch objects "
            "(got a top-level " + type(data).__name__ + ")"
        )
    return data


def parse_yaml(content: str) -> List[dict]:
    """Parse a YAML list (``safe_load`` - no arbitrary constructors)."""
    data = yaml.safe_load(content)
    if not isinstance(data, list):
        raise ValueError(
            "YAML payload must be a list of switch objects "
            "(got a top-level " + type(data).__name__ + ")"
        )
    return data


# Content-type -> parser. The endpoint in main.py looks up here.
PARSERS: Dict[str, Callable[[str], List[dict]]] = {
    "text/csv": parse_csv,
    "application/json": parse_json,
    "application/yaml": parse_yaml,
    "application/x-yaml": parse_yaml,
    "text/yaml": parse_yaml,
}


# ---------------------------------------------------------------- validation


def _hostlike(value: str) -> bool:
    """Permissive sanity check for ip_address.

    We accept anything that LOOKS like a hostname or IPv4 (letters, digits,
    dots, hyphens, underscores). Real reachability validation happens at
    scan time - rejecting valid-but-unreachable IPs here would frustrate
    operators who legitimately stage credentials before bringing a switch
    online.
    """
    if not value:
        return False
    return all(c.isalnum() or c in ".-_:" for c in value)


def _validate_row(raw: dict, line_no: int) -> ImportRow:
    """Validate one row, return an ``ImportRow``.

    On success ``action`` is left at its default ``ERROR`` so the caller
    (``apply_import``) can promote it to ``ADD`` / ``UPDATE`` / ``SKIP``
    after the conflict check. ``error`` is the source of truth for
    "this row failed" - if it's None (or is the auto-detect annotation),
    the row passed validation.

    ``device_type`` is optional. When absent or empty the row is
    NOT rejected here; instead ``row.device_type`` is left as ``None``
    so ``apply_import`` can perform SSH auto-detection on commit.  On
    dry-run ``apply_import`` annotates the row with a preview note
    (``error`` = "device_type missing - will auto-detect on commit")
    WITHOUT counting it as a failure.
    """
    row = ImportRow(line_no=line_no)

    for field_name in _ALWAYS_REQUIRED:
        if not raw.get(field_name):
            row.error = f"Missing required field: {field_name}"
            return row

    row.name = str(raw["name"]).strip()
    row.ip_address = str(raw["ip_address"]).strip()
    row.username = str(raw["username"])
    row.password = str(raw["password"])

    # device_type is optional (auto-detected later). Keep None when absent/empty.
    raw_dt = raw.get("device_type")
    row.device_type = str(raw_dt).strip() if raw_dt else None

    if not row.name:
        row.error = "Name must not be empty"
        return row
    if not _hostlike(row.ip_address):
        row.error = f"Invalid ip_address: {row.ip_address!r}"
        return row

    port_raw = raw.get("port", DEFAULT_PORT)
    try:
        row.port = int(port_raw) if port_raw not in (None, "") else DEFAULT_PORT
    except (TypeError, ValueError):
        row.error = f"Invalid port: {port_raw!r}"
        return row
    if not (1 <= row.port <= 65535):
        row.error = f"Port out of range (1-65535): {row.port}"
        return row

    # Only validate against the registry when a device_type was supplied.
    if row.device_type is not None and not ScannerFactory.is_supported(row.device_type):
        supported = ", ".join(sorted(ScannerFactory.get_supported_types()))
        row.error = f"Unknown device_type {row.device_type!r}. Supported: {supported}"
        return row

    return row


# ---------------------------------------------------------------- applier


_AUTO_DETECT_NOTE = "device_type missing - will auto-detect on commit"


def apply_import(
    db,
    raw_rows: List,
    on_conflict: str = "error",
    dry_run: bool = False,
) -> ImportSummary:
    """Validate + apply (or roll back) a batch of switch rows.

    Each row is processed independently - a per-row failure never
    aborts the rest of the batch.

    Auto-detect: when a row's ``device_type`` is absent/empty and the
    caller is NOT doing a dry-run, ``ScannerFactory.auto_detect_device_type``
    is called (one sequential SSH probe per affected row). On dry-run the row
    is accepted provisionally and its ``error`` field is annotated with
    ``_AUTO_DETECT_NOTE`` (not counted as a failure).  If auto-detect fails
    on commit the row is counted as an error.

    Args:
        db: SQLAlchemy session.
        raw_rows: parsed input from one of the ``parse_*`` helpers.
            Must be a list; the endpoint validates this before calling.
        on_conflict: one of ``skip`` / ``update`` / ``error``. Behavior
            when a row's ``ip_address`` matches an existing Switch.
        dry_run: if True, validate + lookup but ``db.rollback()`` before
            return. The Summary reflects what WOULD happen. Auto-detect is
            SKIPPED on dry-run.

    Returns:
        ``ImportSummary`` with totals + per-row outcomes.

    Raises:
        ValueError: if ``on_conflict`` is not in ``VALID_CONFLICT_MODES``.
    """
    if on_conflict not in VALID_CONFLICT_MODES:
        raise ValueError(
            f"Invalid on_conflict {on_conflict!r}; expected one of "
            f"{sorted(VALID_CONFLICT_MODES)}"
        )

    summary = ImportSummary(total=len(raw_rows))

    for idx, raw in enumerate(raw_rows, start=1):
        if not isinstance(raw, dict):
            err_row = ImportRow(
                line_no=idx,
                error=f"Row must be a mapping, got {type(raw).__name__}",
            )
            summary.rows.append(err_row)
            summary.failed += 1
            continue

        row = _validate_row(raw, line_no=idx)
        if row.error:
            summary.rows.append(row)
            summary.failed += 1
            continue
        # _validate_row only returns an error-free row with these populated.
        assert (
            row.ip_address is not None
            and row.username is not None
            and row.password is not None
        )

        # Resolve device_type when missing.
        if row.device_type is None:
            if dry_run:
                # Annotate the row so the UI can show a preview note.
                # This is NOT an error - the row is counted as add/update.
                row.error = _AUTO_DETECT_NOTE
            else:
                # Commit path: perform the SSH probe now (sequential, one per row).
                try:
                    detected = ScannerFactory.auto_detect_device_type(
                        host=row.ip_address,
                        username=row.username,
                        password=row.password,
                        port=row.port or DEFAULT_PORT,
                    )
                except HostKeyError as exc:
                    # Refused before login; the row fails, the batch goes on.
                    # A fixed message per code, not the exception text, so no
                    # exception detail reaches the API response.
                    row.action = ImportAction.ERROR
                    row.error = _HOST_KEY_IMPORT_MESSAGES.get(
                        exc.code,
                        "SSH host key refused; nothing was sent to the device.",
                    )
                    row.error_code = exc.code
                    summary.rows.append(row)
                    summary.failed += 1
                    continue
                if detected is None:
                    row.action = ImportAction.ERROR
                    row.error = (
                        f"device_type not supplied and SSH auto-detect failed "
                        f"for {row.ip_address!r}; please supply device_type manually"
                    )
                    summary.rows.append(row)
                    summary.failed += 1
                    continue
                row.device_type = detected

        existing = db.query(Switch).filter(Switch.ip_address == row.ip_address).first()

        if existing is not None:
            if on_conflict == "skip":
                row.action = ImportAction.SKIP
                summary.skipped += 1
            elif on_conflict == "error":
                row.action = ImportAction.ERROR
                row.error = (
                    f"Switch with ip_address {row.ip_address!r} already "
                    f"exists (id={existing.id}); use on_conflict=update or "
                    f"on_conflict=skip to override"
                )
                summary.failed += 1
            elif on_conflict == "update":
                row.action = ImportAction.UPDATE
                if not dry_run:
                    existing.name = row.name
                    existing.username = row.username
                    existing.password = row.password
                    existing.device_type = row.device_type
                    existing.port = row.port
                summary.updated += 1
        else:
            row.action = ImportAction.ADD
            if not dry_run:
                db.add(
                    Switch(
                        name=row.name,
                        ip_address=row.ip_address,
                        username=row.username,
                        password=row.password,
                        device_type=row.device_type,
                        port=row.port,
                    )
                )
            summary.added += 1

        summary.rows.append(row)

    if dry_run:
        db.rollback()

    return summary


# ---------------------------------------------------------------- template


TEMPLATE_CSV = (
    "name,ip_address,username,password,device_type,port\n"
    "spine-01,10.0.0.1,admin,REPLACE_ME,nokia_srl,22\n"
    "leaf-01,10.0.0.2,admin,REPLACE_ME,cisco_ios,22\n"
    "leaf-02,10.0.0.3,admin,REPLACE_ME,hp_comware,22\n"
)


__all__ = (
    "ImportAction",
    "ImportRow",
    "ImportSummary",
    "PARSERS",
    "REQUIRED_FIELDS",
    "TEMPLATE_CSV",
    "VALID_CONFLICT_MODES",
    "VALID_MODES",
    "_AUTO_DETECT_NOTE",
    "apply_import",
    "parse_csv",
    "parse_json",
    "parse_yaml",
)
