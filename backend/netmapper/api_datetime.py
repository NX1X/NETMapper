"""Central UTC serialisation for every datetime the API emits.

NETMapper stores naive UTC datetimes (``datetime.now(timezone.utc)`` is
written into zoneless ``DateTime`` columns, and a few writers strip the
tzinfo first). A zoneless ISO string such as ``2026-12-12T18:41:46`` is read
by ``new Date()`` in a browser as LOCAL time, so every timestamp shows the
wrong age outside UTC. This module makes the API output carry an explicit
UTC offset without touching the storage convention.

Three pieces:

* ``ApiModel``: a Pydantic base class. Response models inherit from it and
  every datetime field (also inside lists and dicts) is serialised as aware
  UTC (``...Z``). Inputs are unchanged: a client may still send a datetime
  with or without a zone.
* ``iso_utc``: helper for hand-built dicts that call ``.isoformat()``.
* ``install_utc_json_encoder``: makes FastAPI's ``jsonable_encoder`` (used
  for routes with no ``response_model``) treat naive datetimes as UTC.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from pydantic import BaseModel, field_serializer


def as_utc(value: datetime) -> datetime:
    """Return ``value`` as an aware UTC datetime (naive input is taken as UTC)."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def iso_utc(value: Optional[datetime]) -> Optional[str]:
    """ISO 8601 string with a ``Z`` suffix, or None for None."""
    if value is None:
        return None
    return as_utc(value).isoformat().replace("+00:00", "Z")


def _awareify(value: Any) -> Any:
    """Make naive datetimes aware UTC, recursing into lists, tuples and dicts."""
    if isinstance(value, datetime):
        return as_utc(value)
    if isinstance(value, list):
        return [_awareify(v) for v in value]
    if isinstance(value, tuple):
        return tuple(_awareify(v) for v in value)
    if isinstance(value, dict):
        return {k: _awareify(v) for k, v in value.items()}
    return value


class ApiModel(BaseModel):
    """Pydantic base whose datetime fields serialise to JSON with a UTC offset.

    JSON only: FastAPI renders responses with ``model_dump(mode="json")``.
    A Python-mode ``model_dump()`` keeps the naive values, so internal code
    that dumps a model and compares or stores its datetimes is unchanged.
    """

    @field_serializer("*", mode="wrap", when_used="json")
    def _serialize_utc(self, value: Any, handler: Any) -> Any:
        return handler(_awareify(value))


def install_utc_json_encoder() -> None:
    """Teach FastAPI's ``jsonable_encoder`` to emit UTC datetimes with ``Z``."""
    from fastapi import encoders

    encoders.ENCODERS_BY_TYPE[datetime] = iso_utc  # type: ignore[assignment]
    encoders.encoders_by_class_tuples = encoders.generate_encoders_by_class_tuples(
        encoders.ENCODERS_BY_TYPE
    )
