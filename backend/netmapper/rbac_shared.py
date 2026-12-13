"""RBAC response schema and helpers shared by Core routes and edition plugins.

Kept out of ``main.py`` so a plugin router can import them while ``main`` is
still being imported.
"""

from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from fastapi import HTTPException
from pydantic import ConfigDict

from netmapper.api_datetime import ApiModel as BaseModel

from netmapper.database import Role
from netmapper.permissions import PERMISSIONS as PERMISSION_CATALOG


class RbacRoleResponse(BaseModel):
    """Role representation including its permission keys."""

    id: int
    name: str
    description: Optional[str] = None
    is_system: bool
    permission_keys: List[str]
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


def _role_to_response(role: Role) -> RbacRoleResponse:
    return RbacRoleResponse(
        id=role.id,
        name=role.name,
        description=role.description,
        is_system=role.is_system,
        permission_keys=role.permission_keys,
        created_at=role.created_at,
        updated_at=role.updated_at,
    )


def _validate_permission_keys(keys: List[str]) -> None:
    """Raise 422 if any key is not in the catalog."""
    valid = {p.key for p in PERMISSION_CATALOG}
    unknown = [k for k in keys if k not in valid]
    if unknown:
        raise HTTPException(
            status_code=422,
            detail=f"Unknown permission keys: {unknown}. "
            f"Call GET /admin/rbac/permissions for the full catalog.",
        )
