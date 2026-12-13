"""Smoke test: verify pysnmp is importable and reports the expected version.

Sanity check that lock-deps.sh produced a correct lockfile
and that the installed pysnmp matches its pin.
"""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.snmp


def test_pysnmp_importable_and_version():
    """pysnmp must be importable and match the pin in requirements.txt.

    The expected version is read from the lock, so a deliberate bump does
    not need a matching edit here; a stale venv still fails.
    """
    import importlib.metadata
    import re
    from pathlib import Path

    import pysnmp  # noqa: F401

    lock = Path(__file__).resolve().parent.parent / "requirements.txt"
    match = re.search(r"^pysnmp==(\S+)", lock.read_text(), re.MULTILINE)
    assert match, "pysnmp is missing from requirements.txt"
    expected = match.group(1)

    version = importlib.metadata.version("pysnmp")
    assert version == expected, (
        f"Expected pysnmp=={expected} but found {version}. "
        "Run 'bash scripts/lock-deps.sh' and reinstall the venv."
    )


def test_pysnmp_hlapi_asyncio_importable():
    """The async hlapi submodule we use in snmp_scanner.py must be importable.

    pysnmp 7.x uses snake_case function names (get_cmd, walk_cmd, bulk_cmd)
    and async UdpTransportTarget.create() instead of the legacy getCmd/bulkCmd
    and synchronous constructor.
    """
    from pysnmp.hlapi.asyncio import (  # noqa: F401
        SnmpEngine,
        CommunityData,
        UsmUserData,
        UdpTransportTarget,
        ContextData,
        ObjectType,
        ObjectIdentity,
        get_cmd,
        walk_cmd,
        bulk_cmd,
    )
