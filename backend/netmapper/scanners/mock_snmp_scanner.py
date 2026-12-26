"""
Mock SNMP Scanner Plugin

Loads canned walk responses from backend/tests/fixtures/snmp/*.json and
returns deterministic PortEntry / MacEntry / ArpEntry / NeighborEntry data.

Used by:
  - The pytest suite (no real SNMP hardware required).
  - docker run evaluation mode when NETMAPPER_DEMO_MODE=true (consistent
    with the existing mock_scanner.py pattern).
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

from .snmp_scanner import (
    ArpEntry,
    MacEntry,
    NeighborEntry,
    PortEntry,
    SNMPScanner,
)

logger = logging.getLogger(__name__)

# sysDescr the mock reports (AOS-S shape), so the model and firmware columns
# are filled in demo mode.
MOCK_SYS_DESCR = (
    "Aruba JL256A 2930F-48G-PoE+-4SFP+ Switch, revision WC.16.10.0009, "
    "ROM WC.16.01.0008 (/ws/swbuildm/rel_tacoma_qaoff/code/build/btm)"
)

# LLDP system description of the mock core neighbour (Cisco IOS shape), so
# the neighbour platform and software version are filled in demo mode.
MOCK_CORE_NEIGHBOR_DESCR = (
    "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), "
    "Version 15.2(7)E2, RELEASE SOFTWARE (fc3)"
)

# Default fixture directory: backend/tests/fixtures/snmp/
_DEFAULT_FIXTURE_DIR = (
    Path(__file__).parent.parent.parent / "tests" / "fixtures" / "snmp"
)

# Built-in rows used when the default fixture dir is absent (the production
# image ships without tests/). They mirror the fixture files, so a switch of
# type snmp_mock shows ports, VLAN-tagged MACs, ARP and LLDP data there too.
_BUILTIN_ROWS: Dict[str, List[Dict[str, Any]]] = {
    "ports.json": [
        {"if_index": i, "name": f"GigabitEthernet0/{i}", "speed_mbps": 1000}
        for i in (1, 2, 3)
    ]
    + [{"if_index": 4, "name": "TenGigabitEthernet0/1", "speed_mbps": 10000}],
    "mac_table.json": [
        {"mac_address": "aa:bb:cc:dd:ee:01", "port": "GigabitEthernet0/1", "vlan": "1"},
        {"mac_address": "aa:bb:cc:dd:ee:02", "port": "GigabitEthernet0/2", "vlan": "1"},
        {
            "mac_address": "aa:bb:cc:dd:ee:03",
            "port": "GigabitEthernet0/2",
            "vlan": "10",
        },
        {
            "mac_address": "aa:bb:cc:dd:ee:04",
            "port": "TenGigabitEthernet0/1",
            "vlan": "100",
        },
    ],
    "arp_table.json": [
        {"ip_address": "192.168.1.10", "mac_address": "aa:bb:cc:dd:ee:01"},
        {"ip_address": "192.168.1.11", "mac_address": "aa:bb:cc:dd:ee:02"},
        {"ip_address": "10.0.100.5", "mac_address": "aa:bb:cc:dd:ee:04"},
    ],
    "lldp_neighbors.json": [
        {
            "local_port_num": 1,
            "remote_index": 1,
            "chassis_id": "00:1a:6d:01:02:03",
            "port_id": "GigabitEthernet1/0/1",
            "system_name": "core-switch-01",
            "system_description": MOCK_CORE_NEIGHBOR_DESCR,
        }
    ],
}


class MockSNMPScanner(SNMPScanner):
    """SNMP scanner that returns fixture-driven data instead of polling a device.

    Fixture files:
      ports.json      - list of PortEntry dicts
      mac_table.json  - list of MacEntry dicts
      arp_table.json  - list of ArpEntry dicts
      lldp_neighbors.json - list of NeighborEntry dicts

    Each file is optional; missing files produce empty lists. MAC rows carry
    a VLAN, like the Q-BRIDGE-MIB path of the real scanner.
    The scanner always reports reachable=True so endpoint tests get 200 OK.
    """

    kind = "snmp_mock"

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = 161,
        auth_method: str = "password",
        ssh_key_private: Optional[str] = None,
        ssh_key_passphrase: Optional[str] = None,
        snmp_config: Optional[Dict[str, Any]] = None,
        fixture_dir: Optional[str] = None,
    ) -> None:
        super().__init__(
            host=host,
            username=username,
            password=password,
            port=port,
            auth_method=auth_method,
            ssh_key_private=ssh_key_private,
            ssh_key_passphrase=ssh_key_passphrase,
            snmp_config=snmp_config,
        )
        self._fixture_dir = Path(fixture_dir) if fixture_dir else _DEFAULT_FIXTURE_DIR
        # Built-in rows only when no fixture dir was given and the default
        # one is missing; an explicit fixture_dir always wins.
        self._use_builtin = fixture_dir is None and not _DEFAULT_FIXTURE_DIR.is_dir()

    # ------------------------------------------------------------------
    # Fixture loading helpers
    # ------------------------------------------------------------------

    def _load_fixture(self, filename: str) -> List[Dict]:
        if self._use_builtin:
            return [dict(row) for row in _BUILTIN_ROWS.get(filename, [])]
        path = self._fixture_dir / filename
        if not path.exists():
            logger.debug("MockSNMPScanner: fixture not found: %s", path)
            return []
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            if not isinstance(data, list):
                logger.warning("MockSNMPScanner: %s is not a list; ignoring", path)
                return []
            return data
        except Exception as exc:  # noqa: BLE001
            logger.warning("MockSNMPScanner: failed to load %s: %s", path, exc)
            return []

    # ------------------------------------------------------------------
    # Override async scan methods to return fixture data
    # ------------------------------------------------------------------

    async def scan_ports(self) -> List[PortEntry]:
        rows = self._load_fixture("ports.json")
        results: List[PortEntry] = []
        for row in rows:
            results.append(
                PortEntry(
                    if_index=int(row.get("if_index", 0)),
                    name=str(row.get("name", "")),
                    admin_status=str(row.get("admin_status", "up")),
                    oper_status=str(row.get("oper_status", "up")),
                    speed_mbps=row.get("speed_mbps"),
                    duplex=row.get("duplex"),
                    mac=row.get("mac"),
                    alias=row.get("alias"),
                    in_octets=int(row.get("in_octets", 0)),
                    out_octets=int(row.get("out_octets", 0)),
                    in_errors=int(row.get("in_errors", 0)),
                    out_errors=int(row.get("out_errors", 0)),
                )
            )
        return results

    async def scan_mac_address_table(self) -> List[MacEntry]:
        rows = self._load_fixture("mac_table.json")
        return [
            MacEntry(
                mac_address=str(row.get("mac_address", "")),
                port=str(row.get("port", "")),
                vlan=row.get("vlan"),
            )
            for row in rows
            if row.get("mac_address")
        ]

    async def scan_arp_table(self) -> List[ArpEntry]:
        rows = self._load_fixture("arp_table.json")
        return [
            ArpEntry(
                ip_address=str(row.get("ip_address", "")),
                mac_address=str(row.get("mac_address", "")),
                if_index=int(row.get("if_index", 0)),
            )
            for row in rows
            if row.get("ip_address") and row.get("mac_address")
        ]

    async def scan_lldp_neighbors(self) -> List[NeighborEntry]:
        rows = self._load_fixture("lldp_neighbors.json")
        return [
            NeighborEntry(
                local_port_num=int(row.get("local_port_num", 0)),
                remote_index=int(row.get("remote_index", 0)),
                chassis_id=str(row.get("chassis_id", "")),
                port_id=str(row.get("port_id", "")),
                system_name=row.get("system_name"),
                system_description=row.get("system_description"),
            )
            for row in rows
        ]

    # ------------------------------------------------------------------
    # Synchronous interface overrides
    # ------------------------------------------------------------------

    async def _probe(self) -> bool:
        """Always returns True - mock never makes real SNMP calls."""
        return True

    async def _get_sys_descr(self) -> Optional[str]:
        """Fixed sysDescr - the mock never makes real SNMP calls."""
        return MOCK_SYS_DESCR

    def connect(self) -> bool:
        """Always succeeds for the mock."""
        self._reachable = True
        return True

    def disconnect(self) -> None:
        pass
