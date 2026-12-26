"""
SNMP Scanner Plugin

Polls IF-MIB, Q-BRIDGE-MIB, BRIDGE-MIB, LLDP-MIB, and RFC1213-MIB via
SNMPv1, SNMPv2c or SNMPv3 to obtain per-port state, MAC address table (with
VLANs when the agent supports Q-BRIDGE-MIB), ARP table, and LLDP neighbors.

This scanner uses the pysnmp 7.x hlapi.asyncio API (snake_case function names;
UdpTransportTarget.create() is async). The scanner bridges back to the
synchronous BaseScanner interface via asyncio.run() so the BaseScanner
scan() orchestrator loop works unchanged.

All walks use GETNEXT (pysnmp ``walk_cmd``). SNMPv1 has no GETBULK, so
GETNEXT is the one walk that works for every version.

OIDs used (numeric to avoid the pysmi MIB compiler dependency):
  IF-MIB::ifTable          1.3.6.1.2.1.2.2
  IF-MIB::ifXTable         1.3.6.1.2.1.31.1.1
  Q-BRIDGE-MIB::dot1qTpFdbTable  1.3.6.1.2.1.17.7.1.2.2
  Q-BRIDGE-MIB::dot1qVlanFdbId   1.3.6.1.2.1.17.7.1.4.2.1.3
  BRIDGE-MIB::dot1dTpFdbTable  1.3.6.1.2.1.17.4.3
  RFC1213-MIB::ipNetToMediaTable  1.3.6.1.2.1.4.22
  LLDP-MIB::lldpRemTable  1.0.8802.1.1.2.1.4.1
    (columns 5 chassis ID, 7 port ID, 9 system name, 10 system description)
  BRIDGE-MIB::dot1dBasePortIfIndex  1.3.6.1.2.1.17.1.4.1.2
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import logging
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from netmapper.exceptions import ScannerError
from netmapper.firmware import clean, parse_sys_descr

from .base_scanner import BaseScanner

logger = logging.getLogger(__name__)


def _run_async(coro):
    """Run *coro* in a fresh event loop, even when called from within a running loop.

    ``asyncio.run()`` raises ``RuntimeError: This event loop is already running``
    when called from inside an ASGI/sync-thread context that the test client or
    FastAPI BackgroundTasks has already entered.  In that case we fall back to
    running the coroutine in a dedicated thread that owns its own event loop.
    """
    try:
        return asyncio.run(coro)
    except RuntimeError:
        # Already inside a running loop (e.g. Starlette TestClient / BackgroundTasks).
        # Spin up a fresh loop in a worker thread that is guaranteed to be empty.
        def _in_thread():
            return asyncio.run(coro)

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(_in_thread)
            return future.result()


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------


@dataclass
class PortEntry:
    """Per-interface data polled from IF-MIB::ifTable + ifXTable."""

    if_index: int
    name: str
    admin_status: str  # "up" | "down" | "testing"
    oper_status: str  # "up" | "down" | "testing" | "unknown" | "dormant" | "notPresent" | "lowerLayerDown"
    speed_mbps: Optional[int]
    duplex: Optional[str]  # "half" | "full" | None
    mac: Optional[str]
    alias: Optional[str]
    in_octets: int
    out_octets: int
    in_errors: int
    out_errors: int


@dataclass
class MacEntry:
    """One row from BRIDGE-MIB::dot1dTpFdbTable."""

    mac_address: str
    port: str
    vlan: Optional[str] = None


@dataclass
class ArpEntry:
    """One row from RFC1213-MIB::ipNetToMediaTable."""

    ip_address: str
    mac_address: str
    if_index: int


@dataclass
class NeighborEntry:
    """One row from LLDP-MIB::lldpRemTable."""

    local_port_num: int
    remote_index: int
    chassis_id: str
    port_id: str
    system_name: Optional[str] = None
    # lldpRemSysDesc (column 10), the raw text the neighbour advertises.
    system_description: Optional[str] = None


# ---------------------------------------------------------------------------
# Status value maps
# ---------------------------------------------------------------------------

_ADMIN_STATUS_MAP: Dict[int, str] = {1: "up", 2: "down", 3: "testing"}
_OPER_STATUS_MAP: Dict[int, str] = {
    1: "up",
    2: "down",
    3: "testing",
    4: "unknown",
    5: "dormant",
    6: "notPresent",
    7: "lowerLayerDown",
}


def _admin_str(v: int) -> str:
    return _ADMIN_STATUS_MAP.get(v, "unknown")


def _oper_str(v: int) -> str:
    return _OPER_STATUS_MAP.get(v, "unknown")


def _mac_hex(raw: Any) -> Optional[str]:
    """Convert an SNMP OctetString (bytes or hex string) to aa:bb:cc:dd:ee:ff."""
    if raw is None:
        return None
    if hasattr(raw, "asOctets"):
        raw = raw.asOctets()
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) == 6:
            return ":".join(f"{b:02x}" for b in raw)
        return None
    if isinstance(raw, str):
        clean = raw.replace(":", "").replace("-", "").replace(".", "").lower()
        if len(clean) == 12:
            return ":".join(clean[i : i + 2] for i in range(0, 12, 2))
    return None


def _octets_text(raw: Any) -> Optional[str]:
    """Text of an SNMP OctetString (UTF-8, bad bytes replaced), or None."""
    if raw is None:
        return None
    try:
        text = bytes(raw.asOctets()).decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001 - not an OctetString (plain str in tests)
        if isinstance(raw, (bytes, bytearray)):
            text = bytes(raw).decode("utf-8", errors="replace")
        else:
            text = str(raw)
    text = text.replace("\x00", "").strip()
    return text or None


def _neighbor_dict(entry: "NeighborEntry") -> Dict[str, Any]:
    """BaseScanner neighbour dict for one lldpRemTable row.

    Platform and software version come from a best-effort parse of the
    neighbour's LLDP system description (lldpRemSysDesc). When no model can
    be read, the platform keeps the description text itself, so the raw
    value is not lost.
    """
    descr = entry.system_description
    model, version = parse_sys_descr(descr)
    return {
        "local_port": str(entry.local_port_num),
        "neighbor_device": entry.system_name or entry.chassis_id,
        "neighbor_port": entry.port_id,
        "neighbor_platform": model or clean(descr),
        "neighbor_software_version": version,
        "neighbor_ip": None,
    }


def _to_int(val: Any) -> int:
    """Safe int conversion for SNMP counter/integer values."""
    if val is None:
        return 0
    try:
        return int(val)
    except (TypeError, ValueError):
        return 0


# ---------------------------------------------------------------------------
# Switch device_type -> SNMP config
# ---------------------------------------------------------------------------

# SNMP version for each SNMP device_type a switch can store. "snmp" stays
# SNMPv2c so existing switches keep their behaviour.
SNMP_DEVICE_TYPE_VERSIONS: Dict[str, int] = {
    "snmpv1": 1,
    "snmp": 2,
    "snmpv3": 3,
    "snmp_mock": 2,
}

SNMP_DEFAULT_PORT = 161


def snmp_config_for_switch(device_type: str, password: Optional[str]) -> Dict[str, Any]:
    """Build the ``snmp_config`` dict for a stored switch.

    For SNMPv1 and SNMPv2c the switch password field carries the community.
    For SNMPv3 the switch username and password carry the USM user and auth
    key, which SNMPScanner reads from its own arguments.
    """
    version = SNMP_DEVICE_TYPE_VERSIONS.get(device_type, 2)
    cfg: Dict[str, Any] = {"version": version}
    if version != 3:
        cfg["community"] = password or "public"
    return cfg


def snmp_port_for_switch(port: Optional[int]) -> int:
    """Return the UDP port to poll: the stored port, or 161 when it is the SSH default."""
    if not port or port == 22:
        return SNMP_DEFAULT_PORT
    return port


def _fdb_index(remainder: str, with_fdb_id: bool) -> Optional[Tuple[str, int, str]]:
    """Parse ``<col>.[<fdbId>.]<m1>...<m6>`` into (col, fdb_id, mac).

    Returns None for a malformed index. ``fdb_id`` is 0 when the table has
    no FdbId in its index (BRIDGE-MIB dot1dTpFdbTable).
    """
    parts = remainder.split(".")
    expected = 8 if with_fdb_id else 7
    if len(parts) != expected:
        return None
    try:
        nums = [int(p) for p in parts[1:]]
    except ValueError:
        return None
    fdb_id = nums[0] if with_fdb_id else 0
    mac_bytes = nums[1:] if with_fdb_id else nums
    if any(b < 0 or b > 255 for b in mac_bytes):
        return None
    return parts[0], fdb_id, ":".join(f"{b:02x}" for b in mac_bytes)


# ---------------------------------------------------------------------------
# SNMPScanner
# ---------------------------------------------------------------------------


class SNMPScanner(BaseScanner):
    """SNMP-based network switch scanner.

    Implements the BaseScanner synchronous interface. All network I/O lives in
    async methods; the synchronous connect/disconnect/scan methods drive them
    via asyncio.run() so the base class scan() loop works unmodified.

    SNMPv1:  set snmp_config["version"]=1 and supply
             snmp_config["community"] (default "public"). Walks use GETNEXT.
    SNMPv2c: set snmp_config["version"]=2 (default) and supply
             snmp_config["community"] (default "public").
             SNMPv1 and SNMPv2c send the community in clear text.
    SNMPv3:  set snmp_config["version"]=3 and supply username + auth_key +
             priv_key (+ optional protocol choices).
    """

    kind = "snmp"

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
    ) -> None:
        super().__init__(
            host=host,
            username=username,
            password=password,
            port=port,
            auth_method=auth_method,
            ssh_key_private=ssh_key_private,
            ssh_key_passphrase=ssh_key_passphrase,
        )
        cfg = snmp_config or {}
        self._snmp_version: int = int(cfg.get("version", 2))
        self._community: str = cfg.get("community", "public")
        self._v3_username: str = cfg.get("username", username)
        self._v3_auth_key: str = cfg.get("auth_key", password)
        self._v3_priv_key: str = cfg.get("priv_key", "")
        self._auth_protocol: str = cfg.get("auth_protocol", "SHA256")
        self._priv_protocol: str = cfg.get("priv_protocol", "AES128")
        self._timeout: float = float(cfg.get("timeout", 5))
        self._retries: int = int(cfg.get("retries", 1))

        self._port_entries: List[PortEntry] = []
        self._mac_entries: List[MacEntry] = []
        self._arp_entries: List[ArpEntry] = []
        self._neighbor_entries: List[NeighborEntry] = []
        self._reachable: bool = False

    # ------------------------------------------------------------------
    # pysnmp auth object helpers
    # ------------------------------------------------------------------

    def _make_auth_data(self):
        """Return a pysnmp CommunityData or UsmUserData object."""
        from pysnmp.hlapi.asyncio import (
            CommunityData,
            UsmUserData,
            usmHMACSHAAuthProtocol,
            usmHMAC192SHA256AuthProtocol,
            usmAesCfb128Protocol,
            usmDESPrivProtocol,
            usmNoAuthProtocol,
            usmNoPrivProtocol,
        )

        if self._snmp_version == 3:
            auth_map = {
                "SHA1": usmHMACSHAAuthProtocol,
                "SHA256": usmHMAC192SHA256AuthProtocol,
                "NONE": usmNoAuthProtocol,
            }
            priv_map = {
                "AES128": usmAesCfb128Protocol,
                "DES": usmDESPrivProtocol,
                "NONE": usmNoPrivProtocol,
            }
            auth_proto = auth_map.get(
                self._auth_protocol.upper(), usmHMAC192SHA256AuthProtocol
            )
            priv_proto = priv_map.get(self._priv_protocol.upper(), usmAesCfb128Protocol)
            return UsmUserData(
                self._v3_username,
                authKey=self._v3_auth_key if self._v3_auth_key else None,
                privKey=self._v3_priv_key if self._v3_priv_key else None,
                authProtocol=auth_proto,
                privProtocol=priv_proto,
            )
        # mpModel=0 is SNMPv1, mpModel=1 is SNMPv2c.
        return CommunityData(
            self._community, mpModel=0 if self._snmp_version == 1 else 1
        )

    async def _make_transport(self):
        """Return an awaited UdpTransportTarget (async in pysnmp 7.x)."""
        from pysnmp.hlapi.asyncio import UdpTransportTarget

        return await UdpTransportTarget.create(
            (self.host, self.port),
            timeout=self._timeout,
            retries=self._retries,
        )

    # ------------------------------------------------------------------
    # Async walk helper
    # ------------------------------------------------------------------

    async def _walk_oid(self, oid_str: str) -> List[Tuple[str, Any]]:
        """Walk a subtree via walk_cmd; return [(oid_str, value), ...].

        walk_cmd in pysnmp 7.x is an async generator that handles the
        GETNEXT loop internally. It yields one row per response. GETNEXT is
        used for every version because SNMPv1 has no GETBULK.
        """
        from pysnmp.hlapi.asyncio import (
            SnmpEngine,
            ContextData,
            ObjectType,
            ObjectIdentity,
            walk_cmd,
        )

        results: List[Tuple[str, Any]] = []
        engine = SnmpEngine()
        auth_data = self._make_auth_data()
        ctx = ContextData()
        obj = ObjectType(ObjectIdentity(oid_str))

        try:
            transport = await self._make_transport()
            async for error_indication, error_status, _, var_binds in walk_cmd(
                engine,
                auth_data,
                transport,
                ctx,
                obj,
                lexicographicMode=False,
            ):
                if error_indication:
                    logger.debug(
                        "SNMP walk error for %s oid=%s: %s",
                        self.host,
                        oid_str,
                        error_indication,
                    )
                    break
                if error_status:
                    logger.debug(
                        "SNMP error status for %s oid=%s: %s",
                        self.host,
                        oid_str,
                        error_status,
                    )
                    break
                for var_bind in var_binds:
                    results.append((str(var_bind[0]), var_bind[1]))
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "SNMP walk exception for %s oid=%s: %s", self.host, oid_str, exc
            )
        finally:
            try:
                engine.close_dispatcher()
            except Exception:  # noqa: BLE001
                pass

        return results

    # ------------------------------------------------------------------
    # Async scan methods
    # ------------------------------------------------------------------

    async def scan_ports(self) -> List[PortEntry]:
        """Walk IF-MIB::ifTable + ifXTable; return one PortEntry per interface."""
        IF_TABLE = "1.3.6.1.2.1.2.2"
        IF_X_TABLE = "1.3.6.1.2.1.31.1.1"

        raw_if, raw_ifx = await asyncio.gather(
            self._walk_oid(IF_TABLE),
            self._walk_oid(IF_X_TABLE),
        )

        IF_COL = {
            "2": "descr",
            "5": "speed",
            "6": "phys_addr",
            "7": "admin_status",
            "8": "oper_status",
            "10": "in_octets",
            "13": "in_errors",
            "16": "out_octets",
            "19": "out_errors",
        }
        IFX_COL = {"1": "name", "6": "high_speed", "15": "alias"}

        by_index: Dict[str, Dict[str, Any]] = {}

        base_if = "1.3.6.1.2.1.2.2.1."
        for oid_str, val in raw_if:
            if not oid_str.startswith(base_if):
                continue
            suffix = oid_str[len(base_if) :]
            parts = suffix.split(".", 1)
            if len(parts) != 2:
                continue
            col, idx = parts[0], parts[1]
            if col not in IF_COL:
                continue
            by_index.setdefault(idx, {})[IF_COL[col]] = val

        base_ifx = "1.3.6.1.2.1.31.1.1.1."
        for oid_str, val in raw_ifx:
            if not oid_str.startswith(base_ifx):
                continue
            suffix = oid_str[len(base_ifx) :]
            parts = suffix.split(".", 1)
            if len(parts) != 2:
                continue
            col, idx = parts[0], parts[1]
            if col not in IFX_COL:
                continue
            by_index.setdefault(idx, {})[IFX_COL[col]] = val

        ports: List[PortEntry] = []
        for idx_str, data in by_index.items():
            try:
                if_index = int(idx_str)
            except ValueError:
                continue

            admin_int = _to_int(data.get("admin_status")) or 2
            oper_int = _to_int(data.get("oper_status")) or 2

            speed_mbps: Optional[int] = None
            high_speed = _to_int(data.get("high_speed"))
            if high_speed > 0:
                speed_mbps = high_speed
            else:
                speed_bps = _to_int(data.get("speed"))
                if speed_bps >= 1_000_000:
                    speed_mbps = speed_bps // 1_000_000

            name_val = data.get("name") or data.get("descr")
            name_str = str(name_val) if name_val is not None else f"if{if_index}"

            alias_val = data.get("alias")
            alias_str = str(alias_val) if alias_val is not None else None
            if alias_str == "":
                alias_str = None

            mac_str = _mac_hex(data.get("phys_addr"))

            ports.append(
                PortEntry(
                    if_index=if_index,
                    name=name_str,
                    admin_status=_admin_str(admin_int),
                    oper_status=_oper_str(oper_int),
                    speed_mbps=speed_mbps,
                    duplex=None,  # IF-MIB does not carry duplex; needs EtherLike-MIB
                    mac=mac_str,
                    alias=alias_str,
                    in_octets=_to_int(data.get("in_octets")),
                    out_octets=_to_int(data.get("out_octets")),
                    in_errors=_to_int(data.get("in_errors")),
                    out_errors=_to_int(data.get("out_errors")),
                )
            )

        ports.sort(key=lambda p: p.if_index)
        return ports

    async def scan_mac_address_table(self) -> List[MacEntry]:
        """Walk the MAC address table, with VLANs where the agent has them.

        Uses Q-BRIDGE-MIB::dot1qTpFdbTable first (index = FdbId + MAC), and
        maps each FdbId to a VLAN via dot1qVlanFdbId. Falls back to
        BRIDGE-MIB::dot1dTpFdbTable (no VLAN) when Q-BRIDGE returns no
        entries. Combines bridge-port -> ifIndex -> ifDescr mappings
        (dot1dBasePortIfIndex) to return human-readable port names.
        """
        Q_FDB_TABLE = "1.3.6.1.2.1.17.7.1.2.2"
        Q_VLAN_FDB_ID = "1.3.6.1.2.1.17.7.1.4.2.1.3"
        FDB_TABLE = "1.3.6.1.2.1.17.4.3"
        BASE_PORT_IFINDEX = "1.3.6.1.2.1.17.1.4.1.2"
        IF_DESCR = "1.3.6.1.2.1.2.2.1.2"

        raw_qfdb, raw_vlan_fdb, raw_bpmap, raw_descr = await asyncio.gather(
            self._walk_oid(Q_FDB_TABLE),
            self._walk_oid(Q_VLAN_FDB_ID),
            self._walk_oid(BASE_PORT_IFINDEX),
            self._walk_oid(IF_DESCR),
        )

        base_bp = "1.3.6.1.2.1.17.1.4.1.2."
        bp_to_ifindex: Dict[str, int] = {}
        for oid_str, val in raw_bpmap:
            if oid_str.startswith(base_bp):
                bp = oid_str[len(base_bp) :]
                v = _to_int(val)
                if v:
                    bp_to_ifindex[bp] = v

        base_descr = "1.3.6.1.2.1.2.2.1.2."
        ifindex_to_name: Dict[int, str] = {}
        for oid_str, val in raw_descr:
            if oid_str.startswith(base_descr):
                idx_str = oid_str[len(base_descr) :]
                try:
                    ifindex_to_name[int(idx_str)] = str(val)
                except (TypeError, ValueError):
                    # Non-numeric ifIndex suffix in a malformed SNMP row:
                    # skip it.
                    pass

        def port_name(bridge_port: int) -> str:
            ifindex = bp_to_ifindex.get(str(bridge_port))
            if ifindex is not None:
                return ifindex_to_name.get(ifindex, f"if{ifindex}")
            return f"bridge-port-{bridge_port}"

        fdb_to_vlan = self._parse_vlan_fdb_ids(raw_vlan_fdb)
        q_rows = self._parse_fdb_rows(
            raw_qfdb, "1.3.6.1.2.1.17.7.1.2.2.1.", with_fdb_id=True
        )
        results: List[MacEntry] = []
        for (fdb_id, mac_str), bridge_port in q_rows.items():
            results.append(
                MacEntry(
                    mac_address=mac_str,
                    port=port_name(bridge_port),
                    vlan=self._vlan_for_fdb(fdb_id, fdb_to_vlan),
                )
            )
        if results:
            return results

        # No Q-BRIDGE entries: fall back to the VLAN-unaware BRIDGE-MIB table.
        raw_fdb = await self._walk_oid(FDB_TABLE)
        d_rows = self._parse_fdb_rows(
            raw_fdb, "1.3.6.1.2.1.17.4.3.1.", with_fdb_id=False
        )
        for (_, mac_str), bridge_port in d_rows.items():
            results.append(MacEntry(mac_address=mac_str, port=port_name(bridge_port)))
        return results

    @staticmethod
    def _parse_fdb_rows(
        raw: List[Tuple[str, Any]], base: str, with_fdb_id: bool
    ) -> Dict[Tuple[int, str], int]:
        """Parse a dot1qTpFdbTable or dot1dTpFdbTable walk.

        Both tables have column 2 = port (a bridge port number) and column
        3 = status. Returns {(fdb_id, mac): bridge_port} for rows whose
        status is learned (3) or mgmt (5). ``fdb_id`` is 0 for BRIDGE-MIB.
        """
        rows: Dict[Tuple[int, str], Dict[str, int]] = {}
        for oid_str, val in raw:
            if not oid_str.startswith(base):
                continue
            parsed = _fdb_index(oid_str[len(base) :], with_fdb_id)
            if parsed is None:
                continue
            col, fdb_id, mac_str = parsed
            if col not in ("2", "3"):
                continue
            v = _to_int(val)
            if not v:
                continue
            entry = rows.setdefault((fdb_id, mac_str), {})
            entry["port" if col == "2" else "status"] = v

        result: Dict[Tuple[int, str], int] = {}
        for key, entry in rows.items():
            if entry.get("status", 0) not in (3, 5):
                continue
            bridge_port = entry.get("port")
            if bridge_port is None:
                continue
            result[key] = bridge_port
        return result

    @staticmethod
    def _parse_vlan_fdb_ids(raw: List[Tuple[str, Any]]) -> Dict[int, List[int]]:
        """Parse a dot1qVlanFdbId walk into {fdb_id: [vlan_id, ...]}.

        The index is dot1qVlanTimeMark.dot1qVlanIndex; the value is the
        FdbId the VLAN learns into.
        """
        base = "1.3.6.1.2.1.17.7.1.4.2.1.3."
        result: Dict[int, List[int]] = {}
        for oid_str, val in raw:
            if not oid_str.startswith(base):
                continue
            parts = oid_str[len(base) :].split(".")
            if len(parts) != 2:
                continue
            try:
                vlan_id = int(parts[1])
            except ValueError:
                continue
            fdb_id = _to_int(val)
            vlans = result.setdefault(fdb_id, [])
            if vlan_id not in vlans:
                vlans.append(vlan_id)
        return result

    @staticmethod
    def _vlan_for_fdb(fdb_id: int, fdb_to_vlan: Dict[int, List[int]]) -> Optional[str]:
        """Return the VLAN id string for a Q-BRIDGE FdbId, or None if unknown.

        Without a dot1qVlanFdbId table the FdbId is the VLAN id (independent
        VLAN learning, the common case). With the table, an FdbId shared by
        more than one VLAN (shared VLAN learning) or missing from it gives
        None, so no VLAN is guessed.
        """
        if not fdb_to_vlan:
            return str(fdb_id) if 1 <= fdb_id <= 4094 else None
        vlans = fdb_to_vlan.get(fdb_id)
        if vlans and len(vlans) == 1:
            return str(vlans[0])
        return None

    async def scan_arp_table(self) -> List[ArpEntry]:
        """Walk RFC1213-MIB::ipNetToMediaTable (1.3.6.1.2.1.4.22)."""
        ARP_TABLE = "1.3.6.1.2.1.4.22"
        raw = await self._walk_oid(ARP_TABLE)

        base = "1.3.6.1.2.1.4.22.1."
        arp_data: Dict[str, Dict[str, Any]] = {}
        for oid_str, val in raw:
            if not oid_str.startswith(base):
                continue
            remainder = oid_str[len(base) :]
            parts = remainder.split(".", 1)
            if len(parts) != 2:
                continue
            col = parts[0]
            rest = parts[1]
            sub = rest.split(".", 1)
            if len(sub) != 2:
                continue
            ifindex_str, ip_suffix = sub[0], sub[1]
            key = f"{ifindex_str}.{ip_suffix}"
            entry = arp_data.setdefault(key, {})
            if col == "1":
                v = _to_int(val)
                if v:
                    entry["ifindex"] = v
            elif col == "2":
                mac = _mac_hex(val)
                if mac:
                    entry["mac"] = mac
            elif col == "3":
                entry["ip"] = str(val)
            elif col == "4":
                v = _to_int(val)
                if v:
                    entry["type"] = v

        results: List[ArpEntry] = []
        for key, entry in arp_data.items():
            if entry.get("type") == 2:  # invalid
                continue
            mac = entry.get("mac")
            ip = entry.get("ip")
            ifindex = entry.get("ifindex", 0)
            if mac and ip:
                results.append(
                    ArpEntry(ip_address=ip, mac_address=mac, if_index=ifindex)
                )

        return results

    async def scan_lldp_neighbors(self) -> List[NeighborEntry]:
        """Walk LLDP-MIB::lldpRemTable (1.0.8802.1.1.2.1.4.1)."""
        LLDP_REM_TABLE = "1.0.8802.1.1.2.1.4.1"
        raw = await self._walk_oid(LLDP_REM_TABLE)

        base = "1.0.8802.1.1.2.1.4.1.1."
        lldp_data: Dict[str, Dict[str, Any]] = {}
        for oid_str, val in raw:
            if not oid_str.startswith(base):
                continue
            remainder = oid_str[len(base) :]
            parts = remainder.split(".", 3)
            if len(parts) < 4:
                continue
            col, time_mark, local_port, remote_index = (
                parts[0],
                parts[1],
                parts[2],
                parts[3],
            )
            key = f"{time_mark}.{local_port}.{remote_index}"
            entry = lldp_data.setdefault(
                key, {"local_port": local_port, "remote_index": remote_index}
            )
            if col == "5":  # lldpRemChassisId
                chassis = _mac_hex(val)
                if chassis is None:
                    chassis = str(val)
                entry["chassis_id"] = chassis
            elif col == "7":
                entry["port_id"] = str(val)
            elif col == "9":
                entry["sys_name"] = str(val)
            elif col == "10":  # lldpRemSysDesc
                entry["sys_desc"] = _octets_text(val)

        results: List[NeighborEntry] = []
        for key, entry in lldp_data.items():
            chassis = entry.get("chassis_id", "")
            port_id = entry.get("port_id", "")
            if not chassis and not port_id:
                continue
            try:
                local_port_int = int(entry.get("local_port", 0))
                remote_index_int = int(entry.get("remote_index", 0))
            except ValueError:
                continue
            results.append(
                NeighborEntry(
                    local_port_num=local_port_int,
                    remote_index=remote_index_int,
                    chassis_id=chassis,
                    port_id=port_id,
                    system_name=entry.get("sys_name"),
                    system_description=entry.get("sys_desc"),
                )
            )

        return results

    # ------------------------------------------------------------------
    # Async probe
    # ------------------------------------------------------------------

    async def _probe(self) -> bool:
        """GET sysDescr.0 (1.3.6.1.2.1.1.1.0) to check reachability."""
        from pysnmp.hlapi.asyncio import (
            SnmpEngine,
            ContextData,
            ObjectType,
            ObjectIdentity,
            get_cmd,
        )

        engine = SnmpEngine()
        try:
            transport = await self._make_transport()
            error_indication, error_status, _, _ = await get_cmd(
                engine,
                self._make_auth_data(),
                transport,
                ContextData(),
                ObjectType(ObjectIdentity("1.3.6.1.2.1.1.1.0")),
            )
            if error_indication:
                logger.info("SNMP probe failed for %s: %s", self.host, error_indication)
                return False
            if error_status:
                logger.info(
                    "SNMP probe error_status for %s: %s", self.host, error_status
                )
                return False
            return True
        except Exception as exc:  # noqa: BLE001
            logger.info("SNMP probe exception for %s: %s", self.host, exc)
            return False
        finally:
            try:
                engine.close_dispatcher()
            except Exception:  # noqa: BLE001
                pass

    # ------------------------------------------------------------------
    # sysDescr: model and firmware version (best effort)
    # ------------------------------------------------------------------

    async def _get_sys_descr(self) -> Optional[str]:
        """GET sysDescr.0 (1.3.6.1.2.1.1.1.0); return the text or None."""
        from pysnmp.hlapi.asyncio import (
            SnmpEngine,
            ContextData,
            ObjectType,
            ObjectIdentity,
            get_cmd,
        )

        engine = SnmpEngine()
        try:
            transport = await self._make_transport()
            error_indication, error_status, _, var_binds = await get_cmd(
                engine,
                self._make_auth_data(),
                transport,
                ContextData(),
                ObjectType(ObjectIdentity("1.3.6.1.2.1.1.1.0")),
            )
            if error_indication or error_status or not var_binds:
                return None
            value = var_binds[0][1]
            if type(value).__name__ in ("NoSuchObject", "NoSuchInstance"):
                return None
            try:
                text = bytes(value.asOctets()).decode("utf-8", errors="replace")
            except Exception:  # noqa: BLE001 - not an OctetString
                text = str(value)
            return text.strip() or None
        except Exception as exc:  # noqa: BLE001
            logger.info("SNMP sysDescr read failed for %s: %s", self.host, exc)
            return None
        finally:
            try:
                engine.close_dispatcher()
            except Exception:  # noqa: BLE001
                pass

    def get_device_info(self) -> Dict:
        """Model and firmware version parsed from sysDescr, plus the raw text.

        Stateless (one SNMP GET), so the scan loop can call it after scan().
        """
        descr = _run_async(self._get_sys_descr())
        if not descr:
            return {}
        model, version = parse_sys_descr(descr)
        return {"model": model, "version": version, "sys_descr": descr[:1024]}

    # ------------------------------------------------------------------
    # Synchronous BaseScanner interface
    # ------------------------------------------------------------------

    def connect(self) -> bool:
        """Probe reachability. Returns True on success, False on timeout/auth error."""
        reachable = _run_async(self._probe())
        self._reachable = reachable
        return reachable

    def disconnect(self) -> None:
        """No-op: each SNMP operation owns its own transport lifecycle."""
        pass

    def get_mac_address_table(self) -> List[Dict]:
        if not self._reachable:
            return []
        entries = _run_async(self.scan_mac_address_table())
        self._mac_entries = entries
        return [
            {"mac_address": e.mac_address, "port": e.port, "vlan": e.vlan}
            for e in entries
        ]

    def get_arp_table(self) -> List[Dict]:
        if not self._reachable:
            return []
        entries = _run_async(self.scan_arp_table())
        self._arp_entries = entries
        return [
            {"ip_address": e.ip_address, "mac_address": e.mac_address} for e in entries
        ]

    def get_lldp_neighbors(self) -> List[Dict]:
        if not self._reachable:
            return []
        entries = _run_async(self.scan_lldp_neighbors())
        self._neighbor_entries = entries
        return [_neighbor_dict(e) for e in entries]

    def get_port_entries(self) -> List[PortEntry]:
        """Synchronous: poll IF-MIB for per-port PortEntry list."""
        if not self._reachable:
            return []
        ports = _run_async(self.scan_ports())
        self._port_entries = ports
        return ports

    def scan(self) -> List[Dict]:
        """Full SNMP scan: probe -> ports, MAC, ARP, LLDP in parallel.

        Overrides BaseScanner.scan() so all four async walks run in a single
        asyncio.run() invocation.

        Raises:
            ScannerError: the reachability probe failed. The scan loop marks
                the switch offline instead of reporting an empty success.
        """
        self._last_neighbors: List[Dict] = []
        self._last_arp_count: Optional[int] = None

        async def _full_scan():
            if not await self._probe():
                logger.warning("SNMP probe failed for %s; skipping scan", self.host)
                return None
            ports, macs, arps, lldps = await asyncio.gather(
                self.scan_ports(),
                self.scan_mac_address_table(),
                self.scan_arp_table(),
                self.scan_lldp_neighbors(),
            )
            return ports, macs, arps, lldps

        result = _run_async(_full_scan())
        if result is None:
            self._reachable = False
            raise ScannerError(
                f"SNMP probe failed for {self.host} (timeout or wrong "
                f"credentials; see the backend log)"
            )
        ports, macs, arps, lldps = result

        self._port_entries = ports
        self._mac_entries = macs
        self._arp_entries = arps
        self._last_arp_count = len(arps)
        self._neighbor_entries = lldps
        self._reachable = True

        self._last_neighbors = [_neighbor_dict(e) for e in lldps]

        arp_by_mac = {e.mac_address: e.ip_address for e in arps}
        devices: List[Dict] = []
        for mac_entry in macs:
            mac = mac_entry.mac_address
            devices.append(
                {
                    "mac_address": mac,
                    "ip_address": arp_by_mac.get(mac),
                    "port": mac_entry.port,
                    "vlan": mac_entry.vlan,
                }
            )

        logger.info(
            "SNMPScanner: %s -> %d ports, %d MACs, %d ARP, %d LLDP",
            self.host,
            len(ports),
            len(macs),
            len(arps),
            len(lldps),
        )
        return devices
