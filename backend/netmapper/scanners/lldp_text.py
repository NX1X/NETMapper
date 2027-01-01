"""Shared helpers for LLDP neighbour output read over an SSH or Telnet CLI.

Most vendor CLIs print LLDP neighbour details as ``Key : value`` lines, one
block per neighbour. :func:`parse_key_value_blocks` reads that shape with a
per-vendor key map, and :func:`build_neighbor` turns one parsed block into
the neighbour dict that ``BaseScanner.get_lldp_neighbors`` documents.

Platform (model) and software version come from a best-effort parse of the
neighbour's LLDP system description (``firmware.parse_sys_descr``). When no
model can be read, the platform keeps the description text itself, so the
raw value is not lost. This is the same rule the SNMP and Comware scanners
use.

The parsers never raise on odd input: lines they do not know are skipped,
and a block without a name, chassis ID or port ID gives no neighbour.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Pattern

from netmapper.firmware import clean, normalize_mac, parse_sys_descr

logger = logging.getLogger(__name__)

# Fields a key map can point to. ``None`` in a key map means "known key,
# not stored": it ends a multi-line description and is otherwise skipped.
FIELDS = (
    "local_port",
    "chassis_id",
    "port_id",
    "port_descr",
    "system_name",
    "system_descr",
    "mgmt_address",
    "caps_enabled",
    "caps_supported",
)

# "Key : value" with an optional "- " bullet in front (EXOS). The key is the
# text up to the first colon, so values with colons (MACs, URLs, times) stay
# whole.
DEFAULT_KEY_RE = re.compile(r"^\s*(?:-\s+)?([A-Za-z][A-Za-z0-9 ()/_.\-]*?)\s*:\s?(.*)$")

# A line of dashes (optionally with "+" column marks) between blocks.
DASH_SEPARATOR_RE = re.compile(r"^\s*-{8,}[-+\s]*$")

_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")

# Chassis IDs in the notations switches print: aa:bb:cc:dd:ee:ff,
# aabb.ccdd.eeff, aabbcc-ddeeff, "aa bb cc dd ee ff" and aa-bb-cc-dd-ee-ff.
_MAC_LIKE_RE = re.compile(
    r"(?:(?:[0-9a-fA-F]{2}[:\- ]){5}[0-9a-fA-F]{2}"
    r"|[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}"
    r"|[0-9a-fA-F]{6}-[0-9a-fA-F]{6}"
    r"|[0-9a-fA-F]{12})"
)

# Interface and port names that are safe to put into a follow-up command
# (``show lldp neighbors interface <name>``). They come from the switch's
# own output, but are checked anyway.
SAFE_PORT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./:\-]*$")

# Upper bound for one LLDP read. netmiko's send_command default is 10
# seconds, which a long detail listing on a slow switch can pass.
LLDP_READ_TIMEOUT = 60


def first_ipv4(value: Optional[str]) -> Optional[str]:
    """The first IPv4 address in ``value``, or None."""
    if not value:
        return None
    for match in _IPV4_RE.finditer(value):
        parts = match.group(1).split(".")
        if all(0 <= int(p) <= 255 for p in parts):
            return match.group(1)
    return None


def is_mac_like(value: Optional[str]) -> bool:
    """True when ``value`` is a MAC address in a common notation."""
    return bool(value) and bool(_MAC_LIKE_RE.fullmatch(str(value).strip()))


def chassis_text(value: Optional[str]) -> Optional[str]:
    """A chassis ID for display: ``aa:bb:cc:dd:ee:ff`` for a MAC, else cleaned."""
    text = clean(value)
    if text and is_mac_like(text):
        return normalize_mac(text)
    return text


def build_neighbor(
    local_port: Optional[str],
    *,
    chassis_id: Optional[str] = None,
    port_id: Optional[str] = None,
    port_descr: Optional[str] = None,
    system_name: Optional[str] = None,
    system_descr: Optional[str] = None,
    mgmt_address: Optional[str] = None,
    caps_enabled: Optional[str] = None,
    caps_supported: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """One ``BaseScanner`` neighbour dict, or None when nothing identifies it.

    * ``neighbor_device``: the system name, else the chassis ID.
    * ``neighbor_port``: the remote port ID. When the port ID is only a
      number (an ifIndex, "locally assigned") or a MAC address and the
      neighbour also sends a port description, the description is used,
      because it usually holds the interface name that the far switch
      shows as its own local port.
    * ``neighbor_platform`` / ``neighbor_software_version``: best-effort
      parse of the system description; the platform falls back to the
      description text.
    * ``neighbor_ip``: the first IPv4 management address.
    * ``neighbor_capabilities``: enabled capabilities, else supported ones.
    """
    port = clean(local_port)
    if not port:
        return None
    name = clean(system_name)
    chassis = chassis_text(chassis_id)
    remote_port = clean(port_id)
    remote_descr = clean(port_descr)
    if remote_descr and (
        not remote_port or remote_port.isdigit() or is_mac_like(remote_port)
    ):
        remote_port = remote_descr
    if not (name or chassis or remote_port):
        return None
    descr = system_descr.strip() if isinstance(system_descr, str) else None
    model, version = parse_sys_descr(descr)
    chassis_mac = normalize_mac(chassis) if chassis and is_mac_like(chassis) else None
    return {
        "local_port": port,
        "neighbor_device": name or chassis,
        "neighbor_port": remote_port,
        "neighbor_platform": model or clean(descr),
        "neighbor_software_version": version,
        "neighbor_ip": first_ipv4(mgmt_address),
        "neighbor_capabilities": clean(caps_enabled) or clean(caps_supported),
        "neighbor_chassis_mac": chassis_mac,
    }


def neighbors_from_blocks(blocks: Iterable[Mapping[str, str]]) -> List[Dict]:
    """``build_neighbor`` for each parsed block; blocks without an ID drop out."""
    neighbors: List[Dict] = []
    for block in blocks:
        entry = build_neighbor(
            block.get("local_port"),
            **{k: block.get(k) for k in FIELDS if k != "local_port"},
        )
        if entry:
            neighbors.append(entry)
    return neighbors


def parse_key_value_blocks(
    output: Optional[str],
    keys: Mapping[str, Optional[str]],
    *,
    separator: Optional[Pattern] = DASH_SEPARATOR_RE,
    record_keys: Iterable[str] = ("chassis_id",),
    context_keys: Iterable[str] = (),
    multiline: Iterable[str] = ("system_descr",),
    key_re: Pattern = DEFAULT_KEY_RE,
) -> List[Dict[str, str]]:
    """Split ``Key : value`` output into one field dict per neighbour.

    Args:
        output: the raw command output. Empty output gives [].
        keys: lower-case key text (spaces collapsed) -> field name from
            :data:`FIELDS`, or None for a known key that is not stored.
        separator: a line that ends the current block and the current
            context (for example a row of dashes). None for no separator.
        record_keys: fields that start a new neighbour when they show up a
            second time in the current block (several neighbours on one
            port, or blocks without separators).
        context_keys: fields that stay valid for the following blocks until
            the same key shows up again or a separator ends them (the
            local port of an AOS-CX port section).
        multiline: fields whose value may go on over the next lines. Lines
            without a known key are added to it until a blank line or a
            known key.

    The first value of a field in a block wins, except the management
    address, where the first IPv4 address wins.
    """
    blocks: List[Dict[str, str]] = []
    if not output:
        return blocks
    record_set = set(record_keys)
    context_set = set(context_keys)
    multi_set = set(multiline)
    context: Dict[str, str] = {}
    record: Dict[str, str] = {}
    last_field: Optional[str] = None

    def flush() -> None:
        if record:
            blocks.append({**context, **record})

    for raw in str(output).replace("\r", "").split("\n"):
        if separator is not None and separator.match(raw):
            flush()
            record, context, last_field = {}, {}, None
            continue
        kv = key_re.match(raw)
        key = " ".join(kv.group(1).lower().split()) if kv else None
        if kv and key in keys:
            field = keys[key]
            value = kv.group(2).strip()
            if field is None:
                last_field = None
                continue
            if field in context_set:
                flush()
                record, context = {}, {field: value}
                last_field = field
                continue
            if field in record_set and field in record:
                flush()
                record = {}
            if field == "mgmt_address":
                if "mgmt_address" not in record and first_ipv4(value):
                    record[field] = value
            elif field not in record or not record[field]:
                record[field] = value
            last_field = field
            continue
        text = raw.strip()
        if last_field in multi_set:
            if not text:
                last_field = None
                continue
            current = record.get(last_field, "")
            record[last_field] = f"{current}\n{text}" if current else text
            continue
        if not text:
            last_field = None
    flush()
    return blocks


def run_lldp_command(connection: Any, command: str) -> str:
    """Run one LLDP command with the longer read timeout."""
    return str(connection.send_command(command, read_timeout=LLDP_READ_TIMEOUT))


# ---------------------------------------------------------------- AOS-S

# HPE AOS-S / ProCurve ``show lldp info remote-device <ports>`` detail keys.
AOS_SWITCH_KEYS: Dict[str, Optional[str]] = {
    "local port": "local_port",
    "chassisid": "chassis_id",
    "chassis id": "chassis_id",
    "portid": "port_id",
    "port id": "port_id",
    "portdescr": "port_descr",
    "port descr": "port_descr",
    "sysname": "system_name",
    "system name": "system_name",
    "system descr": "system_descr",
    "system description": "system_descr",
    "system capabilities enabled": "caps_enabled",
    "system capabilities supported": "caps_supported",
    "address": "mgmt_address",
    "chassistype": None,
    "chassis type": None,
    "porttype": None,
    "port type": None,
    "type": None,
    "remote management address": None,
    "poe plus information": None,
    "med information": None,
}

# "  1         | 00 1a 1e 00 11 22         25     25        sw-core-01"
_AOS_TABLE_ROW_RE = re.compile(r"^\s*(\S+)\s*\|\s*(.*)$")
_AOS_TABLE_REST_RE = re.compile(
    r"^((?:[0-9a-fA-F]{2}\s){5}[0-9a-fA-F]{2}|\S+)\s+(\S+)(?:\s+(\S+))?(?:\s+(.*))?$"
)

# Ports per detail command, so a large chassis does not build one very long
# command line.
AOS_PORTS_PER_COMMAND = 16


def parse_aos_switch_table(output: Optional[str]) -> List[Dict[str, str]]:
    """Rows of the AOS-S / ProCurve ``show lldp info remote-device`` table.

    Sample (HPE AOS-S documentation format):

        LLDP Remote Devices Information

         LocalPort | ChassisId                 PortId PortDescr SysName
         --------- + ------------------------- ------ --------- --------------
         1         | 00 1a 1e 00 11 22         25     25        sw-core-01
         A2        | 001a1e-001122             26     26        sw-core-01

    Each row gives local_port, chassis_id, port_id, port_descr and
    system_name (the last two may be missing).
    """
    rows: List[Dict[str, str]] = []
    for raw in (output or "").splitlines():
        match = _AOS_TABLE_ROW_RE.match(raw)
        if not match:
            continue
        port, rest = match.group(1), match.group(2).strip()
        if port.lower() == "localport" or port.startswith("-") or not rest:
            continue
        cols = _AOS_TABLE_REST_RE.match(rest)
        if not cols:
            continue
        rows.append(
            {
                "local_port": port,
                "chassis_id": cols.group(1),
                "port_id": cols.group(2),
                "port_descr": cols.group(3) or "",
                "system_name": (cols.group(4) or "").strip(),
            }
        )
    return rows


def parse_aos_switch_detail(output: Optional[str]) -> List[Dict]:
    """Neighbours from AOS-S / ProCurve ``show lldp info remote-device <ports>``.

    Sample (HPE AOS-S documentation format):

        LLDP Remote Device Information Detail

         Local Port   : 1
         ChassisType  : mac-address
         ChassisId    : 00 1a 1e 00 11 22
         PortType     : local
         PortId       : 25
         SysName      : sw-core-01
         System Descr : Aruba JL256A 2930F-48G-PoE+-4SFP+ Switch, revision
                        WC.16.10.0009, ROM WC.16.01.0008
         PortDescr    : 25

         System Capabilities Supported  : bridge, router
         System Capabilities Enabled    : bridge

         Remote Management Address
            Type    : ipv4
            Address : 10.0.0.2
        --------------------------------------------------------------------
         Local Port   : 2
         ...
    """
    blocks = parse_key_value_blocks(
        output,
        AOS_SWITCH_KEYS,
        record_keys=("local_port", "chassis_id"),
    )
    return neighbors_from_blocks(blocks)


def aos_switch_lldp_neighbors(connection: Any, host: str) -> List[Dict]:
    """LLDP neighbours of an AOS-S / ProCurve switch (shared by both scanners).

    1. ``show lldp info remote-device`` lists the ports that have a
       neighbour (one command).
    2. ``show lldp info remote-device <port-list>`` prints the detail
       blocks of those ports, at most :data:`AOS_PORTS_PER_COMMAND` ports
       per command.

    When the detail read gives nothing, the table rows are used, without
    system description and management address.
    """
    table = run_lldp_command(connection, "show lldp info remote-device")
    rows = parse_aos_switch_table(table)
    ports: List[str] = []
    for row in rows:
        port = row["local_port"]
        if SAFE_PORT_RE.match(port) and port not in ports:
            ports.append(port)
    neighbors: List[Dict] = []
    for i in range(0, len(ports), AOS_PORTS_PER_COMMAND):
        chunk = ",".join(ports[i : i + AOS_PORTS_PER_COMMAND])
        try:
            detail = run_lldp_command(
                connection, f"show lldp info remote-device {chunk}"
            )
        except Exception as e:  # noqa: BLE001 - fall back to the table rows
            logger.warning(f"LLDP detail read failed on {host} ({chunk}): {e}")
            continue
        neighbors.extend(parse_aos_switch_detail(detail))
    if not neighbors and rows:
        neighbors = neighbors_from_blocks(rows)
    return neighbors
