"""Best-effort model and software version parsing from free-text descriptions.

The same text shows up in two places:

* SNMP ``sysDescr.0`` (1.3.6.1.2.1.1.1.0) of a switch polled over SNMP.
* The LLDP "System Description" TLV a neighbour advertises (most network
  operating systems send their sysDescr there unchanged).

Every vendor writes this string differently, so the parser tries a few
known shapes and then a generic "Version X" match. It never raises; a
string it cannot read gives ``(None, None)``. Callers keep the raw text
next to the parsed values, so nothing is lost when a guess is wrong.
"""

from __future__ import annotations

import re
from typing import Any, List, Optional, Tuple

# Values a vendor parser uses for "not found". Treated as missing.
_PLACEHOLDERS = {"", "unknown", "n/a", "none", "-"}

# HPE AOS-S / ProCurve and AOS-CX firmware: WC.16.10.0009, FL.10.06.0001,
# K.15.18.0013, H.10.83.
_ARUBA_FW = r"[A-Z]{1,2}\.\d{2}\.\d{2}(?:\.\d{4})?"

# Longest value stored, so a runaway description cannot fill the column.
_MAX_LEN = 255


def clean(value: Optional[str]) -> Optional[str]:
    """Strip a parsed value; return None for empty strings and placeholders."""
    if value is None:
        return None
    text = " ".join(str(value).split())
    if text.lower() in _PLACEHOLDERS:
        return None
    return text[:_MAX_LEN]


def parse_sys_descr(descr: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    """Return ``(model, version)`` parsed from a sysDescr or LLDP description.

    Either value may be None. Known shapes:

    * Cisco IOS / IOS-XE / NX-OS: ``... C2960X Software (...), Version 15.2(7)E2, ...``
    * Juniper: ``Juniper Networks, Inc. ex2300-24p Ethernet Switch, kernel JUNOS 20.4R3-S2.6, ...``
    * HPE AOS-S / ProCurve: ``Aruba JL256A 2930F-48G-PoE+-4SFP+ Switch, revision WC.16.10.0009, ...``
    * HPE AOS-CX: ``Aruba JL658A 6300M 24SR5 CL6 PoE 4SFP56 Swch FL.10.06.0001``
    * HPE Comware: ``... Software Version 7.1.070, Release 3208P08`` + model line
    * Dell OS10: ``OS Version: 10.5.1.0`` + ``System Type: S4148F-ON``
    * Extreme EXOS: ``ExtremeXOS (X440G2-48p-10G4) version 30.2.1.8 ...``
    * Nokia SR Linux: ``SRLinux-v23.10.1-218-ga3fc1bea5a 7220 IXR-D2L Copyright ...``
    * SONiC: ``SONiC Software Version: SONiC.4.0.0 - HwSku: Accton-AS7326-56X - ...``
    """
    if not descr:
        return None, None
    text = str(descr).replace("\r", "\n")
    flat = " ".join(text.split())
    if not flat:
        return None, None

    for parser in (
        _parse_sonic,
        _parse_srlinux,
        _parse_dell_os10,
        _parse_extreme,
        _parse_juniper,
        _parse_aruba,
        _parse_comware,
        _parse_cisco,
    ):
        result = parser(text, flat)
        if result is not None:
            model, version = result
            return clean(model), clean(version)

    match = re.search(r"\b[Vv]ersion[:\s]+v?(\d[\w.()\-]*)", flat)
    if match:
        return None, clean(match.group(1).rstrip(".,"))
    return None, None


def apply_device_info(switch: Any, info: Any) -> bool:
    """Store hostname / model / version / sys_descr from get_device_info().

    Only values the scanner actually found are written: a missing value or
    a placeholder such as "unknown" keeps what is stored, so one partial
    read does not blank a column. Returns True when ``info`` was usable.
    """
    if not isinstance(info, dict) or not info:
        return False
    for field in ("hostname", "model", "version"):
        value = clean(info.get(field))
        if value is not None:
            setattr(switch, field, value)
    descr = info.get("sys_descr")
    if isinstance(descr, str) and descr.strip():
        switch.sys_descr = descr.strip()[:1024]
    return True


def apply_med_os_versions(db: Any, neighbours: List[dict]) -> int:
    """Fill ``Device.os_version`` from LLDP-MED inventory software revisions.

    Passive only: the value comes from what an end device advertises over
    LLDP-MED to the switch. The neighbour's chassis MAC must match the
    device's MAC. Returns the number of devices updated.
    """
    from netmapper.database import Device

    by_mac: dict = {}
    for n in neighbours or []:
        if not isinstance(n, dict):
            continue
        revision = clean(n.get("med_software_revision"))
        mac = normalize_mac(n.get("neighbor_chassis_mac"))
        if revision and mac:
            by_mac[mac] = revision
    if not by_mac:
        return 0
    updated = 0
    for device in db.query(Device).filter(Device.mac_address.in_(list(by_mac))):
        revision = by_mac[device.mac_address]
        if device.os_version != revision:
            device.os_version = revision
            updated += 1
    return updated


def normalize_mac(value: Any) -> Optional[str]:
    """``aa:bb:cc:dd:ee:ff`` from any common MAC notation, or None."""
    if not isinstance(value, str):
        return None
    raw = re.sub(r"[^0-9a-fA-F]", "", value).lower()
    if len(raw) != 12:
        return None
    return ":".join(raw[i : i + 2] for i in range(0, 12, 2))


def parse_aos_switch_info(output: str) -> dict:
    """Parse ``show system`` + ``show modules`` from HPE AOS-S / ProCurve.

    Shared by the Aruba AOS-Switch and HP ProCurve scanners (same CLI).
    Example lines:
        System Name        : core-sw-01
        Software revision  : WC.16.10.0009        Base MAC Addr      : 70106f-c0ffee
        Chassis: 2930F-48G-PoE+-4SFP+ JL256A        Serial Number:   CN80HKW0Q8
    """
    text = output or ""
    name = re.search(r"System Name\s*:\s*(.+?)\s*$", text, re.MULTILINE)
    version = re.search(r"Software revision\s*:\s*(\S+)", text)
    model = re.search(r"Chassis:\s*(.+?)(?:\s{2,}|\s+Serial|\s*$)", text, re.MULTILINE)
    return {
        "hostname": clean(name.group(1)) if name else None,
        "model": clean(model.group(1)) if model else None,
        "version": clean(version.group(1)) if version else None,
    }


def _parse_sonic(text: str, flat: str) -> Optional[Tuple[Optional[str], Optional[str]]]:
    if "SONiC" not in flat:
        return None
    version = re.search(r"SONiC Software Version:\s*(\S+)", flat)
    sku = re.search(r"HwSku:\s*(\S+)", flat)
    if not version and not sku:
        return None
    return (sku.group(1) if sku else None), (version.group(1) if version else None)


def _parse_srlinux(
    text: str, flat: str
) -> Optional[Tuple[Optional[str], Optional[str]]]:
    match = re.search(r"SRLinux-(v[\w.\-]+)(?:\s+(.*?)\s+Copyright)?", flat)
    if not match:
        return None
    return match.group(2), match.group(1)


def _parse_dell_os10(
    text: str, flat: str
) -> Optional[Tuple[Optional[str], Optional[str]]]:
    version = re.search(r"OS Version:\s*([\w.\-]+?)\.?(?:\s|$)", flat)
    if not version:
        return None
    model = re.search(r"System Type:\s*(\S+)", flat)
    return (model.group(1).rstrip(".") if model else None), version.group(1)


def _parse_extreme(
    text: str, flat: str
) -> Optional[Tuple[Optional[str], Optional[str]]]:
    match = re.search(r"ExtremeXOS\s*(?:\(([^)]+)\))?\s+version\s+(\S+)", flat)
    if not match:
        return None
    return match.group(1), match.group(2)


def _parse_juniper(
    text: str, flat: str
) -> Optional[Tuple[Optional[str], Optional[str]]]:
    if "Juniper" not in flat and "JUNOS" not in flat:
        return None
    model = re.search(r"Juniper Networks, Inc\.\s+(\S+)", flat)
    version = re.search(r"JUNOS\s+([\w.\-]+?),?(?:\s|$)", flat)
    if not model and not version:
        return None
    return (
        model.group(1) if model else None,
        version.group(1).rstrip(",") if version else None,
    )


def _parse_aruba(text: str, flat: str) -> Optional[Tuple[Optional[str], Optional[str]]]:
    # AOS-S / ProCurve: "<vendor> <model words>, revision <fw>, ROM ..."
    match = re.search(
        r"^(?:Aruba|HPE?|ProCurve|Hewlett[- ]Packard)\s+(.+?),\s*revision\s+(\S+?),",
        flat,
    )
    if match:
        return match.group(1), match.group(2)
    # AOS-CX: "<vendor> <model words> <fw>" with the firmware as last word.
    match = re.search(
        rf"^(?:Aruba|HPE?)\s+(.+?)\s+({_ARUBA_FW})$",
        flat,
    )
    if match:
        return match.group(1), match.group(2)
    return None


def _parse_comware(
    text: str, flat: str
) -> Optional[Tuple[Optional[str], Optional[str]]]:
    if "Comware" not in flat:
        return None
    version = re.search(r"Version\s+([\d.]+)(?:,\s*(?:Release|ESS)\s+(\w+))?", flat)
    model = None
    for line in text.split("\n"):
        line = line.strip()
        if (
            line
            and "Comware" not in line
            and "Copyright" not in line
            and re.match(r"^(?:HPE?|H3C)\s+\S+", line)
        ):
            model = re.sub(r"^(?:HPE?|H3C)\s+", "", line)
            break
    ver = None
    if version:
        ver = version.group(1)
        if version.group(2):
            ver = f"{ver} Release {version.group(2)}"
    return model, ver


def _parse_cisco(text: str, flat: str) -> Optional[Tuple[Optional[str], Optional[str]]]:
    if "Cisco" not in flat and "cisco" not in flat:
        return None
    version = re.search(r"Version\s+([\w.()\-:]+?),?(?:\s|$)", flat)
    model = None
    # "C2960X Software (C2960X-UNIVERSALK9-M)" -> C2960X. Only a single
    # code-like word counts; "Catalyst L3 Switch Software" is not a model.
    code = re.search(r",\s*([A-Za-z0-9\-_]*\d[A-Za-z0-9\-_]*)\s+Software\s+\(", flat)
    if code:
        model = code.group(1)
    else:
        nxos = re.search(r"NX-OS\(tm\)\s+(\S+?),", flat)
        if nxos:
            model = nxos.group(1)
    if not version and not model:
        return None
    return model, version.group(1).rstrip(",") if version else None
