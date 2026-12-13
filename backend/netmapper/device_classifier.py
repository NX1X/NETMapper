"""Smart device categorisation helper.

``classify_device`` is a pure function: it takes lightweight signals
(vendor string, LLDP system description, open-port count) and returns
one of a fixed set of kind labels, or None when the classifier cannot
decide confidently.

Rules fire in priority order; first match wins.  Each rule is documented
with a one-line rationale comment.

Valid kind values (also exported as ``_VALID_DEVICE_KINDS``):
  workstation, server, printer, mobile, iot, network-equipment

The caller is responsible for persisting the result into
``Device.device_kind`` / ``Device.device_kind_classified_at``.  This
module has no ORM imports and no side-effects.
"""

from __future__ import annotations

import re
from typing import Optional

# ---------------------------------------------------------------------------
# Module-level constants
# ---------------------------------------------------------------------------

# The complete set of recognised kind values.  Any PATCH /devices/{id}/kind
# must validate against this set (422 if not in set or not None).
_VALID_DEVICE_KINDS: frozenset[str] = frozenset(
    {
        "workstation",
        "server",
        "printer",
        "mobile",
        "iot",
        "network-equipment",
    }
)

# ---------------------------------------------------------------------------
# Vendor-string regex patterns compiled once at module load.
# ---------------------------------------------------------------------------

# Network-equipment LLDP sys-desc keywords (applied to lldp_sys_descr).
_RE_LLDP_NET_EQUIPMENT = re.compile(r"switch|router|firewall", re.IGNORECASE)

# Printer vendors (OUI-derived vendor strings).
_RE_PRINTER_VENDOR = re.compile(
    r"HP.*Print|Brother|Canon|Epson|Xerox|Ricoh", re.IGNORECASE
)

# Mobile device vendors (applies ONLY when open_port_count <= 1).
_RE_MOBILE_VENDOR = re.compile(
    r"Apple|Samsung Electronics|LG Electronics|HTC|Motorola|OnePlus|Xiaomi",
    re.IGNORECASE,
)

# IoT / embedded device vendors.
_RE_IOT_VENDOR = re.compile(
    r"Raspberry Pi|Espressif|Texas Instruments|Particle|Nest|Ring|"
    r"Amazon Technologies|Belkin|TP-LINK",
    re.IGNORECASE,
)

# Vendors that should NOT be classified as servers (used in the server rule
# to avoid mis-classifying a printer or IoT device that happens to have
# many open ports).
_RE_NOT_SERVER_VENDOR = re.compile(
    r"HP.*Print|Brother|Canon|Epson|Xerox|Ricoh|"
    r"Apple|Samsung Electronics|LG Electronics|HTC|Motorola|OnePlus|Xiaomi|"
    r"Raspberry Pi|Espressif|Texas Instruments|Particle|Nest|Ring|"
    r"Amazon Technologies|Belkin|TP-LINK",
    re.IGNORECASE,
)

# Workstation vendors.
_RE_WORKSTATION_VENDOR = re.compile(
    r"Dell|Lenovo|Microsoft|Intel|VMware", re.IGNORECASE
)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def classify_device(
    *,
    vendor: Optional[str],
    lldp_sys_descr: Optional[str],
    open_port_count: int,
) -> Optional[str]:
    """Return the best-guess device kind for the given signals, or None.

    Args:
        vendor: OUI-derived manufacturer string (e.g. "Dell Inc.").
                May be None if the OUI lookup failed or the prefix is unknown.
        lldp_sys_descr: LLDP system description string captured during
                        discovery.  May be None when LLDP is not available.
        open_port_count: Number of TCP/UDP ports observed open on the device.
                         Pass 0 when no port data is available.

    Returns:
        One of "workstation" | "server" | "printer" | "mobile" | "iot" |
        "network-equipment", or None when no rule fires confidently.
    """
    # Rule 1: LLDP sys-desc contains "Switch", "Router", or "Firewall"
    # -> the device announced itself as network infrastructure.
    if lldp_sys_descr and _RE_LLDP_NET_EQUIPMENT.search(lldp_sys_descr):
        return "network-equipment"

    # Rule 2: Vendor matches a known printer OUI prefix.
    if vendor and _RE_PRINTER_VENDOR.search(vendor):
        return "printer"

    # Rule 3: Vendor matches a known mobile-device OUI prefix AND
    # the device has at most 1 open port (mobile phones don't run servers).
    if vendor and _RE_MOBILE_VENDOR.search(vendor) and open_port_count <= 1:
        return "mobile"

    # Rule 4: Vendor matches a known IoT / embedded-device OUI prefix.
    if vendor and _RE_IOT_VENDOR.search(vendor):
        return "iot"

    # Rule 5: Device has 5 or more open ports AND vendor is not in the
    # printer/mobile/iot exclusion list -> likely a server.
    if open_port_count >= 5:
        if not vendor or not _RE_NOT_SERVER_VENDOR.search(vendor):
            return "server"

    # Rule 6: Vendor matches a known workstation / endpoint OUI prefix.
    if vendor and _RE_WORKSTATION_VENDOR.search(vendor):
        return "workstation"

    # No rule fired; classifier is not confident enough to assign a kind.
    return None
