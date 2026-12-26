"""
Mock Scanner Plugin

A test scanner that returns fake data for testing without real switches.
Useful for:
- Testing the scanner architecture
- CI/CD pipelines
- Development without hardware
- Demonstrating NETMapper features
"""

import logging
import random
from typing import List, Dict
from .base_scanner import BaseScanner

logger = logging.getLogger(__name__)

# Firmware version the mock switches report (get_device_info and LLDP).
MOCK_SWITCH_VERSION = "1.0.0-mock"

# Curated pool of real IEEE OUI prefixes so the mock scanners produce
# a lifelike vendor distribution instead of one giant "Unknown" bar. The
# pool is roughly proportional to what a mid-size enterprise sees: ~50%
# workstations and laptops (Dell / HP / Microsoft / Apple), ~15% IP phones and
# cameras, ~15% printers, ~10% network gear, ~10% mobile / IoT / misc.
# Each entry is a 24-bit IEEE-assigned prefix (lowercase, colon-separated).
# This pool is demo data only, so it leaves out vendors from China, Russia,
# Iran and North Korea. Real scans are not filtered: the OUI lookup and the
# classifier hints still name every vendor, Chinese vendors included.
# When NETMapper's OUI lookup runs against these prefixes it produces the
# manufacturer string in `device.vendor` / `device.vendor_label`.
_REAL_OUI_POOL = [
    # Workstations / laptops (weighted ~50%)
    "00:14:22",  # Dell
    "00:1d:09",  # Dell
    "18:66:da",  # Dell
    "ec:f4:bb",  # Dell
    "00:1f:29",  # HP (HPE)
    "9c:8e:99",  # HPE / HP
    "a0:1d:48",  # HPE
    "78:48:59",  # HP
    "70:f8:ae",  # Microsoft
    "20:16:42",  # Microsoft
    "00:1c:b3",  # Apple
    "f0:18:98",  # Apple
    "88:66:5a",  # Apple
    "a4:5e:60",  # Apple
    # IP phones / video conferencing (~10%)
    "00:04:f2",  # Polycom
    "00:1b:4f",  # Avaya
    "00:0e:08",  # Cisco SPA / Linksys
    # IP cameras / IoT (~10%)
    "00:40:8c",  # Axis Communications
    "b8:a4:4f",  # Axis Communications
    "00:04:63",  # Bosch Security Systems
    "b8:27:eb",  # Raspberry Pi Foundation
    "dc:a6:32",  # Raspberry Pi Trading
    # Printers (~10%)
    "00:00:85",  # Canon
    "00:80:77",  # Brother
    "00:26:73",  # Ricoh
    "00:00:aa",  # Xerox
    # Network gear (~5%) - shown when the scanner sees its own uplinks
    "00:1a:6d",  # Cisco Systems
    "00:23:5d",  # Cisco Systems
    "00:0b:be",  # Cisco Systems
    # Mobile / misc (~5%)
    "5c:0a:5b",  # Samsung
    "38:0b:40",  # Samsung
    "00:01:4a",  # Sony
]


def _random_real_mac() -> str:
    """Generate a MAC whose OUI prefix is a real IEEE assignment.

    Picks a 24-bit prefix from the curated pool above and appends three
    random bytes to form a full 48-bit MAC. The result is lowercase and
    colon-separated to match the format the rest of the codebase emits
    and the OUI lookup table expects.
    """
    prefix = random.choice(_REAL_OUI_POOL)
    nic_bytes = [random.randint(0x00, 0xFF) for _ in range(3)]
    return prefix + ":" + ":".join(f"{b:02x}" for b in nic_bytes)


# Hostname pool keyed by the OUI prefix family. These match
# the `_HOSTNAME_OS_HINTS` regexes in `backend/classification.py`, so when
# the classifier sees the MAC's vendor AND the device's hostname agreeing,
# it gets two signals and assigns a confident os_family (Windows / macOS /
# Linux / etc.) instead of defaulting to "unknown". The hostname is just
# decoration - it lives on `device.hostname` and the classifier reads it.
#
# Each tuple is (oui_prefix, list of hostname templates). Each template
# uses {n} for a random 2-digit suffix so two scans don't collide on the
# same hostname for the same MAC.
_HOSTNAME_POOL: dict[str, list[str]] = {
    # Workstations / laptops -> Windows
    "00:14:22": ["dell-laptop-{n}", "dell-pc-{n}", "dell-desktop-{n}"],
    "00:1d:09": ["dell-laptop-{n}", "dell-pc-{n}"],
    "18:66:da": ["dell-workstation-{n}", "dell-pc-{n}"],
    "ec:f4:bb": ["dell-laptop-{n}", "dell-pc-{n}"],
    "00:1f:29": ["hp-laptop-{n}", "hp-pc-{n}", "hp-desktop-{n}"],
    "9c:8e:99": ["hpe-server-{n}", "hp-laptop-{n}"],
    "a0:1d:48": ["hpe-server-{n}", "hp-pc-{n}"],
    "78:48:59": ["hp-pc-{n}", "hp-laptop-{n}"],
    "70:f8:ae": ["surface-laptop-{n}", "surface-pro-{n}"],
    "20:16:42": ["surface-laptop-{n}", "surface-book-{n}"],
    # Apple -> macOS / iOS
    "00:1c:b3": ["macbook-{n}", "imac-{n}"],
    "f0:18:98": ["macbook-pro-{n}", "iphone-{n}"],
    "88:66:5a": ["iphone-{n}", "ipad-{n}"],
    "a4:5e:60": ["macbook-air-{n}", "macmini-{n}"],
    # VoIP phones
    "00:04:f2": ["polycom-phone-{n}"],
    "00:1b:4f": ["avaya-phone-{n}"],
    "00:0e:08": ["cisco-phone-{n}"],
    # Cameras / IoT
    "00:40:8c": ["axis-cam-{n}", "ipcam-axis-{n}"],
    "b8:a4:4f": ["axis-cam-{n}", "axis-door-{n}"],
    "00:04:63": ["bosch-cam-{n}", "nvr-bosch-{n}"],
    "b8:27:eb": ["raspberry-pi-{n}", "rpi-{n}"],
    "dc:a6:32": ["raspberry-pi-{n}", "rpi-iot-{n}"],
    # Printers
    "00:00:85": ["canon-printer-{n}", "mfp-canon-{n}"],
    "00:80:77": ["brother-printer-{n}"],
    "00:26:73": ["ricoh-printer-{n}", "mfp-ricoh-{n}"],
    "00:00:aa": ["xerox-printer-{n}", "mfp-xerox-{n}"],
    # Network gear
    "00:1a:6d": ["core-sw-{n}", "dist-sw-{n}", "ap-{n}"],
    "00:23:5d": ["edge-sw-{n}", "ap-{n}"],
    "00:0b:be": ["wap-{n}", "core-sw-{n}"],
    # Mobile / misc -> Android
    "5c:0a:5b": ["galaxy-{n}", "android-{n}"],
    "38:0b:40": ["galaxy-tab-{n}", "android-{n}"],
    "00:01:4a": ["sony-tv-{n}", "smart-tv-{n}"],
}


def _hostname_for(mac: str) -> str | None:
    """Pick a realistic hostname template that matches the MAC's OUI.

    Returns None for OUIs that don't have a template registered, so the
    caller knows to leave the hostname empty rather than make one up.
    """
    prefix = mac[:8].lower()
    templates = _HOSTNAME_POOL.get(prefix)
    if not templates:
        return None
    return random.choice(templates).format(n=random.randint(1, 99))


class MockScanner(BaseScanner):
    """
    Mock scanner plugin that generates fake device data for testing.

    This scanner simulates a real switch without requiring actual hardware.
    """

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        # _last_devices holds the same list returned by get_mac_address_table.
        # Subclasses that mutate device["port"] in place are reflected here, so
        # get_interface_details can emit interfaces whose keys actually match
        # the ports returned by get_mac_address_table.
        self._last_devices: List[Dict] = []

    def connect(self) -> bool:
        """
        Simulate connection to a switch.

        Returns:
            Always returns True
        """
        logger.info(f"🔌 [MOCK] Simulating connection to {self.host}...")
        logger.info(f"✅ [MOCK] Connected successfully to {self.host}")
        return True

    def disconnect(self) -> None:
        """Simulate disconnection."""
        logger.info(f"🔌 [MOCK] Disconnected from {self.host}")

    def get_device_info(self) -> Dict:
        """Fixed model and firmware, so the mock lab fills those columns.

        No hostname: the switch keeps the name the operator gave it.
        """
        return {
            "hostname": None,
            "model": "NETMapper mock switch",
            "version": MOCK_SWITCH_VERSION,
        }

    def get_mac_address_table(self) -> List[Dict]:
        """
        Generate fake MAC address table entries.

        Returns:
            List of fake MAC entries
        """
        logger.info("📡 [MOCK] Generating fake MAC address table...")

        # Generate 5-10 random fake devices
        num_devices = random.randint(5, 10)
        devices = []

        for i in range(num_devices):
            # Real OUI prefix + random NIC bytes so vendor lookup hits.
            mac = _random_real_mac()

            # Generate fake port and VLAN
            port = f"GigabitEthernet1/0/{random.randint(1, 24)}"
            vlan = str(random.randint(1, 100))

            # Give the device a hostname that matches its
            # OUI family so the classifier has TWO agreeing signals
            # (vendor + hostname) and assigns a confident os_family
            # rather than defaulting to "unknown".
            hostname = _hostname_for(mac)

            devices.append(
                {
                    "mac_address": mac,
                    "port": port,
                    "vlan": vlan,
                    "hostname": hostname,
                }
            )
            logger.debug(
                f"  📌 [MOCK] MAC: {mac}, VLAN: {vlan}, Port: {port}, "
                f"hostname={hostname}"
            )

        logger.info(f"✅ [MOCK] Generated {len(devices)} fake MAC addresses")
        self._last_devices = devices
        return devices

    def get_interface_details(self) -> Dict[str, Dict]:
        """Generate fake interface details for ports returned by the last MAC
        table call. If ``get_mac_address_table`` hasn't been called yet,
        returns an empty dict (matching the base-class contract for scanners
        that have nothing to report)."""
        logger.info("📡 [MOCK] Generating fake interface details...")
        interfaces: Dict[str, Dict] = {}
        for device in self._last_devices:
            port = device.get("port")
            if not port or port in interfaces:
                continue
            interfaces[port] = {
                "status": random.choice(["up", "up", "up", "down"]),
                "speed": random.choice(["100", "1000", "10000"]),
                "duplex": "full",
                "description": f"Mock interface {port}",
            }
        logger.info(f"✅ [MOCK] Generated details for {len(interfaces)} interfaces")
        return interfaces

    def get_arp_table(self) -> List[Dict]:
        """
        Generate fake ARP table entries.

        A real switch's ARP table maps the IPs of hosts it can reach to their
        MACs, and ``BaseScanner.scan`` joins it to the MAC table on the MAC.
        So the mock answers for the MACs of the last MAC table it generated,
        with private IPs in the switch's own /24 (a 10.20.1.10 switch gives
        10.20.1.x hosts). Before this, the mock invented unrelated MACs, the
        join never matched and every mock device had an empty IP Address.

        Returns:
            List of fake ARP entries
        """
        logger.info("📡 [MOCK] Generating fake ARP table...")

        if self._last_devices:
            arp_entries = self._arp_for_last_devices()
            logger.info(f"✅ [MOCK] Generated {len(arp_entries)} fake ARP entries")
            return arp_entries

        # No MAC table yet: generate 3-5 random IP to MAC mappings
        num_entries = random.randint(3, 5)
        arp_entries = []

        for i in range(num_entries):
            # Real OUI prefix + random NIC bytes so vendor lookup hits.
            mac = _random_real_mac()

            # Generate random IP in 192.168.1.x range
            ip = f"192.168.1.{random.randint(10, 250)}"

            arp_entries.append(
                {
                    "ip_address": ip,
                    "mac_address": mac,
                }
            )
            logger.debug(f"  📌 [MOCK] IP: {ip} -> MAC: {mac}")

        logger.info(f"✅ [MOCK] Generated {len(arp_entries)} fake ARP entries")
        return arp_entries

    def _host_subnet_prefix(self) -> tuple[str, int | None]:
        """Return the switch's /24 prefix ("10.20.1") and its own last octet.

        A switch host that is not a private IPv4 address falls back to the
        old 192.168.1.x demo range, so the mock never invents addresses in
        someone else's public space.
        """
        octets = str(self.host or "").strip().split(".")
        if len(octets) == 4 and all(o.isdigit() and int(o) <= 255 for o in octets):
            a, b, c, d = (int(o) for o in octets)
            private = a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)
            if private:
                return f"{a}.{b}.{c}", d
        return "192.168.1", None

    def _arp_for_last_devices(self) -> List[Dict]:
        """One ARP entry per MAC of the last MAC table, in the switch's /24.

        Host numbers start at .20, so they stay clear of the .1 gateway and
        the .10/.11 access switches of the mock lab, and they never repeat
        the switch's own address.
        """
        prefix, own = self._host_subnet_prefix()
        pool = [n for n in range(20, 255) if n != own]
        hosts = random.sample(pool, k=min(len(self._last_devices), len(pool)))
        arp_entries = []
        for device, host_no in zip(self._last_devices, hosts):
            ip = f"{prefix}.{host_no}"
            arp_entries.append({"ip_address": ip, "mac_address": device["mac_address"]})
            logger.debug(f"  📌 [MOCK] IP: {ip} -> MAC: {device['mac_address']}")
        return arp_entries

    def get_lldp_neighbors(self) -> List[Dict]:
        """Return a consistent lab topology so the graph is not empty.

        Without this, every mock scanner fell through to the base class, which
        logs "not implemented" and returns nothing, so anyone evaluating
        NETMapper with the mock scanners saw a Topology page of disconnected
        boxes and no edges. The headline feature looked broken.

        The shape is derived from the switch's own address rather than being
        random, so repeated scans produce the same graph instead of a new one
        every time:

          * ``.1`` in any subnet is that subnet's upstream. It uplinks to the
            core at ``x.y.0.1`` unless it IS the core.
          * anything else uplinks to the ``.1`` of its own subnet.

        A lab built as 10.x.0.1 core, 10.x.X.1 distribution and 10.x.X.n
        access therefore draws as a tree. Any other addressing still produces
        a sane single uplink per switch.
        """
        host = str(self.host or "").strip()
        octets = host.split(".")
        if len(octets) != 4 or not all(o.isdigit() for o in octets):
            logger.info("🔗 [MOCK] %s is not an IPv4 host; no neighbours", host)
            return []

        a, b, c, d = octets
        core = f"{a}.{b}.0.1"
        subnet_gw = f"{a}.{b}.{c}.1"

        if host == core:
            # The core has no uplink of its own in this lab.
            logger.info("🔗 [MOCK] %s is the lab core; no uplink", host)
            return []

        uplink = core if d == "1" else subnet_gw
        if uplink == host:
            return []

        neighbor = [
            {
                "local_port": "Uplink1",
                "neighbor_device": f"mock-{uplink.replace('.', '-')}",
                "neighbor_port": f"Downlink{d}",
                "neighbor_platform": "NETMapper mock lab",
                "neighbor_software_version": MOCK_SWITCH_VERSION,
                "neighbor_ip": uplink,
                "neighbor_capabilities": "Bridge,Router",
            }
        ]
        logger.info("🔗 [MOCK] %s uplinks to %s", host, uplink)
        return neighbor


class CiscoMockScanner(MockScanner):
    """Mock Cisco IOS scanner for testing"""

    def get_mac_address_table(self) -> List[Dict]:
        """Generate fake Cisco-style MAC entries"""
        logger.info("📡 [MOCK CISCO] Generating fake Cisco MAC table...")
        devices = super().get_mac_address_table()

        # Cisco uses different port naming
        for device in devices:
            device["port"] = f"FastEthernet0/{random.randint(1, 48)}"

        return devices


class ArubaMockScanner(MockScanner):
    """Mock Aruba AOS-CX scanner for testing"""

    def get_mac_address_table(self) -> List[Dict]:
        """Generate fake Aruba-style MAC entries"""
        logger.info("📡 [MOCK ARUBA] Generating fake Aruba MAC table...")
        devices = super().get_mac_address_table()

        # Aruba uses different port naming
        for device in devices:
            device["port"] = f"1/1/{random.randint(1, 48)}"

        return devices


class JuniperMockScanner(MockScanner):
    """Mock Juniper Junos scanner for testing"""

    def get_mac_address_table(self) -> List[Dict]:
        """Generate fake Juniper-style MAC entries"""
        logger.info("📡 [MOCK JUNIPER] Generating fake Juniper MAC table...")
        devices = super().get_mac_address_table()

        # Juniper uses different port naming
        for device in devices:
            device["port"] = f"ge-0/0/{random.randint(0, 47)}"

        return devices


class DellMockScanner(MockScanner):
    """Mock Dell OS10 scanner for testing"""

    def get_mac_address_table(self) -> List[Dict]:
        """Generate fake Dell-style MAC entries"""
        logger.info("📡 [MOCK DELL] Generating fake Dell OS10 MAC table...")
        devices = super().get_mac_address_table()

        # Dell uses different port naming
        for device in devices:
            device["port"] = f"ethernet1/1/{random.randint(1, 48)}"

        return devices


class ExtremeMockScanner(MockScanner):
    """Mock Extreme Networks EXOS scanner for testing"""

    def get_mac_address_table(self) -> List[Dict]:
        """Generate fake Extreme-style MAC entries"""
        logger.info("📡 [MOCK EXTREME] Generating fake Extreme EXOS MAC table...")
        devices = super().get_mac_address_table()

        # Extreme uses simple port numbers
        for device in devices:
            device["port"] = str(random.randint(1, 48))

        return devices


class CiscoNexusMockScanner(MockScanner):
    """Mock Cisco Nexus (NXOS) scanner for testing"""

    def get_mac_address_table(self) -> List[Dict]:
        """Generate fake Cisco Nexus-style MAC entries"""
        logger.info("📡 [MOCK NEXUS] Generating fake Cisco Nexus MAC table...")
        devices = super().get_mac_address_table()

        # Nexus uses Ethernet naming
        for device in devices:
            device["port"] = f"Ethernet1/{random.randint(1, 48)}"

        return devices


class HPProcurveMockScanner(MockScanner):
    """Mock HP Procurve scanner for testing"""

    def get_mac_address_table(self) -> List[Dict]:
        """Generate fake HP Procurve-style MAC entries"""
        logger.info("📡 [MOCK PROCURVE] Generating fake HP Procurve MAC table...")
        devices = super().get_mac_address_table()

        # Procurve uses simple port numbers or letter-number combos
        for device in devices:
            # Mix of old format (1, 2, 3) and new format (A1, A2, etc.)
            if random.choice([True, False]):
                device["port"] = str(random.randint(1, 48))
            else:
                device["port"] = (
                    f"{random.choice(['A', 'B', 'C'])}{random.randint(1, 24)}"
                )

        return devices
