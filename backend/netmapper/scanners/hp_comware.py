"""
HP Comware Scanner Plugin

Scanner for HP Comware switches (A5120, 5900, etc.)

This module does not change paramiko.Transport._preferred_kex or
_preferred_keys. Those are CLASS attributes on paramiko.Transport, so a
change would leak into every paramiko connection in the process, and
modern devices (Nokia SR Linux, Cisco/Juniper with modern code, Aruba CX)
would reject a SHA1-only KEX list with
`IncompatiblePeer: no acceptable kex algorithm`.

Old Comware images that only offer SHA1 key exchange, `ssh-rsa` (SHA1)
host keys or DSA keys are not supported over SSH today. paramiko 5.0
removed SHA1 key exchange and `ssh-rsa` SHA1, and paramiko 4.0 removed
DSA. netmiko's `disabled_algorithms` can only remove algorithms, not add
them back.
"""

import re
import logging
from typing import List, Dict, Optional
from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoTimeoutException, NetmikoAuthenticationException

from netmapper.exceptions import SshAlgorithmError
from netmapper.firmware import clean, parse_sys_descr
from netmapper.ssh_host_keys import HostKeyError, open_netmiko

from .base_scanner import BaseScanner

logger = logging.getLogger(__name__)

# "LLDP neighbor-information of port 1[GigabitEthernet1/0/1]:"
_LLDP_BLOCK_RE = re.compile(r"LLDP neighbor-information of port\s+\d+\s*\[([^\]]+)\]")
# " System name         : Switch-02" (Comware pads every key before the colon)
_LLDP_FIELD_RE = re.compile(r"^\s*([A-Za-z][^:]*?)\s+:\s?(.*)$")
# Subtype suffixes of the Comware 7 "ChassisID/subtype" and "PortID/subtype"
# values, e.g. "GigabitEthernet1/0/2/Interface name".
_LLDP_SUBTYPES = {
    "mac address",
    "interface name",
    "interface alias",
    "locally assigned",
    "network address",
    "port component",
    "chassis component",
    "agent circuit id",
}


def _strip_subtype(value: str) -> str:
    """Drop a trailing "/<subtype>" from a Comware 7 ID value."""
    head, sep, tail = value.rpartition("/")
    if sep and tail.strip().lower() in _LLDP_SUBTYPES:
        return head.strip()
    return value.strip()


def _comware_neighbor(port: str, fields: Dict[str, str]) -> Optional[Dict]:
    """One neighbour dict from the key/value lines of a detail block."""
    chassis = fields.get("chassis id") or _strip_subtype(
        fields.get("chassisid/subtype", "")
    )
    remote_port = fields.get("port id") or _strip_subtype(
        fields.get("portid/subtype", "")
    )
    name = clean(fields.get("system name"))
    if not (name or chassis or remote_port):
        return None
    descr = fields.get("system description")
    model, version = parse_sys_descr(descr)
    return {
        "local_port": port,
        "neighbor_device": name or clean(chassis),
        "neighbor_port": clean(remote_port),
        "neighbor_platform": model or clean(descr),
        "neighbor_software_version": version,
        "neighbor_ip": clean(fields.get("management address")),
        "neighbor_capabilities": clean(fields.get("system capabilities enabled")),
    }


class HPComwareScanner(BaseScanner):
    """Scanner plugin for HP Comware switches (A5120, 5900, etc.)"""

    def connect(self) -> bool:
        """
        Establish SSH connection to HP Comware switch.

        Returns:
            True if connection successful, False otherwise
        """
        device_config = {
            "device_type": "hp_comware",
            "host": self.host,
            "username": self.username,
            "password": self.password,
            "port": self.port,
            "timeout": 30,
            "session_timeout": 60,
            "ssh_config_file": None,
            "allow_agent": False,
            "use_keys": False,
            "conn_timeout": 30,
        }

        try:
            logger.info(f"🔌 Connecting to HP Comware switch at {self.host}...")
            self.connection = open_netmiko(
                ConnectHandler, device_config, ssh_profile=self.ssh_profile
            )

            # Disable paging for HP Comware
            self.connection.send_command_timing("screen-length disable")

            logger.info(f"✅ Connected to HP Comware switch at {self.host}")
            return True

        except (HostKeyError, SshAlgorithmError):
            # Refused before login; the scan loop stores the code.
            raise
        except NetmikoTimeoutException:
            logger.error(f"❌ Connection timeout to {self.host}")
            return False
        except NetmikoAuthenticationException:
            logger.error(f"❌ Authentication failed for {self.host}")
            return False
        except Exception as e:
            logger.error(f"❌ Connection failed to {self.host}: {str(e)}")
            return False

    def disconnect(self) -> None:
        """Close SSH connection to HP Comware switch."""
        if self.connection:
            try:
                self.connection.disconnect()
                logger.info(f"🔌 Disconnected from {self.host}")
            except Exception as e:
                logger.warning(f"⚠️ Error during disconnect: {str(e)}")

    def get_mac_address_table(self) -> List[Dict]:
        """
        Get MAC address table from HP Comware switch.

        Returns:
            List of dictionaries with MAC address information
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching MAC address table...")
            # Use send_command_timing to avoid pattern matching issues
            output = self.connection.send_command_timing(
                "display mac-address", delay_factor=2
            )

            devices = self._parse_mac_table(output)
            logger.info(f"✅ Found {len(devices)} MAC addresses")
            return devices

        except Exception as e:
            logger.error(f"❌ Failed to get MAC table: {str(e)}")
            return []

    def get_arp_table(self) -> List[Dict]:
        """
        Get ARP table from HP Comware switch.

        Returns:
            List of dictionaries with IP to MAC mappings
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching ARP table...")
            output = self.connection.send_command_timing("display arp", delay_factor=2)

            arp_entries = self._parse_arp_table(output)
            logger.info(f"✅ Found {len(arp_entries)} ARP entries")
            return arp_entries

        except Exception as e:
            logger.error(f"❌ Failed to get ARP table: {str(e)}")
            return []

    def _parse_mac_table(self, output: str) -> List[Dict]:
        """
        Parse MAC address table output from HP Comware.

        Example output:
        MAC Address      VLAN ID   State          Port/Nickname        Aging
        0011-2233-4455   1         Learned        GE1/0/1              Y

        Args:
            output: Raw command output

        Returns:
            List of parsed MAC entries
        """
        devices = []

        # Pattern to match MAC address lines (HP format: 0011-2233-4455)
        mac_pattern = (
            r"([0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4})\s+(\d+)\s+\S+\s+(\S+)"
        )

        for line in output.split("\n"):
            match = re.search(mac_pattern, line)
            if match:
                mac = match.group(1)
                vlan = match.group(2)
                port = match.group(3)

                # Normalize MAC address using base class method
                mac_standard = self.normalize_mac(mac)

                if mac_standard:
                    devices.append(
                        {
                            "mac_address": mac_standard,
                            "vlan": vlan,
                            "port": port,
                        }
                    )
                    logger.debug(
                        f"  📌 MAC: {mac_standard}, VLAN: {vlan}, Port: {port}"
                    )

        return devices

    def _parse_arp_table(self, output: str) -> List[Dict]:
        """
        Parse ARP table output from HP Comware.

        Example output:
        IP Address      MAC Address     VLAN ID  Interface          Aging
        192.168.1.10    0011-2233-4455  1        Vlan-interface1    20

        Args:
            output: Raw command output

        Returns:
            List of parsed ARP entries
        """
        arp_entries = []

        # Pattern to match ARP lines
        arp_pattern = (
            r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4})"
        )

        for line in output.split("\n"):
            match = re.search(arp_pattern, line)
            if match:
                ip = match.group(1)
                mac = match.group(2)

                # Normalize MAC address using base class method
                mac_standard = self.normalize_mac(mac)

                if mac_standard:
                    arp_entries.append(
                        {
                            "ip_address": ip,
                            "mac_address": mac_standard,
                        }
                    )
                    logger.debug(f"  📌 IP: {ip} -> MAC: {mac_standard}")

        return arp_entries

    def get_device_info(self) -> Dict:
        """
        Get HP Comware device information (hostname, model, version).

        Returns:
            Dictionary with device info
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return {}

        try:
            logger.info("📡 Fetching device information...")

            # Get hostname
            hostname_output = self.connection.send_command_timing(
                "display current-configuration | include sysname"
            )
            hostname = self._parse_hostname(hostname_output)

            # Get model and version
            version_output = self.connection.send_command_timing("display version")
            model, version = self._parse_version(version_output)

            device_info = {"hostname": hostname, "model": model, "version": version}

            logger.info(f"✅ Device: {hostname} ({model}) - {version}")
            return device_info

        except Exception as e:
            logger.error(f"❌ Failed to get device info: {str(e)}")
            return {}

    def get_lldp_neighbors(self) -> List[Dict]:
        """
        Get LLDP neighbor information from HP Comware switch.

        Returns:
            List of dictionaries with neighbor information
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching LLDP neighbors...")
            output = self.connection.send_command_timing(
                "display lldp neighbor-information"
            )

            neighbors = self._parse_lldp_neighbors(output)
            logger.info(f"✅ Found {len(neighbors)} LLDP neighbors")
            return neighbors

        except Exception as e:
            logger.error(f"❌ Failed to get LLDP neighbors: {str(e)}")
            return []

    def get_interface_details(self) -> Dict[str, Dict]:
        """
        Get interface details (status, speed, duplex, description) from HP Comware.

        Returns:
            Dictionary mapping interface names to their details
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return {}

        try:
            logger.info("📡 Fetching interface details...")

            # Get interface status and speed
            brief_output = self.connection.send_command_timing(
                "display interface brief"
            )
            interfaces = self._parse_interface_brief(brief_output)

            # Get interface descriptions
            desc_output = self.connection.send_command_timing(
                "display interface description"
            )
            descriptions = self._parse_interface_descriptions(desc_output)

            # Merge descriptions into interfaces
            for port, desc in descriptions.items():
                if port in interfaces:
                    interfaces[port]["description"] = desc

            logger.info(f"✅ Found details for {len(interfaces)} interfaces")
            return interfaces

        except Exception as e:
            logger.error(f"❌ Failed to get interface details: {str(e)}")
            return {}

    def _parse_hostname(self, output: str) -> str:
        """
        Parse hostname from HP Comware config output.

        Example:
        sysname HP-Switch-01

        Args:
            output: Raw command output

        Returns:
            Hostname string
        """
        for line in output.split("\n"):
            if "sysname" in line.lower():
                parts = line.strip().split()
                if len(parts) >= 2:
                    return parts[1]
        return "unknown"

    def _parse_version(self, output: str) -> tuple:
        """
        Parse model and version from HP Comware version output.

        Example output:
        HPE Comware Software, Version 7.1.070, Release 3208P08
        Copyright (c) 2010-2017 Hewlett Packard Enterprise Development LP
        HPE 5130-24G-4SFP+ EI Switch uptime is 0 weeks, 0 days, 1 hour, 7 minutes

        The model comes from the "<model> uptime is" line (Comware 5 and 7,
        HP, HPE and H3C). Older output without that line falls back to an
        "HP A..." / A-series line. The version keeps the release number
        ("7.1.070 Release 3208P08"), which is what tells two builds apart.

        Args:
            output: Raw command output

        Returns:
            Tuple of (model, version)
        """
        model = "unknown"
        version = "unknown"

        uptime_model = re.search(
            r"^\s*(?:HPE?|H3C)\s+(.+?)\s+uptime is", output, re.MULTILINE
        )
        if uptime_model:
            model = uptime_model.group(1).strip()

        for line in output.split("\n"):
            # Look for model line ("HP A...", "HPE A..." or an A-series
            # model number such as A5120)
            if uptime_model is None and (
                "HP A" in line or "HPE A" in line or re.search(r"\bA\d{4}\b", line)
            ):
                model = line.strip()
            # Look for version line
            elif "Version" in line and "Release" in line and version == "unknown":
                # Extract version number and release
                match = re.search(r"Version\s+([\d.]+)(?:,\s*Release\s+(\w+))?", line)
                if match:
                    version = match.group(1)
                    if match.group(2):
                        version = f"{version} Release {match.group(2)}"

        return model, version

    def _parse_lldp_neighbors(self, output: str) -> List[Dict]:
        """
        Parse LLDP neighbor information from HP Comware.

        ``display lldp neighbor-information`` prints one detail block per
        neighbour (see ``_parse_lldp_detail``). Output without those blocks
        is read as the one-line-per-neighbour table:

        Local Interface  Neighbor Device       Neighbor Port         TTL
        GE1/0/1          Switch-02             GigabitEthernet1/0/2  120

        Args:
            output: Raw command output

        Returns:
            List of neighbor dictionaries
        """
        output = output or ""
        if _LLDP_BLOCK_RE.search(output):
            return self._parse_lldp_detail(output)

        neighbors = []

        for line in output.split("\n"):
            # Skip header and empty lines
            if "Local Interface" in line or "----" in line or not line.strip():
                continue

            # Try to parse the line
            parts = line.split()
            if len(parts) >= 4:
                local_port = parts[0]
                neighbor_device = parts[1]
                neighbor_port = parts[2]

                neighbors.append(
                    {
                        "local_port": local_port,
                        "neighbor_device": neighbor_device,
                        "neighbor_port": neighbor_port,
                        "neighbor_platform": None,  # Not always available
                        "neighbor_ip": None,  # Not always available
                        "neighbor_capabilities": None,  # Not always available
                    }
                )
                logger.debug(
                    f"  📌 {local_port} -> {neighbor_device} ({neighbor_port})"
                )

        return neighbors

    def _parse_lldp_detail(self, output: str) -> List[Dict]:
        """
        Parse the detail blocks of ``display lldp neighbor-information``.

        Comware 7 shape (Comware 5 uses "Neighbor index", "Chassis ID" and
        "Port ID" lines instead of the "/subtype" forms):

        LLDP neighbor-information of port 1[GigabitEthernet1/0/1]:
        LLDP agent nearest-bridge:
         LLDP neighbor index : 1
         ChassisID/subtype   : 70f9-6d3a-1b00/MAC address
         PortID/subtype      : GigabitEthernet1/0/2/Interface name
         System name         : Switch-02
         System description  : HPE Comware Platform Software, Software Version 7.1.070, Release 3208P08
                               HPE 5130 24G 4SFP+ EI Switch
         System capabilities enabled   : Bridge,Router
         Management address            : 192.168.1.2

        The system description may span several lines. Platform and
        software version come from a best-effort parse of it; when no model
        can be read, the platform keeps the description text itself.
        """
        neighbors: List[Dict] = []
        port = None
        fields: Dict[str, str] = {}
        last_key = None

        def flush() -> None:
            if port and fields:
                entry = _comware_neighbor(port, fields)
                if entry:
                    neighbors.append(entry)

        for raw in output.splitlines():
            block = _LLDP_BLOCK_RE.search(raw)
            if block:
                flush()
                port, fields, last_key = block.group(1).strip(), {}, None
                continue
            if port is None:
                continue
            kv = _LLDP_FIELD_RE.match(raw)
            if kv:
                key = " ".join(kv.group(1).lower().split())
                value = kv.group(2).strip()
                if key in ("lldp neighbor index", "neighbor index") and fields:
                    # A second neighbour on the same port.
                    flush()
                    fields = {}
                fields[key] = value
                last_key = key
                continue
            text = raw.strip()
            if not text or text.endswith(":"):
                # Blank line or a section header such as "LLDP agent ...:".
                last_key = None
                continue
            if last_key == "system description":
                fields[last_key] = f"{fields[last_key]}\n{text}".strip()
        flush()
        return neighbors

    def _parse_interface_brief(self, output: str) -> Dict[str, Dict]:
        """
        Parse interface brief output from HP Comware.

        Example output:
        Interface           Link  Speed   Duplex  Type
        GE1/0/1             UP    1G      Full    Copper
        GE1/0/2             DOWN  auto    auto    Copper

        Args:
            output: Raw command output

        Returns:
            Dictionary mapping interface names to their details
        """
        interfaces = {}

        for line in output.split("\n"):
            # Skip header lines
            if "Interface" in line or "----" in line or not line.strip():
                continue

            # Parse interface line
            parts = line.split()
            if len(parts) >= 4:
                port = parts[0]
                link_status = parts[1].lower()
                speed = parts[2]
                duplex = parts[3].lower()

                # Normalize status
                status = "up" if link_status == "up" else "down"

                # Normalize speed (convert to Mbps)
                speed_mbps = self._normalize_speed(speed)

                interfaces[port] = {
                    "status": status,
                    "speed": speed_mbps,
                    "duplex": duplex,
                    "description": None,  # Will be filled from description command
                }

        return interfaces

    def _parse_interface_descriptions(self, output: str) -> Dict[str, str]:
        """
        Parse interface descriptions from HP Comware.

        Example output:
        Interface           Description
        GE1/0/1             User Workstation
        GE1/0/2             Server Port

        Args:
            output: Raw command output

        Returns:
            Dictionary mapping interface names to descriptions
        """
        descriptions = {}

        for line in output.split("\n"):
            # Skip header lines
            if "Interface" in line or "----" in line or not line.strip():
                continue

            # Parse description line (interface name followed by description)
            match = re.match(r"(\S+)\s+(.*)", line)
            if match:
                port = match.group(1)
                desc = match.group(2).strip()
                if desc:
                    descriptions[port] = desc

        return descriptions

    def _normalize_speed(self, speed: str) -> str:
        """
        Normalize interface speed to Mbps.

        Args:
            speed: Speed string (e.g., "1G", "100M", "10G")

        Returns:
            Speed in Mbps as string
        """
        if not speed or speed.lower() == "auto":
            return "auto"

        # Convert to lowercase for easier parsing
        speed_lower = speed.lower()

        # Parse different formats
        if "g" in speed_lower:
            # Gigabit
            num = re.search(r"(\d+)", speed_lower)
            if num:
                return str(int(num.group(1)) * 1000)
        elif "m" in speed_lower:
            # Megabit
            num = re.search(r"(\d+)", speed_lower)
            if num:
                return num.group(1)

        return speed
