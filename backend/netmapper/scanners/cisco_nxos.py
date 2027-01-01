"""
Cisco Nexus Scanner Plugin (NX-OS)

Scanner for Cisco Nexus data center switches.
Supports: Nexus 3000, 5000, 7000, 9000 series
"""

import re
import logging
from typing import List, Dict
from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoTimeoutException, NetmikoAuthenticationException

from netmapper.exceptions import SshAlgorithmError
from netmapper.ssh_host_keys import HostKeyError, open_netmiko

from .base_scanner import BaseScanner
from .lldp_text import neighbors_from_blocks, parse_key_value_blocks, run_lldp_command

logger = logging.getLogger(__name__)

# ``show lldp neighbors detail`` keys (lower case) -> neighbour field.
_LLDP_KEYS = {
    "local port id": "local_port",
    "chassis id": "chassis_id",
    "port id": "port_id",
    "port description": "port_descr",
    "system name": "system_name",
    "system description": "system_descr",
    "system capabilities": "caps_supported",
    "enabled capabilities": "caps_enabled",
    "management address": "mgmt_address",
    "management address ipv6": None,
    "time remaining": None,
    "vlan id": None,
    "total entries displayed": None,
    "capability codes": None,
}


class CiscoNXOSScanner(BaseScanner):
    """
    Scanner plugin for Cisco Nexus (NX-OS) data center switches.

    Supports: Nexus 3000, 5000, 7000, 9000 series
    """

    def connect(self) -> bool:
        """
        Establish SSH connection to Cisco Nexus switch.

        Returns:
            True if connection successful, False otherwise
        """
        device_config = {
            "device_type": "cisco_nxos",
            "host": self.host,
            "username": self.username,
            "password": self.password,
            "port": self.port,
            "timeout": 30,
            "session_timeout": 60,
            "global_delay_factor": 2,
        }

        try:
            logger.info(f"🔌 Connecting to Cisco Nexus (NX-OS) at {self.host}...")
            self.connection = open_netmiko(
                ConnectHandler, device_config, ssh_profile=self.ssh_profile
            )

            # Disable paging
            self.connection.send_command("terminal length 0")

            logger.info(f"✅ Connected to Cisco Nexus at {self.host}")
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
        """Close SSH connection to Nexus switch."""
        if self.connection:
            try:
                self.connection.disconnect()
                logger.info(f"🔌 Disconnected from {self.host}")
            except Exception as e:
                logger.warning(f"⚠️ Error during disconnect: {str(e)}")

    def get_mac_address_table(self) -> List[Dict]:
        """
        Get MAC address table from Cisco Nexus.

        Returns:
            List of dictionaries with MAC address information
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching MAC address table...")

            # NX-OS command
            output = self.connection.send_command("show mac address-table")

            devices = self._parse_mac_table(output)
            logger.info(f"✅ Found {len(devices)} MAC addresses")
            return devices

        except Exception as e:
            logger.error(f"❌ Failed to get MAC table: {str(e)}")
            return []

    def get_arp_table(self) -> List[Dict]:
        """
        Get ARP table from Cisco Nexus.

        Returns:
            List of dictionaries with IP to MAC mappings
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching ARP table...")

            # NX-OS command
            output = self.connection.send_command("show ip arp")

            arp_entries = self._parse_arp_table(output)
            logger.info(f"✅ Found {len(arp_entries)} ARP entries")
            return arp_entries

        except Exception as e:
            logger.error(f"❌ Failed to get ARP table: {str(e)}")
            return []

    def get_lldp_neighbors(self) -> List[Dict]:
        """LLDP neighbours from ``show lldp neighbors detail`` (one command)."""
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []
        try:
            output = run_lldp_command(self.connection, "show lldp neighbors detail")
            neighbors = self._parse_lldp_detail(output)
            logger.info(f"✅ Found {len(neighbors)} LLDP neighbours")
            return neighbors
        except Exception as e:  # noqa: BLE001 - neighbours are best-effort
            logger.error(f"❌ Failed to get LLDP neighbours: {str(e)}")
            return []

    def _parse_lldp_detail(self, output: str) -> List[Dict]:
        """Parse NX-OS ``show lldp neighbors detail``.

        Sample (Cisco NX-OS documentation format). Blocks have no separator
        line; each neighbour starts with "Chassis id":

            Chassis id: 5254.0012.3456
            Port id: Ethernet1/49
            Local Port id: Eth1/1
            Port Description: Ethernet1/49
            System Name: nx-spine-01
            System Description: Cisco Nexus Operating System (NX-OS) Software 9.3(8)
            TAC support: http://www.cisco.com/tac
            Copyright (c) 2002-2021, Cisco Systems, Inc. All rights reserved.
            Time remaining: 109 seconds
            System Capabilities: B, R
            Enabled Capabilities: B, R
            Management Address: 10.1.1.2
            Management Address IPV6: not advertised
            Vlan ID: 1

        The local port keeps the short form ("Eth1/1") that the MAC table
        also uses, so topology links match.
        """
        blocks = parse_key_value_blocks(
            output, _LLDP_KEYS, record_keys=("chassis_id", "local_port")
        )
        return neighbors_from_blocks(blocks)

    def get_device_info(self) -> Dict:
        """Hostname, model and NX-OS version from ``show version``."""
        return self._device_info_from(["show version"], self._parse_show_version)

    def _parse_show_version(self, output: str) -> Dict:
        """Parse NX-OS ``show version``.

        Example lines:
              NXOS: version 9.3(8)
              system:    version 7.0(3)I7(9)
              cisco Nexus9000 C93180YC-EX chassis
              Device name: n9k-leaf-01
        """
        version = re.search(
            r"^\s*(?:NXOS|system):\s+version\s+(\S+)", output, re.MULTILINE
        )
        model = re.search(r"^\s*cisco\s+(.+?)\s+[Cc]hassis", output, re.MULTILINE)
        hostname = re.search(r"^\s*Device name:\s*(\S+)", output, re.MULTILINE)
        return {
            "hostname": hostname.group(1) if hostname else None,
            "model": model.group(1) if model else None,
            "version": version.group(1) if version else None,
        }

    def _parse_mac_table(self, output: str) -> List[Dict]:
        """
        Parse MAC address table output from Cisco Nexus.

        Example output:
        Legend:
                * - primary entry, G - Gateway MAC, (R) - Routed MAC, O - Overlay MAC
                age - seconds since last seen,+ - primary entry using vPC Peer-Link

        VLAN     MAC Address      Type      age     Secure NTFY Ports/SWID.SSID.LID
        ---------+-----------------+---------+---------+------+----+------------------
        *   1     0011.2233.4455   dynamic  0          F    F  Eth1/1
        *   1     aabb.ccdd.eeff   dynamic  0          F    F  Eth1/2

        Args:
            output: Raw command output

        Returns:
            List of parsed MAC entries
        """
        devices = []

        # Nexus MAC format: 0011.2233.4455
        mac_pattern = r"\*?\s*(\d+)\s+([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})\s+\S+\s+\d+\s+\S+\s+\S+\s+(\S+)"

        for line in output.split("\n"):
            # Skip header lines
            if any(
                skip in line.lower()
                for skip in ["legend", "vlan", "mac address", "---", "type", "age"]
            ):
                continue

            match = re.search(mac_pattern, line)
            if match:
                vlan = match.group(1)
                mac = match.group(2)
                port = match.group(3)

                # Normalize MAC address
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
        Parse ARP table output from Cisco Nexus.

        Example output:
        Address         Age       MAC Address     Interface
        192.168.1.1     00:00:12  0011.2233.4455  Vlan1
        192.168.1.10    00:05:23  aabb.ccdd.eeff  Vlan1

        Args:
            output: Raw command output

        Returns:
            List of parsed ARP entries
        """
        arp_entries = []

        # Pattern to match ARP lines
        arp_pattern = r"(\d+\.\d+\.\d+\.\d+)\s+[\d:]+\s+([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})"

        for line in output.split("\n"):
            # Skip header lines
            if any(
                skip in line.lower()
                for skip in ["address", "age", "mac address", "interface"]
            ):
                continue

            match = re.search(arp_pattern, line)
            if match:
                ip = match.group(1)
                mac = match.group(2)

                # Normalize MAC address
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

    def get_interface_details(self) -> Dict[str, Dict]:
        """Cisco NX-OS: ``show interface status``.

        Note the command is ``show interface status`` (singular) on NX-OS
        vs ``show interfaces status`` (plural) on IOS. Format is otherwise
        very similar; same parser shape works.
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return {}
        try:
            logger.info("📡 Fetching interface details (Cisco NX-OS)...")
            output = self.connection.send_command("show interface status")
            interfaces = self._parse_interface_status(output)
            logger.info(f"✅ Found details for {len(interfaces)} interfaces")
            return interfaces
        except Exception as e:  # noqa: BLE001
            logger.error(f"❌ Failed to get interface details: {str(e)}")
            return {}

    def _parse_interface_status(self, output: str) -> Dict[str, Dict]:
        """Parse ``show interface status`` output."""
        interfaces: Dict[str, Dict] = {}
        # NX-OS truncates "notconnect" to "notconnec" in some 7.x trains.
        status_tokens = (
            "connected",
            "notconnect",
            "notconnec",
            "disabled",
            "err-disabled",
            "suspended",
            "sfpAbsent",
            "xcvrAbsen",
        )
        for raw in output.splitlines():
            line = raw.rstrip()
            if not line or line.lower().startswith("port"):
                continue
            tokens = line.split()
            if len(tokens) < 4:
                continue
            port = tokens[0]
            status_idx = None
            for i, tok in enumerate(tokens):
                if tok in status_tokens:
                    status_idx = i
                    break
            if status_idx is None:
                continue
            name = " ".join(tokens[1:status_idx]) if status_idx > 1 else ""
            status = "up" if tokens[status_idx] == "connected" else "down"
            tail = tokens[status_idx + 1 :]
            duplex = tail[1] if len(tail) > 1 else "auto"
            speed = tail[2] if len(tail) > 2 else "auto"
            interfaces[port] = {
                "status": status,
                "speed": speed,
                "duplex": duplex,
                "description": name or None,
            }
        return interfaces
