"""
Aruba AOS-Switch Scanner Plugin (Procurve)

Scanner for Aruba AOS-Switch (older Procurve models).
Supports: 2530, 2930, 5400 series (formerly HP Procurve)
"""

import re
import logging
from typing import List, Dict
from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoTimeoutException, NetmikoAuthenticationException

from netmapper.exceptions import SshAlgorithmError
from netmapper.firmware import parse_aos_switch_info
from netmapper.ssh_host_keys import HostKeyError, open_netmiko

from .base_scanner import BaseScanner
from .lldp_text import aos_switch_lldp_neighbors

logger = logging.getLogger(__name__)


class ArubaAOSScanner(BaseScanner):
    """
    Scanner plugin for Aruba AOS-Switch (Procurve) switches.

    Supports older Aruba/HP models: 2530, 2930, 3810, 5400
    These were originally HP Procurve switches rebranded as Aruba.
    """

    def connect(self) -> bool:
        """
        Establish SSH connection to Aruba AOS-Switch (Procurve).

        Returns:
            True if connection successful, False otherwise
        """
        device_config = {
            "device_type": "hp_procurve",  # Netmiko device type for Procurve
            "host": self.host,
            "username": self.username,
            "password": self.password,
            "port": self.port,
            "timeout": 30,
            "session_timeout": 60,
        }

        try:
            logger.info(
                f"🔌 Connecting to Aruba AOS-Switch (Procurve) at {self.host}..."
            )
            self.connection = open_netmiko(
                ConnectHandler, device_config, ssh_profile=self.ssh_profile
            )

            # Disable paging for Procurve
            self.connection.send_command("no page")

            logger.info(f"✅ Connected to Aruba AOS-Switch (Procurve) at {self.host}")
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
        """Close SSH connection to Aruba Procurve switch."""
        if self.connection:
            try:
                self.connection.disconnect()
                logger.info(f"🔌 Disconnected from {self.host}")
            except Exception as e:
                logger.warning(f"⚠️ Error during disconnect: {str(e)}")

    def get_mac_address_table(self) -> List[Dict]:
        """
        Get MAC address table from Aruba AOS-Switch (Procurve).

        Returns:
            List of dictionaries with MAC address information
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching MAC address table...")

            # Procurve command
            output = self.connection.send_command("show mac-address")

            devices = self._parse_mac_table(output)
            logger.info(f"✅ Found {len(devices)} MAC addresses")
            return devices

        except Exception as e:
            logger.error(f"❌ Failed to get MAC table: {str(e)}")
            return []

    def get_arp_table(self) -> List[Dict]:
        """
        Get ARP table from Aruba AOS-Switch (Procurve).

        Returns:
            List of dictionaries with IP to MAC mappings
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching ARP table...")

            # Procurve command
            output = self.connection.send_command("show arp")

            arp_entries = self._parse_arp_table(output)
            logger.info(f"✅ Found {len(arp_entries)} ARP entries")
            return arp_entries

        except Exception as e:
            logger.error(f"❌ Failed to get ARP table: {str(e)}")
            return []

    def get_device_info(self) -> Dict:
        """Hostname, firmware (``show system``) and chassis model (``show modules``)."""
        return self._device_info_from(
            ["show system", "show modules"], parse_aos_switch_info
        )

    def get_lldp_neighbors(self) -> List[Dict]:
        """LLDP neighbours (``show lldp info remote-device``, then the detail
        of the ports with a neighbour). Same CLI and parser as ProCurve, see
        ``lldp_text.aos_switch_lldp_neighbors``."""
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []
        try:
            neighbors = aos_switch_lldp_neighbors(self.connection, self.host)
            logger.info(f"✅ Found {len(neighbors)} LLDP neighbours")
            return neighbors
        except Exception as e:  # noqa: BLE001 - neighbours are best-effort
            logger.error(f"❌ Failed to get LLDP neighbours: {str(e)}")
            return []

    def _parse_mac_table(self, output: str) -> List[Dict]:
        """
        Parse MAC address table output from Aruba AOS-Switch (Procurve).

        Example output:
        Status and Counters - Port Address Table

          MAC Address       Located on Port
          -----------------  ---------------
          001122-334455      1
          aabbcc-ddeeff      2
          ...

        Or newer format:
          MAC Address       VLAN    Port
          -----------------  ----   ----
          001122-334455      1      A1
          aabbcc-ddeeff      1      A2

        Args:
            output: Raw command output

        Returns:
            List of parsed MAC entries
        """
        devices = []

        # Procurve MAC format: 001122-334455 (hyphen-separated)
        # Pattern with optional VLAN column
        mac_pattern = r"([0-9a-fA-F]{6}-[0-9a-fA-F]{6})\s+(?:(\d+)\s+)?(\S+)"

        for line in output.split("\n"):
            # Skip header lines
            if any(
                skip in line.lower()
                for skip in [
                    "mac address",
                    "---",
                    "located on",
                    "vlan",
                    "port",
                    "status and",
                ]
            ):
                continue

            match = re.search(mac_pattern, line)
            if match:
                mac = match.group(1)
                vlan = (
                    match.group(2) if match.group(2) else "1"
                )  # Default to VLAN 1 if not specified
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
        Parse ARP table output from Aruba AOS-Switch (Procurve).

        Example output:
         IP ARP table

          IP Address       MAC Address       Type    Port
          ---------------  ----------------  ------- ----
          192.168.1.1      001122-334455     dynamic 1
          192.168.1.10     aabbcc-ddeeff     dynamic 2

        Args:
            output: Raw command output

        Returns:
            List of parsed ARP entries
        """
        arp_entries = []

        # Pattern to match ARP lines (Procurve format)
        arp_pattern = r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{6}-[0-9a-fA-F]{6})"

        for line in output.split("\n"):
            # Skip header lines
            if any(
                skip in line.lower()
                for skip in [
                    "ip address",
                    "mac address",
                    "---",
                    "type",
                    "port",
                    "ip arp",
                ]
            ):
                continue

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

    def get_interface_details(self) -> Dict[str, Dict]:
        """Aruba AOS (legacy, HP-ProCurve-style): ``show interfaces brief``."""
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return {}
        try:
            logger.info("📡 Fetching interface details (Aruba AOS legacy)...")
            output = self.connection.send_command("show interfaces brief")
            interfaces = self._parse_interface_status(output)
            logger.info(f"✅ Found details for {len(interfaces)} interfaces")
            return interfaces
        except Exception as e:  # noqa: BLE001
            logger.error(f"❌ Failed to get interface details: {str(e)}")
            return {}

    def _parse_interface_status(self, output: str) -> Dict[str, Dict]:
        """Parse legacy Aruba/HP ProCurve `show interfaces brief`."""
        interfaces: Dict[str, Dict] = {}
        for raw in output.splitlines():
            line = raw.rstrip()
            if not line or line.startswith("-") or line.lstrip().startswith("Port"):
                continue
            # Legacy Aruba/ProCurve `show interfaces brief` embeds a literal
            # "|" column separator in data rows; drop it so whitespace
            # splitting yields the documented 9-token layout.
            tokens = [t for t in line.split() if t != "|"]
            if len(tokens) < 6:
                continue
            port = tokens[0]
            if not port[0].isalnum():
                continue
            status_tok = tokens[4] if len(tokens) > 4 else ""
            mode_tok = tokens[5] if len(tokens) > 5 else ""
            status = "up" if status_tok.lower() == "up" else "down"
            lowered = mode_tok.lower()
            if "fdx" in lowered or "full" in lowered:
                duplex = "full"
            elif "hdx" in lowered or "half" in lowered:
                duplex = "half"
            else:
                duplex = "auto"
            speed_digits = "".join(ch for ch in mode_tok if ch.isdigit())
            speed = speed_digits if speed_digits else "auto"
            interfaces[port] = {
                "status": status,
                "speed": speed,
                "duplex": duplex,
                "description": None,
            }
        return interfaces
