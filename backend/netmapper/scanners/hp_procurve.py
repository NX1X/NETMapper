"""
HP Procurve Scanner Plugin

Scanner for legacy HP Procurve switches (pre-Comware).
Supports: 2510, 2520, 2610, 2810, 2910, 3500, 3400, 4200, 5300 series

Note: This is different from hp_comware which is for newer HP switches.
Procurve uses different CLI commands and syntax.

This module does not change ``paramiko.Transport._preferred_kex``. That
is a CLASS attribute, so a change would leak into every paramiko
connection in the process, and modern devices (Nokia SR Linux, modern
Cisco/Juniper) reject SHA1 KEX outright, producing
``IncompatiblePeer: no acceptable kex algorithm``.

paramiko's default KEX list applies (modern algorithms including
curve25519-sha256, ecdh-sha2-*, and diffie-hellman-group14-sha256).
Ciphers and MACs follow the switch's SSH profile (``strict`` removes CBC
and the MD5/SHA1 MACs; ``compat`` keeps paramiko's full default list; see
``netmapper.ssh_profiles``). ``telnet`` uses netmiko ``hp_procurve_telnet``.
Old ProCurve images (2005-era code that only offers SHA1 key exchange,
``ssh-rsa`` (SHA1) host keys or DSA keys) need the ``legacy`` profile:
``open_netmiko`` then returns an asyncssh connection
(``netmapper.ssh_legacy``) with the same ``send_command`` API. paramiko 5.0
removed SHA1 key exchange and ``ssh-rsa`` SHA1, and paramiko 4.0 removed
DSA, so netmiko cannot reach these switches.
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


class HPProcurveScanner(BaseScanner):
    """
    Scanner plugin for HP Procurve switches.

    These are older HP switches that use a different CLI than Comware.
    Common in enterprise networks, especially older installations.
    """

    def connect(self) -> bool:
        """Establish SSH connection to HP Procurve switch."""
        device_config = {
            "device_type": "hp_procurve",
            "host": self.host,
            "username": self.username,
            "password": self.password,
            "port": self.port,
            "timeout": 30,
            "session_timeout": 60,
        }

        try:
            logger.info(f"🔌 Connecting to HP Procurve switch at {self.host}...")
            self.connection = open_netmiko(
                ConnectHandler, device_config, ssh_profile=self.ssh_profile
            )

            # Disable paging (Procurve uses different command than Comware)
            self.connection.send_command("no page")

            logger.info(f"✅ Connected to HP Procurve switch at {self.host}")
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
        """Close SSH connection."""
        if self.connection:
            try:
                self.connection.disconnect()
                logger.info(f"🔌 Disconnected from {self.host}")
            except Exception as e:
                logger.warning(f"⚠️ Error during disconnect: {str(e)}")

    def get_mac_address_table(self) -> List[Dict]:
        """Get MAC address table from HP Procurve."""
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching MAC address table...")

            # Procurve command (different from Comware's "display mac-address")
            output = self.connection.send_command("show mac-address")

            devices = self._parse_mac_table(output)
            logger.info(f"✅ Found {len(devices)} MAC addresses")
            return devices

        except Exception as e:
            logger.error(f"❌ Failed to get MAC table: {str(e)}")
            return []

    def get_arp_table(self) -> List[Dict]:
        """Get ARP table from HP Procurve."""
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching ARP table...")

            # Procurve ARP command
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
        of the ports with a neighbour). Same CLI and parser as Aruba
        AOS-Switch, see ``lldp_text.aos_switch_lldp_neighbors``. Works over
        the ``legacy`` and ``telnet`` profiles too (same ``send_command``)."""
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
        Parse MAC address table from HP Procurve.

        Example output:
        Status and Counters - Port Address Table

          MAC Address       Located on Port
          ----------------- ---------------
          001122-334455     1
          aabbcc-ddeeff     2
          112233-445566     Trk1

        Or newer format:
          MAC Address       VLAN    Port
          ----------------- ------- ----
          001122-334455     1       A1
          aabbcc-ddeeff     100     A2
        """
        devices = []

        # Procurve MAC format: 001122-334455 (hyphen-separated, 6 groups of 2)
        # Pattern 1: MAC, Port (older switches)
        mac_pattern1 = r"([0-9a-fA-F]{6}-[0-9a-fA-F]{6})\s+(\S+)"

        # Pattern 2: MAC, VLAN, Port (newer switches)
        mac_pattern2 = r"([0-9a-fA-F]{6}-[0-9a-fA-F]{6})\s+(\d+)\s+(\S+)"

        for line in output.split("\n"):
            # Skip header lines
            if any(
                skip in line.lower()
                for skip in ["mac address", "located", "status", "---", "vlan", "port"]
            ):
                continue

            # Try pattern 2 first (with VLAN)
            match = re.search(mac_pattern2, line)
            if match:
                mac = match.group(1)
                vlan = match.group(2)
                port = match.group(3)
            else:
                # Try pattern 1 (no VLAN)
                match = re.search(mac_pattern1, line)
                if match:
                    mac = match.group(1)
                    vlan = "1"  # Default VLAN
                    port = match.group(2)
                else:
                    continue

            # Normalize MAC address (converts 001122-334455 to 00:11:22:33:44:55)
            mac_standard = self.normalize_mac(mac)

            if mac_standard:
                devices.append(
                    {
                        "mac_address": mac_standard,
                        "vlan": vlan,
                        "port": port,
                    }
                )
                logger.debug(f"  📌 MAC: {mac_standard}, VLAN: {vlan}, Port: {port}")

        return devices

    def _parse_arp_table(self, output: str) -> List[Dict]:
        """
        Parse ARP table from HP Procurve.

        Example output:
        IP ARP table

          IP Address       MAC Address       Type    Port
          ---------------  ----------------- ------- ----
          192.168.1.1      001122-334455     dynamic 1
          192.168.1.10     aabbcc-ddeeff     dynamic 2
        """
        arp_entries = []

        # Pattern to match ARP lines
        # Format: IP, MAC (hyphen-separated), Type, Port
        arp_pattern = r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{6}-[0-9a-fA-F]{6})"

        for line in output.split("\n"):
            if any(
                skip in line.lower()
                for skip in ["ip address", "mac address", "type", "---"]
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
        """HP ProCurve (legacy AOS): ``show interfaces brief``."""
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return {}
        try:
            logger.info("📡 Fetching interface details (HP ProCurve)...")
            output = self.connection.send_command("show interfaces brief")
            interfaces = self._parse_interface_status(output)
            logger.info(f"✅ Found details for {len(interfaces)} interfaces")
            return interfaces
        except Exception as e:  # noqa: BLE001
            logger.error(f"❌ Failed to get interface details: {str(e)}")
            return {}

    def _parse_interface_status(self, output: str) -> Dict[str, Dict]:
        """Parse HP ProCurve ``show interfaces brief``.

        Sample row:
            1         100/1000T    No         Yes     Up       1000FDx    MDIX  off  0
        Tokens: Port Type Intrusion Enabled Status Mode MDIMode FlowCtrl BcastLimit
        """
        interfaces: Dict[str, Dict] = {}
        for raw in output.splitlines():
            line = raw.rstrip()
            if not line or line.startswith("-") or line.lstrip().startswith("Port"):
                continue
            # ProCurve `show interfaces brief` embeds a literal "|" column
            # separator in data rows; drop it so whitespace splitting yields
            # the documented 9-token layout.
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
