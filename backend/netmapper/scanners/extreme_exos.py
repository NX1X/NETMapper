"""
Extreme Networks EXOS Scanner Plugin

Scanner for Extreme Networks EXOS switches.
Supports: X440, X450, X460, X670, X690, X870 series
"""

import re
import logging
from typing import List, Dict
from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoTimeoutException, NetmikoAuthenticationException

from netmapper.exceptions import SshAlgorithmError
from netmapper.ssh_host_keys import HostKeyError, open_netmiko

from .base_scanner import BaseScanner

logger = logging.getLogger(__name__)


class ExtremeEXOSScanner(BaseScanner):
    """Scanner plugin for Extreme Networks EXOS switches."""

    def connect(self) -> bool:
        """Establish SSH connection to Extreme EXOS switch."""
        device_config = {
            "device_type": "extreme",
            "host": self.host,
            "username": self.username,
            "password": self.password,
            "port": self.port,
            "timeout": 30,
            "session_timeout": 60,
        }

        try:
            logger.info(f"🔌 Connecting to Extreme EXOS switch at {self.host}...")
            self.connection = open_netmiko(
                ConnectHandler, device_config, ssh_profile=self.ssh_profile
            )

            # Disable paging
            self.connection.send_command("disable clipaging")

            logger.info(f"✅ Connected to Extreme EXOS switch at {self.host}")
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
        """Get MAC address table from Extreme EXOS."""
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching MAC address table...")
            output = self.connection.send_command("show fdb")
            devices = self._parse_mac_table(output)
            logger.info(f"✅ Found {len(devices)} MAC addresses")
            return devices

        except Exception as e:
            logger.error(f"❌ Failed to get MAC table: {str(e)}")
            return []

    def get_arp_table(self) -> List[Dict]:
        """Get ARP table from Extreme EXOS."""
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching ARP table...")
            output = self.connection.send_command("show iparp")
            arp_entries = self._parse_arp_table(output)
            logger.info(f"✅ Found {len(arp_entries)} ARP entries")
            return arp_entries

        except Exception as e:
            logger.error(f"❌ Failed to get ARP table: {str(e)}")
            return []

    def get_device_info(self) -> Dict:
        """SysName, system type and booted EXOS version from ``show switch``."""
        return self._device_info_from(["show switch"], self._parse_show_switch)

    def _parse_show_switch(self, output: str) -> Dict:
        """Parse EXOS ``show switch``.

        Example lines:
            SysName:          sw-exos-01
            System Type:      X440G2-48p-10G4
            Image Booted:     primary
            Primary ver:      30.2.1.8
            Secondary ver:    30.1.1.4

        The version is the one of the booted image (primary when unknown).
        """
        hostname = re.search(r"^\s*SysName:\s*(\S+)", output, re.MULTILINE)
        model = re.search(r"^\s*System Type:\s*(\S+)", output, re.MULTILINE)
        booted = re.search(r"^\s*Image Booted:\s*(\S+)", output, re.MULTILINE)
        slot = (
            "Secondary"
            if booted and booted.group(1).lower() == "secondary"
            else "Primary"
        )
        version = re.search(rf"^\s*{slot} ver:\s*(\S+)", output, re.MULTILINE)
        return {
            "hostname": hostname.group(1) if hostname else None,
            "model": model.group(1) if model else None,
            "version": version.group(1) if version else None,
        }

    def _parse_mac_table(self, output: str) -> List[Dict]:
        """
        Parse MAC address table from Extreme EXOS.

        Example output:
        Mac                     Vlan       Age  Flags         Port / Virtual Port List
        -----------------------------------------------------------------------------------
        00:11:22:33:44:55       default(1) 300  d m           1
        aa:bb:cc:dd:ee:ff       default(1) 150  d m           2
        """
        devices = []

        # Extreme format: MAC, VLAN, Age, Flags, Port
        # MAC is colon-separated: 00:11:22:33:44:55
        mac_pattern = r"([0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2})\s+(\S+)\s+\d+\s+\S+\s+(\S+)"

        for line in output.split("\n"):
            # Skip header lines
            if any(
                skip in line.lower() for skip in ["mac", "vlan", "age", "flags", "---"]
            ):
                continue

            match = re.search(mac_pattern, line)
            if match:
                mac = match.group(1)
                vlan_name = match.group(2)  # e.g., "default(1)" or "vlan100(100)"
                port = match.group(3)

                # Extract VLAN ID from name like "default(1)" -> "1"
                vlan_match = re.search(r"\((\d+)\)", vlan_name)
                vlan = vlan_match.group(1) if vlan_match else "1"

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
        Parse ARP table from Extreme EXOS.

        Example output:
        VR     Destination      Flags  Age   MAC                 VLAN         Port
        -------------------------------------------------------------------------------
        VR-Default 192.168.1.1   U S    2400  00:11:22:33:44:55   default      1
        VR-Default 192.168.1.10  U S    300   aa:bb:cc:dd:ee:ff   default      2
        """
        arp_entries = []

        # Pattern to match ARP lines
        # Format: VR, IP, Flags, Age, MAC, VLAN, Port
        arp_pattern = r"\S+\s+(\\d+\\.\\d+\\.\\d+\\.\\d+)\\s+\\S+\\s+\\d+\\s+([0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2})"

        for line in output.split("\n"):
            if any(
                skip in line.lower()
                for skip in ["destination", "flags", "age", "---", "vr"]
            ):
                continue

            match = re.search(arp_pattern, line)
            if match:
                ip = match.group(1)
                mac = match.group(2)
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
        """Extreme EXOS: ``show ports no-refresh``."""
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return {}
        try:
            logger.info("📡 Fetching interface details (Extreme EXOS)...")
            output = self.connection.send_command("show ports no-refresh")
            interfaces = self._parse_interface_status(output)
            logger.info(f"✅ Found details for {len(interfaces)} interfaces")
            return interfaces
        except Exception as e:  # noqa: BLE001
            logger.error(f"❌ Failed to get interface details: {str(e)}")
            return {}

    def _parse_interface_status(self, output: str) -> Dict[str, Dict]:
        """Parse EXOS ``show ports no-refresh``.

        Sample row:
            1         srv-uplink   server      ENA   ACTIVE  1000   FULL
        Tokens: Port DisplayString VLANName PortState LinkState Speed Duplex
        """
        interfaces: Dict[str, Dict] = {}
        for raw in output.splitlines():
            line = raw.rstrip()
            if not line or line.startswith("=") or line.lstrip().startswith("Port"):
                continue
            tokens = line.split()
            if len(tokens) < 4:
                continue
            port = tokens[0]
            if not port[0].isdigit():
                continue
            link_idx = None
            for i, tok in enumerate(tokens):
                if tok.upper() in ("ACTIVE", "READY", "NOTPRESENT", "DISABLED"):
                    link_idx = i
                    break
            if link_idx is None:
                continue
            link_state = tokens[link_idx].upper()
            status = "up" if link_state == "ACTIVE" else "down"
            description = " ".join(tokens[1 : link_idx - 2]) if link_idx > 3 else None
            tail = tokens[link_idx + 1 :]
            speed = tail[0] if tail else "auto"
            duplex = tail[1].lower() if len(tail) > 1 else "auto"
            interfaces[port] = {
                "status": status,
                "speed": speed,
                "duplex": duplex,
                "description": description,
            }
        return interfaces
