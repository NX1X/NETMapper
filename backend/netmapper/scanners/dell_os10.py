"""
Dell OS10 Scanner Plugin

Scanner for Dell Networking OS10 switches.
Supports: S3000, S4100, S5200, Z9100, etc.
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


class DellOS10Scanner(BaseScanner):
    """Scanner plugin for Dell OS10 switches."""

    def connect(self) -> bool:
        """Establish SSH connection to Dell OS10 switch."""
        device_config = {
            "device_type": "dell_os10",
            "host": self.host,
            "username": self.username,
            "password": self.password,
            "port": self.port,
            "timeout": 30,
            "session_timeout": 60,
        }

        try:
            logger.info(f"🔌 Connecting to Dell OS10 switch at {self.host}...")
            self.connection = open_netmiko(
                ConnectHandler, device_config, ssh_profile=self.ssh_profile
            )
            self.connection.send_command("terminal length 0")
            logger.info(f"✅ Connected to Dell OS10 switch at {self.host}")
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
        """Get MAC address table from Dell OS10."""
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching MAC address table...")
            output = self.connection.send_command("show mac address-table")
            devices = self._parse_mac_table(output)
            logger.info(f"✅ Found {len(devices)} MAC addresses")
            return devices

        except Exception as e:
            logger.error(f"❌ Failed to get MAC table: {str(e)}")
            return []

    def get_arp_table(self) -> List[Dict]:
        """Get ARP table from Dell OS10."""
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching ARP table...")
            output = self.connection.send_command("show ip arp")
            arp_entries = self._parse_arp_table(output)
            logger.info(f"✅ Found {len(arp_entries)} ARP entries")
            return arp_entries

        except Exception as e:
            logger.error(f"❌ Failed to get ARP table: {str(e)}")
            return []

    def get_device_info(self) -> Dict:
        """System type and OS10 version from ``show version``.

        ``show version`` has no hostname on OS10, so the hostname is left
        unset and the stored value is kept.
        """
        return self._device_info_from(["show version"], self._parse_show_version)

    def _parse_show_version(self, output: str) -> Dict:
        """Parse OS10 ``show version``.

        Example lines:
            OS Version: 10.5.1.0
            System Type: S4148F-ON
        """
        version = re.search(r"^\s*OS Version:\s*(\S+)", output, re.MULTILINE)
        model = re.search(r"^\s*System Type:\s*(\S+)", output, re.MULTILINE)
        return {
            "hostname": None,
            "model": model.group(1) if model else None,
            "version": version.group(1) if version else None,
        }

    def _parse_mac_table(self, output: str) -> List[Dict]:
        """Parse MAC address table from Dell OS10."""
        devices = []
        # Dell format: VlanId  Mac Address          Type          Interface
        #              1       00:11:22:33:44:55    dynamic       ethernet1/1/1
        mac_pattern = r"(\d+)\s+([0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2})\s+\S+\s+(\S+)"

        for line in output.split("\n"):
            if any(skip in line.lower() for skip in ["vlanid", "mac address", "---"]):
                continue

            match = re.search(mac_pattern, line)
            if match:
                vlan = match.group(1)
                mac = match.group(2)
                port = match.group(3)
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
        """Parse ARP table from Dell OS10."""
        arp_entries = []
        # Dell format: Address         Hardware address    Interface
        #              192.168.1.1     00:11:22:33:44:55   vlan1
        arp_pattern = r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2})"

        for line in output.split("\n"):
            if any(skip in line.lower() for skip in ["address", "hardware", "---"]):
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
        """Dell OS10: ``show interface status``."""
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return {}
        try:
            logger.info("📡 Fetching interface details (Dell OS10)...")
            output = self.connection.send_command("show interface status")
            interfaces = self._parse_interface_status(output)
            logger.info(f"✅ Found details for {len(interfaces)} interfaces")
            return interfaces
        except Exception as e:  # noqa: BLE001
            logger.error(f"❌ Failed to get interface details: {str(e)}")
            return {}

    def _parse_interface_status(self, output: str) -> Dict[str, Dict]:
        """Parse Dell OS10 ``show interface status``.

        Dell port names contain a space (``Eth 1/1/1``). The parser
        re-stitches the leading ``Eth`` token onto the port number so the
        returned dict's keys match the form ``Eth 1/1/1`` that the
        DellOS10Scanner's get_mac_address_table emits.

        Sample:
            Port           Description      Status    Speed   Duplex   Vlan
            Eth 1/1/1      uplink-A         up        1000    full     1
        """
        interfaces: Dict[str, Dict] = {}
        for raw in output.splitlines():
            line = raw.rstrip()
            if not line or line.startswith("-") or line.lstrip().startswith("Port"):
                continue
            line_norm = line.replace("Eth ", "Eth", 1)
            tokens = line_norm.split()
            if len(tokens) < 3:
                continue
            port = (
                tokens[0].replace("Eth", "Eth ", 1)
                if tokens[0].startswith("Eth")
                else tokens[0]
            )
            status_idx = None
            for i, tok in enumerate(tokens[1:], start=1):
                if tok.lower() in ("up", "down"):
                    status_idx = i
                    break
            if status_idx is None:
                continue
            description = " ".join(tokens[1:status_idx]) or None
            status = "up" if tokens[status_idx].lower() == "up" else "down"
            tail = tokens[status_idx + 1 :]
            speed = tail[0] if tail else "auto"
            duplex = tail[1] if len(tail) > 1 else "auto"
            interfaces[port] = {
                "status": status,
                "speed": speed,
                "duplex": duplex,
                "description": description,
            }
        return interfaces
