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
from .lldp_text import neighbors_from_blocks, parse_key_value_blocks, run_lldp_command

logger = logging.getLogger(__name__)

# ``show lldp neighbors detail`` keys (lower case) -> neighbour field. The
# OS10 system description goes on over several "Key: value" looking lines
# ("OS Version: 10.5.1.0."), so every key that may follow it is listed here.
_LLDP_KEYS = {
    "local port id": "local_port",
    "remote chassis id": "chassis_id",
    "remote port id": "port_id",
    "remote port description": "port_descr",
    "remote system name": "system_name",
    "remote system desc": "system_descr",
    "remote system description": "system_descr",
    "remote management address (ipv4)": "mgmt_address",
    "remote management address": "mgmt_address",
    "remote system capabilities": "caps_supported",
    "remote enabled capabilities": "caps_enabled",
    "enabled system capabilities": "caps_enabled",
    "remote chassis id subtype": None,
    "remote port subtype": None,
    "locally assigned remote neighbor index": None,
    "remote ttl": None,
    "information valid for next": None,
    "time since last information change of this neighbor": None,
    "remote max frame size": None,
    "remote port vlan id": None,
    "remote management address (ipv6)": None,
    "remote aggregation status": None,
    "remote mtu": None,
    "auto-negotiation supported": None,
    "auto-negotiation enabled": None,
}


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
        """Parse Dell OS10 ``show lldp neighbors detail``.

        Sample (Dell OS10 documentation format). Blocks end with a row of
        dashes; the system description spans several lines:

            Remote Chassis ID Subtype: Mac address (4)
            Remote Chassis ID: 90:b1:1c:f4:a5:23
            Remote Port Subtype: Interface name (5)
            Remote Port ID: ethernet1/1/3
            Remote Port Description: ethernet1/1/3
            Local Port ID: ethernet1/1/1
            Locally assigned remote Neighbor Index: 1
            Remote TTL: 120
            Remote System Name: os10-leaf-02
            Remote System Desc: Dell EMC Networking OS10-Enterprise.
            Copyright (c) 1999-2020 by Dell Inc. All Rights Reserved.
            System Description: OS10 Enterprise.
            OS Version: 10.5.1.0.
            System Type: S4148F-ON
            Remote System Capabilities: Router, Bridge
            Remote Management Address (IPv4): 10.11.69.22
            --------------------------------------------------------------------

        The local port ("ethernet1/1/1") has the same form as in the MAC
        table.
        """
        blocks = parse_key_value_blocks(
            output, _LLDP_KEYS, record_keys=("local_port", "chassis_id")
        )
        return neighbors_from_blocks(blocks)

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
