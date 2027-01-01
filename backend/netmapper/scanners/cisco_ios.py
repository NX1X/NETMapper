"""
Cisco IOS Scanner Plugin

Scanner for Cisco IOS and IOS-XE switches.
Supports: Catalyst 2960, 3560, 3750, 3850, 9300, 9400, etc.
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
    "local intf": "local_port",
    "chassis id": "chassis_id",
    "port id": "port_id",
    "port description": "port_descr",
    "system name": "system_name",
    "system description": "system_descr",
    "system capabilities": "caps_supported",
    "enabled capabilities": "caps_enabled",
    "ip": "mgmt_address",
    "ipv4": "mgmt_address",
    "ipv6": None,
    "management addresses": None,
    "time remaining": None,
    "physical media capabilities": None,
    "media attachment unit type": None,
    "vlan id": None,
    "total entries displayed": None,
    "capability codes": None,
}


class CiscoIOSScanner(BaseScanner):
    """
    Scanner plugin for Cisco IOS and IOS-XE switches.

    Supports both older Catalyst switches (2960, 3560, 3750) and newer
    models (3850, 9300, 9400, 9500) running IOS-XE.
    """

    def connect(self) -> bool:
        """
        Establish SSH connection to Cisco IOS/IOS-XE switch.

        Returns:
            True if connection successful, False otherwise
        """
        device_config = {
            "device_type": "cisco_ios",  # Works for both IOS and IOS-XE
            "host": self.host,
            "username": self.username,
            "password": self.password,
            "port": self.port,
            "timeout": 30,
            "session_timeout": 60,
            "global_delay_factor": 2,  # Slower devices need this
        }

        try:
            logger.info(f"🔌 Connecting to Cisco IOS/IOS-XE switch at {self.host}...")
            self.connection = open_netmiko(
                ConnectHandler, device_config, ssh_profile=self.ssh_profile
            )

            # Disable paging
            self.connection.send_command("terminal length 0")

            logger.info(f"✅ Connected to Cisco IOS/IOS-XE switch at {self.host}")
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
        """Close SSH connection to Cisco switch."""
        if self.connection:
            try:
                self.connection.disconnect()
                logger.info(f"🔌 Disconnected from {self.host}")
            except Exception as e:
                logger.warning(f"⚠️ Error during disconnect: {str(e)}")

    def get_mac_address_table(self) -> List[Dict]:
        """
        Get MAC address table from Cisco IOS/IOS-XE switch.

        Returns:
            List of dictionaries with MAC address information
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching MAC address table...")

            # Cisco command to show MAC address table
            output = self.connection.send_command("show mac address-table")

            devices = self._parse_mac_table(output)
            logger.info(f"✅ Found {len(devices)} MAC addresses")
            return devices

        except Exception as e:
            logger.error(f"❌ Failed to get MAC table: {str(e)}")
            return []

    def get_arp_table(self) -> List[Dict]:
        """
        Get ARP table from Cisco IOS/IOS-XE switch.

        Returns:
            List of dictionaries with IP to MAC mappings
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching ARP table...")

            # Cisco command to show ARP table
            output = self.connection.send_command("show ip arp")

            arp_entries = self._parse_arp_table(output)
            logger.info(f"✅ Found {len(arp_entries)} ARP entries")
            return arp_entries

        except Exception as e:
            logger.error(f"❌ Failed to get ARP table: {str(e)}")
            return []

    def get_lldp_neighbors(self) -> List[Dict]:
        """LLDP neighbours from ``show lldp neighbors detail`` (one command).

        Returns [] when LLDP is off (the switch prints an error line) or the
        command fails, so the scan goes on without neighbours.
        """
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
        """Parse ``show lldp neighbors detail`` from IOS or IOS-XE.

        Sample (Cisco IOS documentation format):

            ------------------------------------------------
            Local Intf: Gi1/0/1
            Chassis id: 0012.3456.7890
            Port id: Gi0/1
            Port Description: GigabitEthernet0/1
            System Name: sw-core-01

            System Description:
            Cisco IOS Software, C3750E Software (C3750E-UNIVERSALK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)
            Technical Support: http://www.cisco.com/techsupport
            Copyright (c) 1986-2017 by Cisco Systems, Inc.

            Time remaining: 113 seconds
            System Capabilities: B,R
            Enabled Capabilities: B,R
            Management Addresses:
                IP: 10.0.0.1

        The local port keeps the short form ("Gi1/0/1") that the MAC table
        also uses, so topology links match.
        """
        blocks = parse_key_value_blocks(
            output, _LLDP_KEYS, record_keys=("local_port", "chassis_id")
        )
        return neighbors_from_blocks(blocks)

    def get_device_info(self) -> Dict:
        """Hostname, model and IOS / IOS-XE version from ``show version``."""
        return self._device_info_from(["show version"], self._parse_show_version)

    def _parse_show_version(self, output: str) -> Dict:
        """Parse ``show version`` from IOS or IOS-XE.

        Example lines:
            Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E2, RELEASE SOFTWARE (fc3)
            Cisco IOS XE Software, Version 16.12.04
            sw-access-01 uptime is 2 weeks, 3 days, 1 hour, 5 minutes
            cisco WS-C2960X-48FPD-L (APM86XXX) processor (revision B0) with 524288K bytes of memory.
            Model number                    : WS-C2960X-48FPD-L
        """
        version = re.search(r"Cisco IOS.*?Version\s+([^\s,]+)", output)
        hostname = re.search(r"^\s*(\S+)\s+uptime is", output, re.MULTILINE)
        model = re.search(r"^\s*Model [Nn]umber\s*:\s*(\S+)", output, re.MULTILINE)
        if not model:
            model = re.search(r"^\s*cisco\s+(\S+)\s+\(", output, re.MULTILINE)
        return {
            "hostname": hostname.group(1) if hostname else None,
            "model": model.group(1) if model else None,
            "version": version.group(1) if version else None,
        }

    def _parse_mac_table(self, output: str) -> List[Dict]:
        """
        Parse MAC address table output from Cisco IOS/IOS-XE.

        Example output:
        Mac Address Table
        -------------------------------------------
        Vlan    Mac Address       Type        Ports
        ----    -----------       --------    -----
          1     0011.2233.4455    DYNAMIC     Gi1/0/1
          1     aabb.ccdd.eeff    DYNAMIC     Gi1/0/2

        Or newer format (IOS-XE):
        Legend: * - primary entry
                age - seconds since last seen
                n/a - not available

          vlan   mac address     type    learn     age              ports
        ------+----------------+--------+-----+----------+--------------------------
        *    1   0011.2233.4455   dynamic  Yes          0   GigabitEthernet1/0/1

        Args:
            output: Raw command output

        Returns:
            List of parsed MAC entries
        """
        devices = []

        # Pattern 1: Traditional IOS format (0011.2233.4455)
        # Pattern 2: IOS-XE format with detailed columns

        # Cisco MAC format: 0011.2233.4455 or 00:11:22:33:44:55
        mac_pattern1 = (
            r"(\d+)\s+([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})\s+\S+\s+(\S+)"
        )
        mac_pattern2 = r"\*?\s*(\d+)\s+([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})\s+\S+\s+\S+\s+\d+\s+(\S+)"

        for line in output.split("\n"):
            # Skip header lines and separators
            if any(
                skip in line.lower()
                for skip in ["vlan", "mac address", "---", "legend", "type"]
            ):
                continue

            # Try both patterns
            match = re.search(mac_pattern1, line) or re.search(mac_pattern2, line)

            if match:
                vlan = match.group(1)
                mac = match.group(2)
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
        Parse ARP table output from Cisco IOS/IOS-XE.

        Example output:
        Protocol  Address          Age (min)  Hardware Addr   Type   Interface
        Internet  192.168.1.1            73   0011.2233.4455  ARPA   Vlan1
        Internet  192.168.1.10            0   aabb.ccdd.eeff  ARPA   Vlan1

        Args:
            output: Raw command output

        Returns:
            List of parsed ARP entries
        """
        arp_entries = []

        # Pattern to match ARP lines
        # Cisco ARP format: IP address followed by MAC (0011.2233.4455)
        arp_pattern = r"Internet\s+(\d+\.\d+\.\d+\.\d+)\s+\d+\s+([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})"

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

    def get_interface_details(self) -> Dict[str, Dict]:
        """Cisco IOS / IOS-XE: ``show interfaces status``.

        Returns ``{port: {status, speed, duplex, description}}``. Status is
        ``up`` when the switch reports ``connected``; ``down`` otherwise
        (``notconnect`` / ``disabled`` / ``err-disabled`` / etc.). Speed is
        stripped of the ``a-`` auto-negotiate prefix and returned as the
        raw value (e.g. ``1000``, ``10000``); ``auto`` when the link is
        not up.
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return {}
        try:
            logger.info("📡 Fetching interface details (Cisco IOS)...")
            output = self.connection.send_command("show interfaces status")
            interfaces = self._parse_interface_status(output)
            logger.info(f"✅ Found details for {len(interfaces)} interfaces")
            return interfaces
        except Exception as e:  # noqa: BLE001
            logger.error(f"❌ Failed to get interface details: {str(e)}")
            return {}

    def _parse_interface_status(self, output: str) -> Dict[str, Dict]:
        """Parse ``show interfaces status`` output.

        Sample:
            Port      Name               Status       Vlan       Duplex  Speed Type
            Gi1/0/1   server-uplink      connected    10         a-full  a-1000 10/100/1000BaseTX
            Gi1/0/2                      notconnect   1          auto    auto   10/100/1000BaseTX
        """
        interfaces: Dict[str, Dict] = {}
        # The Name column may be empty AND contain spaces, which whitespace-
        # splitting cannot disambiguate. Anchor on the known status tokens.
        status_tokens = (
            "connected",
            "notconnect",
            "disabled",
            "err-disabled",
            "monitoring",
            "sfpAbsent",
            "xcvrInval",
            "inactive",
            "suspended",
        )
        for raw in output.splitlines():
            line = raw.rstrip()
            if not line or line.lower().startswith("port"):
                continue
            tokens = line.split()
            if len(tokens) < 4:
                continue
            port = tokens[0]
            # Find the status token; everything before it (after port) is the Name.
            status_idx = None
            for i, tok in enumerate(tokens):
                if tok in status_tokens:
                    status_idx = i
                    break
            if status_idx is None:
                continue
            name = " ".join(tokens[1:status_idx]) if status_idx > 1 else ""
            status = "up" if tokens[status_idx] == "connected" else "down"
            # Remaining columns: vlan, duplex, speed, type. Walk from the right.
            tail = tokens[status_idx + 1 :]
            duplex = tail[1] if len(tail) > 1 else "auto"
            speed = tail[2] if len(tail) > 2 else "auto"
            interfaces[port] = {
                "status": status,
                "speed": speed.removeprefix("a-"),
                "duplex": duplex.removeprefix("a-"),
                "description": name or None,
            }
        return interfaces
