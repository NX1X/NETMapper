"""
Juniper Junos Scanner Plugin

Scanner for Juniper Junos switches and routers.
Supports: EX series, QFX series, SRX series (with switching)
"""

import re
import logging
from typing import List, Dict
from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoTimeoutException, NetmikoAuthenticationException

from netmapper.exceptions import SshAlgorithmError
from netmapper.ssh_host_keys import HostKeyError, open_netmiko

from .base_scanner import BaseScanner
from .lldp_text import (
    SAFE_PORT_RE,
    neighbors_from_blocks,
    parse_key_value_blocks,
    run_lldp_command,
)

logger = logging.getLogger(__name__)

# ``show lldp neighbors interface <if>`` keys (lower case) -> neighbour field.
# "Port ID" shows up again under "Management Info"; the first one (the
# neighbour's port) wins.
_LLDP_KEYS = {
    "local interface": "local_port",
    "chassis id": "chassis_id",
    "port id": "port_id",
    "port description": "port_descr",
    "system name": "system_name",
    "system description": "system_descr",
    "enabled": "caps_enabled",
    "supported": "caps_supported",
    "address": "mgmt_address",
    "index": None,
    "parent interface": None,
    "local port id": None,
    "ageout count": None,
    "chassis type": None,
    "port type": None,
    "type": None,
    "subtype": None,
    "interface subtype": None,
    "oid": None,
}

# At most this many ``show lldp neighbors interface`` reads per scan. Ports
# past the limit keep the values of the summary table (no system
# description and no management address).
MAX_LLDP_DETAIL_INTERFACES = 64


def _junos_port(name: str) -> str:
    """Drop the ``.0`` unit (ge-0/0/1.0 -> ge-0/0/1), as the MAC table does."""
    return name.replace(".0", "")


class JuniperJunosScanner(BaseScanner):
    """
    Scanner plugin for Juniper Junos switches.

    Supports: EX2300, EX3400, EX4300, QFX5xxx series
    """

    def connect(self) -> bool:
        """
        Establish SSH connection to Juniper Junos switch.

        Returns:
            True if connection successful, False otherwise
        """
        device_config = {
            "device_type": "juniper_junos",
            "host": self.host,
            "username": self.username,
            "password": self.password,
            "port": self.port,
            "timeout": 30,
            "session_timeout": 60,
        }

        try:
            logger.info(f"🔌 Connecting to Juniper Junos switch at {self.host}...")
            self.connection = open_netmiko(
                ConnectHandler, device_config, ssh_profile=self.ssh_profile
            )

            # Junos CLI - enter operational mode
            self.connection.send_command("set cli screen-length 0")

            logger.info(f"✅ Connected to Juniper Junos switch at {self.host}")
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
        """Close SSH connection to Juniper switch."""
        if self.connection:
            try:
                self.connection.disconnect()
                logger.info(f"🔌 Disconnected from {self.host}")
            except Exception as e:
                logger.warning(f"⚠️ Error during disconnect: {str(e)}")

    def get_mac_address_table(self) -> List[Dict]:
        """
        Get MAC address table from Juniper Junos.

        Returns:
            List of dictionaries with MAC address information
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching MAC address table...")

            # Junos command
            output = self.connection.send_command("show ethernet-switching table")

            devices = self._parse_mac_table(output)
            logger.info(f"✅ Found {len(devices)} MAC addresses")
            return devices

        except Exception as e:
            logger.error(f"❌ Failed to get MAC table: {str(e)}")
            return []

    def get_arp_table(self) -> List[Dict]:
        """
        Get ARP table from Juniper Junos.

        Returns:
            List of dictionaries with IP to MAC mappings
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching ARP table...")

            # Junos command
            output = self.connection.send_command("show arp no-resolve")

            arp_entries = self._parse_arp_table(output)
            logger.info(f"✅ Found {len(arp_entries)} ARP entries")
            return arp_entries

        except Exception as e:
            logger.error(f"❌ Failed to get ARP table: {str(e)}")
            return []

    def get_lldp_neighbors(self) -> List[Dict]:
        """LLDP neighbours from ``show lldp neighbors`` plus per-port detail.

        Junos has no single command with the detail of every neighbour, and
        the summary table has no system description and no management
        address (the address is what links a neighbour to a managed switch
        on the Topology page). So:

        1. ``show lldp neighbors`` lists the ports with a neighbour.
        2. ``show lldp neighbors interface <port>`` reads the detail, only
           for those ports, at most :data:`MAX_LLDP_DETAIL_INTERFACES`.

        A port whose detail read fails or gives nothing keeps its table row.
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []
        try:
            table = run_lldp_command(self.connection, "show lldp neighbors")
        except Exception as e:  # noqa: BLE001 - neighbours are best-effort
            logger.error(f"❌ Failed to get LLDP neighbours: {str(e)}")
            return []
        rows = self._parse_lldp_table(table)
        interfaces: List[str] = []
        for row in rows:
            name = row["local_port"]
            if name not in interfaces:
                interfaces.append(name)
        neighbors: List[Dict] = []
        for index, name in enumerate(interfaces):
            detail: List[Dict] = []
            if index < MAX_LLDP_DETAIL_INTERFACES and SAFE_PORT_RE.match(name):
                try:
                    output = run_lldp_command(
                        self.connection, f"show lldp neighbors interface {name}"
                    )
                    detail = self._parse_lldp_detail(output)
                except Exception as e:  # noqa: BLE001 - keep the table row
                    logger.warning(f"⚠️ LLDP detail failed for {name}: {e}")
            if not detail:
                detail = neighbors_from_blocks(
                    {**r, "local_port": _junos_port(r["local_port"])}
                    for r in rows
                    if r["local_port"] == name
                )
            neighbors.extend(detail)
        if len(interfaces) > MAX_LLDP_DETAIL_INTERFACES:
            logger.info(
                f"LLDP detail read for the first {MAX_LLDP_DETAIL_INTERFACES} of "
                f"{len(interfaces)} ports; the rest use the summary table"
            )
        logger.info(f"✅ Found {len(neighbors)} LLDP neighbours")
        return neighbors

    def _parse_lldp_table(self, output: str) -> List[Dict[str, str]]:
        """Parse the Junos ``show lldp neighbors`` summary table.

        Sample (Juniper documentation format; older releases have no
        "Parent Interface" column):

            Local Interface    Parent Interface    Chassis Id          Port info          System Name
            ge-0/0/0           -                   00:05:86:71:e1:c0   ge-0/0/1           ex-sw2
            xe-0/1/0           ae0                 00:05:86:71:e1:c0   xe-0/1/0           ex-sw2

        Returns rows with the raw local interface name (as the device wants
        it in ``show lldp neighbors interface``).
        """
        rows: List[Dict[str, str]] = []
        has_parent = None
        for raw in (output or "").splitlines():
            line = raw.strip()
            if not line:
                continue
            if line.lower().startswith("local interface"):
                has_parent = "parent" in line.lower()
                continue
            if has_parent is None:
                continue
            tokens = line.split()
            col = 2 if has_parent else 1
            if len(tokens) < col + 1:
                continue
            rows.append(
                {
                    "local_port": tokens[0],
                    "chassis_id": tokens[col],
                    "port_id": tokens[col + 1] if len(tokens) > col + 1 else "",
                    "system_name": " ".join(tokens[col + 2 :]),
                }
            )
        return rows

    def _parse_lldp_detail(self, output: str) -> List[Dict]:
        """Parse Junos ``show lldp neighbors interface <port>``.

        Sample (Juniper documentation format):

            LLDP Neighbor Information:
            Local Information:
            Index: 2 Time to live: 120 Time mark: Fri Oct  9 10:00:00 2020 Age: 21 secs
            Local Interface    : ge-0/0/0
            Parent Interface   : -
            Local Port ID      : 513
            Ageout Count       : 0

            Neighbour Information:
            Chassis type       : Mac address
            Chassis ID         : 00:05:86:71:e1:c0
            Port type          : Locally assigned
            Port ID            : 514
            Port description   : ge-0/0/1
            System name        : ex-sw2

            System Description : Juniper Networks, Inc. ex2300-24p Ethernet Switch, kernel JUNOS 20.4R3-S2.6, Build date: 2021-11-02 20:24:23 UTC Copyright (c) 1996-2021 Juniper Networks, Inc.

            System capabilities
                    Supported: Bridge Router
                    Enabled  : Bridge Router

            Management Info
                    Type              : IPv4
                    Address           : 10.0.0.2
                    Port ID           : 1

        A numeric (locally assigned) port ID is replaced by the port
        description. The local port loses its ``.0`` unit, as in the MAC
        table.
        """
        blocks = parse_key_value_blocks(
            output, _LLDP_KEYS, separator=None, record_keys=("local_port", "chassis_id")
        )
        for block in blocks:
            if block.get("local_port"):
                block["local_port"] = _junos_port(block["local_port"])
        return neighbors_from_blocks(blocks)

    def get_device_info(self) -> Dict:
        """Hostname, model and Junos version from ``show version``."""
        return self._device_info_from(["show version"], self._parse_show_version)

    def _parse_show_version(self, output: str) -> Dict:
        """Parse Junos ``show version`` (first member on a virtual chassis).

        Example lines:
            Hostname: ex2300-01
            Model: ex2300-24p
            Junos: 20.4R3-S2.6
            JUNOS Base OS boot [15.1R7.9]   (older releases, no "Junos:" line)
        """
        hostname = re.search(r"^\s*Hostname:\s*(\S+)", output, re.MULTILINE)
        model = re.search(r"^\s*Model:\s*(\S+)", output, re.MULTILINE)
        version = re.search(r"^\s*Junos:\s*(\S+)", output, re.MULTILINE)
        if not version:
            version = re.search(r"^\s*JUNOS Base OS boot \[([^\]]+)\]", output, re.M)
        return {
            "hostname": hostname.group(1) if hostname else None,
            "model": model.group(1) if model else None,
            "version": version.group(1) if version else None,
        }

    def _parse_mac_table(self, output: str) -> List[Dict]:
        """
        Parse MAC address table output from Juniper Junos.

        Example output:
        MAC flags       (S -static MAC, D -dynamic MAC, L -locally learned, C -Control MAC
            O -OVSDB MAC, SE -Statistics enabled, NM -Non configured MAC, R -Remote PE MAC)

        Ethernet switching table : 5 entries, 5 learned
        Routing instance : default-switch
          Vlan                MAC                 MAC      Logical          NH        RTR
          name                address             flags    interface        Index     ID
          vlan1               00:11:22:33:44:55   D        ge-0/0/1.0
          vlan1               aa:bb:cc:dd:ee:ff   D        ge-0/0/2.0

        Args:
            output: Raw command output

        Returns:
            List of parsed MAC entries
        """
        devices = []

        # Juniper MAC format: 00:11:22:33:44:55
        mac_pattern = r"(\S+)\s+([0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2})\s+\S+\s+(\S+)"

        for line in output.split("\n"):
            # Skip header lines
            if any(
                skip in line.lower()
                for skip in [
                    "mac flags",
                    "ethernet switching",
                    "routing instance",
                    "vlan",
                    "name",
                    "address",
                    "flags",
                    "---",
                ]
            ):
                continue

            match = re.search(mac_pattern, line)
            if match:
                vlan = match.group(1)
                mac = match.group(2)
                port = match.group(3)

                # Remove .0 from port if present (ge-0/0/1.0 -> ge-0/0/1)
                port = _junos_port(port)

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
        Parse ARP table output from Juniper Junos.

        Example output:
        MAC Address       Address         Name                      Interface           Flags
        00:11:22:33:44:55 192.168.1.1     192.168.1.1               vlan.0              none
        aa:bb:cc:dd:ee:ff 192.168.1.10    192.168.1.10              vlan.0              none

        Args:
            output: Raw command output

        Returns:
            List of parsed ARP entries
        """
        arp_entries = []

        # Pattern to match ARP lines
        arp_pattern = r"([0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2})\s+(\d+\.\d+\.\d+\.\d+)"

        for line in output.split("\n"):
            # Skip header lines
            if any(
                skip in line.lower()
                for skip in ["mac address", "address", "name", "interface", "flags"]
            ):
                continue

            match = re.search(arp_pattern, line)
            if match:
                mac = match.group(1)
                ip = match.group(2)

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
        """Juniper Junos: ``show interfaces terse`` + ``show interfaces descriptions``.

        ``terse`` gives the admin / link state per interface; ``descriptions``
        gives the operator-set description if any. We merge the two so a
        Junos interface row carries both the link state AND the description
        the operator set with ``set interfaces <iface> description ...``.
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return {}
        try:
            logger.info("📡 Fetching interface details (Juniper Junos)...")
            terse = self.connection.send_command("show interfaces terse")
            interfaces = self._parse_interface_status(terse)
            # Best-effort description fetch; ignore failures - link state is
            # the must-have field, descriptions are nice-to-have.
            try:
                desc_out = self.connection.send_command("show interfaces descriptions")
                descs = self._parse_interface_descriptions(desc_out)
                for iface, d in descs.items():
                    if iface in interfaces:
                        interfaces[iface]["description"] = d
            except Exception:  # noqa: BLE001
                logger.debug("Junos descriptions fetch failed; carrying on without")
            logger.info(f"✅ Found details for {len(interfaces)} interfaces")
            return interfaces
        except Exception as e:  # noqa: BLE001
            logger.error(f"❌ Failed to get interface details: {str(e)}")
            return {}

    def _parse_interface_status(self, output: str) -> Dict[str, Dict]:
        """Parse ``show interfaces terse``.

        Sample:
            Interface               Admin Link Proto    Local                 Remote
            ge-0/0/0                up    up
            ge-0/0/0.0              up    up   inet     10.0.0.1/24
            ge-0/0/1                up    down
            xe-1/1/0                down  down
        """
        interfaces: Dict[str, Dict] = {}
        for raw in output.splitlines():
            line = raw.rstrip()
            if not line or line.lstrip().lower().startswith("interface"):
                continue
            tokens = line.split()
            if len(tokens) < 3:
                continue
            iface = tokens[0]
            # Skip logical sub-units (ge-0/0/0.0) - keep only physical interface rows.
            if "." in iface:
                continue
            # Skip non-physical (lo0, em0 etc. are fine to keep; but Admin must be next).
            admin = tokens[1].lower()
            link = tokens[2].lower()
            if admin not in ("up", "down") or link not in ("up", "down"):
                continue
            interfaces[iface] = {
                "status": "up" if link == "up" else "down",
                "speed": "auto",  # `terse` doesn't carry speed; would need
                # `show interfaces extensive` for that
                "duplex": "auto",
                "description": None,
            }
        return interfaces

    def _parse_interface_descriptions(self, output: str) -> Dict[str, str]:
        """Parse ``show interfaces descriptions``.

        Sample:
            Interface       Admin Link Description
            ge-0/0/0        up    up   uplink-to-core
            ge-0/0/1        up    up   server-1
        """
        out: Dict[str, str] = {}
        for raw in output.splitlines():
            line = raw.rstrip()
            if not line or line.lstrip().lower().startswith("interface"):
                continue
            tokens = line.split(maxsplit=3)
            if len(tokens) < 4:
                continue
            out[tokens[0]] = tokens[3]
        return out
