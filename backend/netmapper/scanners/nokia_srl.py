"""
Nokia SR Linux Scanner Plugin

Scanner for Nokia SR Linux network operating system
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


class NokiaSRLScanner(BaseScanner):
    """Scanner plugin for Nokia SR Linux switches"""

    def connect(self) -> bool:
        """
        Establish SSH connection to Nokia SR Linux switch.

        Returns:
            True if connection successful, False otherwise
        """
        device_config = {
            "device_type": "linux",  # Nokia SR Linux is Linux-based
            "host": self.host,
            "username": self.username,
            "password": self.password,
            "port": self.port,
            "timeout": 30,
            "session_timeout": 60,
        }

        try:
            logger.info(f"🔌 Connecting to Nokia SR Linux at {self.host}...")
            self.connection = open_netmiko(
                ConnectHandler, device_config, ssh_profile=self.ssh_profile
            )
            logger.info(f"✅ Connected to Nokia SR Linux at {self.host}")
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
        """Close SSH connection to Nokia SR Linux switch."""
        if self.connection:
            try:
                self.connection.disconnect()
                logger.info(f"🔌 Disconnected from {self.host}")
            except Exception as e:
                logger.warning(f"⚠️ Error during disconnect: {str(e)}")

    def get_mac_address_table(self) -> List[Dict]:
        """
        Get MAC address table from Nokia SR Linux switch.

        Returns:
            List of dictionaries with MAC address information
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching MAC address table...")

            # Nokia SR Linux command to show MAC table
            # Command: show platform linecard 1 forwarding-complex 0 mac-table all
            output = self.connection.send_command(
                "show platform linecard 1 forwarding-complex 0 mac-table all",
                expect_string=r"--\{ .* \}--",
            )

            devices = self._parse_mac_table(output)
            logger.info(f"✅ Found {len(devices)} MAC addresses")
            return devices

        except Exception as e:
            logger.error(f"❌ Failed to get MAC table: {str(e)}")
            logger.debug("Trying alternative command...")

            # Try alternative: show network-instance default bridge-table mac-table all
            try:
                output = self.connection.send_command(
                    "show network-instance default bridge-table mac-table all",
                    expect_string=r"--\{ .* \}--",
                )
                devices = self._parse_mac_table_alt(output)
                logger.info(
                    f"✅ Found {len(devices)} MAC addresses (alternative method)"
                )
                return devices
            except Exception as e2:
                logger.error(f"❌ Alternative method also failed: {str(e2)}")
                return []

    def get_arp_table(self) -> List[Dict]:
        """
        Get ARP table from Nokia SR Linux switch.

        Returns:
            List of dictionaries with IP to MAC mappings
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching ARP table...")

            # Nokia SR Linux command to show ARP/neighbor table
            output = self.connection.send_command(
                "show network-instance default arp", expect_string=r"--\{ .* \}--"
            )

            arp_entries = self._parse_arp_table(output)
            logger.info(f"✅ Found {len(arp_entries)} ARP entries")
            return arp_entries

        except Exception as e:
            logger.error(f"❌ Failed to get ARP table: {str(e)}")
            return []

    def _parse_mac_table(self, output: str) -> List[Dict]:
        """
        Parse MAC address table output from Nokia SR Linux.

        Example output:
        +----------------+-------+----------+--------+-------+-------+
        |   MAC Address  | VlanId | IfIndex | Port   | Type  | Age   |
        +----------------+-------+----------+--------+-------+-------+
        | 00:11:22:33:44 |   100 |    5     | e1-1   | learnt|  300  |
        +----------------+-------+----------+--------+-------+-------+

        Args:
            output: Raw command output

        Returns:
            List of parsed MAC entries
        """
        devices = []

        # Pattern to match MAC address lines
        # Look for MAC addresses in standard format
        mac_pattern = r"([0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2})"

        for line in output.split("\n"):
            # Skip header lines and separators
            if "+--" in line or "MAC Address" in line:
                continue

            match = re.search(mac_pattern, line)
            if match:
                mac = match.group(1)

                # Try to extract VLAN and port from the line
                parts = line.split("|")
                vlan = None
                port = None

                if len(parts) >= 4:
                    try:
                        vlan = parts[1].strip() if len(parts) > 1 else None
                        port = parts[3].strip() if len(parts) > 3 else None
                    except Exception:  # noqa: BLE001 - parsing fallback
                        pass

                # Normalize MAC address using base class method
                mac_standard = self.normalize_mac(mac)

                if mac_standard:
                    devices.append(
                        {
                            "mac_address": mac_standard,
                            "vlan": vlan or "default",
                            "port": port or "unknown",
                        }
                    )
                    logger.debug(
                        f"  📌 MAC: {mac_standard}, VLAN: {vlan}, Port: {port}"
                    )

        return devices

    def _parse_mac_table_alt(self, output: str) -> List[Dict]:
        """
        Parse MAC address table using alternative Nokia SR Linux output format.

        Args:
            output: Raw command output

        Returns:
            List of parsed MAC entries
        """
        devices = []

        # Simple MAC extraction for now
        mac_pattern = r"([0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2})"

        for line in output.split("\n"):
            match = re.search(mac_pattern, line)
            if match:
                mac = match.group(1)
                mac_standard = self.normalize_mac(mac)

                if mac_standard:
                    devices.append(
                        {
                            "mac_address": mac_standard,
                            "vlan": "default",
                            "port": "unknown",
                        }
                    )

        return devices

    def _parse_arp_table(self, output: str) -> List[Dict]:
        """
        Parse ARP table output from Nokia SR Linux.

        Example output:
        +----------------+-------------------+----------+-------+
        | IP Address     | MAC Address       | Interface| State |
        +----------------+-------------------+----------+-------+
        | 192.168.1.10   | 00:11:22:33:44:55 | e1-1     | reachable |
        +----------------+-------------------+----------+-------+

        Args:
            output: Raw command output

        Returns:
            List of parsed ARP entries
        """
        arp_entries = []

        # Pattern to match IP and MAC address
        ip_pattern = r"(\d+\.\d+\.\d+\.\d+)"
        mac_pattern = r"([0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2})"

        for line in output.split("\n"):
            # Skip header lines
            if "+--" in line or "IP Address" in line:
                continue

            ip_match = re.search(ip_pattern, line)
            mac_match = re.search(mac_pattern, line)

            if ip_match and mac_match:
                ip = ip_match.group(1)
                mac = mac_match.group(1)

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
        Get Nokia SR Linux device information (hostname, model, version).

        Returns:
            Dictionary with device info
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return {}

        try:
            logger.info("📡 Fetching device information...")

            # Get hostname and version info.
            # netmiko's send_command_timing does NOT accept expect_string;
            # use send_command for prompt-pattern-based termination. The MAC
            # and ARP retrieval paths in this same scanner use send_command
            # for the same reason - this call (and the LLDP/interface ones
            # below) were the stragglers that still used the wrong helper.
            # "show version" lists Hostname, Chassis Type and Software
            # Version as "Key : value" lines. "info system" (used before)
            # carries no chassis type or software version.
            output = self.connection.send_command(
                "show version", expect_string=r"--\{ .* \}--"
            )

            hostname, model, version = self._parse_device_info(output)

            device_info = {"hostname": hostname, "model": model, "version": version}

            logger.info(f"✅ Device: {hostname} ({model}) - {version}")
            return device_info

        except Exception as e:
            logger.error(f"❌ Failed to get device info: {str(e)}")
            return {}

    def get_lldp_neighbors(self) -> List[Dict]:
        """
        Get LLDP neighbor information from Nokia SR Linux switch.

        Uses ``show system lldp neighbor`` which emits a clean ASCII
        table - far easier to parse correctly than the YANG-style
        ``info system lldp interface * neighbor`` (which the previous
        implementation tried to parse and emitted nonsense rows with
        ``local_port='*'`` and ``neighbor_device='unknown'`` because
        the command-echo line itself matched the parser's regex).

        Returns:
            List of neighbor dictionaries.
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return []

        try:
            logger.info("📡 Fetching LLDP neighbors...")
            output = self.connection.send_command(
                "show system lldp neighbor", expect_string=r"--\{ .* \}--"
            )

            neighbors = self._parse_lldp_neighbors_srl(output)
            logger.info(f"✅ Found {len(neighbors)} LLDP neighbors")
            return neighbors

        except Exception as e:
            logger.error(f"❌ Failed to get LLDP neighbors: {str(e)}")
            return []

    def get_interface_details(self) -> Dict[str, Dict]:
        """
        Get interface details (status, speed, duplex, description) from Nokia SR Linux.

        Returns:
            Dictionary mapping interface names to their details
        """
        if not self.connection:
            logger.error("❌ Not connected to switch")
            return {}

        try:
            logger.info("📡 Fetching interface details...")

            # Get interface information
            output = self.connection.send_command(
                "info interface * admin-state oper-state description",
                expect_string=r"--\{ .* \}--",
            )

            interfaces = self._parse_interface_details_srl(output)

            logger.info(f"✅ Found details for {len(interfaces)} interfaces")
            return interfaces

        except Exception as e:
            logger.error(f"❌ Failed to get interface details: {str(e)}")
            return {}

    def _parse_device_info(self, output: str) -> tuple:
        """
        Parse device information from Nokia SR Linux ``show version``.

        Example lines:
            Hostname             : srl1
            Chassis Type         : 7220 IXR-D2L
            Software Version     : v24.10.1

        The older ``info system`` shape (``hostname srl1``) is still read.

        Args:
            output: Raw command output

        Returns:
            Tuple of (hostname, model, version)
        """
        hostname = "unknown"
        model = "Nokia SR Linux"
        version = "unknown"

        kv_host = re.search(r"^\s*Hostname\s*:\s*(\S+)", output, re.MULTILINE)
        kv_model = re.search(r"^\s*Chassis Type\s*:\s*(.+?)\s*$", output, re.MULTILINE)
        kv_version = re.search(
            r"^\s*Software Version\s*:\s*(\S+)", output, re.MULTILINE
        )
        if kv_host or kv_model or kv_version:
            if kv_host:
                hostname = kv_host.group(1)
            if kv_model:
                model = kv_model.group(1)
            if kv_version:
                version = kv_version.group(1)
            return hostname, model, version

        for line in output.split("\n"):
            # Look for hostname
            if "hostname" in line.lower():
                match = re.search(r"hostname\s+(\S+)", line, re.IGNORECASE)
                if match:
                    hostname = match.group(1)
            # Look for version
            elif "version" in line.lower():
                match = re.search(r'version\s+"?([^"]+)"?', line, re.IGNORECASE)
                if match:
                    version = match.group(1).strip('"')

        return hostname, model, version

    def _parse_lldp_neighbors_srl(self, output: str) -> List[Dict]:
        """
        Parse `show system lldp neighbor` table output from Nokia SR Linux.

        Sample input (header + separator + rows):

            +--------------+------------------+----------------------+...
            |     Name     |     Neighbor     | Neighbor System Name |...
            +==============+==================+======================+...
            | ethernet-1/2 | AA:E4:77:99:24:E3| frr-switch           |...
            | mgmt0        | AA:E4:77:99:24:E3| frr-switch           |...
            +--------------+------------------+----------------------+...

        Columns observed (SR Linux 26.x):
          0  Name                      -> local_port
          1  Neighbor                  -> neighbour chassis MAC (we
                                          stash as `neighbor_ip` since
                                          it's the most stable
                                          identifier; SR Linux does NOT
                                          surface the neighbour's
                                          management IP in this table)
          2  Neighbor System Name      -> neighbor_device
          3  Neighbor Chassis ID       -> currently unused (same as col 1)
          4  Neighbor First Message    -> ignored
          5  Neighbor Last Update      -> ignored
          6  Neighbor Port             -> neighbor_port

        Header detection: a row whose Name column is literally "Name"
        or whose cells contain "+===" (the rule under the header) is
        skipped. Separator rows (`+----+----+...`) are skipped too.
        """
        neighbors: List[Dict] = []
        for raw in output.splitlines():
            line = raw.strip()
            # Skip empty + separator + the YANG status footer
            if not line:
                continue
            if line.startswith("+") and ("-" in line or "=" in line):
                continue
            if not line.startswith("|"):
                continue
            # Split on `|` and strip each cell. The first and last
            # elements after split are empty (because the row starts
            # and ends with `|`); drop them.
            cells = [c.strip() for c in line.split("|")[1:-1]]
            if len(cells) < 7:
                continue
            (
                name,
                neighbor_chassis,
                sys_name,
                _chassis_id,
                _first,
                _last,
                neighbor_port,
            ) = cells[:7]
            # Header row - cell 0 is the literal "Name" word
            if name.lower() == "name":
                continue
            # Some SR Linux versions emit a "(empty)" placeholder when
            # there are zero neighbours; treat it as no data
            if name.lower().startswith("(empty"):
                continue
            neighbors.append(
                {
                    "local_port": name,
                    "neighbor_device": sys_name or None,
                    "neighbor_port": neighbor_port or None,
                    "neighbor_platform": None,
                    # The chassis-MAC is the only stable peer identifier
                    # SR Linux gives us in this table; surface it on
                    # `neighbor_ip` so the Topology page has SOMETHING
                    # to render as the peer label when the system-name
                    # column is empty.
                    "neighbor_ip": neighbor_chassis or None,
                    "neighbor_capabilities": None,
                }
            )
            logger.debug(f"  📌 {name} -> {sys_name} ({neighbor_port})")
        return neighbors

    def _parse_interface_details_srl(self, output: str) -> Dict[str, Dict]:
        """
        Parse interface details from Nokia SR Linux.

        Args:
            output: Raw command output

        Returns:
            Dictionary mapping interface names to their details
        """
        interfaces = {}
        current_interface = None

        for line in output.split("\n"):
            # Look for interface lines
            if "interface" in line.lower():
                match = re.search(r"interface\s+(\S+)", line)
                if match:
                    current_interface = match.group(1)
                    if current_interface not in interfaces:
                        interfaces[current_interface] = {
                            "status": "unknown",
                            "speed": "auto",
                            "duplex": "auto",
                            "description": None,
                        }

            if current_interface:
                # Look for admin-state
                if "admin-state" in line.lower():
                    if "enable" in line.lower():
                        interfaces[current_interface]["status"] = "up"
                    else:
                        interfaces[current_interface]["status"] = "down"

                # Look for oper-state
                elif "oper-state" in line.lower():
                    if "up" in line.lower():
                        interfaces[current_interface]["status"] = "up"
                    elif "down" in line.lower():
                        interfaces[current_interface]["status"] = "down"

                # Look for description
                elif "description" in line.lower():
                    match = re.search(r'description\s+"?([^"]+)"?', line)
                    if match:
                        desc = match.group(1).strip('"')
                        if desc:
                            interfaces[current_interface]["description"] = desc

        return interfaces
