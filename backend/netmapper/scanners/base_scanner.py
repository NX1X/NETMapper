"""
Base Scanner Module

This module defines the abstract base class that all vendor-specific scanner
plugins must implement. This ensures a consistent interface across all scanners.
"""

import tempfile
import os
from abc import ABC, abstractmethod
from typing import Any, Callable, List, Dict, Optional
import logging

from netmapper.exceptions import ScannerError

logger = logging.getLogger(__name__)


class BaseScanner(ABC):
    """
    Abstract base class for all network device scanners.

    All vendor-specific scanner plugins must inherit from this class and
    implement the required abstract methods.

    SSH key auth (experimental):
    When ``auth_method='ssh_key'`` is passed, the scanner will attempt to
    authenticate with the provided private key instead of a password.  Not every
    vendor scanner has been tested with key auth; the experimental status is
    documented here and in the endpoint docs.  The ``ssh_key_private`` field is
    expected to be a PEM-formatted private key string (already decrypted by the
    EncryptedString TypeDecorator before reaching this constructor).  The
    ``ssh_key_passphrase`` is optional.

    SSH profile: ``ssh_profile`` is the switch's stored value: ``default``,
    ``strict``, ``compat``, ``legacy`` or ``telnet`` (see
    ``netmapper.ssh_profiles``). ``ScannerFactory.create`` sets it on the
    instance after construction, so scanner classes with their own
    ``__init__`` signature keep working. SSH scanners pass it to
    ``open_netmiko``, which resolves ``default`` to the global default and
    applies it. With ``legacy`` the connection is an asyncssh adapter with
    the same ``send_command`` API.
    """

    # Class default (follow the global default); ScannerFactory.create sets
    # the switch's value.
    ssh_profile: str = "default"

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = 22,
        auth_method: str = "password",
        ssh_key_private: Optional[str] = None,
        ssh_key_passphrase: Optional[str] = None,
    ):
        """
        Initialize the scanner.

        Args:
            host: IP address or hostname of the switch
            username: SSH username
            password: SSH password (used when auth_method='password')
            port: SSH port (default: 22)
            auth_method: "password" (default) or "ssh_key" (experimental)
            ssh_key_private: PEM private key string (used when auth_method='ssh_key')
            ssh_key_passphrase: Optional passphrase for the private key
        """
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.auth_method = auth_method
        self.ssh_key_private = ssh_key_private
        self.ssh_key_passphrase = ssh_key_passphrase
        # netmiko's BaseConnection annotates send_command() as returning
        # str | list | dict (the textfsm/genie modes, never used here), so the
        # handle is kept as Any rather than forcing a str() at every call site.
        self.connection: Optional[Any] = None
        self._ssh_key_tmpfile: Optional[str] = None

    @abstractmethod
    def connect(self) -> bool:
        """
        Establish SSH connection to the switch.

        Returns:
            True if connection successful, False otherwise
        """
        pass

    @abstractmethod
    def disconnect(self) -> None:
        """Close the SSH connection."""
        pass

    @abstractmethod
    def get_mac_address_table(self) -> List[Dict]:
        """
        Retrieve MAC address table from the switch.

        Returns:
            List of dictionaries with MAC table entries.
            Each dict should have: mac_address, port, vlan
        """
        pass

    @abstractmethod
    def get_arp_table(self) -> List[Dict]:
        """
        Retrieve ARP table from the switch.

        Returns:
            List of dictionaries with ARP table entries.
            Each dict should have: ip_address, mac_address
        """
        pass

    def get_device_info(self) -> Optional[Dict]:
        """
        Get device information (hostname, model, version).

        This is an optional method. Scanners should implement it if the
        device supports retrieving this information.

        Returns:
            Dictionary with device info or None if not supported:
            {
                'hostname': str,
                'model': str,
                'version': str,
                'sys_descr': str (optional, raw SNMP sysDescr)
            }

        Called by scan() after connect(), so implementations can use the
        open session. Missing values may be None; the caller keeps the
        stored value then.
        """
        logger.warning(
            f"get_device_info() not implemented for {self.__class__.__name__}"
        )
        return None

    def _device_info_from(
        self, commands: List[str], parse: Callable[[str], Dict]
    ) -> Dict:
        """Run ``commands`` on the open session and parse the joined output.

        Shared by the SSH vendor scanners' get_device_info(). Returns {}
        when there is no session or a command fails, so a switch that does
        not allow a command still scans.
        """
        if not self.connection:
            return {}
        try:
            outputs = [str(self.connection.send_command(cmd)) for cmd in commands]
            return parse("\n".join(outputs)) or {}
        except Exception as e:  # noqa: BLE001 - device info is best-effort
            logger.warning(f"⚠️ Could not read device info from {self.host}: {e}")
            return {}

    def get_lldp_neighbors(self) -> List[Dict]:
        """
        Get LLDP/CDP neighbor information.

        This is an optional method. Scanners should implement it if the
        device supports LLDP or CDP.

        Returns:
            List of dictionaries with neighbor information:
            Each dict should have:
            {
                'local_port': str,
                'neighbor_device': str,
                'neighbor_port': str,
                'neighbor_platform': str (optional),
                'neighbor_software_version': str (optional),
                'neighbor_ip': str (optional),
                'neighbor_capabilities': str (optional),
                'neighbor_chassis_mac': str (optional, not stored; used to
                    match an end device),
                'med_software_revision': str (optional, LLDP-MED inventory
                    software revision; fills Device.os_version)
            }
        """
        logger.warning(
            f"get_lldp_neighbors() not implemented for {self.__class__.__name__}"
        )
        return []

    def get_interface_details(self) -> Dict[str, Dict]:
        """
        Get detailed interface information (status, speed, duplex, description).

        This is an optional method. Scanners should implement it if the
        device supports retrieving interface details.

        Returns:
            Dictionary mapping interface names to their details:
            {
                'GE1/0/1': {
                    'status': 'up' or 'down' or 'admin-down',
                    'speed': '1000' (in Mbps),
                    'duplex': 'full' or 'half' or 'auto',
                    'description': 'User workstation port'
                }
            }
        """
        logger.warning(
            f"get_interface_details() not implemented for {self.__class__.__name__}"
        )
        return {}

    def _build_netmiko_kwargs(self, device_type: str) -> Dict:
        """Build the netmiko ConnectHandler keyword-argument dict.

        Handles both ``auth_method='password'`` (default) and
        ``auth_method='ssh_key'`` (experimental).

        For SSH key auth the private key PEM is written to a NamedTemporaryFile
        so netmiko/paramiko can read it by path.  The temp file is deleted after
        the dict is returned; the caller must not hold a reference past the
        connection teardown.  A reference to the temp file object is stored on
        ``self._ssh_key_tmpfile`` so it is not garbage-collected (and therefore
        not deleted) while the connection is active; ``disconnect()`` must clear
        this attribute.

        NOT every vendor scanner uses this helper (some open their own
        ConnectHandler directly).  Subclasses that do should call this method
        and pass the result to ``ConnectHandler(**kwargs)``.
        """
        kwargs: Dict = {
            "device_type": device_type,
            "host": self.host,
            "username": self.username,
            "port": self.port,
        }

        if self.auth_method == "ssh_key" and self.ssh_key_private:
            # Write the PEM key to a temp file that persists for the connection.
            tmp = tempfile.NamedTemporaryFile(
                mode="w",
                suffix=".pem",
                delete=False,
            )
            tmp.write(self.ssh_key_private)
            tmp.flush()
            tmp.close()
            # Store ref so the file lives until disconnect() clears it.
            self._ssh_key_tmpfile = tmp.name
            kwargs["use_keys"] = True
            kwargs["key_file"] = tmp.name
            if self.ssh_key_passphrase:
                kwargs["passphrase"] = self.ssh_key_passphrase
            # No password field when using key auth.
        else:
            kwargs["password"] = self.password
            self._ssh_key_tmpfile = None

        return kwargs

    def _cleanup_ssh_key_tmpfile(self) -> None:
        """Remove the temporary SSH key file if one was written."""
        path = getattr(self, "_ssh_key_tmpfile", None)
        if path and os.path.exists(path):
            try:
                os.unlink(path)
            except OSError:
                logger.debug("Could not delete SSH key tmpfile %s", path)
        self._ssh_key_tmpfile = None

    def scan(self) -> List[Dict]:
        """
        Main scanning method. Connects to switch, retrieves MAC + ARP +
        interface details, merges into device rows, and ALSO fetches LLDP/CDP
        neighbours so the Topology page can render edges between switches.

        Returns:
            List of discovered devices with MAC, IP, port, VLAN information.
            LLDP/CDP neighbours are stashed on ``self._last_neighbors`` so
            the caller (``main._run_scan``) can persist them into the
            ``neighbors`` table without needing a second SSH session.

        Raises:
            ScannerError: the connection failed or a fetch raised. The scan
                loop in ``main._run_scan_inner`` catches this and marks the
                switch offline. Returning [] here instead made an
                unreachable switch look like a successful, empty scan, so
                its status chip showed "online".
        """
        # The caller pulls from this attribute after scan() returns. Always
        # reset to [] before fetch so a connect-fail / fetch-fail run does
        # NOT carry stale neighbours over from a previous scan.
        self._last_neighbors: List[Dict] = []
        # Number of ARP entries this scan returned, for the scan record
        # (``scan_history.arp_entry_count``). None until the fetch succeeds.
        self._last_arp_count: Optional[int] = None
        # Result of get_device_info() for this scan ({} when not available).
        # The caller stores it on the Switch row.
        self._last_device_info: Dict = {}

        try:
            logger.info(f"🔌 Connecting to {self.host}...")
            if not self.connect():
                logger.error(f"❌ Failed to connect to {self.host}")
                raise ScannerError(
                    f"Could not connect to {self.host} (timeout, refused "
                    f"connection or failed login; see the backend log)"
                )

            # Model / firmware version / hostname from "show version" (or
            # the vendor's equivalent). It needs the open session, so it runs
            # here and not before scan(). Best-effort: a failure leaves {}.
            try:
                self._last_device_info = self.get_device_info() or {}
            except Exception as e:  # noqa: BLE001 - device info is nice-to-have
                logger.warning(f"⚠️ Device info fetch failed for {self.host}: {e}")
                self._last_device_info = {}

            logger.info(f"📋 Getting MAC address table from {self.host}...")
            mac_table = self.get_mac_address_table()
            logger.info(f"✅ Found {len(mac_table)} MAC entries")

            logger.info(f"📋 Getting ARP table from {self.host}...")
            arp_table = self.get_arp_table()
            logger.info(f"✅ Found {len(arp_table)} ARP entries")
            self._last_arp_count = len(arp_table)

            # Get interface details
            logger.info(f"📋 Getting interface details from {self.host}...")
            interface_details = self.get_interface_details()
            if interface_details:
                logger.info(f"✅ Found details for {len(interface_details)} interfaces")

            # Get LLDP/CDP neighbours so the Topology page can draw
            # edges between switches. Best-effort - a vendor scanner that
            # doesn't implement it returns [] (the BaseScanner default) and
            # the scan continues normally. Stash on the instance for the
            # caller to persist into the `neighbors` table.
            logger.info(f"📋 Getting LLDP/CDP neighbours from {self.host}...")
            try:
                self._last_neighbors = self.get_lldp_neighbors() or []
                if self._last_neighbors:
                    logger.info(
                        f"✅ Found {len(self._last_neighbors)} LLDP/CDP neighbours"
                    )
            except Exception as e:  # noqa: BLE001 - neighbours are nice-to-have
                logger.warning(
                    f"⚠️ LLDP/CDP fetch failed for {self.host}: {e}; "
                    f"continuing without neighbour data"
                )
                self._last_neighbors = []

            # Merge MAC and ARP tables
            devices = self._merge_tables(mac_table, arp_table, interface_details)
            logger.info(f"✅ Discovered {len(devices)} devices")

            return devices

        except ScannerError:
            raise
        except Exception as e:
            logger.error(f"❌ Scan failed for {self.host}: {str(e)}")
            raise ScannerError(f"Scan failed for {self.host}: {e}") from e
        finally:
            self.disconnect()

    def _merge_tables(
        self,
        mac_table: List[Dict],
        arp_table: List[Dict],
        interface_details: Optional[Dict[str, Dict]] = None,
    ) -> List[Dict]:
        """
        Merge MAC address table, ARP table, and interface details.

        Args:
            mac_table: List of MAC table entries
            arp_table: List of ARP table entries
            interface_details: Optional dict mapping interface names to their details

        Returns:
            List of merged device information
        """
        # Create lookup dict for ARP entries by MAC address
        arp_by_mac = {}
        for arp_entry in arp_table:
            mac = self.normalize_mac(arp_entry.get("mac_address", ""))
            if mac:
                arp_by_mac[mac] = arp_entry.get("ip_address")

        # Merge data
        devices = []
        for mac_entry in mac_table:
            mac = self.normalize_mac(mac_entry.get("mac_address", ""))
            if not mac:
                continue

            port = mac_entry.get("port")

            device = {
                "mac_address": mac,
                "ip_address": arp_by_mac.get(mac),
                "port": port,
                "vlan": mac_entry.get("vlan"),
            }

            # A scanner that knows the device's hostname puts it on the MAC
            # entry (the mock lab does). Keep it, so the inventory does not
            # fall back to reverse DNS. Absent for real scanners today.
            if mac_entry.get("hostname"):
                device["hostname"] = mac_entry["hostname"]

            # Add interface details if available
            if interface_details and port in interface_details:
                port_info = interface_details[port]
                device["port_status"] = port_info.get("status")
                device["port_speed"] = port_info.get("speed")
                device["port_duplex"] = port_info.get("duplex")
                device["interface_description"] = port_info.get("description")

            devices.append(device)

        return devices

    def normalize_mac(self, mac: str) -> str:
        """
        Normalize MAC address to standard format (aa:bb:cc:dd:ee:ff).

        Args:
            mac: MAC address in any format

        Returns:
            MAC address in aa:bb:cc:dd:ee:ff format (lowercase)
        """
        if not mac:
            return ""

        # Remove all separators and convert to lowercase
        mac = mac.replace(":", "").replace("-", "").replace(".", "").lower()

        # Validate length
        if len(mac) != 12:
            logger.warning(f"⚠️ Invalid MAC address length: {mac}")
            return ""

        # Validate hex characters
        if not all(c in "0123456789abcdef" for c in mac):
            logger.warning(f"⚠️ Invalid MAC address characters: {mac}")
            return ""

        # Format as aa:bb:cc:dd:ee:ff
        return ":".join(mac[i : i + 2] for i in range(0, 12, 2))

    def __enter__(self):
        """Context manager entry."""
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        self.disconnect()
