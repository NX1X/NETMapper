"""SONiC scanner plugin.

Drives a SONiC NOS device (typically the open-source virtual switch
`docker-sonic-vs`, but the same CLI is what ships on hardware SONiC).
SSH lands in a Debian shell as `admin`; the `show` family of commands
(`show mac`, `show arp`, `show lldp table`, `show interfaces status`,
`show version`) are Click wrappers under `/usr/local/bin/show` that emit
column-formatted text suitable for line-oriented parsing.

Why `device_type='linux'` in netmiko: SONiC's interactive prompt is a
plain bash prompt (`admin@sonic:~$`). There is no vendor-specific CLI
mode to enter, no `enable`, no `terminal length 0`. Treating it as a
Linux host means netmiko's prompt detection works out of the box and we
don't fight a missing vendor profile.
"""

from __future__ import annotations

import logging
import re
from typing import Dict, List, Tuple

from netmiko import ConnectHandler
from netmiko.exceptions import (
    NetmikoAuthenticationException,
    NetmikoTimeoutException,
)

from netmapper.exceptions import SshAlgorithmError
from netmapper.firmware import clean, parse_sys_descr
from netmapper.ssh_host_keys import HostKeyError, open_netmiko

from .base_scanner import BaseScanner

logger = logging.getLogger(__name__)


class SonicScanner(BaseScanner):
    """Scanner plugin for SONiC (Software for Open Networking in the Cloud)."""

    def connect(self) -> bool:
        """Open an SSH session to the SONiC device.

        Returns True on success, False on timeout / auth failure / any
        other connection error. Failures are logged at error level so
        the caller (BaseScanner.scan) can decide whether to abort.
        """
        device_config = {
            # SONiC's shell is plain bash; the `linux` profile handles
            # prompt detection and `send_command` without trying to
            # send vendor-specific pager/mode commands that would fail.
            "device_type": "linux",
            "host": self.host,
            "username": self.username,
            "password": self.password,
            "port": self.port,
            "timeout": 30,
            "session_timeout": 60,
        }

        try:
            logger.info(f"Connecting to SONiC at {self.host}:{self.port}...")
            self.connection = open_netmiko(
                ConnectHandler, device_config, ssh_profile=self.ssh_profile
            )
            logger.info(f"Connected to SONiC at {self.host}")
            return True

        except (HostKeyError, SshAlgorithmError):
            # Refused before login; the scan loop stores the code.
            raise
        except NetmikoTimeoutException:
            logger.error(f"Connection timeout to SONiC at {self.host}")
            return False
        except NetmikoAuthenticationException:
            logger.error(f"Authentication failed for SONiC at {self.host}")
            return False
        except Exception as e:  # noqa: BLE001
            logger.error(f"Connection failed to SONiC at {self.host}: {e}")
            return False

    def disconnect(self) -> None:
        """Close the SSH session if one was opened."""
        if self.connection:
            try:
                self.connection.disconnect()
                logger.info(f"Disconnected from SONiC at {self.host}")
            except Exception as e:  # noqa: BLE001
                logger.warning(f"Error during disconnect: {e}")

    # ------------------------------------------------------------------ MAC
    def get_mac_address_table(self) -> List[Dict]:
        """Run `show mac` and parse the FDB.

        SONiC `show mac` output format:

            No.    Vlan    MacAddress         Port           Type
            -----  ------  -----------------  -------------  -------
                1   1000   00:e0:ec:00:00:01  Ethernet0      Dynamic
            Total number of entries: 1
        """
        if not self.connection:
            logger.error("Not connected to SONiC switch")
            return []

        try:
            output = self.connection.send_command_timing("show mac")
            entries = self._parse_mac_table(output)
            logger.info(f"SONiC: found {len(entries)} MAC entries")
            return entries
        except Exception as e:  # noqa: BLE001
            logger.error(f"Failed to get MAC table from SONiC: {e}")
            return []

    def _parse_mac_table(self, output: str) -> List[Dict]:
        """Extract (mac, vlan, port) from `show mac` output.

        We anchor on the MAC address regex and read the surrounding
        whitespace-delimited tokens. This is resilient to small
        column-width changes between SONiC versions because we don't
        rely on fixed offsets.
        """
        mac_pattern = re.compile(r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})")
        entries: List[Dict] = []

        for line in output.splitlines():
            if not mac_pattern.search(line):
                continue
            if "MacAddress" in line:  # header line that happens to contain "MacAddress"
                continue

            tokens = line.split()
            mac_idx = next(
                (i for i, t in enumerate(tokens) if mac_pattern.fullmatch(t)),
                None,
            )
            if mac_idx is None or mac_idx < 1 or mac_idx + 1 >= len(tokens):
                continue

            raw_mac = tokens[mac_idx]
            vlan = tokens[mac_idx - 1]
            port = tokens[mac_idx + 1]

            normalized = self.normalize_mac(raw_mac)
            if not normalized:
                continue

            entries.append(
                {
                    "mac_address": normalized,
                    "vlan": vlan,
                    "port": port,
                }
            )

        return entries

    # ------------------------------------------------------------------ ARP
    def get_arp_table(self) -> List[Dict]:
        """Run `show arp` and parse IP <-> MAC bindings.

        SONiC `show arp` output format:

            Address         MacAddress         Iface                  Vlan
            --------------  -----------------  ---------------------  ------
            10.0.0.1        00:11:22:33:44:55  Vlan1000               1000
            Total number of entries 1
        """
        if not self.connection:
            logger.error("Not connected to SONiC switch")
            return []

        try:
            output = self.connection.send_command_timing("show arp")
            entries = self._parse_arp_table(output)
            logger.info(f"SONiC: found {len(entries)} ARP entries")
            return entries
        except Exception as e:  # noqa: BLE001
            logger.error(f"Failed to get ARP table from SONiC: {e}")
            return []

    def _parse_arp_table(self, output: str) -> List[Dict]:
        """Extract (ip, mac) pairs from `show arp` output."""
        ip_pattern = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
        mac_pattern = re.compile(r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})")
        entries: List[Dict] = []

        for line in output.splitlines():
            ip_match = ip_pattern.search(line)
            mac_match = mac_pattern.search(line)
            if not (ip_match and mac_match):
                continue
            if "Address" in line and "MacAddress" in line:  # header
                continue

            normalized = self.normalize_mac(mac_match.group(1))
            if not normalized:
                continue
            entries.append(
                {
                    "ip_address": ip_match.group(1),
                    "mac_address": normalized,
                }
            )

        return entries

    # -------------------------------------------------------------- LLDP
    def get_lldp_neighbors(self) -> List[Dict]:
        """Fetch LLDP neighbours via ``sudo lldpcli -f keyvalue show neighbors``.

        Why not ``show lldp table`` (the SONiC Click wrapper):
        - In production SONiC, ``show lldp table`` invokes
          ``sudo docker exec lldp lldpctl ...`` against a separate
          ``lldp`` docker container. The ``docker-sonic-vs`` test image
          is monolithic and ships NO lldp container, so that path
          raises a Click traceback before producing output.
        - It also requires ``sudo``, which we install via the lab exec
          block but which the SONiC Click wrapper expects in PATH.
        - ``lldpcli -f keyvalue`` is the underlying lldpd CLI emitting
          a parseable ``lldp.<iface>.<path>=value`` format. Works
          identically on production SONiC and our lab image, as long
          as the admin user can sudo (NOPASSWD is configured by the
          lab provisioning, and ``sudo`` is installed alongside lldpd).

        Each (interface, rid) pair in the keyvalue output is one
        neighbour. We collapse the ``lldp.<iface>.via=LLDP`` lines as
        record boundaries.
        """
        if not self.connection:
            logger.error("Not connected to SONiC switch")
            return []

        try:
            output = self.connection.send_command_timing(
                "sudo lldpcli -f keyvalue show neighbors"
            )
            neighbors = self._parse_lldp_keyvalue(output)
            logger.info(f"SONiC: found {len(neighbors)} LLDP neighbours")
            return neighbors
        except Exception as e:  # noqa: BLE001
            logger.error(f"Failed to get LLDP neighbours from SONiC: {e}")
            return []

    def _parse_lldp_keyvalue(self, output: str) -> List[Dict]:
        """Parse ``lldpcli -f keyvalue show neighbors`` output.

        The keyvalue format emits one line per attribute; each neighbour
        starts with ``lldp.<iface>.via=LLDP`` and is followed by
        ``lldp.<iface>.rid=<N>`` plus attributes on that prefix.
        Different neighbours can share the same interface (eth0 sees
        both Nokia and FRR in our lab triangle), so we use the
        ``via=LLDP`` line as the record boundary rather than the
        interface name alone.

        Sample input:

            lldp.eth0.via=LLDP
            lldp.eth0.rid=1
            lldp.eth0.chassis.mac=1a:2d:01:ff:00:00
            lldp.eth0.chassis.name=nokia-switch
            lldp.eth0.chassis.mgmt-ip=172.20.20.2     (optional)
            lldp.eth0.port.ifname=mgmt0               (preferred)
            lldp.eth0.port.descr=mgmt0                (fallback)
            lldp.eth0.port.mac=...                    (last fallback)

            lldp.eth0.via=LLDP
            lldp.eth0.rid=2
            lldp.eth0.chassis.mac=7a:f5:9b:a5:4c:80
            lldp.eth0.chassis.name=frr-switch
            ...

        Each line is ``lldp.<iface>.<dotted-path>=<value>``. We extract
        iface and path with one regex, then route the path to the right
        field on the current neighbour dict.

        ``neighbor_ip`` resolution preference order:
            1. ``chassis.mgmt-ip`` (first IPv4, ignore IPv6)
            2. ``chassis.mac`` (forensic identifier)
            ``neighbor_port`` preference order:
            1. ``port.ifname``
            2. ``port.descr``
            3. ``port.mac``
        """
        neighbors: List[Dict] = []
        current: Dict[str, object] = {}

        def flush() -> None:
            if not current:
                return
            # Promote the staged port + ip fields into the final shape.
            iface = current.get("_iface")
            if not iface:
                current.clear()
                return
            # Pick port label by preference order (set above as keys).
            port = (
                current.get("port_ifname")
                or current.get("port_descr")
                or current.get("port_mac")
            )
            # Pick neighbor_ip by preference: management IPv4, then chassis MAC.
            mgmt_ip = current.get("chassis_mgmt_ip_v4")
            chassis_mac = current.get("chassis_mac")
            neighbor_ip = mgmt_ip or chassis_mac
            descr = current.get("chassis_descr")
            # Software version: LLDP-MED inventory first (the device says it
            # directly), then a best-effort parse of the system description.
            med_software = clean(current.get("med_software"))
            _model, descr_version = parse_sys_descr(descr)
            neighbors.append(
                {
                    "local_port": iface,
                    "neighbor_device": current.get("chassis_name"),
                    "neighbor_port": port,
                    "neighbor_platform": descr,
                    "neighbor_software_version": med_software or descr_version,
                    "neighbor_ip": neighbor_ip,
                    "neighbor_capabilities": current.get("capabilities"),
                    "neighbor_chassis_mac": chassis_mac,
                    "med_software_revision": med_software,
                }
            )
            current.clear()

        line_re = re.compile(r"^lldp\.([^.]+)\.(.+)=(.*)$")
        for raw in output.splitlines():
            line = raw.strip()
            if not line:
                continue
            m = line_re.match(line)
            if not m:
                continue
            iface, path, value = m.group(1), m.group(2), m.group(3)
            # `via=LLDP` is the record boundary - flush whatever we
            # were building and start fresh for this iface.
            if path == "via" and value.upper() == "LLDP":
                flush()
                current["_iface"] = iface
                continue
            # Otherwise route the path into the staging dict. Skip the
            # unknown-tlvs and various noise keys (TTL, age, rid, etc).
            if path == "chassis.mac":
                current["chassis_mac"] = value
            elif path == "chassis.name":
                current["chassis_name"] = value
            elif path == "chassis.descr":
                current["chassis_descr"] = value
            elif path == "chassis.mgmt-ip":
                # lldpcli emits this multiple times when both IPv4 and
                # IPv6 mgmt addresses are advertised. Keep the FIRST
                # IPv4 we see (skip colons-only values).
                if "chassis_mgmt_ip_v4" not in current and ":" not in value:
                    current["chassis_mgmt_ip_v4"] = value
            elif path.startswith("chassis.") and path.endswith(".enabled"):
                # capabilities are like `chassis.Router.enabled=on`
                if value.lower() == "on":
                    cap = path.split(".")[1]  # e.g. "Router"
                    existing = current.get("capabilities") or ""
                    current["capabilities"] = f"{existing},{cap}" if existing else cap
            elif path == "port.ifname":
                current["port_ifname"] = value
            elif path == "port.descr":
                current["port_descr"] = value
            elif path == "port.mac":
                current["port_mac"] = value
            elif path == "lldp-med.inventory.software":
                # LLDP-MED inventory TLV (phones, access points). Fills the
                # matching end device's OS version.
                current["med_software"] = value

        flush()
        return neighbors

    # -------------------------------------------------------- interfaces
    def get_interface_details(self) -> Dict[str, Dict]:
        """Run `show interfaces status` and parse oper/admin/description.

        SONiC `show interfaces status` output format:

              Interface    Lanes        Speed    MTU    FEC    Alias       Vlan       Oper    Admin    Type
            -----------  -----------  -------  -----  -----  ----------  ---------  ------  -------  ------
            Ethernet0    25,26,27,28  100G     9100   rs     etp1        trunk      up      up       SFP/SFP+
        """
        if not self.connection:
            logger.error("Not connected to SONiC switch")
            return {}

        try:
            output = self.connection.send_command_timing("show interfaces status")
            interfaces = self._parse_interfaces_status(output)
            logger.info(f"SONiC: found details for {len(interfaces)} interfaces")
            return interfaces
        except Exception as e:  # noqa: BLE001
            logger.error(f"Failed to get interface details from SONiC: {e}")
            return {}

    def _parse_interfaces_status(self, output: str) -> Dict[str, Dict]:
        """Parse interface status output.

        Maps interface name -> {status, speed, duplex, description}. We
        derive `status` from the `Oper` column (oper-state is the
        operationally correct field for "is this link actually up").
        """
        interfaces: Dict[str, Dict] = {}
        in_table = False

        for line in output.splitlines():
            stripped = line.strip()
            if not stripped:
                continue

            if re.match(r"^-{3,}", stripped):
                in_table = True
                continue
            if not in_table:
                continue

            tokens = stripped.split()
            if not tokens[0].lower().startswith("ethernet"):
                continue
            if len(tokens) < 8:
                continue

            name = tokens[0]
            speed = tokens[2]
            alias = tokens[5] if len(tokens) > 5 else None
            oper = tokens[-3] if len(tokens) >= 3 else None

            status = "up" if (oper or "").lower() == "up" else "down"

            interfaces[name] = {
                "status": status,
                "speed": _strip_speed_unit(speed),
                # SONiC doesn't surface duplex in this view; default to
                # the same "auto" sentinel the other vendor drivers use
                # so the merged device row stays schema-clean.
                "duplex": "auto",
                "description": alias,
            }

        return interfaces

    # ----------------------------------------------------------- device
    def get_device_info(self) -> Dict:
        """Run `show version` and pull hostname / model / version.

        SONiC `show version` returns a multi-line key/value block. We
        only need three fields; missing ones are reported as
        ``"unknown"`` (or model defaults to ``"SONiC"`` so the column is
        never empty).
        """
        if not self.connection:
            logger.error("Not connected to SONiC switch")
            return {}

        try:
            output = self.connection.send_command_timing("show version")
            hostname, model, version = self._parse_show_version(output)
            logger.info(
                f"SONiC device: hostname={hostname} model={model} version={version}"
            )
            return {
                "hostname": hostname,
                "model": model,
                "version": version,
            }
        except Exception as e:  # noqa: BLE001
            logger.error(f"Failed to get device info from SONiC: {e}")
            return {}

    def _parse_show_version(self, output: str) -> Tuple[str, str, str]:
        """Extract (hostname, model, version) from `show version`."""
        hostname = "unknown"
        model = "SONiC"
        version = "unknown"

        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue

            if line.lower().startswith("sonic software version"):
                _, _, rhs = line.partition(":")
                if rhs.strip():
                    version = rhs.strip()
            elif line.lower().startswith("platform"):
                _, _, rhs = line.partition(":")
                if rhs.strip():
                    model = rhs.strip()
            elif line.lower().startswith("host name") or line.lower().startswith(
                "hostname"
            ):
                _, _, rhs = line.partition(":")
                if rhs.strip():
                    hostname = rhs.strip()

        return hostname, model, version


def _strip_speed_unit(speed: str) -> str:
    """Trim the trailing G/M unit off a SONiC speed string.

    `show interfaces status` reports `100G`, `25G`, `1000M`, etc. The
    interface_details contract is Mbps as a string. Convert: `G` -> *1000
    of the numeric prefix; `M` -> the numeric prefix as-is; anything
    unrecognised is passed through (so the operator still sees the raw
    value rather than a silently-dropped field).
    """
    if not speed:
        return "auto"
    if speed.endswith("G"):
        try:
            return str(int(speed[:-1]) * 1000)
        except ValueError:
            return speed
    if speed.endswith("M"):
        return speed[:-1]
    return speed
