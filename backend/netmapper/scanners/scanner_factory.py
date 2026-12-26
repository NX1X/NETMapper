"""
Scanner Factory Module

Factory pattern for creating vendor-specific scanner instances.
Auto-detection of device_type via netmiko's SSHDetect is available through
``ScannerFactory.auto_detect_device_type``. Detection opens a live SSH
connection and takes ~3-10 s; it is skipped on dry-run import paths.
"""

from typing import Dict, Type, List, Optional
import logging

from netmapper.ssh_host_keys import GuardedSSHDetect, HostKeyError
from netmapper.ssh_profiles import normalize_profile

from .base_scanner import BaseScanner
from .hp_comware import HPComwareScanner
from .hp_procurve import HPProcurveScanner
from .nokia_srl import NokiaSRLScanner
from .sonic import SonicScanner
from .cisco_ios import CiscoIOSScanner
from .cisco_nxos import CiscoNXOSScanner
from .aruba_aoscx import ArubaAOSCXScanner
from .aruba_aos import ArubaAOSScanner
from .juniper_junos import JuniperJunosScanner
from .dell_os10 import DellOS10Scanner
from .extreme_exos import ExtremeEXOSScanner
from .mock_scanner import (
    MockScanner,
    CiscoMockScanner,
    ArubaMockScanner,
    JuniperMockScanner,
    DellMockScanner,
    ExtremeMockScanner,
    CiscoNexusMockScanner,
    HPProcurveMockScanner,
)
from .snmp_scanner import (
    SNMP_DEVICE_TYPE_VERSIONS,
    SNMPScanner,
    snmp_config_for_switch,
    snmp_port_for_switch,
)
from .mock_snmp_scanner import MockSNMPScanner

logger = logging.getLogger(__name__)


class ScannerFactory:
    """
    Factory class for creating scanner instances based on device type.

    This implements the Factory design pattern to decouple scanner creation
    from scanner usage.
    """

    # Registry of available scanners
    _scanners: Dict[str, Type[BaseScanner]] = {
        # HP Scanners
        "hp_comware": HPComwareScanner,  # A5120, 5900, etc. (newer)
        "hp_procurve": HPProcurveScanner,  # 2510, 2610, 2810, 2910, 3400, 4200, 5300 (legacy)
        # Cisco Scanners
        "cisco_ios": CiscoIOSScanner,  # Catalyst 2960, 3560, 3750, 3850, 9300, 9400
        "cisco_nxos": CiscoNXOSScanner,  # Nexus 3k, 5k, 7k, 9k (data center)
        # Aruba Scanners
        "aruba_aoscx": ArubaAOSCXScanner,  # CX 6xxx, 8xxx, 10xxx (newer)
        "aruba_aos": ArubaAOSScanner,  # 2530, 2920, 2930, 3810, 5400 (Procurve/older)
        # Juniper Scanners
        "juniper_junos": JuniperJunosScanner,  # EX series, QFX series
        # Dell Scanners
        "dell_os10": DellOS10Scanner,  # S3000, S4100, S5200, Z9100
        # Extreme Networks Scanners
        "extreme_exos": ExtremeEXOSScanner,  # X440, X450, X460, X670, X690, X870
        # Nokia Scanners
        "nokia_srl": NokiaSRLScanner,  # SR Linux (data center)
        # SONiC (open-source NOS; runs on many vendors' silicon + VS image)
        "sonic": SonicScanner,
        # Mock scanners for testing (no real hardware needed)
        "mock": MockScanner,
        "cisco_mock": CiscoMockScanner,
        "cisco_nexus_mock": CiscoNexusMockScanner,
        "aruba_mock": ArubaMockScanner,
        "juniper_mock": JuniperMockScanner,
        "dell_mock": DellMockScanner,
        "extreme_mock": ExtremeMockScanner,
        "hp_procurve_mock": HPProcurveMockScanner,
        # SNMP scanners
        "snmpv1": SNMPScanner,  # SNMPv1 polling (GETNEXT walks)
        "snmp": SNMPScanner,  # SNMPv2c polling
        "snmpv3": SNMPScanner,  # SNMPv3 polling (USM user = switch username)
        "snmp_mock": MockSNMPScanner,  # fixture-driven mock for tests + demo mode
    }

    @classmethod
    def create(
        cls,
        device_type: str,
        host: str,
        username: str,
        password: str,
        port: int = 22,
        auth_method: str = "password",
        ssh_key_private: Optional[str] = None,
        ssh_key_passphrase: Optional[str] = None,
        ssh_profile: Optional[str] = None,
    ) -> BaseScanner:
        """
        Create a scanner instance for the specified device type.

        Args:
            device_type: Device type identifier (e.g., 'hp_comware', 'nokia_srl')
            host: IP address or hostname of the switch
            username: SSH username
            password: SSH password (used when auth_method='password')
            port: SSH port (default: 22)
            auth_method: "password" (default) or "ssh_key" (experimental).
                Not every vendor scanner has been tested
                with key auth; the experimental status is documented in
                base_scanner.BaseScanner.
            ssh_key_private: PEM private key string (auth_method='ssh_key' only)
            ssh_key_passphrase: Optional passphrase for the private key
            ssh_profile: "default" (also when None: the global default),
                "strict", "compat", "legacy" or "telnet" (see
                netmapper.ssh_profiles). Set on the instance; resolved at
                connect time.

        Returns:
            Scanner instance for the specified device type

        Raises:
            ValueError: If device type is not supported
        """
        scanner_class = cls._scanners.get(device_type)

        if not scanner_class:
            supported = ", ".join(cls._scanners.keys())
            raise ValueError(
                f"Unsupported device type: '{device_type}'. "
                f"Supported types: {supported}"
            )

        logger.info(f"🏭 Creating {scanner_class.__name__} for {host}")
        if device_type in SNMP_DEVICE_TYPE_VERSIONS:
            # SNMP switches store the community (v1/v2c) or the auth key
            # (v3) in the password field, and poll UDP 161 when the stored
            # port is the SSH default. The SSH profile does not apply.
            return scanner_class(
                host,
                username,
                password,
                snmp_port_for_switch(port),
                auth_method=auth_method,
                snmp_config=snmp_config_for_switch(device_type, password),
            )
        scanner = scanner_class(
            host,
            username,
            password,
            port,
            auth_method=auth_method,
            ssh_key_private=ssh_key_private,
            ssh_key_passphrase=ssh_key_passphrase,
        )
        # Set after construction, so scanners with their own __init__
        # signature (SNMP, extensions) need no change.
        scanner.ssh_profile = normalize_profile(ssh_profile)
        return scanner

    @classmethod
    def get_supported_types(cls) -> List[str]:
        """
        Get list of supported device types.

        Returns:
            List of device type identifiers
        """
        return list(cls._scanners.keys())

    @classmethod
    def register_scanner(
        cls, device_type: str, scanner_class: Type[BaseScanner]
    ) -> None:
        """
        Register a new scanner type.

        This allows for dynamic plugin registration without modifying this file.
        Extensions add, never replace: a ``device_type`` that is already
        registered (a built-in scanner or an earlier registration) is refused
        with an ERROR log line and ``ValueError``. Registering the same class
        again under the same type is a no-op.

        Args:
            device_type: Device type identifier
            scanner_class: Scanner class (must inherit from BaseScanner)
        """
        if not isinstance(scanner_class, type) or not issubclass(
            scanner_class, BaseScanner
        ):
            raise ValueError(f"{scanner_class} must inherit from BaseScanner")

        existing = cls._scanners.get(device_type)
        if existing is scanner_class:
            return
        if existing is not None:
            from netmapper.extensions import refuse_override  # noqa: PLC0415

            refuse_override(
                "scanner device type",
                device_type,
                (
                    "it is a built-in scanner"
                    if device_type in _BUILTIN_SCANNER_TYPES
                    else "it is already registered"
                )
                + f" ({existing.__module__}.{existing.__qualname__})",
            )

        cls._scanners[device_type] = scanner_class
        logger.info(f"📦 Registered scanner: {device_type} -> {scanner_class.__name__}")

    @classmethod
    def is_supported(cls, device_type: str) -> bool:
        """
        Check if a device type is supported.

        Args:
            device_type: Device type identifier to check

        Returns:
            True if supported, False otherwise
        """
        return device_type in cls._scanners

    # Map from netmiko's autodetect vocabulary to our internal keys where they
    # differ. Entries where netmiko and our key are identical are NOT listed
    # here - the fallback ``is_supported(netmiko_type)`` handles them.
    _NETMIKO_TO_INTERNAL: Dict[str, str] = {
        # netmiko returns "juniper_junos" but earlier versions returned "juniper"
        "juniper": "juniper_junos",
        # netmiko calls the older HP ProCurve/Aruba switches "aruba_osswitch"
        "aruba_osswitch": "aruba_aoscx",
        # h3c_comware is netmiko's label; we register it as hp_comware (H3C == HP)
        "h3c_comware": "hp_comware",
    }

    @classmethod
    def auto_detect_device_type(
        cls,
        host: str,
        username: str,
        password: str,
        port: int = 22,
        timeout: int = 10,
        ssh_profile: Optional[str] = None,
    ) -> Optional[str]:
        """Probe the SSH banner and return our internal device_type key.

        Uses ``netmiko.ssh_autodetect.SSHDetect`` to read the SSH login banner
        and match it against netmiko's vendor patterns. The resulting netmiko
        device_type is normalised to our internal key via ``_NETMIKO_TO_INTERNAL``
        first; if not found there it is accepted as-is if ``is_supported()``
        passes, otherwise ``None`` is returned.

        The probe opens a live SSH connection (~3-10 s). Callers on dry-run
        paths MUST skip this method (it produces no side-effects on the DB, but
        it does open a real network connection).

        Args:
            host: IP address or hostname of the switch.
            username: SSH username.
            password: SSH password.
            port: SSH port (default 22).
            timeout: SSH connection + read timeout in seconds (default 10).
            ssh_profile: "default" (also when None), "strict" or "compat".
                A global default of legacy detects with compat. Telnet and
                legacy cannot auto-detect; the API asks for a device type.

        Returns:
            Our internal device_type string on success, or ``None`` when
            detection fails (unreachable host, authentication error, timeout,
            or no netmiko pattern match).

        Raises:
            HostKeyError: the SSH host key check refused the device (see
                ``netmapper.ssh_host_keys``). No credentials were sent. The
                caller reports the code; every other failure returns None.
        """
        try:
            detector = GuardedSSHDetect(
                device_type="autodetect",
                host=host,
                username=username,
                password=password,
                port=port,
                timeout=timeout,
                global_delay_factor=1,
                ssh_profile=ssh_profile,
            )
            netmiko_type: Optional[str] = detector.autodetect()
        except HostKeyError:
            raise
        except Exception as exc:  # noqa: BLE001 - never propagate; log for operator
            logger.warning(
                "auto_detect_device_type failed for %s:%s - %s: %s",
                host,
                port,
                type(exc).__name__,
                exc,
            )
            return None

        if netmiko_type is None:
            logger.warning(
                "auto_detect_device_type: no match from SSHDetect for %s:%s",
                host,
                port,
            )
            return None

        # Translate netmiko's label to ours if they differ.
        internal = cls._NETMIKO_TO_INTERNAL.get(netmiko_type, netmiko_type)

        if not cls.is_supported(internal):
            logger.warning(
                "auto_detect_device_type: SSHDetect returned %r (mapped to %r) "
                "which is not in the scanner registry for %s:%s",
                netmiko_type,
                internal,
                host,
                port,
            )
            return None

        logger.info(
            "auto_detect_device_type: %s:%s detected as %r (netmiko: %r)",
            host,
            port,
            internal,
            netmiko_type,
        )
        return internal


#: Device types that ship with Core. register_scanner() never replaces them.
_BUILTIN_SCANNER_TYPES = frozenset(ScannerFactory._scanners)
