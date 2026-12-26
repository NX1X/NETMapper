"""
Custom Exceptions for NETMapper
Provides specific error types for better error handling and user feedback

Each class carries the HTTP status and the machine error ``code`` that the
API returns when the exception reaches a request handler unhandled (see
``netmapper.api_errors``). ``expose_message`` says whether ``message`` is
safe to show to the client; when False the API answers with a generic text.
"""

from typing import Any, Mapping, Optional

from fastapi import HTTPException


class APIError(HTTPException):
    """An ``HTTPException`` with a specific machine error ``code``.

    Raise it from a route when the status-based default code (for example
    ``conflict`` for 409) is not precise enough::

        raise APIError(409, "A scan is already running", code="scan_in_progress")

    It is still an ``HTTPException``, so existing ``except HTTPException``
    blocks and tests keep working. The error body is
    ``{"detail": ..., "code": ...}``.
    """

    def __init__(
        self,
        status_code: int,
        detail: Any = None,
        *,
        code: str,
        headers: Optional[Mapping[str, str]] = None,
    ) -> None:
        super().__init__(
            status_code=status_code,
            detail=detail,
            headers=dict(headers) if headers else None,
        )
        self.code = code


class NETMapperException(Exception):
    """Base exception for all NETMapper errors"""

    # HTTP mapping used by netmapper.api_errors when this escapes a route.
    http_status: int = 500
    error_code: str = "internal_error"
    expose_message: bool = False

    def __init__(self, message: str, details: Optional[dict] = None):
        self.message = message
        self.details = details or {}
        super().__init__(self.message)

    def to_dict(self):
        """Convert exception to dictionary for API responses"""
        return {
            "error": self.__class__.__name__,
            "message": self.message,
            "details": self.details,
        }


# ============================================
# Connection Errors
# ============================================


class ConnectionError(NETMapperException):
    """Base class for connection-related errors"""

    http_status = 502
    error_code = "device_connection_failed"
    expose_message = True


class DeviceUnreachableError(ConnectionError):
    """Device cannot be reached (timeout, network down, etc.)"""

    error_code = "device_unreachable"

    def __init__(self, host: str, details: Optional[dict] = None):
        message = f"Device {host} is unreachable. Check network connectivity and firewall rules."
        super().__init__(message, details)
        self.host = host


class AuthenticationError(ConnectionError):
    """Authentication failed (wrong credentials)"""

    error_code = "device_auth_failed"

    def __init__(self, host: str, details: Optional[dict] = None):
        message = f"Authentication failed for {host}. Verify username and password."
        super().__init__(message, details)
        self.host = host


class SSHError(ConnectionError):
    """SSH-specific errors (key exchange, algorithms, etc.)"""

    error_code = "ssh_error"

    def __init__(
        self, host: str, reason: Optional[str] = None, details: Optional[dict] = None
    ):
        message = f"SSH connection failed for {host}"
        if reason:
            message += f": {reason}"
        super().__init__(message, details)
        self.host = host


# ============================================
# Scanner Errors
# ============================================


class ScannerError(NETMapperException):
    """Base class for scanner-related errors"""

    http_status = 502
    error_code = "scanner_error"
    expose_message = True


class SshAlgorithmError(ScannerError):
    """The switch and NETMapper agreed on no SSH algorithm.

    Raised by ``ssh_host_keys.open_netmiko``. The message tells the admin
    what to do (for the strict profile: try the compat profile). Vendor
    scanners re-raise it, so the scan error shows this text.
    """

    error_code = "ssh_algorithm_negotiation_failed"


class CommandExecutionError(ScannerError):
    """Failed to execute command on device"""

    def __init__(
        self,
        command: str,
        host: str,
        reason: Optional[str] = None,
        details: Optional[dict] = None,
    ):
        message = f"Failed to execute '{command}' on {host}"
        if reason:
            message += f": {reason}"
        super().__init__(message, details)
        self.command = command
        self.host = host


class ParsingError(ScannerError):
    """Failed to parse command output"""

    def __init__(
        self, command: str, reason: Optional[str] = None, details: Optional[dict] = None
    ):
        message = f"Failed to parse output from '{command}'"
        if reason:
            message += f": {reason}"
        super().__init__(message, details)
        self.command = command


class UnsupportedDeviceError(ScannerError):
    """Device type not supported"""

    http_status = 400
    error_code = "unsupported_device"

    def __init__(self, device_type: str, details: Optional[dict] = None):
        message = (
            f"Device type '{device_type}' is not supported. Supported types: hp_comware"
        )
        super().__init__(message, details)
        self.device_type = device_type


# ============================================
# Database Errors
# ============================================


class DatabaseError(NETMapperException):
    """Base class for database-related errors"""

    # The message can hold driver text; never shown to the client.
    error_code = "database_error"


class DatabaseConnectionError(DatabaseError):
    """Failed to connect to database"""

    def __init__(self, reason: Optional[str] = None, details: Optional[dict] = None):
        message = "Failed to connect to database"
        if reason:
            message += f": {reason}"
        super().__init__(message, details)


class DatabaseOperationError(DatabaseError):
    """Failed to perform database operation"""

    def __init__(
        self,
        operation: str,
        reason: Optional[str] = None,
        details: Optional[dict] = None,
    ):
        message = f"Database operation '{operation}' failed"
        if reason:
            message += f": {reason}"
        super().__init__(message, details)
        self.operation = operation


class DuplicateEntryError(DatabaseError):
    """Attempted to insert duplicate entry"""

    http_status = 409
    error_code = "conflict"
    expose_message = True

    def __init__(self, entity: str, identifier: str, details: Optional[dict] = None):
        message = f"{entity} with identifier '{identifier}' already exists"
        super().__init__(message, details)
        self.entity = entity
        self.identifier = identifier


# ============================================
# Validation Errors
# ============================================


class ValidationError(NETMapperException):
    """Base class for validation errors"""

    http_status = 422
    error_code = "validation_error"
    expose_message = True


class InvalidIPAddressError(ValidationError):
    """Invalid IP address format"""

    def __init__(self, ip_address: str, details: Optional[dict] = None):
        message = f"Invalid IP address format: {ip_address}"
        super().__init__(message, details)
        self.ip_address = ip_address


class InvalidMACAddressError(ValidationError):
    """Invalid MAC address format"""

    def __init__(self, mac_address: str, details: Optional[dict] = None):
        message = f"Invalid MAC address format: {mac_address}"
        super().__init__(message, details)
        self.mac_address = mac_address


class InvalidPortError(ValidationError):
    """Invalid port number"""

    def __init__(self, port: int, details: Optional[dict] = None):
        message = f"Invalid port number: {port}. Must be between 1 and 65535."
        super().__init__(message, details)
        self.port = port


# ============================================
# Configuration Errors
# ============================================


class ConfigurationError(NETMapperException):
    """Base class for configuration errors"""

    error_code = "configuration_error"


class MissingConfigurationError(ConfigurationError):
    """Required configuration is missing"""

    def __init__(self, config_key: str, details: Optional[dict] = None):
        message = f"Missing required configuration: {config_key}"
        super().__init__(message, details)
        self.config_key = config_key


class InvalidConfigurationError(ConfigurationError):
    """Configuration value is invalid"""

    def __init__(
        self,
        config_key: str,
        reason: Optional[str] = None,
        details: Optional[dict] = None,
    ):
        message = f"Invalid configuration for '{config_key}'"
        if reason:
            message += f": {reason}"
        super().__init__(message, details)
        self.config_key = config_key
