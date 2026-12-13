"""
Custom Exceptions for NETMapper
Provides specific error types for better error handling and user feedback
"""

from typing import Optional


class NETMapperException(Exception):
    """Base exception for all NETMapper errors"""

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

    pass


class DeviceUnreachableError(ConnectionError):
    """Device cannot be reached (timeout, network down, etc.)"""

    def __init__(self, host: str, details: Optional[dict] = None):
        message = f"Device {host} is unreachable. Check network connectivity and firewall rules."
        super().__init__(message, details)
        self.host = host


class AuthenticationError(ConnectionError):
    """Authentication failed (wrong credentials)"""

    def __init__(self, host: str, details: Optional[dict] = None):
        message = f"Authentication failed for {host}. Verify username and password."
        super().__init__(message, details)
        self.host = host


class SSHError(ConnectionError):
    """SSH-specific errors (key exchange, algorithms, etc.)"""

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

    pass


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

    pass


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

    pass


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

    pass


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
