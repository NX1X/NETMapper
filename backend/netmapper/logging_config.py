"""
Structured Logging Configuration for NETMapper
Provides JSON-formatted logging with rotation and management
"""

import os
import sys
import logging
import json
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler, TimedRotatingFileHandler
from typing import Any, Dict, Union
from pathlib import Path


class JSONFormatter(logging.Formatter):
    """
    Custom JSON formatter for structured logging
    Outputs log records as JSON for better parsing and analysis
    """

    def format(self, record: logging.LogRecord) -> str:
        """
        Format log record as JSON

        Args:
            record: Log record to format

        Returns:
            JSON-formatted log string
        """
        log_data: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
        }

        # Add exception info if present
        if record.exc_info:
            log_data["exception"] = self.formatException(record.exc_info)

        # Add extra fields if present
        if hasattr(record, "extra_fields"):
            log_data.update(record.extra_fields)

        # Add custom attributes
        for key, value in record.__dict__.items():
            if key not in [
                "name",
                "msg",
                "args",
                "created",
                "filename",
                "funcName",
                "levelname",
                "levelno",
                "lineno",
                "module",
                "msecs",
                "message",
                "pathname",
                "process",
                "processName",
                "relativeCreated",
                "thread",
                "threadName",
                "exc_info",
                "exc_text",
                "stack_info",
                "extra_fields",
            ]:
                log_data[key] = value

        return json.dumps(log_data, default=str)


class ContextLogger(logging.LoggerAdapter):
    """
    Logger adapter that adds contextual information to all log records
    """

    def process(self, msg, kwargs):
        """Add context to log message"""
        if "extra" not in kwargs:
            kwargs["extra"] = {}

        # Add context fields
        kwargs["extra"]["extra_fields"] = {
            **self.extra,
            **kwargs["extra"].get("extra_fields", {}),
        }

        return msg, kwargs


def setup_logging(
    log_level: str = "INFO",
    log_dir: str = "logs",
    json_format: bool = True,
    console_output: bool = True,
    file_output: bool = True,
    max_bytes: int = 10 * 1024 * 1024,  # 10MB
    backup_count: int = 5,
) -> logging.Logger:
    """
    Configure application logging with structured output and rotation

    Args:
        log_level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        log_dir: Directory to store log files
        json_format: Use JSON formatting for logs
        console_output: Enable console output
        file_output: Enable file output
        max_bytes: Maximum size of each log file before rotation
        backup_count: Number of backup files to keep

    Returns:
        Configured root logger
    """
    # Create logs directory if it doesn't exist
    if file_output:
        Path(log_dir).mkdir(parents=True, exist_ok=True)

    # Get root logger
    root_logger = logging.getLogger()
    root_logger.setLevel(getattr(logging, log_level.upper()))

    # Remove existing handlers
    root_logger.handlers.clear()

    # Choose formatter
    formatter: logging.Formatter
    if json_format:
        formatter = JSONFormatter()
    else:
        formatter = logging.Formatter(
            "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )

    # Console handler
    if console_output:
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(getattr(logging, log_level.upper()))

        # Use simple format for console, JSON for files
        if json_format and file_output:
            # Keep console human-readable
            console_formatter = logging.Formatter(
                "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            )
            console_handler.setFormatter(console_formatter)
        else:
            console_handler.setFormatter(formatter)

        root_logger.addHandler(console_handler)

    # File handler with rotation
    if file_output:
        # Main application log (rotating by size)
        app_log_file = os.path.join(log_dir, "netmapper.log")
        file_handler = RotatingFileHandler(
            app_log_file, maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8"
        )
        file_handler.setLevel(getattr(logging, log_level.upper()))
        file_handler.setFormatter(JSONFormatter() if json_format else formatter)
        root_logger.addHandler(file_handler)

        # Error log (rotating by time - daily)
        error_log_file = os.path.join(log_dir, "netmapper_errors.log")
        error_handler = TimedRotatingFileHandler(
            error_log_file,
            when="midnight",
            interval=1,
            backupCount=30,  # Keep 30 days of error logs
            encoding="utf-8",
        )
        error_handler.setLevel(logging.ERROR)
        error_handler.setFormatter(JSONFormatter() if json_format else formatter)
        root_logger.addHandler(error_handler)

        # Scanner-specific log (for debugging network issues)
        scanner_log_file = os.path.join(log_dir, "scanner.log")
        scanner_handler = RotatingFileHandler(
            scanner_log_file,
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding="utf-8",
        )
        scanner_handler.setLevel(logging.DEBUG)
        scanner_handler.setFormatter(JSONFormatter() if json_format else formatter)

        # Only add scanner logs to scanner logger
        scanner_logger = logging.getLogger("netmapper.scanner")
        scanner_logger.addHandler(scanner_handler)
        scanner_logger.setLevel(logging.DEBUG)

    # Set netmiko to WARNING to reduce noise
    logging.getLogger("netmiko").setLevel(logging.WARNING)
    logging.getLogger("paramiko").setLevel(logging.WARNING)

    return root_logger


def get_logger(name: str, **context: Any) -> Union[logging.Logger, "ContextLogger"]:
    """
    Get a logger with optional context

    Args:
        name: Logger name (usually __name__)
        **context: Additional context to include in all log messages

    Returns:
        Logger or ContextLogger if context provided
    """
    logger = logging.getLogger(name)

    if context:
        return ContextLogger(logger, context)

    return logger


def log_function_call(func):
    """
    Decorator to log function calls with parameters and results
    Useful for debugging and audit trails
    """
    import functools

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        logger = logging.getLogger(func.__module__)

        # Log function entry
        logger.debug(
            f"Calling {func.__name__}",
            extra={
                "extra_fields": {
                    "function": func.__name__,
                    "args": str(args)[:200],  # Truncate long args
                    "kwargs": str(kwargs)[:200],
                    "event": "function_call",
                }
            },
        )

        try:
            result = func(*args, **kwargs)

            # Log function success
            logger.debug(
                f"Completed {func.__name__}",
                extra={
                    "extra_fields": {
                        "function": func.__name__,
                        "event": "function_complete",
                        "success": True,
                    }
                },
            )

            return result

        except Exception as e:
            # Log function failure
            logger.error(
                f"Failed {func.__name__}: {str(e)}",
                extra={
                    "extra_fields": {
                        "function": func.__name__,
                        "event": "function_error",
                        "error": str(e),
                        "error_type": type(e).__name__,
                    }
                },
                exc_info=True,
            )
            raise

    return wrapper


# Initialize logging on module import
if __name__ != "__main__":
    # Get configuration from environment variables
    LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
    LOG_DIR = os.getenv("LOG_DIR", "logs")
    JSON_LOGS = os.getenv("JSON_LOGS", "true").lower() == "true"

    setup_logging(log_level=LOG_LEVEL, log_dir=LOG_DIR, json_format=JSON_LOGS)
