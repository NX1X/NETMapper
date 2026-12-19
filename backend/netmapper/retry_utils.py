"""
Retry Utilities for NETMapper
Provides retry logic with exponential backoff for network operations
"""

import time
import logging
import functools
from typing import Callable, Optional, Tuple, Type, Any
from netmapper.exceptions import NETMapperException

logger = logging.getLogger(__name__)


def retry_with_backoff(
    max_attempts: int = 3,
    initial_delay: float = 1.0,
    backoff_factor: float = 2.0,
    max_delay: float = 60.0,
    exceptions: Tuple[Type[Exception], ...] = (Exception,),
    on_retry: Optional[Callable[[Exception, int], None]] = None,
):
    """
    Decorator to retry a function with exponential backoff

    Args:
        max_attempts: Maximum number of retry attempts (default: 3)
        initial_delay: Initial delay between retries in seconds (default: 1.0)
        backoff_factor: Multiplier for delay after each retry (default: 2.0)
        max_delay: Maximum delay between retries in seconds (default: 60.0)
        exceptions: Tuple of exception types to catch and retry (default: all exceptions)
        on_retry: Optional callback function called before each retry attempt

    Returns:
        Decorated function with retry logic

    Example:
        @retry_with_backoff(max_attempts=3, initial_delay=2.0)
        def connect_to_device(host):
            # Connection logic here
            pass
    """

    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        def wrapper(*args, **kwargs) -> Any:
            attempt = 1
            delay = initial_delay

            while attempt <= max_attempts:
                try:
                    result = func(*args, **kwargs)

                    # Log success if we had previous failures
                    if attempt > 1:
                        logger.info(
                            f"✅ {func.__name__} succeeded on attempt {attempt}/{max_attempts}",
                            extra={
                                "extra_fields": {
                                    "function": func.__name__,
                                    "attempt": attempt,
                                    "max_attempts": max_attempts,
                                    "event": "retry_success",
                                }
                            },
                        )

                    return result

                except exceptions as e:
                    if attempt == max_attempts:
                        # Last attempt failed, raise the exception
                        logger.error(
                            f"❌ {func.__name__} failed after {max_attempts} attempts: {str(e)}",
                            extra={
                                "extra_fields": {
                                    "function": func.__name__,
                                    "attempts": max_attempts,
                                    "error": str(e),
                                    "error_type": type(e).__name__,
                                    "event": "retry_exhausted",
                                }
                            },
                            exc_info=True,
                        )
                        raise

                    # Log retry attempt
                    logger.warning(
                        f"⚠️ {func.__name__} failed (attempt {attempt}/{max_attempts}), "
                        f"retrying in {delay:.1f}s: {str(e)}",
                        extra={
                            "extra_fields": {
                                "function": func.__name__,
                                "attempt": attempt,
                                "max_attempts": max_attempts,
                                "delay": delay,
                                "error": str(e),
                                "error_type": type(e).__name__,
                                "event": "retry_attempt",
                            }
                        },
                    )

                    # Call retry callback if provided
                    if on_retry is not None:
                        try:
                            on_retry(e, attempt)
                        except Exception as callback_error:
                            logger.warning(
                                f"Retry callback failed: {str(callback_error)}",
                                exc_info=True,
                            )

                    # Wait before retrying
                    time.sleep(delay)

                    # Increase delay for next attempt (exponential backoff)
                    delay = min(delay * backoff_factor, max_delay)
                    attempt += 1

            # Every attempt either returns or raises, so this line is only
            # reached when max_attempts < 1 and func was never called.
            raise ValueError("retry_with_backoff: max_attempts must be at least 1")

        return wrapper

    return decorator


def retry_network_operation(func: Callable) -> Callable:
    """
    Convenience decorator for network operations with sensible defaults

    Retries network operations up to 3 times with exponential backoff.
    Suitable for SSH connections, API calls, etc.

    Example:
        @retry_network_operation
        def connect_to_switch(host, username, password):
            # Connection logic here
            pass
    """
    from netmiko.exceptions import (
        NetmikoTimeoutException,
    )

    return retry_with_backoff(
        max_attempts=3,
        initial_delay=2.0,
        backoff_factor=2.0,
        max_delay=30.0,
        exceptions=(NetmikoTimeoutException, ConnectionError, TimeoutError, OSError),
    )(func)


def retry_database_operation(func: Callable) -> Callable:
    """
    Convenience decorator for database operations with sensible defaults

    Retries database operations up to 3 times with shorter delays.
    Suitable for connection pool issues, lock timeouts, etc.

    Example:
        @retry_database_operation
        def save_device(session, device):
            # Database logic here
            pass
    """
    from sqlalchemy.exc import (
        OperationalError,
        DatabaseError as SQLAlchemyDatabaseError,
        DBAPIError,
    )

    return retry_with_backoff(
        max_attempts=3,
        initial_delay=0.5,
        backoff_factor=2.0,
        max_delay=5.0,
        exceptions=(OperationalError, SQLAlchemyDatabaseError, DBAPIError),
    )(func)


class CircuitBreaker:
    """
    Circuit breaker pattern implementation for failing fast

    Prevents repeated calls to a failing service by "opening the circuit"
    after a threshold of failures. Useful for scanning multiple devices
    where one failing device shouldn't slow down the entire scan.

    States:
    - CLOSED: Normal operation, calls are allowed
    - OPEN: Too many failures, calls fail immediately
    - HALF_OPEN: Testing if service recovered, limited calls allowed

    Example:
        breaker = CircuitBreaker(failure_threshold=5, timeout=60)

        @breaker.call
        def scan_device(host):
            # Scanning logic here
            pass
    """

    def __init__(
        self,
        failure_threshold: int = 5,
        timeout: float = 60.0,
        expected_exceptions: Tuple[Type[Exception], ...] = (Exception,),
    ):
        """
        Initialize circuit breaker

        Args:
            failure_threshold: Number of failures before opening circuit
            timeout: Seconds to wait before attempting to close circuit
            expected_exceptions: Exceptions that count as failures
        """
        self.failure_threshold = failure_threshold
        self.timeout = timeout
        self.expected_exceptions = expected_exceptions

        self.failure_count = 0
        self.last_failure_time = None
        self.state = "CLOSED"  # CLOSED, OPEN, HALF_OPEN

    def call(self, func: Callable) -> Callable:
        """Decorator to wrap function with circuit breaker"""

        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            if self.state == "OPEN":
                # Check if timeout has elapsed
                if time.time() - self.last_failure_time >= self.timeout:
                    logger.info(
                        f"Circuit breaker for {func.__name__} entering HALF_OPEN state"
                    )
                    self.state = "HALF_OPEN"
                else:
                    # Circuit is open, fail fast
                    raise NETMapperException(
                        f"Circuit breaker is OPEN for {func.__name__}. "
                        f"Too many failures detected. Try again later.",
                        details={
                            "failure_count": self.failure_count,
                            "state": self.state,
                            "time_until_retry": self.timeout
                            - (time.time() - self.last_failure_time),
                        },
                    )

            try:
                result = func(*args, **kwargs)

                # Success - reset circuit breaker
                if self.state == "HALF_OPEN":
                    logger.info(
                        f"Circuit breaker for {func.__name__} closing (service recovered)"
                    )
                    self.state = "CLOSED"
                    self.failure_count = 0

                return result

            except self.expected_exceptions as e:
                self.failure_count += 1
                self.last_failure_time = time.time()

                logger.warning(
                    f"Circuit breaker failure {self.failure_count}/{self.failure_threshold} "
                    f"for {func.__name__}: {str(e)}"
                )

                # Check if we should open the circuit
                if self.failure_count >= self.failure_threshold:
                    self.state = "OPEN"
                    logger.error(
                        f"Circuit breaker OPENED for {func.__name__} after "
                        f"{self.failure_count} failures"
                    )

                raise

        return wrapper

    def reset(self):
        """Manually reset the circuit breaker"""
        self.state = "CLOSED"
        self.failure_count = 0
        self.last_failure_time = None
        logger.info("Circuit breaker manually reset")
