"""
Hostname Lookup Module

This module provides reverse DNS lookup to get hostnames from IP addresses.

Features:
- Fast reverse DNS lookup
- Timeout protection (don't wait forever)
- Error handling for unreachable hosts
- Caching for performance
"""

import socket
import logging
from typing import Optional
from functools import lru_cache

logger = logging.getLogger(__name__)

# DNS lookup timeout in seconds
DNS_TIMEOUT = 2.0


@lru_cache(maxsize=1000)
def get_hostname_from_ip(
    ip_address: str, timeout: float = DNS_TIMEOUT
) -> Optional[str]:
    """
    Get hostname from IP address using reverse DNS lookup

    Args:
        ip_address: IP address (e.g., "192.168.1.100")
        timeout: DNS query timeout in seconds (default: 2.0)

    Returns:
        Hostname if found, None if lookup fails

    Examples:
        >>> get_hostname_from_ip("192.168.1.100")
        'JOHN-PC.company.local'

        >>> get_hostname_from_ip("192.168.1.200")
        'HP-PRINTER-3F'

        >>> get_hostname_from_ip("1.2.3.4")
        None  # No reverse DNS entry
    """
    if not ip_address:
        return None

    try:
        # Set socket timeout
        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(timeout)

        # Perform reverse DNS lookup
        hostname, _, _ = socket.gethostbyaddr(ip_address)

        # Restore original timeout
        socket.setdefaulttimeout(old_timeout)

        # Clean up hostname
        hostname = hostname.strip()

        # Log success (debug level to avoid spam)
        logger.debug(f"✅ Hostname lookup: {ip_address} → {hostname}")

        return hostname

    except socket.herror:
        # Host not found in DNS
        logger.debug(f"⚠️ No hostname found for {ip_address}")
        return None

    except socket.gaierror:
        # DNS resolution error
        logger.debug(f"⚠️ DNS resolution failed for {ip_address}")
        return None

    except socket.timeout:
        # DNS lookup timed out
        logger.debug(f"⏱️ DNS lookup timeout for {ip_address}")
        return None

    except Exception as e:
        # Other errors
        logger.debug(f"❌ Hostname lookup error for {ip_address}: {e}")
        return None

    finally:
        # Always restore timeout
        try:
            socket.setdefaulttimeout(old_timeout)
        except Exception:  # noqa: BLE001 - best-effort cleanup, must never raise
            pass


def get_short_hostname(ip_address: str, timeout: float = DNS_TIMEOUT) -> Optional[str]:
    """
    Get short hostname (without domain suffix) from IP address

    Args:
        ip_address: IP address
        timeout: DNS query timeout in seconds

    Returns:
        Short hostname if found, None otherwise

    Examples:
        >>> get_short_hostname("192.168.1.100")
        'JOHN-PC'  # Instead of 'JOHN-PC.company.local'

        >>> get_short_hostname("192.168.1.200")
        'HP-PRINTER-3F'
    """
    hostname = get_hostname_from_ip(ip_address, timeout)

    if hostname:
        # Split on first dot to get short name
        return hostname.split(".")[0]

    return None


def clear_hostname_cache():
    """Clear the hostname lookup cache"""
    get_hostname_from_ip.cache_clear()
    logger.info("🗑️ Hostname cache cleared")


def get_cache_info():
    """Get cache statistics"""
    return get_hostname_from_ip.cache_info()


# ============================================
# Test/Demo
# ============================================

if __name__ == "__main__":
    """Test hostname lookup functionality"""

    print("=" * 60)
    print("Hostname Lookup Test")
    print("=" * 60)

    # Test with various IP addresses
    test_ips = [
        "8.8.8.8",  # Google DNS (should have hostname)
        "1.1.1.1",  # Cloudflare DNS
        "192.168.1.1",  # Local (might not have hostname)
        "127.0.0.1",  # Localhost
        "10.0.0.1",  # Private IP
    ]

    print("\n🔍 Hostname Lookup Tests:")
    for ip in test_ips:
        hostname = get_hostname_from_ip(ip)
        short = get_short_hostname(ip)

        if hostname:
            print(f"   ✅ {ip:15s} → {hostname}")
            if short != hostname:
                print(f"      Short: {short}")
        else:
            print(f"   ⚠️ {ip:15s} → No hostname found")

    # Show cache info
    print("\n📊 Cache Statistics:")
    cache_info = get_cache_info()
    print(f"   Hits: {cache_info.hits}")
    print(f"   Misses: {cache_info.misses}")
    print(f"   Size: {cache_info.currsize}/{cache_info.maxsize}")

    print("\n" + "=" * 60)
