"""
OUI (Organizationally Unique Identifier) Lookup Module

This module provides MAC address vendor lookup using the IEEE OUI database.
The database contains 40,000+ vendor assignments for MAC address prefixes.

Features:
- Download and cache IEEE OUI database
- Fast vendor lookup by MAC address prefix
- Automatic updates (configurable)
- Fallback to local cache if download fails

Importing this module never touches the network. It loads the cached file if
one is there and leaves the in-memory map empty otherwise. The download runs
from ``ensure_oui_database()``, which the app calls on a background thread at
startup, so a host with no route to the IEEE site still starts immediately.
That matters because NETMapper is meant to run on a management network behind
a firewall.

The cache lives in ``NETMAPPER_OUI_CACHE_DIR`` when that is set, and next to
this module otherwise. Set it to a writable volume when NETMapper is installed
into a read-only site-packages directory.

The IEEE site answers 418 to the default ``python-requests`` User-Agent, so
the download sends an explicit NETMapper one.
"""

import os
import re
import logging
from importlib.metadata import PackageNotFoundError, version as _pkg_version
from typing import Dict
from datetime import datetime, timedelta
from pathlib import Path

# Optional import - gracefully handle if requests is not installed
try:
    import requests

    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False
    logging.warning(
        "⚠️ 'requests' module not available - OUI database download will be disabled"
    )

logger = logging.getLogger(__name__)

# IEEE OUI database URL
OUI_DATABASE_URL = "https://standards-oui.ieee.org/oui/oui.txt"


def _user_agent() -> str:
    """Identify NETMapper to the IEEE site.

    The default ``python-requests/x.y`` User-Agent gets a 418 from the IEEE
    edge, which silently left every vendor as "Unknown". An honest product
    string is served normally.
    """
    try:
        ver = _pkg_version("netmapper")
    except PackageNotFoundError:  # running from a source tree, not installed
        ver = "dev"
    return f"NETMapper/{ver} (+https://netmapper.nx1xlab.dev)"


OUI_HTTP_HEADERS = {"User-Agent": _user_agent()}

# Local cache file path. Overridable because an installed package directory is
# read-only in many deployments.
OUI_CACHE_DIR = Path(
    os.environ.get("NETMAPPER_OUI_CACHE_DIR") or (Path(__file__).parent / "data")
)
OUI_CACHE_FILE = OUI_CACHE_DIR / "oui.txt"

# Cache expiry (30 days)
CACHE_EXPIRY_DAYS = 30

# A real IEEE MA-L table has about 40,000 entries. A download with fewer than
# this is treated as broken and does not replace the cache.
MIN_VALID_ENTRIES = 10_000

# In-memory cache for fast lookups
_oui_cache: Dict[str, str] = {}
_cache_loaded = False


def ensure_cache_dir():
    """Ensure the cache directory exists"""
    OUI_CACHE_DIR.mkdir(parents=True, exist_ok=True)


def is_cache_valid() -> bool:
    """Check if cached OUI database is still valid"""
    if not OUI_CACHE_FILE.exists():
        return False

    # Check file age
    file_time = datetime.fromtimestamp(OUI_CACHE_FILE.stat().st_mtime)
    age = datetime.now() - file_time

    return age < timedelta(days=CACHE_EXPIRY_DAYS)


def download_oui_database() -> bool:
    """
    Download the IEEE OUI database from the official source

    Returns:
        True if successful, False otherwise
    """
    # Check if requests module is available
    if not REQUESTS_AVAILABLE:
        logger.warning(
            "⚠️ Cannot download OUI database - 'requests' module not installed"
        )
        logger.info("   Install with: pip install requests")
        logger.info(
            "   Or manually download from: https://standards-oui.ieee.org/oui/oui.txt"
        )
        return False

    ensure_cache_dir()

    try:
        logger.info("📥 Downloading IEEE OUI database...")
        logger.info(f"   Source: {OUI_DATABASE_URL}")

        response = requests.get(OUI_DATABASE_URL, timeout=30, headers=OUI_HTTP_HEADERS)
        response.raise_for_status()

        # Write next to the cache, check it, then swap it in with one rename.
        # A reader never sees a half-written file, and a bad response (an
        # HTML error page, a cut-off body) never replaces a good table.
        tmp_file = OUI_CACHE_FILE.with_name(OUI_CACHE_FILE.name + ".tmp")
        tmp_file.write_bytes(response.content)
        entries = len(_parse_oui_file(tmp_file))
        if entries < MIN_VALID_ENTRIES:
            tmp_file.unlink(missing_ok=True)
            logger.error(
                "Downloaded OUI database has only %d entries (expected at "
                "least %d); keeping the current cache",
                entries,
                MIN_VALID_ENTRIES,
            )
            return False
        os.replace(tmp_file, OUI_CACHE_FILE)

        size_mb = len(response.content) / 1024 / 1024
        logger.info(f"✅ Downloaded IEEE OUI database ({size_mb:.2f} MB)")
        logger.info(f"   Cached at: {OUI_CACHE_FILE}")

        return True

    except Exception as e:
        if REQUESTS_AVAILABLE:
            logger.error(f"❌ Failed to download OUI database: {e}")
        else:
            logger.error(f"❌ Error saving OUI database: {e}")
        return False


def _parse_oui_file(path: Path) -> Dict[str, str]:
    """Parse an IEEE oui.txt file into a prefix -> vendor map."""
    oui_map: Dict[str, str] = {}
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()

            # Lines with MAC prefix look like:
            # "00-11-22   (hex)		Cisco Systems, Inc"
            if "(hex)" in line:
                match = re.match(
                    r"^([0-9A-F]{2}-[0-9A-F]{2}-[0-9A-F]{2})\s+\(hex\)\s+(.+)$",
                    line,
                )
                if match:
                    oui = match.group(1).replace("-", ":")  # Convert to colon format
                    oui_map[oui] = match.group(2).strip()
    return oui_map


def load_oui_database(
    allow_download: bool = False, force: bool = False
) -> Dict[str, str]:
    """
    Load OUI database into memory for fast lookups

    Args:
        allow_download: Fetch the database from IEEE when the cache is missing
            or expired. Off by default: a lookup must never block on the
            network. ``ensure_oui_database()`` passes True from a background
            thread at startup.
        force: Parse the file again even when a table is already in memory.

    The new table is built first and then swapped in with one assignment, so
    a lookup running at the same time sees the old table or the new one,
    never an empty one. A missing or unreadable file never replaces a table
    that is already loaded.

    Returns:
        Dictionary mapping OUI prefixes to vendor names
    """
    global _oui_cache, _cache_loaded

    # Return cached data if already loaded
    if not force and _cache_loaded and _oui_cache:
        return _oui_cache

    # Check if cache file exists and is valid
    if not is_cache_valid():
        if not (allow_download and download_oui_database()):
            if not OUI_CACHE_FILE.exists():
                logger.warning(
                    "OUI database is not cached yet - vendor lookup shows "
                    "'Unknown' until the startup refresh finishes. Cache: %s",
                    OUI_CACHE_FILE,
                )
                _cache_loaded = True
                return _oui_cache
            # An expired file is still far better than nothing: vendor
            # assignments are added over time, rarely removed.
            logger.info(
                "OUI database cache is older than %s days; using it anyway",
                CACHE_EXPIRY_DAYS,
            )

    # Parse the OUI database file
    logger.info("📖 Loading OUI database into memory...")

    try:
        oui_map = _parse_oui_file(OUI_CACHE_FILE)
    except Exception as e:
        logger.error(f"❌ Failed to load OUI database: {e}")
        _cache_loaded = True
        return _oui_cache

    if oui_map or not _oui_cache:
        _oui_cache = oui_map
    _cache_loaded = True

    logger.info(f"✅ Loaded {len(_oui_cache):,} vendor entries from OUI database")
    return _oui_cache


def get_vendor_from_mac(mac_address: str) -> str:
    """
    Get vendor name from MAC address using IEEE OUI database

    Args:
        mac_address: MAC address in any common format
                    (AA:BB:CC:DD:EE:FF, AA-BB-CC-DD-EE-FF, aabbcc.ddeeff)

    Returns:
        Vendor name or "Unknown" if not found

    Examples:
        >>> get_vendor_from_mac("00:1A:A0:12:34:56")
        'Dell Inc.'

        >>> get_vendor_from_mac("00:23:54:AB:CD:EF")
        'Hewlett Packard'

        >>> get_vendor_from_mac("FF:FF:FF:00:00:00")
        'Unknown'
    """
    if not mac_address:
        return "Unknown"

    # Normalize MAC address to AA:BB:CC format
    # Remove all separators and convert to uppercase
    # Note: hyphen must be escaped or at start/end of character class
    mac_clean = re.sub(r"[:\-.]", "", mac_address).upper()

    if len(mac_clean) < 6:
        return "Unknown"

    # Extract OUI (first 6 characters = 3 bytes)
    oui = mac_clean[:6]

    # Format as AA:BB:CC
    oui_formatted = ":".join([oui[i : i + 2] for i in range(0, 6, 2)])

    # Load database if not already loaded
    if not _cache_loaded:
        load_oui_database()

    # Lookup vendor
    vendor = _oui_cache.get(oui_formatted, "Unknown")

    # Clean up vendor name (remove extra info in parentheses sometimes)
    if vendor != "Unknown":
        # Some vendors have extra info like "Cisco Systems, Inc (formerly XYZ)"
        # Keep the main part
        vendor = vendor.split("(")[0].strip()

        # Standardize common vendor names
        vendor_standardization = {
            "HEWLETT PACKARD": "Hewlett Packard",
            "Hewlett-Packard Company": "Hewlett Packard",
            "Dell Inc.": "Dell Inc.",
            "Apple, Inc.": "Apple Inc.",
            "Cisco Systems, Inc": "Cisco Systems",
            "Microsoft Corporation": "Microsoft",
        }

        for old_name, new_name in vendor_standardization.items():
            if old_name.lower() in vendor.lower():
                vendor = new_name
                break

    return vendor


def get_oui_stats() -> Dict:
    """
    Get statistics about the loaded OUI database

    Returns:
        Dictionary with statistics
    """
    if not _cache_loaded:
        load_oui_database()

    stats = {
        "total_vendors": len(_oui_cache),
        "cache_loaded": _cache_loaded,
        "cache_file_exists": OUI_CACHE_FILE.exists(),
        "cache_file_path": str(OUI_CACHE_FILE),
    }

    if OUI_CACHE_FILE.exists():
        file_time = datetime.fromtimestamp(OUI_CACHE_FILE.stat().st_mtime)
        age_days = (datetime.now() - file_time).days
        stats["cache_age_days"] = age_days
        stats["cache_valid"] = is_cache_valid()

    return stats


def refresh_oui_database() -> bool:
    """
    Force refresh the OUI database by downloading latest version

    Returns:
        True if successful, False otherwise
    """
    logger.info("🔄 Forcing OUI database refresh...")

    # Download new database, then swap it in without clearing the old one
    if download_oui_database():
        load_oui_database(force=True)
        return True

    return False


def ensure_oui_database() -> bool:
    """Download the OUI database if the cache is missing or expired.

    Called from app startup on a background thread, and on a weekly schedule.
    Safe to call when the host has no internet access: it logs and returns
    False, and lookups keep working off whatever cache is there.

    Returns:
        True if an up-to-date database is in memory afterwards.
    """
    if is_cache_valid() and _oui_cache:
        return True

    load_oui_database(allow_download=True, force=True)
    return bool(_oui_cache)


# ============================================
# Initialize on module import
# ============================================

# Load whatever is already cached. No network here on purpose: see the module
# docstring. ensure_oui_database() does the downloading, off the import path.
try:
    load_oui_database()
except Exception as e:
    logger.warning(f"⚠️ Could not load OUI database on import: {e}")


# ============================================
# Test/Demo
# ============================================

if __name__ == "__main__":
    """Test the OUI lookup functionality"""

    print("=" * 60)
    print("IEEE OUI Database Vendor Lookup Test")
    print("=" * 60)

    # Show database stats
    stats = get_oui_stats()
    print("\n📊 Database Statistics:")
    for key, value in stats.items():
        print(f"   {key}: {value}")

    # Test various MAC addresses
    test_macs = [
        ("00:1A:A0:12:34:56", "Dell"),
        ("00:23:54:AB:CD:EF", "HP"),
        ("00:50:56:00:00:01", "VMware"),
        ("00:1B:63:AA:BB:CC", "Apple"),
        ("00:11:22:33:44:55", "Cisco"),
        ("08:00:27:00:00:00", "Oracle VirtualBox"),
        ("FF:FF:FF:00:00:00", "Unknown - should not exist"),
    ]

    print("\n🔍 Vendor Lookup Tests:")
    for mac, expected in test_macs:
        vendor = get_vendor_from_mac(mac)
        status = (
            "✅" if expected.lower() in vendor.lower() or vendor == "Unknown" else "❌"
        )
        print(f"   {status} {mac:20s} → {vendor}")

    print("\n" + "=" * 60)
