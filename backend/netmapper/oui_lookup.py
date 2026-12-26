"""
OUI (Organizationally Unique Identifier) Lookup Module

This module finds the vendor of a MAC address in the three IEEE registries:

- MA-L (24-bit prefix, ``oui.txt``), about 40,000 assignments.
- MA-M (28-bit prefix, ``mam.txt``), about 6,800 assignments.
- MA-S (36-bit prefix, ``oui36.txt``), about 7,400 assignments.

A lookup uses the longest match: MA-S first, then MA-M, then MA-L. The IEEE
sells MA-M and MA-S blocks out of MA-L prefixes that it keeps for itself, so
without the two smaller tables a camera or IoT maker in one of those blocks
shows as "IEEE Registration Authority" or "Unknown".

Each table comes from the first of these sources that has data:

1. **uploaded** - a file an admin uploaded in Settings > Advanced. It is
   stored, normalized, in ``<cache dir>/uploaded/``.
2. **downloaded** - the IEEE file fetched from standards-oui.ieee.org into
   the cache directory (``oui.txt``, ``mam.txt``, ``oui36.txt``).
3. **bundled** - the snapshot that ships with NETMapper in
   ``netmapper/oui_data/`` (gzip, one file per registry, with its date in
   the header). It makes vendor lookup work on a host with no internet.

Importing this module never touches the network. It loads what is on disk
and leaves a table empty otherwise. The download runs from
``ensure_oui_database()``, which the app calls on a background thread at
startup, so a host with no route to the IEEE site still starts immediately.
That matters because NETMapper is meant to run on a management network behind
a firewall.

The cache lives in ``NETMAPPER_OUI_CACHE_DIR`` when that is set, and next to
this module otherwise. Set it to a writable volume when NETMapper is installed
into a read-only site-packages directory. ``NETMAPPER_OUI_BUNDLED_DIR`` moves
the bundled snapshot; a directory without snapshot files turns it off (the
test suite does this).

The IEEE site answers 418 to the default ``python-requests`` User-Agent, so
the download sends an explicit NETMapper one.
"""

from __future__ import annotations

import csv
import gzip
import io
import logging
import os
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from importlib.metadata import PackageNotFoundError, version as _pkg_version
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

# Optional import - gracefully handle if requests is not installed
try:
    import requests

    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False
    logging.warning("'requests' module not available - OUI download is disabled")

logger = logging.getLogger(__name__)

# The one host the downloads may reach. Every registry URL below is a
# constant on this host, and download_registry() checks it again before each
# request, so no setting or input can point the download somewhere else.
OUI_SOURCE_HOST = "standards-oui.ieee.org"

# IEEE MA-L database URL (kept under its old name for callers and docs)
OUI_DATABASE_URL = f"https://{OUI_SOURCE_HOST}/oui/oui.txt"

MA_L = "MA-L"
MA_M = "MA-M"
MA_S = "MA-S"


@dataclass(frozen=True)
class Registry:
    """One IEEE registry: its prefix length, URL and file names."""

    name: str  # "MA-L"
    bits: int  # prefix length in bits
    url: str  # IEEE text file
    file_name: str  # downloaded file in the cache directory
    slug: str  # file stem of the bundled and uploaded copies

    @property
    def nibbles(self) -> int:
        """Prefix length in hex digits."""
        return self.bits // 4


REGISTRIES: Dict[str, Registry] = {
    MA_L: Registry(MA_L, 24, OUI_DATABASE_URL, "oui.txt", "ma-l"),
    MA_M: Registry(
        MA_M, 28, f"https://{OUI_SOURCE_HOST}/oui28/mam.txt", "mam.txt", "ma-m"
    ),
    MA_S: Registry(
        MA_S, 36, f"https://{OUI_SOURCE_HOST}/oui36/oui36.txt", "oui36.txt", "ma-s"
    ),
}

# Longest prefix first.
LOOKUP_ORDER: Tuple[str, ...] = (MA_S, MA_M, MA_L)

SOURCE_UPLOADED = "uploaded"
SOURCE_DOWNLOADED = "downloaded"
SOURCE_BUNDLED = "bundled"
SOURCE_NONE = "none"
SOURCE_ORDER: Tuple[str, ...] = (SOURCE_UPLOADED, SOURCE_DOWNLOADED, SOURCE_BUNDLED)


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

# Local cache directory. Overridable because an installed package directory is
# read-only in many deployments.
OUI_CACHE_DIR = Path(
    os.environ.get("NETMAPPER_OUI_CACHE_DIR") or (Path(__file__).parent / "data")
)

# The snapshot that ships with the package.
OUI_BUNDLED_DIR = Path(
    os.environ.get("NETMAPPER_OUI_BUNDLED_DIR") or (Path(__file__).parent / "oui_data")
)

# Cache expiry (30 days)
CACHE_EXPIRY_DAYS = 30

# Seconds for each IEEE request (connect and each read).
DOWNLOAD_TIMEOUT_SECONDS = 30

# Largest IEEE file accepted from a download. oui.txt is about 6.7 MB.
MAX_DOWNLOAD_BYTES = 32 * 1024 * 1024

# A real table has about this many entries or more. A download or upload with
# fewer is treated as broken (an error page, a cut-off body, the wrong file)
# and does not replace the current table.
MIN_VALID_ENTRIES: Dict[str, int] = {MA_L: 10_000, MA_M: 1_000, MA_S: 1_000}

# Longest vendor name kept. The longest IEEE name today is about 110 chars.
MAX_VENDOR_LEN = 256

# Parse errors listed in an upload rejection.
MAX_REPORTED_ERRORS = 5


@dataclass
class Table:
    """One loaded registry table."""

    registry: str
    source: str
    entries: Dict[str, str]
    updated_at: Optional[str] = None  # ISO 8601, UTC
    file_name: Optional[str] = None  # original name of an uploaded file


@dataclass
class ParseResult:
    """What a registry file contained."""

    registry: Optional[str]
    entries: Dict[str, str] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)


class OuiFileError(ValueError):
    """An uploaded file is not a valid IEEE registry file."""


# In-memory tables for fast lookups, keyed by registry name. A reload builds
# a new dict and swaps it in with one assignment, so a lookup running at the
# same time sees the old tables or the new ones, never a half-built set.
_tables: Dict[str, Table] = {}
_cache_loaded = False

# Serializes downloads, uploads and removals, and the reload after each.
_update_lock = threading.Lock()


def ensure_cache_dir():
    """Ensure the cache directory exists"""
    OUI_CACHE_DIR.mkdir(parents=True, exist_ok=True)


def _downloaded_path(reg: Registry) -> Path:
    return OUI_CACHE_DIR / reg.file_name


def _uploaded_path(reg: Registry) -> Path:
    return OUI_CACHE_DIR / "uploaded" / f"{reg.slug}.tsv"


def _bundled_path(reg: Registry) -> Path:
    return OUI_BUNDLED_DIR / f"{reg.slug}.tsv.gz"


def _iso_mtime(path: Path) -> str:
    ts = path.stat().st_mtime
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")


def _download_is_fresh(reg: Registry) -> bool:
    path = _downloaded_path(reg)
    if not path.exists():
        return False
    age = datetime.now() - datetime.fromtimestamp(path.stat().st_mtime)
    return age < timedelta(days=CACHE_EXPIRY_DAYS)


def is_cache_valid() -> bool:
    """True when every downloaded IEEE file is there and younger than the expiry."""
    return all(_download_is_fresh(reg) for reg in REGISTRIES.values())


# ============================================
# Parsing
# ============================================

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_HEX_LINE = re.compile(
    r"^([0-9A-F]{2})-([0-9A-F]{2})-([0-9A-F]{2})\s+\(hex\)\s+(.+)$", re.IGNORECASE
)
_BASE16_LINE = re.compile(
    r"^([0-9A-F]{6})(?:-([0-9A-F]{6}))?\s+\(base 16\)\s+(.+)$", re.IGNORECASE
)
_HEX_ONLY = re.compile(r"^[0-9A-F]+$", re.IGNORECASE)
_BOM = chr(0xFEFF)

# Size of a range in an MA-M or MA-S text record -> registry.
_RANGE_REGISTRY = {0xFFFFF: MA_M, 0xFFF: MA_S}


def _clean_vendor(raw: str) -> Optional[str]:
    """Strip control characters and outer spaces; None when nothing is left."""
    name = " ".join(_CONTROL_CHARS.sub(" ", raw).split())
    return name or None


class _Collector:
    """Gathers entries and errors for one file, for both parsers."""

    def __init__(self, strict: bool) -> None:
        self.strict = strict
        self.registry: Optional[str] = None
        self.entries: Dict[str, str] = {}
        self.errors: List[str] = []

    def error(self, line_no: int, message: str) -> None:
        self.errors.append(f"line {line_no}: {message}")

    def set_registry(self, line_no: int, registry: str) -> bool:
        if self.registry is None:
            self.registry = registry
            return True
        if self.registry != registry:
            self.error(line_no, f"{registry} entry in a {self.registry} file")
            return False
        return True

    def add(self, line_no: int, prefix: str, raw_vendor: str) -> None:
        vendor = _clean_vendor(raw_vendor)
        if vendor is None:
            self.error(line_no, "empty organization name")
            return
        if len(vendor) > MAX_VENDOR_LEN:
            if self.strict:
                self.error(line_no, f"organization name over {MAX_VENDOR_LEN} chars")
                return
            vendor = vendor[:MAX_VENDOR_LEN]
        self.entries[prefix.upper()] = vendor

    def result(self) -> ParseResult:
        return ParseResult(self.registry, self.entries, self.errors)


def _parse_csv(text: str, strict: bool) -> ParseResult:
    """Parse an IEEE CSV file (oui.csv, mam.csv, oui36.csv)."""
    out = _Collector(strict)
    reader = csv.reader(io.StringIO(text))
    try:
        header = next(reader)
    except StopIteration:
        return out.result()
    if [h.strip() for h in header[:3]] != [
        "Registry",
        "Assignment",
        "Organization Name",
    ]:
        out.error(1, "CSV header is not 'Registry,Assignment,Organization Name,...'")
        return out.result()
    try:
        for row in reader:
            line_no = reader.line_num
            if not any(cell.strip() for cell in row):
                continue
            if len(row) < 3:
                out.error(line_no, "fewer than 3 columns")
                continue
            registry, prefix = row[0].strip(), row[1].strip()
            reg = REGISTRIES.get(registry)
            if reg is None:
                out.error(line_no, f"unknown registry {registry[:20]!r}")
                continue
            if len(prefix) != reg.nibbles or not _HEX_ONLY.match(prefix):
                out.error(line_no, f"assignment is not {reg.nibbles} hex digits")
                continue
            if out.set_registry(line_no, registry):
                out.add(line_no, prefix, row[2])
    except csv.Error as exc:
        out.error(reader.line_num, f"CSV error: {exc}")
    return out.result()


def _parse_txt(text: str, strict: bool) -> ParseResult:
    """Parse an IEEE text file (oui.txt, mam.txt, oui36.txt).

    In oui.txt the ``(hex)`` line holds the whole 24-bit prefix. In mam.txt
    and oui36.txt the ``(hex)`` line holds the MA-L parent and the
    ``(base 16)`` line under it the range inside it; the range size tells
    MA-M (0x100000 addresses) from MA-S (0x1000).
    """
    out = _Collector(strict)
    hex_records: List[Tuple[int, str, str]] = []  # (line, prefix, vendor)
    ranges: List[Tuple[int, str, str]] = []
    last_hex: Optional[Tuple[int, str]] = None  # (line, prefix)

    for line_no, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if "(hex)" in line:
            m = _HEX_LINE.match(line)
            if not m:
                out.error(line_no, "malformed '(hex)' line")
                last_hex = None
                continue
            prefix = (m.group(1) + m.group(2) + m.group(3)).upper()
            hex_records.append((line_no, prefix, m.group(4)))
            last_hex = (line_no, prefix)
        elif "(base 16)" in line:
            m = _BASE16_LINE.match(line)
            if not m:
                out.error(line_no, "malformed '(base 16)' line")
                last_hex = None
                continue
            start, end, vendor = m.group(1).upper(), m.group(2), m.group(3)
            if end is None:
                # MA-L: repeats the (hex) prefix.
                if last_hex is None or last_hex[1] != start:
                    out.error(line_no, "'(base 16)' prefix does not match '(hex)'")
                last_hex = None
                continue
            if last_hex is None:
                out.error(line_no, "'(base 16)' range without a '(hex)' line")
                continue
            span = int(end, 16) - int(start, 16)
            registry = _RANGE_REGISTRY.get(span)
            if registry is None:
                out.error(line_no, "range is neither an MA-M nor an MA-S block")
                last_hex = None
                continue
            nibbles = REGISTRIES[registry].nibbles - 6
            if start[nibbles:] != "0" * (6 - nibbles):
                out.error(line_no, "range does not start on a block boundary")
                last_hex = None
                continue
            if out.set_registry(line_no, registry):
                ranges.append((line_no, last_hex[1] + start[:nibbles], vendor))
            last_hex = None

    if ranges:
        for line_no, prefix, vendor in ranges:
            out.add(line_no, prefix, vendor)
    elif hex_records:
        out.registry = MA_L
        for line_no, prefix, vendor in hex_records:
            out.add(line_no, prefix, vendor)
    return out.result()


def parse_registry_text(text: str, strict: bool = False) -> ParseResult:
    """Parse an IEEE registry file, text or CSV. The format is detected."""
    text = text.lstrip(_BOM)
    if text.lstrip().startswith("Registry,"):
        return _parse_csv(text.lstrip(), strict)
    return _parse_txt(text, strict)


def _parse_oui_file(path: Path) -> Dict[str, str]:
    """Parse an IEEE oui.txt file into a 24-bit prefix -> vendor map."""
    result = parse_registry_text(path.read_text(encoding="utf-8", errors="replace"))
    return result.entries if result.registry == MA_L else {}


# ============================================
# Compact table files (bundled snapshot and uploads)
# ============================================
#
# Header lines start with "# " and hold "key: value" pairs. Each other line is
# "<hex prefix>\t<vendor>". The bundled copy is gzip; an upload is plain text.


def _header_value(value: str) -> str:
    return " ".join(_CONTROL_CHARS.sub(" ", value).split())[:200]


def format_table_file(
    registry: str, entries: Dict[str, str], header: Dict[str, str]
) -> str:
    """Render a table in the compact format."""
    lines = ["# NETMapper IEEE registry table", f"# registry: {registry}"]
    lines += [f"# {key}: {_header_value(value)}" for key, value in header.items()]
    lines += [f"{prefix}\t{entries[prefix]}" for prefix in sorted(entries)]
    return "\n".join(lines) + "\n"


def write_table_file(
    path: Path, registry: str, entries: Dict[str, str], header: Dict[str, str]
) -> None:
    """Write a compact table file; gzip when the name ends in .gz."""
    body = format_table_file(registry, entries, header).encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    if path.suffix == ".gz":
        # mtime=0 keeps the bundled file byte-identical for the same data.
        tmp.write_bytes(gzip.compress(body, compresslevel=9, mtime=0))
    else:
        tmp.write_bytes(body)
    os.replace(tmp, path)


def _read_table_file(
    path: Path, reg: Registry
) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Read a compact table file. Returns (entries, header)."""
    raw = path.read_bytes()
    if path.suffix == ".gz":
        raw = gzip.decompress(raw)
    entries: Dict[str, str] = {}
    header: Dict[str, str] = {}
    for line in raw.decode("utf-8", errors="replace").splitlines():
        if line.startswith("#"):
            key, sep, value = line[1:].partition(":")
            if sep:
                header[key.strip()] = value.strip()
            continue
        prefix, sep, vendor = line.partition("\t")
        if sep and len(prefix) == reg.nibbles and _HEX_ONLY.match(prefix):
            name = _clean_vendor(vendor)
            if name:
                entries[prefix.upper()] = name[:MAX_VENDOR_LEN]
    if header.get("registry", reg.name) != reg.name:
        return {}, header
    return entries, header


def _bundled_header(reg: Registry) -> Dict[str, str]:
    """Header of the bundled file, read without parsing the body."""
    path = _bundled_path(reg)
    header: Dict[str, str] = {}
    try:
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.startswith("#"):
                    break
                key, sep, value = line[1:].partition(":")
                if sep:
                    header[key.strip()] = value.strip()
    except OSError:
        return {}
    return header


# ============================================
# Loading
# ============================================


def _read_source(reg: Registry, source: str) -> Optional[Table]:
    """Load one registry from one source; None when that source has nothing."""
    if source == SOURCE_UPLOADED:
        path = _uploaded_path(reg)
        if not path.exists():
            return None
        entries, header = _read_table_file(path, reg)
        return Table(
            reg.name,
            source,
            entries,
            header.get("uploaded_at") or _iso_mtime(path),
            header.get("source_file"),
        )
    if source == SOURCE_DOWNLOADED:
        path = _downloaded_path(reg)
        if not path.exists():
            return None
        result = parse_registry_text(path.read_text(encoding="utf-8", errors="replace"))
        if result.registry != reg.name:
            return None
        return Table(reg.name, source, result.entries, _iso_mtime(path))
    path = _bundled_path(reg)
    if not path.exists():
        return None
    entries, header = _read_table_file(path, reg)
    return Table(reg.name, source, entries, header.get("snapshot_date"))


def _load_registry(reg: Registry) -> Optional[Table]:
    """First source with data, in the order uploaded, downloaded, bundled."""
    for source in SOURCE_ORDER:
        try:
            table = _read_source(reg, source)
        except Exception as exc:  # noqa: BLE001 - a bad file falls through
            logger.error(
                "oui: could not read the %s %s table: %s", source, reg.name, exc
            )
            continue
        if table is not None and table.entries:
            return table
    return None


def _reload_tables(drop: Optional[str] = None) -> None:
    """Build all tables again and swap them in.

    A registry with no data in any source keeps the table already in
    memory, so a missing or unreadable file never empties a loaded table.
    ``drop`` names a registry whose old table must not be kept (its upload
    was just removed).
    """
    global _tables, _cache_loaded
    new_tables: Dict[str, Table] = {}
    for name, reg in REGISTRIES.items():
        table = _load_registry(reg)
        if table is None and name != drop:
            table = _tables.get(name)
        if table is not None:
            new_tables[name] = table
    _tables = new_tables
    _cache_loaded = True
    summary = ", ".join(
        f"{t.registry}={len(t.entries)} ({t.source})" for t in new_tables.values()
    )
    logger.info("oui: vendor tables loaded: %s", summary or "none")


def load_oui_database(
    allow_download: bool = False, force: bool = False
) -> Dict[str, str]:
    """
    Load the vendor tables into memory for fast lookups.

    Args:
        allow_download: Fetch each IEEE file whose download is missing or
            expired. Off by default: a lookup must never block on the
            network. ``ensure_oui_database()`` passes True from a background
            thread at startup.
        force: Read the files again even when tables are already in memory.

    Returns:
        The MA-L map (24-bit prefix -> vendor), for older callers.
    """
    if not force and _cache_loaded and _tables:
        return _ma_l_entries()

    if allow_download:
        for reg in REGISTRIES.values():
            if not _download_is_fresh(reg):
                download_registry(reg)

    try:
        _reload_tables()
    except Exception as exc:  # noqa: BLE001
        logger.error("oui: failed to load the vendor tables: %s", exc)
    return _ma_l_entries()


def _ma_l_entries() -> Dict[str, str]:
    table = _tables.get(MA_L)
    return table.entries if table else {}


# ============================================
# Lookup
# ============================================

_VENDOR_STANDARDIZATION = {
    "HEWLETT PACKARD": "Hewlett Packard",
    "Hewlett-Packard Company": "Hewlett Packard",
    "Dell Inc.": "Dell Inc.",
    "Apple, Inc.": "Apple Inc.",
    "Cisco Systems, Inc": "Cisco Systems",
    "Microsoft Corporation": "Microsoft",
}


def get_vendor_from_mac(mac_address: str) -> str:
    """
    Get vendor name from MAC address using the IEEE registries

    Args:
        mac_address: MAC address in any common format
                    (AA:BB:CC:DD:EE:FF, AA-BB-CC-DD-EE-FF, aabbcc.ddeeff)

    Returns:
        Vendor name or "Unknown" if not found. The longest matching prefix
        wins: MA-S (36 bits), then MA-M (28 bits), then MA-L (24 bits).

    Examples:
        >>> get_vendor_from_mac("00:1A:A0:12:34:56")
        'Dell Inc.'

        >>> get_vendor_from_mac("FF:FF:FF:00:00:00")
        'Unknown'
    """
    if not mac_address:
        return "Unknown"

    # Remove all separators and convert to uppercase
    mac_clean = re.sub(r"[:\-.]", "", mac_address).upper()

    if len(mac_clean) < 6:
        return "Unknown"

    # Load the tables if not already loaded
    if not _cache_loaded:
        load_oui_database()

    tables = _tables
    vendor = "Unknown"
    for name in LOOKUP_ORDER:
        table = tables.get(name)
        nibbles = REGISTRIES[name].nibbles
        if table is None or len(mac_clean) < nibbles:
            continue
        found = table.entries.get(mac_clean[:nibbles])
        if found:
            vendor = found
            break

    # Clean up vendor name (remove extra info in parentheses sometimes)
    if vendor != "Unknown":
        # Some vendors have extra info like "Cisco Systems, Inc (formerly XYZ)"
        # Keep the main part
        vendor = vendor.split("(")[0].strip() or vendor

        for old_name, new_name in _VENDOR_STANDARDIZATION.items():
            if old_name.lower() in vendor.lower():
                vendor = new_name
                break

    return vendor


# ============================================
# Status
# ============================================


def get_table_status() -> List[Dict]:
    """Source, date and size of each table, in lookup order (longest first)."""
    tables = _tables
    out: List[Dict] = []
    for name in LOOKUP_ORDER:
        reg = REGISTRIES[name]
        table = tables.get(name)
        downloaded = _downloaded_path(reg)
        out.append(
            {
                "registry": name,
                "prefix_bits": reg.bits,
                "source": table.source if table else SOURCE_NONE,
                "entries": len(table.entries) if table else 0,
                "updated_at": table.updated_at if table else None,
                "file_name": table.file_name if table else None,
                "has_upload": _uploaded_path(reg).exists(),
                "downloaded_at": (
                    _iso_mtime(downloaded) if downloaded.exists() else None
                ),
                "bundled_date": _bundled_header(reg).get("snapshot_date"),
                "ieee_url": reg.url,
            }
        )
    return out


def get_oui_stats() -> Dict:
    """
    Get statistics about the loaded vendor tables

    Returns:
        Dictionary with statistics. ``tables`` has one row per registry.
    """
    if not _cache_loaded:
        load_oui_database()

    ma_l_file = _downloaded_path(REGISTRIES[MA_L])
    stats: Dict = {
        "total_vendors": sum(len(t.entries) for t in _tables.values()),
        "cache_loaded": _cache_loaded,
        "cache_file_exists": ma_l_file.exists(),
        "cache_file_path": str(ma_l_file),
        "refresh_available": REQUESTS_AVAILABLE,
        "tables": get_table_status(),
    }

    if ma_l_file.exists():
        file_time = datetime.fromtimestamp(ma_l_file.stat().st_mtime)
        stats["cache_age_days"] = (datetime.now() - file_time).days
        stats["cache_valid"] = is_cache_valid()

    return stats


# ============================================
# Download
# ============================================


def download_registry(reg: Registry) -> Tuple[bool, str]:
    """Download one IEEE file into the cache. Returns (ok, message).

    The body is read in chunks and dropped past MAX_DOWNLOAD_BYTES. It is
    written next to the cache, checked, then swapped in with one rename, so
    a reader never sees a half-written file, and a bad response (an HTML
    error page, a cut-off body, the wrong registry) never replaces a good
    table.
    """
    if not REQUESTS_AVAILABLE:
        return False, "the 'requests' module is not installed"

    parts = urlsplit(reg.url)
    if parts.scheme != "https" or parts.hostname != OUI_SOURCE_HOST:
        return False, "download URL is not on the IEEE host"

    ensure_cache_dir()
    target = _downloaded_path(reg)
    tmp_file = target.with_name(target.name + ".tmp")
    try:
        logger.info("oui: downloading %s from %s", reg.name, reg.url)
        response = requests.get(
            reg.url,
            timeout=DOWNLOAD_TIMEOUT_SECONDS,
            headers=OUI_HTTP_HEADERS,
            stream=True,
        )
        try:
            response.raise_for_status()
            chunks: List[bytes] = []
            size = 0
            for chunk in response.iter_content(chunk_size=65536):
                size += len(chunk)
                if size > MAX_DOWNLOAD_BYTES:
                    return False, f"file is larger than {MAX_DOWNLOAD_BYTES} bytes"
                chunks.append(chunk)
        finally:
            response.close()

        body = b"".join(chunks)
        result = parse_registry_text(body.decode("utf-8", errors="replace"))
        if result.registry != reg.name:
            return False, f"response is not an IEEE {reg.name} file"
        entries = len(result.entries)
        if entries < MIN_VALID_ENTRIES[reg.name]:
            return False, (
                f"only {entries} entries (expected at least "
                f"{MIN_VALID_ENTRIES[reg.name]}); kept the current table"
            )
        tmp_file.write_bytes(body)
        os.replace(tmp_file, target)
        logger.info(
            "oui: downloaded %s (%.2f MB, %d entries)",
            reg.name,
            size / 1048576,
            entries,
        )
        return True, f"{entries} entries"
    except Exception as exc:  # noqa: BLE001
        logger.error("oui: failed to download %s: %s", reg.name, exc)
        return False, f"download failed: {type(exc).__name__}"
    finally:
        tmp_file.unlink(missing_ok=True)


def download_oui_database() -> bool:
    """Download all three IEEE files. True when the MA-L file was updated."""
    results = {name: download_registry(reg) for name, reg in REGISTRIES.items()}
    return results[MA_L][0]


def refresh_oui_database() -> Dict[str, Dict]:
    """Download every IEEE file now, then reload.

    Returns one ``{"ok": bool, "message": str}`` per registry. A failed
    download keeps the current table.
    """
    logger.info("oui: refresh of all vendor tables requested")
    with _update_lock:
        return _refresh_locked()


def try_refresh_oui_database() -> Optional[Dict[str, Dict]]:
    """Like refresh_oui_database(), but None when another update is running."""
    if not _update_lock.acquire(blocking=False):
        return None
    try:
        return _refresh_locked()
    finally:
        _update_lock.release()


def _refresh_locked() -> Dict[str, Dict]:
    results: Dict[str, Dict] = {}
    for name, reg in REGISTRIES.items():
        ok, message = download_registry(reg)
        results[name] = {"ok": ok, "message": message}
    _reload_tables()
    return results


def ensure_oui_database() -> bool:
    """Download the IEEE files that are missing or expired.

    Called from app startup on a background thread, and on a weekly schedule.
    Safe to call when the host has no internet access: it logs and returns,
    and lookups keep working off the uploaded, cached or bundled tables.

    Returns:
        True if an MA-L table is in memory afterwards.
    """
    if is_cache_valid() and _tables:
        return True

    with _update_lock:
        load_oui_database(allow_download=True, force=True)
    return MA_L in _tables


# ============================================
# Upload
# ============================================


def install_uploaded_table(
    data: bytes, file_name: str, uploaded_by: Optional[str] = None
) -> Table:
    """Check an uploaded IEEE file and make it the table for its registry.

    The registry is read from the content: oui.txt / oui.csv (MA-L),
    mam.txt / mam.csv (MA-M), oui36.txt / oui36.csv (MA-S). The parse is
    strict: any malformed record rejects the whole file.

    Raises:
        OuiFileError: the file is not a valid, complete IEEE registry file.
        RuntimeError: another update is running.
    """
    return install_checked_table(check_uploaded_file(data), file_name, uploaded_by)


def install_checked_table(
    result: ParseResult, file_name: str, uploaded_by: Optional[str] = None
) -> Table:
    """Store a table that check_uploaded_file() accepted, then reload.

    Raises RuntimeError when another update is running.
    """
    if not _update_lock.acquire(blocking=False):
        raise RuntimeError("another vendor table update is running")
    try:
        reg = REGISTRIES[result.registry]  # type: ignore[index]
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        header = {"uploaded_at": now, "source_file": file_name or "upload"}
        if uploaded_by:
            header["uploaded_by"] = uploaded_by
        write_table_file(_uploaded_path(reg), reg.name, result.entries, header)
        _reload_tables()
        return _tables[reg.name]
    finally:
        _update_lock.release()


def check_uploaded_file(data: bytes) -> ParseResult:
    """Strict parse of an uploaded file. Raises OuiFileError when invalid."""
    if b"\x00" in data:
        raise OuiFileError("the file is binary, not an IEEE text or CSV file")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise OuiFileError(f"the file is not UTF-8 text (byte {exc.start})") from None
    result = parse_registry_text(text, strict=True)
    if result.errors:
        shown = "; ".join(result.errors[:MAX_REPORTED_ERRORS])
        more = len(result.errors) - MAX_REPORTED_ERRORS
        suffix = f" (and {more} more)" if more > 0 else ""
        raise OuiFileError(f"the file has malformed records: {shown}{suffix}")
    if result.registry is None or not result.entries:
        raise OuiFileError(
            "no IEEE registry records found. Upload oui.txt, mam.txt, oui36.txt "
            "or their CSV versions"
        )
    minimum = MIN_VALID_ENTRIES[result.registry]
    if len(result.entries) < minimum:
        raise OuiFileError(
            f"the {result.registry} file has {len(result.entries)} entries; a "
            f"complete IEEE file has at least {minimum}"
        )
    return result


def remove_uploaded_table(registry: str) -> bool:
    """Delete the uploaded table of a registry and reload.

    Returns False when there was no upload. Raises KeyError for an unknown
    registry and RuntimeError when another update is running.
    """
    reg = REGISTRIES[registry]
    if not _update_lock.acquire(blocking=False):
        raise RuntimeError("another vendor table update is running")
    try:
        path = _uploaded_path(reg)
        if not path.exists():
            return False
        path.unlink()
        _reload_tables(drop=reg.name)
        return True
    finally:
        _update_lock.release()


# ============================================
# Initialize on module import
# ============================================

# Load whatever is on disk. No network here on purpose: see the module
# docstring. ensure_oui_database() does the downloading, off the import path.
try:
    load_oui_database()
except Exception as e:  # noqa: BLE001
    logger.warning(f"Could not load the vendor tables on import: {e}")


if __name__ == "__main__":
    for row in get_oui_stats()["tables"]:
        print(row)
