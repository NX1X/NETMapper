"""
Network Device Scanners Package

This package contains scanner plugins for various network device vendors.
Each scanner implements the BaseScanner interface to ensure consistency.
"""

from .base_scanner import BaseScanner
from .scanner_factory import ScannerFactory

__all__ = ["BaseScanner", "ScannerFactory"]
