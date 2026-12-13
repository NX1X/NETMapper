"""
Database Migration Script for NETMapper

This script adds the enhanced device identification columns to an existing
SQLite database.

New columns added to 'devices' table:
- hostname (String, nullable, indexed)
- device_type (String, nullable)
- os_type (String, nullable)
- os_version (String, nullable)
- model (String, nullable)

Usage:
    python migrate_database.py
"""

import sqlite3
import logging
from pathlib import Path

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Database file path
DB_PATH = Path(__file__).parent.parent / "netmapper.db"


def column_exists(cursor, table_name: str, column_name: str) -> bool:
    """Check if a column exists in a table"""
    cursor.execute(f"PRAGMA table_info({table_name})")
    columns = [row[1] for row in cursor.fetchall()]
    return column_name in columns


def migrate_database():
    """Add new columns to devices table"""

    if not DB_PATH.exists():
        logger.warning(f"⚠️ Database not found at {DB_PATH}")
        logger.info("   Database will be created with new schema on first run")
        return

    logger.info("=" * 60)
    logger.info("NETMapper Database Migration - device identification columns")
    logger.info("=" * 60)

    try:
        # Connect to database
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        logger.info(f"📂 Connected to database: {DB_PATH}")

        # Get current device count
        cursor.execute("SELECT COUNT(*) FROM devices")
        device_count = cursor.fetchone()[0]
        logger.info(f"📊 Current devices in database: {device_count}")

        # Define new columns to add
        new_columns = [
            (
                "hostname",
                "VARCHAR",
                "String, nullable, indexed - Device hostname from reverse DNS",
            ),
            (
                "device_type",
                "VARCHAR",
                "String, nullable - Device type (Desktop, Printer, Phone, etc.)",
            ),
            (
                "os_type",
                "VARCHAR",
                "String, nullable - Operating system type (Windows, Linux, macOS, etc.)",
            ),
            (
                "os_version",
                "VARCHAR",
                "String, nullable - OS version (Windows 10 22H2, Ubuntu 22.04, etc.)",
            ),
            (
                "model",
                "VARCHAR",
                "String, nullable - Device model (Dell Optiplex 7080, HP LaserJet, etc.)",
            ),
        ]

        migrations_performed = []

        # Add columns if they don't exist
        for column_name, column_type, description in new_columns:
            if not column_exists(cursor, "devices", column_name):
                logger.info(f"➕ Adding column: {column_name}")
                logger.info(f"   Type: {column_type}")
                logger.info(f"   Description: {description}")

                cursor.execute(
                    f"ALTER TABLE devices ADD COLUMN {column_name} {column_type}"
                )
                migrations_performed.append(column_name)

                logger.info(f"   ✅ Column '{column_name}' added successfully")
            else:
                logger.info(f"✓ Column '{column_name}' already exists, skipping")

        # Create index on hostname if column was added
        if "hostname" in migrations_performed:
            logger.info("📇 Creating index on 'hostname' column...")
            cursor.execute(
                "CREATE INDEX IF NOT EXISTS ix_devices_hostname ON devices (hostname)"
            )
            logger.info("   ✅ Index created")

        # Create index on vendor if not exists (vendor lookups filter on it)
        logger.info("📇 Ensuring index on 'vendor' column...")
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS ix_devices_vendor ON devices (vendor)"
        )
        logger.info("   ✅ Index ensured")

        # Commit changes
        conn.commit()

        logger.info("")
        logger.info("=" * 60)

        if migrations_performed:
            logger.info("✅ Migration completed successfully!")
            logger.info(f"   Columns added: {', '.join(migrations_performed)}")
            logger.info(f"   Existing devices: {device_count} (data preserved)")
        else:
            logger.info("✅ Database already up to date - no migration needed")

        logger.info("")
        logger.info("Next steps:")
        logger.info("  1. Restart the application: docker restart netmapper-mvp")
        logger.info(
            "  2. Run a scan to populate new fields: curl -X POST http://localhost:8000/scan"
        )
        logger.info(
            "  3. View enhanced device info: curl http://localhost:8000/devices"
        )

        logger.info("=" * 60)

    except sqlite3.Error as e:
        logger.error(f"❌ Database migration failed: {e}")
        raise

    finally:
        if conn:
            conn.close()
            logger.info("🔌 Database connection closed")


if __name__ == "__main__":
    print("")
    migrate_database()
    print("")
