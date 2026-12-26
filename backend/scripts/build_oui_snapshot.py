#!/usr/bin/env python3
"""
build_oui_snapshot.py - rebuild the bundled IEEE vendor tables.

NETMapper ships a snapshot of the three IEEE registries in
backend/netmapper/oui_data/ (ma-l.tsv.gz, ma-m.tsv.gz, ma-s.tsv.gz), so
vendor lookup works on a host with no internet. This script turns the IEEE
files into that compact format.

Usage:
    1. Download the three IEEE text files (or their CSV versions):
       https://standards-oui.ieee.org/oui/oui.txt
       https://standards-oui.ieee.org/oui28/mam.txt
       https://standards-oui.ieee.org/oui36/oui36.txt
    2. Run, from backend/:
       python scripts/build_oui_snapshot.py --date YYYY-MM-DD oui.txt mam.txt oui36.txt
    3. Commit the three .gz files with the new date in the CHANGELOG.

Each file must parse without errors and hold a complete table. The output is
byte-identical for the same input and date.
"""

from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

_BACKEND = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_BACKEND))

from netmapper import oui_lookup  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("files", nargs="+", type=Path, help="IEEE .txt or .csv files")
    parser.add_argument(
        "--date",
        default=date.today().isoformat(),
        help="snapshot date to record (default: today)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=_BACKEND / "netmapper" / "oui_data",
        help="output directory",
    )
    args = parser.parse_args()
    date.fromisoformat(args.date)  # reject a malformed date

    for path in args.files:
        try:
            result = oui_lookup.check_uploaded_file(path.read_bytes())
        except oui_lookup.OuiFileError as exc:
            print(f"{path}: {exc}", file=sys.stderr)
            return 1
        reg = oui_lookup.REGISTRIES[result.registry]
        out = args.out / f"{reg.slug}.tsv.gz"
        header = {"snapshot_date": args.date, "source": reg.url}
        oui_lookup.write_table_file(out, reg.name, result.entries, header)
        print(
            f"{path} -> {out} ({reg.name}, {len(result.entries)} entries, "
            f"{out.stat().st_size} bytes)"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
