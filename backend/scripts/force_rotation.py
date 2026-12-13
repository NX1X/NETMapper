"""
force_rotation.py - Force password rotation on NETMapper user accounts.

Usage (from the backend/ directory, venv active or inside the container):

    python -m scripts.force_rotation --username alice
    python -m scripts.force_rotation --all-admins
    python -m scripts.force_rotation --dry-run --all-admins
    python -m scripts.force_rotation --dry-run --username alice

Modes:
  --username NAME    Flip must_change_password=True on a single named user.
  --all-admins       Flip must_change_password=True on every active admin /
                     superuser account (same semantics as the C4 migration).

Flags:
  --dry-run          Show which users WOULD be updated without writing anything.
                     Exits 0 with output listing candidate usernames.

Exit codes:
  0  - success (or dry-run completed with candidates listed).
  1  - argument / configuration error (e.g. unknown username).
  2  - database error.

Mirrors the style of ``create_admin.py``.  Initialises the DB schema via
``init_db()`` (a no-op on Postgres/Alembic-managed DBs) so it is safe to run
on a fresh checkout.
"""

from __future__ import annotations

import argparse
import sys
from typing import List

from netmapper.database import SessionLocal, User, init_db


def _parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Force password rotation on NETMapper accounts",
        prog="python -m scripts.force_rotation",
    )

    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument(
        "--username",
        metavar="NAME",
        help="Force rotation on a single named user.",
    )
    target.add_argument(
        "--all-admins",
        action="store_true",
        help=(
            "Force rotation on every active admin / superuser account "
            "(role='admin' or is_superuser=True and is_active=True)."
        ),
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "Show which users would be updated without writing anything. "
            "Exits 0 with the list of candidate usernames printed to stdout."
        ),
    )
    return parser.parse_args(argv)


def _candidates_for_all_admins(session) -> List[User]:
    """Return all active admin / superuser rows, regardless of must_change_password."""
    return (
        session.query(User)
        .filter(
            ((User.role == "admin") | (User.is_superuser.is_(True))),
            User.is_active.is_(True),
        )
        .order_by(User.username)
        .all()
    )


def force_rotation_single(username: str, dry_run: bool = False) -> int:
    """Set must_change_password=True on ``username``.

    Returns 0 on success, 1 if the user was not found.
    """
    session = SessionLocal()
    try:
        user = session.query(User).filter(User.username == username).first()
        if user is None:
            print(f"ERROR: user '{username}' not found.", file=sys.stderr)
            return 1

        if dry_run:
            status = "(already set)" if user.must_change_password else "(would set)"
            print(f"[dry-run] {user.username} {status}")
            return 0

        if user.must_change_password:
            print(
                f"User '{user.username}' already has must_change_password=True; no change needed."
            )
        else:
            user.must_change_password = True
            session.commit()
            print(f"Set must_change_password=True on user '{user.username}'.")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: database error: {exc}", file=sys.stderr)
        return 2
    finally:
        session.close()


def force_rotation_all_admins(dry_run: bool = False) -> int:
    """Set must_change_password=True on every active admin / superuser.

    Returns 0 on success (even if no candidates existed).
    """
    session = SessionLocal()
    try:
        candidates = _candidates_for_all_admins(session)

        if not candidates:
            print("No active admin / superuser accounts found.")
            return 0

        if dry_run:
            print(
                f"[dry-run] {len(candidates)} admin/superuser account(s) would be flagged:"
            )
            for user in candidates:
                already = " (already set)" if user.must_change_password else ""
                print(f"  - {user.username}{already}")
            return 0

        updated = 0
        skipped = 0
        for user in candidates:
            if user.must_change_password:
                skipped += 1
            else:
                user.must_change_password = True
                updated += 1

        session.commit()
        print(
            f"Done: {updated} updated, {skipped} already had must_change_password=True."
        )
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: database error: {exc}", file=sys.stderr)
        return 2
    finally:
        session.close()


def main(argv=None) -> int:
    args = _parse_args(argv)

    # init_db is a no-op on Postgres (Alembic-owned schema) and runs
    # Base.metadata.create_all on SQLite - safe for both.
    init_db()

    if args.username:
        return force_rotation_single(args.username, dry_run=args.dry_run)
    else:
        # --all-admins
        return force_rotation_all_admins(dry_run=args.dry_run)


if __name__ == "__main__":
    raise SystemExit(main())
