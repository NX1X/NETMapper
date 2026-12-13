"""
create_admin.py - Create (or update) an admin user for NETMapper.

Usage (from the backend/ directory, venv active or inside the container):

    python create_admin.py                              # prompts for everything
    python create_admin.py --username admin --password 'YourStrongPassword'
    python create_admin.py --username admin --password '...' --role viewer
    python create_admin.py --username admin --password '...' --no-must-change
    python create_admin.py --username admin --password '...' --force      # skip policy
    python create_admin.py --username admin --password '...' --reset-2fa  # clear TOTP

If the user already exists its password (and role) are updated. The password
is stored as a bcrypt hash via ``security.hash_password``; the plaintext is
never persisted. ``is_superuser`` is kept in sync with ``role == "admin"``.

An update also ends every session of the user (``auth.revoke_user_sessions``):
a JWT issued before the update stops working. ``--reset-2fa`` also turns off
two-factor authentication for the user (the active and pending TOTP secret
and the backup codes are cleared), for an admin who lost the authenticator.

Password policy:
* The password is validated against ``security.validate_password_strength``
  (length floor + length cap + common-password blocklist + not-equal-to-
  username). Violations are printed to stderr and the script exits 2.
* The created/updated row has ``must_change_password=True`` by default so
  the next login is gated on POST /auth/change-password. Use
  ``--no-must-change`` for CI / test bootstrapping where the password is
  generated and rotation has no UX value.
* ``--force`` bypasses the policy check (dev/test escape hatch only). Still
  prints the policy + the violations on stderr so the override is logged.

This initializes the DB schema first (a no-op on PostgreSQL, which is
Alembic-owned), so it is safe to run on a fresh checkout. It targets
the same DB the app uses (``database.DATABASE_URL``).
"""

from __future__ import annotations

import argparse
import getpass
import sys

from netmapper.database import SessionLocal, User, init_db
from netmapper.security import (
    hash_password,
    password_policy_description,
    validate_password_strength,
)


def _parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Create/update a NETMapper user")
    parser.add_argument("--username", help="Username (prompted if omitted)")
    parser.add_argument(
        "--password",
        help="Password (prompted securely if omitted; avoid passing on the "
        "command line on shared machines)",
    )
    parser.add_argument(
        "--role",
        default="admin",
        help="Role to assign (default: admin)",
    )
    parser.add_argument(
        "--no-must-change",
        action="store_true",
        help=(
            "Do NOT set must_change_password on the created/updated row. "
            "Use for CI/test bootstrapping where the password is generated "
            "and rotation has no UX value. Default is to require rotation."
        ),
    )
    parser.add_argument(
        "--reset-2fa",
        action="store_true",
        help=(
            "Turn off two-factor authentication for the user: clear the "
            "TOTP secret, any pending enrolment and the backup codes."
        ),
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help=(
            "Bypass the password policy check. Dev/test escape hatch "
            "ONLY - the policy violations are still printed to stderr so the "
            "override is auditable."
        ),
    )
    return parser.parse_args(argv)


def create_or_update_user(
    username: str,
    password: str,
    role: str = "admin",
    must_change_password: bool = True,
    reset_2fa: bool = False,
) -> User:
    """Create the user, or update password/role if it already exists.

    ``must_change_password`` defaults to True so an admin bootstrapped via
    this script cannot reach any non-/auth/* endpoint until they rotate.
    The caller (``main``) decides whether to flip it off based on the
    ``--no-must-change`` flag.

    An update revokes every existing session of the user. ``reset_2fa``
    clears the TOTP state (a no-op for a new user, who has none).
    """
    from netmapper.auth import revoke_user_sessions

    is_superuser = role == "admin"
    session = SessionLocal()
    try:
        user = session.query(User).filter(User.username == username).first()
        if user is None:
            user = User(
                username=username,
                hashed_password=hash_password(password),
                role=role,
                is_superuser=is_superuser,
                is_active=True,
                must_change_password=must_change_password,
            )
            session.add(user)
            action = "Created"
        else:
            user.hashed_password = hash_password(password)
            user.role = role
            user.is_superuser = is_superuser
            user.is_active = True
            user.must_change_password = must_change_password
            # Old tokens must not outlive a password reset from the CLI.
            revoke_user_sessions(user)
            action = "Updated"
        if reset_2fa:
            user.totp_enabled = False
            user.totp_secret_encrypted = None
            user.totp_verified_at = None
            user.backup_codes_json = None
            user.totp_pending_secret_encrypted = None
            user.totp_pending_backup_codes_json = None

        session.commit()
        session.refresh(user)
        print(f"{action} user '{user.username}' with role '{user.role}'")
        if action == "Updated":
            print(f"Ended every existing session of user '{user.username}'.")
        if reset_2fa:
            print(f"Two-factor authentication is off for user '{user.username}'.")
        if user.must_change_password:
            print(
                f"NOTE: user '{user.username}' MUST change password on first "
                f"login via POST /auth/change-password before any other "
                f"endpoint will work."
            )
        return user
    finally:
        session.close()


def main(argv=None) -> int:
    args = _parse_args(argv)

    username = args.username or input("Username: ").strip()
    if not username:
        print("Username is required", file=sys.stderr)
        return 1

    password = args.password
    if not password:
        password = getpass.getpass("Password: ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Passwords do not match", file=sys.stderr)
            return 1
    if not password:
        print("Password is required", file=sys.stderr)
        return 1

    # Enforce the password policy unless --force.
    violations = validate_password_strength(password, username=username)
    if violations:
        print("Password does not meet the policy:", file=sys.stderr)
        print(f"  {password_policy_description()}", file=sys.stderr)
        print("Violations:", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        if not args.force:
            print(
                "\nFix the password and try again, or pass --force to bypass "
                "(dev/test only).",
                file=sys.stderr,
            )
            return 2
        print("--force was passed; proceeding despite violations.", file=sys.stderr)

    # init_db is a no-op on Postgres (Alembic-owned schema) and a real
    # Base.metadata.create_all on SQLite - both safe.
    init_db()
    create_or_update_user(
        username,
        password,
        args.role,
        must_change_password=not args.no_must_change,
        reset_2fa=args.reset_2fa,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
