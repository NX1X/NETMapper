"""Make audit_log append-only and alembic_version read-only for other roles.

Revision ID: 0053_audit_log_append_only
Revises: 0052_tools_run_permission
Create Date: 2026-12-13

deploy/postgres-init/netmapper-grants.psql gives the runtime role SELECT,
INSERT, UPDATE and DELETE on every table, with two exceptions: no UPDATE
(or TRUNCATE) on ``audit_log``, and only SELECT on ``alembic_version``. On
the Docker Compose first start that file runs before the migrations create
the tables, so the default privileges grant the full set. This migration
applies the two exceptions afterwards.

Upgrade (PostgreSQL only; SQLite has no privileges):
  - Revokes UPDATE and TRUNCATE on ``audit_log`` from every role that holds
    them, except the table owner (the role that runs the migrations).
  - Revokes INSERT, UPDATE, DELETE and TRUNCATE on ``alembic_version`` the
    same way.
  DELETE on ``audit_log`` stays: the retention job
  (``netmapper/audit_retention.py``) deletes old rows as the runtime role.
  A single-role install (the app connects as the owner) is not changed.
  Running the upgrade twice is safe.

Downgrade does nothing. Run netmapper-grants.psql before the downgrade
only if the older code must update audit rows (it does not).
"""

from __future__ import annotations

from alembic import op

revision = "0053_audit_log_append_only"
down_revision = "0052_tools_run_permission"
branch_labels = None
depends_on = None

# table -> privileges that only the owner keeps.
_RESTRICTED = {
    "audit_log": ("UPDATE", "TRUNCATE"),
    "alembic_version": ("INSERT", "UPDATE", "DELETE", "TRUNCATE"),
}


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    for table, privileges in _RESTRICTED.items():
        privs = ", ".join(privileges)
        # aclexplode lists each grant of the table ACL. grantee 0 is PUBLIC.
        # Only the fixed names in _RESTRICTED are interpolated, never input.
        op.execute(f"""
            DO $$
            DECLARE
                r record;
            BEGIN
                IF to_regclass('public.{table}') IS NULL THEN
                    RETURN;
                END IF;
                FOR r IN
                    SELECT DISTINCT a.grantee
                      FROM pg_class c,
                           aclexplode(c.relacl) a
                     WHERE c.oid = 'public.{table}'::regclass
                       AND a.grantee <> c.relowner
                       AND a.privilege_type IN ('{"', '".join(privileges)}')
                LOOP
                    IF r.grantee = 0 THEN
                        EXECUTE 'REVOKE {privs} ON public.{table} FROM PUBLIC';
                    ELSE
                        EXECUTE format(
                            'REVOKE {privs} ON public.{table} FROM %I',
                            pg_get_userbyid(r.grantee)
                        );
                    END IF;
                END LOOP;
            END
            $$;
            """)  # nosec B608


def downgrade() -> None:
    pass
