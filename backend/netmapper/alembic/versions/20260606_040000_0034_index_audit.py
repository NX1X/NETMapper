"""DB index audit - missing indexes for the 10 hottest queries.

This migration adds indexes identified by analysing the hot query paths in
main.py and cross-referencing with the existing index set in database.py.
Because a live Postgres testcontainer was not available in this agent run, the
analysis was performed via static code review.  The EXPLAIN plans noted below
are estimated from SQLite EXPLAIN QUERY PLAN output, which is a weaker but
directionally correct signal.

Index additions and the query each one serves
----------------------------------------------

1. ix_devices_last_seen
   Query: GET /devices -> ORDER BY Device.last_seen DESC
          GET /devices (CSV export) -> ORDER BY Device.last_seen DESC
   Before: Full table sort; last_seen had no index.
   After:  Index scan on last_seen; sort skipped (BTREE covers ORDER BY DESC).

2. ix_devices_is_active
   Query: GET /devices -> WHERE is_active IS TRUE
          GET /stats/summary -> WHERE is_active IS TRUE AND retired_at IS NULL
   Before: Full table scan for boolean filter.
   After:  Index scan eliminates inactive rows cheaply.
   Note:   A partial index WHERE is_active=TRUE would be more compact on Postgres
           but partial indexes are not supported on SQLite.  Plain index used for
           portability.

3. ix_devices_is_active_last_seen
   Query: GET /devices -> WHERE is_active IS TRUE ORDER BY last_seen DESC
          (the dominant combined path - filter + sort)
   Before: Seq scan + filesort even with individual indexes.
   After:  Single composite index covers both the WHERE and the ORDER BY
           (Postgres can use the index for the filter and avoid the sort).
   Dialect note: SQLite uses this as a covering index for the WHERE; ORDER BY
   is served from the second column when the first column is an equality pred.

4. ix_neighbors_switch_id
   Query: GET /neighbors?switch_id=X -> WHERE switch_id = X ORDER BY last_seen DESC
          POST /scan -> DELETE neighbors WHERE switch_id = X
   Before: No index on switch_id; FK lookup was a seq scan on the neighbors table.
   After:  Index scan on switch_id; FK delete uses the index too.

5. ix_neighbors_last_seen
   Query: GET /neighbors -> ORDER BY last_seen DESC (no switch filter)
   Before: Full sort; no index on last_seen.
   After:  Index on last_seen allows an index-scan sort.

6. ix_alerts_is_ack_created_at
   Query: GET /alerts -> WHERE is_acknowledged IS FALSE ORDER BY created_at DESC
          (the common "show me new alerts" view)
   Before: Filter hits the is_acknowledged single-column index, then sort.
   After:  Composite covers both; Postgres can satisfy WHERE + ORDER BY from one
           index scan.

7. ix_audit_log_actor_username
   Query: GET /admin/audit-log?actor_username=X -> WHERE actor_username = X
          GET /admin/audit-log (admin console) -> common filter
   Before: No index on actor_username column; only composite (actor_id, occurred_at).
   After:  actor_username equality filter uses this index.

8. ix_audit_log_action_occurred
   Query: GET /admin/audit-log?action=switch.create -> WHERE action = X
          ORDER BY occurred_at DESC
   Before: action has a single-column index; occurred_at has a single-column
           index; Postgres may pick one then sort.
   After:  Composite index on (action, occurred_at) covers the filter + sort.

9. ix_device_obs_mac_observed
   Query: JOIN device_observation -> devices WHERE mac_address = X
          (history page: "where was this MAC device seen over time")
   Before: Only (device_id, observed_at) composite; mac_address had a single
           index but joining by mac_address + sort by observed_at is a separate
           access path.
   After:  Composite covers "all observations for MAC X newest first".

10. ix_scan_history_status_started
    Query: GET /scan-history?status=running -> WHERE status = ? ORDER BY started_at DESC
    Before: status and started_at have single-column indexes.
    After:  Composite on (status, started_at) covers the filter + sort.

Revision ID: 0034_index_audit
Revises: 0033_vlan_arp_priority
Create Date: 2026-06-06
"""

from __future__ import annotations

from alembic import op

# revision identifiers, used by Alembic.
revision = "0034_index_audit"
down_revision = "0033_vlan_arp_priority"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. devices.last_seen
    op.create_index(
        "ix_devices_last_seen",
        "devices",
        ["last_seen"],
    )

    # 2. devices.is_active
    op.create_index(
        "ix_devices_is_active",
        "devices",
        ["is_active"],
    )

    # 3. devices (is_active, last_seen) composite
    op.create_index(
        "ix_devices_is_active_last_seen",
        "devices",
        ["is_active", "last_seen"],
    )

    # 4. neighbors.switch_id
    op.create_index(
        "ix_neighbors_switch_id",
        "neighbors",
        ["switch_id"],
    )

    # 5. neighbors.last_seen
    op.create_index(
        "ix_neighbors_last_seen",
        "neighbors",
        ["last_seen"],
    )

    # 6. alerts (is_acknowledged, created_at) composite
    op.create_index(
        "ix_alerts_is_ack_created_at",
        "alerts",
        ["is_acknowledged", "created_at"],
    )

    # 7. audit_log.actor_username
    op.create_index(
        "ix_audit_log_actor_username",
        "audit_log",
        ["actor_username"],
    )

    # 8. audit_log (action, occurred_at) composite
    op.create_index(
        "ix_audit_log_action_occurred",
        "audit_log",
        ["action", "occurred_at"],
    )

    # 9. device_observation (mac_address, observed_at) composite
    op.create_index(
        "ix_device_obs_mac_observed",
        "device_observation",
        ["mac_address", "observed_at"],
    )

    # 10. scan_history (status, started_at) composite
    op.create_index(
        "ix_scan_history_status_started",
        "scan_history",
        ["status", "started_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_scan_history_status_started", table_name="scan_history")
    op.drop_index("ix_device_obs_mac_observed", table_name="device_observation")
    op.drop_index("ix_audit_log_action_occurred", table_name="audit_log")
    op.drop_index("ix_audit_log_actor_username", table_name="audit_log")
    op.drop_index("ix_alerts_is_ack_created_at", table_name="alerts")
    op.drop_index("ix_neighbors_last_seen", table_name="neighbors")
    op.drop_index("ix_neighbors_switch_id", table_name="neighbors")
    op.drop_index("ix_devices_is_active_last_seen", table_name="devices")
    op.drop_index("ix_devices_is_active", table_name="devices")
    op.drop_index("ix_devices_last_seen", table_name="devices")
