# Testing Guide

NETMapper's backend test suite supports two modes, controlled by the
`NETMAPPER_TEST_DB` environment variable. The default mode is SQLite (fast
inner loop). The Postgres testcontainer mode is the pre-push gate.

In CI, the `test` job in `.github/workflows/ci.yml` runs pytest in the
default SQLite mode with the coverage gate. The separate `alembic-postgres`
job runs the migrations against a real PostgreSQL 16 service.

---

## Quick reference

| Command | Mode | Runtime | Requires |
|---|---|---|---|
| `bash scripts/dev-verify.sh test` | SQLite (default) | ~3 min | Nothing extra |
| `bash scripts/dev-verify.sh test-pg` | Postgres testcontainer | ~15-40 min | Docker |
| `bash scripts/dev-verify.sh cov` | SQLite + 70% coverage gate | ~4 min | Nothing extra |

---

## Local inner-loop: SQLite (~3 min)

```bash
# From the repo root - no env var needed (sqlite is the default):
bash scripts/dev-verify.sh test

# Or set explicitly:
NETMAPPER_TEST_DB=sqlite bash scripts/dev-verify.sh test
```

Each test gets a fresh `sqlite:///:memory:` engine.  `Base.metadata.create_all`
builds the schema at the start of the test and `Base.metadata.drop_all` tears
it down at the end.  No Docker, no network, no container startup overhead.

**When to use:** every commit, during development, while iterating on a
feature.  The ~3-minute runtime makes this the normal inner loop.

---

## Pre-push gate: Postgres testcontainer (~15-40 min)

```bash
NETMAPPER_TEST_DB=postgres bash scripts/dev-verify.sh test-pg
# Or via the dedicated subcommand:
bash scripts/dev-verify.sh test-pg
```

A PostgreSQL 16 container is started once for the session via
`testcontainers[postgres]`.  `alembic upgrade heads` runs once against the
container; per-test isolation is achieved via `TRUNCATE ... CASCADE` on
teardown.

**When to use:** before pushing to the remote, and after any schema or
migration change. This is the authoritative dialect-correct run.

Docker must be running.  If Docker is not available, every test that depends
on the testcontainer is automatically skipped with a clear message.

---

## Known differences between SQLite and Postgres

When a test behaves differently on the two backends, the difference is almost
always one of the following:

| Difference | SQLite | Postgres |
|---|---|---|
| FK enforcement | NOT enforced by default | Always enforced |
| Boolean strictness | Coerces any integer silently | Rejects non-bool values |
| Isolation teardown | `drop_all` + `create_all` | `TRUNCATE ... RESTART IDENTITY CASCADE` |
| JSON storage | Plain TEXT column | JSONB (supports GIN indexes) |
| RANGE partitioning | Plain table (no partitioning) | Monthly partitions via Alembic Postgres branch |
| `TRUNCATE ... RESTART IDENTITY` | Not supported (SQLite has no sequences) | Full support |
| `server_default` expressions | Must be ANSI SQL (no PG functions) | Full PG expression support |

A test that passes on SQLite and fails on Postgres usually relies on SQLite
permissiveness: an FK violation that passes silently, boolean coercion and
so on. Check the list above first.

---

## Adding a test that needs Postgres-specific behaviour

Use the `@pytest.mark.postgres_only` marker.  The SQLite mode skips these
tests automatically; the Postgres mode runs them.

```python
import pytest

@pytest.mark.postgres_only
def test_jsonb_gin_index_query(client, test_db):
    """This query relies on a GIN index on a JSONB column - Postgres only."""
    ...
```

**When to use `postgres_only`:**
- Tests that verify GIN/GiST index-backed queries on JSONB columns.
- Tests that verify FK constraint enforcement (e.g. that inserting an orphan
  row is rejected at the DB level).
- Tests that verify Postgres-specific `server_default` expressions.
- Tests that verify `RANGE` partition behaviour on `device_observation`.
- Tests that verify `TRUNCATE ... RESTART IDENTITY` sequence resets.

Do NOT mark a test `postgres_only` just because it fails on SQLite due to a
fixable dialect incompatibility in the application code.  Use `postgres_only`
only for genuinely Postgres-specific *feature* verification.

---

## NETMAPPER_ALLOW_SQLITE bypass

`database.py` contains an import-time guard that refuses `sqlite:///:memory:`
unless `NETMAPPER_ALLOW_SQLITE=true` is set in the environment.  This guard
prevents accidental in-memory SQLite use in production or CI environments
where `DATABASE_URL` is expected to be Postgres.

`conftest.py` sets `NETMAPPER_ALLOW_SQLITE=true` automatically when SQLite
mode is active (`NETMAPPER_TEST_DB=sqlite` or unset), so you never need to
set it manually for tests.

The on-disk file-based `sqlite:///./netmapper.db` (the single-container
evaluation mode) is NOT gated - it is a documented deployment path.

---

## Coverage gate

```bash
bash scripts/dev-verify.sh cov
```

Runs the full suite under SQLite with the `--cov-fail-under=70` gate.  The
coverage configuration lives in `backend/.coveragerc`.  Vendor SSH driver
modules and operational helpers are excluded from the measurement (see
`.coveragerc` for the full omit list).
