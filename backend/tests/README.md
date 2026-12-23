# NETMapper backend tests

The pytest suite for the backend: unit tests, API integration tests and
mock-device scanner tests. See also
[docs/operations/testing.md](../../docs/operations/testing.md).

## Layout

- `tests/conftest.py`: shared fixtures and the database mode switch.
- `tests/test_*.py`: about 115 test modules, one or more per backend area.
- `tests/dhcp_providers/`: tests for the DHCP provider plugins.
- `tests/fixtures/`: recorded device and API responses (`ai_responses`,
  `firewall_responses`, `oui`, `snmp`).

## Running the tests

Install the locked dependencies first:

```bash
cd backend
pip install --require-hashes -r requirements.txt -r requirements-dev.txt
```

For the PostgreSQL mode, also install `requirements-test.txt`
(it adds `testcontainers`).

Then run:

```bash
cd backend
pytest
```

`pytest.ini` adds coverage options to every run and fails the run below
70% coverage (`--cov-fail-under=70`). The HTML report lands in `htmlcov/`.

Useful variants:

```bash
pytest tests/test_scanner.py            # one file
pytest tests/test_scanner.py::TestScannerInitialization   # one class
pytest -m unit                          # by marker
pytest -x --no-cov                      # stop at the first failure, no coverage
pytest --pdb                            # debugger on failure
```

`--strict-markers` is on, so a new marker must be declared in
`pytest.ini`.

## Database modes

`conftest.py` reads `NETMAPPER_TEST_DB`:

| Value | Database | Notes |
|---|---|---|
| unset or `sqlite` | in-memory SQLite, fresh per test | No Docker needed. About 3 minutes. Sets `NETMAPPER_ALLOW_SQLITE=true` for the test process. |
| `postgres` | PostgreSQL 18 testcontainer, one per session | Runs `alembic upgrade head` once and truncates tables after each test. About 25-40 minutes. Needs Docker. |

In `postgres` mode, set `NETMAPPER_TEST_DATABASE_URL` to use a PostgreSQL
server that is already running instead of a testcontainer. The CI job
`test-postgres` does this. Use an empty database only: the suite truncates
the tables. See `docs/operations/testing.md`.

Tests marked `postgres_only` are skipped in SQLite mode.

`scripts/dev-verify.sh test` runs the SQLite mode and
`scripts/dev-verify.sh test-pg` runs the PostgreSQL mode.

## Fixtures

The main fixtures in `conftest.py`:

- Database and client: `test_db`, `client`.
- Users and auth: `admin_user`, `viewer_user`, `operator_user`,
  `admin_token`, `auth_headers`, `viewer_headers`, `operator_headers`.
- Scanner data: `sample_mac_table_output`, `sample_arp_table_output`,
  `sample_switch_data`, `sample_device_data`, `mock_ssh_connection`,
  `mock_successful_scanner`.
- Alerting: `sample_device`, `sample_notification_channel`,
  `sample_alert_rule`, `sample_alert`, `email_config`, `webhook_config`,
  `slack_config`.

## Continuous integration

The `test` job in `.github/workflows/ci.yml` runs `pytest` with coverage on
Python 3.13, after `black --check` and `ruff check`. A separate job checks
the Alembic migrations against PostgreSQL. See
[.github/workflows/README.md](../../.github/workflows/README.md) for when
each workflow runs.

## Guidelines

- Write tests for every new feature and bug fix.
- Do not make real network calls. Mock SSH and HTTP, or use the mock
  scanners (`device_type: "mock"`).
- Keep tests independent of each other and of test order.
- Never point the tests at a production database.
