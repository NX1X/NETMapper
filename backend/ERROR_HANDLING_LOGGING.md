# Error handling and logging

This page describes how the backend logs, how it reports errors, and the
helpers for retries and database connections. It is for contributors.
Operators should also read
[docs/operations/diagnostics.md](../docs/operations/diagnostics.md).

## Application logs

- `backend/netmapper/main.py` configures the root logger with
  `logging.basicConfig`: level `INFO`, plain text
  (`time - logger - level - message`), written to stdout. In Docker, read
  the logs with `docker compose logs backend`.
- An admin can change the level at run time with
  `PATCH /admin/log-settings` (or in the UI). Valid levels are `DEBUG`,
  `INFO`, `WARNING` and `ERROR`. The value is stored in the `LogSetting`
  table and applied again at startup.
- Modules use `logging.getLogger(__name__)`. Log lines must never carry
  secrets: no passwords, keys, tokens or full credentials.

`backend/netmapper/logging_config.py` holds a JSON formatter and rotating
file handlers (`netmapper.log`, `netmapper_errors.log`, `scanner.log`,
controlled by `LOG_LEVEL`, `LOG_DIR` and `JSON_LOGS`). The running
application does not import it, so these files are not written.

## Health endpoints

| Path | Touches the DB | Response |
|---|---|---|
| `GET /health` | No | `{"status": "ok", "scheduler_leader": null}`. `scheduler_leader` is `null` in Core, which is single-node. |
| `GET /ready` | Yes | `{"status": "ok", "database": "ok"}`, or HTTP 503 when the database is unreachable. |

The compose healthcheck uses `/ready`.

## Error responses

API errors use the FastAPI envelope:

```json
{
  "detail": "Human-readable error message"
}
```

Validation errors return 422 with FastAPI's list of field errors. A scan
that fails on one switch does not stop the others. `GET /scans/{id}` and
the scan history row carry an `error_message` field for failures.

## Exception classes

`backend/netmapper/exceptions.py` defines the backend's own exception
hierarchy. The scanners and the database layer use it.

```
NETMapperException (base)
├── ConnectionError
│   ├── DeviceUnreachableError
│   ├── AuthenticationError
│   └── SSHError
├── ScannerError
│   ├── CommandExecutionError
│   ├── ParsingError
│   └── UnsupportedDeviceError
├── DatabaseError
│   ├── DatabaseConnectionError
│   ├── DatabaseOperationError
│   └── DuplicateEntryError
├── ValidationError
│   ├── InvalidIPAddressError
│   ├── InvalidMACAddressError
│   └── InvalidPortError
└── ConfigurationError
    ├── MissingConfigurationError
    └── InvalidConfigurationError
```

Example (`192.0.2.10` is a documentation address):

```python
from netmapper.exceptions import DeviceUnreachableError

raise DeviceUnreachableError(
    host="192.0.2.10",
    details={"error": "Connection timeout after 30 seconds", "timeout": 30},
)
```

## Retry helpers

`backend/netmapper/retry_utils.py` provides:

| Helper | Attempts | First delay | Backoff | Max delay | Retries on |
|---|---|---|---|---|---|
| `retry_with_backoff(...)` | 3 | 1.0 s | x2 | 60 s | all exceptions (configurable) |
| `@retry_network_operation` | 3 | 2.0 s | x2 | 30 s | `NetmikoTimeoutException`, `ConnectionError`, `TimeoutError`, `OSError` |
| `@retry_database_operation` | 3 | 0.5 s | x2 | 5 s | SQLAlchemy `OperationalError`, `DatabaseError`, `DBAPIError` |

`CircuitBreaker(failure_threshold=5, timeout=60.0)` fails fast after 5
consecutive failures and tries again after 60 seconds.

```python
from netmapper.retry_utils import retry_network_operation

@retry_network_operation
def connect(self):
    self.connection = ConnectHandler(**self.device_config)
```

## Database connection pool

`backend/netmapper/database.py` builds the engine from `DATABASE_URL` with
a `QueuePool` and `pool_pre_ping=True`. These environment variables tune
it:

| Variable | Default | Meaning |
|---|---|---|
| `DB_POOL_SIZE` | `5` | Base pool size |
| `DB_MAX_OVERFLOW` | `10` | Extra connections above the pool size |
| `DB_POOL_TIMEOUT` | `30` | Seconds to wait for a free connection |
| `DB_POOL_RECYCLE` | `3600` | Seconds before a connection is recycled |

- **PostgreSQL:** the session time zone is pinned to UTC. Alembic owns the
  schema; the engine never runs `create_all`.
- **SQLite (evaluation and tests):** a file URL uses the same pool, with
  `journal_mode=WAL`, a 30-second busy timeout and `foreign_keys=ON` on
  every connection. An in-memory URL uses a single shared connection
  (`StaticPool`) and needs `NETMAPPER_ALLOW_SQLITE=true`.

`get_pool_status()` and `health_check()` in `database.py` return the pool
state for debugging. No HTTP endpoint exposes them.
