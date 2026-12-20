# NETMapper Helm chart (v0.1.3)

A starting-point Helm chart for deploying NETMapper to a Kubernetes
cluster. This is a v0.1 chart, so expect rough edges.

## Status

- Beta. Not yet exercised on a cluster, and there is no automated chart
  test suite yet. `helm lint` and `helm template` are the first checks.
- Single-replica only (see "Replica caveat" below).
- Backend only. The chart deploys `ghcr.io/nx1x/netmapper-backend`. Serve
  the frontend separately, or use the Compose stack. The frontend image
  listens on port 8080 and proxies the API to the host name `backend` on
  port 8000. To serve it in the same namespace, install this chart with
  `fullnameOverride: backend` and `service.port: 8000`. Then point the
  Ingress at a Service for the frontend on port 8080, not at this chart.
- The published images are linux/amd64 only for now.
- Bring your own PostgreSQL 18: the chart does not bundle a database.
  PostgreSQL 16 still works with 0.2.0.
- The chart creates no Secrets. You pre-create them (see below), for
  example with sealed-secrets or external-secrets.
- TLS via the Ingress + cert-manager pattern.

## What the chart hardens

- The pod runs as uid and gid 1001 with `runAsNonRoot`, a read-only root
  filesystem, no privilege escalation, all capabilities dropped and the
  `RuntimeDefault` seccomp profile. `/tmp` and `/var/lib/netmapper` (the
  vendor database cache) are `emptyDir` volumes.
- The pod gets no Kubernetes service account token.
- The app connects to Postgres with a runtime role that cannot change the
  schema. A pre-install and pre-upgrade Job runs the migrations with a
  separate owner role (see "Database roles").
- The Ingress routes only the API paths in `ingress.apiPaths`. `/metrics`,
  `/docs`, `/redoc` and `/openapi.json` are not routed.
- `/metrics` needs a bearer token by default (`secrets.metricsTokenKey`).
- An optional NetworkPolicy limits who can reach port 8000.

## Install

No chart repository is published yet. Install from a checkout:

```bash
helm install netmapper ./helm/netmapper \
  --create-namespace --namespace netmapper \
  -f my-values.yaml
```

## Required values

`helm install` stops with an error naming the missing value if any of
these three is empty:

- `image.digest` - the `sha256:...` digest of
  `ghcr.io/nx1x/netmapper-backend`. The image is always pulled by digest;
  `image.tag` (default: `.Chart.AppVersion`) only keeps the version legible.
  Each release lists its digest in the release notes.
- `externalDatabase.existingSecret` - name of a Secret with two keys:
  - `database-url`: the runtime role URL, for example
    `postgresql+psycopg://netmapper_app:<password>@host:5432/netmapper`.
  - `database-migration-url`: the owner role URL, for example
    `postgresql+psycopg://netmapper_owner:<password>@host:5432/netmapper`.
- `secrets.existingSecret` - name of a Secret with three keys:
  - `encryption-key`: the Fernet key that encrypts switch credentials,
    notification config and AI provider API keys. Generate one with
    `python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'`.
    If you lose this key, every stored switch password is unrecoverable.
    Back it up alongside your `pg_dump`.
  - `jwt-secret`: signs login sessions; at least 32 bytes. Generate one
    with `python -c 'import secrets; print(secrets.token_urlsafe(48))'`.
  - `metrics-token`: the bearer token for `GET /metrics`. Generate it the
    same way as `jwt-secret`. To leave `/metrics` open, set
    `secrets.metricsTokenKey: ""`. Do that only with a NetworkPolicy.

The chart sets `NETMAPPER_ENV=production`, so the backend refuses to start
when the encryption key or the JWT secret is missing or weak, instead of
falling back to the development defaults in the source.

Create the Secrets with plain kubectl, for example:

```bash
kubectl -n netmapper create secret generic netmapper-db \
  --from-literal=database-url='postgresql+psycopg://netmapper_app:<app password>@host:5432/netmapper' \
  --from-literal=database-migration-url='postgresql+psycopg://netmapper_owner:<owner password>@host:5432/netmapper'
kubectl -n netmapper create secret generic netmapper-app \
  --from-literal=encryption-key='<your Fernet key>' \
  --from-literal=jwt-secret='<your JWT secret>' \
  --from-literal=metrics-token='<your metrics token>'
```

Use URL-safe passwords (letters, digits, `-` and `_`), because they sit
inside a URL.

## Database roles

NETMapper uses two Postgres roles:

| Role | Default name | Rights | Used by |
|---|---|---|---|
| owner | `netmapper_owner` | Owns the database and the `public` schema. Runs the migrations. | The migration Job (`DATABASE_MIGRATION_URL`). |
| runtime | `netmapper_app` | `SELECT`, `INSERT`, `UPDATE`, `DELETE` on tables; `USAGE`, `SELECT` on sequences. Default privileges cover tables from later migrations. | The backend pod (`DATABASE_URL`). |

Create them once, before the first install. Run the two files from
`deploy/postgres-init/` in a checkout of this repository. First as a
superuser (or a role with `CREATEROLE` that may change the database owner):

```bash
psql "host=<host> user=postgres dbname=netmapper" \
  -v db=netmapper \
  -v owner=netmapper_owner -v owner_password='<owner password>' \
  -v app=netmapper_app     -v app_password='<app password>' \
  -f deploy/postgres-init/netmapper-roles.psql
```

Then as the owner role:

```bash
psql "host=<host> user=netmapper_owner dbname=netmapper" \
  -v owner=netmapper_owner -v app=netmapper_app \
  -f deploy/postgres-init/netmapper-grants.psql
```

Values for the two roles:

| Value | Default | Meaning |
|---|---|---|
| `externalDatabase.urlKey` | `database-url` | Key with the runtime role URL. |
| `externalDatabase.migrationUrlKey` | `database-migration-url` | Key with the owner role URL. Empty: the migrations use the runtime URL (single-role setup, not recommended). |
| `externalDatabase.migrationSecret` | `""` | Secret that holds the owner URL. Empty: `externalDatabase.existingSecret`. |
| `migrations.job.enabled` | `true` | Run the migrations in a Helm hook Job before every install and upgrade. |
| `migrations.job.activeDeadlineSeconds` | `600` | Time limit for the Job. |
| `migrations.job.backoffLimit` | `1` | Retries of the Job. |
| `migrations.job.resources` | see values.yaml | Resources of the Job pod. |

How the migrations run:

- With `migrations.job.enabled: true` (the default), Helm runs the Job
  `<fullname>-migrate` before it installs or upgrades the Deployment. The
  Job runs `alembic upgrade heads` with `DATABASE_MIGRATION_URL`. The
  Deployment gets `NETMAPPER_SKIP_MIGRATIONS=true` and never sees the owner
  URL. If the Job fails, Helm stops the release. Read the log with
  `kubectl -n netmapper logs job/netmapper-migrate`.
- With `migrations.job.enabled: false`, the backend container runs the
  migrations at start with the owner URL. The entrypoint removes the owner
  URL from the environment before the web server starts. The URL is still
  visible in the pod spec.

## Proxy, public URL and TLS

| Value | Default | Meaning |
|---|---|---|
| `forwardedAllowIps` | `"127.0.0.1"` | IPs or CIDRs that may set `X-Forwarded-For` and `X-Forwarded-Proto`, comma-separated. Set it to the pod CIDR of your ingress controller. With the default, the audit log and the login rate limit see the ingress controller IP. `"*"` is refused. |
| `baseUrl` | `""` | Public URL for password-reset links, for example `https://netmapper.example.com`. Empty: `https://` plus the first Ingress TLS host, when the Ingress is on and has TLS. Otherwise password-reset email is disabled. |
| `ingress.apiPaths` | the backend prefixes | Paths the Ingress routes to the backend. `/`, `/metrics`, `/docs`, `/redoc` and `/openapi.json` are refused. |
| `ingress.hosts[].host` | `netmapper.example.com` | Host names. `ingress.hosts[].paths` is no longer supported; the chart refuses it. |

Always set `ingress.tls`. Without TLS, passwords and session cookies cross
the network in clear text. The install notes print a warning when the
Ingress has no TLS.

## Pod hardening and NetworkPolicy

| Value | Default | Meaning |
|---|---|---|
| `podSecurityContext` | uid/gid 1001, `runAsNonRoot`, `fsGroup: 1001`, `RuntimeDefault` seccomp | Pod security context. |
| `containerSecurityContext` | read-only root, no privilege escalation, drop `ALL` | Container security context. |
| `tmpVolumeSizeLimit` | `64Mi` | Size limit of the `/tmp` emptyDir. |
| `cacheVolumeSizeLimit` | `64Mi` | Size limit of the `/var/lib/netmapper` emptyDir. |
| `secrets.metricsTokenKey` | `metrics-token` | Key in `secrets.existingSecret` with the `/metrics` token. Empty: `/metrics` needs no token. |
| `networkPolicy.enabled` | `false` | Create a NetworkPolicy for the backend pod. Needs a CNI that enforces it. |
| `networkPolicy.ingressFrom` | the `ingress-nginx` namespace | Peers allowed to reach port 8000. Must not be empty. Add your Prometheus namespace if it scrapes `/metrics`. |

The NetworkPolicy limits ingress only. Egress stays open, because the
backend must reach the database, DNS, the switches over SSH and the
notification webhooks.

## Sample `my-values.yaml`

```yaml
image:
  tag: "0.1.3"
  digest: "sha256:<from the release notes>"

ingress:
  enabled: true
  className: nginx
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt-prod
  hosts:
    - host: netmapper.example.com
  tls:
    - secretName: netmapper-tls
      hosts:
        - netmapper.example.com

# Pod CIDR of the ingress controller (example value).
forwardedAllowIps: "10.42.0.0/16"

externalDatabase:
  existingSecret: netmapper-db     # keys: database-url, database-migration-url

secrets:
  existingSecret: netmapper-app    # keys: encryption-key, jwt-secret, metrics-token

networkPolicy:
  enabled: true

env:
  # Optional: DHCP visibility through a Kea Control Agent.
  DHCP_KEA_URL: "http://kea-ca.dhcp.svc.cluster.local:8000/"
  DHCP_KEA_USERNAME: "admin"
```

Do not put `DHCP_KEA_PASSWORD` in `env`: values in `env` are plain text in
the Deployment. The chart has no Secret reference for it yet. The chart
ignores `env` keys that it sets itself, such as `DATABASE_URL`.

## Replica caveat (read before scaling)

v0.1.0 ships single-replica only:

- The in-process **APScheduler** would fire scheduled scans N times
  with N replicas. Core has no scheduler leader election.
- The per-rule **throttle counter** lives in process memory; with
  multiple replicas a flapping device would un-throttle.
- The per-channel **quiet-hours** check is stateless and would survive,
  but the AlertDelivery audit row only writes from the worker that
  sent.

Core has no shared state store such as Redis yet, so keep
`replicaCount: 1`. If you must scale, run a single replica with the
scheduler enabled and pin scheduled-scan work to that replica via a
leader-election sidecar (out of chart scope).

## What this chart does NOT include yet

- Horizontal Pod Autoscaler (single-replica caveat above).
- PodDisruptionBudget.
- Egress rules in the NetworkPolicy.
- Prometheus `ServiceMonitor`. The backend serves `/metrics` on port 8000
  inside the cluster; add your own scrape config with the bearer token.
- Backup CronJob for `pg_dump` (use a postgres-operator chart for that).
- A scheduled Job for the audit-log retention prune (the in-process
  APScheduler handles it; a CronJob is only needed if the scheduler
  is disabled).

## Uninstall

```bash
helm uninstall netmapper -n netmapper
```

This removes the NETMapper Deployment, Service, Ingress and NetworkPolicy
only. Your database and the Secrets are yours and stay in place.

## Bug reports

See `CONTRIBUTING.md` at the repo root. Helm-specific issues should be
tagged with `area: helm` in the GitHub issue.
