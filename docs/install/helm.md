# Install - Helm

> **Beta.** The chart at `helm/netmapper/` is single-replica and has not yet
> been exercised on a cluster or in CI. Values may change before 1.0. Please
> report problems as GitHub issues.

The chart deploys the NETMapper **backend only**: one Deployment, a
Service, a migration Job, and an optional Ingress and NetworkPolicy. It does
not include:

- a database: bring your own PostgreSQL 18 (a managed service, or an
  operator such as CloudNativePG). The release images and CI use 18.
  PostgreSQL 16 still works with 0.2.0;
- the web frontend: serve it separately, or use the Docker Compose stack
  ([docker-compose.md](docker-compose.md)) if you want everything in one
  place;
- any Secrets: you create them first (see below).

The chart's own reference, with every value, is
[helm/netmapper/README.md](../../helm/netmapper/README.md).

---

## Before you install

1. Run PostgreSQL 18 and create an empty database named `netmapper`.

2. Generate two URL-safe database passwords, one for each role:

   ```bash
   python -c "import secrets; print(secrets.token_urlsafe(24))"
   ```

3. Create the two database roles. NETMapper connects with a runtime role
   that cannot change the schema. A separate owner role runs the
   migrations. Run both files from `deploy/postgres-init/` in a checkout of
   this repository.

   First as a superuser. On a managed database, use the admin user the
   provider gives you:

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

   The runtime role gets `SELECT`, `INSERT`, `UPDATE` and `DELETE` on
   tables, and `USAGE` and `SELECT` on sequences. Default privileges cover
   the tables that later migrations create.

4. Generate the app secrets:

   ```bash
   # Fernet key for stored credentials. Back it up: losing it makes every
   # stored switch password unrecoverable.
   python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

   # Session-signing secret (at least 32 bytes). Run it twice: once for
   # the JWT secret, once for the /metrics token.
   python -c "import secrets; print(secrets.token_urlsafe(48))"
   ```

5. Create the namespace and the two Secrets:

   ```bash
   kubectl create namespace netmapper
   kubectl -n netmapper create secret generic netmapper-db \
     --from-literal=database-url='postgresql+psycopg://netmapper_app:<app password>@<host>:5432/netmapper' \
     --from-literal=database-migration-url='postgresql+psycopg://netmapper_owner:<owner password>@<host>:5432/netmapper'
   kubectl -n netmapper create secret generic netmapper-app \
     --from-literal=encryption-key='<your Fernet key>' \
     --from-literal=jwt-secret='<your JWT secret>' \
     --from-literal=metrics-token='<your metrics token>'
   ```

   For production, create them with sealed-secrets or external-secrets
   instead of plain kubectl.

6. Read the backend image digest for your version from the release notes.
   The published images are linux/amd64 only for now, so run the pod on
   amd64 nodes.

7. Find the pod CIDR of your ingress controller. NETMapper trusts
   `X-Forwarded-For` only from these addresses.

---

## Required values

`helm install` stops with an error naming the value if any of these is empty:

| Value | What it is |
|---|---|
| `image.digest` | `sha256:...` digest of `ghcr.io/nx1x/netmapper-backend`. The image is always pulled by digest. |
| `externalDatabase.existingSecret` | Secret with `database-url` (runtime role) and `database-migration-url` (owner role) keys. |
| `secrets.existingSecret` | Secret with `encryption-key`, `jwt-secret` and `metrics-token` keys. |

The chart sets `NETMAPPER_ENV=production`, so the backend also refuses to
start if a secret is weak or still the development default.

Strongly recommended:

| Value | Default | Why |
|---|---|---|
| `ingress.tls` | none | Without TLS, passwords and session cookies cross the network in clear text. |
| `forwardedAllowIps` | `"127.0.0.1"` | Set it to the ingress controller pod CIDR. With the default, the audit log and the login rate limit see the ingress controller IP for every client. `"*"` is refused. |
| `baseUrl` | `""` | Public URL for password-reset links. Empty: `https://<first ingress TLS host>` when the Ingress has TLS. Otherwise password-reset email is disabled. |
| `networkPolicy.enabled` | `false` | Limits who can reach the backend pod. Needs a CNI that enforces NetworkPolicy. |

---

## Install

Create `my-values.yaml`:

```yaml
image:
  tag: "0.2.0"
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

forwardedAllowIps: "10.42.0.0/16"   # example: your ingress controller pod CIDR

externalDatabase:
  existingSecret: netmapper-db

secrets:
  existingSecret: netmapper-app
```

Install or upgrade:

```bash
helm upgrade --install netmapper helm/netmapper \
  --namespace netmapper \
  --values my-values.yaml
```

Before the Deployment changes, a Helm hook Job (`netmapper-migrate`) runs
`alembic upgrade heads` with the owner role. The backend pod gets only the
runtime role. If the Job fails, Helm stops the release:

```bash
kubectl -n netmapper logs job/netmapper-migrate
```

To migrate in the backend container instead, set
`migrations.job.enabled: false`. The container then gets the owner URL and
runs the migrations at start.

The Ingress routes only the API paths the web frontend uses. `/metrics`,
`/docs`, `/redoc` and `/openapi.json` are not reachable through it.

---

## First admin user

At first start the backend prints a one-time setup code. Read it from the
log:

```bash
kubectl -n netmapper logs deploy/netmapper | grep "SETUP CODE"
```

Open the first-setup page of the web frontend and enter the code.

Alternative: create the admin from the command line. The script prompts for
the password.

```bash
kubectl -n netmapper exec -it deploy/netmapper -- \
  python -m netmapper.create_admin --username admin
```

---

## Upgrading

1. Back up the database.
2. Set the new `image.tag` and `image.digest` from the release notes.
3. Run the same `helm upgrade --install` command.

The migration Job runs again before the new pod starts.

---

## Known limitations (beta)

- Single replica only. Core starts the scheduler in every backend process,
  so more replicas would run every scheduled scan more than once.
- No PodDisruptionBudget, HorizontalPodAutoscaler or ServiceMonitor yet.
- The NetworkPolicy limits ingress only, not egress.
- Only the default `ClusterIP` service type has been considered; set
  `service.type` for `LoadBalancer`.

---

## Troubleshooting

See [docs/troubleshooting/top-20.md](../troubleshooting/top-20.md) for
general checks. Kubernetes-specific:

```bash
# Pod state and recent events (a missing Secret or key shows up here)
kubectl -n netmapper describe pod -l app.kubernetes.io/instance=netmapper

# Migration Job log (kept only when the Job failed)
kubectl -n netmapper logs job/netmapper-migrate

# Backend logs
kubectl -n netmapper logs deploy/netmapper --tail=50

# Readiness (checks the database connection)
kubectl -n netmapper port-forward deploy/netmapper 8000:8000 &
curl -fsS http://localhost:8000/ready
```

A `permission denied` error in the backend log for `CREATE` or `ALTER`
means the backend ran a migration with the runtime role. Check that the
migration Job ran, or that `database-migration-url` is set when
`migrations.job.enabled` is `false`.
