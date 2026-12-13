# NETMapper - Backend Dockerfile (multi-stage)
#
# Two named build targets:
#   - `production` (default if no --target given): minimal runtime image,
#     only the runtime deps + app code. This is what gets pushed to the
#     registry and what `docker-compose.yml` uses.
#   - `development`: extends `production` with pytest, ruff, black, mypy,
#     pip-tools so a developer can run the full dev-verify loop inside
#     the container. `docker-compose.override.yml` selects this target
#     for local `docker compose up`.
#
# Both targets share the same `base` stage so the heavy install steps are
# cached across rebuilds.
#
# The base image is pinned by digest; Renovate (docker:pinDigests policy)
# keeps the digest patched. The digest is what makes the base image
# tamper-proof - a moving tag can be repointed at a malicious image upstream.

# ----------------------------------------------------------------------
# Stage 1: base
# Common environment + system packages + Python dep install.
# ----------------------------------------------------------------------
FROM python:3.13.18-slim@sha256:7249d5587b78209a006dc4a3b5340678f84ea729239193aa559962cd8c1fce50 AS base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_INDEX_URL="https://pypi.org/simple"

# System dependencies needed for SSH + network tools (ping, traceroute).
# `ping` and `traceroute` are required by the network-tools
# endpoints; if they're absent the subprocess calls return "command not
# found" and the /tools/* endpoints fail with 500.
RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-client \
        ca-certificates \
        iputils-ping \
        traceroute \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python deps from the hash-locked requirements file.
COPY requirements.txt .

# --require-hashes makes pip verify every downloaded artifact (including
# all transitive deps) against the sha256 recorded in requirements.txt
# and abort on any mismatch. --only-binary :all: prevents arbitrary
# setup.py execution from a tampered source distribution. Together they
# are the supply-chain guarantee. Do not remove either flag.
#
# The base image is pinned by digest, so the pip that ships in it is pinned
# too, and it is the reproducible choice. There used to be an
# `pip install --upgrade pip==24.0` here: that one package was fetched with no
# hash verification at all, immediately before the step whose entire purpose is
# hash verification.
#
# If this step fails with "hashes are required", requirements.txt has not been
# generated yet - run scripts/lock-deps.sh once and commit.
RUN pip install --no-cache-dir --require-hashes --only-binary :all: \
        -r requirements.txt

# ----------------------------------------------------------------------
# Stage 2: production (default target)
# Copy the app code into the base image, set up the entrypoint, expose
# the port, run uvicorn via the migrating entrypoint script.
# ----------------------------------------------------------------------
FROM base AS production

COPY . .

# Runtime data directory for the SQLite dev DB. Production stack ignores
# this (Postgres volume lives elsewhere) but the path must exist so the
# dev-mode fallback doesn't crash.
#
# /var/lib/netmapper/oui caches the 6 MB IEEE vendor database. It is outside
# /app on purpose: /app is read-only for the app user, and in the dev stack it
# is a bind mount of the source tree, where a container-written file would
# land as root in the developer's checkout.
RUN mkdir -p /app/data /var/lib/netmapper/oui
ENV NETMAPPER_OUI_CACHE_DIR=/var/lib/netmapper/oui

# Secure by default: the published image refuses to start without real
# NETMAPPER_JWT_SECRET and encryption secrets (security.enforce_production_secrets).
# Without this, a bare `docker run` would sign sessions with the dev fallback
# secret that is in the public source, so anyone could forge a login.
# docker-compose.dev.yml sets NETMAPPER_ENV=development for local work.
ENV NETMAPPER_ENV=production

# Wire the migrating entrypoint script so the container
# runs `alembic upgrade heads` before starting uvicorn. The script was
# COPYed in by the `COPY . .` above; chmod it executable here.
# Compose relies on this so `docker compose up` brings a fresh
# Postgres volume to a migrated, ready state without an out-of-band
# step. The entrypoint execs uvicorn, so its argv is passed through.
RUN chmod +x /app/docker-entrypoint.sh

# Run as a non-root user. NETMapper holds switch credentials and is the piece
# that talks to the network, so a container escape should not start as uid 0.
# The app writes nothing inside /app at runtime: the database is Postgres, the
# vendor cache is /var/lib/netmapper/oui, and /app/data only matters for the
# SQLite dev fallback. Both of those are chowned; /app itself stays read-only
# to the app user.
#
# A fixed uid/gid (1001) rather than an arbitrary one, so a named volume or a
# bind mount can be chowned to match on the host.
RUN groupadd --system --gid 1001 netmapper \
    && useradd --system --uid 1001 --gid netmapper \
        --home-dir /app --shell /usr/sbin/nologin netmapper \
    && chown -R netmapper:netmapper /app/data /var/lib/netmapper

USER netmapper

EXPOSE 8000

ENTRYPOINT ["/app/docker-entrypoint.sh"]

# ----------------------------------------------------------------------
# Stage 3: development
# Production + dev tools (pytest, ruff, black, mypy, pip-tools) so a
# developer can run the full dev-verify loop inside the container.
# Selected by docker-compose.override.yml for local `docker compose up`.
# Do NOT use this target for the registry push - it carries the dev
# tools which expand the attack surface unnecessarily.
# ----------------------------------------------------------------------
FROM production AS development

# The dev target relaxes the secret gate (the compose dev file also sets it).
ENV NETMAPPER_ENV=development

# Installing into site-packages needs root; drop back to the app user after.
USER root

COPY requirements-dev.txt /tmp/requirements-dev.txt

RUN pip install --no-cache-dir --require-hashes --only-binary :all: \
        -r /tmp/requirements-dev.txt && \
    rm /tmp/requirements-dev.txt

USER netmapper

# Same ENTRYPOINT as production; the dev tools are added on top, not
# substituted. A developer can override the command at run time to
# invoke pytest / ruff / black directly:
#   docker compose exec backend pytest -x
#   docker compose exec backend ruff check .
