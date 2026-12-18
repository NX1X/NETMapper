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
FROM python:3.13.18-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_INDEX_URL="https://pypi.org/simple"

# System packages for the network tools (ping, traceroute). `ping` and
# `traceroute` are required by the network-tools endpoints; if they're absent
# the subprocess calls return "command not found" and the /tools/* endpoints
# fail with 500.
#
# No openssh-client: every SSH connection (switch scans, Windows DHCP) goes
# through paramiko/netmiko in Python, and nothing runs the ssh binary. Leaving
# it out removes its CVEs from the image.
#
# `apt-get upgrade` takes the Debian security fixes published after the base
# image was built, so the image does not wait for a new base digest.
RUN apt-get update && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends \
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
# Stage 2: app
# Copy the app code into the base image, set up the entrypoint, expose
# the port, run uvicorn via the migrating entrypoint script. Shared by the
# development and production stages below.
# ----------------------------------------------------------------------
FROM base AS app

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
# App + dev tools (pytest, ruff, black, mypy, pip-tools) so a
# developer can run the full dev-verify loop inside the container.
# Selected by docker-compose.override.yml for local `docker compose up`.
# Do NOT use this target for the registry push - it carries the dev
# tools which expand the attack surface unnecessarily.
# ----------------------------------------------------------------------
FROM app AS development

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

# ----------------------------------------------------------------------
# Stage 4: production (the last stage, so also the default target)
# What the release publishes. The app stage minus every package the running
# app does not use, so their CVEs are not in the image either.
# ----------------------------------------------------------------------
FROM app AS production

USER root

# 1. pip: the running app never installs packages. pip carries its own copies
#    of urllib3, msgpack and setuptools, which age with the base image.
# 2. Debian packages the app never runs: util-linux and its libraries, mount,
#    login, perl, ncurses, bash and readline (the entrypoint is POSIX sh),
#    sqlite (the entrypoint requires DATABASE_URL, so the SQLite fallback is
#    never used here), apt itself (nothing installs at runtime), and
#    libacl1, libsystemd0, sed, tar, passwd and the PAM modules (users are
#    created above; at runtime nobody logs in). Without libacl1, `cp`, `mv`
#    and `install` do not run inside the container; the app never calls them.
#    Order matters: PAM first (its removal script needs perl), libacl1 and
#    friends last with --no-triggers (dpkg's own triggers run `mv`).
#    Several are marked Essential or protected in Debian, hence the force
#    flags. The
#    container keeps sh, coreutils, ping, traceroute and Python.
# 3. dpkg itself, as the very last step: nothing installs or queries packages
#    at runtime. It goes after the checks, because they use dpkg-query.
#    --force-bad-path because tar is already gone. Its removal script calls
#    deb-systemd-helper, which is not in the image; dpkg only warns about that.
#    /var/lib/dpkg/status stays, so image scanners still see the package list.
# The check after it fails the build if the app no longer imports or if a
# removed package is still listed.
RUN python -m pip uninstall --yes pip \
    && dpkg --purge --force-remove-essential --force-remove-protected \
        --force-depends \
        libpam-modules libpam-modules-bin passwd \
    && dpkg --purge --force-remove-essential --force-remove-protected \
        --force-depends \
        util-linux mount bsdutils login libmount1 libblkid1 libsmartcols1 \
        liblastlog2-2 libuuid1 perl-base ncurses-bin ncurses-base bash \
        libtinfo6 libncursesw6 libreadline8t64 readline-common libsqlite3-0 \
        apt libapt-pkg7.0 libudev1 \
    && dpkg --purge --force-remove-essential --force-remove-protected \
        --force-depends --no-triggers \
        sed tar libsystemd0 libacl1 \
    && DATABASE_URL=postgresql+psycopg://check:check@localhost/check \
        python -c "import netmapper.main" \
    && ! dpkg-query -W -f='${db:Status-Abbrev}\n' bash util-linux perl-base \
        libsqlite3-0 libacl1 libsystemd0 2>/dev/null | grep -q '^ii' \
    && for c in ping traceroute tr; do command -v "$c" >/dev/null || exit 1; done \
    && dpkg --purge --force-remove-essential --force-remove-protected \
        --force-depends --force-bad-path --no-triggers \
        dpkg \
    && ! grep -qx 'Package: dpkg' /var/lib/dpkg/status \
    && ! test -e /usr/bin/dpkg \
    && DATABASE_URL=postgresql+psycopg://check:check@localhost/check \
        python -c "import netmapper.main"

USER netmapper
