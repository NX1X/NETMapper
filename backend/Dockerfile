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
#
# The base is Alpine (musl libc) from 0.1.3. Every package in requirements.txt
# has a musllinux wheel (or is pure Python), so pip still installs with
# --only-binary :all: and compiles nothing.

# ----------------------------------------------------------------------
# Stage 1: base
# Common environment + system packages + Python dep install.
# ----------------------------------------------------------------------
FROM python:3.13.18-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e AS base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_INDEX_URL="https://pypi.org/simple"

# System packages:
#   iputils-ping   ping for the network-tools endpoints and the MTU probe.
#                  BusyBox ping is not enough: it has no `-M do` and prints a
#                  different summary line than the one network_tools.py reads.
#   traceroute     the same traceroute 2.x as Debian's. BusyBox traceroute
#                  needs a raw socket, so it fails as the non-root user.
#   ca-certificates, ca-certificates-bundle, tzdata   already in the base
#                  image; named so that the production stage below cannot
#                  remove them by accident. The bundle is /etc/ssl/cert.pem,
#                  OpenSSL's default CA file; it is also an apk-tools
#                  dependency, so without this line it leaves with apk.
# If ping or traceroute is absent, the subprocess calls return "command not
# found" and the /tools/* endpoints fail with 500.
#
# No openssh-client: every SSH connection (switch scans, Windows DHCP) goes
# through paramiko/netmiko in Python, and nothing runs the ssh binary. Leaving
# it out removes its CVEs from the image.
#
# `apk upgrade` takes the Alpine security fixes published after the base
# image was built, so the image does not wait for a new base digest.
#
# .netmapper-rundeps names the shared libraries the Python modules in use
# need (ssl, ctypes, zlib, bz2, lzma). The base image's .python-rundeps also
# holds sqlite, readline, ncurses, gdbm and libuuid; the production stage
# deletes it, and this list keeps the rest installed.
#
# /etc/localtime points at UTC, as in the Debian image before 0.1.3. Alpine
# has none, and tzlocal then warns at every start.
RUN apk upgrade --no-cache \
    && apk add --no-cache \
        ca-certificates \
        ca-certificates-bundle \
        iputils-ping \
        traceroute \
        tzdata \
    && apk add --no-cache --virtual .netmapper-rundeps \
        libbz2 libcrypto3 libffi libssl3 xz-libs zlib \
    && ln -s /usr/share/zoneinfo/Etc/UTC /etc/localtime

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
#
# addgroup and adduser are the BusyBox tools (Alpine has no shadow package).
RUN addgroup -S -g 1001 netmapper \
    && adduser -S -D -H -u 1001 -G netmapper \
        -h /app -s /sbin/nologin netmapper \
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
# 2. The setuid bit on ping. Alpine ships iputils ping setuid root; Debian's
#    has neither setuid nor file capabilities. Without it, ping as the app
#    user uses an unprivileged ICMP socket (Docker allows these for every
#    group through net.ipv4.ping_group_range), as in the Debian image before
#    0.1.3. traceroute's default UDP probes need no privileges at all. The
#    check below fails the build if any setuid or setgid file is left.
# 3. Alpine packages the app never runs: the base image's .python-rundeps
#    and with it sqlite (the entrypoint requires DATABASE_URL, so the SQLite
#    fallback is never used here), readline, ncurses, gdbm and libuuid, plus
#    musl-utils (ldd, getent, iconv) and scanelf. .netmapper-rundeps, set in
#    the base stage, keeps the libraries Python does use. The container keeps
#    BusyBox (sh, tr and the other tools of the entrypoint), ping, traceroute,
#    the CA certificates, tzdata and Python.
# 4. apk itself (apk-tools, libapk), as the very last step: nothing installs
#    or queries packages at runtime. It goes after the checks, because they
#    use apk. The check after it fails the build if the CA file is missing.
#    /lib/apk/db/installed stays, so image scanners still see the package
#    list.
# The checks fail the build if the app no longer imports, if a removed
# package is still listed, or if ping or traceroute is the BusyBox one.
RUN python -m pip uninstall --yes pip \
    && chmod u-s,g-s /bin/ping \
    && apk del --no-network --no-cache .python-rundeps musl-utils scanelf \
    && DATABASE_URL=postgresql+psycopg://check:check@localhost/check \
        python -c "import netmapper.main" \
    && ping -V | grep -q '^ping from iputils' \
    && traceroute -V 2>&1 | grep -q '^Modern traceroute for Linux' \
    && command -v tr >/dev/null \
    && test -z "$(find / -xdev -type f \( -perm -4000 -o -perm -2000 \))" \
    && apk del --no-network --no-cache apk-tools libapk \
    && ! test -e /sbin/apk \
    && ! grep -qxE 'P:(apk-tools|libapk|sqlite-libs|readline|libncursesw|gdbm|libuuid|musl-utils|scanelf)' \
        /lib/apk/db/installed \
    && test -s /etc/ssl/cert.pem \
    && test -s /etc/ssl/certs/ca-certificates.crt \
    && test -e /usr/share/zoneinfo/Europe/Berlin \
    && DATABASE_URL=postgresql+psycopg://check:check@localhost/check \
        python -c "import netmapper.main, ssl, zoneinfo; zoneinfo.ZoneInfo('Europe/Berlin'); ssl.create_default_context()"

USER netmapper
