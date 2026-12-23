# NETMapper database image: nx1x/netmapper-postgres
#
# The official postgres image, hardened:
#   1. Debian security fixes published after the base image was built
#      (`apt-get upgrade`).
#   2. Runs as the postgres user (uid 999, gid 999), never as root. The
#      official entrypoint switches to postgres with gosu only when it starts
#      as root, so gosu is not needed and is removed (it is a Go binary with
#      its own, old copy of the Go standard library).
#   3. Every Debian package the server never runs is removed, with the same
#      pattern as the backend production stage (backend/Dockerfile).
#   4. Client authentication (pg_hba.conf, pg_ident.conf: no trust), the
#      NETMapper role scripts and connection logging are built in, so the
#      container needs no config files from outside and runs with a
#      read-only root file system.
#
# Build from the repository root, with deploy/ as the context:
#   docker build -f deploy/postgres/Dockerfile deploy
#
# PostgreSQL 18, on the same Debian release as the official postgres:18
# image. Same entrypoint, same environment variables (POSTGRES_USER,
# POSTGRES_DB, POSTGRES_PASSWORD, /docker-entrypoint-initdb.d), same data
# layout as the official image from 18 on:
#   - the volume is /var/lib/postgresql (not /var/lib/postgresql/data);
#   - the data directory (PGDATA) is /var/lib/postgresql/18/docker.
# A data directory made by PostgreSQL 16 (releases 0.1.x) does not start
# here: a new major version needs a dump and restore. scripts/upgrade.sh
# does that and keeps the old volume (docs/operations/upgrade.md). The
# official entrypoint also refuses to initialise a new database when
# something is mounted at the old path /var/lib/postgresql/data.
#
# Runs ONLY as uid 999. Do not start it with --user 0: the entrypoint would
# then try to run gosu, which is gone.
#
# Two stages. `build` changes the official image. The final stage copies the
# result into one layer (FROM scratch), so what step 2 removes is not in a
# lower layer either: not on disk, and not seen by a layer-by-layer scan.
# Example: the official image generates a snakeoil private key in one of its
# layers, and Trivy's secret scan finds it there even after a later layer
# deletes it.
#
# The base image is pinned by digest; Renovate (docker:pinDigests) keeps the
# digest patched. Read a new digest from the registry, never from memory:
#   docker buildx imagetools inspect postgres:18.7
FROM postgres:18.7@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579 AS build

# 1. Debian security fixes that came out after the base image.
RUN apt-get update && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/*

# 2. Remove gosu and every package the server never runs.
#
# Removed, in this order (the order matters, see the notes):
#   a. gosu (not a Debian package, a file).
#   b. postgresql-common and postgresql-client-common: the Debian cluster
#      tools (pg_ctlcluster, pg_lsclusters) and the /usr/bin/psql,
#      /usr/bin/pg_dump wrappers. All are perl scripts. The official image
#      runs the binaries in /usr/lib/postgresql/18/bin (on PATH). Its purge
#      script deletes /run/postgresql, so step 3 creates it again.
#      Also ssl-cert and the snakeoil key pair it generated (TLS is off; a
#      private key that is the same in every copy of the image is a scanner
#      finding and of no use), and the PAM modules
#      (the server links libpam, but NETMapper uses no PAM authentication).
#      These go first: their removal scripts need perl and debconf.
#   c. The locale sources and translations (locales, libc-l10n). The one
#      compiled locale the image uses, en_US.utf8 (LANG), is in
#      /usr/lib/locale/locale-archive. It is saved before and put back after,
#      because databases made by the official image use that collation.
#   d. gnupg and gpg, apt and its keyring, perl and libperl, util-linux and
#      its libraries, mount, login, passwd, ncurses-bin and ncurses-base,
#      systemd and libsystemd-shared and libudev1 (postgresql-common pulled
#      them in), sqlite (used by gpg and liblastlog2 only), libncursesw6.
#      libuuid1 is part of the util-linux family. In this image only the
#      contrib extension uuid-ossp links it, and NETMapper does not use that
#      extension (the core function gen_random_uuid() needs no library).
#      CREATE EXTENSION "uuid-ossp" fails in this image.
#   e. dpkg itself, last. Nothing installs or queries packages at runtime.
#      /var/lib/dpkg/status stays, so image scanners still see the list.
#
# Kept on purpose, because postgres, psql or the entrypoint link or run them:
#   bash (the entrypoint), coreutils with libacl1 (`ls` in the entrypoint),
#   findutils, libtinfo6 and libreadline8t64 (psql), libpam0g, libsystemd0,
#   libxml2 and libxslt1.1 (linked by postgres), tzdata, libicu76,
#   libllvm19 (JIT).
#   The findings left in the kept packages are listed with their reasons in
#   deploy/postgres/.trivyignore.
#
# Several packages are Essential or protected in Debian, hence the force
# flags. --force-bad-path at the end because tar and other tools dpkg
# expects are gone by then.
RUN set -eux \
    && rm -f /usr/local/bin/gosu \
    && cp -a /usr/lib/locale/locale-archive /tmp/locale-archive \
    && dpkg --purge --force-remove-essential --force-remove-protected \
        --force-depends \
        postgresql-common postgresql-client-common ssl-cert \
        libpam-modules libpam-modules-bin libpam-runtime \
    && dpkg --purge --force-remove-essential --force-remove-protected \
        --force-depends \
        locales libc-l10n \
    && dpkg --purge --force-remove-essential --force-remove-protected \
        --force-depends \
        gnupg gnupg-l10n gpg gpg-agent gpgconf gpgsm dirmngr pinentry-curses \
        sqv apt libapt-pkg7.0 debian-archive-keyring \
        systemd libsystemd-shared libudev1 \
        util-linux mount bsdutils login passwd libmount1 libblkid1 \
        libsmartcols1 liblastlog2-2 libuuid1 libsqlite3-0 \
        ncurses-bin ncurses-base libncursesw6 \
        perl perl-modules-5.40 libperl5.40 perl-base \
    && rm -f /etc/ssl/private/ssl-cert-snakeoil.key \
        /etc/ssl/certs/ssl-cert-snakeoil.pem \
    && mkdir -p /usr/lib/locale \
    && mv /tmp/locale-archive /usr/lib/locale/locale-archive \
    && ! dpkg-query -W -f='${db:Status-Abbrev}\n' \
        postgresql-common gnupg gpg apt util-linux login passwd perl-base \
        ncurses-bin systemd libsqlite3-0 libuuid1 locales libpam-modules \
        2>/dev/null \
        | grep -q '^ii' \
    && dpkg --purge --force-remove-essential --force-remove-protected \
        --force-depends --force-bad-path --no-triggers \
        dpkg \
    && ! grep -qx 'Package: dpkg' /var/lib/dpkg/status \
    && ! test -e /usr/bin/dpkg \
    && ! test -e /usr/local/bin/gosu

# 3. The socket directory (the postgresql-common purge removed it). Same owner
#    and mode as in the official image. A tmpfs mount replaces it when the
#    container runs with a read-only root file system. Also the directory
#    for the built-in configuration (step 4), readable by everyone.
#    And the volume directory /var/lib/postgresql (the purge removed it
#    too), owned by postgres. A new named volume takes this owner and mode,
#    so the entrypoint, as uid 999, can create PGDATA (18/docker) in it.
#    Mode 0700, not the 1777 of the official image: this image runs only
#    as uid 999, so no other user needs it.
RUN mkdir -p /var/run/postgresql \
    && chown postgres:postgres /var/run/postgresql \
    && chmod 3777 /var/run/postgresql \
    && install -d -m 0755 /etc/netmapper \
    && install -d -o postgres -g postgres -m 0700 /var/lib/postgresql

# 4. Built-in configuration, so the container needs no files from outside
#    and can run with a read-only root file system:
#    - pg_hba.conf and pg_ident.conf: scram-sha-256 over TCP, peer on the
#      socket, no trust (see the files).
#    - The NETMapper role scripts, run once when the data volume is first
#      created. Copies of deploy/postgres-init/, the source that bare
#      metal, Helm and the Terraform guides use too. Build context: deploy/.
#      10-netmapper-roles.sh is executable, so the entrypoint runs it; the
#      image ignores the .psql files, which the script reads.
COPY --chown=root:root --chmod=0444 postgres/pg_hba.conf postgres/pg_ident.conf /etc/netmapper/
COPY --chown=root:root --chmod=0555 postgres-init/10-netmapper-roles.sh /docker-entrypoint-initdb.d/
COPY --chown=root:root --chmod=0444 postgres-init/netmapper-roles.psql postgres-init/netmapper-roles-env.psql postgres-init/netmapper-grants.psql /docker-entrypoint-initdb.d/

# ----------------------------------------------------------------------
# Final stage: the file system of `build` in one layer, and the image
# settings of the official image, which FROM scratch does not inherit. Check
# them against the base image after a base bump:
#   docker image inspect postgres:18.7@sha256:... --format '{{json .Config}}'
# Not taken over: GOSU_VERSION (gosu is removed).
# ----------------------------------------------------------------------
FROM scratch

COPY --from=build / /

ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/lib/postgresql/18/bin \
    LANG=en_US.utf8 \
    PG_MAJOR=18 \
    PG_VERSION=18.7-1.pgdg13+5 \
    PGDATA=/var/lib/postgresql/18/docker

VOLUME /var/lib/postgresql

# 5. Build check, on the final file system: the binaries and the locale work,
#    a fresh cluster starts with the built-in pg_hba.conf and pg_ident.conf
#    (no parse errors, no trust), and psql connects with peer. As the
#    postgres user, like at runtime. PG_VERSION above must match the
#    installed package.
USER 999:999
RUN set -eux \
    && postgres --version | grep -q " ${PG_VERSION%%-*} " \
    && grep -qx "Version: $PG_VERSION" /var/lib/dpkg/status \
    && ! test -e /etc/ssl/private/ssl-cert-snakeoil.key \
    && test -O /var/lib/postgresql -a -w /var/lib/postgresql \
    && postgres --version \
    && psql --version \
    && pg_dump --version \
    && locale -a | grep -qx 'en_US.utf8' \
    && d="$(mktemp -d)" \
    && initdb -D "$d/data" --username=postgres --auth-local=peer \
        --auth-host=scram-sha-256 --locale=en_US.utf8 >/dev/null \
    && pg_ctl -D "$d/data" -w start -o "-c listen_addresses='' -k $d \
        -c hba_file=/etc/netmapper/pg_hba.conf \
        -c ident_file=/etc/netmapper/pg_ident.conf" \
    && pg_isready -h "$d" \
    && psql -h "$d" -U postgres -d postgres -tAc 'SELECT 1' | grep -qx 1 \
    && test "$(psql -h "$d" -U postgres -d postgres -tAc \
        'SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL')" = 0 \
    && test "$(psql -h "$d" -U postgres -d postgres -tAc \
        "SELECT count(*) FROM pg_hba_file_rules WHERE auth_method = 'trust'")" = 0 \
    && test "$(psql -h "$d" -U postgres -d postgres -tAc \
        'SELECT count(*) FROM pg_ident_file_mappings WHERE error IS NOT NULL')" = 0 \
    && pg_ctl -D "$d/data" -m fast -w stop \
    && rm -rf "$d"

# The same entrypoint, stop signal and port as the official image. The
# server starts with the built-in client authentication and connection
# logging.
ENTRYPOINT ["docker-entrypoint.sh"]
STOPSIGNAL SIGINT
EXPOSE 5432
CMD ["postgres", \
     "-c", "hba_file=/etc/netmapper/pg_hba.conf", \
     "-c", "ident_file=/etc/netmapper/pg_ident.conf", \
     "-c", "password_encryption=scram-sha-256", \
     "-c", "log_connections=on", \
     "-c", "log_disconnections=on"]
