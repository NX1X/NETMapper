#!/bin/sh
# upgrade.sh - NETMapper upgrade script for a Docker Compose install.
#
# Usage, either:
#   scripts/upgrade.sh <version> <backend-digest> <frontend-digest> [<postgres-digest>]
#       Takes the values from the release notes. The script writes them
#       into .env itself. <postgres-digest> (NETMAPPER_POSTGRES_DIGEST, the
#       nx1x/netmapper-postgres image) is required when docker-compose.yml
#       runs that image (0.1.3 and later). Releases before 0.1.3 have none.
#   scripts/upgrade.sh
#       Use this form if you already put the new NETMAPPER_VERSION,
#       NETMAPPER_BACKEND_DIGEST and NETMAPPER_FRONTEND_DIGEST (and, if the
#       release has one, NETMAPPER_POSTGRES_DIGEST) into .env.
#       The previous values are then read from the running containers, so
#       the stack must still run on the old release.
#
# Option (before the other arguments):
#   --allow-empty  Upgrade a database with no users. Without it, the script
#                  stops before step 1 when the users table is empty: a
#                  backup of an empty database is no way back, and an empty
#                  database in an existing install usually means the db
#                  started without its data.
#
# Run it in the directory with docker-compose.yml and .env, or set
# NETMAPPER_DIR. For the HTTPS overlay set COMPOSE_FILE (in the shell or in
# .env), for example COMPOSE_FILE=docker-compose.yml:docker-compose.https.yml
#
# Steps performed:
#   1. Database backup with scripts/backup.sh (pg_dump in the db container),
#      plus the PREVIOUS release pins next to it: <backup>.dump.gz and
#      <backup>.env. That file holds only NETMAPPER_VERSION,
#      NETMAPPER_BACKEND_DIGEST, NETMAPPER_FRONTEND_DIGEST and
#      NETMAPPER_POSTGRES_DIGEST, never the secrets of .env. Back up .env
#      (with the encryption key) separately.
#   2. Write the new pins into .env (first form only).
#   3. docker compose pull db backend frontend.
#   4. Only when the PostgreSQL major version changes (0.1.x with
#      PostgreSQL 16 to 0.2.0 or later with PostgreSQL 18): copy the
#      database from the old volume (pg_data) into the new one (pg18_data)
#      with a dump and restore. See "PostgreSQL major version" below.
#   5. docker compose up -d --wait db: recreates the db container only when
#      docker-compose.yml or its image changed, then waits until it is
#      healthy. Then alembic upgrade heads in a one-off backend container
#      (new image).
#   6. docker compose up -d --no-deps backend frontend.
#   7. Wait for /ready in the backend and through the frontend.
#
# Before step 1 the script checks what it can, so it stops early with no
# change: the new docker-compose.yml is in place when the PostgreSQL major
# version changes, the old database image can be pulled, there is clearly
# enough disk space for the copy, the db does not run PostgreSQL 16 without
# the old volume, an earlier copy is not out of date, and the database to
# back up has users.
#
# On any step failure the script prints the step number and the rollback
# command, then exits non-zero. scripts/rollback.sh <backup>.dump.gz puts
# back the previous pins and the database.
#
# Environment variables:
#   NETMAPPER_DIR, COMPOSE_FILE, NETMAPPER_READY_TIMEOUT - see netmapper-lib.sh.
#   NETMAPPER_BACKUP_DIR - forwarded to backup.sh. Step 4 also writes its
#     temporary dump there (default: backups/ next to docker-compose.yml).
#   NETMAPPER_PG16_IMAGE - the PostgreSQL 16 image that step 4 starts on the
#     old volume to read it. Default: nx1x/netmapper-postgres of 0.1.3,
#     pinned by digest.

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/netmapper-lib.sh
. "$SCRIPT_DIR/netmapper-lib.sh"

ALLOW_EMPTY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --allow-empty)
      ALLOW_EMPTY=1
      shift
      ;;
    --)
      shift
      break
      ;;
    -*)
      nm_err upgrade.sh "Unknown option: $1"
      exit 1
      ;;
    *) break ;;
  esac
done

if [ -n "${DATABASE_URL:-}" ]; then
  nm_err upgrade.sh "DATABASE_URL is set. upgrade.sh is for a Docker Compose install; unset it first."
  exit 1
fi
nm_cd_compose_dir "$SCRIPT_DIR" || exit 1
if [ ! -f .env ]; then
  nm_err upgrade.sh "No .env in $NM_DIR."
  exit 1
fi

BACKUP_PATH=""
STEP=0
PG_MIGRATE=0
PG_OLD_VOL=""

die_at_step() {
  _step="$1"
  shift
  nm_err upgrade.sh "Upgrade FAILED at step $_step: $*"
  if [ "$PG_MIGRATE" -eq 1 ]; then
    echo "upgrade.sh: The old database volume $PG_OLD_VOL is unchanged. To go back to $PREV_VERSION," >&2
    echo "  put the docker-compose.yml of $PREV_VERSION back first (from its release," >&2
    echo "  checked against its SHA256SUMS). Then run the rollback.sh command below." >&2
    echo "  To try the upgrade again after that, put the new docker-compose.yml in place" >&2
    echo "  and run upgrade.sh again. It removes an unfinished copy and starts anew." >&2
    echo "  A finished copy is out of date after the rollback: upgrade.sh then asks" >&2
    echo "  you to remove $PG_NEW_VOL first." >&2
  fi
  if [ -n "$BACKUP_PATH" ]; then
    echo "upgrade.sh: To go back to the previous release and database, run:" >&2
    if [ "$ALLOW_EMPTY" -eq 1 ]; then
      echo "  ${SCRIPT_DIR}/rollback.sh --allow-empty ${BACKUP_PATH}" >&2
    else
      echo "  ${SCRIPT_DIR}/rollback.sh ${BACKUP_PATH}" >&2
    fi
  fi
  exit 1
}

valid_version() {
  printf '%s' "$1" | grep -Eq '^[0-9A-Za-z][0-9A-Za-z._-]*$'
}
valid_digest() {
  printf '%s' "$1" | grep -Eq '^sha256:[0-9a-f]{64}$'
}

# split_ref REF : print "<version> <digest>" from name:version@sha256:...
split_ref() {
  _digest="${1##*@}"
  _name_tag="${1%@*}"
  _version="${_name_tag##*:}"
  echo "$_version $_digest"
}

# --- Work out the new and the previous pins ---------------------------------
# The postgres pin is optional: empty means the release has no
# nx1x/netmapper-postgres image, or the install does not use it yet.
if [ $# -eq 3 ] || [ $# -eq 4 ]; then
  NEW_VERSION="$1"
  NEW_BACKEND="$2"
  NEW_FRONTEND="$3"
  NEW_POSTGRES="${4:-}"
  PREV_VERSION="$(nm_env_get .env NETMAPPER_VERSION)"
  PREV_BACKEND="$(nm_env_get .env NETMAPPER_BACKEND_DIGEST)"
  PREV_FRONTEND="$(nm_env_get .env NETMAPPER_FRONTEND_DIGEST)"
  PREV_POSTGRES="$(nm_env_get .env NETMAPPER_POSTGRES_DIGEST)"
elif [ $# -eq 0 ]; then
  NEW_VERSION="$(nm_env_get .env NETMAPPER_VERSION)"
  NEW_BACKEND="$(nm_env_get .env NETMAPPER_BACKEND_DIGEST)"
  NEW_FRONTEND="$(nm_env_get .env NETMAPPER_FRONTEND_DIGEST)"
  NEW_POSTGRES="$(nm_env_get .env NETMAPPER_POSTGRES_DIGEST)"
  # The previous postgres pin: only when the db runs our own image. With
  # the official postgres image, there was no pin in use.
  PREV_POSTGRES=""
  _d_ref="$(nm_running_image db)" || _d_ref=""
  case "$_d_ref" in
    *netmapper-postgres:*@sha256:*) PREV_POSTGRES="${_d_ref##*@}" ;;
  esac
  _b_ref="$(nm_running_image backend)" || _b_ref=""
  _f_ref="$(nm_running_image frontend)" || _f_ref=""
  if [ -z "$_b_ref" ] || [ -z "$_f_ref" ]; then
    nm_err upgrade.sh "backend or frontend is not running, so the previous release is unknown."
    echo "  Run: $0 <version> <backend-digest> <frontend-digest> [<postgres-digest>]" >&2
    echo "  with .env still holding the current release." >&2
    exit 1
  fi
  # shellcheck disable=SC2046 # word splitting of "<version> <digest>" wanted
  set -- $(split_ref "$_b_ref")
  PREV_VERSION="$1"
  PREV_BACKEND="$2"
  # shellcheck disable=SC2046
  set -- $(split_ref "$_f_ref")
  PREV_FRONTEND="$2"
  if [ "$1" != "$PREV_VERSION" ]; then
    nm_err upgrade.sh "backend runs $PREV_VERSION but frontend runs $1. Fix that first."
    exit 1
  fi
else
  echo "Usage: $0 [--allow-empty] [<version> <backend-digest> <frontend-digest> [<postgres-digest>]]" >&2
  exit 1
fi

valid_version "$NEW_VERSION" || { nm_err upgrade.sh "Invalid version: '$NEW_VERSION'"; exit 1; }
valid_digest "$NEW_BACKEND" || { nm_err upgrade.sh "Invalid backend digest: '$NEW_BACKEND' (want sha256:<64 hex>)"; exit 1; }
valid_digest "$NEW_FRONTEND" || { nm_err upgrade.sh "Invalid frontend digest: '$NEW_FRONTEND' (want sha256:<64 hex>)"; exit 1; }
if [ -n "$NEW_POSTGRES" ] && ! valid_digest "$NEW_POSTGRES"; then
  nm_err upgrade.sh "Invalid postgres digest: '$NEW_POSTGRES' (want sha256:<64 hex>)"
  exit 1
fi
if [ -n "$PREV_POSTGRES" ] && ! valid_digest "$PREV_POSTGRES"; then
  nm_err upgrade.sh "Invalid NETMAPPER_POSTGRES_DIGEST in .env: '$PREV_POSTGRES'"
  exit 1
fi
if ! { valid_version "$PREV_VERSION" && valid_digest "$PREV_BACKEND" && valid_digest "$PREV_FRONTEND"; }; then
  nm_err upgrade.sh "Cannot read the current release pins (version '$PREV_VERSION')."
  exit 1
fi

nm_log upgrade.sh "From $PREV_VERSION to $NEW_VERSION in $NM_DIR"
if grep -q 'NETMAPPER_POSTGRES_DIGEST' docker-compose.yml 2>/dev/null; then
  # From 0.1.3 the db service runs nx1x/netmapper-postgres, and docker
  # compose refuses to run without its pin.
  if [ -z "$NEW_POSTGRES" ]; then
    nm_err upgrade.sh "docker-compose.yml runs the nx1x/netmapper-postgres image, so the upgrade needs its digest."
    echo "  Run: $0 <version> <backend-digest> <frontend-digest> <postgres-digest>" >&2
    echo "  with the four values from the release notes." >&2
    exit 1
  fi
  # The new docker-compose.yml may already be in place while .env has no
  # database pin yet (an install from before 0.1.3). The backup in step 1
  # runs docker compose too, so give it the new pin until step 2 writes it
  # into .env. A variable from the shell wins over .env.
  if [ -z "$(nm_env_get .env NETMAPPER_POSTGRES_DIGEST)" ]; then
    NETMAPPER_POSTGRES_DIGEST="$NEW_POSTGRES"
    export NETMAPPER_POSTGRES_DIGEST
  fi
elif [ -n "$NEW_POSTGRES" ]; then
  nm_log upgrade.sh "NOTE: this docker-compose.yml does not use NETMAPPER_POSTGRES_DIGEST; the db keeps its current image until the docker-compose.yml of $NEW_VERSION is in place."
fi
if [ "$PREV_BACKEND" = "$NEW_BACKEND" ] && [ "$PREV_FRONTEND" = "$NEW_FRONTEND" ]; then
  nm_log upgrade.sh "NOTE: the new digests equal the running ones. Continuing anyway."
fi

# --- PostgreSQL major version --------------------------------------------------
# 0.1.x ran PostgreSQL 16 with its data in the volume pg_data, mounted at
# /var/lib/postgresql/data. From 0.2.0 the db image is PostgreSQL 18, like
# the official postgres:18 image: the volume is mounted at /var/lib/postgresql
# and the data directory is /var/lib/postgresql/18/docker. PostgreSQL 18
# cannot open the data of PostgreSQL 16, so docker-compose.yml of 0.2.0 uses
# a new volume, pg18_data, and step 4 copies the database into it.
#
# The copy is a dump and restore:
#   - a temporary PostgreSQL 16 container (NETMAPPER_PG16_IMAGE) on the old
#     volume, and a temporary PostgreSQL 18 container (the new db image) on
#     the new volume, both with no network, each with its socket in a
#     temporary volume;
#   - pg_dumpall of PostgreSQL 18 reads the old server (the PostgreSQL docs
#     recommend the newer pg_dumpall), psql of PostgreSQL 18 restores it;
#   - the row count of every table must be the same in both databases.
# Not pg_upgrade: it needs the programs of both majors in one container (no
# image has them), and it rewrites or hard-links the old data directory. A
# NETMapper database is small, so a dump and restore takes seconds to
# minutes, writes a clean PostgreSQL 18 cluster and leaves the old one as it
# is.
#
# The old volume is not removed and its data is not changed: PostgreSQL 16
# only starts and stops on it to read it. It stays the way back to the old
# release until the operator removes it (docs/operations/upgrade.md).
#
# Markers in the root of the new volume (not in the data directory):
#   .netmapper-pg-upgrade-running  written before the copy starts;
#   .netmapper-pg-upgrade-done     written after the copy was checked.
# A new volume with "running" and no "done" is from a run that stopped half
# way; the next run removes it and copies again. A new volume with neither
# marker was not made by upgrade.sh (for example "docker compose up" ran
# first and started an empty database): the script then stops and asks.
#
# The "done" marker also holds a fingerprint of the old volume at copy time
# (nm_pg_fingerprint in netmapper-lib.sh). When PostgreSQL 16 ran on the old
# volume after the copy (a rollback), the fingerprint differs: the copy is
# out of date, and the script stops instead of using it.
PG16_IMAGE="$(nm_pg16_image)"
PG_MARK_RUNNING=".netmapper-pg-upgrade-running"
PG_MARK_DONE="$NM_PG_MARK_DONE"
PG_REDO=0
PG_NEW_VOL=""
PG_DUMP=""

# image_env IMAGE KEY : print the value of KEY in the image's environment.
image_env() {
  docker image inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$1" 2>/dev/null \
    | sed -n "s/^$2=//p" | head -1
}

# ensure_image IMAGE : pull IMAGE unless it is already on this host.
ensure_image() {
  docker image inspect "$1" >/dev/null 2>&1 || docker pull -q "$1" >/dev/null
}

vol_exists() {
  docker volume inspect "$1" >/dev/null 2>&1
}

# vol_sh VOLUME ro|rw SCRIPT [ARG...] : run SCRIPT with sh in a throwaway
# container of the new db image, as uid 999, with no network and VOLUME at
# /var/lib/postgresql. The new image has that directory with the right owner,
# so Docker gives an empty new volume that owner on its first mount.
vol_sh() {
  _vol="$1"
  _mode="$2"
  _script="$3"
  shift 3
  _ro=""
  [ "$_mode" = "ro" ] && _ro=":ro"
  docker run --rm --network none --user 999:999 \
    -v "${_vol}:/var/lib/postgresql${_ro}" \
    --entrypoint sh "$NEW_DB_IMAGE" -c "$_script" sh "$@"
}

if [ -n "$NEW_POSTGRES" ]; then
  NEW_DB_IMAGE="nx1x/netmapper-postgres:${NEW_VERSION}@${NEW_POSTGRES}"
  ensure_image "$NEW_DB_IMAGE" || {
    nm_err upgrade.sh "Cannot pull $NEW_DB_IMAGE. Check the version and the postgres digest."
    exit 1
  }
  NEW_PG_MAJOR="$(image_env "$NEW_DB_IMAGE" PG_MAJOR)"
  case "$NEW_PG_MAJOR" in
    '' | *[!0-9]*)
      nm_err upgrade.sh "Cannot read PG_MAJOR from $NEW_DB_IMAGE."
      exit 1
      ;;
  esac
  if [ "$NEW_PG_MAJOR" -ge 18 ]; then
    _vol_key="pg${NEW_PG_MAJOR}_data"
    if ! docker compose config --volumes 2>/dev/null | grep -qx "$_vol_key"; then
      nm_err upgrade.sh "The db image of $NEW_VERSION is PostgreSQL $NEW_PG_MAJOR, but this docker-compose.yml has no volume $_vol_key."
      echo "  Put the docker-compose.yml of $NEW_VERSION in place first (re-run install.sh in" >&2
      echo "  this directory, or download it from the release and check it against SHA256SUMS)." >&2
      echo "  Then run this again. Nothing was changed. See docs/operations/upgrade.md." >&2
      exit 1
    fi
    _project="$(docker compose config 2>/dev/null | sed -n 's/^name: //p' | head -1)"
    if [ -z "$_project" ]; then
      nm_err upgrade.sh "Cannot read the Docker Compose project name (docker compose config)."
      exit 1
    fi
    PG_OLD_VOL="${_project}_pg_data"
    PG_NEW_VOL="${_project}_${_vol_key}"
    _old_pg=""
    if vol_exists "$PG_OLD_VOL"; then
      _old_pg="$(vol_sh "$PG_OLD_VOL" ro 'cat /var/lib/postgresql/PG_VERSION 2>/dev/null || true')" || _old_pg=""
    fi
    # Does the running db container use the old volume? Then the old
    # release runs (again), and the old volume holds the live data.
    _db_on_old=0
    _db_id="$(docker compose ps -q db 2>/dev/null | head -1)"
    if [ -n "$_db_id" ] && docker inspect -f '{{range .Mounts}}{{println .Name}}{{end}}' "$_db_id" 2>/dev/null | grep -qx "$PG_OLD_VOL"; then
      _db_on_old=1
    fi
    # An older PostgreSQL in the running db, but not on the old volume: the
    # db was started with the new docker-compose.yml and the pins of the old
    # release. The old image then runs a new, EMPTY database (in the new
    # volume, or in an anonymous volume at its old data path). Never back
    # up, copy or upgrade that.
    _db_pg=""
    if [ -n "$_db_id" ]; then
      _db_pg="$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$_db_id" 2>/dev/null | sed -n 's/^PG_MAJOR=//p' | head -1)" || _db_pg=""
    fi
    case "$_db_pg" in
      '' | *[!0-9]*) ;;
      *)
        if [ "$_db_pg" -lt "$NEW_PG_MAJOR" ] && [ "$_db_on_old" -eq 0 ]; then
          nm_err upgrade.sh "The db container runs PostgreSQL $_db_pg, but it does not use $PG_OLD_VOL."
          echo "  It probably runs a new, EMPTY database: it was started with the" >&2
          echo "  docker-compose.yml of $NEW_VERSION and the pins of an older release." >&2
          echo "  Do not back up or upgrade this database. Your data is in $PG_OLD_VOL." >&2
          echo "  1. Run: docker compose down        (no -v)" >&2
          echo "  2. Put the docker-compose.yml of $PREV_VERSION back. Run: docker compose up -d" >&2
          echo "  3. Check that the app shows your data." >&2
          echo "  4. Put the new docker-compose.yml in place and run this again." >&2
          echo "  Nothing was changed. See docs/operations/upgrade.md." >&2
          exit 1
        fi
        ;;
    esac
    # shellcheck disable=SC2016 # $1 is expanded by sh in the container
    if vol_exists "$PG_NEW_VOL"; then
      if vol_sh "$PG_NEW_VOL" rw 'test -e "/var/lib/postgresql/$1"' "$PG_MARK_DONE"; then
        if [ "$_db_on_old" -eq 1 ]; then
          nm_err upgrade.sh "$PG_NEW_VOL holds a copy from an earlier upgrade, but the db runs on $PG_OLD_VOL again (after a rollback)."
          echo "  The copy is out of date. If you do not need the data written while" >&2
          echo "  $PG_NEW_VOL was in use, remove it and run this again:" >&2
          echo "    docker volume rm $PG_NEW_VOL" >&2
          echo "  Nothing was changed." >&2
          exit 1
        fi
        # Did PostgreSQL 16 run on the old volume after the copy? Compare
        # its fingerprint with the one in the marker. Only when the old
        # volume still holds PostgreSQL 16 data: else there is nothing that
        # could be newer than the copy.
        if [ -n "$_old_pg" ]; then
          ensure_image "$PG16_IMAGE" || {
            nm_err upgrade.sh "Cannot pull the PostgreSQL 16 image $PG16_IMAGE (NETMAPPER_PG16_IMAGE)."
            exit 1
          }
          _copy_state="$(nm_pg_copy_state "$PG_OLD_VOL" "$PG_NEW_VOL" "$PG16_IMAGE")"
          case "$_copy_state" in
            current | no-old) ;;
            stale)
              nm_err upgrade.sh "The copy in $PG_NEW_VOL is out of date: $PG_OLD_VOL changed after the copy."
              echo "  PostgreSQL 16 ran on $PG_OLD_VOL again, for example after a rollback." >&2
              echo "  Data written since then is only in $PG_OLD_VOL, so this copy is not used." >&2
              echo "  To copy the current data:" >&2
              echo "  1. Put the docker-compose.yml of $PREV_VERSION back. Run: docker compose up -d" >&2
              echo "  2. Check that the app shows your current data." >&2
              echo "  3. Remove the old copy: docker volume rm $PG_NEW_VOL" >&2
              echo "     (This also deletes data written on $NEW_VERSION before the rollback.)" >&2
              echo "  4. Put the new docker-compose.yml in place and run this again." >&2
              echo "  Nothing was changed. See docs/operations/upgrade.md." >&2
              exit 1
              ;;
            *)
              nm_err upgrade.sh "Cannot compare $PG_OLD_VOL with the copy in $PG_NEW_VOL ($_copy_state). Nothing was changed."
              exit 1
              ;;
          esac
        fi
        nm_log upgrade.sh "The database is already in $PG_NEW_VOL (PostgreSQL $NEW_PG_MAJOR, copied by an earlier run). $PG_OLD_VOL is not used."
      elif vol_sh "$PG_NEW_VOL" rw 'test -e "/var/lib/postgresql/$1"' "$PG_MARK_RUNNING"; then
        nm_log upgrade.sh "An earlier copy into $PG_NEW_VOL did not finish. Step 4 removes it and copies again."
        PG_MIGRATE=1
        PG_REDO=1
      elif [ -n "$_old_pg" ]; then
        nm_err upgrade.sh "Both $PG_OLD_VOL (PostgreSQL $_old_pg) and $PG_NEW_VOL exist, and upgrade.sh did not make $PG_NEW_VOL."
        echo "  Probably \"docker compose up\" ran with the new docker-compose.yml before" >&2
        echo "  upgrade.sh, and started a new, empty database in $PG_NEW_VOL." >&2
        echo "  Your data is still in $PG_OLD_VOL. If $PG_NEW_VOL holds nothing you need:" >&2
        echo "    docker compose down        (no -v)" >&2
        echo "    docker volume rm $PG_NEW_VOL" >&2
        echo "  Then put the docker-compose.yml of $PREV_VERSION back, start it with" >&2
        echo "  \"docker compose up -d\", and run this again with the new docker-compose.yml." >&2
        echo "  Nothing was changed." >&2
        exit 1
      fi
    elif [ -n "$_old_pg" ]; then
      if [ "$_old_pg" != "16" ]; then
        nm_err upgrade.sh "$PG_OLD_VOL holds PostgreSQL $_old_pg data. upgrade.sh moves PostgreSQL 16 data only."
        exit 1
      fi
      PG_MIGRATE=1
    fi
  fi
fi

if [ "$PG_MIGRATE" -eq 1 ]; then
  nm_log upgrade.sh "PostgreSQL $NEW_PG_MAJOR: step 4 copies the database from $PG_OLD_VOL (PostgreSQL 16) into $PG_NEW_VOL. $PG_OLD_VOL is kept, unchanged."
  ensure_image "$PG16_IMAGE" || {
    nm_err upgrade.sh "Cannot pull the PostgreSQL 16 image $PG16_IMAGE (NETMAPPER_PG16_IMAGE)."
    exit 1
  }
  if [ "$(image_env "$PG16_IMAGE" PG_MAJOR)" != "16" ]; then
    nm_err upgrade.sh "$PG16_IMAGE is not PostgreSQL 16 (NETMAPPER_PG16_IMAGE)."
    exit 1
  fi
  # Disk space. Refuse only when it is clearly too little; the numbers are
  # estimates. The new cluster needs about the size of the old data
  # directory (usually less: the restore writes compact tables and indexes),
  # plus 256 MB headroom. The temporary dump (plain SQL, no indexes) is
  # usually smaller than the data directory.
  _old_kb="$(vol_sh "$PG_OLD_VOL" ro 'du -sk /var/lib/postgresql | cut -f1')" || _old_kb=""
  _vol_free_kb="$(vol_sh "$PG_OLD_VOL" ro 'df -Pk /var/lib/postgresql' | awk 'NR == 2 { print $4 }')" || _vol_free_kb=""
  PG_DUMP_DIR="${NETMAPPER_BACKUP_DIR:-$NM_DIR/backups}"
  mkdir -p "$PG_DUMP_DIR" || { nm_err upgrade.sh "Cannot create $PG_DUMP_DIR."; exit 1; }
  _dump_free_kb="$(df -Pk "$PG_DUMP_DIR" | awk 'NR == 2 { print $4 }')" || _dump_free_kb=""
  case "$_old_kb$_vol_free_kb$_dump_free_kb" in
    '' | *[!0-9]*)
      nm_err upgrade.sh "Cannot measure the disk space (old data: '$_old_kb' KB, free for volumes: '$_vol_free_kb' KB, free in $PG_DUMP_DIR: '$_dump_free_kb' KB)."
      exit 1
      ;;
  esac
  _need_vol_kb=$(( _old_kb + 262144 ))
  nm_log upgrade.sh "Old data directory: $(( _old_kb / 1024 )) MB. Free for Docker volumes: $(( _vol_free_kb / 1024 )) MB. Free in $PG_DUMP_DIR: $(( _dump_free_kb / 1024 )) MB."
  if [ "$_vol_free_kb" -lt "$_need_vol_kb" ]; then
    nm_err upgrade.sh "Not enough disk space for the new database volume: need about $(( _need_vol_kb / 1024 )) MB, $(( _vol_free_kb / 1024 )) MB free. Nothing was changed."
    exit 1
  fi
  if [ "$_dump_free_kb" -lt "$_old_kb" ]; then
    nm_err upgrade.sh "Not enough disk space in $PG_DUMP_DIR for the temporary dump: need up to $(( _old_kb / 1024 )) MB, $(( _dump_free_kb / 1024 )) MB free. Set NETMAPPER_BACKUP_DIR to a larger disk. Nothing was changed."
    exit 1
  fi
fi

# Names of the temporary containers and socket volumes of step 4. Fixed,
# so a later run finds and removes what an interrupted run left.
PGM_OLD_C="${_project:-netmapper}-pgupgrade-old"
PGM_NEW_C="${_project:-netmapper}-pgupgrade-new"
PGM_SOCK_OLD="${_project:-netmapper}_pgupgrade_sock_old"
PGM_SOCK_NEW="${_project:-netmapper}_pgupgrade_sock_new"

pg_cleanup() {
  docker rm -f "$PGM_OLD_C" "$PGM_NEW_C" >/dev/null 2>&1 || true
  docker volume rm "$PGM_SOCK_OLD" "$PGM_SOCK_NEW" >/dev/null 2>&1 || true
  if [ -n "$PG_DUMP" ]; then
    rm -f "$PG_DUMP"
  fi
}

# pg_wait CONTAINER : wait until the server in CONTAINER accepts
# connections on its socket. Up to 120 seconds (crash recovery of an
# unclean shutdown can take a while).
pg_wait() {
  _w=0
  while [ "$_w" -lt 120 ]; do
    if [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" != "true" ]; then
      nm_err upgrade.sh "$1 stopped. Its last log lines:"
      docker logs --tail 20 "$1" >&2 2>&1 || true
      return 1
    fi
    if docker exec "$1" pg_isready -q -h /var/run/postgresql >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
    _w=$(( _w + 2 ))
  done
  nm_err upgrade.sh "$1 did not accept connections within 120 seconds."
  docker logs --tail 20 "$1" >&2 2>&1 || true
  return 1
}

# pg_counts CONTAINER : print "schema.table|rows" for every table of the
# NETMapper database, sorted. Uses psql's \gexec, so it needs no extension
# and no XML function. Only tables that hold rows (relkind 'r', partitions
# included) are counted, the same set as the COPY blocks of a pg_dump. A
# partitioned parent such as device_observation holds no rows itself:
# counting it too gave one table more than rollback.sh reads from a backup,
# and counted its rows twice.
pg_counts() {
  printf '%s\n' "SELECT format('SELECT %L, count(*) FROM ONLY %I.%I', n.nspname || '.' || c.relname, n.nspname, c.relname) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind = 'r' AND n.nspname <> 'information_schema' AND n.nspname !~ '^pg_' ORDER BY n.nspname, c.relname \\gexec" \
    | docker exec -i "$1" psql -X -q -A -t -v ON_ERROR_STOP=1 \
        -h /var/run/postgresql -U "$PG_SU" -d "$PG_DB"
}

# pg_migrate : step 4, the copy. Returns non-zero on any error; the caller
# cleans up and stops.
pg_migrate() {
  PG_SU="$(nm_env_get .env POSTGRES_USER)"
  PG_SU="${PG_SU:-postgres}"
  PG_DB="$(nm_env_get .env POSTGRES_DB)"
  PG_DB="${PG_DB:-netmapper}"
  _pg_pass="$(nm_env_get .env POSTGRES_PASSWORD)"
  if [ -z "$_pg_pass" ]; then
    nm_err upgrade.sh "POSTGRES_PASSWORD is empty in .env."
    return 1
  fi
  pg_cleanup

  # The database must not change while it is copied. nginx of the HTTPS
  # overlay keeps running; step 6 restarts it.
  nm_log upgrade.sh "Stopping backend, frontend and db ..."
  docker compose stop backend frontend db || return 1
  if [ -n "$(docker ps -q --filter "volume=$PG_OLD_VOL")" ]; then
    nm_err upgrade.sh "A running container still uses $PG_OLD_VOL: $(docker ps --format '{{.Names}}' --filter "volume=$PG_OLD_VOL" | tr '\n' ' ')"
    return 1
  fi

  if [ "$PG_REDO" -eq 1 ]; then
    nm_log upgrade.sh "Removing the unfinished $PG_NEW_VOL of an earlier run ..."
    _ids="$(docker ps -aq --filter "volume=$PG_NEW_VOL")"
    if [ -n "$_ids" ]; then
      # shellcheck disable=SC2086 # one id per word
      docker rm -f $_ids >/dev/null || return 1
    fi
    docker volume rm "$PG_NEW_VOL" >/dev/null || return 1
  fi

  # The db container of the new docker-compose.yml, not started. Docker
  # Compose creates the new volume with it, with its own labels.
  docker compose create db || return 1
  vol_exists "$PG_NEW_VOL" || {
    nm_err upgrade.sh "docker compose create db did not create $PG_NEW_VOL."
    return 1
  }
  # shellcheck disable=SC2016 # $1 is expanded by sh in the container
  vol_sh "$PG_NEW_VOL" rw 'touch "/var/lib/postgresql/$1"' "$PG_MARK_RUNNING" || return 1

  docker volume create "$PGM_SOCK_OLD" >/dev/null || return 1
  docker volume create "$PGM_SOCK_NEW" >/dev/null || return 1

  nm_log upgrade.sh "Starting PostgreSQL 16 on $PG_OLD_VOL (no network) ..."
  docker run -d --name "$PGM_OLD_C" --user 999:999 --network none \
    --read-only --tmpfs /tmp:uid=999,gid=999,mode=1777 \
    -v "${PG_OLD_VOL}:/var/lib/postgresql/data" \
    -v "${PGM_SOCK_OLD}:/var/run/postgresql" \
    "$PG16_IMAGE" >/dev/null || return 1
  pg_wait "$PGM_OLD_C" || return 1

  # A new, empty PostgreSQL 18 cluster, made by the entrypoint of the new
  # image like on a new install, with the same superuser and password. No
  # role scripts and no NETMapper database (an empty initdb.d, POSTGRES_DB
  # postgres): the dump brings the roles and the database.
  nm_log upgrade.sh "Creating a new PostgreSQL $NEW_PG_MAJOR cluster in $PG_NEW_VOL (no network) ..."
  (
    POSTGRES_USER="$PG_SU"
    POSTGRES_PASSWORD="$_pg_pass"
    POSTGRES_DB=postgres
    export POSTGRES_USER POSTGRES_PASSWORD POSTGRES_DB
    docker run -d --name "$PGM_NEW_C" --user 999:999 --network none \
      --read-only --tmpfs /tmp:uid=999,gid=999,mode=1777 \
      --tmpfs /docker-entrypoint-initdb.d \
      -e POSTGRES_USER -e POSTGRES_PASSWORD -e POSTGRES_DB \
      -v "${PG_NEW_VOL}:/var/lib/postgresql" \
      -v "${PGM_SOCK_NEW}:/var/run/postgresql" \
      "$NEW_DB_IMAGE" >/dev/null
  ) || return 1
  # The entrypoint runs a temporary server during the init; wait for the end
  # of the init first, then for the real server.
  _w=0
  until docker logs "$PGM_NEW_C" 2>&1 | grep -q 'PostgreSQL init process complete'; do
    if [ "$_w" -ge 120 ] || [ "$(docker inspect -f '{{.State.Running}}' "$PGM_NEW_C" 2>/dev/null)" != "true" ]; then
      nm_err upgrade.sh "The new PostgreSQL $NEW_PG_MAJOR cluster did not initialise. Its last log lines:"
      docker logs --tail 20 "$PGM_NEW_C" >&2 2>&1 || true
      return 1
    fi
    sleep 2
    _w=$(( _w + 2 ))
  done
  pg_wait "$PGM_NEW_C" || return 1

  _old_counts="$(pg_counts "$PGM_OLD_C")" || {
    nm_err upgrade.sh "Cannot count the rows in database $PG_DB of PostgreSQL 16."
    return 1
  }
  if [ -z "$_old_counts" ]; then
    nm_err upgrade.sh "Database $PG_DB in $PG_OLD_VOL has no tables. Check POSTGRES_DB in .env."
    return 1
  fi

  # The dump: pg_dumpall of PostgreSQL 18 against the old server, over the
  # socket (peer, as the superuser). Roles with their password hashes, and
  # every database. Owner-only file, removed after the copy.
  PG_DUMP="$PG_DUMP_DIR/netmapper-pg16-to-pg${NEW_PG_MAJOR}-$(date -u +%Y%m%d-%H%M%S).sql"
  nm_log upgrade.sh "Dumping PostgreSQL 16 (pg_dumpall) ..."
  (
    umask 077
    docker run --rm --user 999:999 --network none \
      -v "${PGM_SOCK_OLD}:/var/run/postgresql" \
      --entrypoint pg_dumpall "$NEW_DB_IMAGE" \
      -h /var/run/postgresql -U "$PG_SU" > "$PG_DUMP"
  ) || {
    nm_err upgrade.sh "pg_dumpall failed."
    return 1
  }

  # The restore stops at the first error. The new cluster already has the
  # superuser, so its CREATE ROLE line is left out; its ALTER ROLE line
  # (attributes and password hash) is kept.
  nm_log upgrade.sh "Restoring into PostgreSQL $NEW_PG_MAJOR ..."
  grep -v -x -F -e "CREATE ROLE $PG_SU;" -e "CREATE ROLE \"$PG_SU\";" "$PG_DUMP" \
    | docker run --rm -i --user 999:999 --network none \
        -v "${PGM_SOCK_NEW}:/var/run/postgresql" \
        --entrypoint psql "$NEW_DB_IMAGE" \
        -X -q -v ON_ERROR_STOP=1 -h /var/run/postgresql -U "$PG_SU" -d postgres \
        >/dev/null || {
    nm_err upgrade.sh "The restore into PostgreSQL $NEW_PG_MAJOR failed (see the psql error above)."
    return 1
  }

  # Check: every table, the same row count.
  _new_counts="$(pg_counts "$PGM_NEW_C")" || {
    nm_err upgrade.sh "Cannot count the rows in database $PG_DB of PostgreSQL $NEW_PG_MAJOR."
    return 1
  }
  if [ "$_old_counts" != "$_new_counts" ]; then
    nm_err upgrade.sh "The row counts differ between PostgreSQL 16 and $NEW_PG_MAJOR:"
    printf '%s\n' "$_old_counts" > "$PG_DUMP.old-counts"
    printf '%s\n' "$_new_counts" > "$PG_DUMP.new-counts"
    diff "$PG_DUMP.old-counts" "$PG_DUMP.new-counts" >&2 || true
    rm -f "$PG_DUMP.old-counts" "$PG_DUMP.new-counts"
    return 1
  fi
  _tables="$(printf '%s\n' "$_old_counts" | wc -l | tr -d ' ')"
  _rows="$(printf '%s\n' "$_old_counts" | awk -F'|' '{ s += $2 } END { print s + 0 }')"
  nm_log upgrade.sh "Checked: $_tables tables, $_rows rows, the same in both."

  # A restore brings no planner statistics; collect them now.
  docker exec "$PGM_NEW_C" vacuumdb -h /var/run/postgresql -U "$PG_SU" \
    --all --analyze-only --quiet || return 1

  # Clean shutdown of both servers (SIGINT, the stop signal of the images).
  docker stop -t 120 "$PGM_NEW_C" "$PGM_OLD_C" >/dev/null || return 1
  # The fingerprint of the old volume after the clean stop. A later run
  # compares it, so it notices when PostgreSQL 16 ran there again.
  _old_fp="$(nm_pg_fingerprint "$PG_OLD_VOL" "$PG16_IMAGE")"
  case "$_old_fp" in
    *";shut down")
      ;;
    *)
      nm_err upgrade.sh "Cannot read the fingerprint of $PG_OLD_VOL after the copy ('$_old_fp')."
      return 1
      ;;
  esac
  # shellcheck disable=SC2016 # $1 to $6 are expanded by sh in the container
  vol_sh "$PG_NEW_VOL" rw \
    'printf "Copied from %s (PostgreSQL 16) by upgrade.sh at %s\n%s %s\n" "$2" "$3" "$5" "$6" > "/var/lib/postgresql/$1" && rm -f "/var/lib/postgresql/$4"' \
    "$PG_MARK_DONE" "$PG_OLD_VOL" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$PG_MARK_RUNNING" \
    "$NM_PG_FP_LABEL" "$_old_fp" || return 1
  pg_cleanup
  PG_DUMP=""
  return 0
}

# The database that step 1 backs up must have users. A dump of an empty
# database is no way back: rollback.sh would restore it over the real data.
# Checked before anything changes. With the db stopped, backup.sh stops
# step 1 with its own message.
if [ "$ALLOW_EMPTY" -eq 0 ] && nm_service_running db; then
  # shellcheck disable=SC2016 # expanded by the shell in the container
  _users="$(docker compose exec -T db sh -c \
    'exec psql -X -q -A -t -U "${POSTGRES_OWNER_USER:-$POSTGRES_USER}" -d "$POSTGRES_DB" -c "SELECT count(*) FROM users"' \
    2>/dev/null | tr -d '[:space:]')" || _users=""
  case "$_users" in
    '' | *[!0-9]*)
      nm_err upgrade.sh "Cannot count the users in the database (no users table?)."
      echo "  An empty or new database is no way back, so step 1 does not back it up." >&2
      echo "  If the db started without your data, see docs/operations/upgrade.md." >&2
      echo "  If this database is really new and empty, run this again with --allow-empty." >&2
      echo "  Nothing was changed." >&2
      exit 1
      ;;
    0)
      nm_err upgrade.sh "The database has no users. A backup of it is no way back."
      echo "  An existing install with no users usually means the db started without" >&2
      echo "  its data (an empty database). Do not upgrade it. See docs/operations/upgrade.md." >&2
      echo "  If this database is really new and empty, run this again with --allow-empty." >&2
      echo "  Nothing was changed." >&2
      exit 1
      ;;
  esac
  nm_log upgrade.sh "The database has $_users users."
fi

# Step 1: Pre-upgrade backup.
STEP=1
nm_log upgrade.sh "Step $STEP - Pre-upgrade backup ..."
_backup_output="$("${SCRIPT_DIR}/backup.sh" 2>&1)" || die_at_step "$STEP" "backup.sh failed: $_backup_output"
# Extract the path from the "OK: <path> (<size>)" line.
BACKUP_PATH="$(echo "$_backup_output" | grep '^OK:' | awk '{print $2}')"
nm_log upgrade.sh "Backup: $_backup_output"
if [ -z "$BACKUP_PATH" ]; then
  die_at_step "$STEP" "Could not determine backup path from backup.sh output"
fi
# Keep the previous release pins next to the dump, and nothing else from
# .env: a copy of the encryption key next to every dump would turn each
# backup into a full key escrow. Rollback needs only these four values,
# because step 2 below changes only these four keys in .env. backup.sh
# prunes this file together with its dump. Owner-only, like the dump.
# NETMAPPER_POSTGRES_DIGEST may be empty (no own database image in use).
ENV_BACKUP="${BACKUP_PATH%.dump.gz}.env"
(
  umask 077
  {
    echo "# Release pins before the upgrade to $NEW_VERSION. Used by rollback.sh."
    printf 'NETMAPPER_VERSION=%s\n' "$PREV_VERSION"
    printf 'NETMAPPER_BACKEND_DIGEST=%s\n' "$PREV_BACKEND"
    printf 'NETMAPPER_FRONTEND_DIGEST=%s\n' "$PREV_FRONTEND"
    printf 'NETMAPPER_POSTGRES_DIGEST=%s\n' "$PREV_POSTGRES"
  } > "$ENV_BACKUP"
) || die_at_step "$STEP" "Could not write the previous pins to $ENV_BACKUP"
nm_log upgrade.sh "Previous release pins saved: $ENV_BACKUP"

# Step 2: New pins into .env.
STEP=2
nm_log upgrade.sh "Step $STEP - Writing the new release pins into .env ..."
nm_env_set .env NETMAPPER_VERSION "$NEW_VERSION"
nm_env_set .env NETMAPPER_BACKEND_DIGEST "$NEW_BACKEND"
nm_env_set .env NETMAPPER_FRONTEND_DIGEST "$NEW_FRONTEND"
if [ -n "$NEW_POSTGRES" ]; then
  nm_env_set .env NETMAPPER_POSTGRES_DIGEST "$NEW_POSTGRES"
fi

# Step 3: Pull new images.
STEP=3
nm_log upgrade.sh "Step $STEP - Pulling new images ..."
docker compose pull db backend frontend || die_at_step "$STEP" "docker compose pull failed"

# Step 4: Copy the database to the new PostgreSQL major version, only when
# the pre-flight above found PostgreSQL 16 data and no finished copy.
STEP=4
if [ "$PG_MIGRATE" -eq 1 ]; then
  nm_log upgrade.sh "Step $STEP - Copying the database from $PG_OLD_VOL (PostgreSQL 16) to $PG_NEW_VOL (PostgreSQL $NEW_PG_MAJOR) ..."
  trap 'pg_cleanup; exit 130' INT TERM
  if ! pg_migrate; then
    pg_cleanup
    trap - INT TERM
    die_at_step "$STEP" "the database copy failed"
  fi
  trap - INT TERM
  nm_log upgrade.sh "Database copied. $PG_OLD_VOL is kept, unchanged. Remove it only when $NEW_VERSION works for you: docker volume rm $PG_OLD_VOL"
else
  nm_log upgrade.sh "Step $STEP - No PostgreSQL major version change. Nothing to copy."
fi

# Step 5: Bring the db to the current docker-compose.yml, then apply the
# migrations with the new image. "up" recreates the db container only when
# its settings or image changed (for example after a new docker-compose.yml);
# otherwise it leaves it running. The image entrypoint runs alembic and then
# starts uvicorn with the remaining arguments, so the one-off container
# overrides the entrypoint and runs alembic alone.
STEP=5
nm_log upgrade.sh "Step $STEP - Updating the db container if needed, then applying database migrations ..."
docker compose up -d --wait --no-deps db \
  || die_at_step "$STEP" "the db container did not become healthy. Check: docker compose logs db"
docker compose run --rm --no-deps -T --entrypoint alembic backend upgrade heads \
  || die_at_step "$STEP" "alembic upgrade heads failed"

# Step 6: Restart backend and frontend (the db was handled in step 5).
STEP=6
nm_log upgrade.sh "Step $STEP - Restarting backend and frontend ..."
docker compose up -d --no-deps backend frontend || die_at_step "$STEP" "docker compose up failed"
nm_restart_tls_proxy upgrade.sh || die_at_step "$STEP" "restarting the nginx TLS proxy failed"

# Step 7: Health check.
STEP=7
nm_log upgrade.sh "Step $STEP - Health check ..."
nm_wait_ready upgrade.sh || die_at_step "$STEP" "/ready did not respond in time. Check: docker compose logs backend"

nm_log upgrade.sh "Upgrade OK: now on $NEW_VERSION. Pre-upgrade backup: $BACKUP_PATH"
if [ "$PG_MIGRATE" -eq 1 ]; then
  nm_log upgrade.sh "The PostgreSQL 16 volume $PG_OLD_VOL is kept as a second backup. To go back to $PREV_VERSION, see docs/operations/upgrade.md. Remove it when you no longer need it: docker volume rm $PG_OLD_VOL"
fi
