#!/bin/sh
# 05-netmapper-check-real-ip.sh - refuse to start with too wide a trusted
# proxy.
#
# The nginx image runs every executable *.sh in /docker-entrypoint.d/ before
# nginx starts, and stops the container when one fails. This one reads the
# set_real_ip_from lines of the operator drop-ins in /etc/nginx/netmapper.d/
# (docker-compose.yml writes NETMAPPER_TRUSTED_PROXY there). nginx then takes
# the client address from X-Forwarded-For of a request from such an address.
# Too wide a range lets any client forge its address, so these are refused:
# "*", 0.0.0.0 or :: (with any prefix), an IPv4 prefix shorter than /8 and an
# IPv6 prefix shorter than /16.
#
# NETMAPPER_REAL_IP_DIR changes the folder (used by the tests).

set -eu

# --- nm_check_trusted_ips (begin) ---
# nm_check_trusted_ips LIST: check a comma-separated list of IPs or CIDRs
# that a server trusts for X-Forwarded-For. Returns 1 and sets NM_BAD_ENTRY
# to the first entry that trusts too wide a range: "*", 0.0.0.0 or :: (with
# any prefix), an IPv4 prefix shorter than /8, an IPv6 prefix shorter than
# /16, or a prefix that is not a number. Returns 0 otherwise. POSIX sh.
# The same function is in backend/docker-entrypoint.sh.
nm_check_trusted_ips() {
  NM_BAD_ENTRY=""
  _nm_old_ifs=$IFS
  set -f
  IFS=','
  for _nm_entry in $1; do
    _nm_e=$(printf '%s' "$_nm_entry" | tr -d '[:space:]')
    [ -n "$_nm_e" ] || continue
    case "$_nm_e" in *'*'*) NM_BAD_ENTRY=$_nm_e; break ;; esac
    _nm_addr=${_nm_e%%/*}
    _nm_len=""
    [ "$_nm_addr" = "$_nm_e" ] || _nm_len=${_nm_e#*/}
    case "$_nm_addr" in
      *:*) _nm_min=16; _nm_rest=$(printf '%s' "$_nm_addr" | tr -d '0:') ;;
      *) _nm_min=8; _nm_rest=$(printf '%s' "$_nm_addr" | tr -d '0.') ;;
    esac
    if [ -z "$_nm_rest" ]; then NM_BAD_ENTRY=$_nm_e; break; fi
    if [ -n "$_nm_len" ] || [ "$_nm_addr" != "$_nm_e" ]; then
      case "$_nm_len" in ''|*[!0-9]*) NM_BAD_ENTRY=$_nm_e; break ;; esac
      if [ "$_nm_len" -lt "$_nm_min" ]; then NM_BAD_ENTRY=$_nm_e; break; fi
    fi
  done
  IFS=$_nm_old_ifs
  set +f
  [ -z "$NM_BAD_ENTRY" ]
}
# --- nm_check_trusted_ips (end) ---

dir="${NETMAPPER_REAL_IP_DIR:-/etc/nginx/netmapper.d}"
[ -d "$dir" ] || exit 0

# Every address after set_real_ip_from, one list, comma separated.
addrs=$(cat "$dir"/*.conf 2>/dev/null \
  | sed -n 's/^[[:space:]]*set_real_ip_from[[:space:]]\{1,\}\([^;]*\);.*$/\1/p' \
  | tr '\n' ',')

if ! nm_check_trusted_ips "$addrs"; then
  echo "$0: ERROR: set_real_ip_from '$NM_BAD_ENTRY' trusts too many addresses." >&2
  echo "$0: Not allowed: '*', 0.0.0.0, ::, an IPv4 prefix shorter than /8, an IPv6 prefix shorter than /16." >&2
  echo "$0: Set NETMAPPER_TRUSTED_PROXY to the address of your reverse proxy only." >&2
  exit 1
fi
