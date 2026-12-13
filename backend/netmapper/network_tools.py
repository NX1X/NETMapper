"""Network diagnostic tools: dns_lookup, ping, traceroute, port_scan, mtu_probe.

All wrappers use subprocess with a FIXED ARGUMENT LIST (never
``shell=True``) to prevent shell-injection attacks. Input validation is strict:
targets must match a hostname/IP regex, ports must be integer ranges, etc.

Security boundary: ``target`` reaches subprocess as a positional argument, never
interpolated into a shell string.  Any input that does not match the strict
validation regex is rejected before reaching subprocess.

Platform notes:
  - ``ping`` flags are Linux/macOS style (``-c N``, ``-W T``).
    On Windows, use ``-n N`` and ``-w T_MS``; callers in a Linux container
    (Docker) will use the Linux flags. Detection is done via ``sys.platform``.
  - ``traceroute`` is available on Linux/macOS; on Windows ``tracert`` is used.
  - ``mtu_probe`` uses ``ping -M do`` (Linux ``-M do`` / macOS ``-D``).
    Windows does not support path MTU discovery via ping; the call is
    skipped with a descriptive error dict.
"""

from __future__ import annotations

import asyncio
import logging
import re
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from typing import Any, Dict, Iterator, List, Optional

from netmapper import outbound

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Time and concurrency budget
# ---------------------------------------------------------------------------

# Upper bound for one tool call. Every subprocess timeout below is clamped so
# a single call cannot hold a worker thread for much longer than this.
MAX_CALL_SECONDS = 55
# At most this many resolvers per DNS lookup.
MAX_RESOLVERS = 5
# Per-probe wait used by traceroute (seconds).
_TRACEROUTE_MAX_WAIT = 5
# Per-probe timeout used by mtu_probe (seconds).
_MTU_PROBE_WAIT = 2
_MTU_PROBE_TIMEOUT = 4

# Concurrency: at most GLOBAL_TOOL_SLOTS tool calls run at the same time in
# the process, and at most PER_USER_TOOL_SLOTS per user.
GLOBAL_TOOL_SLOTS = 2
PER_USER_TOOL_SLOTS = 1


class ToolBusyError(RuntimeError):
    """Raised when the tool concurrency budget is used up."""


class _ToolGate:
    """Non-blocking counters for the global and per-user tool budget.

    A thread lock (not an asyncio primitive) so the gate works from request
    handlers, background tasks and worker threads alike, whichever event
    loop they run on.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active = 0
        self._per_user: Dict[Any, int] = {}

    def acquire(self, user_key: Any) -> None:
        with self._lock:
            if self._per_user.get(user_key, 0) >= PER_USER_TOOL_SLOTS:
                raise ToolBusyError(
                    "You already have a network tool running; wait for it to finish."
                )
            if self._active >= GLOBAL_TOOL_SLOTS:
                raise ToolBusyError(
                    "Too many network tools are running; try again shortly."
                )
            self._active += 1
            self._per_user[user_key] = self._per_user.get(user_key, 0) + 1

    def release(self, user_key: Any) -> None:
        with self._lock:
            count = self._per_user.get(user_key, 0)
            if count <= 1:
                self._per_user.pop(user_key, None)
            else:
                self._per_user[user_key] = count - 1
            if count > 0:
                self._active = max(0, self._active - 1)

    def reset(self) -> None:
        with self._lock:
            self._active = 0
            self._per_user.clear()


TOOL_GATE = _ToolGate()


@contextmanager
def tool_slot(user_key: Any) -> Iterator[None]:
    """Hold one tool slot for ``user_key``; raises ``ToolBusyError`` if none."""
    TOOL_GATE.acquire(user_key)
    try:
        yield
    finally:
        TOOL_GATE.release(user_key)


def resolve_target(target: str) -> str:
    """Validate ``target``, resolve it once and return the checked IP.

    Private (LAN) addresses are allowed: that is what the tools are for.
    Loopback, link-local, metadata addresses and the stack's own compose
    service names are refused with ``ValueError``
    (``outbound.OutboundBlockedError``). Callers pass the returned IP to the
    tool, so a later DNS answer cannot change the target. Blocking.
    """
    t = _validate_target(target)
    ips = outbound.resolve_and_check(t, allow_private=True, allow_loopback=False)
    return ips[0]


def _check_resolver(resolver_ip: str) -> str:
    r = resolver_ip.strip()
    if not _IP_RE.match(r):
        raise ValueError(f"resolver {r!r} is not a valid IP address")
    outbound.check_host(r, allow_private=True, allow_loopback=False)
    return r


def check_dns_request(name: str, resolvers_csv: Optional[str]) -> None:
    """Validate a DNS lookup request up front. Raises ``ValueError``.

    Same rules as ``dns_lookup``: a valid name, at most ``MAX_RESOLVERS``
    resolvers, each a plain IP that is not loopback, link-local or metadata.
    """
    _validate_target(name)
    if resolvers_csv:
        resolver_list = [r.strip() for r in str(resolvers_csv).split(",") if r.strip()]
        if len(resolver_list) > MAX_RESOLVERS:
            raise ValueError(f"at most {MAX_RESOLVERS} resolvers per lookup")
        for r in resolver_list:
            _check_resolver(r)


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

# Allow plain IPv4, IPv6 (minimal), and RFC-1123 hostnames.
# Reject anything with shell metacharacters, spaces, semicolons, etc.
_HOSTNAME_RE = re.compile(
    r"^(?:"
    # IPv4
    r"(?:\d{1,3}\.){3}\d{1,3}" r"|"
    # IPv6 (simplified - covers most forms)
    r"(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}" r"|"
    # Hostname: labels separated by dots, each label [a-zA-Z0-9-], max 253 chars
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?"
    r")$",
    re.ASCII,
)

# Resolver IPs: must be plain IPv4 or IPv6 addresses only (no hostnames).
_IP_RE = re.compile(
    r"^(?:"
    r"(?:\d{1,3}\.){3}\d{1,3}"
    r"|"
    r"(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}"
    r")$",
    re.ASCII,
)

# Port spec: comma-separated integers or ranges like "22,80,443" or "1-1024".
_PORT_SPEC_RE = re.compile(r"^[\d,\-]+$")

# Maximum ports per port_scan call (DoS guard).
_MAX_PORTS = 100
_DEFAULT_RESOLVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]


def _validate_target(target: str) -> str:
    """Validate and return a normalised target. Raises ValueError on bad input."""
    t = target.strip()
    if not t:
        raise ValueError("target must not be empty")
    if len(t) > 253:
        raise ValueError("target exceeds maximum length of 253 characters")
    if not _HOSTNAME_RE.match(t):
        raise ValueError(f"target {t!r} is not a valid hostname or IP address")
    return t


def _parse_ports(ports_str: str) -> List[int]:
    """Parse a port spec string into a deduplicated sorted list of integers.

    Accepts comma-separated integers and/or hyphen ranges, e.g. "22,80,443"
    or "1-1024" or "22,80,100-200". Raises ValueError on invalid input or if
    more than _MAX_PORTS unique ports would be produced.
    """
    if not _PORT_SPEC_RE.match(ports_str):
        raise ValueError(
            f"ports spec {ports_str!r} is invalid; use comma-separated integers or "
            "ranges like '22,80,443' or '22,80,100-200'"
        )
    result: set[int] = set()
    for part in ports_str.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if lo > hi:
                raise ValueError(f"invalid port range {part!r}")
            if hi - lo + 1 > _MAX_PORTS:
                raise ValueError(f"range {part!r} spans more than {_MAX_PORTS} ports")
            result.update(range(lo, hi + 1))
        else:
            result.add(int(part))
        if len(result) > _MAX_PORTS:
            raise ValueError(f"more than {_MAX_PORTS} unique ports requested")

    for p in result:
        if not (1 <= p <= 65535):
            raise ValueError(f"port {p} is out of range 1-65535")

    return sorted(result)


# ---------------------------------------------------------------------------
# DNS lookup
# ---------------------------------------------------------------------------


def dns_lookup(
    name: str,
    resolvers: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Resolve ``name`` against one or more DNS resolvers.

    Args:
        name: Hostname to resolve (validated).
        resolvers: List of resolver IP strings. Defaults to
            [1.1.1.1, 8.8.8.8, 9.9.9.9].

    Returns:
        List of dicts, one per resolver::

            [{"resolver": "1.1.1.1", "ip": "93.184.216.34",
              "latency_ms": 12, "error": None}, ...]
    """
    name = _validate_target(name)
    if resolvers is None:
        resolvers = _DEFAULT_RESOLVERS
    else:
        if len(resolvers) > MAX_RESOLVERS:
            raise ValueError(f"at most {MAX_RESOLVERS} resolvers per lookup")
        resolvers = [_check_resolver(r) for r in resolvers]

    # dig waits at most 5 s per resolver; the subprocess timeout adds a small
    # margin. With MAX_RESOLVERS resolvers the call stays under about 40 s.
    per_resolver_timeout = min(8, MAX_CALL_SECONDS // max(1, len(resolvers)))

    results: List[Dict[str, Any]] = []
    for resolver_ip in resolvers:
        resolver_ip = resolver_ip.strip()
        t0 = time.monotonic()
        try:
            # Use 'dig' when available for explicit resolver selection.
            # Fallback: socket.getaddrinfo cannot target a specific resolver.
            proc = subprocess.run(
                ["dig", "+short", "+time=5", "+tries=1", f"@{resolver_ip}", name, "A"],
                capture_output=True,
                text=True,
                timeout=per_resolver_timeout,
            )
            latency_ms = int((time.monotonic() - t0) * 1000)
            lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
            ip = lines[-1] if lines else None
            # dig returns error lines starting with ';' - treat empty result as error
            if ip and not ip.startswith(";"):
                results.append(
                    {
                        "resolver": resolver_ip,
                        "ip": ip,
                        "latency_ms": latency_ms,
                        "error": None,
                    }
                )
            else:
                results.append(
                    {
                        "resolver": resolver_ip,
                        "ip": None,
                        "latency_ms": latency_ms,
                        "error": "no answer",
                    }
                )
        except FileNotFoundError:
            # dig not available; fall back to socket
            latency_ms = int((time.monotonic() - t0) * 1000)
            try:
                import socket

                addrs = socket.getaddrinfo(name, None)
                ip = str(addrs[0][4][0]) if addrs else None
                results.append(
                    {
                        "resolver": "system",
                        "ip": ip,
                        "latency_ms": latency_ms,
                        "error": None,
                    }
                )
                break  # system resolver returns one result; skip remaining
            except Exception as exc:
                results.append(
                    {
                        "resolver": resolver_ip,
                        "ip": None,
                        "latency_ms": latency_ms,
                        "error": str(exc),
                    }
                )
        except subprocess.TimeoutExpired:
            latency_ms = int((time.monotonic() - t0) * 1000)
            results.append(
                {
                    "resolver": resolver_ip,
                    "ip": None,
                    "latency_ms": latency_ms,
                    "error": "timeout",
                }
            )
        except Exception as exc:
            latency_ms = int((time.monotonic() - t0) * 1000)
            results.append(
                {
                    "resolver": resolver_ip,
                    "ip": None,
                    "latency_ms": latency_ms,
                    "error": str(exc),
                }
            )
    return results


# ---------------------------------------------------------------------------
# Ping
# ---------------------------------------------------------------------------


def ping(
    target: str,
    count: int = 4,
    timeout: int = 5,
) -> Dict[str, Any]:
    """ICMP ping a target.

    Args:
        target: Hostname or IP (validated).
        count: Number of ICMP echo requests (1-20, capped).
        timeout: Per-packet timeout in seconds (1-30, capped).

    Returns:
        Dict with keys: target, sent, received, avg_ms, min_ms, max_ms,
        loss_percent, error (None on success).
    """
    target = _validate_target(target)
    count = max(1, min(count, 20))
    timeout = max(1, min(timeout, 30))

    is_windows = sys.platform.startswith("win")

    if is_windows:
        cmd = ["ping", "-n", str(count), "-w", str(timeout * 1000), target]
    elif sys.platform.startswith("linux"):
        # -w: overall deadline, so ping itself stops and still prints the
        # summary before the subprocess timeout would cut it off.
        deadline = max(1, min(count * timeout, MAX_CALL_SECONDS - 5))
        cmd = [
            "ping",
            "-c",
            str(count),
            "-W",
            str(timeout),
            "-w",
            str(deadline),
            target,
        ]
    else:
        cmd = ["ping", "-c", str(count), "-W", str(timeout), target]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=min(timeout * count + 10, MAX_CALL_SECONDS),
        )
        output = proc.stdout + proc.stderr

        # Parse results from ping output (Linux/macOS format).
        received = 0
        avg_ms: Optional[float] = None
        min_ms: Optional[float] = None
        max_ms: Optional[float] = None

        # "3 packets transmitted, 3 received" (Linux)
        m = re.search(r"(\d+) packets transmitted,\s*(\d+) received", output)
        if m:
            sent_n, recv_n = int(m.group(1)), int(m.group(2))
            received = recv_n
        else:
            # Windows: "Packets: Sent = 4, Received = 3"
            m_win = re.search(r"Sent\s*=\s*(\d+),\s*Received\s*=\s*(\d+)", output)
            if m_win:
                sent_n, recv_n = int(m_win.group(1)), int(m_win.group(2))
                received = recv_n
            else:
                sent_n = count

        # "rtt min/avg/max/mdev = 0.123/0.234/0.345/0.056 ms" (Linux)
        m_rtt = re.search(r"rtt min/avg/max/mdev = ([\d.]+)/([\d.]+)/([\d.]+)", output)
        if m_rtt:
            min_ms = float(m_rtt.group(1))
            avg_ms = float(m_rtt.group(2))
            max_ms = float(m_rtt.group(3))
        else:
            # macOS: "round-trip min/avg/max/stddev = ..."
            m_mac = re.search(
                r"round-trip min/avg/max/stddev = ([\d.]+)/([\d.]+)/([\d.]+)", output
            )
            if m_mac:
                min_ms = float(m_mac.group(1))
                avg_ms = float(m_mac.group(2))
                max_ms = float(m_mac.group(3))
            else:
                # Windows: "Average = Xms"
                m_win_rtt = re.search(r"Average\s*=\s*(\d+)ms", output)
                if m_win_rtt:
                    avg_ms = float(m_win_rtt.group(1))

        loss = 0.0 if sent_n == 0 else round((sent_n - received) / sent_n * 100, 1)

        return {
            "target": target,
            "sent": sent_n,
            "received": received,
            "avg_ms": avg_ms,
            "min_ms": min_ms,
            "max_ms": max_ms,
            "loss_percent": loss,
            "error": None if proc.returncode == 0 else f"exit code {proc.returncode}",
        }

    except subprocess.TimeoutExpired:
        return {
            "target": target,
            "sent": count,
            "received": 0,
            "avg_ms": None,
            "min_ms": None,
            "max_ms": None,
            "loss_percent": 100.0,
            "error": "timeout",
        }
    except FileNotFoundError:
        return {
            "target": target,
            "sent": 0,
            "received": 0,
            "avg_ms": None,
            "min_ms": None,
            "max_ms": None,
            "loss_percent": 100.0,
            "error": "ping command not found",
        }


# ---------------------------------------------------------------------------
# Traceroute
# ---------------------------------------------------------------------------


def _parse_traceroute(output: str) -> List[Dict[str, Any]]:
    """Parse traceroute / tracert output into hop dicts."""
    hops: List[Dict[str, Any]] = []
    for line in output.splitlines():
        # Linux/macOS: " 1  192.168.1.1  1.234 ms ..."
        m = re.match(
            r"^\s*(\d+)\s+(?:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})|(\*))",
            line,
        )
        if m:
            hop_n = int(m.group(1))
            ip = m.group(2)
            latency_ms: Optional[float] = None
            lat_m = re.search(r"([\d.]+)\s+ms", line)
            if lat_m:
                latency_ms = float(lat_m.group(1))
            hops.append({"hop": hop_n, "ip": ip, "latency_ms": latency_ms})
    return hops


def traceroute(
    target: str,
    max_hops: int = 20,
    timeout: int = 5,
) -> List[Dict[str, Any]]:
    """Traceroute to a target.

    Args:
        target: Hostname or IP (validated).
        max_hops: Maximum number of hops (1-30, capped).
        timeout: Per-hop wait in seconds (1-5, capped). The whole run stops
            after ``MAX_CALL_SECONDS``; hops seen by then are returned.

    Returns:
        List of dicts, one per hop::

            [{"hop": 1, "ip": "192.168.1.1", "latency_ms": 1.2},
             {"hop": 2, "ip": None, "latency_ms": None}, ...]
    """
    target = _validate_target(target)
    max_hops = max(1, min(max_hops, 30))
    # Per-probe wait is capped; the whole run is capped by MAX_CALL_SECONDS.
    timeout = max(1, min(timeout, _TRACEROUTE_MAX_WAIT))

    is_windows = sys.platform.startswith("win")

    if is_windows:
        cmd = ["tracert", "-d", "-h", str(max_hops), "-w", str(timeout * 1000), target]
    else:
        # -q 1: one probe per hop instead of three.
        cmd = [
            "traceroute",
            "-n",
            "-q",
            "1",
            "-m",
            str(max_hops),
            "-w",
            str(timeout),
            target,
        ]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=min(timeout * max_hops + 15, MAX_CALL_SECONDS),
        )
        return _parse_traceroute(proc.stdout)

    except subprocess.TimeoutExpired as exc:
        # Return the hops seen before the deadline when there are any.
        raw = exc.stdout
        partial = (
            raw.decode("utf-8", "replace") if isinstance(raw, bytes) else (raw or "")
        )
        hops = _parse_traceroute(partial)
        if hops:
            return hops
        return [{"hop": 0, "ip": None, "latency_ms": None, "error": "timeout"}]
    except FileNotFoundError:
        cmd_name = "tracert" if is_windows else "traceroute"
        return [
            {
                "hop": 0,
                "ip": None,
                "latency_ms": None,
                "error": f"{cmd_name} command not found",
            }
        ]


# ---------------------------------------------------------------------------
# Port scan (async, socket connect)
# ---------------------------------------------------------------------------


async def _probe_port(
    target: str,
    port: int,
    timeout: float = 3.0,
) -> Dict[str, Any]:
    """Async TCP connect probe to a single port."""
    t0 = time.monotonic()
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(target, port),
            timeout=timeout,
        )
        latency_ms = int((time.monotonic() - t0) * 1000)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:  # noqa: BLE001
            pass
        return {"port": port, "status": "open", "latency_ms": latency_ms}
    except asyncio.TimeoutError:
        latency_ms = int((time.monotonic() - t0) * 1000)
        return {"port": port, "status": "filtered", "latency_ms": latency_ms}
    except (ConnectionRefusedError, OSError):
        latency_ms = int((time.monotonic() - t0) * 1000)
        return {"port": port, "status": "closed", "latency_ms": latency_ms}


async def _port_scan_async(
    target: str,
    ports: List[int],
    timeout: float = 3.0,
) -> List[Dict[str, Any]]:
    """Async TCP port scan (internal)."""
    tasks = [_probe_port(target, p, timeout) for p in ports]
    results = await asyncio.gather(*tasks)
    return list(results)


def port_scan(
    target: str,
    ports: str = "22,80,443",
    timeout: float = 3.0,
) -> List[Dict[str, Any]]:
    """TCP connect port scan.

    Args:
        target: Hostname or IP (validated).
        ports: Port spec string (e.g. "22,80,443" or "1-1024").
               Max 100 ports per call.
        timeout: Per-port connect timeout in seconds.

    Returns:
        List of dicts: [{"port": 22, "status": "open", "latency_ms": 5}, ...]
        ``status`` is one of "open", "closed", "filtered".
    """
    target = _validate_target(target)
    port_list = _parse_ports(ports)
    timeout = max(0.1, min(timeout, 30.0))

    return asyncio.run(_port_scan_async(target, port_list, timeout))


# ---------------------------------------------------------------------------
# MTU probe
# ---------------------------------------------------------------------------


def mtu_probe(
    target: str,
    max_size: int = 1500,
) -> Dict[str, Any]:
    """Estimate the path MTU to ``target`` using binary-search ICMP fragmentation.

    Uses ``ping -M do -s SIZE`` (Linux) / ``ping -D -s SIZE`` (macOS) to send
    a single ICMP echo with the DF bit set. Binary-searches between 576 and
    ``max_size`` to find the largest packet that passes without fragmentation.

    Windows does not support ``-M do`` / ``-D``; returns an error dict.

    Args:
        target: Hostname or IP (validated).
        max_size: Upper bound of MTU search (default 1500, capped to 9000
                  for jumbo-frame networks).

    Returns:
        Dict with keys: target, path_mtu (int or None), fragments (bool),
        error (None on success).
    """
    target = _validate_target(target)
    max_size = max(576, min(max_size, 9000))

    if sys.platform.startswith("win"):
        return {
            "target": target,
            "path_mtu": None,
            "fragments": False,
            "error": "mtu_probe is not supported on Windows",
        }

    is_macos = sys.platform.startswith("darwin")

    wait = str(_MTU_PROBE_WAIT)

    def _probe(size: int) -> bool:
        """Return True if a packet of this size passes without fragmentation."""
        if is_macos:
            cmd = ["ping", "-D", "-c", "1", "-W", wait, "-s", str(size), target]
        else:
            cmd = ["ping", "-M", "do", "-c", "1", "-W", wait, "-s", str(size), target]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=_MTU_PROBE_TIMEOUT,
            )
            return proc.returncode == 0
        except subprocess.TimeoutExpired:
            return False
        except FileNotFoundError:
            return False

    # Binary search: lo <= path_mtu < hi. Stop at the call deadline; at most
    # 14 probes are needed for the 576-9000 range.
    deadline = time.monotonic() + MAX_CALL_SECONDS - _MTU_PROBE_TIMEOUT
    lo, hi = 576, max_size + 1
    found = False
    timed_out = False
    while lo < hi:
        if time.monotonic() > deadline:
            timed_out = True
            break
        mid = (lo + hi) // 2
        if _probe(mid):
            lo = mid + 1
            found = True
        else:
            hi = mid

    path_mtu = lo - 1 if found else None

    return {
        "target": target,
        "path_mtu": path_mtu,
        "fragments": path_mtu is not None and path_mtu < max_size,
        "error": "timeout" if timed_out else None,
    }
