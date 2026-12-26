"""asyncssh adapter for switches with the ``legacy`` SSH profile.

paramiko 5 cannot talk to switches that only offer SHA-1 key exchange,
``ssh-rsa`` (SHA-1) or DSA host keys. asyncssh still implements them and
lets a caller enable them for one connection. This module opens such a
connection and gives the vendor scanners the small part of the netmiko
connection API they use:

* ``send_command(command, expect_string=None, read_timeout=None)``
* ``send_command_timing(command, delay_factor=1, read_timeout=None)``
* ``find_prompt()``, ``disconnect()``, ``is_alive()``

So a vendor scanner runs unchanged: ``ssh_host_keys.open_netmiko`` returns
a :class:`LegacySshConnection` instead of a netmiko connection when the
effective profile is ``legacy``. The scanner still sends its own paging
command (``no page``, ``terminal length 0`` and so on); the adapter also
answers a pager prompt with a space, in case paging stays on.

Supported netmiko device types: ``ssh_profiles.LEGACY_NETMIKO_TYPES``
(HP ProCurve and Aruba AOS-Switch, HP Comware, Cisco IOS, Extreme EXOS,
Juniper Junos). Each has a :class:`VendorSpec` with its prompt and pager.

Security rules kept here:

* The algorithms are added per connection (``ssh_profiles.
  legacy_algorithm_options``). No module or class state of asyncssh or
  paramiko changes, so every other connection keeps its own lists.
* Host key checking stays on. asyncssh gets empty trusted key lists (never
  ``known_hosts=None``), so it asks :meth:`_HostKeyClient.
  validate_host_public_key` for every key. That method checks the key
  against the same ``ssh_host_keys`` store and policy (accept-new or
  strict) as every netmiko and paramiko connection, before
  authentication. A refused device never receives the password.
* Every connection has a connect timeout, a login timeout and a timeout
  per command. The calling thread also waits at most that long.
* No user files: no ``~/.ssh/config``, no ``known_hosts`` file, no SSH
  agent, no default client keys, no GSS-API.
* Logs never contain the password, and never the algorithm lists.
  asyncssh's own negotiation error text names both sides' lists, so it is
  not passed on; the scan error is the fixed text of
  ``ssh_profiles.negotiation_error_message``.

asyncssh is asynchronous and the scanners are not. Each connection runs
its own event loop in a private daemon thread, so it works the same from a
scan worker thread, from the scheduler and from inside a running event
loop.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import logging
import re
import threading
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, Optional, Pattern, Tuple, TypeVar

from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException

from netmapper import ssh_profiles
from netmapper.exceptions import ScannerError, SshAlgorithmError
from netmapper.redaction import log_safe

logger = logging.getLogger(__name__)

T = TypeVar("T")

DEFAULT_CONNECT_TIMEOUT = 30.0
DEFAULT_COMMAND_TIMEOUT = 120.0
# Quiet time that ends a timing read (netmiko's send_command_timing
# default is 2 seconds times delay_factor).
TIMING_QUIET_SECONDS = 2.0
# Quiet time while reading the login banner.
BANNER_QUIET_SECONDS = 1.0
# Extra seconds the calling thread waits past the asyncio timeout, so the
# asyncio timeout (which raises a clear error) fires first.
THREAD_GRACE_SECONDS = 10.0
# A pager may stop a long table many times; never answer more than this
# per command.
MAX_PAGER_ANSWERS = 2000
TERM_TYPE = "vt100"
TERM_SIZE = (511, 200)

_ANSI_RE = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]"  # CSI sequences (cursor moves, colors)
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"  # OSC sequences
    r"|\x1b[()][A-Za-z0-9]"  # character set selection
    r"|\x1b[=>78DEMc]"  # single-character escapes
)
_BACKSPACE_RE = re.compile(r"[^\x08\n]\x08")
# ProCurve and some other old images stop after login with "Press any key
# to continue". Answered like a pager.
_ANY_KEY_RE = re.compile(r"press any key to continue[^\n]*", re.IGNORECASE)


def clean_output(text: str) -> str:
    """Remove terminal escape sequences, backspaces and carriage returns."""
    text = _ANSI_RE.sub("", text)
    while "\x08" in text:
        new = _BACKSPACE_RE.sub("", text)
        if new == text:
            new = text.replace("\x08", "")
        text = new
    text = text.replace("\r\n", "\n").replace("\n\r", "\n").replace("\r", "")
    return text


def _generic_prompt_pattern(prompt: str, terminators: str, prefix: str) -> Pattern:
    base = prompt.strip().rstrip(terminators).strip().lstrip(prefix)
    return re.compile(
        r"(?:^|\n)[^\n]*?"
        + re.escape(base)
        + r"[^\n]{0,64}?["
        + re.escape(terminators)
        + r"]\s*$"
    )


def _extreme_prompt_pattern(prompt: str, terminators: str, prefix: str) -> Pattern:
    """EXOS prompts count commands: ``* X450a-24t.12 # ``. Match any count."""
    value = prompt.strip().lstrip("*").strip().rstrip(terminators).strip()
    base = re.sub(r"\.\d+$", "", value)
    return re.compile(
        r"(?:^|\n)\*?\s*"
        + re.escape(base)
        + r"(?:\.\d+)?\s*["
        + re.escape(terminators)
        + r"]\s*$"
    )


@dataclass(frozen=True)
class VendorSpec:
    """Prompt and pager rules of one vendor CLI."""

    name: str
    # Characters a prompt ends with.
    terminators: str
    # Characters to drop from the front of the prompt (Comware "<sw>").
    prompt_prefix: str = ""
    # Vendor pager prompt, without an end anchor. When it ends the output
    # it is answered with a space; it is removed from the returned text.
    pager: Optional[Pattern] = None
    prompt_pattern: Callable[[str, str, str], Pattern] = field(
        default=_generic_prompt_pattern
    )


VENDOR_SPECS: Dict[str, VendorSpec] = {
    "hp_procurve": VendorSpec(
        name="HP ProCurve / Aruba AOS-Switch",
        terminators="#>",
        pager=re.compile(r"-- MORE --[^\n]*"),
    ),
    "hp_comware": VendorSpec(
        name="HP Comware",
        terminators=">]",
        prompt_prefix="<[",
        pager=re.compile(r"-{2,}\s*More\s*-{2,}"),
    ),
    "cisco_ios": VendorSpec(
        name="Cisco IOS",
        terminators="#>",
        pager=re.compile(r" ?--More-- ?"),
    ),
    "extreme": VendorSpec(
        name="Extreme EXOS",
        terminators="#>",
        pager=re.compile(r"Press <SPACE> to continue or <Q> to quit:"),
        prompt_pattern=_extreme_prompt_pattern,
    ),
    "juniper_junos": VendorSpec(
        name="Juniper Junos",
        terminators=">#%",
        pager=re.compile(r"---\(more[^)\n]*\)---"),
    ),
}


def supported_device_types() -> Tuple[str, ...]:
    """netmiko device types the adapter can drive."""
    return tuple(sorted(VENDOR_SPECS))


class _LegacyReadTimeout(NetmikoTimeoutException):
    """No prompt within the command timeout."""


def _client_factory(host: str, port: int, store: Any) -> Tuple[Callable[[], Any], Any]:
    """Return ``(factory, state)``: an ``asyncssh.SSHClient`` subclass whose
    ``validate_host_public_key`` checks the key against the host key store,
    and a state object whose ``refusal`` holds the HostKeyError when the
    store refused the key. Built here so this module imports without
    asyncssh."""
    import asyncssh  # noqa: PLC0415

    from netmapper.ssh_host_keys import HostKeyError, default_store  # noqa: PLC0415

    class _State:
        refusal: Optional[BaseException] = None

    state = _State()

    class HostKeyClient(asyncssh.SSHClient):
        def validate_host_public_key(
            self, host_: str, addr: str, port_: int, key: Any
        ) -> bool:
            checker = store or default_store()
            try:
                checker.check(host, port, key.get_algorithm(), key.public_data)
            except HostKeyError as exc:
                state.refusal = exc
                return False
            return True

    return HostKeyClient, state


@dataclass
class LegacyConnectSettings:
    """Everything one legacy connection needs. Built from netmiko params."""

    host: str
    port: int
    username: str
    password: Optional[str]
    device_type: str
    key_file: Optional[str] = None
    passphrase: Optional[str] = None
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT
    command_timeout: float = DEFAULT_COMMAND_TIMEOUT

    def __repr__(self) -> str:  # never show the password or passphrase
        return (
            f"LegacyConnectSettings(host={self.host!r}, port={self.port}, "
            f"username={self.username!r}, device_type={self.device_type!r})"
        )

    @classmethod
    def from_netmiko_params(cls, params: Dict[str, Any]) -> "LegacyConnectSettings":
        from netmapper.ssh_host_keys import normalize_port  # noqa: PLC0415

        device_type = str(params.get("device_type") or "").strip().lower()
        if device_type not in VENDOR_SPECS:
            raise ValueError(
                f"the legacy SSH profile does not support device type "
                f"{device_type!r}; supported: {', '.join(supported_device_types())}"
            )
        connect_timeout = float(
            params.get("conn_timeout")
            or params.get("timeout")
            or DEFAULT_CONNECT_TIMEOUT
        )
        key_file = params.get("key_file") if params.get("use_keys") else None
        return cls(
            host=str(params.get("host") or params.get("ip") or ""),
            port=normalize_port(params.get("port")),
            username=str(params.get("username") or ""),
            password=params.get("password"),
            device_type=device_type,
            key_file=key_file,
            passphrase=params.get("passphrase"),
            connect_timeout=connect_timeout,
            command_timeout=max(DEFAULT_COMMAND_TIMEOUT, connect_timeout),
        )


class _LoopThread:
    """A private event loop in a daemon thread, one per connection."""

    def __init__(self, name: str) -> None:
        self.loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run, name=name, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def run(self, coro: Awaitable[T], timeout: float) -> T:
        future = asyncio.run_coroutine_threadsafe(coro, self.loop)  # type: ignore[arg-type]
        try:
            return future.result(timeout + THREAD_GRACE_SECONDS)
        except concurrent.futures.TimeoutError as exc:
            future.cancel()
            raise NetmikoTimeoutException(
                "legacy SSH operation did not finish in time"
            ) from exc

    def close(self) -> None:
        if self.loop.is_closed():
            return
        self.loop.call_soon_threadsafe(self.loop.stop)
        self._thread.join(timeout=5)
        if not self._thread.is_alive():
            self.loop.close()


class LegacySshConnection:
    """A netmiko-like connection over asyncssh (see the module docstring)."""

    def __init__(self, settings: LegacyConnectSettings, store: Any = None) -> None:
        self.settings = settings
        self.spec = VENDOR_SPECS[settings.device_type]
        self.host = settings.host
        self.port = settings.port
        self.device_type = settings.device_type
        self.base_prompt = ""
        self.prompt = ""
        self._prompt_re: Optional[Pattern] = None
        self._store = store
        self._runner: Optional[_LoopThread] = None
        self._conn: Any = None
        self._process: Any = None

    # -- public, netmiko-like ------------------------------------------------

    def open(self) -> "LegacySshConnection":
        """Connect, log in, open a shell and find the prompt."""
        self._runner = _LoopThread(f"legacy-ssh-{self.host}")
        total = self.settings.connect_timeout * 3
        try:
            self._runner.run(self._open(), total)
        except BaseException:
            self.disconnect()
            raise
        return self

    def send_command(
        self,
        command_string: str,
        expect_string: Optional[str] = None,
        read_timeout: Optional[float] = None,
        **_ignored: Any,
    ) -> str:
        """Send a command and read until the prompt (or ``expect_string``)."""
        timeout = float(read_timeout or self.settings.command_timeout)
        pattern = re.compile(expect_string) if expect_string else None
        return self._call(self._send_command(command_string, pattern, timeout), timeout)

    def send_command_timing(
        self,
        command_string: str,
        delay_factor: float = 1.0,
        read_timeout: Optional[float] = None,
        last_read: Optional[float] = None,
        **_ignored: Any,
    ) -> str:
        """Send a command and read until the output stops for a while."""
        timeout = float(read_timeout or self.settings.command_timeout)
        quiet = max(
            TIMING_QUIET_SECONDS * float(delay_factor or 1.0), float(last_read or 0)
        )
        return self._call(
            self._send_command_timing(command_string, quiet, timeout), timeout
        )

    def find_prompt(self) -> str:
        return self.prompt

    def is_alive(self) -> bool:
        return self._conn is not None and self._process is not None

    def disconnect(self) -> None:
        """Close the shell, the connection and the private event loop."""
        runner = self._runner
        if runner is None:
            return
        try:
            if self._conn is not None:
                runner.run(self._close(), 5.0)
        except Exception:  # noqa: BLE001 - closing must not raise
            logger.debug("legacy SSH: close of %s failed", log_safe(self.host))
        finally:
            self._conn = None
            self._process = None
            runner.close()
            self._runner = None

    # -- internals ------------------------------------------------------------

    def _call(self, coro: Awaitable[T], timeout: float) -> T:
        if self._runner is None or self._process is None:
            close = getattr(coro, "close", None)
            if close is not None:
                close()
            raise ScannerError("legacy SSH connection is not open")
        return self._runner.run(coro, timeout)

    async def _open(self) -> None:
        import asyncssh  # noqa: PLC0415

        s = self.settings
        factory, state = _client_factory(s.host, s.port, self._store)
        options: Dict[str, Any] = dict(ssh_profiles.legacy_algorithm_options())
        if s.key_file:
            options["client_keys"] = [s.key_file]
            if s.passphrase:
                options["passphrase"] = s.passphrase
        else:
            options["client_keys"] = []
        logger.info(
            "legacy SSH: connecting to %s:%s with asyncssh (legacy SSH profile)",
            log_safe(s.host),
            s.port,
        )
        try:
            self._conn = await asyncssh.connect(
                s.host,
                s.port,
                username=s.username,
                password=s.password,
                client_factory=factory,
                # Empty lists, never None: asyncssh then asks the client's
                # validate_host_public_key for every key.
                known_hosts=((), (), ()),
                config=[],
                agent_path=None,
                gss_host=None,
                x509_trusted_certs=None,
                connect_timeout=s.connect_timeout,
                login_timeout=s.connect_timeout,
                **options,
            )
        except asyncssh.HostKeyNotVerifiable as exc:
            if state.refusal is not None:
                raise state.refusal from None
            raise ScannerError(
                f"SSH host key of {s.host}:{s.port} could not be verified. "
                "NETMapper did not log in."
            ) from exc
        except asyncssh.KeyExchangeFailed as exc:
            raise SshAlgorithmError(
                ssh_profiles.negotiation_error_message(
                    s.host, ssh_profiles.PROFILE_LEGACY
                )
            ) from exc
        except asyncssh.PermissionDenied as exc:
            raise NetmikoAuthenticationException(
                f"Authentication to {s.host}:{s.port} failed."
            ) from exc
        except (OSError, asyncio.TimeoutError, asyncssh.Error) as exc:
            # Only the type: asyncssh texts can name the algorithm lists.
            raise NetmikoTimeoutException(
                f"legacy SSH connection to {s.host}:{s.port} failed: "
                f"{type(exc).__name__}"
            ) from None

        self._process = await self._conn.create_process(
            term_type=TERM_TYPE,
            term_size=TERM_SIZE,
            encoding="utf-8",
            errors="replace",
        )
        await self._find_prompt(s.connect_timeout)

    async def _close(self) -> None:
        try:
            if self._process is not None:
                self._process.close()
        finally:
            if self._conn is not None:
                self._conn.close()
                try:
                    await asyncio.wait_for(self._conn.wait_closed(), 5.0)
                except Exception:  # noqa: BLE001 - closing must not raise
                    pass

    def _write(self, text: str) -> None:
        self._process.stdin.write(text)

    async def _read_chunk(self, timeout: float) -> str:
        """Data that arrives within ``timeout`` ("" when none). Raises
        NetmikoTimeoutException when the switch closed the session."""
        try:
            data = await asyncio.wait_for(self._process.stdout.read(65536), timeout)
        except asyncio.TimeoutError:
            return ""
        if data == "":
            raise NetmikoTimeoutException(
                f"legacy SSH session to {self.host} was closed by the switch"
            )
        return data

    def _pager_at_end(self, raw_tail: str) -> bool:
        tail = clean_output(raw_tail)[-200:].rstrip()
        for pager in (self.spec.pager, _ANY_KEY_RE):
            if pager is None:
                continue
            match = None
            for match in pager.finditer(tail):
                pass
            if match is not None and match.end() == len(tail):
                return True
        return False

    def _strip_pagers(self, text: str) -> str:
        if self.spec.pager is not None:
            text = self.spec.pager.sub("", text)
        return _ANY_KEY_RE.sub("", text)

    async def _read(
        self,
        *,
        timeout: float,
        pattern: Optional[Pattern] = None,
        quiet: Optional[float] = None,
    ) -> str:
        """Read until ``pattern`` matches the end of the output, or (with
        ``quiet``) until no data came for ``quiet`` seconds after some
        data. Answers pager prompts. Returns the cleaned text."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        raw = ""
        answered_at = 0
        answers = 0
        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                if quiet is not None:
                    return clean_output(raw)
                raise _LegacyReadTimeout(
                    f"legacy SSH: no prompt from {self.host} within "
                    f"{int(timeout)} seconds"
                )
            wait = min(remaining, quiet if quiet is not None else 1.0)
            chunk = await self._read_chunk(wait)
            if not chunk:
                if quiet is not None and raw:
                    return clean_output(raw)
                continue
            raw += chunk
            fresh = raw[answered_at:]
            if self._pager_at_end(fresh[-400:]) and answers < MAX_PAGER_ANSWERS:
                answers += 1
                answered_at = len(raw)
                self._write(" ")
                continue
            if pattern is not None:
                tail = clean_output(raw[-4096:])
                if pattern.search(tail):
                    return clean_output(raw)

    async def _find_prompt(self, timeout: float) -> None:
        """Read the banner, answer "press any key", then find the prompt."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        await self._read(timeout=min(timeout, 10.0), quiet=BANNER_QUIET_SECONDS)
        while loop.time() < deadline:
            self._write("\n")
            text = await self._read(
                timeout=max(1.0, min(5.0, deadline - loop.time())),
                quiet=BANNER_QUIET_SECONDS,
            )
            lines = [line for line in text.split("\n") if line.strip()]
            if lines:
                last = lines[-1].rstrip()
                if last and last[-1] in self.spec.terminators:
                    self.prompt = last.strip()
                    self._prompt_re = self.spec.prompt_pattern(
                        last, self.spec.terminators, self.spec.prompt_prefix
                    )
                    self.base_prompt = (
                        last.strip()
                        .rstrip(self.spec.terminators)
                        .strip()
                        .lstrip(self.spec.prompt_prefix)
                    )
                    return
        raise NetmikoTimeoutException(
            f"legacy SSH: no {self.spec.name} prompt from {self.host}"
        )

    def _strip(self, text: str, command: str) -> str:
        """Drop the echoed command line and the final prompt line."""
        text = self._strip_pagers(text)
        lines = text.split("\n")
        if lines and command.strip() and command.strip() in lines[0]:
            lines = lines[1:]
        if lines and self._prompt_re is not None:
            if self._prompt_re.search("\n" + lines[-1]):
                lines = lines[:-1]
        return "\n".join(lines).strip("\n")

    async def _send_command(
        self, command: str, pattern: Optional[Pattern], timeout: float
    ) -> str:
        self._write(command + "\n")
        text = await self._read(timeout=timeout, pattern=pattern or self._prompt_re)
        return self._strip(text, command)

    async def _send_command_timing(
        self, command: str, quiet: float, timeout: float
    ) -> str:
        self._write(command + "\n")
        text = await self._read(timeout=timeout, quiet=quiet)
        return self._strip(text, command)


def probe_host_key(host: str, port: int, timeout: float = 10.0) -> Any:
    """Fetch a device's host key with the legacy algorithms, without login.

    The key exchange runs with :func:`ssh_profiles.legacy_algorithm_options`;
    the client then refuses the key itself, so no user name or password is
    ever sent. Returns a ``ssh_host_keys.PresentedKey``.

    Raises TimeoutError when the device does not answer in time, OSError
    when the TCP connection fails, and ``paramiko.SSHException`` (the type
    the probe API already maps) for an SSH failure. The text never lists
    algorithms.
    """
    import asyncssh  # noqa: PLC0415
    import paramiko  # noqa: PLC0415

    from netmapper.ssh_host_keys import PresentedKey  # noqa: PLC0415

    captured: Dict[str, Any] = {}

    class _Capture(asyncssh.SSHClient):
        def validate_host_public_key(
            self, host_: str, addr: str, port_: int, key: Any
        ) -> bool:
            captured["key"] = PresentedKey.from_blob(
                key.get_algorithm(), key.public_data
            )
            return False  # stop here: never authenticate

    async def _run() -> None:
        try:
            conn = await asyncssh.connect(
                host,
                port,
                username="netmapper-probe",
                client_factory=_Capture,
                known_hosts=((), (), ()),
                config=[],
                agent_path=None,
                gss_host=None,
                x509_trusted_certs=None,
                client_keys=[],
                password=None,
                connect_timeout=timeout,
                login_timeout=timeout,
                **ssh_profiles.legacy_algorithm_options(),
            )
        except asyncssh.HostKeyNotVerifiable:
            return
        conn.close()  # pragma: no cover - the key is always refused

    runner = _LoopThread(f"legacy-ssh-probe-{host}")
    try:
        runner.run(asyncio.wait_for(_run(), timeout * 2), timeout * 2)
    except (asyncio.TimeoutError, NetmikoTimeoutException) as exc:
        raise TimeoutError(f"{host}:{port} did not answer in time") from exc
    except asyncssh.KeyExchangeFailed as exc:
        raise paramiko.SSHException(
            "no common algorithm, even with the legacy SSH profile"
        ) from exc
    except asyncssh.Error as exc:
        raise paramiko.SSHException(type(exc).__name__) from None
    finally:
        runner.close()
    if "key" not in captured:
        raise paramiko.SSHException("the device sent no host key")
    return captured["key"]


def open_legacy(params: Dict[str, Any], *, store: Any = None) -> LegacySshConnection:
    """Open a legacy connection from netmiko-style ``params``.

    Raises ValueError for a device type without a :class:`VendorSpec`,
    HostKeyError when the host key check refuses the device,
    SshAlgorithmError when no algorithm matches,
    NetmikoAuthenticationException for a wrong password, and
    NetmikoTimeoutException for other connection failures.
    """
    settings = LegacyConnectSettings.from_netmiko_params(params)
    return LegacySshConnection(settings, store=store).open()
