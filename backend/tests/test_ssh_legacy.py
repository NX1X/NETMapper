"""Legacy SSH profile: the asyncssh adapter against an in-process server.

The test server (asyncssh, in its own event loop thread) offers ONLY
legacy algorithms: diffie-hellman-group1-sha1 key exchange, an ssh-dss
host key, aes128-cbc and hmac-sha1. It plays a small vendor CLI (prompt,
echo, pager, "Press any key to continue").

* The legacy options really add the SHA-1 key exchange, ssh-rsa / ssh-dss
  host keys, CBC ciphers and hmac-sha1, per connection.
* A client with asyncssh's defaults cannot connect to the test server, so
  the test server proves the legacy algorithms are in use.
* The host key goes through the host key store before login; a refusal
  raises HostKeyError and the server never sees a password.
* The adapter finds the prompt, answers pagers and strips echo and prompt
  for each supported vendor, and the vendor scanners run unchanged on it.
* Timeouts, wrong passwords and algorithm mismatches map to the errors the
  scanners already handle, without algorithm lists in the message.
"""

from __future__ import annotations

import asyncio
import importlib
import threading
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional
from unittest.mock import MagicMock, patch

import asyncssh
import pytest
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException

from netmapper import ssh_host_keys as hk
from netmapper import ssh_legacy as sl
from netmapper import ssh_profiles as sp
from netmapper.exceptions import SshAlgorithmError

USER = "admin"
PASSWORD = "s3cret-pw"

LEGACY_ONLY = {
    "kex_algs": ["diffie-hellman-group1-sha1"],
    "encryption_algs": ["aes128-cbc"],
    "mac_algs": ["hmac-sha1"],
}


# ---------------------------------------------------------------------------
# Fake vendor CLI
# ---------------------------------------------------------------------------


@dataclass
class FakeCli:
    prompt: Callable[[int], str]
    responses: Dict[str, str] = field(default_factory=dict)
    banner: str = ""
    any_key: bool = False
    pager: Optional[str] = None
    page_lines: int = 3
    silent: bool = False  # never send a prompt (timeout test)
    received: List[str] = field(default_factory=list)


@dataclass
class ServerState:
    cli: FakeCli
    password_attempts: int = 0


class _Server(asyncssh.SSHServer):
    def __init__(self, state: ServerState) -> None:
        self._state = state

    def begin_auth(self, username: str) -> bool:
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        self._state.password_attempts += 1
        return username == USER and password == PASSWORD


async def _cli(process, state: ServerState) -> None:
    cli = state.cli
    out = process.stdout
    if cli.silent:
        await asyncio.sleep(30)
        return
    if cli.banner:
        out.write(cli.banner.replace("\n", "\r\n"))
    if cli.any_key:
        out.write("\r\nPress any key to continue")
        await process.stdin.read(1)
        out.write("\x1b[2J\x1b[1;1H")
    count = 1
    out.write("\r\n" + cli.prompt(count))
    try:
        while True:
            line = await process.stdin.readline()
            if not line:
                break
            cmd = line.strip()
            cli.received.append(cmd)
            out.write(cmd + "\r\n")
            if cmd:
                count += 1
            text = cli.responses.get(cmd, "")
            lines = text.split("\n") if text else []
            if cli.pager and len(lines) > cli.page_lines:
                first, rest = lines[: cli.page_lines], lines[cli.page_lines :]
                out.write("\r\n".join(first) + "\r\n" + cli.pager)
                await process.stdin.read(1)
                out.write("\r" + " " * len(cli.pager) + "\r")
                lines = rest
            body = "\r\n".join(lines)
            out.write(body + ("\r\n" if body else "") + cli.prompt(count))
    except (asyncssh.BreakReceived, asyncssh.TerminalSizeChanged):
        pass
    process.exit(0)


class LegacyServer:
    """An asyncssh server in its own loop thread."""

    def __init__(self, cli: FakeCli, server_algs: Optional[dict] = None) -> None:
        self.state = ServerState(cli=cli)
        self.host_key = asyncssh.generate_private_key("ssh-dss")
        self._algs = LEGACY_ONLY if server_algs is None else server_algs
        self.loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self._thread.start()
        self._server = asyncio.run_coroutine_threadsafe(
            self._start(), self.loop
        ).result(10)
        self.port = self._server.sockets[0].getsockname()[1]

    async def _start(self):
        state = self.state
        return await asyncssh.create_server(
            lambda: _Server(state),
            "127.0.0.1",
            0,
            server_host_keys=[self.host_key],
            process_factory=lambda proc: _cli(proc, state),
            line_editor=False,
            **self._algs,
        )

    @property
    def host_key_blob(self) -> bytes:
        return self.host_key.public_data

    def close(self) -> None:
        async def _stop():
            self._server.close()
            await self._server.wait_closed()

        try:
            asyncio.run_coroutine_threadsafe(_stop(), self.loop).result(5)
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self._thread.join(5)


class RecordingStore:
    """Stand-in for HostKeyStore: records checks, optionally refuses."""

    def __init__(self, refuse: bool = False) -> None:
        self.calls: List[tuple] = []
        self.refuse = refuse

    def check(self, host, port, key_type, blob):
        self.calls.append((host, port, key_type, blob))
        if self.refuse:
            raise hk.HostKeyChangedError(
                "changed", host=host, port=port, key_type=key_type
            )
        return hk.OUTCOME_MATCHED


@pytest.fixture(autouse=True)
def _fast_quiet(monkeypatch):
    monkeypatch.setattr(sl, "BANNER_QUIET_SECONDS", 0.3)
    monkeypatch.setattr(sl, "TIMING_QUIET_SECONDS", 0.4)


def _servers():
    created: List[LegacyServer] = []

    def make(cli: FakeCli, server_algs: Optional[dict] = None) -> LegacyServer:
        server = LegacyServer(cli, server_algs)
        created.append(server)
        return server

    return created, make


@pytest.fixture
def server_factory():
    created, make = _servers()
    yield make
    for server in created:
        server.close()


def _settings(port: int, device_type: str, timeout: float = 10.0):
    return sl.LegacyConnectSettings(
        host="127.0.0.1",
        port=port,
        username=USER,
        password=PASSWORD,
        device_type=device_type,
        connect_timeout=timeout,
        command_timeout=timeout,
    )


def _procurve_cli(**extra) -> FakeCli:
    return FakeCli(
        prompt=lambda _n: "HP-2510# ",
        any_key=True,
        banner="ProCurve J9019A Switch 2510-24\nSoftware revision Q.10.01\n",
        pager="-- MORE --, next page: Space, next line: Enter, quit: Control-C",
        responses={
            "no page": "",
            "show mac-address": (
                " Status and Counters - Port Address Table\n"
                "\n"
                "  MAC Address   Located on Port\n"
                "  ------------- ---------------\n"
                "  001122-334455 1\n"
                "  aabbcc-ddeeff 2\n"
                "  0a0b0c-0d0e0f 3"
            ),
            "show arp": (
                " IP ARP table\n"
                "\n"
                "  IP Address       MAC Address       Type    Port\n"
                "  ---------------  ----------------- ------- ----\n"
                "  192.168.1.10     001122-334455     dynamic 1"
            ),
        },
        **extra,
    )


# ---------------------------------------------------------------------------
# Algorithm lists
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestLegacyAlgorithms:
    def test_options_use_plus_syntax(self):
        opts = sp.legacy_algorithm_options()
        assert opts == {
            "kex_algs": "+diffie-hellman-group1-sha1,diffie-hellman-group14-sha1,"
            "diffie-hellman-group-exchange-sha1",
            "server_host_key_algs": "+ssh-rsa,ssh-dss",
            "encryption_algs": "+aes128-cbc,aes192-cbc,aes256-cbc,3des-cbc",
            "mac_algs": "+hmac-sha1,hmac-sha1-96",
        }

    def test_effective_lists_add_legacy_to_defaults(self):
        options = asyncssh.SSHClientConnectionOptions(
            known_hosts=None, config=[], **sp.legacy_algorithm_options()
        )
        kex = [a.decode() for a in options.kex_algs]
        enc = [a.decode() for a in options.encryption_algs]
        mac = [a.decode() for a in options.mac_algs]
        for name in sp.LEGACY_KEX_ALGS:
            assert name in kex
        for name in sp.LEGACY_ENCRYPTION_ALGS:
            assert name in enc
        for name in sp.LEGACY_MAC_ALGS:
            assert name in mac
        # The modern defaults stay first: a modern switch still negotiates
        # a modern algorithm.
        assert kex.index("curve25519-sha256") < kex.index("diffie-hellman-group1-sha1")
        assert enc.index("aes128-ctr") < enc.index("aes128-cbc")

    def test_defaults_alone_lack_the_legacy_algorithms(self):
        options = asyncssh.SSHClientConnectionOptions(known_hosts=None, config=[])
        kex = [a.decode() for a in options.kex_algs]
        enc = [a.decode() for a in options.encryption_algs]
        assert "diffie-hellman-group1-sha1" not in kex
        assert "aes128-cbc" not in enc

    def test_no_global_state_changes(self):
        before = asyncssh.SSHClientConnectionOptions(known_hosts=None, config=[])
        asyncssh.SSHClientConnectionOptions(
            known_hosts=None, config=[], **sp.legacy_algorithm_options()
        )
        after = asyncssh.SSHClientConnectionOptions(known_hosts=None, config=[])
        assert list(before.kex_algs) == list(after.kex_algs)
        assert list(before.encryption_algs) == list(after.encryption_algs)

    def test_strict_and_compat_unchanged(self):
        params = {"device_type": "cisco_ios", "host": "10.0.0.1"}
        assert sp.apply_profile(params, "compat") == params
        strict = sp.apply_profile(params, "strict")
        assert strict["disabled_algorithms"] == sp.strict_disabled_algorithms()

    def test_apply_profile_refuses_legacy(self):
        with pytest.raises(ValueError):
            sp.apply_profile({"device_type": "cisco_ios"}, "legacy")

    def test_adapter_vendors_match_profile_table(self):
        assert sp.LEGACY_NETMIKO_TYPES == frozenset(sl.VENDOR_SPECS)


# ---------------------------------------------------------------------------
# Connection against the legacy-only server
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestLegacyConnection:
    def test_default_client_cannot_connect(self, server_factory):
        server = server_factory(_procurve_cli())

        async def _try():
            async with asyncssh.connect(
                "127.0.0.1",
                server.port,
                username=USER,
                password=PASSWORD,
                known_hosts=None,
                config=[],
                client_keys=[],
                agent_path=None,
                connect_timeout=5,
            ):
                pass

        # Usually KeyExchangeFailed; under load the server may drop the
        # connection first (ConnectionLost). Either way no session opens.
        with pytest.raises((asyncssh.KeyExchangeFailed, asyncssh.ConnectionLost)):
            asyncio.run(_try())

    def test_procurve_session(self, server_factory):
        server = server_factory(_procurve_cli())
        store = RecordingStore()
        conn = sl.LegacySshConnection(_settings(server.port, "hp_procurve"), store)
        conn.open()
        try:
            assert conn.find_prompt() == "HP-2510#"
            assert conn.send_command("no page") == ""
            out = conn.send_command("show mac-address")
            assert "001122-334455" in out
            assert "0a0b0c-0d0e0f" in out  # after the pager
            assert "MORE" not in out
            assert "HP-2510#" not in out
            assert not out.startswith("show mac-address")
            assert "\x1b" not in out and "\r" not in out
        finally:
            conn.disconnect()
        assert store.calls == [
            ("127.0.0.1", server.port, "ssh-dss", server.host_key_blob)
        ]
        assert "show mac-address" in server.state.cli.received
        assert conn.is_alive() is False

    def test_host_key_refused_before_login(self, server_factory):
        server = server_factory(_procurve_cli())
        store = RecordingStore(refuse=True)
        conn = sl.LegacySshConnection(_settings(server.port, "hp_procurve"), store)
        with pytest.raises(hk.HostKeyChangedError):
            conn.open()
        assert server.state.password_attempts == 0

    def test_real_store_accept_new_then_strict(self, server_factory, tmp_path):
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker

        from netmapper.database import create_all_for_sqlite_tests

        engine = create_engine(
            f"sqlite:///{tmp_path / 'keys.db'}",
            connect_args={"check_same_thread": False},
        )
        create_all_for_sqlite_tests(bind=engine)
        factory = sessionmaker(bind=engine, expire_on_commit=False)
        server = server_factory(_procurve_cli())

        # strict policy and no trusted key: refused, stored as pending.
        strict = hk.HostKeyStore(session_factory=factory, policy=lambda: "strict")
        with pytest.raises(hk.HostKeyUnknownError):
            sl.LegacySshConnection(_settings(server.port, "hp_procurve"), strict).open()
        assert server.state.password_attempts == 0
        with factory() as db:
            row = hk.lookup(db, "127.0.0.1", server.port)
            assert row.pending_key_type == "ssh-dss"
            assert row.trusted_fingerprint is None

        # accept-new: trusted on first use, then matched.
        accept = hk.HostKeyStore(session_factory=factory, policy=lambda: "accept-new")
        for _ in range(2):
            conn = sl.LegacySshConnection(
                _settings(server.port, "hp_procurve"), accept
            ).open()
            conn.disconnect()
        with factory() as db:
            row = hk.lookup(db, "127.0.0.1", server.port)
            assert row.trusted_key_type == "ssh-dss"
        engine.dispose()

    def test_wrong_password(self, server_factory):
        server = server_factory(_procurve_cli())
        settings = _settings(server.port, "hp_procurve")
        settings.password = "wrong"
        with pytest.raises(NetmikoAuthenticationException):
            sl.LegacySshConnection(settings, RecordingStore()).open()

    def test_no_common_algorithm(self, server_factory):
        server = server_factory(
            _procurve_cli(),
            {**LEGACY_ONLY, "encryption_algs": ["arcfour"]},
        )
        # Usually KeyExchangeFailed (SshAlgorithmError); under load the server
        # may drop the connection first (ConnectionLost, a timeout error).
        with pytest.raises((SshAlgorithmError, NetmikoTimeoutException)) as info:
            sl.LegacySshConnection(
                _settings(server.port, "hp_procurve"), RecordingStore()
            ).open()
        message = str(info.value)
        if isinstance(info.value, SshAlgorithmError):
            assert "legacy SSH profile" in message
        # No algorithm lists in the scan error.
        assert "arcfour" not in message and "aes128-cbc" not in message

    def test_prompt_timeout(self, server_factory):
        server = server_factory(FakeCli(prompt=lambda _n: "x# ", silent=True))
        with pytest.raises(NetmikoTimeoutException):
            sl.LegacySshConnection(
                _settings(server.port, "cisco_ios", timeout=2.0), RecordingStore()
            ).open()

    def test_connect_timeout_on_closed_port(self):
        import socket

        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        with pytest.raises(NetmikoTimeoutException):
            sl.LegacySshConnection(
                _settings(port, "cisco_ios", timeout=2.0), RecordingStore()
            ).open()

    def test_probe_reads_dss_key_without_login(self, server_factory):
        server = server_factory(_procurve_cli())
        key = sl.probe_host_key("127.0.0.1", server.port, timeout=5)
        assert key.key_type == "ssh-dss"
        assert key == hk.PresentedKey.from_blob("ssh-dss", server.host_key_blob)
        assert server.state.password_attempts == 0

    def test_probe_closed_port(self):
        import socket

        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        with pytest.raises(OSError):
            sl.probe_host_key("127.0.0.1", port, timeout=2)

    def test_settings_repr_hides_password(self):
        text = repr(_settings(22, "cisco_ios"))
        assert PASSWORD not in text

    def test_unsupported_device_type(self):
        with pytest.raises(ValueError):
            sl.LegacyConnectSettings.from_netmiko_params(
                {"device_type": "dell_os10", "host": "10.0.0.1"}
            )

    def test_command_timeout_passed(self, server_factory):
        server = server_factory(FakeCli(prompt=lambda _n: "sw1#"))
        conn = sl.LegacySshConnection(
            _settings(server.port, "cisco_ios"), RecordingStore()
        ).open()
        try:
            with pytest.raises(NetmikoTimeoutException):
                conn.send_command(
                    "show x", expect_string=r"never-there", read_timeout=1
                )
        finally:
            conn.disconnect()


# ---------------------------------------------------------------------------
# Vendors
# ---------------------------------------------------------------------------


@pytest.mark.unit
class TestVendorPrompts:
    def test_comware_timing(self, server_factory):
        cli = FakeCli(
            prompt=lambda _n: "<HP5120>",
            pager="  ---- More ----",
            responses={
                "screen-length disable": "",
                "display arp": "IP Address  MAC Address\n"
                "10.0.0.1  0011-2233-4455\n10.0.0.2  0011-2233-4466\n"
                "10.0.0.3  0011-2233-4477",
            },
        )
        server = server_factory(cli)
        conn = sl.LegacySshConnection(
            _settings(server.port, "hp_comware"), RecordingStore()
        ).open()
        try:
            assert conn.base_prompt == "HP5120"
            assert conn.send_command_timing("screen-length disable") == ""
            out = conn.send_command_timing("display arp", delay_factor=1)
            assert "0011-2233-4477" in out
            assert "More" not in out and "<HP5120>" not in out
            out = conn.send_command("display arp")
            assert out.startswith("IP Address")
        finally:
            conn.disconnect()

    def test_extreme_counting_prompt(self, server_factory):
        cli = FakeCli(
            prompt=lambda n: f"* X450a-24t.{n} # ",
            responses={"disable clipaging": "", "show fdb": "Mac  Vlan\n00:11"},
        )
        server = server_factory(cli)
        conn = sl.LegacySshConnection(
            _settings(server.port, "extreme"), RecordingStore()
        ).open()
        try:
            assert conn.send_command("disable clipaging") == ""
            assert conn.send_command("show fdb") == "Mac  Vlan\n00:11"
        finally:
            conn.disconnect()

    def test_junos_prompt(self, server_factory):
        cli = FakeCli(
            prompt=lambda _n: "\r\n{master:0}\r\nadmin@ex2200> ",
            responses={"set cli screen-length 0": "Screen length set to 0"},
        )
        server = server_factory(cli)
        conn = sl.LegacySshConnection(
            _settings(server.port, "juniper_junos"), RecordingStore()
        ).open()
        try:
            out = conn.send_command("set cli screen-length 0")
            assert out.startswith("Screen length set to 0")
            assert "admin@ex2200>" not in out
        finally:
            conn.disconnect()

    def test_cisco_pager(self, server_factory):
        cli = FakeCli(
            prompt=lambda _n: "c2950>",
            pager=" --More-- ",
            page_lines=2,
            responses={"show ip arp": "a\nb\nc\nd"},
        )
        server = server_factory(cli)
        conn = sl.LegacySshConnection(
            _settings(server.port, "cisco_ios"), RecordingStore()
        ).open()
        try:
            out = conn.send_command("show ip arp")
            assert [line.strip() for line in out.split("\n")] == ["a", "b", "c", "d"]
        finally:
            conn.disconnect()


# ---------------------------------------------------------------------------
# Wiring: open_netmiko and the vendor scanners
# ---------------------------------------------------------------------------

LEGACY_SCANNERS = [
    ("netmapper.scanners.hp_procurve", "HPProcurveScanner", "hp_procurve"),
    ("netmapper.scanners.aruba_aos", "ArubaAOSScanner", "hp_procurve"),
    ("netmapper.scanners.hp_comware", "HPComwareScanner", "hp_comware"),
    ("netmapper.scanners.cisco_ios", "CiscoIOSScanner", "cisco_ios"),
    ("netmapper.scanners.extreme_exos", "ExtremeEXOSScanner", "extreme"),
    ("netmapper.scanners.juniper_junos", "JuniperJunosScanner", "juniper_junos"),
]


@pytest.mark.unit
class TestWiring:
    @pytest.mark.parametrize("module_name,class_name,netmiko_type", LEGACY_SCANNERS)
    def test_scanner_uses_adapter(self, module_name, class_name, netmiko_type):
        module = importlib.import_module(module_name)
        handler = MagicMock()
        fake = MagicMock()
        scanner = getattr(module, class_name)(
            host="10.0.0.1", username="u", password="p"
        )
        scanner.ssh_profile = "legacy"
        with patch.object(module, "ConnectHandler", handler), patch.object(
            sl, "open_legacy", return_value=fake
        ) as opened:
            assert scanner.connect() is True
        handler.assert_not_called()
        assert opened.call_args.args[0]["device_type"] == netmiko_type
        assert scanner.connection is fake

    def test_table_matches_scanners(self):
        from netmapper.scanners.scanner_factory import ScannerFactory

        for module_name, class_name, netmiko_type in LEGACY_SCANNERS:
            internal = next(
                key
                for key, cls in ScannerFactory._scanners.items()
                if cls.__name__ == class_name
            )
            assert sp.LEGACY_DEVICE_TYPES[internal] == netmiko_type
        assert len(sp.LEGACY_DEVICE_TYPES) == len(LEGACY_SCANNERS)

    def test_open_netmiko_default_follows_global(self):
        conn = MagicMock()
        handler = MagicMock(return_value=conn)
        with patch.object(sp, "global_default_profile", return_value="legacy"):
            with patch.object(sl, "open_legacy", return_value="legacy-conn") as op:
                assert (
                    hk.open_netmiko(handler, {"device_type": "cisco_ios"})
                    == "legacy-conn"
                )
                op.assert_called_once()
            # A vendor without legacy support falls back to compat.
            result = hk.open_netmiko(handler, {"device_type": "dell_os10"})
        assert result is conn
        assert "disabled_algorithms" not in handler.call_args.kwargs

    def test_open_netmiko_default_strict(self):
        handler = MagicMock(return_value=MagicMock())
        with patch.object(sp, "global_default_profile", return_value="strict"):
            hk.open_netmiko(
                handler, {"device_type": "cisco_ios"}, ssh_profile="default"
            )
        disabled = handler.call_args.kwargs["disabled_algorithms"]
        assert "aes128-cbc" in disabled["ciphers"]

    def test_autodetect_never_legacy(self):
        with patch.object(sp, "global_default_profile", return_value="legacy"):
            assert sp.effective_profile("default", "autodetect") == "compat"
        with pytest.raises(ValueError):
            hk.GuardedSSHDetect(
                device_type="autodetect", host="10.0.0.1", ssh_profile="legacy"
            )

    def test_procurve_scanner_end_to_end(self, server_factory, monkeypatch):
        from netmapper.scanners.hp_procurve import HPProcurveScanner

        server = server_factory(_procurve_cli())
        store = RecordingStore()
        monkeypatch.setattr(hk, "default_store", lambda: store)
        scanner = HPProcurveScanner(
            host="127.0.0.1", username=USER, password=PASSWORD, port=server.port
        )
        scanner.ssh_profile = "legacy"
        assert scanner.connect() is True
        try:
            macs = scanner.get_mac_address_table()
            arps = scanner.get_arp_table()
        finally:
            scanner.disconnect()
        assert {m["mac_address"] for m in macs} == {
            "00:11:22:33:44:55",
            "aa:bb:cc:dd:ee:ff",
            "0a:0b:0c:0d:0e:0f",
        }
        assert arps == [
            {"ip_address": "192.168.1.10", "mac_address": "00:11:22:33:44:55"}
        ]
        assert server.state.cli.received[1] == "no page"
        assert len(store.calls) == 1
