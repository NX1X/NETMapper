"""Real-SMTP smoke test for NotificationService.send_email.

Uses a minimal in-process SMTP server built from Python stdlib only
(``smtplib`` + ``socketserver`` + ``email.parser``).  No aiosmtpd required.

The server is a simple TCP listener that accepts the SMTP envelope, stores the
raw DATA bytes, and asserts the expected subject/to headers are present.

Marked with ``@pytest.mark.smoke`` - these tests verify live SMTP plumbing and
are excluded from the standard CI run unless explicitly requested:

    pytest -m smoke -v

The smoke tests never use external services; the SMTP server is in-process on
127.0.0.1 with a random ephemeral port.
"""

from __future__ import annotations

import asyncio
import queue
import socket
import threading
import time
from email import message_from_bytes
from typing import List

import pytest

from netmapper.notifications import NotificationService

# ---------------------------------------------------------------------------
# Minimal in-process SMTP server (stdlib only)
# ---------------------------------------------------------------------------


class _SMTPSession:
    """Very small SMTP session state machine (EHLO/MAIL/RCPT/DATA/QUIT)."""

    def __init__(self, conn: socket.socket, storage: queue.Queue):
        self._conn = conn
        self._storage = storage
        self._data_mode = False
        self._body_lines: List[bytes] = []
        self._envelope_from: str = ""
        self._envelope_to: List[str] = []

    def _send(self, msg: str) -> None:
        self._conn.sendall((msg + "\r\n").encode())

    def run(self) -> None:
        self._send("220 localhost ESMTP smoke-test")
        buf = b""
        try:
            while True:
                chunk = self._conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while b"\r\n" in buf:
                    line, buf = buf.split(b"\r\n", 1)
                    if self._data_mode:
                        if line == b".":
                            # End of DATA
                            self._data_mode = False
                            raw = b"\r\n".join(self._body_lines)
                            self._storage.put(raw)
                            self._send("250 OK")
                        else:
                            # Un-dot-stuff ("." -> "." is the only escape)
                            self._body_lines.append(
                                line[1:] if line.startswith(b"..") else line
                            )
                    else:
                        self._handle_command(line.decode(errors="replace").strip())
        except Exception:  # noqa: BLE001
            pass
        finally:
            try:
                self._conn.close()
            except Exception:  # noqa: BLE001
                pass

    def _handle_command(self, cmd: str) -> None:
        upper = cmd.upper()
        if upper.startswith("EHLO") or upper.startswith("HELO"):
            self._send("250-localhost\r\n250 OK")
        elif upper.startswith("MAIL FROM"):
            self._envelope_from = cmd
            self._send("250 OK")
        elif upper.startswith("RCPT TO"):
            self._envelope_to.append(cmd)
            self._send("250 OK")
        elif upper == "DATA":
            self._data_mode = True
            self._body_lines = []
            self._send("354 End data with <CR><LF>.<CR><LF>")
        elif upper.startswith("QUIT"):
            self._send("221 Bye")
        elif upper.startswith("RSET"):
            self._envelope_from = ""
            self._envelope_to = []
            self._send("250 OK")
        else:
            self._send("250 OK")


class _InProcessSMTPServer(threading.Thread):
    """Listens on 127.0.0.1:<port> and handles one or more SMTP sessions."""

    def __init__(self) -> None:
        super().__init__(daemon=True)
        self.received: queue.Queue = queue.Queue()
        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind(("127.0.0.1", 0))
        self._server_sock.listen(5)
        self._server_sock.settimeout(0.5)
        self.port: int = self._server_sock.getsockname()[1]
        self._stop_event = threading.Event()

    def run(self) -> None:
        while not self._stop_event.is_set():
            try:
                conn, _ = self._server_sock.accept()
                session = _SMTPSession(conn, self.received)
                t = threading.Thread(target=session.run, daemon=True)
                t.start()
            except socket.timeout:
                pass
            except OSError:
                break

    def stop(self) -> None:
        self._stop_event.set()
        try:
            self._server_sock.close()
        except OSError:
            pass

    def wait_for_message(self, timeout: float = 3.0):
        """Block until a message arrives or timeout; return the raw bytes."""
        try:
            return self.received.get(timeout=timeout)
        except queue.Empty:
            return None


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def smtp_server():
    """Start the in-process SMTP server once per test module."""
    srv = _InProcessSMTPServer()
    srv.start()
    # Give the thread a moment to bind
    time.sleep(0.05)
    yield srv
    srv.stop()


# ---------------------------------------------------------------------------
# Smoke tests
# ---------------------------------------------------------------------------


@pytest.mark.smoke
class TestSmtpSmoke:
    """Real-SMTP smoke tests against an in-process server (no aiosmtpd needed)."""

    def test_send_email_delivers_message(self, smtp_server):
        """NotificationService.send_email must successfully deliver a message."""
        config = {
            "to": "ops@example.com",
            "from": "netmapper@localhost",
            "smtp_host": "127.0.0.1",
            "smtp_port": smtp_server.port,
        }
        success = asyncio.run(
            NotificationService.send_email(
                config,
                subject="NETMapper Smoke Test",
                message="This is a smoke-test delivery.",
            )
        )
        assert success is True

        raw = smtp_server.wait_for_message(timeout=3.0)
        assert raw is not None, "No message received by in-process SMTP server"

        msg = message_from_bytes(raw)
        assert msg["Subject"] == "NETMapper Smoke Test"
        assert msg["To"] == "ops@example.com"

    def test_send_email_returns_false_on_connection_refused(self):
        """When SMTP server is unreachable, send_email returns False (never raises)."""
        config = {
            "to": "ops@example.com",
            "from": "netmapper@localhost",
            "smtp_host": "127.0.0.1",
            "smtp_port": 19999,  # nothing listening here
        }
        success = asyncio.run(
            NotificationService.send_email(
                config,
                subject="Should Fail",
                message="Connection refused test.",
            )
        )
        assert success is False

    def test_send_email_with_context_appends_details(self, smtp_server):
        """Extra context dict must be included in the message body."""
        config = {
            "to": "ops@example.com",
            "from": "netmapper@localhost",
            "smtp_host": "127.0.0.1",
            "smtp_port": smtp_server.port,
        }
        success = asyncio.run(
            NotificationService.send_email(
                config,
                subject="Smoke Context Test",
                message="Device found.",
                context={"ip": "10.0.0.5", "mac": "aa:bb:cc:dd:ee:ff"},
            )
        )
        assert success is True

        raw = smtp_server.wait_for_message(timeout=3.0)
        assert raw is not None
        # The context key/value pairs must appear in the body
        body = raw.decode(errors="replace")
        assert "10.0.0.5" in body
        assert "aa:bb:cc:dd:ee:ff" in body
