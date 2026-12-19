"""Shared secret masking (netmapper.redaction) and its consumers.

Covers the sensitive-key policy, the masked-value merge used by channel
edits, free-text redaction, the logging filter, the CSV formula guard, the
log-injection guard, and the audit writer / audit export / devices.csv using
them.
"""

from __future__ import annotations

import csv
import io
import logging
from types import SimpleNamespace

import pytest

from netmapper import redaction
from netmapper.redaction import REDACTED

LINE_SEP = chr(0x2028)  # Unicode LINE SEPARATOR
PARA_SEP = chr(0x2029)  # Unicode PARAGRAPH SEPARATOR


@pytest.mark.unit
class TestSensitiveKeys:
    @pytest.mark.parametrize(
        "key",
        [
            "password",
            "smtp_password",
            "url",
            "webhook_url",
            "routing_key",
            "api_key",
            "apiKey",
            "hmac_secret",
            "bot_token",
            "Authorization",
            "headers",
            "ssh_key_passphrase",
            "ssh_key_private",
            "snmp_community",
            "credentials",
            "sentry_dsn",
            "key",
        ],
    )
    def test_sensitive(self, key):
        assert redaction.is_sensitive_key(key)

    @pytest.mark.parametrize(
        "key",
        ["name", "chat_id", "to", "smtp_host", "smtp_port", "use_tls", "eu", "type"],
    )
    def test_not_sensitive(self, key):
        assert not redaction.is_sensitive_key(key)

    def test_mask_mapping_nested_and_empty(self):
        out = redaction.mask_mapping(
            {
                "url": "https://x/y",
                "password": "",
                "nested": {"token": "t"},
                "rows": [{"api_key": "k", "name": "n"}],
                "name": "keep",
            }
        )
        assert out == {
            "url": REDACTED,
            "password": "",
            "nested": {"token": REDACTED},
            "rows": [{"api_key": REDACTED, "name": "n"}],
            "name": "keep",
        }

    def test_merge_masked_values(self):
        stored = {"url": "https://real/hook", "hmac_secret": "s"}
        merged = redaction.merge_masked_values(
            {"url": REDACTED, "hmac_secret": "new", "token": REDACTED}, stored
        )
        # Mask -> stored value; new value wins; mask with nothing stored drops.
        assert merged == {"url": "https://real/hook", "hmac_secret": "new"}


@pytest.mark.unit
class TestRedactText:
    @pytest.mark.parametrize(
        "text, secret",
        [
            ("https://api.telegram.org/bot123456:AAH-xyz_987/sendMessage", "AAH-xyz"),
            ("https://hooks.slack.com/services/T000/B000/XXXXSECRET", "XXXXSECRET"),
            ("https://discord.com/api/webhooks/1/TOKENVALUE", "TOKENVALUE"),
            (
                "https://contoso.webhook.office.com/webhookb2/abc@def/IncomingWebhook/q",
                "abc@def",
            ),
            (
                "https://prod.logic.azure.com:443/workflows/1/triggers?sig=SIGVAL",
                "SIGVAL",
            ),
            ("http://u:hunter2@example.com/x", "hunter2"),
            ("GET /reset?token=RESETTOKEN&x=1", "RESETTOKEN"),
            ("login password=Pa55word now", "Pa55word"),
            ("Authorization: Bearer abcdefghijklmnop", "abcdefghijklmnop"),
        ],
    )
    def test_masks(self, text, secret):
        out = redaction.redact_text(text)
        assert secret not in out

    def test_safe_error_message_cuts_url_paths(self):
        exc = RuntimeError("POST https://hooks.example.com/abc/SECRETPATH failed")
        msg = redaction.safe_error_message(exc)
        assert msg.startswith("RuntimeError: ")
        assert "SECRETPATH" not in msg
        assert "https://hooks.example.com/..." in msg


@pytest.mark.unit
class TestLogFilter:
    def test_filter_masks_message_args_and_traceback(self):
        filt = redaction.RedactingFilter()
        record = logging.LogRecord(
            "x", logging.ERROR, __file__, 1, "failed for %s", ("bot1:AAA-bbb",), None
        )
        assert filt.filter(record) is True
        assert "AAA-bbb" not in record.getMessage()

        try:
            raise ValueError("https://hooks.slack.com/services/T/B/TRACESECRET")
        except ValueError:
            import sys

            rec2 = logging.LogRecord(
                "x", logging.ERROR, __file__, 1, "boom", None, sys.exc_info()
            )
        filt.filter(rec2)
        formatted = logging.Formatter().format(rec2)
        assert "TRACESECRET" not in formatted

    def test_installed_on_handlers_and_idempotent(self):
        handler = logging.StreamHandler(io.StringIO())
        root = logging.getLogger()
        root.addHandler(handler)
        try:
            f1 = redaction.install_log_redaction()
            f2 = redaction.install_log_redaction()
            assert f1 is f2
            assert handler.filters.count(f1) == 1
            logging.getLogger("netmapper.some.child").error(
                "send failed: https://hooks.slack.com/services/T/B/CHILDSECRET"
            )
            assert "CHILDSECRET" not in handler.stream.getvalue()
        finally:
            root.removeHandler(handler)


@pytest.mark.unit
class TestCsvSafe:
    @pytest.mark.parametrize(
        "value", ["=cmd|' /C calc'!A0", "+1", "-2+3", "@SUM(A1)", "\tx", "\rx"]
    )
    def test_prefixed(self, value):
        assert redaction.csv_safe_cell(value) == "'" + value

    @pytest.mark.parametrize("value", ["ok", "", "-", 5, -5, None, True])
    def test_untouched(self, value):
        assert redaction.csv_safe_cell(value) == value


@pytest.mark.unit
class TestLogSafe:
    @pytest.mark.parametrize(
        "value",
        [
            "sw-01",
            "",
            "10.0.0.1",
            "aa:bb:cc:dd:ee:ff",
            "Zurich " + chr(0xFC),
            "a b\"c'd",
        ],
    )
    def test_printable_text_unchanged(self, value):
        assert redaction.log_safe(value) == value

    @pytest.mark.parametrize(
        "value,expected",
        [(None, "None"), (5, "5"), (True, "True"), (["a"], "['a']")],
    )
    def test_non_strings_match_percent_s(self, value, expected):
        assert redaction.log_safe(value) == expected == "%s" % (value,)

    @pytest.mark.parametrize(
        "value,expected",
        [
            ("a\nb", "a\\nb"),
            ("a\rb", "a\\rb"),
            ("a\r\nb", "a\\r\\nb"),
            ("a\tb", "a\\x09b"),
            ("a\x00b", "a\\x00b"),
            ("a\x1b[31mb", "a\\x1b[31mb"),
            ("a\x7fb", "a\\x7fb"),
            ("a\x85b", "a\\x85b"),
            ("a" + LINE_SEP + "b", "a\\u2028b"),
            ("a" + PARA_SEP + "b", "a\\u2029b"),
        ],
    )
    def test_control_characters_escaped(self, value, expected):
        assert redaction.log_safe(value) == expected

    def test_forged_line_stays_on_one_line(self):
        forged = "admin\n2026-01-01 INFO auth: login ok user=root"
        out = redaction.log_safe(forged)
        assert "\n" not in out and "\r" not in out
        assert out.startswith("admin\\n2026-01-01")

    def test_non_string_with_newline_in_str(self):
        class Odd:
            def __str__(self):
                return "x\ny"

        assert redaction.log_safe(Odd()) == "x\\ny"

    def test_result_has_no_control_characters(self):
        every = "".join(chr(c) for c in range(0, 0x2030))
        out = redaction.log_safe(every)
        assert not any(
            ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F or ch in (LINE_SEP, PARA_SEP)
            for ch in out
        )

    @pytest.mark.parametrize(
        "code",
        [
            *range(0x200B, 0x2010),
            *range(0x202A, 0x202F),
            *range(0x2060, 0x2065),
            *range(0x2066, 0x206A),
            0xFEFF,
        ],
    )
    def test_bidi_and_invisible_controls_escaped(self, code):
        assert redaction.log_safe("a" + chr(code) + "b") == f"a\\u{code:04x}b"

    @pytest.mark.parametrize(
        "code,expected",
        [
            (0x00AD, "\\u00ad"),  # soft hyphen
            (0x061C, "\\u061c"),  # Arabic letter mark
            (0x180E, "\\u180e"),  # Mongolian vowel separator
            (0xFFF9, "\\ufff9"),  # interlinear annotation anchor
            (0xE0001, "\\U000e0001"),  # language tag
        ],
    )
    def test_other_format_characters_escaped(self, code, expected):
        assert redaction.log_safe("x" + chr(code) + "y") == "x" + expected + "y"

    def test_trojan_source_string_is_neutralised(self):
        # "Trojan Source" (CVE-2021-42574): RLO plus isolates make a reader
        # see a different order than the bytes have. In a log line that can
        # disguise who did what.
        rlo, lri, pdi = chr(0x202E), chr(0x2066), chr(0x2069)
        attack = f"admin{rlo}{lri}// user=guest{pdi}{lri}"
        out = redaction.log_safe(attack)
        assert out == "admin\\u202e\\u2066// user=guest\\u2069\\u2066"
        assert out.isascii()

    def test_result_has_no_format_characters(self):
        import unicodedata

        every = "".join(
            chr(c) for c in range(0, 0x30000) if not 0xD800 <= c <= 0xDFFF
        ) + "".join(chr(c) for c in range(0xE0000, 0xE0080))
        out = redaction.log_safe(every)
        assert not any(unicodedata.category(ch) == "Cf" for ch in out)

    def test_letters_and_emoji_unchanged(self):
        value = "Zürich Straße 東京 \U0001f600"
        assert redaction.log_safe(value) == value


@pytest.mark.unit
class TestAuditUsesSharedPolicy:
    def test_redact_context_covers_new_keys(self):
        from netmapper.audit import _redact_context

        out = _redact_context(
            {
                "config": {
                    "url": "https://h/secret",
                    "routing_key": "r" * 32,
                    "hmac_secret": "s",
                    "headers": {"X": "y"},
                    "chat_id": "42",
                }
            }
        )
        cfg = out["config"]
        assert cfg["url"] == REDACTED
        assert cfg["routing_key"] == REDACTED
        assert cfg["hmac_secret"] == REDACTED
        assert cfg["headers"] == REDACTED
        assert cfg["chat_id"] == "42"

    def test_audit_csv_escapes_and_masks(self):
        from netmapper.audit_export import audit_csv

        row = SimpleNamespace(
            id=1,
            occurred_at=None,
            actor_id=None,
            actor_username="=cmd|' /C calc'!A0",
            action="+evil",
            target_type="@x",
            target_id="-1",
            request_ip="10.0.0.1",
            context={"url": "https://legacy/unmasked", "name": "n"},
        )
        text = audit_csv([row])
        rows = list(csv.reader(io.StringIO(text)))
        data = rows[1]
        assert data[3] == "'=cmd|' /C calc'!A0"
        assert data[4] == "'+evil"
        assert data[5] == "'@x"
        assert data[6] == "'-1"
        assert data[1] == "-"  # NILVALUE stays as is
        assert "legacy/unmasked" not in data[8]
        assert REDACTED in data[8]


@pytest.mark.integration
class TestDevicesCsvFormulaGuard:
    def test_formula_hostname_is_escaped(self, client, test_db, auth_headers):
        from netmapper.database import Device

        test_db.add(
            Device(
                mac_address="aa:bb:cc:dd:ee:01",
                ip_address="10.0.0.9",
                hostname='=HYPERLINK("http://x")',
                vendor="@vendor",
                is_active=True,
            )
        )
        test_db.commit()
        resp = client.get("/devices.csv", headers=auth_headers)
        assert resp.status_code == 200
        rows = list(csv.reader(io.StringIO(resp.text)))
        header, data = rows[0], rows[1]
        assert data[header.index("hostname")] == '\'=HYPERLINK("http://x")'
        assert data[header.index("vendor")] == "'@vendor"
        assert data[header.index("ip_address")] == "10.0.0.9"
