"""Refreshing the IEEE OUI table must never leave lookups with an empty table.

Before this fix, a refresh cleared the in-memory table and then parsed the new
file, so lookups during that window returned "Unknown". A download also wrote
straight over the cache file, so a bad response could replace a good table.
These tests run with no network: requests.get is replaced.
"""

from pathlib import Path

import pytest

from netmapper import oui_lookup

_OLD_LINE = "AA-BB-CC   (hex)\t\tOld Vendor Ltd\n"


def _table(n: int, vendor: str) -> str:
    """Build an oui.txt body with n synthetic prefixes, all named vendor."""
    lines = [
        f"{i >> 16:02X}-{(i >> 8) & 0xFF:02X}-{i & 0xFF:02X}   (hex)\t\t{vendor}\n"
        for i in range(n)
    ]
    return "".join(lines)


class _FakeResponse:
    def __init__(self, body: str):
        self.content = body.encode()

    def raise_for_status(self) -> None:
        return None

    def iter_content(self, chunk_size: int = 65536):
        for i in range(0, len(self.content), chunk_size):
            yield self.content[i : i + chunk_size]

    def close(self) -> None:
        return None


@pytest.fixture
def cache_file(tmp_path, monkeypatch) -> Path:
    path = tmp_path / "oui.txt"
    path.write_text(_OLD_LINE)
    monkeypatch.setattr(oui_lookup, "OUI_CACHE_DIR", tmp_path)
    monkeypatch.setattr(oui_lookup, "OUI_BUNDLED_DIR", tmp_path / "no-bundle")
    monkeypatch.setattr(oui_lookup, "_tables", {})
    monkeypatch.setattr(oui_lookup, "_cache_loaded", False)
    oui_lookup.load_oui_database()
    assert "Old Vendor" in oui_lookup.get_vendor_from_mac("aa:bb:cc:00:00:01")
    return path


@pytest.mark.unit
class TestOuiRefresh:
    def test_lookup_during_refresh_sees_old_table(self, cache_file, monkeypatch):
        real_read = oui_lookup._read_source
        seen_during_parse = []

        def read_and_look(reg, source):
            seen_during_parse.append(
                oui_lookup.get_vendor_from_mac("aa:bb:cc:00:00:01")
            )
            return real_read(reg, source)

        def fake_download(reg):
            if reg.name == oui_lookup.MA_L:
                cache_file.write_text("AA-BB-CC   (hex)\t\tNew Vendor Ltd\n")
            return True, "ok"

        monkeypatch.setattr(oui_lookup, "_read_source", read_and_look)
        monkeypatch.setattr(oui_lookup, "download_registry", fake_download)

        results = oui_lookup.refresh_oui_database()
        assert results[oui_lookup.MA_L]["ok"] is True
        assert set(seen_during_parse) == {"Old Vendor Ltd"}
        assert "New Vendor" in oui_lookup.get_vendor_from_mac("aa:bb:cc:00:00:01")

    def test_bad_download_keeps_cache_file(self, cache_file, monkeypatch):
        monkeypatch.setattr(
            oui_lookup.requests,
            "get",
            lambda *a, **k: _FakeResponse("<html>error</html>"),
        )
        assert oui_lookup.download_oui_database() is False
        assert cache_file.read_text() == _OLD_LINE
        assert not cache_file.with_name("oui.txt.tmp").exists()

    def test_good_download_replaces_cache_file(self, cache_file, monkeypatch):
        body = _table(oui_lookup.MIN_VALID_ENTRIES[oui_lookup.MA_L], "Fresh Vendor")
        monkeypatch.setattr(
            oui_lookup.requests, "get", lambda *a, **k: _FakeResponse(body)
        )

        results = oui_lookup.refresh_oui_database()
        assert results[oui_lookup.MA_L]["ok"] is True
        # The MA-L body is not an MA-M or MA-S file, so those keep nothing.
        assert results[oui_lookup.MA_M]["ok"] is False
        assert cache_file.read_text() == body
        assert not cache_file.with_name("oui.txt.tmp").exists()
        assert not (cache_file.parent / "mam.txt").exists()
        assert oui_lookup.get_vendor_from_mac("00:00:01:12:34:56") == "Fresh Vendor"

    def test_oversized_download_is_dropped(self, cache_file, monkeypatch):
        monkeypatch.setattr(oui_lookup, "MAX_DOWNLOAD_BYTES", 100)
        body = _table(50, "Big Vendor")
        monkeypatch.setattr(
            oui_lookup.requests, "get", lambda *a, **k: _FakeResponse(body)
        )
        ok, message = oui_lookup.download_registry(
            oui_lookup.REGISTRIES[oui_lookup.MA_L]
        )
        assert ok is False
        assert "larger" in message
        assert cache_file.read_text() == _OLD_LINE

    def test_download_only_reaches_the_ieee_host(self, cache_file, monkeypatch):
        calls = []
        monkeypatch.setattr(
            oui_lookup.requests, "get", lambda *a, **k: calls.append(a) or None
        )
        bad = oui_lookup.Registry(
            "MA-L", 24, "https://example.com/oui.txt", "oui.txt", "ma-l"
        )
        ok, _ = oui_lookup.download_registry(bad)
        assert ok is False
        assert calls == []
        for reg in oui_lookup.REGISTRIES.values():
            assert reg.url.startswith(f"https://{oui_lookup.OUI_SOURCE_HOST}/")

    def test_missing_file_keeps_loaded_table(self, cache_file):
        cache_file.unlink()
        oui_lookup.load_oui_database(force=True)
        assert "Old Vendor" in oui_lookup.get_vendor_from_mac("aa:bb:cc:00:00:01")
