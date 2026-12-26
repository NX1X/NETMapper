"""IEEE vendor tables: MA-L, MA-M and MA-S, their sources, and the admin API.

Covers:
- parsing each IEEE format (text and CSV, all three registries) from small
  inline samples of real IEEE records (no full IEEE file in git);
- the strict parse that an upload must pass;
- longest-prefix lookup: MA-S (36 bits), then MA-M (28), then MA-L (24);
- the source order per table: uploaded, then downloaded, then bundled;
- the snapshot that ships in netmapper/oui_data/;
- the upload, remove and refresh routes: admin only, CSRF, size cap, audit.

No network: downloads are replaced where a test needs one.
"""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from netmapper import oui_api, oui_lookup
from netmapper.database import AuditLog

# --- samples of real IEEE records -------------------------------------------

MA_L_TXT = (
    "OUI/MA-L                                                    Organization\r\n"
    "company_id                                                  Organization\r\n"
    "                                                            Address\r\n"
    "\r\n"
    "00-1A-A0   (hex)\t\tDell Inc.\r\n"
    "001AA0     (base 16)\t\tDell Inc.\r\n"
    "\t\t\t\tOne Dell Way,  MS RR5-45\r\n"
    "\t\t\t\tUS\r\n"
    "\r\n"
    "C8-5C-E2   (hex)\t\tIEEE Registration Authority\r\n"
    "C85CE2     (base 16)\t\tIEEE Registration Authority\r\n"
    "\t\t\t\t445 Hoes Lane\r\n"
    "\r\n"
    "8C-1F-64   (hex)\t\tIEEE Registration Authority\r\n"
    "8C1F64     (base 16)\t\tIEEE Registration Authority\r\n"
    "\r\n"
)

MA_M_TXT = (
    "OUI                                                         Organization\r\n"
    "OUI-28/MA-M Range                                           Organization\r\n"
    "\r\n"
    "C8-5C-E2   (hex)\t\tSYNERGY SYSTEMS AND SOLUTIONS\r\n"
    "700000-7FFFFF     (base 16)\t\tSYNERGY SYSTEMS AND SOLUTIONS\r\n"
    "\t\t\t\tA1526, GREEN FIELDS COLONY\r\n"
    "\t\t\t\tIN\r\n"
    "\r\n"
    "C8-5C-E2   (hex)\t\tSan Telequip (P) Ltd.,\r\n"
    "A00000-AFFFFF     (base 16)\t\tSan Telequip (P) Ltd.,\r\n"
    "\r\n"
)

MA_S_TXT = (
    "OUI                                                         Organization\r\n"
    "OUI-36/MA-S Range                                           Organization\r\n"
    "\r\n"
    "8C-1F-64   (hex)\t\tDATA ELECTRONIC DEVICES, INC\r\n"
    "AFA000-AFAFFF     (base 16)\t\tDATA ELECTRONIC DEVICES, INC\r\n"
    "\t\t\t\t32 NORTHWESTERN DR\r\n"
    "\r\n"
    "8C-1F-64   (hex)\t\tMecco LLC\r\n"
    "D0F000-D0FFFF     (base 16)\t\tMecco LLC\r\n"
    "\r\n"
)

MA_L_CSV = (
    "Registry,Assignment,Organization Name,Organization Address\r\n"
    'MA-L,001AA0,Dell Inc.,"One Dell Way,  MS RR5-45 Round Rock  US 78682 "\r\n'
    "MA-L,C85CE2,IEEE Registration Authority,445 Hoes Lane Piscataway NJ US 08554 \r\n"
)

MA_M_CSV = (
    "Registry,Assignment,Organization Name,Organization Address\r\n"
    'MA-M,C85CE27,SYNERGY SYSTEMS AND SOLUTIONS,"A1526, GREEN FIELDS COLONY"\r\n'
    "MA-M,741AE09,Private,\r\n"
)

MA_S_CSV = (
    "Registry,Assignment,Organization Name,Organization Address\r\n"
    'MA-S,8C1F64AFA,"DATA ELECTRONIC DEVICES, INC",32 NORTHWESTERN DR SALEM NH US\r\n'
    "MA-S,8C1F64D0F,Mecco LLC,290 Executive Drive Cranberry Township PA US 16066\r\n"
)


@pytest.fixture
def oui_dirs(tmp_path, monkeypatch):
    """Empty cache and bundle directories, empty tables, minimum of 1 entry."""
    cache = tmp_path / "cache"
    bundle = tmp_path / "bundle"
    cache.mkdir()
    bundle.mkdir()
    monkeypatch.setattr(oui_lookup, "OUI_CACHE_DIR", cache)
    monkeypatch.setattr(oui_lookup, "OUI_BUNDLED_DIR", bundle)
    monkeypatch.setattr(oui_lookup, "_tables", {})
    monkeypatch.setattr(oui_lookup, "_cache_loaded", False)
    monkeypatch.setattr(
        oui_lookup, "MIN_VALID_ENTRIES", {"MA-L": 1, "MA-M": 1, "MA-S": 1}
    )
    return cache, bundle


def _reg(name: str) -> oui_lookup.Registry:
    return oui_lookup.REGISTRIES[name]


# --- parsing -----------------------------------------------------------------


@pytest.mark.unit
class TestParse:
    @pytest.mark.parametrize(
        "text, registry, expected",
        [
            (
                MA_L_TXT,
                "MA-L",
                {
                    "001AA0": "Dell Inc.",
                    "C85CE2": "IEEE Registration Authority",
                    "8C1F64": "IEEE Registration Authority",
                },
            ),
            (
                MA_M_TXT,
                "MA-M",
                {
                    "C85CE27": "SYNERGY SYSTEMS AND SOLUTIONS",
                    "C85CE2A": "San Telequip (P) Ltd.,",
                },
            ),
            (
                MA_S_TXT,
                "MA-S",
                {
                    "8C1F64AFA": "DATA ELECTRONIC DEVICES, INC",
                    "8C1F64D0F": "Mecco LLC",
                },
            ),
            (
                MA_L_CSV,
                "MA-L",
                {"001AA0": "Dell Inc.", "C85CE2": "IEEE Registration Authority"},
            ),
            (
                MA_M_CSV,
                "MA-M",
                {"C85CE27": "SYNERGY SYSTEMS AND SOLUTIONS", "741AE09": "Private"},
            ),
            (
                MA_S_CSV,
                "MA-S",
                {
                    "8C1F64AFA": "DATA ELECTRONIC DEVICES, INC",
                    "8C1F64D0F": "Mecco LLC",
                },
            ),
        ],
        ids=["oui.txt", "mam.txt", "oui36.txt", "oui.csv", "mam.csv", "oui36.csv"],
    )
    def test_each_format(self, text, registry, expected):
        result = oui_lookup.parse_registry_text(text, strict=True)
        assert result.errors == []
        assert result.registry == registry
        assert result.entries == expected

    def test_hex_only_oui_txt_still_parses(self):
        # The committed oui-subset.txt fixture has only "(hex)" lines.
        text = "E0-06-30   (hex)\t\tSome Vendor\n70-F8-AE   (hex)\t\tOther\n"
        result = oui_lookup.parse_registry_text(text, strict=True)
        assert result.registry == "MA-L"
        assert result.entries == {"E00630": "Some Vendor", "70F8AE": "Other"}

    def test_bom_and_lowercase_csv(self):
        text = (
            chr(0xFEFF) + "Registry,Assignment,Organization Name\nMA-S,8c1f64afa,Acme\n"
        )
        result = oui_lookup.parse_registry_text(text, strict=True)
        assert result.entries == {"8C1F64AFA": "Acme"}

    @pytest.mark.parametrize(
        "text, fragment",
        [
            ("C8-5C-E   (hex)\t\tBroken\n", "malformed '(hex)'"),
            ("700000-7FFFFF     (base 16)\t\tNo parent\n", "without a '(hex)'"),
            (
                "C8-5C-E2   (hex)\t\tX\n700000-70FFFF     (base 16)\t\tX\n",
                "neither an MA-M nor an MA-S",
            ),
            (
                "C8-5C-E2   (hex)\t\tX\n7A0000-8A0000     (base 16)\t\tX\n",
                "neither",
            ),
            (
                "C8-5C-E2   (hex)\t\tX\n780000-87FFFF     (base 16)\t\tX\n",
                "block boundary",
            ),
            (
                MA_M_TXT + "8C-1F-64   (hex)\t\tY\nAFA000-AFAFFF     (base 16)\t\tY\n",
                "MA-S entry in a MA-M file",
            ),
            ("00-1A-A0   (hex)\t\tDell\n001AA1     (base 16)\t\tDell\n", "match"),
            ("Registry,Assignment,Organization Name\nMA-L,001AA,Dell\n", "6 hex"),
            ("Registry,Assignment,Organization Name\nMA-X,001AA0,Dell\n", "unknown"),
            (
                "Registry,Assignment,Organization Name\nMA-L,001AA0,Dell\n"
                "MA-M,C85CE27,Synergy\n",
                "MA-M entry in a MA-L file",
            ),
            ("Registry,Assignment,Organization Name\nMA-L,001AA0,  \n", "empty"),
            ("Registry,Assignment,Organization Name\nMA-L,001AA0\n", "3 columns"),
            ("Registry,Assignment,Name\nMA-L,001AA0,Dell\n", "header"),
        ],
    )
    def test_strict_errors(self, text, fragment):
        result = oui_lookup.parse_registry_text(text, strict=True)
        assert result.errors, result
        assert fragment in " ".join(result.errors)

    def test_long_vendor_rejected_when_strict_cut_otherwise(self):
        text = "00-1A-A0   (hex)\t\t" + "A" * 300 + "\n"
        assert oui_lookup.parse_registry_text(text, strict=True).errors
        lax = oui_lookup.parse_registry_text(text, strict=False)
        assert len(lax.entries["001AA0"]) == oui_lookup.MAX_VENDOR_LEN

    def test_check_upload_rejects_binary_non_utf8_empty_and_short(self, monkeypatch):
        for data in (b"\x00\x01\x02", b"\xff\xfe\xfa", b"", b"hello world\n"):
            with pytest.raises(oui_lookup.OuiFileError):
                oui_lookup.check_uploaded_file(data)
        monkeypatch.setattr(
            oui_lookup, "MIN_VALID_ENTRIES", {"MA-L": 3, "MA-M": 3, "MA-S": 3}
        )
        with pytest.raises(oui_lookup.OuiFileError, match="at least 3"):
            oui_lookup.check_uploaded_file(MA_S_CSV.encode())

    def test_check_upload_lists_at_most_five_errors(self):
        text = "".join(f"C8-5C-{i:02X}X   (hex)\t\tBad\n" for i in range(9))
        with pytest.raises(oui_lookup.OuiFileError) as exc:
            oui_lookup.check_uploaded_file(text.encode())
        assert "and 4 more" in str(exc.value)


# --- lookup ------------------------------------------------------------------


@pytest.mark.unit
class TestLongestPrefix:
    @pytest.fixture(autouse=True)
    def _three_tables(self, oui_dirs):
        cache, _ = oui_dirs
        (cache / "oui.txt").write_text(MA_L_TXT)
        (cache / "mam.txt").write_text(MA_M_TXT)
        (cache / "oui36.txt").write_text(MA_S_TXT)
        oui_lookup.load_oui_database(force=True)

    @pytest.mark.parametrize(
        "mac, vendor",
        [
            # MA-M block inside an IEEE-held MA-L prefix
            ("C8:5C:E2:71:23:45", "SYNERGY SYSTEMS AND SOLUTIONS"),
            ("c8-5c-e2-a0-00-01", "San Telequip"),
            # MA-S block inside another IEEE-held MA-L prefix
            ("8C1F.64AF.A123", "DATA ELECTRONIC DEVICES, INC"),
            ("8c:1f:64:d0:ff:ff", "Mecco LLC"),
            # no smaller block: the MA-L owner
            ("C8:5C:E2:01:23:45", "IEEE Registration Authority"),
            ("8C:1F:64:AF:B0:00", "IEEE Registration Authority"),
            ("00:1A:A0:12:34:56", "Dell Inc."),
            ("FF:FF:FF:00:00:00", "Unknown"),
        ],
    )
    def test_lookup(self, mac, vendor):
        assert oui_lookup.get_vendor_from_mac(mac) == vendor

    def test_short_input_only_uses_ma_l(self):
        assert oui_lookup.get_vendor_from_mac("C85CE2") == "IEEE Registration Authority"
        assert oui_lookup.get_vendor_from_mac("C85CE27") == (
            "SYNERGY SYSTEMS AND SOLUTIONS"
        )

    def test_stats_list_every_table(self):
        stats = oui_lookup.get_oui_stats()
        assert stats["total_vendors"] == 7
        rows = {r["registry"]: r for r in stats["tables"]}
        assert [r["registry"] for r in stats["tables"]] == ["MA-S", "MA-M", "MA-L"]
        assert rows["MA-M"]["source"] == "downloaded"
        assert rows["MA-M"]["entries"] == 2
        assert rows["MA-M"]["prefix_bits"] == 28
        assert rows["MA-L"]["downloaded_at"]


# --- sources -----------------------------------------------------------------


@pytest.mark.unit
class TestSourceOrder:
    def _bundle(self, name: str, entries: dict) -> None:
        reg = _reg(name)
        oui_lookup.write_table_file(
            oui_lookup.OUI_BUNDLED_DIR / f"{reg.slug}.tsv.gz",
            reg.name,
            entries,
            {"snapshot_date": "2026-01-02"},
        )

    def test_uploaded_wins_then_downloaded_then_bundled(self, oui_dirs):
        cache, _ = oui_dirs
        self._bundle("MA-L", {"001AA0": "Bundled Dell"})
        oui_lookup.load_oui_database(force=True)
        assert oui_lookup.get_vendor_from_mac("00:1a:a0:00:00:01") == "Bundled Dell"
        row = oui_lookup.get_table_status()[2]
        assert (row["source"], row["updated_at"]) == ("bundled", "2026-01-02")
        assert row["bundled_date"] == "2026-01-02"

        (cache / "oui.txt").write_text("00-1A-A0   (hex)\t\tDownloaded Dell\n")
        oui_lookup.load_oui_database(force=True)
        assert oui_lookup.get_vendor_from_mac("00:1a:a0:00:00:01") == "Downloaded Dell"

        oui_lookup.install_uploaded_table(
            b"00-1A-A0   (hex)\t\tUploaded Dell\n", "oui.txt", "admin"
        )
        assert oui_lookup.get_vendor_from_mac("00:1a:a0:00:00:01") == "Uploaded Dell"
        row = oui_lookup.get_table_status()[2]
        assert row["source"] == "uploaded"
        assert row["file_name"] == "oui.txt"
        assert row["has_upload"] is True

        # A refresh does not beat an upload.
        oui_lookup.load_oui_database(force=True)
        assert oui_lookup.get_vendor_from_mac("00:1a:a0:00:00:01") == "Uploaded Dell"

        assert oui_lookup.remove_uploaded_table("MA-L") is True
        assert oui_lookup.get_vendor_from_mac("00:1a:a0:00:00:01") == "Downloaded Dell"
        assert oui_lookup.remove_uploaded_table("MA-L") is False

        (cache / "oui.txt").unlink()
        oui_lookup.load_oui_database(force=True)
        assert oui_lookup.get_vendor_from_mac("00:1a:a0:00:00:01") == "Bundled Dell"

    def test_each_registry_picks_its_own_source(self, oui_dirs):
        cache, _ = oui_dirs
        self._bundle("MA-M", {"C85CE27": "Bundled Synergy"})
        self._bundle("MA-S", {"8C1F64AFA": "Bundled Data"})
        (cache / "oui36.txt").write_text(MA_S_TXT)
        oui_lookup.install_uploaded_table(MA_L_CSV.encode(), "oui.csv")
        sources = {r["registry"]: r["source"] for r in oui_lookup.get_table_status()}
        assert sources == {"MA-S": "downloaded", "MA-M": "bundled", "MA-L": "uploaded"}

    def test_corrupt_upload_falls_back(self, oui_dirs):
        cache, _ = oui_dirs
        (cache / "oui.txt").write_text("00-1A-A0   (hex)\t\tDownloaded Dell\n")
        upload = cache / "uploaded" / "ma-l.tsv"
        upload.parent.mkdir()
        upload.write_text("# registry: MA-L\nnot a table\n")
        oui_lookup.load_oui_database(force=True)
        assert oui_lookup.get_vendor_from_mac("00:1a:a0:00:00:01") == "Downloaded Dell"

    def test_wrong_registry_in_downloaded_slot_is_ignored(self, oui_dirs):
        cache, _ = oui_dirs
        (cache / "mam.txt").write_text(MA_S_TXT)
        oui_lookup.load_oui_database(force=True)
        assert oui_lookup.get_table_status()[1]["source"] == "none"

    def test_no_data_anywhere(self, oui_dirs):
        oui_lookup.load_oui_database(force=True)
        assert oui_lookup.get_vendor_from_mac("00:1a:a0:00:00:01") == "Unknown"
        assert {r["source"] for r in oui_lookup.get_table_status()} == {"none"}


@pytest.mark.unit
class TestShippedSnapshot:
    """The snapshot in netmapper/oui_data/ is complete and dated."""

    _DIR = Path(oui_lookup.__file__).parent / "oui_data"

    @pytest.mark.parametrize("name", ["MA-L", "MA-M", "MA-S"])
    def test_snapshot_file(self, name):
        reg = _reg(name)
        path = self._DIR / f"{reg.slug}.tsv.gz"
        assert path.stat().st_size < 1024 * 1024  # pre-commit large-file limit
        entries, header = oui_lookup._read_table_file(path, reg)
        assert header["registry"] == name
        assert header["snapshot_date"]
        assert header["source"] == reg.url
        assert len(entries) >= oui_lookup.MIN_VALID_ENTRIES[name]


# --- API ---------------------------------------------------------------------


def _upload(client, data: bytes, headers=None, name="mam.csv"):
    return client.post(
        "/system/oui/upload",
        files={"file": (name, io.BytesIO(data), "text/csv")},
        headers=headers or {},
    )


def _audit(test_db, action):
    return test_db.query(AuditLog).filter(AuditLog.action == action).all()


class TestUploadApi:
    def test_admin_upload_stores_table_and_audits(
        self, client, test_db, auth_headers, oui_dirs
    ):
        resp = _upload(client, MA_M_CSV.encode(), auth_headers, "../../mam.csv")
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert (body["registry"], body["entries"]) == ("MA-M", 2)
        row = {t["registry"]: t for t in body["tables"]}["MA-M"]
        assert row["source"] == "uploaded"
        assert row["file_name"] == "mam.csv"
        assert oui_lookup.get_vendor_from_mac("c8:5c:e2:70:00:01") == (
            "SYNERGY SYSTEMS AND SOLUTIONS"
        )
        rows = _audit(test_db, "oui_table.upload")
        assert len(rows) == 1
        assert rows[0].target_id == "MA-M"
        assert rows[0].actor_username == "test-admin"

        stats = client.get("/system/oui-stats", headers=auth_headers).json()
        tables = {t["registry"]: t for t in stats["oui_database"]["tables"]}
        assert tables["MA-M"]["source"] == "uploaded"

    def test_invalid_file_is_422_and_not_audited(
        self, client, test_db, auth_headers, oui_dirs
    ):
        bad = MA_M_CSV + "MA-M,ZZZ,Broken,\r\n"
        resp = _upload(client, bad.encode(), auth_headers)
        assert resp.status_code == 422
        assert "line 4" in resp.text
        assert _audit(test_db, "oui_table.upload") == []
        assert not (oui_dirs[0] / "uploaded").exists()

    def test_size_cap(self, client, test_db, auth_headers, oui_dirs, monkeypatch):
        monkeypatch.setattr(oui_api, "MAX_UPLOAD_BYTES", 64)
        resp = _upload(client, MA_M_CSV.encode(), auth_headers)
        assert resp.status_code == 413
        assert _audit(test_db, "oui_table.upload") == []

    def test_viewer_is_403(self, client, viewer_headers, oui_dirs):
        assert _upload(client, MA_M_CSV.encode(), viewer_headers).status_code == 403

    def test_unauthenticated_is_401(self, client, oui_dirs):
        client.cookies.clear()
        assert _upload(client, MA_M_CSV.encode()).status_code == 401

    def test_cookie_session_needs_csrf(self, client, admin_session_headers, oui_dirs):
        assert _upload(client, MA_M_CSV.encode()).status_code == 403
        resp = _upload(client, MA_M_CSV.encode(), admin_session_headers)
        assert resp.status_code == 200, resp.text

    def test_busy_is_409_and_rolls_back_audit(
        self, client, test_db, auth_headers, oui_dirs
    ):
        assert oui_lookup._update_lock.acquire(blocking=False)
        try:
            resp = _upload(client, MA_M_CSV.encode(), auth_headers)
        finally:
            oui_lookup._update_lock.release()
        assert resp.status_code == 409
        assert _audit(test_db, "oui_table.upload") == []


class TestRemoveUploadApi:
    def test_remove(self, client, test_db, auth_headers, oui_dirs):
        assert _upload(client, MA_M_CSV.encode(), auth_headers).status_code == 200
        resp = client.delete("/system/oui/upload/ma-m", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        row = {t["registry"]: t for t in resp.json()["tables"]}["MA-M"]
        assert row["source"] == "none"
        assert row["has_upload"] is False
        assert len(_audit(test_db, "oui_table.upload_remove")) == 1

    def test_nothing_to_remove_is_404(self, client, test_db, auth_headers, oui_dirs):
        assert (
            client.delete("/system/oui/upload/MA-S", headers=auth_headers).status_code
            == 404
        )
        assert (
            client.delete("/system/oui/upload/MA-X", headers=auth_headers).status_code
            == 404
        )
        assert _audit(test_db, "oui_table.upload_remove") == []

    def test_viewer_is_403(self, client, viewer_headers, oui_dirs):
        resp = client.delete("/system/oui/upload/MA-M", headers=viewer_headers)
        assert resp.status_code == 403

    def test_cookie_session_needs_csrf(self, client, admin_session_headers, oui_dirs):
        assert client.delete("/system/oui/upload/MA-M").status_code == 403


class TestRefreshApi:
    def test_refresh_reports_each_registry_and_audits(
        self, client, test_db, auth_headers, oui_dirs, monkeypatch
    ):
        cache, _ = oui_dirs

        def fake_download(reg):
            if reg.name == "MA-S":
                (cache / reg.file_name).write_text(MA_S_TXT)
                return True, "2 entries"
            return False, "download failed: ConnectionError"

        monkeypatch.setattr(oui_lookup, "download_registry", fake_download)
        resp = client.post("/system/oui/refresh", headers=auth_headers)
        assert resp.status_code == 200, resp.text
        results = {r["registry"]: r for r in resp.json()["results"]}
        assert results["MA-S"]["ok"] is True
        assert results["MA-L"]["ok"] is False
        tables = {t["registry"]: t for t in resp.json()["tables"]}
        assert tables["MA-S"]["source"] == "downloaded"
        rows = _audit(test_db, "oui_table.refresh")
        assert len(rows) == 1

    def test_busy_is_409(self, client, auth_headers, oui_dirs):
        assert oui_lookup._update_lock.acquire(blocking=False)
        try:
            resp = client.post("/system/oui/refresh", headers=auth_headers)
        finally:
            oui_lookup._update_lock.release()
        assert resp.status_code == 409

    def test_viewer_is_403(self, client, viewer_headers, oui_dirs):
        assert (
            client.post("/system/oui/refresh", headers=viewer_headers).status_code
            == 403
        )

    def test_cookie_session_needs_csrf(self, client, admin_session_headers, oui_dirs):
        assert client.post("/system/oui/refresh").status_code == 403
