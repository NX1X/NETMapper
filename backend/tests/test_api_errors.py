"""One error body: every error response has ``detail`` and a machine ``code``.

Also covers the ``Retry-After`` header on every 429 (tool busy and rate
limits) and checks that the error-code table in docs/api/reference.md lists
every code in ``api_errors.ERROR_CODES``.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from pydantic import BaseModel

from netmapper import api_errors, network_tools
from netmapper.api_errors import ERROR_CODES, STATUS_CODES, install_error_handlers
from netmapper.api_tokens import generate_token, hash_token
from netmapper.database import ApiToken, ScanHistory
from netmapper.exceptions import (
    APIError,
    DatabaseOperationError,
    DeviceUnreachableError,
    DuplicateEntryError,
    InvalidIPAddressError,
)

REFERENCE_MD = Path(__file__).resolve().parents[2] / "docs" / "api" / "reference.md"


@pytest.fixture(autouse=True)
def _fresh_gate():
    network_tools.TOOL_GATE.reset()
    yield
    network_tools.TOOL_GATE.reset()


class Body(BaseModel):
    n: int


def _probe_app() -> TestClient:
    """A small app with the shared handlers, for the exception mapping."""
    probe = FastAPI()
    install_error_handlers(probe)

    @probe.get("/http/{status}")
    def _http(status: int):
        raise HTTPException(status_code=status, detail=f"status {status}")

    @probe.get("/explicit")
    def _explicit():
        raise APIError(409, "busy", code="scan_in_progress", headers={"X-A": "1"})

    @probe.get("/structured")
    def _structured():
        raise HTTPException(409, detail={"code": "ssh_host_key_changed", "m": 1})

    @probe.post("/validate")
    def _validate(body: Body):
        return body

    @probe.get("/nm/unreachable")
    def _unreachable():
        raise DeviceUnreachableError("10.0.0.1")

    @probe.get("/nm/duplicate")
    def _duplicate():
        raise DuplicateEntryError("Switch", "sw1")

    @probe.get("/nm/invalid-ip")
    def _invalid_ip():
        raise InvalidIPAddressError("999.1.1.1")

    @probe.get("/nm/db")
    def _db():
        raise DatabaseOperationError("insert", reason="driver said secret-ish text")

    @probe.get("/boom")
    def _boom():
        raise RuntimeError("unexpected")

    return TestClient(probe, raise_server_exceptions=False)


class TestStatusDefaults:
    @pytest.mark.parametrize("status", [400, 401, 403, 404, 409, 410, 422, 503])
    def test_http_exception_gets_status_code(self, status):
        resp = _probe_app().get(f"/http/{status}")
        assert resp.status_code == status
        assert resp.json() == {
            "detail": f"status {status}",
            "code": STATUS_CODES[status],
        }

    def test_unknown_status_falls_back(self):
        assert api_errors.code_for_status(418) == "bad_request"
        assert api_errors.code_for_status(599) == "internal_error"

    def test_unknown_route_is_not_found(self):
        resp = _probe_app().get("/no/such/route")
        assert resp.status_code == 404
        assert resp.json() == {"detail": "Not Found", "code": "not_found"}

    def test_wrong_method_is_method_not_allowed(self):
        resp = _probe_app().delete("/explicit")
        assert resp.status_code == 405
        assert resp.json()["code"] == "method_not_allowed"

    def test_http_429_without_header_gets_default_retry_after(self):
        resp = _probe_app().get("/http/429")
        assert resp.json()["code"] == "rate_limited"
        assert resp.headers["Retry-After"] == str(
            api_errors.DEFAULT_RETRY_AFTER_SECONDS
        )


class TestSpecificCodes:
    def test_api_error_sets_code_and_keeps_headers(self):
        resp = _probe_app().get("/explicit")
        assert resp.status_code == 409
        assert resp.json() == {"detail": "busy", "code": "scan_in_progress"}
        assert resp.headers["X-A"] == "1"

    def test_api_error_is_an_http_exception(self):
        assert isinstance(APIError(400, "x", code="bad_request"), HTTPException)

    def test_code_inside_structured_detail_wins(self):
        body = _probe_app().get("/structured").json()
        assert body["code"] == "ssh_host_key_changed"
        assert body["detail"] == {"code": "ssh_host_key_changed", "m": 1}

    def test_validation_error_keeps_detail_list(self):
        resp = _probe_app().post("/validate", json={"n": "not-a-number"})
        assert resp.status_code == 422
        body = resp.json()
        assert body["code"] == "validation_error"
        assert isinstance(body["detail"], list)
        assert body["detail"][0]["loc"] == ["body", "n"]
        assert set(body) == {"detail", "code"}


class TestNetmapperExceptions:
    def test_device_unreachable(self):
        resp = _probe_app().get("/nm/unreachable")
        assert resp.status_code == 502
        assert resp.json()["code"] == "device_unreachable"
        assert "10.0.0.1" in resp.json()["detail"]

    def test_duplicate_is_conflict(self):
        resp = _probe_app().get("/nm/duplicate")
        assert resp.status_code == 409
        assert resp.json()["code"] == "conflict"

    def test_validation_exception(self):
        resp = _probe_app().get("/nm/invalid-ip")
        assert resp.status_code == 422
        assert resp.json()["code"] == "validation_error"

    def test_database_error_hides_message(self):
        resp = _probe_app().get("/nm/db")
        assert resp.status_code == 500
        assert resp.json() == {
            "detail": "Internal Server Error",
            "code": "database_error",
        }

    def test_unhandled_exception_is_internal_error(self):
        resp = _probe_app().get("/boom")
        assert resp.status_code == 500
        assert resp.json() == {
            "detail": "Internal Server Error",
            "code": "internal_error",
        }


class TestRealRoutes:
    def test_401_auth_required(self, client):
        client.cookies.clear()
        resp = client.get("/devices")
        assert resp.status_code == 401
        assert resp.json()["code"] == "auth_required"
        assert resp.json()["detail"] == "Could not validate credentials"

    def test_403_forbidden(self, client, viewer_headers):
        resp = client.get("/admin/users", headers=viewer_headers)
        assert resp.status_code == 403
        assert resp.json()["code"] == "forbidden"

    def test_404_not_found(self, client, auth_headers):
        resp = client.get("/devices/999999", headers=auth_headers)
        assert resp.status_code == 404
        assert resp.json() == {"detail": "Device not found", "code": "not_found"}

    def test_422_validation_error(self, client, auth_headers):
        resp = client.get("/devices", params={"limit": 0}, headers=auth_headers)
        assert resp.status_code == 422
        assert resp.json()["code"] == "validation_error"
        assert isinstance(resp.json()["detail"], list)

    def test_csrf_failed(self, client, admin_session_headers):
        resp = client.post(
            "/switches",
            json={"name": "x", "ip_address": "10.0.0.9", "username": "u"},
            headers={"X-CSRF-Token": "wrong"},
        )
        assert resp.status_code == 403
        assert resp.json() == {
            "detail": "csrf token missing or mismatch",
            "code": "csrf_failed",
        }

    def test_read_token_write_is_insufficient_scope(self, client, test_db, admin_user):
        plaintext, prefix = generate_token()
        test_db.add(
            ApiToken(
                user_id=admin_user.id,
                name="ro",
                token_hash=hash_token(plaintext),
                token_prefix=prefix,
                scope="read",
            )
        )
        test_db.commit()
        client.cookies.clear()
        headers = {"Authorization": f"Bearer {plaintext}"}
        resp = client.delete("/devices/1", headers=headers)
        assert resp.status_code == 403
        assert resp.json()["code"] == "insufficient_scope"
        probe = client.get(
            "/tools/ping", params={"target": "10.0.0.1"}, headers=headers
        )
        assert probe.status_code == 403
        assert probe.json()["code"] == "insufficient_scope"

    def test_scan_in_progress(self, client, test_db, auth_headers):
        test_db.add(ScanHistory(scan_id=4242, status="running", trigger="manual"))
        test_db.commit()
        resp = client.post("/scan", headers=auth_headers)
        assert resp.status_code == 409
        body = resp.json()
        assert body["code"] == "scan_in_progress"
        assert body["detail"]["scan_id"] == 4242


class TestRetryAfter:
    def test_tool_busy_sync_route(self, client, auth_headers, admin_user):
        from netmapper.main import TOOL_BUSY_RETRY_AFTER_SECONDS

        network_tools.TOOL_GATE.acquire(admin_user.id)
        resp = client.get(
            "/tools/ping", params={"target": "10.0.0.1"}, headers=auth_headers
        )
        assert resp.status_code == 429
        assert resp.json()["code"] == "tool_busy"
        assert resp.headers["Retry-After"] == str(TOOL_BUSY_RETRY_AFTER_SECONDS)

    def test_tool_busy_async_route(self, client, auth_headers):
        for i in range(network_tools.GLOBAL_TOOL_SLOTS):
            network_tools.TOOL_GATE.acquire(f"other-{i}")
        resp = client.post(
            "/tools/ping/runs", json={"target": "10.0.0.1"}, headers=auth_headers
        )
        assert resp.status_code == 429
        assert resp.json()["code"] == "tool_busy"
        assert int(resp.headers["Retry-After"]) > 0

    def test_login_rate_limit(self, client):
        from netmapper.auth import reset_login_rate_limiter

        reset_login_rate_limiter()
        codes = []
        resp = None
        for _ in range(8):
            resp = client.post("/auth/login", data={"username": "x", "password": "y"})
            codes.append(resp.status_code)
            if resp.status_code == 429:
                break
        assert resp is not None and resp.status_code == 429, codes
        body = resp.json()
        assert body["code"] == "rate_limited"
        assert body["error"] == "rate_limit_exceeded"
        assert body["detail"].startswith("Rate limit exceeded")
        # The login limit is per minute: the wait is inside that window.
        assert 1 <= int(resp.headers["Retry-After"]) <= 60

    def test_api_token_rate_limit(self, client, test_db, admin_user, monkeypatch):
        from slowapi import Limiter

        from netmapper import auth

        tiny = Limiter(
            key_func=auth._api_key_func,
            default_limits=["2/minute"],
            headers_enabled=True,
        )
        monkeypatch.setattr(auth, "api_limiter", tiny)
        plaintext, prefix = generate_token()
        test_db.add(
            ApiToken(
                user_id=admin_user.id,
                name="limited",
                token_hash=hash_token(plaintext),
                token_prefix=prefix,
                scope="read",
            )
        )
        test_db.commit()
        client.cookies.clear()
        headers = {"Authorization": f"Bearer {plaintext}"}
        try:
            responses = [client.get("/devices", headers=headers) for _ in range(5)]
        finally:
            tiny.reset()
        limited = [r for r in responses if r.status_code == 429]
        assert limited, [r.status_code for r in responses]
        assert limited[0].json()["code"] == "rate_limited"
        assert 1 <= int(limited[0].headers["Retry-After"]) <= 60


def test_every_status_default_is_documented_in_error_codes():
    assert set(STATUS_CODES.values()) <= set(ERROR_CODES)


def test_reference_doc_lists_every_code():
    text = REFERENCE_MD.read_text(encoding="utf-8")
    section = text.split("## Error codes", 1)
    assert len(section) == 2, "docs/api/reference.md needs an '## Error codes' section"
    body = section[1].split("\n## ", 1)[0]
    documented = set(re.findall(r"^\| `([a-z0-9_]+)` \|", body, flags=re.MULTILINE))
    assert documented == set(ERROR_CODES), {
        "missing in docs": sorted(set(ERROR_CODES) - documented),
        "not in ERROR_CODES": sorted(documented - set(ERROR_CODES)),
    }
