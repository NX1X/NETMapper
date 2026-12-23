"""The frontend nginx config must forward every backend route.

frontend/nginx.conf proxies the API by a regex list of first path segments.
A new route family that is missing from that list reaches the web app's
index.html instead of the backend (GET answers HTML, POST and DELETE answer
405). The unit tests mock the API, so only a real browser saw this for
/ssh-host-keys (2026-12-23). This test compares the list with the paths in
docs/api/openapi.json, which test_openapi_snapshot keeps in sync with the app.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

# Left out on purpose:
# - "" is "/", the web app itself.
# - "metrics" must not be reachable on the public port (see nginx.conf).
NOT_PROXIED = {"", "metrics"}


def _proxied_segments() -> set[str]:
    conf = (REPO / "frontend" / "nginx.conf").read_text(encoding="utf-8")
    match = re.search(r"location ~ \^/\(([^)]*)\)\(/\|\$\)", conf)
    assert match, "proxy regex not found in frontend/nginx.conf"
    return {part.replace("\\.", ".") for part in match.group(1).split("|")}


def _api_segments() -> set[str]:
    spec = json.loads(
        (REPO / "docs" / "api" / "openapi.json").read_text(encoding="utf-8")
    )
    return {path.strip("/").split("/")[0] for path in spec["paths"]}


def test_every_api_route_family_is_proxied() -> None:
    missing = sorted(_api_segments() - _proxied_segments() - NOT_PROXIED)
    assert (
        not missing
    ), "add these to the location regex in frontend/nginx.conf: " + ", ".join(missing)


def test_metrics_is_not_proxied() -> None:
    assert "metrics" not in _proxied_segments()
