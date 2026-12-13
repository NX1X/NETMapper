"""HTTP metrics label the route template, never the raw path.

Random unauthenticated paths must not create new series (memory exhaustion),
and secrets in a path (reset tokens) must never become a label value.
"""

from __future__ import annotations

import secrets
from types import SimpleNamespace

import pytest

from netmapper import metrics as _m

pytestmark = [pytest.mark.integration, pytest.mark.metrics]


def _duration_series() -> set:
    """Label sets of the request-duration histogram currently registered."""
    if _m._PROM_AVAILABLE:
        out = set()
        for metric in _m.HTTP_REQUEST_DURATION.collect():
            for sample in metric.samples:
                if sample.name.endswith("_count"):
                    out.add((sample.labels["method"], sample.labels["path_template"]))
        return out
    return set(_m._http_durations.keys())


def test_route_template_label_helper():
    route = SimpleNamespace(path="/switches/{switch_id}")
    assert _m.route_template_label({"route": route}) == "/switches/{switch_id}"
    assert _m.route_template_label({}) == _m.UNMATCHED_ROUTE_LABEL
    assert _m._normalise_method("get") == "GET"
    assert _m._normalise_method("BREW") == "OTHER"


def test_thousand_random_paths_add_at_most_one_series(client):
    client.get("/health")
    before = _duration_series()
    for _ in range(1000):
        client.get(f"/nope/{secrets.token_hex(8)}")
    added = _duration_series() - before
    assert len(added) <= 1, added
    assert all(path == _m.UNMATCHED_ROUTE_LABEL for _, path in added)


def test_path_params_and_secrets_never_become_labels(client):
    token = "resettoken" + secrets.token_hex(8)
    client.get(f"/switches/{secrets.randbelow(10_000) + 1}")
    client.get(f"/auth/reset-password/{token}")
    labels = {path for _, path in _duration_series()}
    assert not any(token in p for p in labels)
    assert "/switches/{switch_id}" in labels


def test_unknown_methods_share_one_label(client):
    client.request("BREW", "/health")
    methods = {m for m, _ in _duration_series()}
    assert "BREW" not in methods
