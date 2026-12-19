"""The insecure development fallbacks warn with the right setting names.

crypto.py and security.py write the setting names into the warning text
instead of passing the ENV_* constants (CodeQL reads a variable named
*PASSPHRASE or *SECRET as a secret value). These tests keep the text in step
with the constants, and check that no value reaches the log line.
"""

from __future__ import annotations

import logging
from types import SimpleNamespace

import pytest

from netmapper import crypto, security


def _no_secrets() -> SimpleNamespace:
    return SimpleNamespace(resolve=lambda name, default=None: default)


@pytest.mark.unit
def test_crypto_dev_key_warning_names_settings(monkeypatch, caplog):
    monkeypatch.setenv("NETMAPPER_ENV", "development")
    monkeypatch.setattr(crypto, "_secrets_provider", _no_secrets())
    with caplog.at_level(logging.WARNING, logger=crypto.logger.name):
        crypto._get_fernet.__wrapped__()
    text = caplog.text
    assert crypto.ENV_KEY in text
    assert crypto.ENV_PASSPHRASE in text
    assert crypto._INSECURE_DEV_SEED not in text


@pytest.mark.unit
def test_jwt_dev_secret_warning_names_setting(monkeypatch, caplog):
    monkeypatch.setattr(security, "_secrets_provider", _no_secrets())
    with caplog.at_level(logging.WARNING, logger=security.logger.name):
        secret = security._jwt_secret()
    text = caplog.text
    assert security.ENV_JWT_SECRET in text
    assert secret not in text
