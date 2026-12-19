"""
Symmetric encryption for sensitive data at rest (e.g. switch passwords).

Key resolution order (first match wins), cached for the process lifetime:

1. ``NETMAPPER_ENCRYPTION_KEY`` -- a urlsafe-base64 Fernet key
   (generate: ``python -c "from cryptography.fernet import Fernet;
   print(Fernet.generate_key().decode())"``). Recommended for production.
2. ``NETMAPPER_ENCRYPTION_PASSPHRASE`` -- any string; a Fernet key is derived
   from it via PBKDF2-HMAC-SHA256 with a fixed application salt. The salt is
   static *by design* so the derived key is stable across restarts and the
   database stays decryptable; security therefore rests on the passphrase
   being strong and secret.
3. Neither set -> a deterministic, **insecure** development key is used and a
   loud warning is logged on every startup. Data is still encrypted, but the
   key is derivable from this source file, so it provides no real protection.
   Never run production without option 1 or 2. The production secrets gate
   (see ``main.py`` startup) hard-fails before this fallback is used when
   ``NETMAPPER_ENV=production``.

Outside production, ``decrypt()`` returns its input unchanged if the value is
not a valid Fernet token. This lets pre-existing plaintext rows (written
before encryption was introduced) be read back transparently, and
re-encrypted on the next write. No migration script is required.

In production (``NETMAPPER_ENV=production``) that fallback is off: a value
that does not decrypt raises ``DecryptionError``. Returning it would hand a
ciphertext (wrong key) or an unprotected value to the caller, for example as
an SSH password. The dev-key fallback is also refused in production.

The module also exposes ``EncryptedJSON``, a TypeDecorator that JSON-encodes a
Python dict/list and then Fernet-encrypts the resulting string before write,
and reverses on read. Used by ``NotificationChannel.config`` to keep webhook
URLs / SMTP passwords / API tokens out of the on-disk database.
"""

import base64
import json
import logging
import os
from functools import lru_cache

from netmapper import secrets_provider as _secrets_provider

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from sqlalchemy import Text, TypeDecorator

logger = logging.getLogger(__name__)

# Static, non-secret application salt for passphrase-derived keys. Changing
# this value invalidates all data encrypted via NETMAPPER_ENCRYPTION_PASSPHRASE.
_PBKDF2_SALT = b"netmapper-credential-encryption-v1"
_PBKDF2_ITERATIONS = 480_000

# Fixed seed used only when no key/passphrase is configured (dev fallback).
_INSECURE_DEV_SEED = "netmapper-INSECURE-development-key-do-not-use-in-prod"

ENV_KEY = "NETMAPPER_ENCRYPTION_KEY"
ENV_PASSPHRASE = "NETMAPPER_ENCRYPTION_PASSPHRASE"


class DecryptionError(RuntimeError):
    """A stored secret could not be decrypted (production only).

    The message never contains the stored value.
    """


def _is_production() -> bool:
    """True when ``NETMAPPER_ENV`` is ``production`` (trimmed, any case).

    Read on every call, not cached, so tests can flip the environment.
    Mirrors ``security.is_production`` without importing it (that module
    imports this one).
    """
    return os.environ.get("NETMAPPER_ENV", "development").strip().lower() == (
        "production"
    )


def _decrypt_failed(kind: str) -> DecryptionError:
    return DecryptionError(
        f"A stored {kind} could not be decrypted with the configured key. "
        f"Check that {ENV_KEY} (or {ENV_PASSPHRASE}) is the key the data was "
        "written with. Plaintext fallback is disabled in production."
    )


def _derive_key(passphrase: str) -> bytes:
    """Derive a urlsafe-base64 Fernet key from a passphrase via PBKDF2."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_PBKDF2_SALT,
        iterations=_PBKDF2_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))


@lru_cache(maxsize=1)
def _get_fernet() -> Fernet:
    """Resolve and cache the Fernet instance.

    Key resolution goes through secrets_provider.resolve() so that the
    FileSecretsProvider and (when it ships) the VaultSecretsProvider can
    supply the key without changing this function's logic.  The env provider
    (default) simply reads os.environ, preserving all existing behavior.
    """
    raw_key = _secrets_provider.resolve(ENV_KEY)
    if raw_key:
        try:
            return Fernet(raw_key.encode("utf-8"))
        except (ValueError, TypeError) as exc:
            raise RuntimeError(
                f"{ENV_KEY} is set but is not a valid Fernet key: {exc}. "
                f'Generate one with: python -c "from cryptography.fernet '
                f'import Fernet; print(Fernet.generate_key().decode())"'
            ) from exc

    passphrase = _secrets_provider.resolve(ENV_PASSPHRASE)
    if passphrase:
        return Fernet(_derive_key(passphrase))

    if _is_production():
        # The startup secrets gate normally stops this earlier; this is the
        # last line, in case a code path reaches crypto before the gate.
        raise RuntimeError(
            f"NETMAPPER_ENV=production requires {ENV_KEY} or {ENV_PASSPHRASE}; "
            "the insecure development key is not used in production."
        )

    # The setting names are written out, not passed as ENV_KEY and
    # ENV_PASSPHRASE: CodeQL reads a variable called *PASSPHRASE as a secret
    # value (py/clear-text-logging-sensitive-data). Only the names are
    # logged. test_crypto_dev_key_warning_names_settings keeps the text in
    # step with the constants.
    logger.warning(
        "SECURITY: neither NETMAPPER_ENCRYPTION_KEY nor "
        "NETMAPPER_ENCRYPTION_PASSPHRASE is set. Falling back to a "
        "DETERMINISTIC INSECURE development key derived from source. Stored "
        "secrets are NOT protected. Set NETMAPPER_ENCRYPTION_KEY (preferred) "
        "or NETMAPPER_ENCRYPTION_PASSPHRASE before any production use."
    )
    return Fernet(_derive_key(_INSECURE_DEV_SEED))


def is_configured() -> bool:
    """True if a real key/passphrase is provided (i.e. not the dev fallback)."""
    return bool(
        _secrets_provider.resolve(ENV_KEY) or _secrets_provider.resolve(ENV_PASSPHRASE)
    )


def reset_cache_for_tests() -> None:
    """Clear the cached Fernet so tests can re-resolve after changing env."""
    _get_fernet.cache_clear()


def encrypt(value: str) -> str:
    """Encrypt a string. Returns a Fernet token as text."""
    if value is None:
        raise ValueError("encrypt() received None; callers must guard for None")
    return _get_fernet().encrypt(value.encode("utf-8")).decode("utf-8")


def decrypt(value: str) -> str:
    """Decrypt a Fernet token.

    Outside production, a ``value`` that is not a valid token (e.g. legacy
    plaintext) is returned unchanged so existing rows remain readable. In
    production it raises ``DecryptionError`` instead.
    """
    if value is None:
        raise ValueError("decrypt() received None; callers must guard for None")
    try:
        return _get_fernet().decrypt(value.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError):
        if _is_production():
            raise _decrypt_failed("secret") from None
        # Not ciphertext we produced -> assume legacy plaintext.
        return value


def decrypt_strict(value: str) -> str:
    """Decrypt a Fernet token, with no plaintext fallback in any environment.

    For secrets that were only ever written encrypted (for example the stored
    metrics token), a value that does not decrypt is a wrong key or a tampered
    row, never legacy plaintext. Raises ``DecryptionError``; the message never
    contains the stored value.
    """
    if value is None:
        raise ValueError("decrypt_strict() received None; callers must guard for None")
    try:
        return _get_fernet().decrypt(value.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError):
        raise _decrypt_failed("secret") from None


# ============================================
# EncryptedJSON SQLAlchemy column type
# ============================================


class EncryptedJSON(TypeDecorator):
    """Transparently Fernet-encrypts a JSON-serialisable value at rest.

    Stored as Text containing a Fernet token whose plaintext is the
    ``json.dumps`` of the Python value. Read-back tries Fernet-decrypt first;
    if the column holds legacy plaintext JSON (rows written before encryption
    was introduced) the plaintext JSON is parsed and returned unchanged so the
    row stays usable. Subsequent writes encrypt.

    Mirrors ``database.EncryptedString``'s passthrough behaviour. Used by
    ``NotificationChannel.config`` to keep webhook URLs / SMTP passwords /
    API tokens out of the on-disk database.

    Errors during decrypt/parse are logged WITHOUT including the column value
    (the value is a secret, by definition); only the exception type is named.
    """

    impl = Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        try:
            serialised = json.dumps(value, default=str)
        except (TypeError, ValueError) as exc:
            # Re-raise without the value so a crash report does not leak the
            # secret that was about to be written.
            raise ValueError(
                f"EncryptedJSON.process_bind_param: value is not JSON-serialisable "
                f"({type(exc).__name__})"
            ) from None
        return encrypt(serialised)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        if not isinstance(value, str):
            # JSON columns on some dialects can come back as already-decoded
            # Python objects (e.g. legacy Postgres JSON/JSONB). After this
            # migration the column type is Text everywhere, but a transitional
            # row could land here - treat it as legacy plaintext.
            return value
        # Try Fernet decrypt first; on failure fall through to legacy plaintext.
        try:
            decrypted = _get_fernet().decrypt(value.encode("utf-8")).decode("utf-8")
        except (InvalidToken, ValueError):
            if _is_production():
                raise _decrypt_failed("JSON config") from None
            # Legacy plaintext JSON path - try to parse, but if it is not even
            # JSON return the raw string so the caller can decide. Do NOT log
            # the value.
            try:
                return json.loads(value)
            except (TypeError, ValueError):
                logger.warning(
                    "EncryptedJSON: column value is neither a valid Fernet "
                    "token nor parseable JSON; returning raw string."
                )
                return value
        try:
            return json.loads(decrypted)
        except (TypeError, ValueError):
            # Decrypted ok but not JSON - shouldn't happen for rows we wrote,
            # but stay defensive without leaking the plaintext.
            logger.warning(
                "EncryptedJSON: decrypted value is not valid JSON; "
                "returning raw decrypted string."
            )
            return decrypted
