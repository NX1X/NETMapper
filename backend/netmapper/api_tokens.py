"""api_tokens.py - Service-account API token generation, hashing, and verification.

Per-token scope + expiry + last_used_at; token shown once on
creation, never again.

Design notes:

* New tokens (since 0.2.0) have the form ``nmt_<body><checksum>``, 42
  characters in all:

  - ``nmt_``: fixed marker, so secret scanners can find leaked tokens.
  - ``<body>``: 32 random base62 characters (``0-9A-Za-z``), about 190 bits
    of entropy; well beyond the 128-bit minimum for bearer secrets.
  - ``<checksum>``: 6 base62 characters, the CRC32 of the body. It is not a
    secret. It lets scanners and ``auth._try_api_token_auth`` reject a
    mistyped or made-up token offline, before any database lookup.

  Regex: ``nmt_[0-9A-Za-z]{38}`` (see ``TOKEN_REGEX``). Base62 has no ``-``
  or ``_``, so a double-click selects the whole token and the format parses
  unambiguously. ``token_prefix`` stores ``nmt_`` plus the first 8 body
  characters: the same 8 secret characters that legacy tokens expose there,
  never more. The auth lookup uses these 12 characters.
* Legacy tokens (before 0.2.0) are 32 URL-safe base64 characters with no
  marker. Their first 8 characters are the ``token_prefix``. They keep
  working unchanged.
* Hashing is bcrypt via ``netmapper.password_hash``, the same code that hashes
  user passwords.
  bcrypt is appropriate here: API tokens are long-lived and must be re-verified on
  every request, but the prefix-lookup narrows the candidate set to one row before
  bcrypt runs, so the per-request cost is a single bcrypt comparison, not a table
  scan. The token entropy is high enough that rainbow tables are infeasible.
* Scope is a space-separated whitelist string. parse_scope() converts it to a
  frozenset for fast membership tests. Only the whitelist below is valid; anything
  else is rejected at create time.
* Core ships two coarse scopes, ``read`` and ``write``, enforced once in
  ``auth.get_current_user``: a ``read`` token may call only GET / HEAD /
  OPTIONS (403 otherwise); a ``write`` token acts with the creator's
  permissions. An extension can register a fine-grained vocabulary
  (``read:devices`` ...) and the ``require_scope()`` dependency that
  enforces it per endpoint. A token whose stored scope is not valid in the
  running edition authenticates with an empty scope set, which is
  read-only (see ``auth._try_api_token_auth``).
"""

from __future__ import annotations

import re
import secrets
import string
import zlib

from netmapper.password_hash import hash_secret, verify_secret

# ---------------------------------------------------------------------------
# Scope vocabulary
# ---------------------------------------------------------------------------

# Scopes built into NETMapper Core. Edition plugins add finer-grained ones
# through netmapper.extensions.register_token_scopes().
VALID_SCOPES: frozenset[str] = frozenset({"read", "write"})


def valid_scopes() -> frozenset[str]:
    """Core scopes plus any registered by an edition plugin."""
    from netmapper import extensions  # noqa: PLC0415

    return VALID_SCOPES | extensions.token_scopes()


def parse_scope(scope: str) -> frozenset[str]:
    """Parse a space-separated scope string into a frozenset of permission strings.

    Raises ValueError if any token is not in ``valid_scopes()``.
    """
    parts = scope.split() if scope.strip() else []
    allowed = valid_scopes()
    unknown = frozenset(parts) - allowed
    if unknown:
        raise ValueError(
            f"Unknown scope(s): {', '.join(sorted(unknown))}. "
            f"Valid scopes: {', '.join(sorted(allowed))}"
        )
    return frozenset(parts)


def effective_scope(scope: str) -> frozenset[str]:
    """The scopes of a stored token that count now.

    A scope of an extension that is off drops out. The other scopes of the
    token stay, and a token with none left is read-only. Any other unknown
    scope raises ValueError, as in :func:`parse_scope`.
    """
    from netmapper import extensions  # noqa: PLC0415

    off = extensions.off_token_scopes()
    return parse_scope(" ".join(s for s in scope.split() if s not in off))


# ---------------------------------------------------------------------------
# Token generation and hashing
# ---------------------------------------------------------------------------

TOKEN_MARKER = "nmt_"
_BASE62 = string.digits + string.ascii_uppercase + string.ascii_lowercase
_BODY_LENGTH = 32  # base62 chars, about 190 bits of entropy
_CHECKSUM_LENGTH = 6  # base62 CRC32 of the body; 62**6 > 2**32
TOKEN_LENGTH = len(TOKEN_MARKER) + _BODY_LENGTH + _CHECKSUM_LENGTH  # 42
# Shape of a new token, for secret scanners (gitleaks, GitHub custom
# patterns) and for the offline check below. Keep in sync with
# .gitleaks.toml and docs/api/getting-started.md.
TOKEN_REGEX = re.compile(r"nmt_[0-9A-Za-z]{38}")
# token_prefix for new tokens: the marker plus 8 body characters.
PREFIX_LENGTH = len(TOKEN_MARKER) + 8  # 12

# Legacy tokens (before 0.2.0): 32 URL-safe base64 chars, no marker; the
# first 8 chars are their token_prefix.
_LEGACY_TOKEN_LENGTH = 32
_LEGACY_PREFIX_LENGTH = 8


def _checksum(body: str) -> str:
    """CRC32 of ``body`` as 6 base62 characters, zero-padded on the left."""
    value = zlib.crc32(body.encode("ascii"))
    chars = []
    for _ in range(_CHECKSUM_LENGTH):
        value, rem = divmod(value, 62)
        chars.append(_BASE62[rem])
    return "".join(reversed(chars))


def generate_token() -> tuple[str, str]:
    """Generate a new API token.

    Returns a tuple of (plaintext_token, token_prefix).

    * ``plaintext_token``: ``nmt_`` + 32 random base62 characters + a
      6-character base62 CRC32 checksum of those 32 characters (42 in all).
      Shown to the user exactly once; never persisted.
    * ``token_prefix``: the first 12 characters (``nmt_`` + 8 body
      characters), stored in ``ApiToken.token_prefix`` so the UI can display
      a recognisable short identifier without revealing the full secret.
    """
    body = "".join(secrets.choice(_BASE62) for _ in range(_BODY_LENGTH))
    token = TOKEN_MARKER + body + _checksum(body)
    return token, token[:PREFIX_LENGTH]


def has_valid_checksum(token: str) -> bool:
    """True when ``token`` has the new ``nmt_`` shape and a correct checksum.

    Pure string work, no I/O. The checksum is not a secret, so a plain
    comparison is fine; the real check is still the bcrypt verify.
    """
    if TOKEN_REGEX.fullmatch(token) is None:
        return False
    body = token[len(TOKEN_MARKER) : len(TOKEN_MARKER) + _BODY_LENGTH]
    return token[-_CHECKSUM_LENGTH:] == _checksum(body)


def lookup_prefix(token: str) -> str | None:
    """Return the ``token_prefix`` to look up for a presented bearer token.

    Returns None when the token must be rejected without a database lookup:

    * A token that starts with ``nmt_`` and is not legacy-length (32) must
      have the new shape and a valid checksum. Its lookup key is its first
      12 characters.
    * Any other token is treated as legacy and looked up by its first 8
      characters, exactly as before 0.2.0. A legacy token can start with
      ``nmt_`` by chance (URL-safe base64), so 32-character tokens always
      take this path.
    * Tokens shorter than 8 characters are rejected.
    """
    if token.startswith(TOKEN_MARKER) and len(token) != _LEGACY_TOKEN_LENGTH:
        if not has_valid_checksum(token):
            return None
        return token[:PREFIX_LENGTH]
    if len(token) < _LEGACY_PREFIX_LENGTH:
        return None
    return token[:_LEGACY_PREFIX_LENGTH]


def hash_token(plaintext: str) -> str:
    """Return a bcrypt hash of the plaintext token (as stored in token_hash)."""
    return hash_secret(plaintext)


def verify_token(plaintext: str, stored_hash: str) -> bool:
    """Constant-time bcrypt verify.

    Returns True when ``plaintext`` matches ``stored_hash``, False otherwise
    (including malformed / empty hash inputs - verify_secret absorbs the exception
    and returns False).
    """
    try:
        return verify_secret(plaintext, stored_hash)
    except Exception:  # noqa: BLE001 - never raise out of a verify
        return False
