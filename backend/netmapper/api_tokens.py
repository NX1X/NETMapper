"""api_tokens.py - Service-account API token generation, hashing, and verification.

Per-token scope + expiry + last_used_at; token shown once on
creation, never again.

Design notes:

* Tokens are 32 URL-safe random characters (192 bits of entropy; well beyond
  the 128-bit minimum for bearer secrets). The first 8 characters are stored
  separately as ``token_prefix`` so the UI can display a recognisable "nm_ab12cd34..."
  identifier without ever having to reveal the full token.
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

import secrets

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


# ---------------------------------------------------------------------------
# Token generation and hashing
# ---------------------------------------------------------------------------

_TOKEN_LENGTH = 32  # URL-safe base64 chars (192 bits entropy)
_PREFIX_LENGTH = 8  # First N chars stored in token_prefix for UI display


def generate_token() -> tuple[str, str]:
    """Generate a new API token.

    Returns a tuple of (plaintext_token, token_prefix).

    * ``plaintext_token``: 32 URL-safe characters (secrets.token_urlsafe gives
      URL-safe base64 encoded random bytes). Shown to the user exactly once;
      never persisted.
    * ``token_prefix``: first 8 characters of the plaintext token, stored in
      ``ApiToken.token_prefix`` so the UI can display a recognisable short
      identifier without revealing the full secret.

    The token is guaranteed to be at least _TOKEN_LENGTH characters. In
    practice secrets.token_urlsafe(24) returns 32 base64 chars (24 * 4/3).
    """
    # secrets.token_urlsafe(n) returns a string of roughly 4n/3 chars.
    # We want exactly _TOKEN_LENGTH chars in the result.
    token = secrets.token_urlsafe(24)  # -> 32 chars
    # Truncate/pad to ensure exactly TOKEN_LENGTH chars regardless of
    # implementation variance across Python versions.
    token = token[:_TOKEN_LENGTH]
    prefix = token[:_PREFIX_LENGTH]
    return token, prefix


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
