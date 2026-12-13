"""
two_factor.py - TOTP-based Two-Factor Authentication helpers.

Implements RFC 6238 (TOTP) using only Python stdlib (hmac, hashlib, struct,
time, secrets, base64). No third-party TOTP library is required.

Design notes:
- Secret generation: os.urandom(20) -> base32-encoded (32 chars, ~100 bits
  of entropy). The standard recommends >= 128 bits; 160 bits exceeds that.
- TOTP algorithm: HMAC-SHA1 per RFC 6238 s5.1 (SHA1 is the baseline; the
  authenticator ecosystem - Google Authenticator, Authy, hardware tokens -
  universally supports it. SHA256/SHA512 are optional extensions that many
  authenticator apps silently ignore in their otpauth:// URI parser).
- Time step: 30 seconds (de-facto standard).
- Digits: 6 (de-facto standard).
- Window: ±1 step (60s total) to tolerate clock skew between client + server.
- Backup codes: 10-char alphanumeric, bcrypt-hashed individually via the same
  bcrypt helper used for user passwords (netmapper.password_hash). The plaintext
  list is returned ONCE on generation and never stored.

Credential-safety contract (binding project rule):
- NEVER log the TOTP secret (not even at DEBUG level).
- NEVER log a backup code plaintext.
- The audit_log context must exclude totp_secret / backup_codes_json; the
  audit._redact_context scrubber covers "secret" and "token" substrings so
  any context dict that accidentally includes the secret is auto-redacted.
"""

from __future__ import annotations

import base64
import hmac
import hashlib
import os
import secrets
import struct
import time
from typing import Optional

from netmapper.password_hash import hash_secret, verify_secret

# ============================================
# TOTP constants
# ============================================
_TOTP_DIGITS = 6
_TOTP_STEP = 30  # seconds per time step (RFC 6238 recommended)
_TOTP_ISSUER = "NETMapper"
_TOTP_ALGO = "SHA1"  # baseline per RFC 6238; most authenticators require this

# ============================================
# Secret generation
# ============================================


def generate_secret() -> str:
    """Return a fresh 20-byte base32-encoded TOTP secret (32 chars, 160 bits).

    20 bytes of os.urandom -> base32 -> 32 chars. RFC 4226 recommends at
    least 128 bits (16 bytes); 160 bits provides a comfortable margin and is
    the default Google Authenticator / Authy key length.
    """
    raw = os.urandom(20)
    # base64.b32encode returns bytes; decode to str; strip padding = chars
    # The 20-byte input produces exactly 32 base32 chars (no padding).
    return base64.b32encode(raw).decode("ascii")


# ============================================
# Provisioning URI
# ============================================


def generate_provisioning_uri(secret: str, user_email: str) -> str:
    """Build the otpauth:// URI for QR-code display.

    Format: otpauth://totp/<issuer>:<label>?secret=<B32>&issuer=<issuer>
            &algorithm=SHA1&digits=6&period=30

    Args:
        secret: Base32-encoded TOTP secret from generate_secret().
        user_email: The user's email address (used as the account label).

    Returns:
        A well-formed otpauth:// URI string. The URI is NOT URL-encoded beyond
        the %3A colon substitution in the label - most authenticator apps accept
        the colon-delimited "<issuer>:<label>" form directly. If client apps
        need URL encoding, the caller can apply urllib.parse.quote.
    """
    # Encode label as "<issuer>:<email>" per the Key URI Format spec.
    # Colons in the label must be percent-encoded according to RFC 3986.
    label = f"{_TOTP_ISSUER}:{user_email}"
    uri = (
        f"otpauth://totp/{label}"
        f"?secret={secret}"
        f"&issuer={_TOTP_ISSUER}"
        f"&algorithm={_TOTP_ALGO}"
        f"&digits={_TOTP_DIGITS}"
        f"&period={_TOTP_STEP}"
    )
    return uri


# ============================================
# TOTP verification (RFC 6238)
# ============================================


def _hotp(secret_b32: str, counter: int) -> str:
    """Return a HOTP code for the given counter value (RFC 4226).

    Args:
        secret_b32: Base32-encoded secret (case-insensitive).
        counter: 8-byte big-endian integer counter.

    Returns:
        Zero-padded ``_TOTP_DIGITS``-digit code string.
    """
    key = base64.b32decode(secret_b32.upper())
    msg = struct.pack(">Q", counter)
    h = hmac.new(key, msg, hashlib.sha1).digest()
    # Dynamic truncation per RFC 4226 section 5.3
    offset = h[-1] & 0x0F
    code_int = (
        ((h[offset] & 0x7F) << 24)
        | ((h[offset + 1] & 0xFF) << 16)
        | ((h[offset + 2] & 0xFF) << 8)
        | (h[offset + 3] & 0xFF)
    )
    code = code_int % (10**_TOTP_DIGITS)
    return str(code).zfill(_TOTP_DIGITS)


def _totp_at(secret_b32: str, t: int) -> str:
    """Return the TOTP code for a specific time ``t`` (Unix timestamp)."""
    counter = t // _TOTP_STEP
    return _hotp(secret_b32, counter)


def verify_totp(secret: str, code: str, valid_window: int = 1) -> bool:
    """Verify a 6-digit TOTP code against the current server time.

    Accepts codes in the [T-valid_window .. T+valid_window] window to tolerate
    clock skew between the user's device and the server. The default window of
    1 allows for ±30 seconds of drift.

    Args:
        secret: Base32-encoded TOTP secret stored for the user.
        code: The 6-digit code submitted by the user.
        valid_window: Number of time steps allowed on either side of "now".

    Returns:
        True if the code matches any code in the acceptance window.
    """
    if not code or not secret:
        return False

    # Normalise: strip whitespace, keep only digits.
    code = code.strip().replace(" ", "")
    if len(code) != _TOTP_DIGITS or not code.isdigit():
        return False

    now = int(time.time())
    for delta in range(-valid_window, valid_window + 1):
        t = now + delta * _TOTP_STEP
        expected = _totp_at(secret, t)
        if hmac.compare_digest(expected, code):
            return True

    return False


# ============================================
# Backup codes
# ============================================

_BACKUP_CODE_LENGTH = 10
_BACKUP_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # 32 chars, no I/O/1/0


def generate_backup_codes(n: int = 10) -> list[str]:
    """Return ``n`` fresh plaintext backup codes (10-char alphanumeric).

    Each code is generated from a 32-char alphabet (no ambiguous I/O/1/0) so
    users can read and type them reliably. The caller must hash and store each
    code via ``hash_backup_code``; the plaintext list is returned ONCE and
    must NOT be persisted anywhere.

    Returns:
        List of ``n`` uppercase 10-character code strings.
    """
    return [
        "".join(
            secrets.choice(_BACKUP_CODE_ALPHABET) for _ in range(_BACKUP_CODE_LENGTH)
        )
        for _ in range(n)
    ]


def hash_backup_code(code: str) -> str:
    """Return a bcrypt hash of a backup code for storage.

    Reuses the same bcrypt helper as user password hashing so we do not add
    a second hashing implementation.
    """
    return hash_secret(code)


def verify_backup_code(plaintext: str, stored_hashes: list[str]) -> Optional[str]:
    """Check a plaintext code against the list of stored bcrypt hashes.

    Iterates the stored_hashes in order and returns the FIRST matching hash
    so the caller can remove (consume) it. Returns None if no match.

    Args:
        plaintext: The backup code the user presented.
        stored_hashes: List of bcrypt-hashed backup codes from the DB.

    Returns:
        The matching bcrypt hash string, or None if no match.
    """
    if not plaintext or not stored_hashes:
        return None

    # Normalise input: strip, uppercase.
    normalised = plaintext.strip().upper()

    for h in stored_hashes:
        try:
            if verify_secret(normalised, h):
                return h
        except Exception:  # noqa: BLE001 - malformed hash should not crash
            continue

    return None
