"""password_hash.py - bcrypt hashing for every secret NETMapper stores hashed.

One implementation, used by user passwords (``security.py``), API tokens
(``api_tokens.py``) and two-factor backup codes (``two_factor.py``).

**Why not passlib.** This used to be a ``passlib.CryptContext``. passlib 1.7.4
is its last release (2020) and it reads ``bcrypt.__about__.__version__`` to
detect its backend, an attribute bcrypt removed in 4.1. passlib catches the
failure, so hashing still worked, but it logged an ``AttributeError`` traceback
on every single hash. ``requirements.in`` carried a "do NOT bump bcrypt until
passlib > 1.7.4" note next to ``bcrypt==4.3.0``, a condition that can never be
met. Calling bcrypt directly removes the dependency and the noise.

**Hashes are unchanged.** passlib's bcrypt scheme produced ``$2b$12$...`` and
so does this module, with the same cost. Verified both directions: bcrypt
accepts hashes passlib wrote and passlib accepts hashes bcrypt writes. No
migration, no re-hashing, no forced password reset.

**The 72-byte limit is bcrypt's, not ours.** bcrypt only looks at the first 72
bytes of a password; anything beyond that is ignored. passlib behaved the same
way. It is a property of the algorithm, documented here so nobody is surprised
by it, and the reason the password policy should not sell length beyond that
point as extra strength.

**bcrypt 5 raises instead of truncating.** Up to bcrypt 4.x, ``hashpw`` and
``checkpw`` silently used the first 72 bytes. bcrypt 5.0 raises ``ValueError``
for anything longer. That would make ``hash_secret`` fail for a long password
and, worse, make ``verify_secret`` return False for a user whose stored hash
was written from a long password by bcrypt 4. ``_bcrypt_input`` cuts the input
to 72 bytes itself, which is exactly what bcrypt 4 did, so every existing hash
still verifies and new hashes keep the same meaning.
"""

from __future__ import annotations

import bcrypt

# passlib's default cost for bcrypt, kept so that hashes written before and
# after this change are indistinguishable.
BCRYPT_ROUNDS = 12

# bcrypt only reads the first 72 bytes of its input (see module docstring).
BCRYPT_MAX_BYTES = 72


def _bcrypt_input(plaintext: str) -> bytes:
    """UTF-8 encode ``plaintext`` and keep the 72 bytes bcrypt actually uses."""
    return plaintext.encode("utf-8")[:BCRYPT_MAX_BYTES]


def hash_secret(plaintext: str) -> str:
    """Return a salted bcrypt hash of ``plaintext`` as ``$2b$12$...``."""
    digest = bcrypt.hashpw(
        _bcrypt_input(plaintext), bcrypt.gensalt(rounds=BCRYPT_ROUNDS)
    )
    return digest.decode("ascii")


def verify_secret(plaintext: str, stored_hash: str) -> bool:
    """Constant-time check of ``plaintext`` against ``stored_hash``.

    Returns False rather than raising for a malformed, empty or foreign hash,
    so a corrupt row cannot turn a failed login into a 500.
    """
    if not plaintext or not stored_hash:
        return False
    try:
        return bcrypt.checkpw(_bcrypt_input(plaintext), stored_hash.encode("utf-8"))
    except (ValueError, TypeError):
        return False
