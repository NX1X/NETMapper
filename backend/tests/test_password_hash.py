"""Tests for netmapper/password_hash.py.

bcrypt 5.0 raises ValueError for input longer than 72 bytes, where bcrypt 4.x
silently used the first 72. password_hash.py truncates itself, so long
secrets keep working and hashes written by bcrypt 4 still verify.
"""

from __future__ import annotations

import bcrypt

from netmapper.password_hash import BCRYPT_MAX_BYTES, hash_secret, verify_secret


def test_round_trip():
    stored = hash_secret("correct horse battery staple")
    assert stored.startswith("$2b$12$")
    assert verify_secret("correct horse battery staple", stored)
    assert not verify_secret("wrong", stored)


def test_long_secret_hashes_and_verifies():
    long_secret = "x" * 200
    stored = hash_secret(long_secret)
    assert verify_secret(long_secret, stored)


def test_only_first_72_bytes_count():
    # Same behaviour as bcrypt 4 and passlib: bytes past 72 are ignored.
    base = "a" * BCRYPT_MAX_BYTES
    stored = hash_secret(base + "tail-one")
    assert verify_secret(base + "tail-two", stored)
    assert verify_secret(base, stored)


def test_hash_from_first_72_bytes_verifies_long_input():
    # A stored hash written from a long password by bcrypt 4 equals a hash of
    # its first 72 bytes. It must still verify after the bcrypt 5 upgrade.
    long_secret = "p@ss-" * 30
    legacy = bcrypt.hashpw(
        long_secret.encode("utf-8")[:BCRYPT_MAX_BYTES], bcrypt.gensalt(rounds=4)
    ).decode("ascii")
    assert verify_secret(long_secret, legacy)


def test_multibyte_secret_cut_inside_a_character():
    # 30 x 3-byte characters = 90 bytes; the 72-byte cut must not raise.
    secret = "€" * 30
    stored = hash_secret(secret)
    assert verify_secret(secret, stored)


def test_malformed_or_empty_inputs_return_false():
    assert not verify_secret("", "$2b$12$abc")
    assert not verify_secret("secret", "")
    assert not verify_secret("secret", "not-a-bcrypt-hash")
