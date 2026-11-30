"""Salted scrypt credential hashing and constant-time verification for Server Storage."""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass

PASSWORD_SALT_SIZE_BYTES: int = 16
SCRYPT_COST_FACTOR_N: int = 16384
SCRYPT_BLOCK_SIZE_R: int = 8
SCRYPT_PARALLELIZATION_P: int = 1
SCRYPT_DERIVED_KEY_LENGTH_BYTES: int = 32


@dataclass(frozen=True)
class SaltedPasswordHash:
    """Persisted salted scrypt password digest for a registered User."""

    password_salt_hex: str
    password_scrypt_hash_hex: str


def hash_user_password(plaintext_password: str) -> SaltedPasswordHash:
    """Compute a fresh random 16-byte salted scrypt digest for a User's password."""
    salt_bytes = os.urandom(PASSWORD_SALT_SIZE_BYTES)
    derived_digest_bytes = hashlib.scrypt(
        plaintext_password.encode("utf-8"),
        salt=salt_bytes,
        n=SCRYPT_COST_FACTOR_N,
        r=SCRYPT_BLOCK_SIZE_R,
        p=SCRYPT_PARALLELIZATION_P,
        dklen=SCRYPT_DERIVED_KEY_LENGTH_BYTES,
    )
    return SaltedPasswordHash(
        password_salt_hex=salt_bytes.hex(),
        password_scrypt_hash_hex=derived_digest_bytes.hex(),
    )


def verify_user_password(
    plaintext_password: str,
    stored_password_hash: SaltedPasswordHash,
) -> bool:
    """Verify a plaintext password against a stored SaltedPasswordHash in constant time."""
    try:
        salt_bytes = bytes.fromhex(stored_password_hash.password_salt_hex)
        expected_digest_bytes = bytes.fromhex(stored_password_hash.password_scrypt_hash_hex)
    except ValueError:
        return False

    if (
        len(salt_bytes) != PASSWORD_SALT_SIZE_BYTES
        or len(expected_digest_bytes) != SCRYPT_DERIVED_KEY_LENGTH_BYTES
    ):
        return False

    candidate_digest_bytes = hashlib.scrypt(
        plaintext_password.encode("utf-8"),
        salt=salt_bytes,
        n=SCRYPT_COST_FACTOR_N,
        r=SCRYPT_BLOCK_SIZE_R,
        p=SCRYPT_PARALLELIZATION_P,
        dklen=SCRYPT_DERIVED_KEY_LENGTH_BYTES,
    )
    return hmac.compare_digest(candidate_digest_bytes, expected_digest_bytes)
