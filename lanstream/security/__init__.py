"""Security domain module: X25519 key agreement, HKDF-SHA256, AES-256-GCM, and password hashing."""

from __future__ import annotations

from lanstream.security.cryptography_primitives import (
    AES_GCM_NONCE_SIZE_BYTES,
    AES_GCM_TAG_SIZE_BYTES,
    AES_GCM_WIRE_OVERHEAD_BYTES,
    HANDSHAKE_NONCE_SIZE_BYTES,
    HKDF_SESSION_KEY_INFO_BYTES,
    SESSION_ENCRYPTION_KEY_SIZE_BYTES,
    X25519_PUBLIC_KEY_SIZE_BYTES,
    AesGcmSessionCipher,
    CryptographicVerificationError,
    EphemeralX25519Handshake,
    compute_session_key_fingerprint,
    decode_handshake_nonce_hex,
    decode_x25519_public_key_base64,
    derive_session_encryption_key,
)
from lanstream.security.password_hashing import (
    PASSWORD_SALT_SIZE_BYTES,
    SCRYPT_BLOCK_SIZE_R,
    SCRYPT_COST_FACTOR_N,
    SCRYPT_DERIVED_KEY_LENGTH_BYTES,
    SCRYPT_PARALLELIZATION_P,
    SaltedPasswordHash,
    hash_user_password,
    verify_user_password,
)

__all__: list[str] = [
    "AES_GCM_NONCE_SIZE_BYTES",
    "AES_GCM_TAG_SIZE_BYTES",
    "AES_GCM_WIRE_OVERHEAD_BYTES",
    "AesGcmSessionCipher",
    "CryptographicVerificationError",
    "EphemeralX25519Handshake",
    "HANDSHAKE_NONCE_SIZE_BYTES",
    "HKDF_SESSION_KEY_INFO_BYTES",
    "PASSWORD_SALT_SIZE_BYTES",
    "SCRYPT_BLOCK_SIZE_R",
    "SCRYPT_COST_FACTOR_N",
    "SCRYPT_DERIVED_KEY_LENGTH_BYTES",
    "SCRYPT_PARALLELIZATION_P",
    "SESSION_ENCRYPTION_KEY_SIZE_BYTES",
    "SaltedPasswordHash",
    "X25519_PUBLIC_KEY_SIZE_BYTES",
    "compute_session_key_fingerprint",
    "decode_handshake_nonce_hex",
    "decode_x25519_public_key_base64",
    "derive_session_encryption_key",
    "hash_user_password",
    "verify_user_password",
]
