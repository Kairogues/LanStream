"""Ephemeral X25519 key agreement, HKDF-SHA256 derivation, and AES-256-GCM with AAD."""

from __future__ import annotations

import base64
import binascii
import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

X25519_PUBLIC_KEY_SIZE_BYTES: int = 32
HANDSHAKE_NONCE_SIZE_BYTES: int = 16
SESSION_ENCRYPTION_KEY_SIZE_BYTES: int = 32
HKDF_SESSION_KEY_INFO_BYTES: bytes = b"LanStream-v1-session-key"

AES_GCM_NONCE_SIZE_BYTES: int = 12
AES_GCM_TAG_SIZE_BYTES: int = 16
AES_GCM_WIRE_OVERHEAD_BYTES: int = AES_GCM_NONCE_SIZE_BYTES + AES_GCM_TAG_SIZE_BYTES

SESSION_KEY_FINGERPRINT_HEX_CHARACTER_COUNT: int = 16
SESSION_KEY_FINGERPRINT_BLOCK_CHARACTER_COUNT: int = 4


class CryptographicVerificationError(Exception):
    """Raised when handshake key material is malformed or AES-256-GCM authentication fails."""


def decode_handshake_nonce_hex(nonce_hex_value: object) -> bytes:
    """Validate and decode a 32-character hexadecimal handshake nonce into 16 bytes."""
    if not isinstance(nonce_hex_value, str):
        raise CryptographicVerificationError("Handshake nonce must be a hexadecimal string.")
    if len(nonce_hex_value) != HANDSHAKE_NONCE_SIZE_BYTES * 2:
        raise CryptographicVerificationError(
            f"Handshake nonce hex must be {HANDSHAKE_NONCE_SIZE_BYTES * 2} characters."
        )
    try:
        decoded_nonce_bytes = bytes.fromhex(nonce_hex_value)
    except ValueError as hex_decode_error:
        raise CryptographicVerificationError(
            "Handshake nonce contains invalid hexadecimal characters."
        ) from hex_decode_error

    if len(decoded_nonce_bytes) != HANDSHAKE_NONCE_SIZE_BYTES:
        raise CryptographicVerificationError(
            f"Handshake nonce must decode to {HANDSHAKE_NONCE_SIZE_BYTES} bytes."
        )
    return decoded_nonce_bytes


def decode_x25519_public_key_base64(public_key_base64_value: object) -> X25519PublicKey:
    """Validate and decode a Base64-encoded 32-byte raw X25519 public key."""
    if not isinstance(public_key_base64_value, str) or len(public_key_base64_value) == 0:
        raise CryptographicVerificationError("X25519 public key must be a non-empty Base64 string.")
    try:
        raw_public_key_bytes = base64.b64decode(public_key_base64_value, validate=True)
    except (binascii.Error, ValueError) as base64_decode_error:
        raise CryptographicVerificationError(
            "X25519 public key is not valid Base64."
        ) from base64_decode_error

    if len(raw_public_key_bytes) != X25519_PUBLIC_KEY_SIZE_BYTES:
        raise CryptographicVerificationError(
            f"X25519 public key must be {X25519_PUBLIC_KEY_SIZE_BYTES} bytes."
        )
    try:
        return X25519PublicKey.from_public_bytes(raw_public_key_bytes)
    except ValueError as key_parse_error:
        raise CryptographicVerificationError(
            "Invalid raw X25519 public key bytes."
        ) from key_parse_error


def compute_session_key_fingerprint(session_encryption_key_bytes: bytes) -> str:
    """Compute the 16-hex-character SHA-256 Session key fingerprint grouped into 4-char blocks."""
    if len(session_encryption_key_bytes) != SESSION_ENCRYPTION_KEY_SIZE_BYTES:
        raise ValueError(
            f"Session encryption key must be {SESSION_ENCRYPTION_KEY_SIZE_BYTES} bytes."
        )
    sha256_uppercase_hex = (
        hashlib.sha256(session_encryption_key_bytes)
        .hexdigest()[:SESSION_KEY_FINGERPRINT_HEX_CHARACTER_COUNT]
        .upper()
    )
    return "-".join(
        sha256_uppercase_hex[
            block_start_offset : (
                block_start_offset + SESSION_KEY_FINGERPRINT_BLOCK_CHARACTER_COUNT
            )
        ]
        for block_start_offset in range(
            0,
            SESSION_KEY_FINGERPRINT_HEX_CHARACTER_COUNT,
            SESSION_KEY_FINGERPRINT_BLOCK_CHARACTER_COUNT,
        )
    )


def derive_session_encryption_key(
    shared_secret_bytes: bytes,
    client_nonce_bytes: bytes,
    server_nonce_bytes: bytes,
) -> bytes:
    """Derive a unique 256-bit Session symmetric key via HKDF-SHA256."""
    if len(client_nonce_bytes) != HANDSHAKE_NONCE_SIZE_BYTES:
        raise CryptographicVerificationError(
            f"client_nonce_bytes must be {HANDSHAKE_NONCE_SIZE_BYTES} bytes."
        )
    if len(server_nonce_bytes) != HANDSHAKE_NONCE_SIZE_BYTES:
        raise CryptographicVerificationError(
            f"server_nonce_bytes must be {HANDSHAKE_NONCE_SIZE_BYTES} bytes."
        )
    hkdf_deriver = HKDF(
        algorithm=hashes.SHA256(),
        length=SESSION_ENCRYPTION_KEY_SIZE_BYTES,
        salt=client_nonce_bytes + server_nonce_bytes,
        info=HKDF_SESSION_KEY_INFO_BYTES,
    )
    return hkdf_deriver.derive(shared_secret_bytes)


class AesGcmSessionCipher:
    """Per-Session AES-256-GCM authenticated cipher binding binary packet headers as AAD."""

    def __init__(self, session_encryption_key_bytes: bytes) -> None:
        """Initialize the AES-256-GCM cipher for a 32-byte Session key."""
        if len(session_encryption_key_bytes) != SESSION_ENCRYPTION_KEY_SIZE_BYTES:
            raise ValueError(
                f"AES-256-GCM requires a {SESSION_ENCRYPTION_KEY_SIZE_BYTES}-byte Session key."
            )
        self._aes_gcm_cipher: AESGCM = AESGCM(session_encryption_key_bytes)
        self._session_key_fingerprint: str = compute_session_key_fingerprint(
            session_encryption_key_bytes
        )

    @property
    def session_key_fingerprint(self) -> str:
        """Return the truncated SHA-256 fingerprint without exposing raw key bytes."""
        return self._session_key_fingerprint

    def encrypt_payload(
        self,
        plaintext_bytes: bytes,
        associated_authenticated_data_bytes: bytes,
    ) -> bytes:
        """Encrypt plaintext with a fresh 12-byte random nonce and header AAD."""
        # Fresh random 12-byte nonce per transmission prevents nonce reuse across
        # concurrent streams and retransmissions (ADR-0005).
        aes_gcm_nonce_bytes = os.urandom(AES_GCM_NONCE_SIZE_BYTES)
        ciphertext_with_tag_bytes = self._aes_gcm_cipher.encrypt(
            aes_gcm_nonce_bytes,
            plaintext_bytes,
            associated_authenticated_data_bytes,
        )
        return aes_gcm_nonce_bytes + ciphertext_with_tag_bytes

    def decrypt_payload(
        self,
        encrypted_wire_payload_bytes: bytes,
        associated_authenticated_data_bytes: bytes,
    ) -> bytes:
        """Verify header AAD + GCM authentication tag and return decrypted plaintext bytes."""
        if len(encrypted_wire_payload_bytes) < AES_GCM_WIRE_OVERHEAD_BYTES:
            raise CryptographicVerificationError(
                f"Encrypted wire payload must be at least {AES_GCM_WIRE_OVERHEAD_BYTES} bytes."
            )
        aes_gcm_nonce_bytes = encrypted_wire_payload_bytes[:AES_GCM_NONCE_SIZE_BYTES]
        ciphertext_with_tag_bytes = encrypted_wire_payload_bytes[AES_GCM_NONCE_SIZE_BYTES:]
        try:
            return self._aes_gcm_cipher.decrypt(
                aes_gcm_nonce_bytes,
                ciphertext_with_tag_bytes,
                associated_authenticated_data_bytes,
            )
        except InvalidTag as invalid_tag_error:
            raise CryptographicVerificationError(
                "AES-256-GCM authentication failed: tampered header AAD, nonce, or ciphertext."
            ) from invalid_tag_error


class EphemeralX25519Handshake:
    """Single-use ephemeral X25519 key pair and 16-byte nonce for Control Plane negotiation."""

    def __init__(self) -> None:
        """Generate a fresh ephemeral X25519 key pair and 16-byte random handshake nonce."""
        self._private_key: X25519PrivateKey = X25519PrivateKey.generate()
        raw_public_key_bytes = self._private_key.public_key().public_bytes(
            encoding=Encoding.Raw,
            format=PublicFormat.Raw,
        )
        self._public_key_base64: str = base64.b64encode(raw_public_key_bytes).decode("ascii")
        self._handshake_nonce_bytes: bytes = os.urandom(HANDSHAKE_NONCE_SIZE_BYTES)

    @property
    def public_key_base64(self) -> str:
        """Return the Base64-encoded 32-byte raw X25519 public key."""
        return self._public_key_base64

    @property
    def handshake_nonce_bytes(self) -> bytes:
        """Return the raw 16-byte random handshake nonce."""
        return self._handshake_nonce_bytes

    @property
    def handshake_nonce_hex(self) -> str:
        """Return the 32-character lowercase hexadecimal handshake nonce."""
        return self._handshake_nonce_bytes.hex()

    def derive_session_cipher_as_client(
        self,
        server_public_key_base64: object,
        server_nonce_hex: object,
    ) -> AesGcmSessionCipher:
        """Complete key agreement on the Client using SERVER_HELLO parameters."""
        server_public_key = decode_x25519_public_key_base64(server_public_key_base64)
        server_nonce_bytes = decode_handshake_nonce_hex(server_nonce_hex)
        shared_secret_bytes = self._compute_shared_secret(server_public_key)
        session_encryption_key_bytes = derive_session_encryption_key(
            shared_secret_bytes=shared_secret_bytes,
            client_nonce_bytes=self._handshake_nonce_bytes,
            server_nonce_bytes=server_nonce_bytes,
        )
        return AesGcmSessionCipher(session_encryption_key_bytes)

    def derive_session_cipher_as_server(
        self,
        client_public_key_base64: object,
        client_nonce_hex: object,
    ) -> AesGcmSessionCipher:
        """Complete key agreement on the Server using HELLO parameters."""
        client_public_key = decode_x25519_public_key_base64(client_public_key_base64)
        client_nonce_bytes = decode_handshake_nonce_hex(client_nonce_hex)
        shared_secret_bytes = self._compute_shared_secret(client_public_key)
        session_encryption_key_bytes = derive_session_encryption_key(
            shared_secret_bytes=shared_secret_bytes,
            client_nonce_bytes=client_nonce_bytes,
            server_nonce_bytes=self._handshake_nonce_bytes,
        )
        return AesGcmSessionCipher(session_encryption_key_bytes)

    def _compute_shared_secret(self, remote_public_key: X25519PublicKey) -> bytes:
        """Perform raw X25519 Diffie-Hellman exchange, rejecting low-order public keys."""
        try:
            return self._private_key.exchange(remote_public_key)
        except ValueError as exchange_error:
            raise CryptographicVerificationError(
                "X25519 key exchange rejected an invalid or low-order public key."
            ) from exchange_error
