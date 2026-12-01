"""Wire and persistence schemas for 1-to-1 UDP File Transfers and Control Plane File Cards."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath, PureWindowsPath
import re

from lanstream.protocol.control_plane import (
    ProtocolFrameError,
    decode_json_payload_bytes,
    encode_json_payload_bytes,
    validate_username,
)
from lanstream.protocol.data_plane import (
    FIRST_SERVER_FILE_TRANSFER_STREAM_ID,
    MAXIMUM_DATA_PLANE_PAYLOAD_BYTES,
    MAXIMUM_UINT32_VALUE,
    ChatScope,
    DataPlanePacketError,
)

SHA256_HEX_DIGEST_CHARACTER_COUNT: int = 64
MAXIMUM_FILE_IDENTIFIER_CHARACTER_COUNT: int = 64
MAXIMUM_TRANSFER_FILENAME_UTF8_BYTES: int = 255
MAXIMUM_STREAM_RESET_REASON_CHARACTER_COUNT: int = 256

_SAFE_FILE_IDENTIFIER_PATTERN: re.Pattern[str] = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_LOWERCASE_HEX_DIGEST_PATTERN: re.Pattern[str] = re.compile(r"^[0-9a-f]{64}$")
_FORBIDDEN_FILENAME_CHARACTER_PATTERN: re.Pattern[str] = re.compile(
    r'[<>:"/\\|?*\x00-\x1f]'
)
_WINDOWS_RESERVED_BASENAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{device_number}" for device_number in range(1, 10)),
        *(f"LPT{device_number}" for device_number in range(1, 10)),
    }
)


def validate_file_identifier(raw_file_id: object) -> str:
    """Validate file_id as a safe 1..64 ASCII identifier free of path traversal characters."""
    if not isinstance(raw_file_id, str):
        raise ValueError("file_id must be a string.")
    trimmed_file_id = raw_file_id.strip()
    if (
        trimmed_file_id != raw_file_id
        or len(trimmed_file_id) > MAXIMUM_FILE_IDENTIFIER_CHARACTER_COUNT
        or _SAFE_FILE_IDENTIFIER_PATTERN.fullmatch(trimmed_file_id) is None
    ):
        raise ValueError(f"Invalid file_id format: {raw_file_id!r}.")
    return trimmed_file_id


def validate_sha256_hex_digest(raw_digest: object) -> str:
    """Validate and normalize a 64-character hexadecimal SHA-256 digest string."""
    if not isinstance(raw_digest, str):
        raise ValueError("sha256_hex_digest must be a 64-character hex string.")
    normalized_digest = raw_digest.strip().lower()
    if (
        len(normalized_digest) != SHA256_HEX_DIGEST_CHARACTER_COUNT
        or _LOWERCASE_HEX_DIGEST_PATTERN.fullmatch(normalized_digest) is None
    ):
        raise ValueError(f"Malformed SHA-256 hex digest: {raw_digest!r}.")
    return normalized_digest


def sanitize_transfer_filename(raw_filename: str) -> str:
    """Sanitize an untrusted filename into a safe single-component cross-platform basename."""
    if not isinstance(raw_filename, str):
        raise ValueError("Filename must be a string.")

    # Strip both POSIX and Windows directory prefixes so filenames never traverse directories.
    extracted_name = PureWindowsPath(PurePosixPath(raw_filename).name).name
    cleaned_name = _FORBIDDEN_FILENAME_CHARACTER_PATTERN.sub("_", extracted_name).strip(" .")
    if not cleaned_name:
        raise ValueError("Filename must contain at least one valid printable character.")

    stem_part, dot_separator, suffix_part = cleaned_name.partition(".")
    if stem_part.upper() in _WINDOWS_RESERVED_BASENAMES:
        cleaned_name = (
            f"_{stem_part}{dot_separator}{suffix_part}"
            if dot_separator
            else f"_{stem_part}"
        )

    encoded_utf8_bytes = cleaned_name.encode("utf-8")
    if len(encoded_utf8_bytes) > MAXIMUM_TRANSFER_FILENAME_UTF8_BYTES:
        raise ValueError(
            f"Filename exceeds {MAXIMUM_TRANSFER_FILENAME_UTF8_BYTES} UTF-8 bytes."
        )
    return cleaned_name


def compute_total_chunk_count(
    file_size_bytes: int,
    chunk_size_bytes: int = MAXIMUM_DATA_PLANE_PAYLOAD_BYTES,
) -> int:
    """Compute the number of raw DATA chunk packets required to transfer file_size_bytes."""
    if isinstance(file_size_bytes, bool) or file_size_bytes < 0:
        raise ValueError("file_size_bytes must be a non-negative integer.")
    if isinstance(chunk_size_bytes, bool) or not (
        1 <= chunk_size_bytes <= MAXIMUM_DATA_PLANE_PAYLOAD_BYTES
    ):
        raise ValueError(
            f"chunk_size_bytes must be in 1..{MAXIMUM_DATA_PLANE_PAYLOAD_BYTES}."
        )
    if file_size_bytes == 0:
        return 0
    return (file_size_bytes + chunk_size_bytes - 1) // chunk_size_bytes


def _validate_scope_and_recipient(
    raw_scope: object,
    raw_recipient_username: object,
) -> tuple[ChatScope, str | None]:
    """Validate scope (`global` or `direct`) and optional recipient_username consistency."""
    if not isinstance(raw_scope, str):
        raise ValueError("Transfer scope must be 'global' or 'direct'.")
    parsed_scope = ChatScope(raw_scope)
    if parsed_scope == ChatScope.DIRECT:
        if not isinstance(raw_recipient_username, str):
            raise ValueError("Direct scope requires a string recipient_username.")
        return parsed_scope, validate_username(raw_recipient_username)
    if raw_recipient_username is not None:
        raise ValueError("Global scope must have recipient_username set to null.")
    return parsed_scope, None


@dataclass(frozen=True)
class FileTransferMetadata:
    """Sequence 1 (`FLAG_FILE_METADATA`) JSON schema for Data Plane Streams `>= 2` (§4.8)."""

    file_id: str
    filename: str
    file_size_bytes: int
    total_chunk_count: int
    chunk_size_bytes: int
    scope: ChatScope
    recipient_username: str | None
    sha256_hex_digest: str

    def to_wire_dictionary(self) -> dict[str, object]:
        """Convert this FileTransferMetadata into its docs/PROTOCOL.md §4.8 JSON object."""
        return {
            "file_id": self.file_id,
            "filename": self.filename,
            "file_size_bytes": self.file_size_bytes,
            "total_chunk_count": self.total_chunk_count,
            "chunk_size_bytes": self.chunk_size_bytes,
            "scope": str(self.scope),
            "recipient_username": self.recipient_username,
            "sha256_hex_digest": self.sha256_hex_digest,
        }

    def to_wire_json_bytes(self) -> bytes:
        """Encode this FileTransferMetadata as compact UTF-8 JSON bytes (`<= 1,200` bytes)."""
        encoded_bytes = encode_json_payload_bytes(self.to_wire_dictionary())
        if len(encoded_bytes) > MAXIMUM_DATA_PLANE_PAYLOAD_BYTES:
            raise DataPlanePacketError(
                "Serialized FileTransferMetadata exceeds 1,200-byte Data Plane payload limit."
            )
        return encoded_bytes

    @classmethod
    def from_wire_dictionary(
        cls,
        raw_dictionary: dict[str, object],
    ) -> FileTransferMetadata:
        """Validate and construct FileTransferMetadata from a decoded JSON dictionary."""
        raw_filename = raw_dictionary.get("filename")
        raw_file_size_bytes = raw_dictionary.get("file_size_bytes")
        raw_total_chunk_count = raw_dictionary.get("total_chunk_count")
        raw_chunk_size_bytes = raw_dictionary.get("chunk_size_bytes")

        if (
            not isinstance(raw_filename, str)
            or isinstance(raw_file_size_bytes, bool)
            or not isinstance(raw_file_size_bytes, int)
            or raw_file_size_bytes < 0
            or isinstance(raw_total_chunk_count, bool)
            or not isinstance(raw_total_chunk_count, int)
            or raw_total_chunk_count < 0
            or isinstance(raw_chunk_size_bytes, bool)
            or not isinstance(raw_chunk_size_bytes, int)
        ):
            raise DataPlanePacketError("Malformed FileTransferMetadata numeric or string fields.")

        try:
            validated_file_id = validate_file_identifier(raw_dictionary.get("file_id"))
            sanitized_filename = sanitize_transfer_filename(raw_filename)
            parsed_scope, validated_recipient = _validate_scope_and_recipient(
                raw_dictionary.get("scope"),
                raw_dictionary.get("recipient_username"),
            )
            validated_sha256 = validate_sha256_hex_digest(
                raw_dictionary.get("sha256_hex_digest")
            )
            expected_chunk_count = compute_total_chunk_count(
                raw_file_size_bytes,
                raw_chunk_size_bytes,
            )
        except ValueError as validation_error:
            raise DataPlanePacketError(str(validation_error)) from validation_error

        if raw_total_chunk_count != expected_chunk_count:
            raise DataPlanePacketError(
                f"FileTransferMetadata total_chunk_count {raw_total_chunk_count} "
                f"does not match expected {expected_chunk_count}."
            )

        return cls(
            file_id=validated_file_id,
            filename=sanitized_filename,
            file_size_bytes=raw_file_size_bytes,
            total_chunk_count=raw_total_chunk_count,
            chunk_size_bytes=raw_chunk_size_bytes,
            scope=parsed_scope,
            recipient_username=validated_recipient,
            sha256_hex_digest=validated_sha256,
        )

    @classmethod
    def from_wire_json_bytes(cls, raw_json_bytes: bytes) -> FileTransferMetadata:
        """Decode UTF-8 JSON bytes into a validated FileTransferMetadata."""
        try:
            decoded_dictionary = decode_json_payload_bytes(raw_json_bytes)
        except ValueError as decode_error:
            raise DataPlanePacketError(str(decode_error)) from decode_error
        return cls.from_wire_dictionary(decoded_dictionary)


@dataclass(frozen=True)
class StreamFinRecord:
    """JSON completion payload carried by `STREAM_FIN` (`0x05`) on Streams `>= 2` (§4.8)."""

    file_id: str
    sha256_hex_digest: str

    def to_wire_dictionary(self) -> dict[str, object]:
        """Convert this StreamFinRecord into its wire JSON dictionary."""
        return {
            "file_id": self.file_id,
            "sha256_hex_digest": self.sha256_hex_digest,
        }

    def to_wire_json_bytes(self) -> bytes:
        """Encode this StreamFinRecord as compact UTF-8 JSON bytes."""
        return encode_json_payload_bytes(self.to_wire_dictionary())

    @classmethod
    def from_wire_dictionary(cls, raw_dictionary: dict[str, object]) -> StreamFinRecord:
        """Validate and construct a StreamFinRecord from a decoded JSON dictionary."""
        try:
            validated_file_id = validate_file_identifier(raw_dictionary.get("file_id"))
            validated_sha256 = validate_sha256_hex_digest(
                raw_dictionary.get("sha256_hex_digest")
            )
        except ValueError as validation_error:
            raise DataPlanePacketError(str(validation_error)) from validation_error
        return cls(
            file_id=validated_file_id,
            sha256_hex_digest=validated_sha256,
        )

    @classmethod
    def from_wire_json_bytes(cls, raw_json_bytes: bytes) -> StreamFinRecord:
        """Decode UTF-8 JSON bytes into a validated StreamFinRecord."""
        try:
            decoded_dictionary = decode_json_payload_bytes(raw_json_bytes)
        except ValueError as decode_error:
            raise DataPlanePacketError(str(decode_error)) from decode_error
        return cls.from_wire_dictionary(decoded_dictionary)


@dataclass(frozen=True)
class StreamResetRecord:
    """JSON abort payload carried by `STREAM_RESET` (`0x06`, `sequence_number = 0`) (§4.3)."""

    reason: str

    def to_wire_dictionary(self) -> dict[str, object]:
        """Convert this StreamResetRecord into its wire JSON dictionary."""
        return {"reason": self.reason}

    def to_wire_json_bytes(self) -> bytes:
        """Encode this StreamResetRecord as compact UTF-8 JSON bytes."""
        return encode_json_payload_bytes(self.to_wire_dictionary())

    @classmethod
    def from_wire_json_bytes(cls, raw_json_bytes: bytes) -> StreamResetRecord:
        """Decode UTF-8 JSON bytes into a validated StreamResetRecord."""
        try:
            decoded_dictionary = decode_json_payload_bytes(raw_json_bytes)
        except ValueError as decode_error:
            raise DataPlanePacketError(str(decode_error)) from decode_error
        raw_reason = decoded_dictionary.get("reason")
        if (
            not isinstance(raw_reason, str)
            or not raw_reason.strip()
            or len(raw_reason) > MAXIMUM_STREAM_RESET_REASON_CHARACTER_COUNT
        ):
            raise DataPlanePacketError("Malformed STREAM_RESET reason.")
        return cls(reason=raw_reason.strip())


@dataclass(frozen=True)
class FileCardRecord:
    """Control Plane `FILE_CARD_NOTIFY` (`0x07`) and `HISTORY_SYNC` File Card schema (§3.2)."""

    file_id: str
    filename: str
    file_size_bytes: int
    sender_username: str
    scope: ChatScope
    recipient_username: str | None
    sha256_hex_digest: str
    uploaded_at_iso: str

    def to_wire_dictionary(self) -> dict[str, object]:
        """Serialize this FileCardRecord into its docs/PROTOCOL.md §3.2 JSON dictionary."""
        return {
            "file_id": self.file_id,
            "filename": self.filename,
            "file_size_bytes": self.file_size_bytes,
            "sender_username": self.sender_username,
            "scope": str(self.scope),
            "recipient_username": self.recipient_username,
            "sha256_hex_digest": self.sha256_hex_digest,
            "uploaded_at_iso": self.uploaded_at_iso,
        }

    @classmethod
    def from_wire_dictionary(cls, raw_dictionary: dict[str, object]) -> FileCardRecord:
        """Validate and construct a FileCardRecord from a Control Plane JSON dictionary."""
        raw_filename = raw_dictionary.get("filename")
        raw_file_size_bytes = raw_dictionary.get("file_size_bytes")
        raw_sender_username = raw_dictionary.get("sender_username")
        raw_uploaded_at_iso = raw_dictionary.get("uploaded_at_iso")

        if (
            not isinstance(raw_filename, str)
            or isinstance(raw_file_size_bytes, bool)
            or not isinstance(raw_file_size_bytes, int)
            or raw_file_size_bytes < 0
            or not isinstance(raw_sender_username, str)
            or not isinstance(raw_uploaded_at_iso, str)
            or not raw_uploaded_at_iso.strip()
        ):
            raise ProtocolFrameError("Malformed FileCardRecord fields.")

        try:
            validated_file_id = validate_file_identifier(raw_dictionary.get("file_id"))
            sanitized_filename = sanitize_transfer_filename(raw_filename)
            validated_sender = validate_username(raw_sender_username)
            parsed_scope, validated_recipient = _validate_scope_and_recipient(
                raw_dictionary.get("scope"),
                raw_dictionary.get("recipient_username"),
            )
            validated_sha256 = validate_sha256_hex_digest(
                raw_dictionary.get("sha256_hex_digest")
            )
        except ValueError as validation_error:
            raise ProtocolFrameError(str(validation_error)) from validation_error

        return cls(
            file_id=validated_file_id,
            filename=sanitized_filename,
            file_size_bytes=raw_file_size_bytes,
            sender_username=validated_sender,
            scope=parsed_scope,
            recipient_username=validated_recipient,
            sha256_hex_digest=validated_sha256,
            uploaded_at_iso=raw_uploaded_at_iso.strip(),
        )


@dataclass(frozen=True)
class DownloadReadyRecord:
    """Control Plane `DOWNLOAD_READY` (`0x09`) schema announcing an odd download Stream (§3.2)."""

    file_id: str
    stream_id: int
    filename: str
    file_size_bytes: int
    total_chunk_count: int
    sha256_hex_digest: str

    def to_wire_dictionary(self) -> dict[str, object]:
        """Serialize this DownloadReadyRecord into its docs/PROTOCOL.md §3.2 JSON dictionary."""
        return {
            "file_id": self.file_id,
            "stream_id": self.stream_id,
            "filename": self.filename,
            "file_size_bytes": self.file_size_bytes,
            "total_chunk_count": self.total_chunk_count,
            "sha256_hex_digest": self.sha256_hex_digest,
        }

    @classmethod
    def from_wire_dictionary(
        cls,
        raw_dictionary: dict[str, object],
    ) -> DownloadReadyRecord:
        """Validate and construct a DownloadReadyRecord from a Control Plane JSON dictionary."""
        raw_stream_id = raw_dictionary.get("stream_id")
        raw_filename = raw_dictionary.get("filename")
        raw_file_size_bytes = raw_dictionary.get("file_size_bytes")
        raw_total_chunk_count = raw_dictionary.get("total_chunk_count")

        if (
            isinstance(raw_stream_id, bool)
            or not isinstance(raw_stream_id, int)
            or raw_stream_id < FIRST_SERVER_FILE_TRANSFER_STREAM_ID
            or raw_stream_id > MAXIMUM_UINT32_VALUE
            or raw_stream_id % 2 == 0
            or not isinstance(raw_filename, str)
            or isinstance(raw_file_size_bytes, bool)
            or not isinstance(raw_file_size_bytes, int)
            or raw_file_size_bytes < 0
            or isinstance(raw_total_chunk_count, bool)
            or not isinstance(raw_total_chunk_count, int)
            or raw_total_chunk_count < 0
        ):
            raise ProtocolFrameError(
                "Malformed DOWNLOAD_READY payload or non-odd Server download stream_id."
            )

        try:
            validated_file_id = validate_file_identifier(raw_dictionary.get("file_id"))
            sanitized_filename = sanitize_transfer_filename(raw_filename)
            validated_sha256 = validate_sha256_hex_digest(
                raw_dictionary.get("sha256_hex_digest")
            )
            expected_chunk_count = compute_total_chunk_count(raw_file_size_bytes)
        except ValueError as validation_error:
            raise ProtocolFrameError(str(validation_error)) from validation_error

        if raw_total_chunk_count != expected_chunk_count:
            raise ProtocolFrameError("DOWNLOAD_READY total_chunk_count mismatch.")

        return cls(
            file_id=validated_file_id,
            stream_id=raw_stream_id,
            filename=sanitized_filename,
            file_size_bytes=raw_file_size_bytes,
            total_chunk_count=raw_total_chunk_count,
            sha256_hex_digest=validated_sha256,
        )
