"""UDP Data Plane binary packet framing, SACK extension, and chat payload schemas."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum, StrEnum
import struct

from lanstream.protocol.control_plane import (
    PROTOCOL_MAGIC_BYTES,
    PROTOCOL_VERSION,
    decode_json_payload_bytes,
    encode_json_payload_bytes,
    validate_username,
)
from lanstream.security import AES_GCM_WIRE_OVERHEAD_BYTES, AesGcmSessionCipher

DATA_PLANE_COMMON_HEADER_STRUCT_FORMAT: str = "!2sBBHIIIH"
DATA_PLANE_COMMON_HEADER_SIZE_BYTES: int = struct.calcsize(
    DATA_PLANE_COMMON_HEADER_STRUCT_FORMAT
)
DATA_PLANE_SELECTIVE_ACKNOWLEDGMENT_STRUCT_FORMAT: str = "!IQ"
DATA_PLANE_SELECTIVE_ACKNOWLEDGMENT_SIZE_BYTES: int = struct.calcsize(
    DATA_PLANE_SELECTIVE_ACKNOWLEDGMENT_STRUCT_FORMAT
)
DATA_PLANE_ACKNOWLEDGMENT_HEADER_TOTAL_SIZE_BYTES: int = (
    DATA_PLANE_COMMON_HEADER_SIZE_BYTES + DATA_PLANE_SELECTIVE_ACKNOWLEDGMENT_SIZE_BYTES
)
HEARTBEAT_TIMESTAMP_STRUCT_FORMAT: str = "!Q"
HEARTBEAT_TIMESTAMP_PAYLOAD_SIZE_BYTES: int = struct.calcsize(
    HEARTBEAT_TIMESTAMP_STRUCT_FORMAT
)
HEARTBEAT_WIRE_PAYLOAD_SIZE_BYTES: int = (
    HEARTBEAT_TIMESTAMP_PAYLOAD_SIZE_BYTES + AES_GCM_WIRE_OVERHEAD_BYTES
)
DEFAULT_HEARTBEAT_INTERVAL_SECONDS: float = 3.0
DEFAULT_SESSION_INACTIVITY_TIMEOUT_SECONDS: float = 10.0
MAXIMUM_UINT64_VALUE: int = (1 << 64) - 1

MAXIMUM_DATA_PLANE_PAYLOAD_BYTES: int = 1200
MAXIMUM_DATA_PLANE_WIRE_PAYLOAD_BYTES: int = (
    MAXIMUM_DATA_PLANE_PAYLOAD_BYTES + AES_GCM_WIRE_OVERHEAD_BYTES
)
MAXIMUM_CHAT_MESSAGE_CHARACTER_COUNT: int = 4_000
MAXIMUM_MESSAGE_IDENTIFIER_CHARACTER_COUNT: int = 128

GLOBAL_ROOM_STREAM_ID: int = 0
DIRECT_MESSAGE_STREAM_ID: int = 1
FIRST_CLIENT_FILE_TRANSFER_STREAM_ID: int = 2
FIRST_SERVER_FILE_TRANSFER_STREAM_ID: int = 3

DATA_PLANE_FLAG_ENCRYPTED: int = 0x0001
DATA_PLANE_FLAG_END_OF_MESSAGE: int = 0x0002
DATA_PLANE_FLAG_FILE_METADATA: int = 0x0004
DATA_PLANE_FLAG_RETRANSMISSION: int = 0x0008
VALID_DATA_PLANE_FLAGS_MASK: int = (
    DATA_PLANE_FLAG_ENCRYPTED
    | DATA_PLANE_FLAG_END_OF_MESSAGE
    | DATA_PLANE_FLAG_FILE_METADATA
    | DATA_PLANE_FLAG_RETRANSMISSION
)

MAXIMUM_UINT32_VALUE: int = (1 << 32) - 1
MAXIMUM_SELECTIVE_ACKNOWLEDGMENT_BITMASK: int = (1 << 64) - 1


class DataPlanePacketType(IntEnum):
    """Binary packet type identifiers for the UDP Data Plane (docs/PROTOCOL.md §4.3)."""

    DATA = 0x01
    ACK = 0x02
    HEARTBEAT = 0x03
    HEARTBEAT_ACK = 0x04
    STREAM_FIN = 0x05
    STREAM_RESET = 0x06


class ChatScope(StrEnum):
    """Conversation scope values for Global Room and Direct Message chat payloads."""

    GLOBAL = "global"
    DIRECT = "direct"


class MessageDeliveryState(StrEnum):
    """User-visible delivery lifecycle states for chat message bubbles (User Story 18)."""

    QUEUED = "queued"
    SENDING = "sending"
    DELIVERED = "delivered"


class DataPlanePacketError(ValueError):
    """Raised when a UDP Data Plane header, SACK extension, or chat schema is malformed."""


def _validate_uint32_field(field_value: int, field_name: str) -> None:
    """Ensure field_value is a strict integer within the unsigned 32-bit wire range."""
    if isinstance(field_value, bool) or not (0 <= field_value <= MAXIMUM_UINT32_VALUE):
        raise DataPlanePacketError(
            f"Data Plane {field_name} must be in 0..{MAXIMUM_UINT32_VALUE}, received {field_value!r}."
        )


def _validate_packet_type_invariants(
    *,
    packet_type: DataPlanePacketType,
    sequence_number: int,
    wire_payload_length_bytes: int,
) -> None:
    """Validate per-PacketType sequence_number and wire payload length rules (docs/PROTOCOL.md §4.1–4.3)."""
    if packet_type in (DataPlanePacketType.DATA, DataPlanePacketType.STREAM_FIN):
        if sequence_number < 1:
            raise DataPlanePacketError(
                f"{packet_type.name} sequence_number must be >= 1."
            )
    elif packet_type == DataPlanePacketType.STREAM_RESET:
        if sequence_number != 0:
            raise DataPlanePacketError("STREAM_RESET sequence_number must equal 0.")
    elif packet_type == DataPlanePacketType.ACK:
        if wire_payload_length_bytes != AES_GCM_WIRE_OVERHEAD_BYTES:
            raise DataPlanePacketError("ACK wire payload_length_bytes must equal 28.")
    elif packet_type in (
        DataPlanePacketType.HEARTBEAT,
        DataPlanePacketType.HEARTBEAT_ACK,
    ):
        if wire_payload_length_bytes != HEARTBEAT_WIRE_PAYLOAD_SIZE_BYTES:
            raise DataPlanePacketError(
                f"{packet_type.name} wire payload_length_bytes must equal "
                f"{HEARTBEAT_WIRE_PAYLOAD_SIZE_BYTES} (8-byte `!Q` timestamp + GCM)."
            )


@dataclass(frozen=True)
class SelectiveAcknowledgmentExtension:
    """12-byte network-byte-order SACK header extension (`!IQ`) carried by ACK packets."""

    cumulative_acknowledgment_number: int
    selective_acknowledgment_bitmask: int

    def serialize_extension(self) -> bytes:
        """Pack the cumulative acknowledgment number and 64-bit SACK bitmask into 12 bytes."""
        _validate_uint32_field(
            self.cumulative_acknowledgment_number,
            "cumulative_acknowledgment_number",
        )
        if isinstance(self.selective_acknowledgment_bitmask, bool) or not (
            0
            <= self.selective_acknowledgment_bitmask
            <= MAXIMUM_SELECTIVE_ACKNOWLEDGMENT_BITMASK
        ):
            raise DataPlanePacketError("Invalid 64-bit selective_acknowledgment_bitmask.")
        return struct.pack(
            DATA_PLANE_SELECTIVE_ACKNOWLEDGMENT_STRUCT_FORMAT,
            self.cumulative_acknowledgment_number,
            self.selective_acknowledgment_bitmask,
        )

    @classmethod
    def parse_extension(cls, raw_extension_bytes: bytes) -> SelectiveAcknowledgmentExtension:
        """Unpack a 12-byte SACK extension following the 20-byte common ACK header."""
        if len(raw_extension_bytes) != DATA_PLANE_SELECTIVE_ACKNOWLEDGMENT_SIZE_BYTES:
            raise DataPlanePacketError(
                "SACK extension must be "
                f"{DATA_PLANE_SELECTIVE_ACKNOWLEDGMENT_SIZE_BYTES} bytes."
            )
        cumulative_acknowledgment_number, selective_acknowledgment_bitmask = struct.unpack(
            DATA_PLANE_SELECTIVE_ACKNOWLEDGMENT_STRUCT_FORMAT,
            raw_extension_bytes,
        )
        return cls(
            cumulative_acknowledgment_number=cumulative_acknowledgment_number,
            selective_acknowledgment_bitmask=selective_acknowledgment_bitmask,
        )


@dataclass(frozen=True)
class DataPlanePacketHeader:
    """Fixed 20-byte network-byte-order UDP Data Plane packet header (`!2sBBHIIIH`)."""

    packet_type: DataPlanePacketType
    flags: int
    session_id: int
    stream_id: int
    sequence_number: int
    payload_length_bytes: int
    magic_bytes: bytes = PROTOCOL_MAGIC_BYTES
    protocol_version: int = PROTOCOL_VERSION

    @property
    def is_encrypted(self) -> bool:
        """Return True when FLAG_ENCRYPTED (`0x0001`) is set."""
        return bool(self.flags & DATA_PLANE_FLAG_ENCRYPTED)

    @property
    def is_end_of_message(self) -> bool:
        """Return True when FLAG_END_OF_MESSAGE (`0x0002`) marks the final chat segment."""
        return bool(self.flags & DATA_PLANE_FLAG_END_OF_MESSAGE)

    @property
    def is_file_metadata(self) -> bool:
        """Return True when FLAG_FILE_METADATA (`0x0004`) marks sequence 1 file metadata."""
        return bool(self.flags & DATA_PLANE_FLAG_FILE_METADATA)

    @property
    def is_retransmission(self) -> bool:
        """Return True when FLAG_RETRANSMISSION (`0x0008`) marks a resent packet."""
        return bool(self.flags & DATA_PLANE_FLAG_RETRANSMISSION)

    def serialize_header(self) -> bytes:
        """Validate and pack this Data Plane header into 20 big-endian bytes."""
        if self.magic_bytes != PROTOCOL_MAGIC_BYTES:
            raise DataPlanePacketError("Data Plane magic bytes must equal b'LS'.")
        if self.protocol_version != PROTOCOL_VERSION:
            raise DataPlanePacketError(
                f"Unsupported Data Plane protocol version: {self.protocol_version}."
            )
        if not self.is_encrypted:
            raise DataPlanePacketError(
                "All Data Plane packets must set DATA_PLANE_FLAG_ENCRYPTED."
            )
        if self.flags & ~VALID_DATA_PLANE_FLAGS_MASK:
            raise DataPlanePacketError(
                f"Reserved Data Plane flag bits must be zero: {self.flags:#06x}."
            )
        if isinstance(self.session_id, bool) or not (
            1 <= self.session_id <= MAXIMUM_UINT32_VALUE
        ):
            raise DataPlanePacketError(
                f"Data Plane session_id must be >= 1, received {self.session_id!r}."
            )
        _validate_uint32_field(self.stream_id, "stream_id")
        _validate_uint32_field(self.sequence_number, "sequence_number")
        if not (
            AES_GCM_WIRE_OVERHEAD_BYTES
            <= self.payload_length_bytes
            <= MAXIMUM_DATA_PLANE_WIRE_PAYLOAD_BYTES
        ):
            raise DataPlanePacketError(
                f"Data Plane wire payload_length_bytes {self.payload_length_bytes} out of bounds."
            )
        _validate_packet_type_invariants(
            packet_type=self.packet_type,
            sequence_number=self.sequence_number,
            wire_payload_length_bytes=self.payload_length_bytes,
        )
        return struct.pack(
            DATA_PLANE_COMMON_HEADER_STRUCT_FORMAT,
            self.magic_bytes,
            self.protocol_version,
            int(self.packet_type),
            self.flags,
            self.session_id,
            self.stream_id,
            self.sequence_number,
            self.payload_length_bytes,
        )

    @classmethod
    def parse_header(cls, raw_header_bytes: bytes) -> DataPlanePacketHeader:
        """Unpack and validate a 20-byte Data Plane common header."""
        if len(raw_header_bytes) != DATA_PLANE_COMMON_HEADER_SIZE_BYTES:
            raise DataPlanePacketError(
                f"Data Plane header must be {DATA_PLANE_COMMON_HEADER_SIZE_BYTES} bytes."
            )
        (
            magic_bytes,
            protocol_version,
            raw_packet_type,
            flags,
            session_id,
            stream_id,
            sequence_number,
            payload_length_bytes,
        ) = struct.unpack(DATA_PLANE_COMMON_HEADER_STRUCT_FORMAT, raw_header_bytes)

        if magic_bytes != PROTOCOL_MAGIC_BYTES:
            raise DataPlanePacketError("Invalid Data Plane magic bytes.")
        if protocol_version != PROTOCOL_VERSION:
            raise DataPlanePacketError(
                f"Unsupported Data Plane protocol version: {protocol_version}."
            )
        try:
            parsed_packet_type = DataPlanePacketType(raw_packet_type)
        except ValueError as packet_type_error:
            raise DataPlanePacketError(
                f"Unknown Data Plane packet type: {raw_packet_type:#04x}."
            ) from packet_type_error

        if not (flags & DATA_PLANE_FLAG_ENCRYPTED):
            raise DataPlanePacketError("Data Plane packet missing FLAG_ENCRYPTED.")
        if flags & ~VALID_DATA_PLANE_FLAGS_MASK:
            raise DataPlanePacketError(
                f"Reserved Data Plane flag bits set: {flags:#06x}."
            )
        if session_id < 1:
            raise DataPlanePacketError("Data Plane session_id must be >= 1.")
        if not (
            AES_GCM_WIRE_OVERHEAD_BYTES
            <= payload_length_bytes
            <= MAXIMUM_DATA_PLANE_WIRE_PAYLOAD_BYTES
        ):
            raise DataPlanePacketError(
                f"Invalid Data Plane wire payload_length_bytes: {payload_length_bytes}."
            )
        _validate_packet_type_invariants(
            packet_type=parsed_packet_type,
            sequence_number=sequence_number,
            wire_payload_length_bytes=payload_length_bytes,
        )
        return cls(
            magic_bytes=magic_bytes,
            protocol_version=protocol_version,
            packet_type=parsed_packet_type,
            flags=flags,
            session_id=session_id,
            stream_id=stream_id,
            sequence_number=sequence_number,
            payload_length_bytes=payload_length_bytes,
        )


@dataclass(frozen=True)
class RawDataPlaneDatagram:
    """Pre-decryption UDP datagram parsed into header, AAD slice, and encrypted wire payload."""

    header: DataPlanePacketHeader
    selective_acknowledgment: SelectiveAcknowledgmentExtension | None
    raw_associated_authenticated_data_bytes: bytes
    encrypted_wire_payload_bytes: bytes


@dataclass(frozen=True)
class AuthenticatedDataPlanePacket:
    """AES-256-GCM authenticated and decrypted UDP Data Plane packet."""

    header: DataPlanePacketHeader
    selective_acknowledgment: SelectiveAcknowledgmentExtension | None
    plaintext_bytes: bytes


def encode_heartbeat_timestamp_payload(utc_timestamp_milliseconds: int) -> bytes:
    """Pack an unsigned 64-bit UTC millisecond timestamp (`!Q`) for HEARTBEAT/HEARTBEAT_ACK."""
    if isinstance(utc_timestamp_milliseconds, bool) or not (
        0 <= utc_timestamp_milliseconds <= MAXIMUM_UINT64_VALUE
    ):
        raise DataPlanePacketError(
            "Heartbeat timestamp must be an unsigned 64-bit integer, "
            f"received {utc_timestamp_milliseconds!r}."
        )
    return struct.pack(HEARTBEAT_TIMESTAMP_STRUCT_FORMAT, utc_timestamp_milliseconds)


def decode_heartbeat_timestamp_payload(raw_payload_bytes: bytes) -> int:
    """Unpack an 8-byte `!Q` UTC millisecond timestamp from a HEARTBEAT or HEARTBEAT_ACK."""
    if len(raw_payload_bytes) != HEARTBEAT_TIMESTAMP_PAYLOAD_SIZE_BYTES:
        raise DataPlanePacketError(
            f"Heartbeat timestamp payload must be {HEARTBEAT_TIMESTAMP_PAYLOAD_SIZE_BYTES} bytes."
        )
    (utc_timestamp_milliseconds,) = struct.unpack(
        HEARTBEAT_TIMESTAMP_STRUCT_FORMAT,
        raw_payload_bytes,
    )
    return int(utc_timestamp_milliseconds)


def encode_encrypted_data_plane_packet(
    *,
    packet_type: DataPlanePacketType,
    session_id: int,
    stream_id: int,
    sequence_number: int,
    plaintext_bytes: bytes,
    session_cipher: AesGcmSessionCipher,
    extra_flags: int = 0,
    selective_acknowledgment: SelectiveAcknowledgmentExtension | None = None,
) -> bytes:
    """Serialize an encrypted UDP Data Plane packet with its binary header (+ SACK) as AAD."""
    if len(plaintext_bytes) > MAXIMUM_DATA_PLANE_PAYLOAD_BYTES:
        raise DataPlanePacketError(
            f"Plaintext payload length {len(plaintext_bytes)} exceeds "
            f"{MAXIMUM_DATA_PLANE_PAYLOAD_BYTES}-byte MTU budget."
        )
    if packet_type == DataPlanePacketType.ACK:
        if selective_acknowledgment is None:
            raise DataPlanePacketError("ACK packets require a SelectiveAcknowledgmentExtension.")
        if len(plaintext_bytes) != 0:
            raise DataPlanePacketError("ACK packets must carry an empty plaintext payload.")
    elif selective_acknowledgment is not None:
        raise DataPlanePacketError(
            f"{packet_type.name} packets cannot carry a SACK header extension."
        )

    wire_payload_length_bytes = len(plaintext_bytes) + AES_GCM_WIRE_OVERHEAD_BYTES
    packet_header = DataPlanePacketHeader(
        packet_type=packet_type,
        flags=DATA_PLANE_FLAG_ENCRYPTED | extra_flags,
        session_id=session_id,
        stream_id=stream_id,
        sequence_number=sequence_number,
        payload_length_bytes=wire_payload_length_bytes,
    )
    serialized_header_bytes = packet_header.serialize_header()
    if selective_acknowledgment is not None:
        associated_authenticated_data_bytes = (
            serialized_header_bytes + selective_acknowledgment.serialize_extension()
        )
    else:
        associated_authenticated_data_bytes = serialized_header_bytes

    encrypted_wire_payload_bytes = session_cipher.encrypt_payload(
        plaintext_bytes=plaintext_bytes,
        associated_authenticated_data_bytes=associated_authenticated_data_bytes,
    )
    return associated_authenticated_data_bytes + encrypted_wire_payload_bytes


def parse_raw_data_plane_datagram(raw_datagram_bytes: bytes) -> RawDataPlaneDatagram:
    """Unpack the unencrypted Data Plane header (and SACK extension) prior to GCM decryption."""
    if len(raw_datagram_bytes) < DATA_PLANE_COMMON_HEADER_SIZE_BYTES:
        raise DataPlanePacketError("UDP datagram shorter than 20-byte Data Plane header.")

    common_header_bytes = raw_datagram_bytes[:DATA_PLANE_COMMON_HEADER_SIZE_BYTES]
    parsed_header = DataPlanePacketHeader.parse_header(common_header_bytes)

    if parsed_header.packet_type == DataPlanePacketType.ACK:
        if len(raw_datagram_bytes) < DATA_PLANE_ACKNOWLEDGMENT_HEADER_TOTAL_SIZE_BYTES:
            raise DataPlanePacketError("Truncated ACK SACK header extension.")
        sack_extension_bytes = raw_datagram_bytes[
            DATA_PLANE_COMMON_HEADER_SIZE_BYTES:DATA_PLANE_ACKNOWLEDGMENT_HEADER_TOTAL_SIZE_BYTES
        ]
        selective_acknowledgment = SelectiveAcknowledgmentExtension.parse_extension(
            sack_extension_bytes
        )
        aad_end_offset_bytes = DATA_PLANE_ACKNOWLEDGMENT_HEADER_TOTAL_SIZE_BYTES
    else:
        selective_acknowledgment = None
        aad_end_offset_bytes = DATA_PLANE_COMMON_HEADER_SIZE_BYTES

    expected_datagram_length_bytes = (
        aad_end_offset_bytes + parsed_header.payload_length_bytes
    )
    if len(raw_datagram_bytes) != expected_datagram_length_bytes:
        raise DataPlanePacketError(
            f"UDP datagram length {len(raw_datagram_bytes)} does not match header "
            f"expected length {expected_datagram_length_bytes}."
        )

    return RawDataPlaneDatagram(
        header=parsed_header,
        selective_acknowledgment=selective_acknowledgment,
        raw_associated_authenticated_data_bytes=raw_datagram_bytes[:aad_end_offset_bytes],
        encrypted_wire_payload_bytes=raw_datagram_bytes[aad_end_offset_bytes:],
    )


def decrypt_data_plane_datagram(
    raw_datagram: RawDataPlaneDatagram,
    session_cipher: AesGcmSessionCipher,
) -> AuthenticatedDataPlanePacket:
    """Authenticate header AAD and decrypt the UDP Data Plane wire payload with AES-256-GCM."""
    decrypted_plaintext_bytes = session_cipher.decrypt_payload(
        encrypted_wire_payload_bytes=raw_datagram.encrypted_wire_payload_bytes,
        associated_authenticated_data_bytes=raw_datagram.raw_associated_authenticated_data_bytes,
    )
    return AuthenticatedDataPlanePacket(
        header=raw_datagram.header,
        selective_acknowledgment=raw_datagram.selective_acknowledgment,
        plaintext_bytes=decrypted_plaintext_bytes,
    )


@dataclass(frozen=True)
class ChatMessageRecord:
    """Wire and persistence schema for Global Room (`Stream 0`) and Direct Message (`Stream 1`) chat."""

    message_id: str
    sender_username: str
    scope: ChatScope
    body: str
    sent_at_iso: str
    recipient_username: str | None = None

    def to_wire_dictionary(self) -> dict[str, object]:
        """Serialize this ChatMessageRecord into its docs/PROTOCOL.md §4.8 JSON dictionary."""
        wire_dictionary: dict[str, object] = {
            "message_id": self.message_id,
            "sender_username": self.sender_username,
            "scope": str(self.scope),
            "body": self.body,
            "sent_at_iso": self.sent_at_iso,
        }
        if self.scope == ChatScope.DIRECT:
            wire_dictionary["recipient_username"] = self.recipient_username
        return wire_dictionary

    def to_wire_json_bytes(self) -> bytes:
        """Encode this ChatMessageRecord as compact UTF-8 JSON bytes for UDP DATA transport."""
        return encode_json_payload_bytes(self.to_wire_dictionary())

    @classmethod
    def from_wire_dictionary(cls, raw_dictionary: dict[str, object]) -> ChatMessageRecord:
        """Validate and construct a ChatMessageRecord from a decoded JSON dictionary."""
        message_id = raw_dictionary.get("message_id")
        sender_username = raw_dictionary.get("sender_username")
        raw_scope = raw_dictionary.get("scope")
        body = raw_dictionary.get("body")
        sent_at_iso = raw_dictionary.get("sent_at_iso")
        raw_recipient_username = raw_dictionary.get("recipient_username")

        if (
            not isinstance(message_id, str)
            or not (1 <= len(message_id.strip()) <= MAXIMUM_MESSAGE_IDENTIFIER_CHARACTER_COUNT)
            or message_id != message_id.strip()
            or not isinstance(sender_username, str)
            or not isinstance(raw_scope, str)
            or not isinstance(body, str)
            or len(body.strip()) == 0
            or len(body) > MAXIMUM_CHAT_MESSAGE_CHARACTER_COUNT
            or not isinstance(sent_at_iso, str)
            or len(sent_at_iso.strip()) == 0
        ):
            raise DataPlanePacketError("Malformed ChatMessageRecord fields.")

        try:
            validated_sender = validate_username(sender_username)
            parsed_scope = ChatScope(raw_scope)
        except ValueError as validation_error:
            raise DataPlanePacketError(str(validation_error)) from validation_error

        validated_recipient: str | None = None
        if parsed_scope == ChatScope.DIRECT:
            if not isinstance(raw_recipient_username, str):
                raise DataPlanePacketError(
                    "Direct Message payload requires a string recipient_username."
                )
            try:
                validated_recipient = validate_username(raw_recipient_username)
            except ValueError as recipient_error:
                raise DataPlanePacketError(str(recipient_error)) from recipient_error
        elif raw_recipient_username is not None:
            raise DataPlanePacketError(
                "Global Room message payload must not include recipient_username."
            )

        return cls(
            message_id=message_id,
            sender_username=validated_sender,
            scope=parsed_scope,
            body=body,
            sent_at_iso=sent_at_iso,
            recipient_username=validated_recipient,
        )

    @classmethod
    def from_wire_json_bytes(cls, raw_json_bytes: bytes) -> ChatMessageRecord:
        """Decode UTF-8 JSON bytes into a validated ChatMessageRecord."""
        try:
            decoded_dictionary = decode_json_payload_bytes(raw_json_bytes)
        except ValueError as decode_error:
            raise DataPlanePacketError(str(decode_error)) from decode_error
        return cls.from_wire_dictionary(decoded_dictionary)
