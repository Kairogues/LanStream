"""TCP Control Plane binary framing, message catalog, error codes, and Sans-I/O stream buffer."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum, StrEnum
import json
import struct

from lanstream.security import AES_GCM_WIRE_OVERHEAD_BYTES, AesGcmSessionCipher

PROTOCOL_MAGIC_BYTES: bytes = b"LS"
PROTOCOL_VERSION: int = 1
MINIMUM_VALID_NETWORK_PORT: int = 1
MAXIMUM_VALID_NETWORK_PORT: int = 65535

CONTROL_PLANE_HEADER_STRUCT_FORMAT: str = "!2sBBHI"
CONTROL_PLANE_HEADER_SIZE_BYTES: int = struct.calcsize(
    CONTROL_PLANE_HEADER_STRUCT_FORMAT
)
CONTROL_PLANE_FLAG_NONE: int = 0x0000
CONTROL_PLANE_FLAG_ENCRYPTED: int = 0x0001
MAXIMUM_CONTROL_PLANE_PAYLOAD_BYTES: int = 1_048_576
MINIMUM_USERNAME_CHARACTER_COUNT: int = 1
MAXIMUM_USERNAME_CHARACTER_COUNT: int = 32


class ControlPlaneMessageType(IntEnum):
    """Binary message type identifiers for the TCP Control Plane."""

    HELLO = 0x01
    SERVER_HELLO = 0x02
    AUTH_REQUEST = 0x03
    AUTH_RESPONSE = 0x04
    PRESENCE_UPDATE = 0x05
    HISTORY_SYNC = 0x06
    FILE_CARD_NOTIFY = 0x07
    REQUEST_FILE_DOWNLOAD = 0x08
    DOWNLOAD_READY = 0x09
    DISCONNECT = 0x0A
    ERROR = 0xFF


ALLOWED_PLAINTEXT_MESSAGE_TYPES: frozenset[ControlPlaneMessageType] = frozenset(
    {
        ControlPlaneMessageType.HELLO,
        ControlPlaneMessageType.SERVER_HELLO,
        ControlPlaneMessageType.ERROR,
    }
)


class RegistrationStatus(StrEnum):
    """Registration status reported in AUTH_RESPONSE."""

    REGISTERED = "registered"
    LOGGED_IN = "logged_in"


class DisconnectReason(StrEnum):
    """Graceful Control Plane disconnect reason values defined in docs/PROTOCOL.md §3.2."""

    USER_REQUESTED = "user_requested"
    SERVER_SHUTDOWN = "server_shutdown"


class ControlPlaneErrorCode(StrEnum):
    """Standardized Control Plane error codes defined in docs/PROTOCOL.md Section 3.3."""

    INVALID_PASSWORD = "INVALID_PASSWORD"
    USERNAME_ALREADY_ACTIVE = "USERNAME_ALREADY_ACTIVE"
    INVALID_USERNAME = "INVALID_USERNAME"
    PROTOCOL_ERROR = "PROTOCOL_ERROR"
    UNAUTHORIZED = "UNAUTHORIZED"
    FILE_NOT_FOUND = "FILE_NOT_FOUND"


STANDARD_CONTROL_PLANE_ERROR_MESSAGES: dict[ControlPlaneErrorCode, str] = {
    ControlPlaneErrorCode.INVALID_PASSWORD: "Invalid username or password",
    ControlPlaneErrorCode.USERNAME_ALREADY_ACTIVE: "Username already active",
    ControlPlaneErrorCode.INVALID_USERNAME: (
        "Username must be 1–32 printable non-empty characters"
    ),
    ControlPlaneErrorCode.PROTOCOL_ERROR: (
        "Unsupported protocol version or malformed frame"
    ),
    ControlPlaneErrorCode.UNAUTHORIZED: "Authentication required",
    ControlPlaneErrorCode.FILE_NOT_FOUND: (
        "Requested file is not available in Server Storage"
    ),
}


class ProtocolFrameError(ValueError):
    """Raised when a Control Plane binary header or JSON body violates the wire contract."""


def validate_wire_port_number(raw_wire_port_value: object) -> int:
    """Validate a JSON wire field as a strict integer port in 1..65535."""
    if isinstance(raw_wire_port_value, bool) or not isinstance(raw_wire_port_value, int):
        raise ProtocolFrameError(
            f"Wire port must be an integer, received: {raw_wire_port_value!r}"
        )
    if not (MINIMUM_VALID_NETWORK_PORT <= raw_wire_port_value <= MAXIMUM_VALID_NETWORK_PORT):
        raise ProtocolFrameError(
            f"Wire port {raw_wire_port_value} outside valid range "
            f"{MINIMUM_VALID_NETWORK_PORT}..{MAXIMUM_VALID_NETWORK_PORT}."
        )
    return raw_wire_port_value


def validate_wire_protocol_version(raw_version_value: object) -> int:
    """Validate a JSON protocol_version field as the strict integer PROTOCOL_VERSION."""
    if (
        isinstance(raw_version_value, bool)
        or not isinstance(raw_version_value, int)
        or raw_version_value != PROTOCOL_VERSION
    ):
        raise ProtocolFrameError(
            f"Unsupported Control Plane protocol_version: {raw_version_value!r}."
        )
    return raw_version_value


def validate_disconnect_payload(payload_dictionary: dict[str, object]) -> DisconnectReason:
    """Validate a DISCONNECT frame JSON body and return its DisconnectReason."""
    raw_reason = payload_dictionary.get("reason")
    if not isinstance(raw_reason, str):
        raise ProtocolFrameError("DISCONNECT reason must be a string.")
    try:
        return DisconnectReason(raw_reason)
    except ValueError as reason_error:
        raise ProtocolFrameError(
            f"Invalid DISCONNECT reason: {raw_reason!r}."
        ) from reason_error


def validate_username(candidate_username: str) -> str:
    """Validate a string username as 1..32 printable non-empty characters without edge whitespace."""
    if (
        not (
            MINIMUM_USERNAME_CHARACTER_COUNT
            <= len(candidate_username)
            <= MAXIMUM_USERNAME_CHARACTER_COUNT
        )
        or not candidate_username.isprintable()
        or candidate_username != candidate_username.strip()
    ):
        raise ValueError(
            STANDARD_CONTROL_PLANE_ERROR_MESSAGES[ControlPlaneErrorCode.INVALID_USERNAME]
        )
    return candidate_username


@dataclass(frozen=True)
class ControlPlaneHeader:
    """Fixed 10-byte network-byte-order Control Plane frame header (`!2sBBHI`)."""

    message_type: ControlPlaneMessageType
    flags: int
    payload_length_bytes: int
    magic_bytes: bytes = PROTOCOL_MAGIC_BYTES
    protocol_version: int = PROTOCOL_VERSION

    @property
    def is_encrypted(self) -> bool:
        """Return True when FLAG_ENCRYPTED is set in the Control Plane header flags."""
        return bool(self.flags & CONTROL_PLANE_FLAG_ENCRYPTED)

    def serialize_header(self) -> bytes:
        """Pack this Control Plane header into its 10-byte network-byte-order wire representation."""
        if self.magic_bytes != PROTOCOL_MAGIC_BYTES:
            raise ProtocolFrameError("Control Plane magic prefix must equal b'LS'.")
        if self.protocol_version != PROTOCOL_VERSION:
            raise ProtocolFrameError(
                f"Unsupported Control Plane protocol version: {self.protocol_version}."
            )
        if self.flags & ~CONTROL_PLANE_FLAG_ENCRYPTED:
            raise ProtocolFrameError(
                f"Reserved Control Plane flag bits must be zero: {self.flags:#06x}."
            )
        if not (0 <= self.payload_length_bytes <= MAXIMUM_CONTROL_PLANE_PAYLOAD_BYTES):
            raise ProtocolFrameError(
                f"Control Plane payload length {self.payload_length_bytes} exceeds limit."
            )
        return struct.pack(
            CONTROL_PLANE_HEADER_STRUCT_FORMAT,
            self.magic_bytes,
            self.protocol_version,
            int(self.message_type),
            self.flags,
            self.payload_length_bytes,
        )

    @classmethod
    def parse_header(cls, raw_header_bytes: bytes) -> ControlPlaneHeader:
        """Unpack and validate a 10-byte Control Plane frame header."""
        if len(raw_header_bytes) != CONTROL_PLANE_HEADER_SIZE_BYTES:
            raise ProtocolFrameError(
                f"Control Plane header must be {CONTROL_PLANE_HEADER_SIZE_BYTES} bytes."
            )
        (
            magic_bytes,
            protocol_version,
            raw_message_type,
            flags,
            payload_length_bytes,
        ) = struct.unpack(CONTROL_PLANE_HEADER_STRUCT_FORMAT, raw_header_bytes)

        if magic_bytes != PROTOCOL_MAGIC_BYTES:
            raise ProtocolFrameError("Invalid Control Plane magic bytes.")
        if protocol_version != PROTOCOL_VERSION:
            raise ProtocolFrameError(
                f"Unsupported Control Plane protocol version: {protocol_version}."
            )
        try:
            parsed_message_type = ControlPlaneMessageType(raw_message_type)
        except ValueError as message_type_error:
            raise ProtocolFrameError(
                f"Unknown Control Plane message type: {raw_message_type:#04x}."
            ) from message_type_error

        if flags & ~CONTROL_PLANE_FLAG_ENCRYPTED:
            raise ProtocolFrameError(
                f"Reserved Control Plane flag bits set: {flags:#06x}."
            )
        if payload_length_bytes > MAXIMUM_CONTROL_PLANE_PAYLOAD_BYTES:
            raise ProtocolFrameError(
                f"Control Plane payload length {payload_length_bytes} exceeds 1 MiB maximum."
            )

        return cls(
            magic_bytes=magic_bytes,
            protocol_version=protocol_version,
            message_type=parsed_message_type,
            flags=flags,
            payload_length_bytes=payload_length_bytes,
        )


@dataclass(frozen=True)
class RawControlPlaneFrame:
    """Unpacked Control Plane header paired with its exact wire header and payload bytes."""

    header: ControlPlaneHeader
    raw_header_bytes: bytes
    raw_payload_bytes: bytes


class ControlPlaneFrameBuffer:
    """Incremental Sans-I/O byte buffer extracting length-prefixed Control Plane frames."""

    def __init__(self) -> None:
        """Initialize an empty receive buffer."""
        self._buffered_bytes: bytearray = bytearray()
        self._parsed_pending_header: ControlPlaneHeader | None = None

    def append_received_bytes(self, received_chunk_bytes: bytes) -> None:
        """Append newly read TCP stream bytes into the framing buffer."""
        self._buffered_bytes.extend(received_chunk_bytes)

    def pop_next_raw_frame(self) -> RawControlPlaneFrame | None:
        """Extract the next complete Control Plane frame, validating headers immediately."""
        if self._parsed_pending_header is None:
            if len(self._buffered_bytes) < CONTROL_PLANE_HEADER_SIZE_BYTES:
                return None
            header_slice_bytes = bytes(
                self._buffered_bytes[:CONTROL_PLANE_HEADER_SIZE_BYTES]
            )
            self._parsed_pending_header = ControlPlaneHeader.parse_header(
                header_slice_bytes
            )

        expected_total_frame_bytes = (
            CONTROL_PLANE_HEADER_SIZE_BYTES
            + self._parsed_pending_header.payload_length_bytes
        )
        if len(self._buffered_bytes) < expected_total_frame_bytes:
            return None

        raw_header_bytes = bytes(self._buffered_bytes[:CONTROL_PLANE_HEADER_SIZE_BYTES])
        raw_payload_bytes = bytes(
            self._buffered_bytes[
                CONTROL_PLANE_HEADER_SIZE_BYTES:expected_total_frame_bytes
            ]
        )
        del self._buffered_bytes[:expected_total_frame_bytes]
        completed_header = self._parsed_pending_header
        self._parsed_pending_header = None
        return RawControlPlaneFrame(
            header=completed_header,
            raw_header_bytes=raw_header_bytes,
            raw_payload_bytes=raw_payload_bytes,
        )


def encode_json_payload_bytes(payload_dictionary: dict[str, object]) -> bytes:
    """Serialize a Control Plane message body dictionary as compact UTF-8 JSON bytes."""
    return json.dumps(
        payload_dictionary,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def decode_json_payload_bytes(raw_json_bytes: bytes) -> dict[str, object]:
    """Parse UTF-8 JSON bytes into a Control Plane message dictionary."""
    try:
        decoded_value = json.loads(raw_json_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as json_decode_error:
        raise ProtocolFrameError(
            "Control Plane payload is not valid UTF-8 JSON."
        ) from json_decode_error

    if not isinstance(decoded_value, dict):
        raise ProtocolFrameError("Control Plane JSON payload must be a JSON object.")
    return decoded_value


def encode_plaintext_control_plane_frame(
    message_type: ControlPlaneMessageType,
    payload_dictionary: dict[str, object],
) -> bytes:
    """Serialize an unencrypted handshake or pre-handshake ERROR Control Plane frame."""
    if message_type not in ALLOWED_PLAINTEXT_MESSAGE_TYPES:
        raise ProtocolFrameError(
            f"Control Plane message {message_type.name} must always be encrypted."
        )
    plaintext_json_bytes = encode_json_payload_bytes(payload_dictionary)
    frame_header = ControlPlaneHeader(
        message_type=message_type,
        flags=CONTROL_PLANE_FLAG_NONE,
        payload_length_bytes=len(plaintext_json_bytes),
    )
    return frame_header.serialize_header() + plaintext_json_bytes


def encode_encrypted_control_plane_frame(
    message_type: ControlPlaneMessageType,
    payload_dictionary: dict[str, object],
    session_cipher: AesGcmSessionCipher,
) -> bytes:
    """Serialize an AES-256-GCM encrypted Control Plane frame with its 10-byte header as AAD."""
    plaintext_json_bytes = encode_json_payload_bytes(payload_dictionary)
    encrypted_payload_length_bytes = (
        len(plaintext_json_bytes) + AES_GCM_WIRE_OVERHEAD_BYTES
    )
    frame_header = ControlPlaneHeader(
        message_type=message_type,
        flags=CONTROL_PLANE_FLAG_ENCRYPTED,
        payload_length_bytes=encrypted_payload_length_bytes,
    )
    raw_header_bytes = frame_header.serialize_header()
    encrypted_payload_bytes = session_cipher.encrypt_payload(
        plaintext_bytes=plaintext_json_bytes,
        associated_authenticated_data_bytes=raw_header_bytes,
    )
    return raw_header_bytes + encrypted_payload_bytes


def decode_control_plane_frame_payload(
    raw_frame: RawControlPlaneFrame,
    session_cipher: AesGcmSessionCipher | None,
) -> dict[str, object]:
    """Decode and authenticate a Control Plane frame payload before or after handshake."""
    if session_cipher is None:
        if raw_frame.header.is_encrypted:
            raise ProtocolFrameError(
                "Received encrypted Control Plane frame before key agreement completed."
            )
        if raw_frame.header.message_type not in ALLOWED_PLAINTEXT_MESSAGE_TYPES:
            raise ProtocolFrameError(
                f"Control Plane message {raw_frame.header.message_type.name} cannot be plaintext."
            )
        return decode_json_payload_bytes(raw_frame.raw_payload_bytes)

    if not raw_frame.header.is_encrypted:
        raise ProtocolFrameError(
            "Post-handshake Control Plane frames must have FLAG_ENCRYPTED set."
        )
    decrypted_json_bytes = session_cipher.decrypt_payload(
        encrypted_wire_payload_bytes=raw_frame.raw_payload_bytes,
        associated_authenticated_data_bytes=raw_frame.raw_header_bytes,
    )
    return decode_json_payload_bytes(decrypted_json_bytes)


@dataclass(frozen=True)
class OnlineUserPresence:
    """Presence entry describing an active User Session in PRESENCE_UPDATE broadcasts."""

    username: str
    ip_address: str
    data_plane_udp_port: int
    session_id: int

    def to_dictionary(self) -> dict[str, object]:
        """Convert this presence entry into its wire JSON dictionary representation."""
        return {
            "username": self.username,
            "ip_address": self.ip_address,
            "data_plane_udp_port": self.data_plane_udp_port,
            "session_id": self.session_id,
        }

    @classmethod
    def from_dictionary(cls, raw_presence_entry: dict[str, object]) -> OnlineUserPresence:
        """Validate and construct an OnlineUserPresence from a decoded JSON dictionary."""
        username = raw_presence_entry.get("username")
        ip_address = raw_presence_entry.get("ip_address")
        validated_udp_port = validate_wire_port_number(
            raw_presence_entry.get("data_plane_udp_port")
        )
        session_id = raw_presence_entry.get("session_id")
        if (
            not isinstance(username, str)
            or not username
            or not isinstance(ip_address, str)
            or not ip_address
            or isinstance(session_id, bool)
            or not isinstance(session_id, int)
            or session_id < 1
        ):
            raise ProtocolFrameError("Malformed OnlineUserPresence entry in PRESENCE_UPDATE.")
        return cls(
            username=username,
            ip_address=ip_address,
            data_plane_udp_port=validated_udp_port,
            session_id=session_id,
        )
