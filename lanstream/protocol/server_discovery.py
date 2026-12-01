"""UDP Server Discovery binary framing and JSON schemas per docs/PROTOCOL.md Section 5."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
import struct

from lanstream.protocol.control_plane import (
    PROTOCOL_MAGIC_BYTES,
    PROTOCOL_VERSION,
    ProtocolFrameError,
    decode_json_payload_bytes,
    encode_json_payload_bytes,
    validate_wire_port_number,
    validate_wire_protocol_version,
)

SERVER_DISCOVERY_HEADER_STRUCT_FORMAT: str = "!2sBBH"
SERVER_DISCOVERY_HEADER_SIZE_BYTES: int = struct.calcsize(
    SERVER_DISCOVERY_HEADER_STRUCT_FORMAT
)
MAXIMUM_SERVER_DISCOVERY_PAYLOAD_BYTES: int = 4_096
SERVER_DISCOVERY_NONCE_SIZE_BYTES: int = 8
SERVER_DISCOVERY_NONCE_HEX_CHARACTER_COUNT: int = SERVER_DISCOVERY_NONCE_SIZE_BYTES * 2
MAXIMUM_SERVER_DISPLAY_NAME_CHARACTER_COUNT: int = 64
DEFAULT_SERVER_DISCOVERY_BROADCAST_ADDRESS: str = "255.255.255.255"
DEFAULT_SERVER_DISPLAY_NAME: str = "LanStream Server"
HEXADECIMAL_DIGIT_CHARACTERS: frozenset[str] = frozenset("0123456789abcdefABCDEF")


class ServerDiscoveryMessageType(IntEnum):
    """Binary message type identifiers for UDP broadcast Server Discovery."""

    DISCOVERY_PROBE = 0x10
    DISCOVERY_RESPONSE = 0x11


class ServerDiscoveryPacketError(ValueError):
    """Raised when a Server Discovery UDP datagram header or JSON body is invalid."""


def validate_discovery_client_nonce_hex(raw_nonce_value: object) -> str:
    """Validate a 16-character hexadecimal Server Discovery nonce without altering its case."""
    if not isinstance(raw_nonce_value, str):
        raise ServerDiscoveryPacketError(
            "Server Discovery client_nonce_hex must be a 16-character hex string."
        )
    if len(raw_nonce_value) != SERVER_DISCOVERY_NONCE_HEX_CHARACTER_COUNT or any(
        character not in HEXADECIMAL_DIGIT_CHARACTERS for character in raw_nonce_value
    ):
        raise ServerDiscoveryPacketError(
            "Server Discovery client_nonce_hex must contain exactly "
            f"{SERVER_DISCOVERY_NONCE_HEX_CHARACTER_COUNT} hexadecimal characters."
        )
    return raw_nonce_value


def _validate_server_display_name(raw_server_name: object) -> str:
    """Validate a Server display name carried in DISCOVERY_RESPONSE."""
    if not isinstance(raw_server_name, str):
        raise ServerDiscoveryPacketError("Server Discovery server_name must be a string.")
    trimmed_server_name = raw_server_name.strip()
    if (
        not trimmed_server_name
        or len(trimmed_server_name) > MAXIMUM_SERVER_DISPLAY_NAME_CHARACTER_COUNT
        or not trimmed_server_name.isprintable()
    ):
        raise ServerDiscoveryPacketError(
            "Server Discovery server_name must be 1..64 printable non-empty characters."
        )
    return trimmed_server_name


@dataclass(frozen=True)
class ServerDiscoveryHeader:
    """Fixed 6-byte big-endian binary header (!2sBBH) for UDP Server Discovery datagrams."""

    protocol_version: int
    discovery_type: ServerDiscoveryMessageType
    payload_length: int

    def to_bytes(self) -> bytes:
        """Serialize this ServerDiscoveryHeader into its 6-byte wire representation."""
        if self.protocol_version != PROTOCOL_VERSION:
            raise ServerDiscoveryPacketError(
                f"Unsupported Server Discovery protocol_version: {self.protocol_version}."
            )
        if not (0 <= self.payload_length <= MAXIMUM_SERVER_DISCOVERY_PAYLOAD_BYTES):
            raise ServerDiscoveryPacketError(
                f"Server Discovery payload_length {self.payload_length} exceeds limit "
                f"{MAXIMUM_SERVER_DISCOVERY_PAYLOAD_BYTES}."
            )
        return struct.pack(
            SERVER_DISCOVERY_HEADER_STRUCT_FORMAT,
            PROTOCOL_MAGIC_BYTES,
            self.protocol_version,
            int(self.discovery_type),
            self.payload_length,
        )

    @classmethod
    def from_bytes(cls, raw_header_bytes: bytes) -> ServerDiscoveryHeader:
        """Parse and validate a 6-byte raw Server Discovery header."""
        if len(raw_header_bytes) != SERVER_DISCOVERY_HEADER_SIZE_BYTES:
            raise ServerDiscoveryPacketError(
                f"Expected {SERVER_DISCOVERY_HEADER_SIZE_BYTES}-byte Server Discovery header, "
                f"received {len(raw_header_bytes)} bytes."
            )
        magic_bytes, protocol_version, raw_type_code, payload_length = struct.unpack(
            SERVER_DISCOVERY_HEADER_STRUCT_FORMAT,
            raw_header_bytes,
        )
        if magic_bytes != PROTOCOL_MAGIC_BYTES:
            raise ServerDiscoveryPacketError(
                f"Invalid Server Discovery magic bytes: {magic_bytes!r}."
            )
        if protocol_version != PROTOCOL_VERSION:
            raise ServerDiscoveryPacketError(
                f"Unsupported Server Discovery protocol version: {protocol_version}."
            )
        try:
            parsed_discovery_type = ServerDiscoveryMessageType(raw_type_code)
        except ValueError as type_error:
            raise ServerDiscoveryPacketError(
                f"Unknown Server Discovery message type: 0x{raw_type_code:02X}."
            ) from type_error
        if payload_length > MAXIMUM_SERVER_DISCOVERY_PAYLOAD_BYTES:
            raise ServerDiscoveryPacketError(
                f"Server Discovery payload_length {payload_length} exceeds maximum "
                f"{MAXIMUM_SERVER_DISCOVERY_PAYLOAD_BYTES} bytes."
            )
        return cls(
            protocol_version=protocol_version,
            discovery_type=parsed_discovery_type,
            payload_length=payload_length,
        )


@dataclass(frozen=True)
class ServerDiscoveryProbe:
    """Decoded UDP DISCOVERY_PROBE payload broadcast by a Client."""

    client_nonce_hex: str


@dataclass(frozen=True)
class ServerDiscoveryResponse:
    """Decoded UDP DISCOVERY_RESPONSE payload returned by a LanStream Server."""

    client_nonce_hex: str
    server_name: str
    control_plane_port: int
    data_plane_port: int
    protocol_version: int = PROTOCOL_VERSION


def _parse_discovery_datagram_json(
    raw_datagram_bytes: bytes,
    *,
    expected_discovery_type: ServerDiscoveryMessageType,
) -> dict[str, object]:
    """Validate the 6-byte header, exact payload length, and UTF-8 JSON object body."""
    if len(raw_datagram_bytes) < SERVER_DISCOVERY_HEADER_SIZE_BYTES:
        raise ServerDiscoveryPacketError("Server Discovery datagram is shorter than 6 bytes.")
    parsed_header = ServerDiscoveryHeader.from_bytes(
        raw_datagram_bytes[:SERVER_DISCOVERY_HEADER_SIZE_BYTES]
    )
    if parsed_header.discovery_type != expected_discovery_type:
        raise ServerDiscoveryPacketError(
            f"Expected {expected_discovery_type.name}, received "
            f"{parsed_header.discovery_type.name}."
        )
    payload_bytes = raw_datagram_bytes[SERVER_DISCOVERY_HEADER_SIZE_BYTES:]
    if len(payload_bytes) != parsed_header.payload_length:
        raise ServerDiscoveryPacketError(
            f"Server Discovery payload byte count {len(payload_bytes)} does not match "
            f"header payload_length {parsed_header.payload_length}."
        )
    try:
        return decode_json_payload_bytes(payload_bytes)
    except ProtocolFrameError as decode_error:
        raise ServerDiscoveryPacketError(str(decode_error)) from decode_error


def encode_server_discovery_probe(client_nonce_hex: str) -> bytes:
    """Encode an unencrypted UDP DISCOVERY_PROBE datagram with LS header and JSON body."""
    validated_nonce_hex = validate_discovery_client_nonce_hex(client_nonce_hex)
    payload_bytes = encode_json_payload_bytes({"client_nonce_hex": validated_nonce_hex})
    packet_header = ServerDiscoveryHeader(
        protocol_version=PROTOCOL_VERSION,
        discovery_type=ServerDiscoveryMessageType.DISCOVERY_PROBE,
        payload_length=len(payload_bytes),
    )
    return packet_header.to_bytes() + payload_bytes


def parse_server_discovery_probe(raw_datagram_bytes: bytes) -> ServerDiscoveryProbe:
    """Parse and validate an incoming UDP DISCOVERY_PROBE datagram."""
    payload_dictionary = _parse_discovery_datagram_json(
        raw_datagram_bytes,
        expected_discovery_type=ServerDiscoveryMessageType.DISCOVERY_PROBE,
    )
    validated_nonce_hex = validate_discovery_client_nonce_hex(
        payload_dictionary.get("client_nonce_hex")
    )
    return ServerDiscoveryProbe(client_nonce_hex=validated_nonce_hex)


def encode_server_discovery_response(
    *,
    client_nonce_hex: str,
    control_plane_port: int,
    data_plane_port: int,
    server_name: str = DEFAULT_SERVER_DISPLAY_NAME,
) -> bytes:
    """Encode an unencrypted UDP DISCOVERY_RESPONSE datagram per docs/PROTOCOL.md Section 5."""
    validated_nonce_hex = validate_discovery_client_nonce_hex(client_nonce_hex)
    validated_server_name = _validate_server_display_name(server_name)
    try:
        validated_control_port = validate_wire_port_number(control_plane_port)
        validated_data_port = validate_wire_port_number(data_plane_port)
    except ProtocolFrameError as port_error:
        raise ServerDiscoveryPacketError(str(port_error)) from port_error
    payload_bytes = encode_json_payload_bytes(
        {
            "client_nonce_hex": validated_nonce_hex,
            "server_name": validated_server_name,
            "control_plane_port": validated_control_port,
            "data_plane_port": validated_data_port,
            "protocol_version": PROTOCOL_VERSION,
        }
    )
    packet_header = ServerDiscoveryHeader(
        protocol_version=PROTOCOL_VERSION,
        discovery_type=ServerDiscoveryMessageType.DISCOVERY_RESPONSE,
        payload_length=len(payload_bytes),
    )
    return packet_header.to_bytes() + payload_bytes


def parse_server_discovery_response(raw_datagram_bytes: bytes) -> ServerDiscoveryResponse:
    """Parse and validate an incoming UDP DISCOVERY_RESPONSE datagram."""
    payload_dictionary = _parse_discovery_datagram_json(
        raw_datagram_bytes,
        expected_discovery_type=ServerDiscoveryMessageType.DISCOVERY_RESPONSE,
    )
    validated_nonce_hex = validate_discovery_client_nonce_hex(
        payload_dictionary.get("client_nonce_hex")
    )
    validated_server_name = _validate_server_display_name(
        payload_dictionary.get("server_name")
    )
    try:
        validated_control_port = validate_wire_port_number(
            payload_dictionary.get("control_plane_port")
        )
        validated_data_port = validate_wire_port_number(
            payload_dictionary.get("data_plane_port")
        )
        validated_protocol_version = validate_wire_protocol_version(
            payload_dictionary.get("protocol_version")
        )
    except ProtocolFrameError as field_error:
        raise ServerDiscoveryPacketError(str(field_error)) from field_error
    return ServerDiscoveryResponse(
        client_nonce_hex=validated_nonce_hex,
        server_name=validated_server_name,
        control_plane_port=validated_control_port,
        data_plane_port=validated_data_port,
        protocol_version=validated_protocol_version,
    )
