"""Protocol domain module: wire constants, binary headers, and message contracts."""

from __future__ import annotations

from lanstream.protocol.control_plane import (
    ALLOWED_PLAINTEXT_MESSAGE_TYPES,
    CONTROL_PLANE_FLAG_ENCRYPTED,
    CONTROL_PLANE_FLAG_NONE,
    CONTROL_PLANE_HEADER_SIZE_BYTES,
    CONTROL_PLANE_HEADER_STRUCT_FORMAT,
    MAXIMUM_CONTROL_PLANE_PAYLOAD_BYTES,
    MAXIMUM_USERNAME_CHARACTER_COUNT,
    MAXIMUM_VALID_NETWORK_PORT,
    MINIMUM_USERNAME_CHARACTER_COUNT,
    MINIMUM_VALID_NETWORK_PORT,
    PROTOCOL_MAGIC_BYTES,
    PROTOCOL_VERSION,
    STANDARD_CONTROL_PLANE_ERROR_MESSAGES,
    ControlPlaneErrorCode,
    ControlPlaneFrameBuffer,
    ControlPlaneHeader,
    ControlPlaneMessageType,
    DisconnectReason,
    OnlineUserPresence,
    ProtocolFrameError,
    RawControlPlaneFrame,
    RegistrationStatus,
    decode_control_plane_frame_payload,
    decode_json_payload_bytes,
    encode_encrypted_control_plane_frame,
    encode_json_payload_bytes,
    encode_plaintext_control_plane_frame,
    validate_disconnect_payload,
    validate_username,
    validate_wire_port_number,
    validate_wire_protocol_version,
)

DEFAULT_CONTROL_PLANE_PORT: int = 9000
DEFAULT_DATA_PLANE_PORT: int = 9001
DEFAULT_SERVER_DISCOVERY_PORT: int = 9002
MAXIMUM_DATA_PLANE_PAYLOAD_BYTES: int = 1200


def validate_network_port(raw_port_value: int | str) -> int:
    """Validate and return a TCP or UDP port number in the inclusive range 1..65535."""
    if isinstance(raw_port_value, bool):
        raise ValueError("Port must be an integer, not a boolean.")
    try:
        parsed_port_number = int(raw_port_value)
    except ValueError as conversion_error:
        raise ValueError(
            f"Port must be an integer between {MINIMUM_VALID_NETWORK_PORT} "
            f"and {MAXIMUM_VALID_NETWORK_PORT}, received: {raw_port_value!r}"
        ) from conversion_error

    if not (MINIMUM_VALID_NETWORK_PORT <= parsed_port_number <= MAXIMUM_VALID_NETWORK_PORT):
        raise ValueError(
            f"Port must be between {MINIMUM_VALID_NETWORK_PORT} "
            f"and {MAXIMUM_VALID_NETWORK_PORT}, received: {parsed_port_number}"
        )
    return parsed_port_number


__all__: list[str] = [
    "ALLOWED_PLAINTEXT_MESSAGE_TYPES",
    "CONTROL_PLANE_FLAG_ENCRYPTED",
    "CONTROL_PLANE_FLAG_NONE",
    "CONTROL_PLANE_HEADER_SIZE_BYTES",
    "CONTROL_PLANE_HEADER_STRUCT_FORMAT",
    "ControlPlaneErrorCode",
    "ControlPlaneFrameBuffer",
    "ControlPlaneHeader",
    "ControlPlaneMessageType",
    "DEFAULT_CONTROL_PLANE_PORT",
    "DEFAULT_DATA_PLANE_PORT",
    "DEFAULT_SERVER_DISCOVERY_PORT",
    "DisconnectReason",
    "MAXIMUM_CONTROL_PLANE_PAYLOAD_BYTES",
    "MAXIMUM_DATA_PLANE_PAYLOAD_BYTES",
    "MAXIMUM_USERNAME_CHARACTER_COUNT",
    "MAXIMUM_VALID_NETWORK_PORT",
    "MINIMUM_USERNAME_CHARACTER_COUNT",
    "MINIMUM_VALID_NETWORK_PORT",
    "OnlineUserPresence",
    "PROTOCOL_MAGIC_BYTES",
    "PROTOCOL_VERSION",
    "ProtocolFrameError",
    "RawControlPlaneFrame",
    "RegistrationStatus",
    "STANDARD_CONTROL_PLANE_ERROR_MESSAGES",
    "decode_control_plane_frame_payload",
    "decode_json_payload_bytes",
    "encode_encrypted_control_plane_frame",
    "encode_json_payload_bytes",
    "encode_plaintext_control_plane_frame",
    "validate_disconnect_payload",
    "validate_network_port",
    "validate_username",
    "validate_wire_port_number",
    "validate_wire_protocol_version",
]
