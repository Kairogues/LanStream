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
from lanstream.protocol.data_plane import (
    DATA_PLANE_ACKNOWLEDGMENT_HEADER_TOTAL_SIZE_BYTES,
    DATA_PLANE_COMMON_HEADER_SIZE_BYTES,
    DATA_PLANE_COMMON_HEADER_STRUCT_FORMAT,
    DATA_PLANE_FLAG_ENCRYPTED,
    DATA_PLANE_FLAG_END_OF_MESSAGE,
    DATA_PLANE_FLAG_FILE_METADATA,
    DATA_PLANE_FLAG_RETRANSMISSION,
    DATA_PLANE_SELECTIVE_ACKNOWLEDGMENT_SIZE_BYTES,
    DATA_PLANE_SELECTIVE_ACKNOWLEDGMENT_STRUCT_FORMAT,
    DIRECT_MESSAGE_STREAM_ID,
    FIRST_CLIENT_FILE_TRANSFER_STREAM_ID,
    FIRST_SERVER_FILE_TRANSFER_STREAM_ID,
    GLOBAL_ROOM_STREAM_ID,
    HEARTBEAT_TIMESTAMP_PAYLOAD_SIZE_BYTES,
    HEARTBEAT_WIRE_PAYLOAD_SIZE_BYTES,
    MAXIMUM_CHAT_MESSAGE_CHARACTER_COUNT,
    MAXIMUM_DATA_PLANE_PAYLOAD_BYTES,
    MAXIMUM_DATA_PLANE_WIRE_PAYLOAD_BYTES,
    MAXIMUM_SELECTIVE_ACKNOWLEDGMENT_BITMASK,
    VALID_DATA_PLANE_FLAGS_MASK,
    AuthenticatedDataPlanePacket,
    ChatMessageRecord,
    ChatScope,
    DataPlanePacketError,
    DataPlanePacketHeader,
    DataPlanePacketType,
    MessageDeliveryState,
    RawDataPlaneDatagram,
    SelectiveAcknowledgmentExtension,
    decrypt_data_plane_datagram,
    encode_encrypted_data_plane_packet,
    parse_raw_data_plane_datagram,
)

DEFAULT_CONTROL_PLANE_PORT: int = 9000
DEFAULT_DATA_PLANE_PORT: int = 9001
DEFAULT_SERVER_DISCOVERY_PORT: int = 9002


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
    "AuthenticatedDataPlanePacket",
    "CONTROL_PLANE_FLAG_ENCRYPTED",
    "CONTROL_PLANE_FLAG_NONE",
    "CONTROL_PLANE_HEADER_SIZE_BYTES",
    "CONTROL_PLANE_HEADER_STRUCT_FORMAT",
    "ChatMessageRecord",
    "ChatScope",
    "ControlPlaneErrorCode",
    "ControlPlaneFrameBuffer",
    "ControlPlaneHeader",
    "ControlPlaneMessageType",
    "DATA_PLANE_ACKNOWLEDGMENT_HEADER_TOTAL_SIZE_BYTES",
    "DATA_PLANE_COMMON_HEADER_SIZE_BYTES",
    "DATA_PLANE_COMMON_HEADER_STRUCT_FORMAT",
    "DATA_PLANE_FLAG_ENCRYPTED",
    "DATA_PLANE_FLAG_END_OF_MESSAGE",
    "DATA_PLANE_FLAG_FILE_METADATA",
    "DATA_PLANE_FLAG_RETRANSMISSION",
    "DATA_PLANE_SELECTIVE_ACKNOWLEDGMENT_SIZE_BYTES",
    "DATA_PLANE_SELECTIVE_ACKNOWLEDGMENT_STRUCT_FORMAT",
    "DEFAULT_CONTROL_PLANE_PORT",
    "DEFAULT_DATA_PLANE_PORT",
    "DEFAULT_SERVER_DISCOVERY_PORT",
    "DIRECT_MESSAGE_STREAM_ID",
    "DataPlanePacketError",
    "DataPlanePacketHeader",
    "DataPlanePacketType",
    "DisconnectReason",
    "FIRST_CLIENT_FILE_TRANSFER_STREAM_ID",
    "FIRST_SERVER_FILE_TRANSFER_STREAM_ID",
    "GLOBAL_ROOM_STREAM_ID",
    "HEARTBEAT_TIMESTAMP_PAYLOAD_SIZE_BYTES",
    "HEARTBEAT_WIRE_PAYLOAD_SIZE_BYTES",
    "MAXIMUM_CHAT_MESSAGE_CHARACTER_COUNT",
    "MAXIMUM_CONTROL_PLANE_PAYLOAD_BYTES",
    "MAXIMUM_DATA_PLANE_PAYLOAD_BYTES",
    "MAXIMUM_DATA_PLANE_WIRE_PAYLOAD_BYTES",
    "MAXIMUM_SELECTIVE_ACKNOWLEDGMENT_BITMASK",
    "MAXIMUM_USERNAME_CHARACTER_COUNT",
    "MAXIMUM_VALID_NETWORK_PORT",
    "MINIMUM_USERNAME_CHARACTER_COUNT",
    "MINIMUM_VALID_NETWORK_PORT",
    "MessageDeliveryState",
    "OnlineUserPresence",
    "PROTOCOL_MAGIC_BYTES",
    "PROTOCOL_VERSION",
    "ProtocolFrameError",
    "RawControlPlaneFrame",
    "RawDataPlaneDatagram",
    "RegistrationStatus",
    "STANDARD_CONTROL_PLANE_ERROR_MESSAGES",
    "SelectiveAcknowledgmentExtension",
    "VALID_DATA_PLANE_FLAGS_MASK",
    "decode_control_plane_frame_payload",
    "decode_json_payload_bytes",
    "decrypt_data_plane_datagram",
    "encode_encrypted_control_plane_frame",
    "encode_encrypted_data_plane_packet",
    "encode_json_payload_bytes",
    "encode_plaintext_control_plane_frame",
    "parse_raw_data_plane_datagram",
    "validate_disconnect_payload",
    "validate_network_port",
    "validate_username",
    "validate_wire_port_number",
    "validate_wire_protocol_version",
]
