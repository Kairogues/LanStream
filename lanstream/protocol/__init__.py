"""Protocol domain module: wire constants, binary headers, and message contracts."""

from __future__ import annotations

PROTOCOL_MAGIC_BYTES: bytes = b"LS"
PROTOCOL_VERSION: int = 1
DEFAULT_CONTROL_PLANE_PORT: int = 9000
DEFAULT_DATA_PLANE_PORT: int = 9001
DEFAULT_SERVER_DISCOVERY_PORT: int = 9002
MAXIMUM_DATA_PLANE_PAYLOAD_BYTES: int = 1200
MINIMUM_VALID_NETWORK_PORT: int = 1
MAXIMUM_VALID_NETWORK_PORT: int = 65535


def validate_network_port(raw_port_value: int | str) -> int:
    """Validate and return a TCP or UDP port number in the inclusive range 1..65535."""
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
    "DEFAULT_CONTROL_PLANE_PORT",
    "DEFAULT_DATA_PLANE_PORT",
    "DEFAULT_SERVER_DISCOVERY_PORT",
    "MAXIMUM_DATA_PLANE_PAYLOAD_BYTES",
    "MAXIMUM_VALID_NETWORK_PORT",
    "MINIMUM_VALID_NETWORK_PORT",
    "PROTOCOL_MAGIC_BYTES",
    "PROTOCOL_VERSION",
    "validate_network_port",
]
