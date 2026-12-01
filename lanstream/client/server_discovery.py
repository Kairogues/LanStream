"""Explicit raw-socket asyncio UDP broadcast Server Discovery prober for the Client."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import secrets
import socket

from lanstream.protocol import (
    DEFAULT_SERVER_DISCOVERY_BROADCAST_ADDRESS,
    DEFAULT_SERVER_DISCOVERY_PORT,
    SERVER_DISCOVERY_NONCE_SIZE_BYTES,
    ServerDiscoveryPacketError,
    encode_server_discovery_probe,
    parse_server_discovery_response,
    validate_network_port,
)
from lanstream.transport import disable_windows_udp_connection_reset

DEFAULT_SERVER_DISCOVERY_TIMEOUT_SECONDS: float = 1.5
MINIMUM_SERVER_DISCOVERY_TIMEOUT_SECONDS: float = 0.05
MAXIMUM_SERVER_DISCOVERY_TIMEOUT_SECONDS: float = 5.0
DISCOVERY_ADDITIONAL_REPLY_WINDOW_SECONDS: float = 0.12
MAXIMUM_DISCOVERY_RECEIVE_BUFFER_BYTES: int = 8_192


class ServerDiscoveryError(OSError):
    """Raised when the Client cannot prepare or transmit a UDP Server Discovery probe."""

    def __init__(self, error_message: str) -> None:
        """Record a structured SERVER_DISCOVERY_ERROR code and user-facing error_message."""
        super().__init__(error_message)
        self.error_code: str = "SERVER_DISCOVERY_ERROR"
        self.error_message: str = error_message


@dataclass(frozen=True)
class DiscoveredServerEndpoint:
    """Reachable LanStream Server endpoint discovered via UDP broadcast Server Discovery."""

    server_ip_address: str
    control_plane_port: int
    data_plane_port: int
    server_name: str
    protocol_version: int
    round_trip_time_milliseconds: float

    @property
    def server_address(self) -> str:
        """Return the canonical Host:Port string for populating the connection form."""
        return f"{self.server_ip_address}:{self.control_plane_port}"

    def to_dictionary(self) -> dict[str, object]:
        """Serialize this DiscoveredServerEndpoint into a JSON-compatible dictionary."""
        return {
            "server_ip_address": self.server_ip_address,
            "control_plane_port": self.control_plane_port,
            "data_plane_port": self.data_plane_port,
            "server_address": self.server_address,
            "server_name": self.server_name,
            "protocol_version": self.protocol_version,
            "round_trip_time_milliseconds": self.round_trip_time_milliseconds,
        }


def validate_discovery_timeout_seconds(timeout_seconds: float) -> float:
    """Validate a bounded positive timeout for UDP broadcast Server Discovery."""
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
        raise ValueError("Server Discovery timeout_seconds must be a number.")
    parsed_timeout_seconds = float(timeout_seconds)
    if not (
        MINIMUM_SERVER_DISCOVERY_TIMEOUT_SECONDS
        <= parsed_timeout_seconds
        <= MAXIMUM_SERVER_DISCOVERY_TIMEOUT_SECONDS
    ):
        raise ValueError(
            "Server Discovery timeout_seconds must be between "
            f"{MINIMUM_SERVER_DISCOVERY_TIMEOUT_SECONDS} and "
            f"{MAXIMUM_SERVER_DISCOVERY_TIMEOUT_SECONDS} seconds."
        )
    return parsed_timeout_seconds


async def discover_lan_servers(
    *,
    discovery_port: int = DEFAULT_SERVER_DISCOVERY_PORT,
    timeout_seconds: float = DEFAULT_SERVER_DISCOVERY_TIMEOUT_SECONDS,
    broadcast_address: str = DEFAULT_SERVER_DISCOVERY_BROADCAST_ADDRESS,
    discovery_udp_socket: socket.socket | None = None,
) -> tuple[DiscoveredServerEndpoint, ...]:
    """Broadcast a raw UDP LS Server Discovery probe and return matching Server endpoints."""
    validated_discovery_port = validate_network_port(discovery_port)
    validated_timeout_seconds = validate_discovery_timeout_seconds(timeout_seconds)
    trimmed_broadcast_address = broadcast_address.strip()
    if not trimmed_broadcast_address:
        raise ValueError("Server Discovery broadcast_address must be a non-empty IP or hostname.")

    event_loop = asyncio.get_running_loop()
    should_close_probe_socket = discovery_udp_socket is None
    if discovery_udp_socket is not None:
        probe_udp_socket = discovery_udp_socket
    else:
        try:
            probe_udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        except OSError as socket_error:
            raise ServerDiscoveryError(
                f"Unable to open UDP socket for Server Discovery: {socket_error}."
            ) from socket_error

    try:
        try:
            probe_udp_socket.setblocking(False)
            probe_udp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            disable_windows_udp_connection_reset(probe_udp_socket)
            try:
                current_bound_port = int(probe_udp_socket.getsockname()[1])
            except OSError:
                current_bound_port = 0
            if current_bound_port == 0:
                probe_udp_socket.bind(("0.0.0.0", 0))
        except OSError as socket_error:
            raise ServerDiscoveryError(
                f"Unable to prepare UDP socket for Server Discovery: {socket_error}."
            ) from socket_error

        expected_client_nonce_hex = secrets.token_hex(SERVER_DISCOVERY_NONCE_SIZE_BYTES)
        probe_datagram_bytes = encode_server_discovery_probe(expected_client_nonce_hex)

        probe_sent_time_seconds = event_loop.time()
        try:
            await event_loop.sock_sendto(
                probe_udp_socket,
                probe_datagram_bytes,
                (trimmed_broadcast_address, validated_discovery_port),
            )
        except OSError as socket_error:
            raise ServerDiscoveryError(
                f"Unable to broadcast Server Discovery probe to "
                f"{trimmed_broadcast_address}:{validated_discovery_port}: {socket_error}."
            ) from socket_error

        overall_deadline_seconds = probe_sent_time_seconds + validated_timeout_seconds
        active_deadline_seconds = overall_deadline_seconds
        discovered_by_endpoint_key: dict[tuple[str, int], DiscoveredServerEndpoint] = {}

        while True:
            remaining_seconds = active_deadline_seconds - event_loop.time()
            if remaining_seconds <= 0.0:
                break
            try:
                raw_reply_bytes, sender_address = await asyncio.wait_for(
                    event_loop.sock_recvfrom(
                        probe_udp_socket,
                        MAXIMUM_DISCOVERY_RECEIVE_BUFFER_BYTES,
                    ),
                    timeout=remaining_seconds,
                )
            except TimeoutError:
                break
            except (ConnectionResetError, OSError):
                continue

            try:
                parsed_response = parse_server_discovery_response(raw_reply_bytes)
            except ServerDiscoveryPacketError:
                continue

            if parsed_response.client_nonce_hex != expected_client_nonce_hex:
                continue

            received_time_seconds = event_loop.time()
            server_ip_address = str(sender_address[0])
            endpoint_key = (server_ip_address, parsed_response.control_plane_port)
            if endpoint_key not in discovered_by_endpoint_key:
                round_trip_time_milliseconds = round(
                    max(0.0, (received_time_seconds - probe_sent_time_seconds) * 1000.0),
                    2,
                )
                discovered_by_endpoint_key[endpoint_key] = DiscoveredServerEndpoint(
                    server_ip_address=server_ip_address,
                    control_plane_port=parsed_response.control_plane_port,
                    data_plane_port=parsed_response.data_plane_port,
                    server_name=parsed_response.server_name,
                    protocol_version=parsed_response.protocol_version,
                    round_trip_time_milliseconds=round_trip_time_milliseconds,
                )
                # Keep listening briefly for additional LAN Servers without stalling UI responsiveness.
                active_deadline_seconds = min(
                    overall_deadline_seconds,
                    received_time_seconds + DISCOVERY_ADDITIONAL_REPLY_WINDOW_SECONDS,
                )

        sorted_endpoints = sorted(
            discovered_by_endpoint_key.values(),
            key=lambda discovered_server: (
                discovered_server.round_trip_time_milliseconds,
                discovered_server.server_ip_address,
                discovered_server.control_plane_port,
            ),
        )
        return tuple(sorted_endpoints)
    finally:
        if should_close_probe_socket:
            try:
                probe_udp_socket.close()
            except OSError:
                pass
