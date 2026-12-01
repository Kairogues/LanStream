"""End-to-end loopback and wire-contract tests for UDP broadcast Server Discovery."""

from __future__ import annotations

import asyncio
from pathlib import Path
import socket
import struct
import tempfile
import time

import pytest

from lanstream.client import (
    DiscoveredServerEndpoint,
    LanStreamClient,
    discover_lan_servers,
)
from lanstream.protocol import (
    DEFAULT_SERVER_DISPLAY_NAME,
    PROTOCOL_MAGIC_BYTES,
    PROTOCOL_VERSION,
    SERVER_DISCOVERY_HEADER_SIZE_BYTES,
    SERVER_DISCOVERY_HEADER_STRUCT_FORMAT,
    ServerDiscoveryHeader,
    ServerDiscoveryMessageType,
    ServerDiscoveryPacketError,
    encode_server_discovery_probe,
    encode_server_discovery_response,
    parse_server_discovery_probe,
    parse_server_discovery_response,
)
from lanstream.server import LanStreamServer, ServerConfiguration
from lanstream.transport import disable_windows_udp_connection_reset
from lanstream.ui_bridge import LOCALHOST_BIND_ADDRESS, UiBridgeServer
from tests.test_ui_bridge import send_raw_http_request


def test_server_discovery_probe_and_response_wire_contract() -> None:
    """Server Discovery datagrams use the 6-byte LS header (!2sBBH) and strict JSON schemas."""
    assert SERVER_DISCOVERY_HEADER_SIZE_BYTES == 6
    assert SERVER_DISCOVERY_HEADER_STRUCT_FORMAT == "!2sBBH"

    probe_nonce_hex = "0123456789ABCDEF"
    probe_datagram_bytes = encode_server_discovery_probe(probe_nonce_hex)

    # Independently unpack the raw 6-byte header per docs/PROTOCOL.md Section 5.
    magic_bytes, protocol_version, discovery_type_code, payload_length = struct.unpack(
        "!2sBBH",
        probe_datagram_bytes[:6],
    )
    assert magic_bytes == PROTOCOL_MAGIC_BYTES
    assert protocol_version == PROTOCOL_VERSION
    assert discovery_type_code == 0x10
    assert payload_length == len(probe_datagram_bytes) - 6

    parsed_probe = parse_server_discovery_probe(probe_datagram_bytes)
    assert parsed_probe.client_nonce_hex == probe_nonce_hex

    response_datagram_bytes = encode_server_discovery_response(
        client_nonce_hex=probe_nonce_hex,
        control_plane_port=9000,
        data_plane_port=9001,
        server_name=DEFAULT_SERVER_DISPLAY_NAME,
    )
    (
        response_magic_bytes,
        response_version,
        response_type_code,
        response_payload_length,
    ) = struct.unpack("!2sBBH", response_datagram_bytes[:6])
    assert response_magic_bytes == b"LS"
    assert response_version == 1
    assert response_type_code == 0x11
    assert response_payload_length == len(response_datagram_bytes) - 6

    parsed_response = parse_server_discovery_response(response_datagram_bytes)
    assert parsed_response.client_nonce_hex == probe_nonce_hex
    assert parsed_response.server_name == "LanStream Server"
    assert parsed_response.control_plane_port == 9000
    assert parsed_response.data_plane_port == 9001
    assert parsed_response.protocol_version == 1

    # Invalid magic, unsupported version, wrong type, truncated body, or bad nonce must fail.
    with pytest.raises(ServerDiscoveryPacketError):
        ServerDiscoveryHeader.from_bytes(b"NO\x01\x10\x00\x02")
    with pytest.raises(ServerDiscoveryPacketError):
        ServerDiscoveryHeader.from_bytes(b"LS\x02\x10\x00\x02")
    with pytest.raises(ServerDiscoveryPacketError):
        parse_server_discovery_probe(response_datagram_bytes)
    with pytest.raises(ServerDiscoveryPacketError):
        parse_server_discovery_response(probe_datagram_bytes)
    with pytest.raises(ServerDiscoveryPacketError):
        parse_server_discovery_probe(probe_datagram_bytes[:-1])
    with pytest.raises(ServerDiscoveryPacketError):
        encode_server_discovery_probe("not-hex!")
    with pytest.raises(ServerDiscoveryPacketError):
        parse_server_discovery_probe(
            struct.pack("!2sBBH", b"LS", 1, ServerDiscoveryMessageType.DISCOVERY_PROBE, 2) + b"{}"
        )


def test_server_replies_to_valid_discovery_probes_without_blocking_active_sessions() -> None:
    """Server replies to LS discovery probes, ignores garbage, and keeps Sessions responsive."""

    async def run_scenario() -> None:
        with tempfile.TemporaryDirectory() as temporary_directory_name:
            server_configuration = ServerConfiguration(
                bind_address="127.0.0.1",
                control_plane_port=0,
                data_plane_port=0,
                server_discovery_port=0,
                server_storage_directory=Path(temporary_directory_name) / "server_data",
            )
            async with LanStreamServer(server_configuration) as server:
                assert server.server_discovery_port >= 1

                async with LanStreamClient() as alice_client:
                    await alice_client.connect_and_authenticate(
                        server_host="127.0.0.1",
                        server_control_plane_port=server.control_plane_port,
                        username="alice",
                        password="secret-password",
                    )

                    event_loop = asyncio.get_running_loop()
                    raw_probe_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    raw_probe_socket.setblocking(False)
                    disable_windows_udp_connection_reset(raw_probe_socket)
                    raw_probe_socket.bind(("127.0.0.1", 0))
                    try:
                        # Send malformed garbage first; Server must ignore it and keep running.
                        await event_loop.sock_sendto(
                            raw_probe_socket,
                            b"NOT_LANSTREAM_GARBAGE",
                            ("127.0.0.1", server.server_discovery_port),
                        )

                        expected_nonce_hex = "a1b2c3d4e5f60718"
                        valid_probe_bytes = encode_server_discovery_probe(expected_nonce_hex)
                        await event_loop.sock_sendto(
                            raw_probe_socket,
                            valid_probe_bytes,
                            ("127.0.0.1", server.server_discovery_port),
                        )

                        reply_bytes, sender_address = await asyncio.wait_for(
                            event_loop.sock_recvfrom(raw_probe_socket, 4096),
                            timeout=2.0,
                        )
                    finally:
                        raw_probe_socket.close()

                    assert str(sender_address[0]) == "127.0.0.1"
                    parsed_reply = parse_server_discovery_response(reply_bytes)
                    assert parsed_reply.client_nonce_hex == expected_nonce_hex
                    assert parsed_reply.control_plane_port == server.control_plane_port
                    assert parsed_reply.data_plane_port == server.data_plane_port
                    assert parsed_reply.server_name == DEFAULT_SERVER_DISPLAY_NAME
                    assert parsed_reply.protocol_version == PROTOCOL_VERSION

                    # Confirm active Session remained undisturbed and can still exchange messages.
                    assert server.active_session_count == 1
                    sent_message = await alice_client.send_global_message(
                        "Still active after Server Discovery probe"
                    )
                    assert sent_message.body == "Still active after Server Discovery probe"

    asyncio.run(run_scenario())


def test_client_discovers_running_server_and_returns_empty_tuple_on_timeout() -> None:
    """Client broadcasts a raw UDP discovery probe, resolves the Server, and times out cleanly."""

    async def run_scenario() -> None:
        with tempfile.TemporaryDirectory() as temporary_directory_name:
            server_configuration = ServerConfiguration(
                bind_address="127.0.0.1",
                control_plane_port=0,
                data_plane_port=0,
                server_discovery_port=0,
                server_storage_directory=Path(temporary_directory_name) / "server_data",
            )
            async with LanStreamServer(server_configuration) as server:
                active_discovery_port = server.server_discovery_port
                async with LanStreamClient(
                    server_discovery_port=active_discovery_port,
                    server_discovery_broadcast_address="127.0.0.1",
                    server_discovery_timeout_seconds=0.3,
                ) as client:
                    discovered_servers = await client.discover_servers()
                    assert len(discovered_servers) == 1

                    discovered_endpoint = discovered_servers[0]
                    assert isinstance(discovered_endpoint, DiscoveredServerEndpoint)
                    assert discovered_endpoint.server_ip_address == "127.0.0.1"
                    assert discovered_endpoint.control_plane_port == server.control_plane_port
                    assert discovered_endpoint.data_plane_port == server.data_plane_port
                    assert (
                        discovered_endpoint.server_address
                        == f"127.0.0.1:{server.control_plane_port}"
                    )
                    assert discovered_endpoint.server_name == DEFAULT_SERVER_DISPLAY_NAME
                    assert discovered_endpoint.protocol_version == PROTOCOL_VERSION

                    # Verify the discovered endpoint connects and authenticates cleanly.
                    session_snapshot = await client.connect_and_authenticate(
                        server_host=discovered_endpoint.server_ip_address,
                        server_control_plane_port=discovered_endpoint.control_plane_port,
                        username="bob",
                        password="bob-password",
                    )
                    assert session_snapshot.is_authenticated is True
                    assert session_snapshot.server_control_plane_port == server.control_plane_port

            # Server is now stopped; discovery must complete cleanly within its bounded timeout.
            start_monotonic_seconds = time.monotonic()
            async with LanStreamClient(
                server_discovery_port=active_discovery_port,
                server_discovery_broadcast_address="127.0.0.1",
                server_discovery_timeout_seconds=0.2,
            ) as silent_client:
                no_server_results = await silent_client.discover_servers()
            elapsed_seconds = time.monotonic() - start_monotonic_seconds

            assert no_server_results == ()
            assert 0.15 <= elapsed_seconds < 1.0

    asyncio.run(run_scenario())


def test_client_discovery_ignores_mismatched_nonce_and_malformed_datagrams() -> None:
    """Client discovery discards malformed datagrams and mismatched nonces until a valid reply arrives."""

    async def run_scenario() -> None:
        event_loop = asyncio.get_running_loop()
        responder_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        responder_socket.setblocking(False)
        disable_windows_udp_connection_reset(responder_socket)
        responder_socket.bind(("127.0.0.1", 0))
        responder_port = int(responder_socket.getsockname()[1])

        async def run_noisy_responder() -> None:
            raw_probe_bytes, client_udp_address = await asyncio.wait_for(
                event_loop.sock_recvfrom(responder_socket, 4096),
                timeout=2.0,
            )
            parsed_probe = parse_server_discovery_probe(raw_probe_bytes)
            await event_loop.sock_sendto(responder_socket, b"GARBAGE", client_udp_address)
            wrong_nonce_response = encode_server_discovery_response(
                client_nonce_hex="ffffffffffffffff"
                if parsed_probe.client_nonce_hex != "ffffffffffffffff"
                else "0000000000000000",
                control_plane_port=9111,
                data_plane_port=9112,
                server_name="Stale Server",
            )
            await event_loop.sock_sendto(
                responder_socket,
                wrong_nonce_response,
                client_udp_address,
            )
            matching_response = encode_server_discovery_response(
                client_nonce_hex=parsed_probe.client_nonce_hex,
                control_plane_port=9222,
                data_plane_port=9223,
                server_name="Verified LAN Server",
            )
            await event_loop.sock_sendto(
                responder_socket,
                matching_response,
                client_udp_address,
            )

        responder_task = event_loop.create_task(run_noisy_responder())
        try:
            discovered_servers = await discover_lan_servers(
                discovery_port=responder_port,
                timeout_seconds=0.4,
                broadcast_address="127.0.0.1",
            )
            await responder_task
        finally:
            responder_socket.close()

        assert len(discovered_servers) == 1
        assert discovered_servers[0].server_name == "Verified LAN Server"
        assert discovered_servers[0].control_plane_port == 9222
        assert discovered_servers[0].data_plane_port == 9223

    asyncio.run(run_scenario())


def test_ui_bridge_discovers_running_server_end_to_end_and_handles_no_server_timeout() -> None:
    """UI Bridge /api/discover locates a running Server end to end and times out cleanly when absent."""

    async def run_scenario() -> None:
        with tempfile.TemporaryDirectory() as temporary_directory_name:
            server_configuration = ServerConfiguration(
                bind_address=LOCALHOST_BIND_ADDRESS,
                control_plane_port=0,
                data_plane_port=0,
                server_discovery_port=0,
                server_storage_directory=Path(temporary_directory_name) / "server_data",
            )
            async with LanStreamServer(server_configuration) as server:
                active_discovery_port = server.server_discovery_port
                async with LanStreamClient(
                    server_discovery_port=active_discovery_port,
                    server_discovery_broadcast_address=LOCALHOST_BIND_ADDRESS,
                    server_discovery_timeout_seconds=0.3,
                ) as client:
                    async with UiBridgeServer(
                        client=client,
                        ui_bridge_port=0,
                    ) as ui_bridge:
                        # Non-POST method must return 405 Method Not Allowed.
                        method_not_allowed_response = await send_raw_http_request(
                            ui_bridge.bound_port,
                            "GET",
                            "/api/discover",
                        )
                        assert method_not_allowed_response.status_code == 405
                        assert method_not_allowed_response.headers.get("allow") == "POST"

                        # POST /api/discover discovers the running Server cleanly.
                        discover_response = await send_raw_http_request(
                            ui_bridge.bound_port,
                            "POST",
                            "/api/discover",
                        )
                        assert discover_response.status_code == 200
                        discover_payload = discover_response.parse_json_body()
                        assert discover_payload["ok"] is True
                        assert discover_payload["discovered_count"] == 1
                        discovered_servers = discover_payload["discovered_servers"]
                        assert isinstance(discovered_servers, list)
                        assert len(discovered_servers) == 1

                        first_server = discovered_servers[0]
                        assert isinstance(first_server, dict)
                        expected_server_address = (
                            f"{LOCALHOST_BIND_ADDRESS}:{server.control_plane_port}"
                        )
                        assert first_server["server_ip_address"] == LOCALHOST_BIND_ADDRESS
                        assert first_server["control_plane_port"] == server.control_plane_port
                        assert first_server["data_plane_port"] == server.data_plane_port
                        assert first_server["server_address"] == expected_server_address
                        assert first_server["server_name"] == DEFAULT_SERVER_DISPLAY_NAME
                        assert first_server["protocol_version"] == PROTOCOL_VERSION

                        # Verify the discovered Host:Port connects end to end through /api/connect.
                        connect_response = await send_raw_http_request(
                            ui_bridge.bound_port,
                            "POST",
                            "/api/connect",
                            json_body={
                                "server_address": expected_server_address,
                                "username": "charlie",
                                "password": "charlie-password",
                            },
                        )
                        assert connect_response.status_code == 200
                        assert connect_response.parse_json_body()["is_connected"] is True

            # After Server shutdown, POST /api/discover returns an empty list within timeout.
            start_monotonic_seconds = time.monotonic()
            async with LanStreamClient(
                server_discovery_port=active_discovery_port,
                server_discovery_broadcast_address=LOCALHOST_BIND_ADDRESS,
                server_discovery_timeout_seconds=0.2,
            ) as silent_client:
                async with UiBridgeServer(
                    client=silent_client,
                    ui_bridge_port=0,
                ) as silent_ui_bridge:
                    timeout_response = await send_raw_http_request(
                        silent_ui_bridge.bound_port,
                        "POST",
                        "/api/discover",
                    )
            elapsed_seconds = time.monotonic() - start_monotonic_seconds

            assert timeout_response.status_code == 200
            timeout_payload = timeout_response.parse_json_body()
            assert timeout_payload["ok"] is True
            assert timeout_payload["discovered_servers"] == []
            assert timeout_payload["discovered_count"] == 0
            assert 0.15 <= elapsed_seconds < 1.5

    asyncio.run(run_scenario())


def test_web_ui_login_screen_exposes_server_discovery_controls_alongside_manual_entry() -> None:
    """Browser login screen serves Server Discovery controls alongside manual Host:Port input."""

    async def run_scenario() -> None:
        async with LanStreamClient() as client:
            async with UiBridgeServer(client=client, ui_bridge_port=0) as ui_bridge:
                html_response = await send_raw_http_request(ui_bridge.bound_port, "GET", "/")
                js_response = await send_raw_http_request(
                    ui_bridge.bound_port,
                    "GET",
                    "/application.js",
                )
                css_response = await send_raw_http_request(
                    ui_bridge.bound_port,
                    "GET",
                    "/styles.css",
                )

                assert html_response.status_code == 200
                html_text = html_response.body_bytes.decode("utf-8")
                assert 'id="server-address-input"' in html_text
                assert 'id="discover-servers-button"' in html_text
                assert "Scan LAN" in html_text
                assert 'id="discovery-status-message"' in html_text
                assert 'id="discovered-servers-list"' in html_text

                assert js_response.status_code == 200
                js_text = js_response.body_bytes.decode("utf-8")
                assert '"/api/discover"' in js_text
                assert "discover-servers-button" in js_text
                assert "Scanning..." in js_text

                assert css_response.status_code == 200
                css_text = css_response.body_bytes.decode("utf-8")
                assert ".discover-servers-button" in css_text

    asyncio.run(run_scenario())
