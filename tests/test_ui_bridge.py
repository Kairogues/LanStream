"""End-to-end loopback tests for the raw-socket HTTP/1.1 + SSE UI Bridge."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
import json
from pathlib import Path
import socket
import tempfile

from lanstream.client import LanStreamClient
from lanstream.protocol import (
    STANDARD_CONTROL_PLANE_ERROR_MESSAGES,
    ControlPlaneErrorCode,
)
from lanstream.server import LanStreamServer, ServerConfiguration
from lanstream.ui_bridge import LOCALHOST_BIND_ADDRESS, UiBridgeServer


@dataclass(frozen=True)
class RawHttpResponseSnapshot:
    """Parsed HTTP/1.1 response returned from a raw loopback TCP request."""

    status_code: int
    reason_phrase: str
    headers: dict[str, str]
    body_bytes: bytes

    def parse_json_body(self) -> dict[str, object]:
        """Decode the response body as a UTF-8 JSON object."""
        decoded_value = json.loads(self.body_bytes.decode("utf-8"))
        assert isinstance(decoded_value, dict)
        return decoded_value


async def send_raw_http_request(
    port: int,
    method: str,
    target_path: str,
    *,
    json_body: dict[str, object] | None = None,
    raw_body_bytes: bytes | None = None,
    extra_headers: dict[str, str] | None = None,
) -> RawHttpResponseSnapshot:
    """Send a single raw HTTP/1.1 request over a loopback TCP socket and read the full response."""
    event_loop = asyncio.get_running_loop()
    request_body_bytes = b""
    headers_to_send: dict[str, str] = {
        "Host": f"{LOCALHOST_BIND_ADDRESS}:{port}",
        "Connection": "close",
    }
    if json_body is not None:
        request_body_bytes = json.dumps(json_body).encode("utf-8")
        headers_to_send["Content-Type"] = "application/json"
    elif raw_body_bytes is not None:
        request_body_bytes = raw_body_bytes
    if request_body_bytes:
        headers_to_send["Content-Length"] = str(len(request_body_bytes))
    if extra_headers:
        headers_to_send.update(extra_headers)

    header_lines = [f"{method} {target_path} HTTP/1.1"]
    for header_name, header_value in headers_to_send.items():
        header_lines.append(f"{header_name}: {header_value}")
    raw_request_bytes = ("\r\n".join(header_lines) + "\r\n\r\n").encode("ascii") + request_body_bytes

    client_http_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client_http_socket.setblocking(False)
    try:
        await asyncio.wait_for(
            event_loop.sock_connect(client_http_socket, (LOCALHOST_BIND_ADDRESS, port)),
            timeout=5.0,
        )
        await asyncio.wait_for(
            event_loop.sock_sendall(client_http_socket, raw_request_bytes),
            timeout=5.0,
        )

        response_buffer = bytearray()
        while True:
            received_chunk = await asyncio.wait_for(
                event_loop.sock_recv(client_http_socket, 16_384),
                timeout=5.0,
            )
            if not received_chunk:
                break
            response_buffer.extend(received_chunk)
    finally:
        client_http_socket.close()

    header_bytes, separator_bytes, body_bytes = bytes(response_buffer).partition(b"\r\n\r\n")
    assert separator_bytes == b"\r\n\r\n", f"Malformed HTTP response: {response_buffer!r}"
    header_text_lines = header_bytes.decode("iso-8859-1").split("\r\n")
    status_line_parts = header_text_lines[0].split(" ", 2)
    assert status_line_parts[0] == "HTTP/1.1"
    status_code = int(status_line_parts[1])
    reason_phrase = status_line_parts[2] if len(status_line_parts) > 2 else ""

    parsed_headers: dict[str, str] = {}
    for header_line in header_text_lines[1:]:
        header_name, _, header_value = header_line.partition(":")
        parsed_headers[header_name.strip().lower()] = header_value.strip()

    return RawHttpResponseSnapshot(
        status_code=status_code,
        reason_phrase=reason_phrase,
        headers=parsed_headers,
        body_bytes=body_bytes,
    )


class LoopbackSseClient:
    """Test-only raw TCP client consuming an HTTP/1.1 text/event-stream SSE feed."""

    def __init__(self, port: int, target_path: str = "/api/events") -> None:
        """Configure a loopback SSE reader targeting 127.0.0.1:port."""
        self._port: int = port
        self._target_path: str = target_path
        self._socket: socket.socket | None = None
        self._receive_buffer: bytearray = bytearray()
        self.status_code: int = 0
        self.headers: dict[str, str] = {}

    async def connect(self) -> None:
        """Open the raw TCP socket, send the HTTP GET request, and parse SSE headers."""
        event_loop = asyncio.get_running_loop()
        client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client_socket.setblocking(False)
        self._socket = client_socket
        await asyncio.wait_for(
            event_loop.sock_connect(client_socket, (LOCALHOST_BIND_ADDRESS, self._port)),
            timeout=5.0,
        )
        raw_request_bytes = (
            f"GET {self._target_path} HTTP/1.1\r\n"
            f"Host: {LOCALHOST_BIND_ADDRESS}:{self._port}\r\n"
            "Accept: text/event-stream\r\n"
            "\r\n"
        ).encode("ascii")
        await asyncio.wait_for(
            event_loop.sock_sendall(client_socket, raw_request_bytes),
            timeout=5.0,
        )

        while b"\r\n\r\n" not in self._receive_buffer:
            chunk_bytes = await asyncio.wait_for(
                event_loop.sock_recv(client_socket, 4096),
                timeout=5.0,
            )
            assert chunk_bytes, "SSE server closed connection before sending headers."
            self._receive_buffer.extend(chunk_bytes)

        header_end_index = self._receive_buffer.find(b"\r\n\r\n")
        raw_header_bytes = bytes(self._receive_buffer[:header_end_index])
        del self._receive_buffer[: header_end_index + 4]

        header_lines = raw_header_bytes.decode("iso-8859-1").split("\r\n")
        status_parts = header_lines[0].split(" ", 2)
        self.status_code = int(status_parts[1])
        for header_line in header_lines[1:]:
            header_name, _, header_value = header_line.partition(":")
            self.headers[header_name.strip().lower()] = header_value.strip()

    async def read_next_event(
        self,
        *,
        timeout_seconds: float = 5.0,
    ) -> tuple[str, dict[str, object]]:
        """Read and decode the next named SSE event, skipping keepalive comment lines."""
        assert self._socket is not None
        event_loop = asyncio.get_running_loop()
        loop_deadline = event_loop.time() + timeout_seconds

        while True:
            event_separator_index = self._receive_buffer.find(b"\n\n")
            if event_separator_index != -1:
                raw_block_bytes = bytes(self._receive_buffer[:event_separator_index])
                del self._receive_buffer[: event_separator_index + 2]
                event_name = "message"
                data_lines: list[str] = []
                for raw_line in raw_block_bytes.decode("utf-8").splitlines():
                    if not raw_line or raw_line.startswith(":"):
                        continue
                    if raw_line.startswith("event:"):
                        event_name = raw_line.partition(":")[2].strip()
                    elif raw_line.startswith("data:"):
                        data_lines.append(raw_line.partition(":")[2].lstrip())
                if not data_lines:
                    continue
                decoded_payload = json.loads("\n".join(data_lines))
                assert isinstance(decoded_payload, dict)
                return event_name, decoded_payload

            remaining_seconds = loop_deadline - event_loop.time()
            assert remaining_seconds > 0, "Timed out waiting for SSE event."
            received_chunk = await asyncio.wait_for(
                event_loop.sock_recv(self._socket, 4096),
                timeout=remaining_seconds,
            )
            assert received_chunk, "SSE stream closed unexpectedly before next event."
            self._receive_buffer.extend(received_chunk)

    def close(self) -> None:
        """Close the underlying raw TCP socket."""
        if self._socket is not None:
            try:
                self._socket.close()
            except OSError:
                pass
            self._socket = None


async def wait_for_sse_event_matching(
    sse_client: LoopbackSseClient,
    expected_event_name: str,
    predicate: Callable[[dict[str, object]], bool] | None = None,
    *,
    timeout_seconds: float = 5.0,
) -> dict[str, object]:
    """Read SSE events until expected_event_name arrives and optional predicate returns True."""
    event_loop = asyncio.get_running_loop()
    loop_deadline = event_loop.time() + timeout_seconds
    while True:
        remaining_seconds = loop_deadline - event_loop.time()
        assert remaining_seconds > 0, f"Timed out waiting for SSE event {expected_event_name!r}."
        event_name, event_payload = await sse_client.read_next_event(
            timeout_seconds=remaining_seconds
        )
        if event_name != expected_event_name:
            continue
        if predicate is None or predicate(event_payload):
            return event_payload


def test_ui_bridge_binds_localhost_serves_static_assets_and_initial_sse_state() -> None:
    """UI Bridge binds strictly to 127.0.0.1, serves static assets, and pushes initial SSE state."""

    async def run_scenario() -> None:
        async with LanStreamClient() as client:
            async with UiBridgeServer(
                client=client,
                ui_bridge_port=0,
                default_server_host="127.0.0.1",
                default_server_control_plane_port=9123,
            ) as ui_bridge:
                assert ui_bridge.bind_address == "127.0.0.1"
                assert ui_bridge.bound_port >= 1
                assert ui_bridge.base_url == f"http://127.0.0.1:{ui_bridge.bound_port}"

                index_response = await send_raw_http_request(ui_bridge.bound_port, "GET", "/")
                assert index_response.status_code == 200
                assert "text/html" in index_response.headers["content-type"]
                assert int(index_response.headers["content-length"]) == len(
                    index_response.body_bytes
                )
                assert b"LanStream" in index_response.body_bytes

                stylesheet_response = await send_raw_http_request(
                    ui_bridge.bound_port,
                    "GET",
                    "/styles.css",
                )
                assert stylesheet_response.status_code == 200
                assert "text/css" in stylesheet_response.headers["content-type"]
                assert len(stylesheet_response.body_bytes) > 0

                script_response = await send_raw_http_request(
                    ui_bridge.bound_port,
                    "GET",
                    "/application.js",
                )
                assert script_response.status_code == 200
                assert "javascript" in script_response.headers["content-type"]
                assert len(script_response.body_bytes) > 0

                initial_sse_client = LoopbackSseClient(ui_bridge.bound_port)
                try:
                    await initial_sse_client.connect()
                    assert initial_sse_client.status_code == 200
                    assert "text/event-stream" in initial_sse_client.headers["content-type"]
                    event_name, state_payload = await initial_sse_client.read_next_event()
                    assert event_name == "state_snapshot"
                    assert state_payload["is_connected"] is False
                    assert state_payload["is_encrypted"] is False
                    assert state_payload["session"] is None
                    assert state_payload["online_users"] == []
                    assert state_payload["defaults"] == {
                        "server_host": "127.0.0.1",
                        "server_control_plane_port": 9123,
                    }
                finally:
                    initial_sse_client.close()

                not_found_response = await send_raw_http_request(
                    ui_bridge.bound_port,
                    "GET",
                    "/does-not-exist",
                )
                assert not_found_response.status_code == 404

                traversal_response = await send_raw_http_request(
                    ui_bridge.bound_port,
                    "GET",
                    "/../__init__.py",
                )
                assert traversal_response.status_code == 404

                method_not_allowed_response = await send_raw_http_request(
                    ui_bridge.bound_port,
                    "GET",
                    "/api/connect",
                )
                assert method_not_allowed_response.status_code == 405

    asyncio.run(run_scenario())


def test_ui_bridge_connect_validation_errors_duplicate_session_and_disconnect() -> None:
    """UI Bridge POST /api/connect and /api/disconnect handle auth, errors, unreachable Server, and cleanup."""

    async def run_scenario(storage_directory: Path) -> None:
        server_configuration = ServerConfiguration(
            bind_address=LOCALHOST_BIND_ADDRESS,
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
        )
        async with LanStreamServer(server_configuration) as server:
            server_address = f"{LOCALHOST_BIND_ADDRESS}:{server.control_plane_port}"
            async with (
                LanStreamClient(connect_timeout_seconds=0.5) as alice_client,
                LanStreamClient(connect_timeout_seconds=0.5) as second_client,
            ):
                async with (
                    UiBridgeServer(client=alice_client, ui_bridge_port=0) as alice_bridge,
                    UiBridgeServer(client=second_client, ui_bridge_port=0) as second_bridge,
                ):
                    # Malformed JSON and invalid fields return 400 with structured error details.
                    bad_json_response = await send_raw_http_request(
                        alice_bridge.bound_port,
                        "POST",
                        "/api/connect",
                        raw_body_bytes=b"{not-valid-json",
                        extra_headers={"Content-Type": "application/json"},
                    )
                    assert bad_json_response.status_code == 400
                    assert bad_json_response.parse_json_body()["ok"] is False

                    bad_address_response = await send_raw_http_request(
                        alice_bridge.bound_port,
                        "POST",
                        "/api/connect",
                        json_body={
                            "server_address": "127.0.0.1:notaport",
                            "username": "alice",
                            "password": "secret-password",
                        },
                    )
                    assert bad_address_response.status_code == 400
                    assert (
                        bad_address_response.parse_json_body()["error_code"]
                        == "INVALID_SERVER_ADDRESS"
                    )

                    blank_password_response = await send_raw_http_request(
                        alice_bridge.bound_port,
                        "POST",
                        "/api/connect",
                        json_body={
                            "server_address": server_address,
                            "username": "alice",
                            "password": "",
                        },
                    )
                    assert blank_password_response.status_code == 400
                    assert (
                        blank_password_response.parse_json_body()["error_code"]
                        == "INVALID_PASSWORD_INPUT"
                    )

                    # Unreachable closed port returns 503 SERVER_UNREACHABLE.
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as closed_port_socket:
                        closed_port_socket.bind((LOCALHOST_BIND_ADDRESS, 0))
                        unused_port = int(closed_port_socket.getsockname()[1])

                    unreachable_response = await send_raw_http_request(
                        alice_bridge.bound_port,
                        "POST",
                        "/api/connect",
                        json_body={
                            "server_address": f"{LOCALHOST_BIND_ADDRESS}:{unused_port}",
                            "username": "alice",
                            "password": "secret-password",
                        },
                    )
                    assert unreachable_response.status_code == 503
                    unreachable_payload = unreachable_response.parse_json_body()
                    assert unreachable_payload["ok"] is False
                    assert unreachable_payload["error_code"] == "SERVER_UNREACHABLE"
                    assert f"{LOCALHOST_BIND_ADDRESS}:{unused_port}" in str(
                        unreachable_payload["message"]
                    )

                    # Silent TCP port that never replies to HELLO times out cleanly with 503.
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as silent_listener:
                        silent_listener.bind((LOCALHOST_BIND_ADDRESS, 0))
                        silent_listener.listen(4)
                        silent_port = int(silent_listener.getsockname()[1])

                        silent_timeout_response = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            "/api/connect",
                            json_body={
                                "server_address": f"{LOCALHOST_BIND_ADDRESS}:{silent_port}",
                                "username": "alice",
                                "password": "secret-password",
                            },
                        )
                        assert silent_timeout_response.status_code == 503
                        assert (
                            silent_timeout_response.parse_json_body()["error_code"]
                            == "SERVER_UNREACHABLE"
                        )

                    # First authentication registers Alice and opens an encrypted Session.
                    connect_response = await send_raw_http_request(
                        alice_bridge.bound_port,
                        "POST",
                        "/api/connect",
                        json_body={
                            "server_address": server_address,
                            "username": "alice",
                            "password": "alice-strong-password",
                        },
                    )
                    assert connect_response.status_code == 200
                    connect_payload = connect_response.parse_json_body()
                    assert connect_payload["ok"] is True
                    assert connect_payload["is_connected"] is True
                    assert connect_payload["is_encrypted"] is True
                    assert "online_users" not in connect_payload
                    session_dictionary = connect_payload["session"]
                    assert isinstance(session_dictionary, dict)
                    assert session_dictionary["username"] == "alice"
                    assert session_dictionary["registration_status"] == "registered"
                    assert int(session_dictionary["local_data_plane_udp_port"]) >= 1

                    # Duplicate active Session for Alice on a second Client is rejected with 409.
                    duplicate_response = await send_raw_http_request(
                        second_bridge.bound_port,
                        "POST",
                        "/api/connect",
                        json_body={
                            "server_address": server_address,
                            "username": "alice",
                            "password": "alice-strong-password",
                        },
                    )
                    assert duplicate_response.status_code == 409
                    duplicate_payload = duplicate_response.parse_json_body()
                    assert duplicate_payload["ok"] is False
                    assert (
                        duplicate_payload["error_code"]
                        == str(ControlPlaneErrorCode.USERNAME_ALREADY_ACTIVE)
                    )
                    assert (
                        duplicate_payload["message"]
                        == STANDARD_CONTROL_PLANE_ERROR_MESSAGES[
                            ControlPlaneErrorCode.USERNAME_ALREADY_ACTIVE
                        ]
                    )

                    # Disconnect ends Alice's Session cleanly.
                    disconnect_response = await send_raw_http_request(
                        alice_bridge.bound_port,
                        "POST",
                        "/api/disconnect",
                    )
                    assert disconnect_response.status_code == 200
                    disconnect_payload = disconnect_response.parse_json_body()
                    assert disconnect_payload["ok"] is True
                    assert disconnect_payload["is_connected"] is False
                    assert disconnect_payload["session"] is None

                    # Wrong password for existing registered User returns 401 INVALID_PASSWORD.
                    wrong_password_response = await send_raw_http_request(
                        second_bridge.bound_port,
                        "POST",
                        "/api/connect",
                        json_body={
                            "server_address": server_address,
                            "username": "alice",
                            "password": "wrong-password",
                        },
                    )
                    assert wrong_password_response.status_code == 401
                    wrong_password_payload = wrong_password_response.parse_json_body()
                    assert wrong_password_payload["ok"] is False
                    assert (
                        wrong_password_payload["error_code"]
                        == str(ControlPlaneErrorCode.INVALID_PASSWORD)
                    )
                    assert (
                        wrong_password_payload["message"]
                        == STANDARD_CONTROL_PLANE_ERROR_MESSAGES[
                            ControlPlaneErrorCode.INVALID_PASSWORD
                        ]
                    )

                    # Valid password authenticates Alice again as a returning User.
                    returning_sign_in_response = await send_raw_http_request(
                        second_bridge.bound_port,
                        "POST",
                        "/api/connect",
                        json_body={
                            "server_address": server_address,
                            "username": "alice",
                            "password": "alice-strong-password",
                        },
                    )
                    assert returning_sign_in_response.status_code == 200
                    returning_sign_in_payload = returning_sign_in_response.parse_json_body()
                    assert returning_sign_in_payload["is_connected"] is True
                    returning_sign_in_session = returning_sign_in_payload["session"]
                    assert isinstance(returning_sign_in_session, dict)
                    assert returning_sign_in_session["registration_status"] == "logged_in"

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name) / "server_data"))


def test_ui_bridge_sse_streams_live_presence_across_two_clients_and_disconnect() -> None:
    """Two Clients on distinct localhost UI Bridge ports receive live SSE presence join/leave events."""

    async def run_scenario(storage_directory: Path) -> None:
        server_configuration = ServerConfiguration(
            bind_address=LOCALHOST_BIND_ADDRESS,
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
        )
        async with LanStreamServer(server_configuration) as server:
            server_address = f"{LOCALHOST_BIND_ADDRESS}:{server.control_plane_port}"
            async with LanStreamClient() as alice_client, LanStreamClient() as bob_client:
                async with (
                    UiBridgeServer(client=alice_client, ui_bridge_port=0) as alice_bridge,
                    UiBridgeServer(client=bob_client, ui_bridge_port=0) as bob_bridge,
                ):
                    assert alice_bridge.bound_port != bob_bridge.bound_port

                    alice_sse_client = LoopbackSseClient(alice_bridge.bound_port)
                    bob_sse_client = LoopbackSseClient(bob_bridge.bound_port)
                    try:
                        await alice_sse_client.connect()
                        await bob_sse_client.connect()
                        assert alice_sse_client.status_code == 200
                        assert "text/event-stream" in alice_sse_client.headers["content-type"]
                        assert bob_sse_client.status_code == 200
                        assert "text/event-stream" in bob_sse_client.headers["content-type"]

                        initial_alice_name, initial_alice_payload = (
                            await alice_sse_client.read_next_event()
                        )
                        assert initial_alice_name == "state_snapshot"
                        assert initial_alice_payload["is_connected"] is False
                        assert initial_alice_payload["online_users"] == []

                        initial_bob_name, initial_bob_payload = (
                            await bob_sse_client.read_next_event()
                        )
                        assert initial_bob_name == "state_snapshot"
                        assert initial_bob_payload["is_connected"] is False

                        # Alice signs in via her UI Bridge.
                        alice_connect = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            "/api/connect",
                            json_body={
                                "server_address": server_address,
                                "username": "alice",
                                "password": "alice-password",
                            },
                        )
                        assert alice_connect.status_code == 200

                        connected_event_payload = await wait_for_sse_event_matching(
                            alice_sse_client,
                            "session_connected",
                        )
                        assert connected_event_payload["is_connected"] is True
                        assert connected_event_payload["is_encrypted"] is True

                        alice_only_presence = await wait_for_sse_event_matching(
                            alice_sse_client,
                            "presence_update",
                            lambda payload: [
                                entry["username"] for entry in payload["online_users"]
                            ]
                            == ["alice"],
                        )
                        assert (
                            alice_only_presence["online_users"][0]["ip_address"]
                            == LOCALHOST_BIND_ADDRESS
                        )
                        assert (
                            int(alice_only_presence["online_users"][0]["data_plane_udp_port"])
                            >= 1
                        )

                        # Bob signs in on the second Client UI Bridge; both SSE feeds update live.
                        bob_connect = await send_raw_http_request(
                            bob_bridge.bound_port,
                            "POST",
                            "/api/connect",
                            json_body={
                                "server_address": server_address,
                                "username": "bob",
                                "password": "bob-password",
                            },
                        )
                        assert bob_connect.status_code == 200

                        bob_joined_for_alice = await wait_for_sse_event_matching(
                            alice_sse_client,
                            "presence_update",
                            lambda payload: sorted(
                                entry["username"] for entry in payload["online_users"]
                            )
                            == ["alice", "bob"],
                        )
                        bob_joined_for_bob = await wait_for_sse_event_matching(
                            bob_sse_client,
                            "presence_update",
                            lambda payload: sorted(
                                entry["username"] for entry in payload["online_users"]
                            )
                            == ["alice", "bob"],
                        )
                        assert len(bob_joined_for_alice["online_users"]) == 2
                        assert len(bob_joined_for_bob["online_users"]) == 2

                        # Bob disconnects; Bob gets session_disconnected and Alice sees Bob leave immediately.
                        bob_disconnect = await send_raw_http_request(
                            bob_bridge.bound_port,
                            "POST",
                            "/api/disconnect",
                        )
                        assert bob_disconnect.status_code == 200

                        bob_disconnected_event = await wait_for_sse_event_matching(
                            bob_sse_client,
                            "session_disconnected",
                        )
                        assert bob_disconnected_event["is_connected"] is False
                        assert bob_disconnected_event["reason"] == "user_requested"
                        assert bob_disconnected_event["online_users"] == []

                        alice_after_bob_left = await wait_for_sse_event_matching(
                            alice_sse_client,
                            "presence_update",
                            lambda payload: [
                                entry["username"] for entry in payload["online_users"]
                            ]
                            == ["alice"],
                        )
                        assert len(alice_after_bob_left["online_users"]) == 1
                    finally:
                        alice_sse_client.close()
                        bob_sse_client.close()

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name) / "server_data"))


def test_ui_bridge_sse_notifies_when_server_shuts_down() -> None:
    """When the Server shuts down, the UI Bridge pushes session_disconnected over SSE."""

    async def run_scenario(storage_directory: Path) -> None:
        server_configuration = ServerConfiguration(
            bind_address=LOCALHOST_BIND_ADDRESS,
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
        )
        server = LanStreamServer(server_configuration)
        await server.start()
        try:
            async with LanStreamClient() as alice_client:
                async with UiBridgeServer(client=alice_client, ui_bridge_port=0) as alice_bridge:
                    alice_sse_client = LoopbackSseClient(alice_bridge.bound_port)
                    try:
                        await alice_sse_client.connect()
                        await alice_sse_client.read_next_event()

                        connect_response = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            "/api/connect",
                            json_body={
                                "server_address": f"{LOCALHOST_BIND_ADDRESS}:{server.control_plane_port}",
                                "username": "alice",
                                "password": "alice-password",
                            },
                        )
                        assert connect_response.status_code == 200
                        await wait_for_sse_event_matching(alice_sse_client, "session_connected")

                        await server.stop()

                        disconnected_payload = await wait_for_sse_event_matching(
                            alice_sse_client,
                            "session_disconnected",
                        )
                        assert disconnected_payload["is_connected"] is False
                        assert disconnected_payload["online_users"] == []
                        assert disconnected_payload["reason"] in (
                            "server_shutdown",
                            "server_disconnected",
                        )
                    finally:
                        alice_sse_client.close()
        finally:
            await server.stop()

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name) / "server_data"))


def test_ui_bridge_serves_light_theme_authentication_and_presence_workspace_assets() -> None:
    """Served HTML, CSS, and JS assets implement the light-theme auth and presence workspace without CDNs."""

    async def run_scenario() -> None:
        async with LanStreamClient() as client:
            async with UiBridgeServer(client=client, ui_bridge_port=0) as ui_bridge:
                html_text = (
                    await send_raw_http_request(ui_bridge.bound_port, "GET", "/")
                ).body_bytes.decode("utf-8")
                css_text = (
                    await send_raw_http_request(ui_bridge.bound_port, "GET", "/styles.css")
                ).body_bytes.decode("utf-8")
                js_text = (
                    await send_raw_http_request(ui_bridge.bound_port, "GET", "/application.js")
                ).body_bytes.decode("utf-8")

                # Connection & Authentication form + inline error container.
                assert 'id="connect-form"' in html_text
                assert 'id="server-address-input"' in html_text
                assert 'id="username-input"' in html_text
                assert 'id="password-input"' in html_text
                assert 'id="auth-error-banner"' in html_text

                # Authenticated workspace: encrypted badge, identity, Online Users list, Disconnect button.
                assert 'id="workspace-view"' in html_text
                assert 'id="encrypted-session-badge"' in html_text
                assert 'id="current-user-name"' in html_text
                assert 'id="online-users-list"' in html_text
                assert 'id="disconnect-button"' in html_text

                # Pure offline LAN vanilla UI: zero external CDN scripts or stylesheets.
                assert "https://" not in html_text
                assert "http://" not in html_text
                assert "color-scheme: light" in css_text

                # Vanilla JS drives /api/connect, /api/disconnect, and EventSource /api/events.
                assert "/api/connect" in js_text
                assert "/api/disconnect" in js_text
                assert 'EventSource("/api/events")' in js_text
                assert "state_snapshot" in js_text
                assert "presence_update" in js_text
                assert "session_connected" in js_text
                assert "session_disconnected" in js_text

    asyncio.run(run_scenario())
