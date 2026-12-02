"""Explicit raw-socket asyncio HTTP/1.1 + Server-Sent Events localhost UI Bridge."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import socket
import tempfile
from types import TracebackType
from typing import BinaryIO, Protocol
from urllib.parse import parse_qs

from lanstream.protocol import (
    DEFAULT_CONTROL_PLANE_PORT,
    MAXIMUM_CHAT_MESSAGE_CHARACTER_COUNT,
    MAXIMUM_VALID_NETWORK_PORT,
    MINIMUM_VALID_NETWORK_PORT,
    STANDARD_CONTROL_PLANE_ERROR_MESSAGES,
    ChatScope,
    ControlPlaneErrorCode,
    OnlineUserPresence,
    sanitize_transfer_filename,
    validate_file_identifier,
    validate_username,
)
from lanstream.ui_bridge.http_protocol import (
    HTTP_HEADER_TERMINATOR_BYTES,
    MAXIMUM_HTTP_BODY_SIZE_BYTES,
    MAXIMUM_HTTP_HEADER_SIZE_BYTES,
    HttpProtocolError,
    HttpRequest,
    HttpRequestHead,
    HttpResponse,
    build_binary_download_response_header_bytes,
    build_json_http_response,
    build_sse_stream_response_header_bytes,
    format_sse_event_bytes,
    format_sse_keepalive_comment_bytes,
    parse_http_request_head,
    serialize_http_response,
)
from lanstream.web_ui import WEB_UI_ASSETS_DIRECTORY

DEFAULT_UI_BRIDGE_PORT: int = 8081
LOCALHOST_BIND_ADDRESS: str = "127.0.0.1"
UI_BRIDGE_SOCKET_BACKLOG_COUNT: int = 64
UI_BRIDGE_READ_CHUNK_SIZE_BYTES: int = 16_384
UI_BRIDGE_FILE_STREAM_CHUNK_SIZE_BYTES: int = 65_536
UI_BRIDGE_REQUEST_READ_TIMEOUT_SECONDS: float = 10.0
UI_BRIDGE_UPLOAD_CHUNK_READ_TIMEOUT_SECONDS: float = 30.0

STATIC_ASSET_ROUTE_TABLE: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/application.js": ("application.js", "application/javascript; charset=utf-8"),
}

CLIENT_ERROR_HTTP_STATUS_TABLE: dict[str, int] = {
    str(ControlPlaneErrorCode.INVALID_PASSWORD): 401,
    str(ControlPlaneErrorCode.USERNAME_ALREADY_ACTIVE): 409,
    str(ControlPlaneErrorCode.INVALID_USERNAME): 400,
    str(ControlPlaneErrorCode.FILE_NOT_FOUND): 404,
    "ALREADY_CONNECTED": 409,
    "NO_RECONNECT_SESSION": 409,
    "NOT_CONNECTED": 409,
    "SERVER_DISCOVERY_ERROR": 503,
    "SERVER_UNREACHABLE": 503,
    "CONTROL_PLANE_ERROR": 502,
}


def _create_upload_staging_file_sync() -> tuple[BinaryIO, Path]:
    """Create a unique temporary staging file on disk for streaming HTTP uploads."""
    file_descriptor, raw_staging_path = tempfile.mkstemp(
        prefix="lanstream_upload_",
        suffix=".staging",
    )
    staging_path = Path(raw_staging_path)
    return os.fdopen(file_descriptor, "wb"), staging_path


def _write_staging_bytes_sync(output_handle: BinaryIO, chunk_bytes: bytes) -> None:
    """Write one streamed HTTP body chunk into an open staging file."""
    output_handle.write(chunk_bytes)


def _flush_and_close_staging_sync(output_handle: BinaryIO) -> None:
    """Flush and close an open upload staging file handle."""
    try:
        output_handle.flush()
    finally:
        output_handle.close()


def _cleanup_staging_file_sync(
    output_handle: BinaryIO | None,
    staging_path: Path | None,
) -> None:
    """Close any open staging handle and delete the staging file on error."""
    if output_handle is not None:
        try:
            output_handle.close()
        except OSError:
            pass
    if staging_path is not None:
        try:
            staging_path.unlink(missing_ok=True)
        except OSError:
            pass


class UiBridgeFileCardProtocol(Protocol):
    """Structural protocol for a Client File Card record."""

    def to_dictionary(self) -> dict[str, object]:
        """Serialize this File Card record into a JSON-compatible dictionary."""
        ...


class UiBridgeSessionSnapshotProtocol(Protocol):
    """Structural protocol for an authenticated Client Session snapshot."""

    @property
    def is_encrypted(self) -> bool:
        """Return True when the Session holds an active encryption cipher."""
        ...

    def to_dictionary(self) -> dict[str, object]:
        """Serialize this Session snapshot into a JSON-compatible dictionary."""
        ...


class UiBridgeChatMessageProtocol(Protocol):
    """Structural protocol for a Client chat message record."""

    def to_dictionary(self) -> dict[str, object]:
        """Serialize this chat message record into a JSON-compatible dictionary."""
        ...


class UiBridgeDiscoveredServerProtocol(Protocol):
    """Structural protocol for a discovered LanStream Server endpoint."""

    def to_dictionary(self) -> dict[str, object]:
        """Serialize this discovered Server endpoint into a JSON-compatible dictionary."""
        ...


class UiBridgeSessionEventProtocol(Protocol):
    """Structural protocol for a real-time Client Session, presence, or chat event."""

    @property
    def event_type(self) -> str:
        """Return the canonical SSE event name."""
        ...

    @property
    def payload(self) -> dict[str, object]:
        """Return the JSON-serializable SSE event payload."""
        ...


class UiBridgeNetworkTelemetryProtocol(Protocol):
    """Structural protocol for a live Client Network Inspector telemetry snapshot."""

    def to_dictionary(self) -> dict[str, object]:
        """Serialize this telemetry snapshot into a JSON-compatible dictionary."""
        ...


class UiBridgeClientProtocol(Protocol):
    """Structural protocol decoupling UiBridgeServer from concrete Client imports."""

    @property
    def is_connected(self) -> bool:
        """Return True when the Client holds an active authenticated Session."""
        ...

    @property
    def is_server_unreachable(self) -> bool:
        """Return True when the Client is in offline-outbox recovery state."""
        ...

    @property
    def session_snapshot(self) -> UiBridgeSessionSnapshotProtocol | None:
        """Return the active Session snapshot, or None when disconnected."""
        ...

    @property
    def offline_session_snapshot(self) -> UiBridgeSessionSnapshotProtocol | None:
        """Return the preserved Session metadata while the Server is unreachable."""
        ...

    @property
    def offline_outbox_count(self) -> int:
        """Return the number of queued messages awaiting reconnect flush."""
        ...

    @property
    def online_users(self) -> tuple[OnlineUserPresence, ...]:
        """Return the latest active online Users snapshot."""
        ...

    @property
    def global_room_messages(self) -> tuple[UiBridgeChatMessageProtocol, ...]:
        """Return ordered Global Room chat messages for the active Session."""
        ...

    @property
    def direct_messages_by_username(
        self,
    ) -> dict[str, tuple[UiBridgeChatMessageProtocol, ...]]:
        """Return Direct Message threads keyed by conversation partner username."""
        ...

    @property
    def file_cards(self) -> tuple[UiBridgeFileCardProtocol, ...]:
        """Return visible File Card records for the active Session."""
        ...

    async def connect_and_authenticate(
        self,
        server_host: str,
        server_control_plane_port: int,
        username: str,
        password: str,
    ) -> UiBridgeSessionSnapshotProtocol:
        """Connect to the Server Control Plane, negotiate keys, and authenticate."""
        ...

    async def reconnect(self) -> UiBridgeSessionSnapshotProtocol:
        """Reconnect using preserved offline credentials and flush the Offline Outbox."""
        ...

    def start_global_message(self, body: str) -> UiBridgeChatMessageProtocol:
        """Queue or transmit a Global Room chat message on Stream 0."""
        ...

    def start_direct_message(
        self,
        recipient_username: str,
        body: str,
    ) -> UiBridgeChatMessageProtocol:
        """Queue or transmit a Direct Message to recipient_username on Stream 1."""
        ...

    async def start_file_upload(
        self,
        source_file_path: Path,
        *,
        scope: ChatScope = ChatScope.GLOBAL,
        recipient_username: str | None = None,
        display_filename: str | None = None,
        should_delete_source_after_upload: bool = False,
    ) -> UiBridgeFileCardProtocol:
        """Upload a local file to Server Storage over a dedicated even Stream."""
        ...

    async def start_file_download(self, file_id: str) -> UiBridgeFileCardProtocol:
        """Request and receive an on-demand File Transfer from Server Storage."""
        ...

    def get_verified_download_file(self, file_id: str) -> tuple[str, Path] | None:
        """Return the verified local download filename and path if available."""
        ...

    def build_network_telemetry_snapshot(
        self,
    ) -> UiBridgeNetworkTelemetryProtocol:
        """Build a live Network Inspector telemetry snapshot for the Client."""
        ...

    async def disconnect(self) -> None:
        """Gracefully close the active Session and clear Client runtime state."""
        ...

    async def discover_servers(self) -> tuple[UiBridgeDiscoveredServerProtocol, ...]:
        """Broadcast a UDP Server Discovery probe and return responding Servers."""
        ...

    def subscribe_client_events(
        self,
    ) -> asyncio.Queue[UiBridgeSessionEventProtocol]:
        """Register and return a queue receiving live Client SSE events."""
        ...

    def unsubscribe_client_events(
        self,
        subscriber_queue: asyncio.Queue[UiBridgeSessionEventProtocol],
    ) -> None:
        """Remove a previously registered Client SSE event queue."""
        ...


class UiBridgeServer:
    """Localhost-only (127.0.0.1) raw-socket HTTP/1.1 + SSE UI Bridge embedded in each Client."""

    def __init__(
        self,
        *,
        client: UiBridgeClientProtocol,
        ui_bridge_port: int = DEFAULT_UI_BRIDGE_PORT,
        default_server_host: str | None = None,
        default_server_control_plane_port: int = DEFAULT_CONTROL_PLANE_PORT,
        assets_directory: Path = WEB_UI_ASSETS_DIRECTORY,
        sse_keepalive_interval_seconds: float = 15.0,
    ) -> None:
        """Configure the localhost UI Bridge bound strictly to 127.0.0.1."""
        self._client: UiBridgeClientProtocol = client
        self._configured_ui_bridge_port: int = ui_bridge_port
        self._default_server_host: str | None = default_server_host
        self._default_server_control_plane_port: int = default_server_control_plane_port
        self._assets_directory: Path = assets_directory
        self._sse_keepalive_interval_seconds: float = sse_keepalive_interval_seconds

        self._listener_socket: socket.socket | None = None
        self._bound_port: int = 0
        self._accept_loop_task: asyncio.Task[None] | None = None
        self._connection_tasks: set[asyncio.Task[None]] = set()
        self._open_client_sockets: set[socket.socket] = set()
        self._session_transition_lock: asyncio.Lock = asyncio.Lock()
        self._next_sse_event_identifier: int = 1
        self._is_running: bool = False

    @property
    def bind_address(self) -> str:
        """Return the strict localhost bind address (127.0.0.1)."""
        return LOCALHOST_BIND_ADDRESS

    @property
    def bound_port(self) -> int:
        """Return the active TCP port bound by this UI Bridge."""
        return self._bound_port

    @property
    def base_url(self) -> str:
        """Return the localhost HTTP URL for opening this Client in a browser."""
        return f"http://{LOCALHOST_BIND_ADDRESS}:{self._bound_port}"

    async def start(self) -> None:
        """Bind an explicit raw TCP socket to 127.0.0.1 and begin accepting HTTP requests."""
        if self._is_running:
            return

        listener_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener_socket.setblocking(False)
        try:
            listener_socket.bind((LOCALHOST_BIND_ADDRESS, self._configured_ui_bridge_port))
            listener_socket.listen(UI_BRIDGE_SOCKET_BACKLOG_COUNT)
        except BaseException:
            listener_socket.close()
            raise

        self._listener_socket = listener_socket
        self._bound_port = int(listener_socket.getsockname()[1])
        self._is_running = True

        event_loop = asyncio.get_running_loop()
        self._accept_loop_task = event_loop.create_task(self._accept_http_connections_loop())

    async def stop(self) -> None:
        """Stop accepting HTTP connections and close every active UI Bridge socket."""
        if not self._is_running:
            return
        self._is_running = False

        if self._accept_loop_task is not None:
            self._accept_loop_task.cancel()
            await asyncio.gather(self._accept_loop_task, return_exceptions=True)
            self._accept_loop_task = None

        active_tasks = list(self._connection_tasks)
        for connection_task in active_tasks:
            connection_task.cancel()
        if active_tasks:
            await asyncio.gather(*active_tasks, return_exceptions=True)
        self._connection_tasks.clear()

        for client_http_socket in list(self._open_client_sockets):
            self._close_socket_quietly(client_http_socket)
        self._open_client_sockets.clear()

        if self._listener_socket is not None:
            self._close_socket_quietly(self._listener_socket)
            self._listener_socket = None

    async def __aenter__(self) -> UiBridgeServer:
        """Start the UI Bridge when entering an async context."""
        await self.start()
        return self

    async def __aexit__(
        self,
        exception_type: type[BaseException] | None,
        exception_value: BaseException | None,
        traceback_object: TracebackType | None,
    ) -> None:
        """Stop the UI Bridge cleanly when leaving an async context."""
        await self.stop()

    def build_state_snapshot_dictionary(self) -> dict[str, object]:
        """Return the current Client Session, offline state, presence, chat threads, and defaults."""
        active_session_snapshot = self._client.session_snapshot
        offline_session_snapshot = self._client.offline_session_snapshot
        return {
            "is_connected": self._client.is_connected,
            "is_encrypted": bool(
                active_session_snapshot is not None and active_session_snapshot.is_encrypted
            ),
            "is_server_unreachable": self._client.is_server_unreachable,
            "session": (
                active_session_snapshot.to_dictionary()
                if active_session_snapshot is not None
                else None
            ),
            "offline_session": (
                offline_session_snapshot.to_dictionary()
                if offline_session_snapshot is not None
                else None
            ),
            "offline_outbox_count": self._client.offline_outbox_count,
            "online_users": [
                presence_entry.to_dictionary()
                for presence_entry in self._client.online_users
            ],
            "global_room_messages": [
                message_record.to_dictionary()
                for message_record in self._client.global_room_messages
            ],
            "direct_messages": {
                other_username: [
                    message_record.to_dictionary()
                    for message_record in thread_messages
                ]
                for other_username, thread_messages in (
                    self._client.direct_messages_by_username.items()
                )
            },
            "file_cards": [
                file_card.to_dictionary() for file_card in self._client.file_cards
            ],
            "network_telemetry": (
                self._client.build_network_telemetry_snapshot().to_dictionary()
            ),
            "defaults": {
                "server_host": self._default_server_host,
                "server_control_plane_port": self._default_server_control_plane_port,
            },
        }

    async def _accept_http_connections_loop(self) -> None:
        """Accept incoming localhost TCP connections on the raw UI Bridge listener socket."""
        event_loop = asyncio.get_running_loop()
        assert self._listener_socket is not None

        while self._is_running:
            try:
                client_http_socket, _ = await event_loop.sock_accept(self._listener_socket)
            except asyncio.CancelledError:
                break
            except OSError:
                if not self._is_running:
                    break
                continue

            client_http_socket.setblocking(False)
            self._open_client_sockets.add(client_http_socket)
            connection_task = event_loop.create_task(
                self._handle_http_client_socket(client_http_socket)
            )
            self._connection_tasks.add(connection_task)
            connection_task.add_done_callback(self._connection_tasks.discard)

    async def _handle_http_client_socket(self, client_http_socket: socket.socket) -> None:
        """Read one HTTP/1.1 request, dispatch its route or SSE stream, and close cleanly."""
        event_loop = asyncio.get_running_loop()
        try:
            parsed_head_and_prefix = await self._read_http_request_head_and_initial_body(
                event_loop,
                client_http_socket,
            )
            if parsed_head_and_prefix is None:
                return
            request_head, initial_body_bytes = parsed_head_and_prefix

            if request_head.path == "/api/events":
                if request_head.method != "GET":
                    method_error_response = self._build_method_not_allowed_response(
                        allowed_method="GET",
                        route_path="/api/events",
                    )
                    await event_loop.sock_sendall(
                        client_http_socket,
                        serialize_http_response(method_error_response),
                    )
                    return
                await self._stream_sse_events(event_loop, client_http_socket)
                return

            if request_head.path == "/api/files/upload":
                if request_head.method != "POST":
                    method_error_response = self._build_method_not_allowed_response(
                        allowed_method="POST",
                        route_path="/api/files/upload",
                    )
                    await event_loop.sock_sendall(
                        client_http_socket,
                        serialize_http_response(method_error_response),
                    )
                    return
                upload_response = await self._handle_streaming_file_upload_request(
                    event_loop=event_loop,
                    client_http_socket=client_http_socket,
                    request_head=request_head,
                    initial_body_bytes=initial_body_bytes,
                )
                await event_loop.sock_sendall(
                    client_http_socket,
                    serialize_http_response(upload_response),
                )
                return

            if request_head.path.startswith("/api/downloads/"):
                if request_head.method != "GET":
                    method_error_response = self._build_method_not_allowed_response(
                        allowed_method="GET",
                        route_path=request_head.path,
                    )
                    await event_loop.sock_sendall(
                        client_http_socket,
                        serialize_http_response(method_error_response),
                    )
                    return
                await self._stream_verified_browser_download(
                    event_loop=event_loop,
                    client_http_socket=client_http_socket,
                    route_path=request_head.path,
                )
                return

            http_request = await self._read_remaining_http_request_body(
                event_loop=event_loop,
                client_http_socket=client_http_socket,
                request_head=request_head,
                initial_body_bytes=initial_body_bytes,
            )
            http_response = await self._dispatch_http_request(http_request)
            await event_loop.sock_sendall(
                client_http_socket,
                serialize_http_response(http_response),
            )
        except HttpProtocolError as protocol_error:
            error_response = build_json_http_response(
                protocol_error.status_code,
                {
                    "ok": False,
                    "error_code": "BAD_HTTP_REQUEST",
                    "message": str(protocol_error),
                },
            )
            try:
                await event_loop.sock_sendall(
                    client_http_socket,
                    serialize_http_response(error_response),
                )
            except OSError:
                pass
        except (
            asyncio.CancelledError,
            ConnectionResetError,
            BrokenPipeError,
            TimeoutError,
            OSError,
        ):
            pass
        finally:
            self._open_client_sockets.discard(client_http_socket)
            self._close_socket_quietly(client_http_socket)

    async def _read_http_request_head_and_initial_body(
        self,
        event_loop: asyncio.AbstractEventLoop,
        client_http_socket: socket.socket,
    ) -> tuple[HttpRequestHead, bytes] | None:
        """Read HTTP/1.1 headers from client_http_socket without buffering large bodies in RAM."""
        receive_buffer = bytearray()

        while True:
            header_terminator_index = receive_buffer.find(HTTP_HEADER_TERMINATOR_BYTES)
            if header_terminator_index != -1:
                break
            if len(receive_buffer) > MAXIMUM_HTTP_HEADER_SIZE_BYTES:
                raise HttpProtocolError(
                    "HTTP request headers exceed maximum allowed byte length.",
                    status_code=431,
                )
            received_chunk_bytes = await asyncio.wait_for(
                event_loop.sock_recv(client_http_socket, UI_BRIDGE_READ_CHUNK_SIZE_BYTES),
                timeout=UI_BRIDGE_REQUEST_READ_TIMEOUT_SECONDS,
            )
            if not received_chunk_bytes:
                return None
            receive_buffer.extend(received_chunk_bytes)

        raw_header_block_bytes = bytes(receive_buffer[:header_terminator_index])
        body_start_index = header_terminator_index + len(HTTP_HEADER_TERMINATOR_BYTES)
        request_head = parse_http_request_head(raw_header_block_bytes)
        initial_body_bytes = bytes(
            receive_buffer[
                body_start_index : body_start_index + request_head.content_length_bytes
            ]
        )
        return request_head, initial_body_bytes

    async def _read_remaining_http_request_body(
        self,
        *,
        event_loop: asyncio.AbstractEventLoop,
        client_http_socket: socket.socket,
        request_head: HttpRequestHead,
        initial_body_bytes: bytes,
    ) -> HttpRequest:
        """Read the remaining `<= 1 MiB` JSON/control HTTP body into an HttpRequest."""
        body_buffer = bytearray(initial_body_bytes)
        while len(body_buffer) < request_head.content_length_bytes:
            remaining_bytes_count = request_head.content_length_bytes - len(body_buffer)
            read_size_bytes = min(UI_BRIDGE_READ_CHUNK_SIZE_BYTES, remaining_bytes_count)
            received_chunk_bytes = await asyncio.wait_for(
                event_loop.sock_recv(client_http_socket, read_size_bytes),
                timeout=UI_BRIDGE_REQUEST_READ_TIMEOUT_SECONDS,
            )
            if not received_chunk_bytes:
                raise HttpProtocolError("Unexpected EOF while reading HTTP request body.")
            body_buffer.extend(received_chunk_bytes)

        return HttpRequest(
            head=request_head,
            body_bytes=bytes(body_buffer[: request_head.content_length_bytes]),
        )

    async def _discard_small_request_body_quietly(
        self,
        *,
        event_loop: asyncio.AbstractEventLoop,
        client_http_socket: socket.socket,
        remaining_bytes_count: int,
    ) -> None:
        """Drain small rejected upload bodies so closing the socket never triggers TCP RST."""
        if remaining_bytes_count <= 0 or remaining_bytes_count > MAXIMUM_HTTP_BODY_SIZE_BYTES:
            return
        remaining_drain_bytes = remaining_bytes_count
        while remaining_drain_bytes > 0:
            chunk_bytes = await asyncio.wait_for(
                event_loop.sock_recv(
                    client_http_socket,
                    min(UI_BRIDGE_FILE_STREAM_CHUNK_SIZE_BYTES, remaining_drain_bytes),
                ),
                timeout=UI_BRIDGE_REQUEST_READ_TIMEOUT_SECONDS,
            )
            if not chunk_bytes:
                break
            remaining_drain_bytes -= len(chunk_bytes)

    async def _dispatch_http_request(self, http_request: HttpRequest) -> HttpResponse:
        """Route a parsed HTTP/1.1 request to static Web UI assets or JSON action endpoints."""
        if http_request.path in STATIC_ASSET_ROUTE_TABLE:
            if http_request.method != "GET":
                return self._build_method_not_allowed_response(
                    allowed_method="GET",
                    route_path=http_request.path,
                )
            asset_filename, content_type = STATIC_ASSET_ROUTE_TABLE[http_request.path]
            return self._load_static_asset_response(asset_filename, content_type)

        if http_request.path == "/api/connect":
            if http_request.method != "POST":
                return self._build_method_not_allowed_response(
                    allowed_method="POST",
                    route_path="/api/connect",
                )
            return await self._handle_connect_request(http_request)

        if http_request.path == "/api/reconnect":
            if http_request.method != "POST":
                return self._build_method_not_allowed_response(
                    allowed_method="POST",
                    route_path="/api/reconnect",
                )
            return await self._handle_reconnect_request()

        if http_request.path == "/api/disconnect":
            if http_request.method != "POST":
                return self._build_method_not_allowed_response(
                    allowed_method="POST",
                    route_path="/api/disconnect",
                )
            return await self._handle_disconnect_request()

        if http_request.path == "/api/messages":
            if http_request.method != "POST":
                return self._build_method_not_allowed_response(
                    allowed_method="POST",
                    route_path="/api/messages",
                )
            return self._handle_send_message_request(http_request)

        if http_request.path == "/api/discover":
            if http_request.method != "POST":
                return self._build_method_not_allowed_response(
                    allowed_method="POST",
                    route_path="/api/discover",
                )
            return await self._handle_discover_servers_request()

        if http_request.path == "/api/files/download":
            if http_request.method != "POST":
                return self._build_method_not_allowed_response(
                    allowed_method="POST",
                    route_path="/api/files/download",
                )
            return await self._handle_request_file_download(http_request)

        return build_json_http_response(
            404,
            {
                "ok": False,
                "error_code": "NOT_FOUND",
                "message": f"Route not found: {http_request.path}",
            },
        )

    async def _handle_connect_request(self, http_request: HttpRequest) -> HttpResponse:
        """Validate credentials and Server Host:Port, then authenticate the Client Session."""
        request_payload = self._decode_json_request_object(http_request.body_bytes)
        if request_payload is None:
            return build_json_http_response(
                400,
                {
                    "ok": False,
                    "error_code": "INVALID_REQUEST",
                    "message": "Request body must be a valid UTF-8 JSON object.",
                },
            )

        parsed_endpoint = self._extract_server_endpoint(request_payload)
        if parsed_endpoint is None:
            return build_json_http_response(
                400,
                {
                    "ok": False,
                    "error_code": "INVALID_SERVER_ADDRESS",
                    "message": "Enter a valid Server address in Host:Port format (port 1–65535).",
                },
            )
        server_host, server_control_plane_port = parsed_endpoint

        raw_username = request_payload.get("username")
        if not isinstance(raw_username, str):
            return build_json_http_response(
                400,
                {
                    "ok": False,
                    "error_code": str(ControlPlaneErrorCode.INVALID_USERNAME),
                    "message": STANDARD_CONTROL_PLANE_ERROR_MESSAGES[
                        ControlPlaneErrorCode.INVALID_USERNAME
                    ],
                },
            )
        try:
            validated_username = validate_username(raw_username.strip())
        except ValueError as username_error:
            return build_json_http_response(
                400,
                {
                    "ok": False,
                    "error_code": str(ControlPlaneErrorCode.INVALID_USERNAME),
                    "message": str(username_error),
                },
            )

        raw_password = request_payload.get("password")
        if not isinstance(raw_password, str) or not raw_password:
            return build_json_http_response(
                400,
                {
                    "ok": False,
                    "error_code": "INVALID_PASSWORD_INPUT",
                    "message": "Password cannot be empty.",
                },
            )

        async with self._session_transition_lock:
            if self._client.is_connected:
                return build_json_http_response(
                    409,
                    {
                        "ok": False,
                        "error_code": "ALREADY_CONNECTED",
                        "message": "Client already holds an active Session.",
                    },
                )
            try:
                authenticated_session_snapshot = await self._client.connect_and_authenticate(
                    server_host=server_host,
                    server_control_plane_port=server_control_plane_port,
                    username=validated_username,
                    password=raw_password,
                )
            except Exception as connect_error:
                mapped_error_response = self._map_client_exception_to_http_response(
                    connect_error
                )
                if mapped_error_response is not None:
                    return mapped_error_response
                raise

        # Omit online_users here so a slower HTTP response cannot overwrite a fresher SSE presence_update.
        return build_json_http_response(
            200,
            {
                "ok": True,
                "is_connected": True,
                "is_encrypted": authenticated_session_snapshot.is_encrypted,
                "is_server_unreachable": False,
                "session": authenticated_session_snapshot.to_dictionary(),
            },
        )

    async def _handle_reconnect_request(self) -> HttpResponse:
        """Reconnect a disrupted Session, re-authenticating and flushing the Offline Outbox."""
        async with self._session_transition_lock:
            if self._client.is_connected:
                return build_json_http_response(
                    409,
                    {
                        "ok": False,
                        "error_code": "ALREADY_CONNECTED",
                        "message": "Client already holds an active Session.",
                    },
                )
            try:
                reconnected_session_snapshot = await self._client.reconnect()
            except Exception as reconnect_error:
                mapped_error_response = self._map_client_exception_to_http_response(
                    reconnect_error
                )
                if mapped_error_response is not None:
                    return mapped_error_response
                raise

        return build_json_http_response(
            200,
            {
                "ok": True,
                "is_connected": True,
                "is_encrypted": reconnected_session_snapshot.is_encrypted,
                "is_server_unreachable": False,
                "offline_outbox_count": self._client.offline_outbox_count,
                "session": reconnected_session_snapshot.to_dictionary(),
            },
        )

    async def _handle_disconnect_request(self) -> HttpResponse:
        """Gracefully end the active Client Session and return the disconnected state."""
        async with self._session_transition_lock:
            await self._client.disconnect()
        return build_json_http_response(
            200,
            {
                "ok": True,
                "is_connected": False,
                "is_encrypted": False,
                "is_server_unreachable": False,
                "session": None,
                "offline_session": None,
                "offline_outbox_count": 0,
                "online_users": [],
                "global_room_messages": [],
                "direct_messages": {},
                "file_cards": [],
            },
        )

    def _handle_send_message_request(self, http_request: HttpRequest) -> HttpResponse:
        """Validate and dispatch a Global Room (`Stream 0`) or Direct Message (`Stream 1`)."""
        request_payload = self._decode_json_request_object(http_request.body_bytes)
        if request_payload is None:
            return build_json_http_response(
                400,
                {
                    "ok": False,
                    "error_code": "INVALID_REQUEST",
                    "message": "Request body must be a valid UTF-8 JSON object.",
                },
            )

        if not self._client.is_connected and not self._client.is_server_unreachable:
            return build_json_http_response(
                409,
                {
                    "ok": False,
                    "error_code": "NOT_CONNECTED",
                    "message": "Connect to a LanStream Server before sending messages.",
                },
            )

        raw_scope = request_payload.get("scope")
        if not isinstance(raw_scope, str):
            return build_json_http_response(
                400,
                {
                    "ok": False,
                    "error_code": "INVALID_MESSAGE_SCOPE",
                    "message": "Message scope must be 'global' or 'direct'.",
                },
            )
        try:
            parsed_scope = ChatScope(raw_scope)
        except ValueError:
            return build_json_http_response(
                400,
                {
                    "ok": False,
                    "error_code": "INVALID_MESSAGE_SCOPE",
                    "message": "Message scope must be 'global' or 'direct'.",
                },
            )

        raw_body = request_payload.get("body")
        if not isinstance(raw_body, str) or len(raw_body.strip()) == 0:
            return build_json_http_response(
                400,
                {
                    "ok": False,
                    "error_code": "EMPTY_MESSAGE_BODY",
                    "message": "Enter a non-empty message before sending.",
                },
            )
        if len(raw_body) > MAXIMUM_CHAT_MESSAGE_CHARACTER_COUNT:
            return build_json_http_response(
                400,
                {
                    "ok": False,
                    "error_code": "MESSAGE_TOO_LONG",
                    "message": (
                        "Message exceeds maximum length of "
                        f"{MAXIMUM_CHAT_MESSAGE_CHARACTER_COUNT} characters."
                    ),
                },
            )

        try:
            if parsed_scope == ChatScope.GLOBAL:
                dispatched_message = self._client.start_global_message(raw_body)
            else:
                raw_recipient = request_payload.get("recipient_username")
                if not isinstance(raw_recipient, str):
                    return build_json_http_response(
                        400,
                        {
                            "ok": False,
                            "error_code": "INVALID_RECIPIENT",
                            "message": "Select a valid recipient User for Direct Messages.",
                        },
                    )
                dispatched_message = self._client.start_direct_message(
                    raw_recipient.strip(),
                    raw_body,
                )
        except ValueError as validation_error:
            return build_json_http_response(
                400,
                {
                    "ok": False,
                    "error_code": "INVALID_MESSAGE_PARAMETERS",
                    "message": str(validation_error),
                },
            )
        except Exception as send_error:
            mapped_error_response = self._map_client_exception_to_http_response(
                send_error
            )
            if mapped_error_response is not None:
                return mapped_error_response
            raise

        return build_json_http_response(
            200,
            {
                "ok": True,
                "message": dispatched_message.to_dictionary(),
            },
        )

    async def _handle_discover_servers_request(self) -> HttpResponse:
        """Trigger UDP broadcast Server Discovery via the Client and return discovered endpoints."""
        try:
            discovered_servers = await self._client.discover_servers()
        except Exception as discovery_error:
            mapped_error_response = self._map_client_exception_to_http_response(
                discovery_error
            )
            if mapped_error_response is not None:
                return mapped_error_response
            if isinstance(discovery_error, OSError):
                return build_json_http_response(
                    503,
                    {
                        "ok": False,
                        "error_code": "SERVER_DISCOVERY_ERROR",
                        "message": "Unable to broadcast UDP Server Discovery probe on this network.",
                    },
                )
            raise

        serialized_servers = [
            discovered_server.to_dictionary()
            for discovered_server in discovered_servers
        ]
        return build_json_http_response(
            200,
            {
                "ok": True,
                "discovered_servers": serialized_servers,
                "discovered_count": len(serialized_servers),
            },
        )

    async def _handle_streaming_file_upload_request(
        self,
        *,
        event_loop: asyncio.AbstractEventLoop,
        client_http_socket: socket.socket,
        request_head: HttpRequestHead,
        initial_body_bytes: bytes,
    ) -> HttpResponse:
        """Stream an HTTP upload body to a staging file in 64 KiB chunks and start UDP upload."""
        remaining_body_bytes = request_head.content_length_bytes - len(initial_body_bytes)
        if not self._client.is_connected:
            await self._discard_small_request_body_quietly(
                event_loop=event_loop,
                client_http_socket=client_http_socket,
                remaining_bytes_count=remaining_body_bytes,
            )
            if self._client.is_server_unreachable:
                return build_json_http_response(
                    503,
                    {
                        "ok": False,
                        "error_code": "SERVER_UNREACHABLE",
                        "message": "Server unreachable — reconnect before uploading files.",
                    },
                )
            return build_json_http_response(
                409,
                {
                    "ok": False,
                    "error_code": "NOT_CONNECTED",
                    "message": "Connect to a LanStream Server before uploading files.",
                },
            )

        query_parameters = parse_qs(request_head.query_string, keep_blank_values=True)
        raw_filename_list = query_parameters.get("filename", [])
        raw_scope_list = query_parameters.get("scope", ["global"])
        raw_recipient_list = query_parameters.get("recipient_username", [])

        if not raw_filename_list or not raw_filename_list[0].strip():
            await self._discard_small_request_body_quietly(
                event_loop=event_loop,
                client_http_socket=client_http_socket,
                remaining_bytes_count=remaining_body_bytes,
            )
            return build_json_http_response(
                400,
                {
                    "ok": False,
                    "error_code": "INVALID_FILENAME",
                    "message": "Select a file with a valid filename to upload.",
                },
            )

        try:
            sanitized_filename = sanitize_transfer_filename(raw_filename_list[0])
            parsed_scope = ChatScope(raw_scope_list[0])
            validated_recipient: str | None = None
            if parsed_scope == ChatScope.DIRECT:
                if not raw_recipient_list or not raw_recipient_list[0].strip():
                    raise ValueError("Select a recipient User for Direct Message file uploads.")
                validated_recipient = validate_username(raw_recipient_list[0].strip())
        except ValueError as parameter_error:
            await self._discard_small_request_body_quietly(
                event_loop=event_loop,
                client_http_socket=client_http_socket,
                remaining_bytes_count=remaining_body_bytes,
            )
            return build_json_http_response(
                400,
                {
                    "ok": False,
                    "error_code": "INVALID_UPLOAD_PARAMETERS",
                    "message": str(parameter_error),
                },
            )

        staging_handle: BinaryIO | None = None
        staging_path: Path | None = None
        has_handed_off_staging_file = False
        try:
            staging_handle, staging_path = await asyncio.to_thread(
                _create_upload_staging_file_sync
            )
            if initial_body_bytes:
                await asyncio.to_thread(
                    _write_staging_bytes_sync,
                    staging_handle,
                    initial_body_bytes,
                )

            remaining_upload_bytes = remaining_body_bytes
            while remaining_upload_bytes > 0:
                read_size_bytes = min(
                    UI_BRIDGE_FILE_STREAM_CHUNK_SIZE_BYTES,
                    remaining_upload_bytes,
                )
                received_chunk = await asyncio.wait_for(
                    event_loop.sock_recv(client_http_socket, read_size_bytes),
                    timeout=UI_BRIDGE_UPLOAD_CHUNK_READ_TIMEOUT_SECONDS,
                )
                if not received_chunk:
                    raise HttpProtocolError(
                        "Unexpected EOF while streaming file upload body."
                    )
                await asyncio.to_thread(
                    _write_staging_bytes_sync,
                    staging_handle,
                    received_chunk,
                )
                remaining_upload_bytes -= len(received_chunk)

            await asyncio.to_thread(_flush_and_close_staging_sync, staging_handle)
            staging_handle = None

            started_file_card = await self._client.start_file_upload(
                staging_path,
                scope=parsed_scope,
                recipient_username=validated_recipient,
                display_filename=sanitized_filename,
                should_delete_source_after_upload=True,
            )
            has_handed_off_staging_file = True
        except ValueError as validation_error:
            return build_json_http_response(
                400,
                {
                    "ok": False,
                    "error_code": "INVALID_UPLOAD_PARAMETERS",
                    "message": str(validation_error),
                },
            )
        except Exception as upload_error:
            mapped_response = self._map_client_exception_to_http_response(upload_error)
            if mapped_response is not None:
                return mapped_response
            raise
        finally:
            if not has_handed_off_staging_file:
                await asyncio.to_thread(
                    _cleanup_staging_file_sync,
                    staging_handle,
                    staging_path,
                )

        return build_json_http_response(
            200,
            {
                "ok": True,
                "file_card": started_file_card.to_dictionary(),
            },
        )

    async def _handle_request_file_download(
        self,
        http_request: HttpRequest,
    ) -> HttpResponse:
        """Trigger an on-demand 1-to-1 Server -> Client UDP download for `file_id`."""
        request_payload = self._decode_json_request_object(http_request.body_bytes)
        if request_payload is None:
            return build_json_http_response(
                400,
                {
                    "ok": False,
                    "error_code": "INVALID_REQUEST",
                    "message": "Request body must be a valid UTF-8 JSON object.",
                },
            )

        if not self._client.is_connected:
            if self._client.is_server_unreachable:
                return build_json_http_response(
                    503,
                    {
                        "ok": False,
                        "error_code": "SERVER_UNREACHABLE",
                        "message": "Server unreachable — reconnect before downloading files.",
                    },
                )
            return build_json_http_response(
                409,
                {
                    "ok": False,
                    "error_code": "NOT_CONNECTED",
                    "message": "Connect to a LanStream Server before downloading files.",
                },
            )

        try:
            validated_file_id = validate_file_identifier(request_payload.get("file_id"))
        except ValueError:
            return build_json_http_response(
                400,
                {
                    "ok": False,
                    "error_code": "INVALID_FILE_ID",
                    "message": "Provide a valid file_id to download.",
                },
            )

        try:
            ready_file_card = await self._client.start_file_download(validated_file_id)
        except Exception as download_error:
            mapped_response = self._map_client_exception_to_http_response(download_error)
            if mapped_response is not None:
                return mapped_response
            raise

        return build_json_http_response(
            200,
            {
                "ok": True,
                "file_card": ready_file_card.to_dictionary(),
            },
        )

    async def _stream_verified_browser_download(
        self,
        *,
        event_loop: asyncio.AbstractEventLoop,
        client_http_socket: socket.socket,
        route_path: str,
    ) -> None:
        """Stream a SHA-256-verified local file to the browser in 64 KiB chunks."""
        candidate_file_id = route_path.removeprefix("/api/downloads/")
        if not candidate_file_id or "/" in candidate_file_id:
            not_found_response = build_json_http_response(
                404,
                {
                    "ok": False,
                    "error_code": "FILE_NOT_FOUND",
                    "message": "Verified local download not found.",
                },
            )
            await event_loop.sock_sendall(
                client_http_socket,
                serialize_http_response(not_found_response),
            )
            return

        verified_entry = self._client.get_verified_download_file(candidate_file_id)
        if verified_entry is None:
            not_found_response = build_json_http_response(
                404,
                {
                    "ok": False,
                    "error_code": "FILE_NOT_FOUND",
                    "message": "Verified local download not found.",
                },
            )
            await event_loop.sock_sendall(
                client_http_socket,
                serialize_http_response(not_found_response),
            )
            return

        display_filename, verified_file_path = verified_entry
        file_size_bytes = await asyncio.to_thread(
            lambda: verified_file_path.stat().st_size
        )
        header_bytes = build_binary_download_response_header_bytes(
            file_size_bytes=file_size_bytes,
            display_filename=display_filename,
        )
        await event_loop.sock_sendall(client_http_socket, header_bytes)

        input_handle = await asyncio.to_thread(verified_file_path.open, "rb")
        try:
            while True:
                chunk_bytes = await asyncio.to_thread(
                    input_handle.read,
                    UI_BRIDGE_FILE_STREAM_CHUNK_SIZE_BYTES,
                )
                if not chunk_bytes:
                    break
                await event_loop.sock_sendall(client_http_socket, chunk_bytes)
        finally:
            await asyncio.to_thread(input_handle.close)

    @staticmethod
    def _map_client_exception_to_http_response(
        client_error: Exception,
    ) -> HttpResponse | None:
        """Convert a structured Client error carrying error_code/error_message into JSON HTTP."""
        error_code = getattr(client_error, "error_code", None)
        error_message = getattr(client_error, "error_message", None)
        if isinstance(error_code, str) and isinstance(error_message, str):
            status_code = CLIENT_ERROR_HTTP_STATUS_TABLE.get(error_code, 400)
            return build_json_http_response(
                status_code,
                {
                    "ok": False,
                    "error_code": error_code,
                    "message": error_message,
                },
            )
        return None

    def _load_static_asset_response(
        self,
        asset_filename: str,
        content_type: str,
    ) -> HttpResponse:
        """Read an allowlisted static Web UI asset file from disk."""
        asset_file_path = self._assets_directory / asset_filename
        if not asset_file_path.is_file():
            return build_json_http_response(
                404,
                {
                    "ok": False,
                    "error_code": "ASSET_NOT_FOUND",
                    "message": f"Static asset not found: {asset_filename}",
                },
            )
        return HttpResponse(
            status_code=200,
            content_type=content_type,
            body_bytes=asset_file_path.read_bytes(),
        )

    async def _stream_sse_events(
        self,
        event_loop: asyncio.AbstractEventLoop,
        client_http_socket: socket.socket,
    ) -> None:
        """Stream real-time Client Session, presence, and chat events over raw HTTP/1.1 SSE."""
        subscriber_queue = self._client.subscribe_client_events()
        browser_disconnect_task: asyncio.Task[bytes] | None = None
        next_event_task: asyncio.Task[UiBridgeSessionEventProtocol] | None = None
        try:
            initial_state_snapshot = self.build_state_snapshot_dictionary()
            initial_event_identifier = self._allocate_sse_event_identifier()
            initial_sse_bytes = (
                build_sse_stream_response_header_bytes()
                + format_sse_event_bytes(
                    "state_snapshot",
                    initial_state_snapshot,
                    event_identifier=initial_event_identifier,
                )
            )
            await event_loop.sock_sendall(client_http_socket, initial_sse_bytes)

            browser_disconnect_task = event_loop.create_task(
                event_loop.sock_recv(client_http_socket, 1)
            )
            while self._is_running:
                next_event_task = event_loop.create_task(subscriber_queue.get())
                completed_tasks, _ = await asyncio.wait(
                    {next_event_task, browser_disconnect_task},
                    timeout=self._sse_keepalive_interval_seconds,
                    return_when=asyncio.FIRST_COMPLETED,
                )

                if not completed_tasks:
                    next_event_task.cancel()
                    await asyncio.gather(next_event_task, return_exceptions=True)
                    next_event_task = None
                    await event_loop.sock_sendall(
                        client_http_socket,
                        format_sse_keepalive_comment_bytes(),
                    )
                    continue

                if browser_disconnect_task in completed_tasks:
                    next_event_task.cancel()
                    await asyncio.gather(next_event_task, return_exceptions=True)
                    next_event_task = None
                    try:
                        received_browser_bytes = browser_disconnect_task.result()
                    except OSError:
                        break
                    if not received_browser_bytes:
                        break
                    browser_disconnect_task = event_loop.create_task(
                        event_loop.sock_recv(client_http_socket, 1)
                    )
                    continue

                client_session_event = next_event_task.result()
                next_event_task = None
                event_identifier = self._allocate_sse_event_identifier()
                encoded_event_bytes = format_sse_event_bytes(
                    client_session_event.event_type,
                    client_session_event.payload,
                    event_identifier=event_identifier,
                )
                await event_loop.sock_sendall(client_http_socket, encoded_event_bytes)
        finally:
            if next_event_task is not None:
                next_event_task.cancel()
                await asyncio.gather(next_event_task, return_exceptions=True)
            if browser_disconnect_task is not None:
                browser_disconnect_task.cancel()
                await asyncio.gather(browser_disconnect_task, return_exceptions=True)
            self._client.unsubscribe_client_events(subscriber_queue)

    def _allocate_sse_event_identifier(self) -> int:
        """Return a monotonically increasing numeric SSE event id."""
        allocated_identifier = self._next_sse_event_identifier
        self._next_sse_event_identifier += 1
        return allocated_identifier

    @staticmethod
    def _build_method_not_allowed_response(
        *,
        allowed_method: str,
        route_path: str,
    ) -> HttpResponse:
        """Build a standardized 405 Method Not Allowed JSON response."""
        return build_json_http_response(
            405,
            {
                "ok": False,
                "error_code": "METHOD_NOT_ALLOWED",
                "message": f"Use {allowed_method} for {route_path}.",
            },
            extra_headers={"Allow": allowed_method},
        )

    @staticmethod
    def _decode_json_request_object(raw_body_bytes: bytes) -> dict[str, object] | None:
        """Decode raw_body_bytes as a UTF-8 JSON object, or return None when malformed."""
        if not raw_body_bytes:
            return None
        try:
            decoded_value = json.loads(raw_body_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        if not isinstance(decoded_value, dict):
            return None
        return decoded_value

    @staticmethod
    def _extract_server_endpoint(
        request_payload: dict[str, object],
    ) -> tuple[str, int] | None:
        """Extract and validate (server_host, server_control_plane_port) from Host:Port text."""
        raw_server_address = request_payload.get("server_address")
        if not isinstance(raw_server_address, str):
            return None
        trimmed_address = raw_server_address.strip()
        host_part, colon_separator, port_part = trimmed_address.rpartition(":")
        if not colon_separator or not host_part.strip() or not port_part.strip():
            return None
        server_host = host_part.strip()
        if any(character.isspace() for character in server_host):
            return None
        try:
            parsed_port = int(port_part.strip())
        except ValueError:
            return None
        if not (MINIMUM_VALID_NETWORK_PORT <= parsed_port <= MAXIMUM_VALID_NETWORK_PORT):
            return None
        return server_host, parsed_port

    @staticmethod
    def _close_socket_quietly(target_socket: socket.socket) -> None:
        """Close a raw socket while ignoring already-closed OS errors."""
        try:
            target_socket.close()
        except OSError:
            pass
