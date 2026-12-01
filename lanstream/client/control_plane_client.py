"""Explicit raw-socket asyncio Client Control Plane and UDP Data Plane Session manager."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
import socket
from types import TracebackType
import uuid

from lanstream.client.chat_history_store import (
    ClientChatHistoryStore,
    ClientChatMessage,
    ClientFileCard,
)
from lanstream.client.file_transfer_manager import (
    ClientFileTransferManager,
    CompletedFileDownload,
)
from lanstream.client.server_discovery import (
    DEFAULT_SERVER_DISCOVERY_TIMEOUT_SECONDS,
    DiscoveredServerEndpoint,
    discover_lan_servers,
)
from lanstream.protocol import (
    DEFAULT_SERVER_DISCOVERY_BROADCAST_ADDRESS,
    DEFAULT_SERVER_DISCOVERY_PORT,
    DIRECT_MESSAGE_STREAM_ID,
    GLOBAL_ROOM_STREAM_ID,
    MAXIMUM_CHAT_MESSAGE_CHARACTER_COUNT,
    PROTOCOL_VERSION,
    STANDARD_CONTROL_PLANE_ERROR_MESSAGES,
    ChatMessageRecord,
    ChatScope,
    ControlPlaneErrorCode,
    ControlPlaneFrameBuffer,
    ControlPlaneMessageType,
    DataPlanePacketError,
    DisconnectReason,
    DownloadReadyRecord,
    FileCardRecord,
    MessageDeliveryState,
    OnlineUserPresence,
    ProtocolFrameError,
    RawControlPlaneFrame,
    RegistrationStatus,
    StreamResetRecord,
    decode_control_plane_frame_payload,
    encode_encrypted_control_plane_frame,
    encode_plaintext_control_plane_frame,
    validate_disconnect_payload,
    validate_username,
    validate_wire_port_number,
    validate_wire_protocol_version,
)
from lanstream.security import (
    AesGcmSessionCipher,
    CryptographicVerificationError,
    EphemeralX25519Handshake,
)
from lanstream.transport import (
    DataPlaneSessionLink,
    DeliveredFileStreamSegment,
    DeliveredStreamMessage,
    disable_windows_udp_connection_reset,
)

CLIENT_SOCKET_READ_CHUNK_SIZE_BYTES: int = 16_384
CLIENT_UDP_RECEIVE_BUFFER_BYTES: int = 65_535
DEFAULT_CONNECT_TIMEOUT_SECONDS: float = 5.0
DEFAULT_MESSAGE_DELIVERY_TIMEOUT_SECONDS: float = 5.0
DEFAULT_FILE_TRANSFER_TIMEOUT_SECONDS: float = 30.0
DEFAULT_CLIENT_DOWNLOAD_DIRECTORY: Path = Path("downloads")


def _format_utc_timestamp_iso() -> str:
    """Return the current UTC timestamp formatted as ISO-8601 `YYYY-MM-DDTHH:MM:SSZ`."""
    return datetime.now(tz=UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class ClientControlPlaneError(Exception):
    """Raised when the Client encounters a Control Plane transport, framing, or security error."""

    def __init__(
        self,
        error_message: str,
        *,
        error_code: str = "CONTROL_PLANE_ERROR",
    ) -> None:
        """Record the machine-readable error_code and user-facing error_message."""
        super().__init__(error_message)
        self.error_code: str = error_code
        self.error_message: str = error_message


class ServerUnreachableError(ClientControlPlaneError):
    """Raised when the Client cannot establish or complete a handshake with the Server."""

    def __init__(self, error_message: str) -> None:
        """Record an unreachable Server error with error_code SERVER_UNREACHABLE."""
        super().__init__(error_message, error_code="SERVER_UNREACHABLE")


class ClientAuthenticationError(ClientControlPlaneError):
    """Raised when the Server rejects authentication with a structured Control Plane ERROR."""

    def __init__(self, error_code: str, error_message: str) -> None:
        """Record both the standardized error_code and user-facing error_message."""
        super().__init__(error_message, error_code=error_code)


@dataclass(frozen=True)
class ClientSessionSnapshot:
    """Immutable snapshot of an authenticated Client Session and bound endpoints."""

    is_authenticated: bool
    is_encrypted: bool
    session_id: int
    username: str
    registration_status: RegistrationStatus
    session_key_fingerprint: str
    server_host: str
    server_control_plane_port: int
    server_data_plane_udp_port: int
    local_ip_address: str
    local_control_plane_tcp_port: int
    local_data_plane_udp_port: int

    def to_dictionary(self) -> dict[str, object]:
        """Serialize this ClientSessionSnapshot into a JSON-compatible dictionary."""
        return {
            "session_id": self.session_id,
            "username": self.username,
            "registration_status": str(self.registration_status),
            "session_key_fingerprint": self.session_key_fingerprint,
            "server_host": self.server_host,
            "server_control_plane_port": self.server_control_plane_port,
            "server_data_plane_udp_port": self.server_data_plane_udp_port,
            "local_ip_address": self.local_ip_address,
            "local_control_plane_tcp_port": self.local_control_plane_tcp_port,
            "local_data_plane_udp_port": self.local_data_plane_udp_port,
        }


@dataclass(frozen=True)
class ClientSessionEvent:
    """Real-time Session lifecycle, presence, or chat event emitted by LanStreamClient."""

    event_type: str
    payload: dict[str, object]


class LanStreamClient:
    """Client runtime managing raw TCP Control Plane and reliable UDP Data Plane state."""

    def __init__(
        self,
        *,
        control_plane_socket: socket.socket | None = None,
        data_plane_udp_socket: socket.socket | None = None,
        connect_timeout_seconds: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
        server_discovery_port: int = DEFAULT_SERVER_DISCOVERY_PORT,
        server_discovery_broadcast_address: str = DEFAULT_SERVER_DISCOVERY_BROADCAST_ADDRESS,
        server_discovery_timeout_seconds: float = DEFAULT_SERVER_DISCOVERY_TIMEOUT_SECONDS,
        download_directory: Path = DEFAULT_CLIENT_DOWNLOAD_DIRECTORY,
    ) -> None:
        """Initialize a Client with optional raw TCP/UDP socket dependency injection."""
        self._injected_control_plane_socket: socket.socket | None = control_plane_socket
        self._injected_data_plane_udp_socket: socket.socket | None = data_plane_udp_socket
        self._should_close_control_plane_socket: bool = control_plane_socket is None
        self._should_close_data_plane_udp_socket: bool = data_plane_udp_socket is None
        self._connect_timeout_seconds: float = connect_timeout_seconds
        self._server_discovery_port: int = server_discovery_port
        self._server_discovery_broadcast_address: str = server_discovery_broadcast_address
        self._server_discovery_timeout_seconds: float = server_discovery_timeout_seconds
        self._download_directory: Path = download_directory

        self._control_plane_socket: socket.socket | None = None
        self._data_plane_udp_socket: socket.socket | None = None
        self._data_plane_link: DataPlaneSessionLink | None = None
        self._session_cipher: AesGcmSessionCipher | None = None
        self._session_snapshot: ClientSessionSnapshot | None = None
        self._online_users: tuple[OnlineUserPresence, ...] = ()
        self._chat_history_store: ClientChatHistoryStore = ClientChatHistoryStore()
        self._file_transfer_manager: ClientFileTransferManager = (
            ClientFileTransferManager(
                history_store=self._chat_history_store,
                publish_event=self._publish_client_event,
                download_directory=download_directory,
            )
        )
        self._outbound_delivery_futures: dict[str, asyncio.Future[None]] = {}
        self._download_request_lock: asyncio.Lock = asyncio.Lock()

        self._frame_buffer: ControlPlaneFrameBuffer = ControlPlaneFrameBuffer()
        self._send_lock: asyncio.Lock = asyncio.Lock()
        self._receive_loop_task: asyncio.Task[None] | None = None
        self._udp_receive_loop_task: asyncio.Task[None] | None = None
        self._presence_queues: set[asyncio.Queue[tuple[OnlineUserPresence, ...]]] = set()
        self._incoming_message_queues: set[asyncio.Queue[ClientChatMessage]] = set()
        self._file_card_queues: set[asyncio.Queue[ClientFileCard]] = set()
        self._event_queues: set[asyncio.Queue[ClientSessionEvent]] = set()
        self._is_connected: bool = False

    @property
    def is_connected(self) -> bool:
        """Return True when this Client currently holds an active authenticated Session."""
        return self._is_connected

    @property
    def session_snapshot(self) -> ClientSessionSnapshot | None:
        """Return the active ClientSessionSnapshot or None when disconnected."""
        return self._session_snapshot

    @property
    def online_users(self) -> tuple[OnlineUserPresence, ...]:
        """Return the most recent online Users list received via PRESENCE_UPDATE."""
        return self._online_users

    @property
    def global_room_messages(self) -> tuple[ClientChatMessage, ...]:
        """Return an ordered snapshot of Global Room messages in this Session."""
        return self._chat_history_store.global_room_messages

    @property
    def direct_messages_by_username(self) -> dict[str, tuple[ClientChatMessage, ...]]:
        """Return an ordered snapshot of Direct Message threads keyed by other username."""
        return self._chat_history_store.direct_messages_by_username

    @property
    def file_cards(self) -> tuple[ClientFileCard, ...]:
        """Return an ordered snapshot of File Cards visible in this Session."""
        return self._chat_history_store.file_cards

    @property
    def download_directory(self) -> Path:
        """Return the local directory storing SHA-256-verified downloaded files."""
        return self._download_directory

    def get_verified_download_file(self, file_id: str) -> tuple[str, Path] | None:
        """Return `(filename, verified_file_path)` when file_id has been downloaded and verified."""
        return self._file_transfer_manager.get_verified_download_file(file_id)

    def subscribe_file_cards(self) -> asyncio.Queue[ClientFileCard]:
        """Create and register an asyncio.Queue receiving live FILE_CARD_NOTIFY cards."""
        subscriber_queue: asyncio.Queue[ClientFileCard] = asyncio.Queue()
        self._file_card_queues.add(subscriber_queue)
        return subscriber_queue

    def subscribe_presence_updates(self) -> asyncio.Queue[tuple[OnlineUserPresence, ...]]:
        """Create and register an asyncio.Queue receiving live PRESENCE_UPDATE snapshots."""
        subscriber_queue: asyncio.Queue[tuple[OnlineUserPresence, ...]] = asyncio.Queue()
        self._presence_queues.add(subscriber_queue)
        if self._online_users:
            subscriber_queue.put_nowait(self._online_users)
        return subscriber_queue

    def subscribe_incoming_messages(self) -> asyncio.Queue[ClientChatMessage]:
        """Create and register an asyncio.Queue receiving live inbound UDP chat messages."""
        subscriber_queue: asyncio.Queue[ClientChatMessage] = asyncio.Queue()
        self._incoming_message_queues.add(subscriber_queue)
        return subscriber_queue

    def subscribe_client_events(self) -> asyncio.Queue[ClientSessionEvent]:
        """Create and register an asyncio.Queue receiving live ClientSessionEvent updates."""
        subscriber_queue: asyncio.Queue[ClientSessionEvent] = asyncio.Queue()
        self._event_queues.add(subscriber_queue)
        return subscriber_queue

    def unsubscribe_client_events(
        self,
        subscriber_queue: asyncio.Queue[ClientSessionEvent],
    ) -> None:
        """Remove a previously registered ClientSessionEvent subscriber queue."""
        self._event_queues.discard(subscriber_queue)

    def _publish_client_event(
        self,
        event_type: str,
        payload: dict[str, object],
    ) -> None:
        """Broadcast a ClientSessionEvent to all registered event subscribers."""
        published_event = ClientSessionEvent(event_type=event_type, payload=payload)
        for subscriber_queue in list(self._event_queues):
            subscriber_queue.put_nowait(published_event)

    @staticmethod
    def _build_disconnected_event_payload(disconnect_reason: str) -> dict[str, object]:
        """Construct the standardized session_disconnected event payload."""
        return {
            "reason": disconnect_reason,
            "is_connected": False,
            "is_encrypted": False,
            "session": None,
            "online_users": [],
            "global_room_messages": [],
            "direct_messages": {},
            "file_cards": [],
        }

    async def __aenter__(self) -> LanStreamClient:
        """Enter async context management for automatic Session cleanup."""
        return self

    async def __aexit__(
        self,
        exception_type: type[BaseException] | None,
        exception_value: BaseException | None,
        traceback_object: TracebackType | None,
    ) -> None:
        """Disconnect cleanly when leaving an async context."""
        await self.disconnect()

    async def discover_servers(
        self,
        *,
        discovery_port: int | None = None,
        timeout_seconds: float | None = None,
        broadcast_address: str | None = None,
    ) -> tuple[DiscoveredServerEndpoint, ...]:
        """Broadcast a raw UDP Server Discovery probe and return any discovered Servers."""
        return await discover_lan_servers(
            discovery_port=(
                discovery_port
                if discovery_port is not None
                else self._server_discovery_port
            ),
            timeout_seconds=(
                timeout_seconds
                if timeout_seconds is not None
                else self._server_discovery_timeout_seconds
            ),
            broadcast_address=(
                broadcast_address
                if broadcast_address is not None
                else self._server_discovery_broadcast_address
            ),
        )

    async def connect_and_authenticate(
        self,
        server_host: str,
        server_control_plane_port: int,
        username: str,
        password: str,
    ) -> ClientSessionSnapshot:
        """Connect raw TCP/UDP sockets, complete X25519 handshake, and authenticate the User."""
        if self._is_connected:
            raise ClientControlPlaneError("Client already holds an active Session.")

        event_loop = asyncio.get_running_loop()
        self._frame_buffer = ControlPlaneFrameBuffer()
        self._online_users = ()
        self._clear_conversation_history()
        self._file_transfer_manager.reset_for_new_session()

        control_plane_socket = self._prepare_control_plane_socket()
        self._control_plane_socket = control_plane_socket

        try:
            try:
                await asyncio.wait_for(
                    event_loop.sock_connect(
                        control_plane_socket,
                        (server_host, server_control_plane_port),
                    ),
                    timeout=self._connect_timeout_seconds,
                )
            except (
                ConnectionRefusedError,
                TimeoutError,
                socket.gaierror,
                OSError,
            ) as connect_error:
                raise ServerUnreachableError(
                    f"Unable to reach Server at {server_host}:{server_control_plane_port}."
                ) from connect_error

            local_socket_address = control_plane_socket.getsockname()
            local_ip_address = str(local_socket_address[0])
            local_control_plane_tcp_port = int(local_socket_address[1])
            resolved_server_ip_address = str(control_plane_socket.getpeername()[0])

            data_plane_udp_socket = self._prepare_data_plane_udp_socket(local_ip_address)
            self._data_plane_udp_socket = data_plane_udp_socket
            local_data_plane_udp_port = int(data_plane_udp_socket.getsockname()[1])

            try:
                session_cipher, server_data_plane_udp_port = await asyncio.wait_for(
                    self._perform_client_handshake(
                        event_loop=event_loop,
                        control_plane_socket=control_plane_socket,
                    ),
                    timeout=self._connect_timeout_seconds,
                )
            except TimeoutError as handshake_timeout_error:
                raise ServerUnreachableError(
                    "Timed out waiting for Server handshake at "
                    f"{server_host}:{server_control_plane_port}."
                ) from handshake_timeout_error
            self._session_cipher = session_cipher

            auth_request_bytes = encode_encrypted_control_plane_frame(
                message_type=ControlPlaneMessageType.AUTH_REQUEST,
                payload_dictionary={
                    "username": username,
                    "password": password,
                    "client_data_plane_udp_port": local_data_plane_udp_port,
                },
                session_cipher=session_cipher,
            )
            await asyncio.wait_for(
                event_loop.sock_sendall(control_plane_socket, auth_request_bytes),
                timeout=self._connect_timeout_seconds,
            )

            try:
                raw_response_frame = await asyncio.wait_for(
                    self._read_next_raw_frame(
                        event_loop=event_loop,
                        control_plane_socket=control_plane_socket,
                    ),
                    timeout=self._connect_timeout_seconds,
                )
                if raw_response_frame is None:
                    raise ClientControlPlaneError(
                        "Server closed Control Plane connection before AUTH_RESPONSE."
                    )
                response_payload = decode_control_plane_frame_payload(
                    raw_frame=raw_response_frame,
                    session_cipher=session_cipher,
                )
            except TimeoutError as authentication_timeout_error:
                raise ServerUnreachableError(
                    "Timed out waiting for Server authentication response at "
                    f"{server_host}:{server_control_plane_port}."
                ) from authentication_timeout_error
            except ProtocolFrameError as frame_error:
                await self._send_protocol_error_quietly(event_loop, control_plane_socket)
                raise ClientControlPlaneError(str(frame_error)) from frame_error
            except CryptographicVerificationError as verification_error:
                raise ClientControlPlaneError(str(verification_error)) from verification_error

            self._raise_if_error_frame(raw_response_frame, response_payload)
            if raw_response_frame.header.message_type != ControlPlaneMessageType.AUTH_RESPONSE:
                await self._send_protocol_error_quietly(event_loop, control_plane_socket)
                raise ClientControlPlaneError(
                    f"Unexpected Control Plane frame {raw_response_frame.header.message_type.name}."
                )

            snapshot = self._parse_auth_response_snapshot(
                response_payload=response_payload,
                session_cipher=session_cipher,
                server_host=server_host,
                server_control_plane_port=server_control_plane_port,
                server_data_plane_udp_port=server_data_plane_udp_port,
                local_ip_address=local_ip_address,
                local_control_plane_tcp_port=local_control_plane_tcp_port,
                local_data_plane_udp_port=local_data_plane_udp_port,
            )

            data_plane_link = DataPlaneSessionLink(
                session_id=snapshot.session_id,
                session_cipher=session_cipher,
                udp_socket=data_plane_udp_socket,
                remote_udp_address=(
                    resolved_server_ip_address,
                    server_data_plane_udp_port,
                ),
                on_message_delivered=self._handle_delivered_data_plane_message,
                on_file_stream_segment=self._handle_delivered_file_stream_segment,
                on_stream_reset=self._handle_inbound_stream_reset,
            )
            await data_plane_link.start()
            self._data_plane_link = data_plane_link
            self._session_snapshot = snapshot
            self._is_connected = True
            self._publish_client_event(
                "session_connected",
                {
                    "is_connected": True,
                    "is_encrypted": snapshot.is_encrypted,
                    "session": snapshot.to_dictionary(),
                },
            )
            self._udp_receive_loop_task = event_loop.create_task(
                self._run_data_plane_receive_loop()
            )
            self._receive_loop_task = event_loop.create_task(
                self._run_control_plane_receive_loop()
            )
            return snapshot
        except BaseException:
            if self._data_plane_link is not None:
                await self._data_plane_link.stop()
                self._data_plane_link = None
            self._reset_session_resources()
            raise

    def start_global_message(self, body: str) -> ClientChatMessage:
        """Dispatch a Global Room chat message on UDP Stream 0 and return its initial state."""
        return self._start_outbound_chat_message(
            scope=ChatScope.GLOBAL,
            recipient_username=None,
            body=body,
        )

    def start_direct_message(
        self,
        recipient_username: str,
        body: str,
    ) -> ClientChatMessage:
        """Dispatch a private Direct Message on UDP Stream 1 and return its initial state."""
        return self._start_outbound_chat_message(
            scope=ChatScope.DIRECT,
            recipient_username=recipient_username,
            body=body,
        )

    async def send_global_message(
        self,
        body: str,
        *,
        timeout_seconds: float = DEFAULT_MESSAGE_DELIVERY_TIMEOUT_SECONDS,
    ) -> ClientChatMessage:
        """Send a Global Room message on Stream 0 and await Server UDP acknowledgment."""
        dispatched_message = self.start_global_message(body)
        return await self._await_message_delivery(
            dispatched_message=dispatched_message,
            timeout_seconds=timeout_seconds,
        )

    async def send_direct_message(
        self,
        recipient_username: str,
        body: str,
        *,
        timeout_seconds: float = DEFAULT_MESSAGE_DELIVERY_TIMEOUT_SECONDS,
    ) -> ClientChatMessage:
        """Send a private Direct Message on Stream 1 and await Server UDP acknowledgment."""
        dispatched_message = self.start_direct_message(recipient_username, body)
        return await self._await_message_delivery(
            dispatched_message=dispatched_message,
            timeout_seconds=timeout_seconds,
        )

    async def start_file_upload(
        self,
        source_file_path: Path,
        *,
        scope: ChatScope = ChatScope.GLOBAL,
        recipient_username: str | None = None,
        display_filename: str | None = None,
        should_delete_source_after_upload: bool = False,
    ) -> ClientFileCard:
        """Start streaming a file 1-to-1 on a dedicated even UDP Stream (`>= 2`) without RAM buffering."""
        initial_card, _ = await self._initiate_file_upload(
            source_file_path=source_file_path,
            scope=scope,
            recipient_username=recipient_username,
            display_filename=display_filename,
            should_delete_source_after_upload=should_delete_source_after_upload,
        )
        return initial_card

    async def upload_file(
        self,
        source_file_path: Path,
        *,
        scope: ChatScope = ChatScope.GLOBAL,
        recipient_username: str | None = None,
        display_filename: str | None = None,
        timeout_seconds: float = DEFAULT_FILE_TRANSFER_TIMEOUT_SECONDS,
    ) -> ClientFileCard:
        """Stream source_file_path to the Server and await the committed FILE_CARD_NOTIFY record."""
        _, completion_future = await self._initiate_file_upload(
            source_file_path=source_file_path,
            scope=scope,
            recipient_username=recipient_username,
            display_filename=display_filename,
            should_delete_source_after_upload=False,
        )
        return await asyncio.wait_for(
            asyncio.shield(completion_future),
            timeout=timeout_seconds,
        )

    async def _initiate_file_upload(
        self,
        *,
        source_file_path: Path,
        scope: ChatScope,
        recipient_username: str | None,
        display_filename: str | None,
        should_delete_source_after_upload: bool,
    ) -> tuple[ClientFileCard, asyncio.Future[ClientFileCard]]:
        """Validate Session state and delegate streaming upload startup to ClientFileTransferManager."""
        if (
            not self._is_connected
            or self._session_snapshot is None
            or self._data_plane_link is None
        ):
            raise ClientControlPlaneError(
                "Connect to a LanStream Server before uploading files.",
                error_code="NOT_CONNECTED",
            )
        return await self._file_transfer_manager.start_file_upload(
            source_file_path=source_file_path,
            sender_username=self._session_snapshot.username,
            data_plane_link=self._data_plane_link,
            scope=scope,
            recipient_username=recipient_username,
            display_filename=display_filename,
            should_delete_source_after_upload=should_delete_source_after_upload,
        )

    async def start_file_download(
        self,
        file_id: str,
        *,
        ready_timeout_seconds: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
    ) -> ClientFileCard:
        """Send `REQUEST_FILE_DOWNLOAD`, await `DOWNLOAD_READY`, and stream UDP chunks to disk."""
        ready_card, _ = await self._initiate_file_download(
            file_id=file_id,
            ready_timeout_seconds=ready_timeout_seconds,
        )
        return ready_card

    async def download_file(
        self,
        file_id: str,
        *,
        timeout_seconds: float = DEFAULT_FILE_TRANSFER_TIMEOUT_SECONDS,
    ) -> CompletedFileDownload:
        """Download file_id on demand, verify SHA-256 on `.part`, and return CompletedFileDownload."""
        _, completion_future = await self._initiate_file_download(
            file_id=file_id,
            ready_timeout_seconds=min(timeout_seconds, DEFAULT_CONNECT_TIMEOUT_SECONDS),
        )
        return await asyncio.wait_for(
            asyncio.shield(completion_future),
            timeout=timeout_seconds,
        )

    async def _initiate_file_download(
        self,
        *,
        file_id: str,
        ready_timeout_seconds: float,
    ) -> tuple[ClientFileCard, asyncio.Future[CompletedFileDownload]]:
        """Send `REQUEST_FILE_DOWNLOAD` under lock and await `DOWNLOAD_READY` or `FILE_NOT_FOUND`."""
        if (
            not self._is_connected
            or self._control_plane_socket is None
            or self._session_cipher is None
        ):
            raise ClientControlPlaneError(
                "Connect to a LanStream Server before downloading files.",
                error_code="NOT_CONNECTED",
            )

        event_loop = asyncio.get_running_loop()
        async with self._download_request_lock:
            if (
                not self._is_connected
                or self._control_plane_socket is None
                or self._session_cipher is None
            ):
                raise ClientControlPlaneError(
                    "Connect to a LanStream Server before downloading files.",
                    error_code="NOT_CONNECTED",
                )
            validated_file_id, ready_future, completion_future = (
                self._file_transfer_manager.prepare_download_request(file_id)
            )
            request_frame_bytes = encode_encrypted_control_plane_frame(
                message_type=ControlPlaneMessageType.REQUEST_FILE_DOWNLOAD,
                payload_dictionary={"file_id": validated_file_id},
                session_cipher=self._session_cipher,
            )
            async with self._send_lock:
                await asyncio.wait_for(
                    event_loop.sock_sendall(
                        self._control_plane_socket,
                        request_frame_bytes,
                    ),
                    timeout=ready_timeout_seconds,
                )
            ready_card = await asyncio.wait_for(
                asyncio.shield(ready_future),
                timeout=ready_timeout_seconds,
            )
            return ready_card, completion_future

    async def disconnect(self) -> None:
        """Gracefully send DISCONNECT and close the Client's TCP and UDP sockets."""
        has_active_connection = self._is_connected
        self._is_connected = False

        if (
            has_active_connection
            and self._control_plane_socket is not None
            and self._session_cipher is not None
        ):
            event_loop = asyncio.get_running_loop()
            disconnect_frame_bytes = encode_encrypted_control_plane_frame(
                message_type=ControlPlaneMessageType.DISCONNECT,
                payload_dictionary={"reason": str(DisconnectReason.USER_REQUESTED)},
                session_cipher=self._session_cipher,
            )
            async with self._send_lock:
                try:
                    await event_loop.sock_sendall(
                        self._control_plane_socket,
                        disconnect_frame_bytes,
                    )
                except OSError:
                    pass

        if self._receive_loop_task is not None:
            self._receive_loop_task.cancel()
            await asyncio.gather(self._receive_loop_task, return_exceptions=True)
            self._receive_loop_task = None

        await self._stop_data_plane_runtime()
        self._reset_session_resources()
        self._clear_conversation_history()
        if has_active_connection:
            self._publish_client_event(
                "session_disconnected",
                self._build_disconnected_event_payload(str(DisconnectReason.USER_REQUESTED)),
            )

    def _start_outbound_chat_message(
        self,
        *,
        scope: ChatScope,
        recipient_username: str | None,
        body: str,
    ) -> ClientChatMessage:
        """Validate, store, publish, and enqueue an outbound Stream 0 or Stream 1 message."""
        if (
            not self._is_connected
            or self._session_snapshot is None
            or self._data_plane_link is None
        ):
            raise ClientControlPlaneError(
                "Connect to a LanStream Server before sending messages.",
                error_code="NOT_CONNECTED",
            )
        if not isinstance(body, str) or len(body.strip()) == 0:
            raise ValueError("Chat message body must be a non-empty string.")
        if len(body) > MAXIMUM_CHAT_MESSAGE_CHARACTER_COUNT:
            raise ValueError(
                f"Chat message exceeds {MAXIMUM_CHAT_MESSAGE_CHARACTER_COUNT} characters."
            )

        validated_recipient: str | None = None
        target_stream_id = GLOBAL_ROOM_STREAM_ID
        if scope == ChatScope.DIRECT:
            if not isinstance(recipient_username, str):
                raise ValueError("Direct Message requires a recipient username.")
            validated_recipient = validate_username(recipient_username.strip())
            if validated_recipient == self._session_snapshot.username:
                raise ValueError("Direct Messages must target another User.")
            target_stream_id = DIRECT_MESSAGE_STREAM_ID

        wire_record = ChatMessageRecord(
            message_id=str(uuid.uuid4()),
            sender_username=self._session_snapshot.username,
            scope=scope,
            body=body,
            sent_at_iso=_format_utc_timestamp_iso(),
            recipient_username=validated_recipient,
        )
        initial_client_message = ClientChatMessage.from_wire_record(
            wire_record,
            delivery_state=MessageDeliveryState.SENDING,
        )
        self._chat_history_store.store_message(
            initial_client_message,
            local_username=self._session_snapshot.username,
        )
        self._publish_client_event(
            "chat_message",
            {"message": initial_client_message.to_dictionary()},
        )

        delivery_future = self._data_plane_link.enqueue_reliable_message(
            stream_id=target_stream_id,
            payload_bytes=wire_record.to_wire_json_bytes(),
        )
        self._outbound_delivery_futures[wire_record.message_id] = delivery_future
        delivery_future.add_done_callback(
            lambda completed_future, tracked_id=wire_record.message_id: (
                self._handle_outbound_delivery_completion(
                    tracked_id,
                    completed_future,
                )
            )
        )
        return initial_client_message

    async def _await_message_delivery(
        self,
        *,
        dispatched_message: ClientChatMessage,
        timeout_seconds: float,
    ) -> ClientChatMessage:
        """Await UDP acknowledgment completion and return the updated message record."""
        delivery_future = self._outbound_delivery_futures.get(
            dispatched_message.message_id
        )
        if delivery_future is not None:
            await asyncio.wait_for(
                asyncio.shield(delivery_future),
                timeout=timeout_seconds,
            )
        updated_message = self._chat_history_store.lookup_message(
            dispatched_message.message_id
        )
        if updated_message is not None:
            return updated_message
        return dispatched_message.with_delivery_state(MessageDeliveryState.DELIVERED)

    def _handle_outbound_delivery_completion(
        self,
        message_id: str,
        completed_future: asyncio.Future[None],
    ) -> None:
        """Transition an acknowledged outbound message from `sending` to `delivered`."""
        self._outbound_delivery_futures.pop(message_id, None)
        if completed_future.cancelled() or completed_future.exception() is not None:
            return

        updated_message = self._chat_history_store.update_delivery_state(
            message_id=message_id,
            delivery_state=MessageDeliveryState.DELIVERED,
        )
        if updated_message is not None:
            self._publish_client_event(
                "message_delivery",
                {
                    "message_id": updated_message.message_id,
                    "scope": str(updated_message.scope),
                    "recipient_username": updated_message.recipient_username,
                    "delivery_state": str(updated_message.delivery_state),
                },
            )

    def _handle_delivered_data_plane_message(
        self,
        delivered_message: DeliveredStreamMessage,
    ) -> None:
        """Parse an inbound UDP Stream 0 or Stream 1 message and notify subscribers."""
        if delivered_message.stream_id not in (
            GLOBAL_ROOM_STREAM_ID,
            DIRECT_MESSAGE_STREAM_ID,
        ):
            return

        try:
            wire_record = ChatMessageRecord.from_wire_json_bytes(
                delivered_message.payload_bytes
            )
        except DataPlanePacketError:
            return

        if (
            delivered_message.stream_id == GLOBAL_ROOM_STREAM_ID
            and wire_record.scope != ChatScope.GLOBAL
        ):
            return
        if (
            delivered_message.stream_id == DIRECT_MESSAGE_STREAM_ID
            and wire_record.scope != ChatScope.DIRECT
        ):
            return

        local_username = (
            self._session_snapshot.username if self._session_snapshot is not None else ""
        )
        incoming_client_message = ClientChatMessage.from_wire_record(
            wire_record,
            delivery_state=MessageDeliveryState.DELIVERED,
        )
        if not self._chat_history_store.store_message(
            incoming_client_message,
            local_username=local_username,
        ):
            return

        for subscriber_queue in list(self._incoming_message_queues):
            subscriber_queue.put_nowait(incoming_client_message)
        self._publish_client_event(
            "chat_message",
            {"message": incoming_client_message.to_dictionary()},
        )

    def _handle_delivered_file_stream_segment(
        self,
        delivered_segment: DeliveredFileStreamSegment,
    ) -> None:
        """Route ordered Server -> Client download segments (`odd stream_id >= 3`) to the manager."""
        if self._data_plane_link is None:
            return
        self._file_transfer_manager.handle_inbound_file_segment(
            delivered_segment,
            self._data_plane_link,
        )

    def _handle_inbound_stream_reset(
        self,
        stream_id: int,
        reset_record: StreamResetRecord,
    ) -> None:
        """Handle a Server-originated STREAM_RESET packet aborting an active File Transfer."""
        self._file_transfer_manager.handle_inbound_stream_reset(
            stream_id,
            reset_record,
        )

    def _clear_conversation_history(self) -> None:
        """Clear in-memory Global and Direct Message lists on Session teardown."""
        self._chat_history_store.clear()
        self._outbound_delivery_futures.clear()

    def _prepare_control_plane_socket(self) -> socket.socket:
        """Return an explicit non-blocking raw TCP socket for the Control Plane."""
        if self._injected_control_plane_socket is not None:
            self._injected_control_plane_socket.setblocking(False)
            return self._injected_control_plane_socket

        tcp_control_plane_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp_control_plane_socket.setblocking(False)
        try:
            tcp_control_plane_socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        return tcp_control_plane_socket

    def _prepare_data_plane_udp_socket(self, local_ip_address: str) -> socket.socket:
        """Return an explicit bound non-blocking raw UDP socket for the Data Plane."""
        if self._injected_data_plane_udp_socket is not None:
            self._injected_data_plane_udp_socket.setblocking(False)
            disable_windows_udp_connection_reset(self._injected_data_plane_udp_socket)
            try:
                bound_port = int(self._injected_data_plane_udp_socket.getsockname()[1])
            except OSError:
                bound_port = 0
            if bound_port == 0:
                self._injected_data_plane_udp_socket.bind((local_ip_address, 0))
            return self._injected_data_plane_udp_socket

        udp_data_plane_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_data_plane_socket.setblocking(False)
        disable_windows_udp_connection_reset(udp_data_plane_socket)
        udp_data_plane_socket.bind((local_ip_address, 0))
        return udp_data_plane_socket

    async def _perform_client_handshake(
        self,
        event_loop: asyncio.AbstractEventLoop,
        control_plane_socket: socket.socket,
    ) -> tuple[AesGcmSessionCipher, int]:
        """Send plaintext HELLO, validate SERVER_HELLO, and derive the Session cipher."""
        client_handshake = EphemeralX25519Handshake()
        hello_frame_bytes = encode_plaintext_control_plane_frame(
            message_type=ControlPlaneMessageType.HELLO,
            payload_dictionary={
                "protocol_version": PROTOCOL_VERSION,
                "client_x25519_public_key_base64": client_handshake.public_key_base64,
                "client_nonce_hex": client_handshake.handshake_nonce_hex,
            },
        )
        await event_loop.sock_sendall(control_plane_socket, hello_frame_bytes)

        try:
            raw_server_hello_frame = await self._read_next_raw_frame(
                event_loop=event_loop,
                control_plane_socket=control_plane_socket,
            )
            if raw_server_hello_frame is None:
                raise ClientControlPlaneError("Server closed connection during HELLO handshake.")
            server_hello_payload = decode_control_plane_frame_payload(
                raw_frame=raw_server_hello_frame,
                session_cipher=None,
            )
        except ProtocolFrameError as frame_error:
            await self._send_protocol_error_quietly(event_loop, control_plane_socket)
            raise ClientControlPlaneError(str(frame_error)) from frame_error

        self._raise_if_error_frame(raw_server_hello_frame, server_hello_payload)
        if raw_server_hello_frame.header.message_type != ControlPlaneMessageType.SERVER_HELLO:
            await self._send_protocol_error_quietly(event_loop, control_plane_socket)
            raise ClientControlPlaneError(
                f"Expected SERVER_HELLO, received {raw_server_hello_frame.header.message_type.name}."
            )

        try:
            validate_wire_protocol_version(server_hello_payload.get("protocol_version"))
            validated_server_udp_port = validate_wire_port_number(
                server_hello_payload.get("data_plane_udp_port")
            )
            session_cipher = client_handshake.derive_session_cipher_as_client(
                server_public_key_base64=server_hello_payload.get(
                    "server_x25519_public_key_base64"
                ),
                server_nonce_hex=server_hello_payload.get("server_nonce_hex"),
            )
        except (CryptographicVerificationError, ProtocolFrameError) as verification_error:
            await self._send_protocol_error_quietly(event_loop, control_plane_socket)
            raise ClientControlPlaneError(str(verification_error)) from verification_error

        return session_cipher, validated_server_udp_port

    @staticmethod
    def _raise_if_error_frame(
        raw_frame: RawControlPlaneFrame,
        payload_dictionary: dict[str, object],
    ) -> None:
        """Raise ClientAuthenticationError when raw_frame is a structured Control Plane ERROR."""
        if raw_frame.header.message_type != ControlPlaneMessageType.ERROR:
            return
        error_code = str(
            payload_dictionary.get("error_code", ControlPlaneErrorCode.PROTOCOL_ERROR)
        )
        error_message = str(
            payload_dictionary.get(
                "message",
                STANDARD_CONTROL_PLANE_ERROR_MESSAGES[ControlPlaneErrorCode.PROTOCOL_ERROR],
            )
        )
        raise ClientAuthenticationError(error_code, error_message)

    @staticmethod
    def _parse_auth_response_snapshot(
        *,
        response_payload: dict[str, object],
        session_cipher: AesGcmSessionCipher,
        server_host: str,
        server_control_plane_port: int,
        server_data_plane_udp_port: int,
        local_ip_address: str,
        local_control_plane_tcp_port: int,
        local_data_plane_udp_port: int,
    ) -> ClientSessionSnapshot:
        """Validate AUTH_RESPONSE fields and construct the ClientSessionSnapshot."""
        is_authenticated = response_payload.get("is_authenticated")
        session_id = response_payload.get("session_id")
        authenticated_username = response_payload.get("username")
        raw_registration_status = response_payload.get("registration_status")
        server_fingerprint = response_payload.get("session_key_fingerprint")

        if (
            is_authenticated is not True
            or isinstance(session_id, bool)
            or not isinstance(session_id, int)
            or session_id < 1
            or not isinstance(authenticated_username, str)
            or not isinstance(raw_registration_status, str)
            or server_fingerprint != session_cipher.session_key_fingerprint
        ):
            raise ClientControlPlaneError(
                "Malformed AUTH_RESPONSE or mismatched Session key fingerprint."
            )

        try:
            parsed_registration_status = RegistrationStatus(raw_registration_status)
        except ValueError as status_error:
            raise ClientControlPlaneError(
                f"Invalid registration_status in AUTH_RESPONSE: {raw_registration_status!r}."
            ) from status_error

        return ClientSessionSnapshot(
            is_authenticated=True,
            is_encrypted=True,
            session_id=session_id,
            username=authenticated_username,
            registration_status=parsed_registration_status,
            session_key_fingerprint=session_cipher.session_key_fingerprint,
            server_host=server_host,
            server_control_plane_port=server_control_plane_port,
            server_data_plane_udp_port=server_data_plane_udp_port,
            local_ip_address=local_ip_address,
            local_control_plane_tcp_port=local_control_plane_tcp_port,
            local_data_plane_udp_port=local_data_plane_udp_port,
        )

    async def _run_data_plane_receive_loop(self) -> None:
        """Continuously receive UDP Data Plane packets from the Server and feed DataPlaneSessionLink."""
        event_loop = asyncio.get_running_loop()
        udp_socket = self._data_plane_udp_socket
        data_plane_link = self._data_plane_link
        if udp_socket is None or data_plane_link is None:
            return

        while self._is_connected:
            try:
                raw_datagram_bytes, _ = await event_loop.sock_recvfrom(
                    udp_socket,
                    CLIENT_UDP_RECEIVE_BUFFER_BYTES,
                )
            except asyncio.CancelledError:
                raise
            except (ConnectionResetError, OSError):
                if not self._is_connected:
                    break
                continue

            data_plane_link.receive_raw_datagram(raw_datagram_bytes)

    async def _run_control_plane_receive_loop(self) -> None:
        """Continuously receive and process encrypted post-auth Control Plane frames."""
        event_loop = asyncio.get_running_loop()
        control_plane_socket = self._control_plane_socket
        session_cipher = self._session_cipher
        if control_plane_socket is None or session_cipher is None:
            return

        disconnect_reason = "server_disconnected"
        try:
            while self._is_connected:
                raw_frame = await self._read_next_raw_frame(
                    event_loop=event_loop,
                    control_plane_socket=control_plane_socket,
                )
                if raw_frame is None:
                    break
                payload_dictionary = decode_control_plane_frame_payload(
                    raw_frame=raw_frame,
                    session_cipher=session_cipher,
                )
                if raw_frame.header.message_type == ControlPlaneMessageType.PRESENCE_UPDATE:
                    raw_online_users = payload_dictionary.get("online_users")
                    if not isinstance(raw_online_users, list):
                        raise ProtocolFrameError("PRESENCE_UPDATE online_users must be a list.")
                    parsed_presence = tuple(
                        OnlineUserPresence.from_dictionary(presence_item)
                        for presence_item in raw_online_users
                        if isinstance(presence_item, dict)
                    )
                    if len(parsed_presence) != len(raw_online_users):
                        raise ProtocolFrameError(
                            "PRESENCE_UPDATE contained a non-object presence item."
                        )
                    self._online_users = parsed_presence
                    for subscriber_queue in list(self._presence_queues):
                        subscriber_queue.put_nowait(parsed_presence)
                    self._publish_client_event(
                        "presence_update",
                        {
                            "online_users": [
                                presence_entry.to_dictionary()
                                for presence_entry in parsed_presence
                            ],
                        },
                    )
                elif raw_frame.header.message_type == ControlPlaneMessageType.HISTORY_SYNC:
                    local_username = (
                        self._session_snapshot.username
                        if self._session_snapshot is not None
                        else ""
                    )
                    synced_payload = self._chat_history_store.merge_history_sync_payload(
                        payload_dictionary,
                        local_username=local_username,
                    )
                    self._publish_client_event("history_sync", synced_payload)
                elif raw_frame.header.message_type == ControlPlaneMessageType.FILE_CARD_NOTIFY:
                    parsed_file_card = FileCardRecord.from_wire_dictionary(
                        payload_dictionary
                    )
                    merged_file_card = self._file_transfer_manager.notify_file_card_received(
                        parsed_file_card
                    )
                    for subscriber_queue in list(self._file_card_queues):
                        subscriber_queue.put_nowait(merged_file_card)
                elif raw_frame.header.message_type == ControlPlaneMessageType.DOWNLOAD_READY:
                    download_ready_record = DownloadReadyRecord.from_wire_dictionary(
                        payload_dictionary
                    )
                    self._file_transfer_manager.notify_download_ready(
                        download_ready_record
                    )
                elif raw_frame.header.message_type == ControlPlaneMessageType.DISCONNECT:
                    disconnect_reason = str(validate_disconnect_payload(payload_dictionary))
                    break
                elif raw_frame.header.message_type == ControlPlaneMessageType.ERROR:
                    error_code_text = str(
                        payload_dictionary.get(
                            "error_code",
                            ControlPlaneErrorCode.PROTOCOL_ERROR,
                        )
                    )
                    error_message_text = str(
                        payload_dictionary.get(
                            "message",
                            STANDARD_CONTROL_PLANE_ERROR_MESSAGES[
                                ControlPlaneErrorCode.PROTOCOL_ERROR
                            ],
                        )
                    )
                    if error_code_text == str(ControlPlaneErrorCode.FILE_NOT_FOUND):
                        self._file_transfer_manager.fail_awaiting_download_request(
                            ClientControlPlaneError(
                                error_message_text,
                                error_code=error_code_text,
                            )
                        )
                        continue
                    break
                else:
                    raise ProtocolFrameError(
                        f"Unexpected Control Plane message {raw_frame.header.message_type.name}."
                    )
        except asyncio.CancelledError:
            raise
        except ProtocolFrameError:
            await self._send_protocol_error_quietly(event_loop, control_plane_socket)
        except (
            CryptographicVerificationError,
            ConnectionResetError,
            BrokenPipeError,
            TimeoutError,
            OSError,
        ):
            pass
        finally:
            is_unexpected_disconnect = self._is_connected
            await self._stop_data_plane_runtime()
            self._is_connected = False
            self._reset_session_resources()
            self._clear_conversation_history()
            if is_unexpected_disconnect:
                self._publish_client_event(
                    "session_disconnected",
                    self._build_disconnected_event_payload(disconnect_reason),
                )

    async def _stop_data_plane_runtime(self) -> None:
        """Cancel active File Transfers, UDP receive loop, and DataPlaneSessionLink."""
        await self._file_transfer_manager.stop_all_transfers()
        if self._udp_receive_loop_task is not None:
            self._udp_receive_loop_task.cancel()
            await asyncio.gather(self._udp_receive_loop_task, return_exceptions=True)
            self._udp_receive_loop_task = None

        if self._data_plane_link is not None:
            await self._data_plane_link.stop()
            self._data_plane_link = None

    async def _send_protocol_error_quietly(
        self,
        event_loop: asyncio.AbstractEventLoop,
        control_plane_socket: socket.socket,
    ) -> None:
        """Send a structured PROTOCOL_ERROR frame before closing a malformed connection."""
        error_payload = {
            "error_code": str(ControlPlaneErrorCode.PROTOCOL_ERROR),
            "message": STANDARD_CONTROL_PLANE_ERROR_MESSAGES[
                ControlPlaneErrorCode.PROTOCOL_ERROR
            ],
        }
        if self._session_cipher is None:
            frame_bytes = encode_plaintext_control_plane_frame(
                message_type=ControlPlaneMessageType.ERROR,
                payload_dictionary=error_payload,
            )
        else:
            frame_bytes = encode_encrypted_control_plane_frame(
                message_type=ControlPlaneMessageType.ERROR,
                payload_dictionary=error_payload,
                session_cipher=self._session_cipher,
            )
        async with self._send_lock:
            try:
                await event_loop.sock_sendall(control_plane_socket, frame_bytes)
            except OSError:
                pass

    async def _read_next_raw_frame(
        self,
        event_loop: asyncio.AbstractEventLoop,
        control_plane_socket: socket.socket,
    ) -> RawControlPlaneFrame | None:
        """Read from control_plane_socket until a complete Control Plane frame or EOF arrives."""
        while True:
            buffered_frame = self._frame_buffer.pop_next_raw_frame()
            if buffered_frame is not None:
                return buffered_frame

            received_bytes = await event_loop.sock_recv(
                control_plane_socket,
                CLIENT_SOCKET_READ_CHUNK_SIZE_BYTES,
            )
            if not received_bytes:
                return None
            self._frame_buffer.append_received_bytes(received_bytes)

    def _reset_session_resources(self) -> None:
        """Close owned TCP and UDP raw sockets and clear active Session state."""
        if (
            self._control_plane_socket is not None
            and self._should_close_control_plane_socket
        ):
            try:
                self._control_plane_socket.close()
            except OSError:
                pass
        self._control_plane_socket = None

        if (
            self._data_plane_udp_socket is not None
            and self._should_close_data_plane_udp_socket
        ):
            try:
                self._data_plane_udp_socket.close()
            except OSError:
                pass
        self._data_plane_udp_socket = None

        self._session_cipher = None
        self._session_snapshot = None
        self._online_users = ()
