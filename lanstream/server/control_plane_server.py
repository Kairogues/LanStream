"""Explicit raw-socket asyncio TCP Control Plane listener and UDP Data Plane router."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import socket
from types import TracebackType

from lanstream.protocol import (
    DIRECT_MESSAGE_STREAM_ID,
    GLOBAL_ROOM_STREAM_ID,
    PROTOCOL_VERSION,
    STANDARD_CONTROL_PLANE_ERROR_MESSAGES,
    ChatMessageRecord,
    ChatScope,
    ControlPlaneErrorCode,
    ControlPlaneFrameBuffer,
    ControlPlaneMessageType,
    DataPlanePacketError,
    DisconnectReason,
    FileCardRecord,
    OnlineUserPresence,
    ProtocolFrameError,
    RawControlPlaneFrame,
    ServerDiscoveryPacketError,
    decode_control_plane_frame_payload,
    encode_encrypted_control_plane_frame,
    encode_plaintext_control_plane_frame,
    encode_server_discovery_response,
    parse_raw_data_plane_datagram,
    parse_server_discovery_probe,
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
from lanstream.server.configuration import ServerConfiguration
from lanstream.server.file_transfer_coordinator import ServerFileTransferCoordinator
from lanstream.server.session_registry import ActiveSession, SessionRegistry
from lanstream.server.storage import InvalidUserPasswordError, ServerStorage
from lanstream.transport import (
    DataPlaneSessionLink,
    DeliveredFileStreamSegment,
    DeliveredStreamMessage,
    disable_windows_udp_connection_reset,
)

SERVER_LISTEN_BACKLOG_COUNT: int = 128
SOCKET_READ_CHUNK_SIZE_BYTES: int = 16_384
MAXIMUM_UDP_DATAGRAM_BUFFER_BYTES: int = 65_535
SHUTDOWN_PERSISTENCE_DRAIN_TIMEOUT_SECONDS: float = 2.0


@dataclass
class _PendingControlPlaneChannel:
    """Pre-session Control Plane socket state bundling loop, socket, framing, and cipher."""

    event_loop: asyncio.AbstractEventLoop
    control_plane_socket: socket.socket
    frame_buffer: ControlPlaneFrameBuffer
    session_cipher: AesGcmSessionCipher | None = None

    async def read_next_raw_frame(self) -> RawControlPlaneFrame | None:
        """Read from control_plane_socket until a complete Control Plane frame or EOF arrives."""
        while True:
            buffered_frame = self.frame_buffer.pop_next_raw_frame()
            if buffered_frame is not None:
                return buffered_frame

            received_bytes = await self.event_loop.sock_recv(
                self.control_plane_socket,
                SOCKET_READ_CHUNK_SIZE_BYTES,
            )
            if not received_bytes:
                return None
            self.frame_buffer.append_received_bytes(received_bytes)

    async def send_plaintext_error(self, error_code: ControlPlaneErrorCode) -> None:
        """Send an unencrypted pre-handshake ERROR frame while ignoring write failures."""
        error_frame_bytes = encode_plaintext_control_plane_frame(
            message_type=ControlPlaneMessageType.ERROR,
            payload_dictionary={
                "error_code": str(error_code),
                "message": STANDARD_CONTROL_PLANE_ERROR_MESSAGES[error_code],
            },
        )
        try:
            await self.event_loop.sock_sendall(self.control_plane_socket, error_frame_bytes)
        except OSError:
            pass

    async def send_encrypted_error(self, error_code: ControlPlaneErrorCode) -> None:
        """Send a post-handshake encrypted ERROR frame before closing an unauthenticated socket."""
        if self.session_cipher is None:
            return
        error_frame_bytes = encode_encrypted_control_plane_frame(
            message_type=ControlPlaneMessageType.ERROR,
            payload_dictionary={
                "error_code": str(error_code),
                "message": STANDARD_CONTROL_PLANE_ERROR_MESSAGES[error_code],
            },
            session_cipher=self.session_cipher,
        )
        try:
            await self.event_loop.sock_sendall(self.control_plane_socket, error_frame_bytes)
        except OSError:
            pass


class LanStreamServer:
    """Central LanStream Server managing Control Plane TCP connections and UDP Data Plane Streams."""

    def __init__(
        self,
        server_configuration: ServerConfiguration,
        *,
        control_plane_listener_socket: socket.socket | None = None,
        data_plane_udp_socket: socket.socket | None = None,
        server_discovery_udp_socket: socket.socket | None = None,
    ) -> None:
        """Initialize the LanStream Server with optional raw socket dependency injection."""
        self._server_configuration: ServerConfiguration = server_configuration
        self._inactivity_sweep_interval_seconds: float = min(
            1.0,
            max(0.05, server_configuration.session_inactivity_timeout_seconds / 4.0),
        )
        self._injected_listener_socket: socket.socket | None = control_plane_listener_socket
        self._injected_data_plane_udp_socket: socket.socket | None = data_plane_udp_socket
        self._injected_server_discovery_udp_socket: socket.socket | None = (
            server_discovery_udp_socket
        )
        self._control_plane_listener_socket: socket.socket | None = None
        self._data_plane_udp_socket: socket.socket | None = None
        self._server_discovery_udp_socket: socket.socket | None = None
        self._should_close_listener_socket: bool = control_plane_listener_socket is None
        self._should_close_data_plane_udp_socket: bool = data_plane_udp_socket is None
        self._should_close_server_discovery_udp_socket: bool = (
            server_discovery_udp_socket is None
        )
        self._bound_control_plane_port: int = server_configuration.control_plane_port
        self._bound_data_plane_port: int = server_configuration.data_plane_port
        self._bound_server_discovery_port: int = server_configuration.server_discovery_port
        self._server_storage: ServerStorage = ServerStorage(
            server_configuration.server_storage_directory,
            should_reset_storage=server_configuration.should_reset_storage,
            maximum_history_messages_per_thread_count=(
                server_configuration.maximum_history_messages_per_thread_count
            ),
        )
        self._session_registry: SessionRegistry = SessionRegistry()
        self._file_transfer_coordinator: ServerFileTransferCoordinator = (
            ServerFileTransferCoordinator(
                server_storage=self._server_storage,
                on_file_card_committed=self._publish_file_card_notification,
            )
        )
        self._presence_broadcast_lock: asyncio.Lock = asyncio.Lock()
        self._inbound_chat_routing_queue: asyncio.Queue[
            tuple[ActiveSession, ChatMessageRecord]
        ] = asyncio.Queue()
        self._accept_loop_task: asyncio.Task[None] | None = None
        self._data_plane_receive_loop_task: asyncio.Task[None] | None = None
        self._server_discovery_receive_loop_task: asyncio.Task[None] | None = None
        self._chat_routing_worker_task: asyncio.Task[None] | None = None
        self._session_inactivity_sweep_task: asyncio.Task[None] | None = None
        self._client_handler_tasks: set[asyncio.Task[None]] = set()
        self._connected_client_sockets: set[socket.socket] = set()
        self._is_running: bool = False
        self._is_stopping: bool = False

    @property
    def bind_address(self) -> str:
        """Return the network interface address this Server binds to."""
        return self._server_configuration.bind_address

    @property
    def control_plane_port(self) -> int:
        """Return the bound TCP Control Plane port."""
        return self._bound_control_plane_port

    @property
    def data_plane_port(self) -> int:
        """Return the bound UDP Data Plane port."""
        return self._bound_data_plane_port

    @property
    def server_discovery_port(self) -> int:
        """Return the bound UDP Server Discovery port."""
        return self._bound_server_discovery_port

    @property
    def active_session_count(self) -> int:
        """Return the count of currently authenticated active Sessions."""
        return self._session_registry.active_session_count

    @property
    def active_sessions(self) -> tuple[ActiveSession, ...]:
        """Return an immutable snapshot of all active authenticated Sessions."""
        return tuple(self._session_registry.list_active_sessions())

    def get_online_users(self) -> list[OnlineUserPresence]:
        """Return the current snapshot of online Users tracked by the Server."""
        return self._session_registry.build_presence_snapshot()

    async def __aenter__(self) -> LanStreamServer:
        """Start the Server when entering an async context."""
        await self.start()
        return self

    async def __aexit__(
        self,
        exception_type: type[BaseException] | None,
        exception_value: BaseException | None,
        traceback_object: TracebackType | None,
    ) -> None:
        """Stop the Server cleanly when exiting an async context."""
        await self.stop()

    async def start(self) -> None:
        """Bind explicit raw TCP/UDP sockets and start non-blocking Control/Data Plane loops."""
        if self._is_running:
            return
        self._is_stopping = False
        await self._server_storage.initialize()

        listener_socket: socket.socket | None = None
        udp_data_plane_socket: socket.socket | None = None
        udp_server_discovery_socket: socket.socket | None = None
        try:
            if self._injected_listener_socket is not None:
                listener_socket = self._injected_listener_socket
                listener_socket.setblocking(False)
            else:
                listener_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                listener_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener_socket.setblocking(False)
                listener_socket.bind(
                    (
                        self._server_configuration.bind_address,
                        self._server_configuration.control_plane_port,
                    )
                )
                listener_socket.listen(SERVER_LISTEN_BACKLOG_COUNT)

            if self._injected_data_plane_udp_socket is not None:
                udp_data_plane_socket = self._injected_data_plane_udp_socket
                udp_data_plane_socket.setblocking(False)
                disable_windows_udp_connection_reset(udp_data_plane_socket)
            else:
                udp_data_plane_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                udp_data_plane_socket.setblocking(False)
                disable_windows_udp_connection_reset(udp_data_plane_socket)
                udp_data_plane_socket.bind(
                    (
                        self._server_configuration.bind_address,
                        self._server_configuration.data_plane_port,
                    )
                )

            if self._injected_server_discovery_udp_socket is not None:
                udp_server_discovery_socket = self._injected_server_discovery_udp_socket
                udp_server_discovery_socket.setblocking(False)
                disable_windows_udp_connection_reset(udp_server_discovery_socket)
            else:
                udp_server_discovery_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                udp_server_discovery_socket.setsockopt(
                    socket.SOL_SOCKET,
                    socket.SO_REUSEADDR,
                    1,
                )
                udp_server_discovery_socket.setblocking(False)
                disable_windows_udp_connection_reset(udp_server_discovery_socket)
                udp_server_discovery_socket.bind(
                    (
                        self._server_configuration.bind_address,
                        self._server_configuration.server_discovery_port,
                    )
                )
        except BaseException:
            if listener_socket is not None and self._should_close_listener_socket:
                self._close_socket_quietly(listener_socket)
            if udp_data_plane_socket is not None and self._should_close_data_plane_udp_socket:
                self._close_socket_quietly(udp_data_plane_socket)
            if (
                udp_server_discovery_socket is not None
                and self._should_close_server_discovery_udp_socket
            ):
                self._close_socket_quietly(udp_server_discovery_socket)
            raise

        self._control_plane_listener_socket = listener_socket
        self._data_plane_udp_socket = udp_data_plane_socket
        self._server_discovery_udp_socket = udp_server_discovery_socket
        self._bound_control_plane_port = int(listener_socket.getsockname()[1])
        self._bound_data_plane_port = int(udp_data_plane_socket.getsockname()[1])
        self._bound_server_discovery_port = int(udp_server_discovery_socket.getsockname()[1])
        self._is_running = True

        event_loop = asyncio.get_running_loop()
        self._accept_loop_task = event_loop.create_task(self._run_accept_loop())
        self._data_plane_receive_loop_task = event_loop.create_task(
            self._run_data_plane_receive_loop()
        )
        self._server_discovery_receive_loop_task = event_loop.create_task(
            self._run_server_discovery_receive_loop()
        )
        self._chat_routing_worker_task = event_loop.create_task(
            self._run_chat_routing_worker()
        )
        self._session_inactivity_sweep_task = event_loop.create_task(
            self._run_session_inactivity_sweep_loop()
        )

    async def stop(self) -> None:
        """Stop accepting connections, flush acknowledged chat history, and close raw sockets."""
        if not self._is_running:
            return
        self._is_stopping = True
        self._is_running = False

        if self._session_inactivity_sweep_task is not None:
            self._session_inactivity_sweep_task.cancel()
            await asyncio.gather(
                self._session_inactivity_sweep_task,
                return_exceptions=True,
            )
            self._session_inactivity_sweep_task = None

        if self._accept_loop_task is not None:
            self._accept_loop_task.cancel()
            await asyncio.gather(self._accept_loop_task, return_exceptions=True)
            self._accept_loop_task = None

        if self._data_plane_receive_loop_task is not None:
            self._data_plane_receive_loop_task.cancel()
            await asyncio.gather(
                self._data_plane_receive_loop_task,
                return_exceptions=True,
            )
            self._data_plane_receive_loop_task = None

        if self._server_discovery_receive_loop_task is not None:
            self._server_discovery_receive_loop_task.cancel()
            await asyncio.gather(
                self._server_discovery_receive_loop_task,
                return_exceptions=True,
            )
            self._server_discovery_receive_loop_task = None

        # Drain any already-acknowledged inbound chat messages so Server Storage is durable.
        if not self._inbound_chat_routing_queue.empty():
            try:
                await asyncio.wait_for(
                    self._inbound_chat_routing_queue.join(),
                    timeout=SHUTDOWN_PERSISTENCE_DRAIN_TIMEOUT_SECONDS,
                )
            except TimeoutError:
                pass

        if self._chat_routing_worker_task is not None:
            self._chat_routing_worker_task.cancel()
            await asyncio.gather(self._chat_routing_worker_task, return_exceptions=True)
            self._chat_routing_worker_task = None

        await self._file_transfer_coordinator.stop_all()

        event_loop = asyncio.get_running_loop()
        active_sessions = self._session_registry.list_active_sessions()
        for active_session in active_sessions:
            if active_session.data_plane_link is not None:
                await active_session.data_plane_link.stop()
            await active_session.send_encrypted_frame(
                event_loop=event_loop,
                message_type=ControlPlaneMessageType.DISCONNECT,
                payload_dictionary={"reason": str(DisconnectReason.SERVER_SHUTDOWN)},
            )
            self._session_registry.remove_session(active_session.session_id)

        handler_tasks_snapshot = list(self._client_handler_tasks)
        for handler_task in handler_tasks_snapshot:
            handler_task.cancel()
        if handler_tasks_snapshot:
            await asyncio.gather(*handler_tasks_snapshot, return_exceptions=True)
        self._client_handler_tasks.clear()

        for client_socket in list(self._connected_client_sockets):
            self._close_socket_quietly(client_socket)
        self._connected_client_sockets.clear()

        if (
            self._control_plane_listener_socket is not None
            and self._should_close_listener_socket
        ):
            self._close_socket_quietly(self._control_plane_listener_socket)
        self._control_plane_listener_socket = None

        if (
            self._data_plane_udp_socket is not None
            and self._should_close_data_plane_udp_socket
        ):
            self._close_socket_quietly(self._data_plane_udp_socket)
        self._data_plane_udp_socket = None

        if (
            self._server_discovery_udp_socket is not None
            and self._should_close_server_discovery_udp_socket
        ):
            self._close_socket_quietly(self._server_discovery_udp_socket)
        self._server_discovery_udp_socket = None

    async def _run_session_inactivity_sweep_loop(self) -> None:
        """Evict any active Session with complete inactivity beyond the configured timeout."""
        event_loop = asyncio.get_running_loop()
        timeout_seconds = self._server_configuration.session_inactivity_timeout_seconds
        while self._is_running:
            await asyncio.sleep(self._inactivity_sweep_interval_seconds)
            if not self._is_running:
                break
            current_monotonic_seconds = event_loop.time()
            for candidate_session in self._session_registry.list_active_sessions():
                inactivity_duration_seconds = (
                    current_monotonic_seconds
                    - candidate_session.last_activity_monotonic_seconds
                )
                if inactivity_duration_seconds < timeout_seconds:
                    continue
                self._close_socket_quietly(candidate_session.control_plane_socket)
                if (
                    candidate_session.control_plane_handler_task is not None
                    and not candidate_session.control_plane_handler_task.done()
                ):
                    candidate_session.control_plane_handler_task.cancel()

    async def _run_accept_loop(self) -> None:
        """Continuously accept raw TCP Client connections via loop.sock_accept."""
        event_loop = asyncio.get_running_loop()
        listener_socket = self._control_plane_listener_socket
        if listener_socket is None:
            return

        while self._is_running:
            try:
                accepted_socket, accepted_address = await event_loop.sock_accept(
                    listener_socket
                )
            except asyncio.CancelledError:
                raise
            except OSError:
                if not self._is_running:
                    break
                continue

            accepted_socket.setblocking(False)
            try:
                accepted_socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass

            self._connected_client_sockets.add(accepted_socket)
            client_ip_address = str(accepted_address[0])
            client_tcp_port = int(accepted_address[1])
            handler_task = event_loop.create_task(
                self._handle_client_connection(
                    client_socket=accepted_socket,
                    client_ip_address=client_ip_address,
                    client_tcp_port=client_tcp_port,
                )
            )
            self._client_handler_tasks.add(handler_task)
            handler_task.add_done_callback(self._client_handler_tasks.discard)

    async def _run_data_plane_receive_loop(self) -> None:
        """Continuously read encrypted UDP Data Plane datagrams and dispatch by session_id."""
        event_loop = asyncio.get_running_loop()
        udp_data_plane_socket = self._data_plane_udp_socket
        if udp_data_plane_socket is None:
            return

        while self._is_running:
            try:
                raw_datagram_bytes, _ = await event_loop.sock_recvfrom(
                    udp_data_plane_socket,
                    MAXIMUM_UDP_DATAGRAM_BUFFER_BYTES,
                )
            except asyncio.CancelledError:
                raise
            except (ConnectionResetError, OSError):
                if not self._is_running:
                    break
                continue

            try:
                raw_datagram = parse_raw_data_plane_datagram(raw_datagram_bytes)
            except DataPlanePacketError:
                continue

            target_session = self._session_registry.get_session_by_id(
                raw_datagram.header.session_id
            )
            if target_session is None or target_session.data_plane_link is None:
                continue

            target_session.data_plane_link.receive_parsed_raw_datagram(raw_datagram)

    async def _run_server_discovery_receive_loop(self) -> None:
        """Listen on the raw UDP Server Discovery socket and reply to valid LS probes."""
        event_loop = asyncio.get_running_loop()
        udp_server_discovery_socket = self._server_discovery_udp_socket
        if udp_server_discovery_socket is None:
            return

        while self._is_running:
            try:
                raw_datagram_bytes, client_udp_address = await event_loop.sock_recvfrom(
                    udp_server_discovery_socket,
                    MAXIMUM_UDP_DATAGRAM_BUFFER_BYTES,
                )
            except asyncio.CancelledError:
                raise
            except (ConnectionResetError, OSError):
                if not self._is_running:
                    break
                continue

            try:
                discovery_probe = parse_server_discovery_probe(raw_datagram_bytes)
                response_datagram_bytes = encode_server_discovery_response(
                    client_nonce_hex=discovery_probe.client_nonce_hex,
                    control_plane_port=self._bound_control_plane_port,
                    data_plane_port=self._bound_data_plane_port,
                    server_name=self._server_configuration.server_display_name,
                )
            except ServerDiscoveryPacketError:
                continue

            try:
                await event_loop.sock_sendto(
                    udp_server_discovery_socket,
                    response_datagram_bytes,
                    client_udp_address,
                )
            except OSError:
                continue

    def _handle_delivered_session_stream_message(
        self,
        source_session: ActiveSession,
        delivered_message: DeliveredStreamMessage,
    ) -> None:
        """Validate a reassembled UDP Stream 0/1 chat payload and enqueue FIFO routing."""
        if delivered_message.stream_id not in (
            GLOBAL_ROOM_STREAM_ID,
            DIRECT_MESSAGE_STREAM_ID,
        ):
            return

        try:
            chat_message = ChatMessageRecord.from_wire_json_bytes(
                delivered_message.payload_bytes
            )
        except DataPlanePacketError:
            return

        if chat_message.sender_username != source_session.username:
            return
        if (
            delivered_message.stream_id == GLOBAL_ROOM_STREAM_ID
            and chat_message.scope != ChatScope.GLOBAL
        ):
            return
        if delivered_message.stream_id == DIRECT_MESSAGE_STREAM_ID and (
            chat_message.scope != ChatScope.DIRECT
            or chat_message.recipient_username == source_session.username
        ):
            return

        self._inbound_chat_routing_queue.put_nowait((source_session, chat_message))

    async def _run_chat_routing_worker(self) -> None:
        """Persist validated chat messages in FIFO order and forward over recipient UDP Streams."""
        while True:
            try:
                source_session, chat_message = (
                    await self._inbound_chat_routing_queue.get()
                )
            except asyncio.CancelledError:
                raise

            try:
                is_newly_persisted = await self._server_storage.append_chat_message(
                    chat_message
                )
                if not is_newly_persisted or not self._is_running:
                    continue

                wire_json_bytes = chat_message.to_wire_json_bytes()
                if chat_message.scope == ChatScope.GLOBAL:
                    for recipient_session in self._session_registry.list_active_sessions():
                        if (
                            recipient_session.session_id == source_session.session_id
                            or recipient_session.data_plane_link is None
                        ):
                            continue
                        recipient_session.data_plane_link.enqueue_reliable_message(
                            stream_id=GLOBAL_ROOM_STREAM_ID,
                            payload_bytes=wire_json_bytes,
                        )
                else:
                    assert chat_message.recipient_username is not None
                    recipient_session = self._session_registry.get_session_by_username(
                        chat_message.recipient_username
                    )
                    if (
                        recipient_session is not None
                        and recipient_session.session_id != source_session.session_id
                        and recipient_session.data_plane_link is not None
                    ):
                        recipient_session.data_plane_link.enqueue_reliable_message(
                            stream_id=DIRECT_MESSAGE_STREAM_ID,
                            payload_bytes=wire_json_bytes,
                        )
            except OSError:
                pass
            finally:
                self._inbound_chat_routing_queue.task_done()

    async def _handle_client_connection(
        self,
        client_socket: socket.socket,
        client_ip_address: str,
        client_tcp_port: int,
    ) -> None:
        """Drive handshake, key agreement, authentication, and lifecycle for one Client."""
        event_loop = asyncio.get_running_loop()
        pending_channel = _PendingControlPlaneChannel(
            event_loop=event_loop,
            control_plane_socket=client_socket,
            frame_buffer=ControlPlaneFrameBuffer(),
        )
        active_session: ActiveSession | None = None

        try:
            session_cipher = await self._complete_server_handshake(pending_channel)
            if session_cipher is None:
                return
            pending_channel.session_cipher = session_cipher

            active_session = await self._authenticate_session(
                pending_channel=pending_channel,
                client_ip_address=client_ip_address,
                client_tcp_port=client_tcp_port,
            )
            if active_session is None:
                return

            await self._run_active_session_loop(
                pending_channel=pending_channel,
                active_session=active_session,
            )
        except asyncio.CancelledError:
            raise
        except (
            CryptographicVerificationError,
            ConnectionResetError,
            BrokenPipeError,
            TimeoutError,
            OSError,
        ):
            pass
        finally:
            removed_session: ActiveSession | None = None
            if active_session is not None:
                await self._file_transfer_coordinator.abort_session_transfers(
                    active_session.session_id
                )
                if active_session.data_plane_link is not None:
                    await active_session.data_plane_link.stop()
                removed_session = self._session_registry.remove_session(
                    active_session.session_id
                )
            self._connected_client_sockets.discard(client_socket)
            self._close_socket_quietly(client_socket)
            if (
                removed_session is not None
                and self._is_running
                and not self._is_stopping
            ):
                await self._broadcast_presence_update()

    async def _run_active_session_loop(
        self,
        pending_channel: _PendingControlPlaneChannel,
        active_session: ActiveSession,
    ) -> None:
        """Process post-authentication encrypted Control Plane frames for an ActiveSession."""
        session_cipher = active_session.session_cipher
        try:
            while self._is_running:
                raw_frame = await pending_channel.read_next_raw_frame()
                if raw_frame is None:
                    break
                decoded_payload = decode_control_plane_frame_payload(
                    raw_frame=raw_frame,
                    session_cipher=session_cipher,
                )
                active_session.record_activity(pending_channel.event_loop.time())
                if raw_frame.header.message_type == ControlPlaneMessageType.DISCONNECT:
                    validate_disconnect_payload(decoded_payload)
                    break
                if (
                    raw_frame.header.message_type
                    == ControlPlaneMessageType.REQUEST_FILE_DOWNLOAD
                ):
                    await self._file_transfer_coordinator.handle_download_request(
                        event_loop=pending_channel.event_loop,
                        requesting_session=active_session,
                        raw_file_id=decoded_payload.get("file_id"),
                    )
                    continue
                raise ProtocolFrameError(
                    f"Unexpected Control Plane message {raw_frame.header.message_type.name} "
                    "on active Session."
                )
        except ProtocolFrameError:
            await active_session.send_encrypted_frame(
                event_loop=pending_channel.event_loop,
                message_type=ControlPlaneMessageType.ERROR,
                payload_dictionary={
                    "error_code": str(ControlPlaneErrorCode.PROTOCOL_ERROR),
                    "message": STANDARD_CONTROL_PLANE_ERROR_MESSAGES[
                        ControlPlaneErrorCode.PROTOCOL_ERROR
                    ],
                },
            )

    async def _complete_server_handshake(
        self,
        pending_channel: _PendingControlPlaneChannel,
    ) -> AesGcmSessionCipher | None:
        """Receive plaintext HELLO, derive Session cipher, and reply with SERVER_HELLO."""
        try:
            raw_hello_frame = await pending_channel.read_next_raw_frame()
            if raw_hello_frame is None:
                return None

            if (
                raw_hello_frame.header.is_encrypted
                or raw_hello_frame.header.message_type != ControlPlaneMessageType.HELLO
            ):
                raise ProtocolFrameError("Initial Control Plane frame must be plaintext HELLO.")

            hello_payload = decode_control_plane_frame_payload(
                raw_frame=raw_hello_frame,
                session_cipher=None,
            )
            validate_wire_protocol_version(hello_payload.get("protocol_version"))

            server_handshake = EphemeralX25519Handshake()
            session_cipher = server_handshake.derive_session_cipher_as_server(
                client_public_key_base64=hello_payload.get("client_x25519_public_key_base64"),
                client_nonce_hex=hello_payload.get("client_nonce_hex"),
            )
        except (ProtocolFrameError, CryptographicVerificationError):
            await pending_channel.send_plaintext_error(ControlPlaneErrorCode.PROTOCOL_ERROR)
            return None

        server_hello_bytes = encode_plaintext_control_plane_frame(
            message_type=ControlPlaneMessageType.SERVER_HELLO,
            payload_dictionary={
                "protocol_version": PROTOCOL_VERSION,
                "server_x25519_public_key_base64": server_handshake.public_key_base64,
                "server_nonce_hex": server_handshake.handshake_nonce_hex,
                "data_plane_udp_port": self._bound_data_plane_port,
            },
        )
        await pending_channel.event_loop.sock_sendall(
            pending_channel.control_plane_socket,
            server_hello_bytes,
        )
        return session_cipher

    async def _authenticate_session(
        self,
        pending_channel: _PendingControlPlaneChannel,
        client_ip_address: str,
        client_tcp_port: int,
    ) -> ActiveSession | None:
        """Process encrypted AUTH_REQUEST and bind a newly authenticated ActiveSession."""
        session_cipher = pending_channel.session_cipher
        if session_cipher is None or self._data_plane_udp_socket is None:
            return None

        try:
            raw_authentication_frame = await pending_channel.read_next_raw_frame()
            if raw_authentication_frame is None:
                return None

            authentication_payload = decode_control_plane_frame_payload(
                raw_frame=raw_authentication_frame,
                session_cipher=session_cipher,
            )
        except CryptographicVerificationError:
            return None
        except ProtocolFrameError:
            await pending_channel.send_encrypted_error(ControlPlaneErrorCode.PROTOCOL_ERROR)
            return None

        if raw_authentication_frame.header.message_type != ControlPlaneMessageType.AUTH_REQUEST:
            await pending_channel.send_encrypted_error(ControlPlaneErrorCode.UNAUTHORIZED)
            return None

        raw_username = authentication_payload.get("username")
        raw_password = authentication_payload.get("password")
        try:
            validated_udp_port = validate_wire_port_number(
                authentication_payload.get("client_data_plane_udp_port")
            )
        except ProtocolFrameError:
            await pending_channel.send_encrypted_error(ControlPlaneErrorCode.PROTOCOL_ERROR)
            return None

        if not isinstance(raw_username, str) or not isinstance(raw_password, str):
            await pending_channel.send_encrypted_error(ControlPlaneErrorCode.PROTOCOL_ERROR)
            return None

        try:
            validated_username = validate_username(raw_username)
        except ValueError:
            await pending_channel.send_encrypted_error(ControlPlaneErrorCode.INVALID_USERNAME)
            return None

        if len(raw_password) == 0:
            await pending_channel.send_encrypted_error(ControlPlaneErrorCode.INVALID_PASSWORD)
            return None

        username_lock = self._server_storage.get_username_lock(validated_username)
        async with username_lock:
            if self._session_registry.is_username_active(validated_username):
                await pending_channel.send_encrypted_error(
                    ControlPlaneErrorCode.USERNAME_ALREADY_ACTIVE
                )
                return None

            try:
                registration_status = (
                    await self._server_storage.authenticate_or_register_user(
                        username=validated_username,
                        plaintext_password=raw_password,
                    )
                )
            except InvalidUserPasswordError:
                await pending_channel.send_encrypted_error(
                    ControlPlaneErrorCode.INVALID_PASSWORD
                )
                return None

            active_session = self._session_registry.register_session(
                username=validated_username,
                client_ip_address=client_ip_address,
                client_control_plane_tcp_port=client_tcp_port,
                control_plane_socket=pending_channel.control_plane_socket,
                data_plane_udp_port=validated_udp_port,
                session_cipher=session_cipher,
            )
            active_session.record_activity(pending_channel.event_loop.time())
            active_session.control_plane_handler_task = asyncio.current_task()

        session_data_plane_link = DataPlaneSessionLink(
            session_id=active_session.session_id,
            session_cipher=session_cipher,
            udp_socket=self._data_plane_udp_socket,
            remote_udp_address=(
                active_session.client_ip_address,
                active_session.data_plane_udp_port,
            ),
            on_message_delivered=lambda delivered_message, bound_session=active_session: (
                self._handle_delivered_session_stream_message(
                    bound_session,
                    delivered_message,
                )
            ),
            on_file_stream_segment=(
                lambda delivered_segment, bound_session=active_session: (
                    self._handle_delivered_session_file_segment(
                        bound_session,
                        delivered_segment,
                    )
                )
            ),
            on_stream_reset=(
                lambda reset_stream_id, reset_record, bound_session=active_session: (
                    self._file_transfer_coordinator.handle_inbound_stream_reset(
                        bound_session,
                        reset_stream_id,
                        reset_record,
                    )
                )
            ),
            on_authenticated_activity=(
                lambda bound_session=active_session, event_loop=pending_channel.event_loop: (
                    bound_session.record_activity(event_loop.time())
                )
            ),
        )
        active_session.data_plane_link = session_data_plane_link
        try:
            await session_data_plane_link.start()
            await active_session.send_authentication_response(
                event_loop=pending_channel.event_loop,
                registration_status=registration_status,
            )
            history_sync_payload = (
                self._server_storage.build_history_sync_payload_for_user(
                    active_session.username
                )
            )
            await active_session.send_encrypted_frame(
                event_loop=pending_channel.event_loop,
                message_type=ControlPlaneMessageType.HISTORY_SYNC,
                payload_dictionary=history_sync_payload,
            )
            await self._broadcast_presence_update()
        except BaseException:
            await session_data_plane_link.stop()
            self._session_registry.remove_session(active_session.session_id)
            raise

        return active_session

    def _handle_delivered_session_file_segment(
        self,
        source_session: ActiveSession,
        delivered_segment: DeliveredFileStreamSegment,
    ) -> None:
        """Route ordered Client upload segments (`even stream_id >= 2`) to the File Transfer coordinator."""
        if not self._is_running:
            return
        self._file_transfer_coordinator.handle_inbound_file_segment(
            source_session,
            delivered_segment,
        )

    async def _publish_file_card_notification(
        self,
        file_card_record: FileCardRecord,
    ) -> None:
        """Broadcast a Global Room File Card or forward a Direct Message File Card over TCP."""
        if not self._is_running or self._is_stopping:
            return
        event_loop = asyncio.get_running_loop()
        wire_payload = file_card_record.to_wire_dictionary()

        if file_card_record.scope == ChatScope.GLOBAL:
            target_sessions = self._session_registry.list_active_sessions()
        else:
            target_sessions = []
            sender_session = self._session_registry.get_session_by_username(
                file_card_record.sender_username
            )
            if sender_session is not None:
                target_sessions.append(sender_session)
            if (
                file_card_record.recipient_username is not None
                and file_card_record.recipient_username != file_card_record.sender_username
            ):
                recipient_session = self._session_registry.get_session_by_username(
                    file_card_record.recipient_username
                )
                if recipient_session is not None:
                    target_sessions.append(recipient_session)

        if not target_sessions:
            return
        await asyncio.gather(
            *(
                target_session.send_encrypted_frame(
                    event_loop=event_loop,
                    message_type=ControlPlaneMessageType.FILE_CARD_NOTIFY,
                    payload_dictionary=wire_payload,
                )
                for target_session in target_sessions
            ),
            return_exceptions=True,
        )

    async def _broadcast_presence_update(self) -> None:
        """Broadcast the current online Users snapshot to every active Session."""
        event_loop = asyncio.get_running_loop()
        async with self._presence_broadcast_lock:
            if not self._is_running or self._is_stopping:
                return
            online_users_payload = [
                presence_entry.to_dictionary()
                for presence_entry in self._session_registry.build_presence_snapshot()
            ]
            target_sessions = self._session_registry.list_active_sessions()
            if not target_sessions:
                return
            await asyncio.gather(
                *(
                    target_session.send_encrypted_frame(
                        event_loop=event_loop,
                        message_type=ControlPlaneMessageType.PRESENCE_UPDATE,
                        payload_dictionary={"online_users": online_users_payload},
                    )
                    for target_session in target_sessions
                ),
                return_exceptions=True,
            )

    @staticmethod
    def _close_socket_quietly(raw_socket: socket.socket) -> None:
        """Close a raw socket while suppressing teardown OS errors."""
        try:
            raw_socket.close()
        except OSError:
            pass
