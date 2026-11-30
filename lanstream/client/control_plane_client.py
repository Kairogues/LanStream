"""Explicit raw-socket asyncio Client Control Plane session manager."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import socket
from types import TracebackType

from lanstream.protocol import (
    PROTOCOL_VERSION,
    STANDARD_CONTROL_PLANE_ERROR_MESSAGES,
    ControlPlaneErrorCode,
    ControlPlaneFrameBuffer,
    ControlPlaneMessageType,
    DisconnectReason,
    OnlineUserPresence,
    ProtocolFrameError,
    RawControlPlaneFrame,
    RegistrationStatus,
    decode_control_plane_frame_payload,
    encode_encrypted_control_plane_frame,
    encode_plaintext_control_plane_frame,
    validate_disconnect_payload,
    validate_wire_port_number,
    validate_wire_protocol_version,
)
from lanstream.security import (
    AesGcmSessionCipher,
    CryptographicVerificationError,
    EphemeralX25519Handshake,
)

CLIENT_SOCKET_READ_CHUNK_SIZE_BYTES: int = 16_384
DEFAULT_CONNECT_TIMEOUT_SECONDS: float = 5.0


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
    """Real-time Session lifecycle or presence event emitted by LanStreamClient."""

    event_type: str
    payload: dict[str, object]


class LanStreamClient:
    """Client runtime managing raw TCP Control Plane and UDP Data Plane Session state."""

    def __init__(
        self,
        *,
        control_plane_socket: socket.socket | None = None,
        data_plane_udp_socket: socket.socket | None = None,
        connect_timeout_seconds: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
    ) -> None:
        """Initialize a Client with optional raw TCP/UDP socket dependency injection."""
        self._injected_control_plane_socket: socket.socket | None = control_plane_socket
        self._injected_data_plane_udp_socket: socket.socket | None = data_plane_udp_socket
        self._should_close_control_plane_socket: bool = control_plane_socket is None
        self._should_close_data_plane_udp_socket: bool = data_plane_udp_socket is None
        self._connect_timeout_seconds: float = connect_timeout_seconds

        self._control_plane_socket: socket.socket | None = None
        self._data_plane_udp_socket: socket.socket | None = None
        self._session_cipher: AesGcmSessionCipher | None = None
        self._session_snapshot: ClientSessionSnapshot | None = None
        self._online_users: tuple[OnlineUserPresence, ...] = ()
        self._frame_buffer: ControlPlaneFrameBuffer = ControlPlaneFrameBuffer()
        self._send_lock: asyncio.Lock = asyncio.Lock()
        self._receive_loop_task: asyncio.Task[None] | None = None
        self._presence_queues: set[asyncio.Queue[tuple[OnlineUserPresence, ...]]] = set()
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

    def subscribe_presence_updates(self) -> asyncio.Queue[tuple[OnlineUserPresence, ...]]:
        """Create and register an asyncio.Queue receiving live PRESENCE_UPDATE snapshots."""
        subscriber_queue: asyncio.Queue[tuple[OnlineUserPresence, ...]] = asyncio.Queue()
        self._presence_queues.add(subscriber_queue)
        if self._online_users:
            subscriber_queue.put_nowait(self._online_users)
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
            except (ConnectionRefusedError, TimeoutError, socket.gaierror, OSError) as connect_error:
                raise ServerUnreachableError(
                    f"Unable to reach Server at {server_host}:{server_control_plane_port}."
                ) from connect_error
            local_socket_address = control_plane_socket.getsockname()
            local_ip_address = str(local_socket_address[0])
            local_control_plane_tcp_port = int(local_socket_address[1])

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
            self._receive_loop_task = event_loop.create_task(
                self._run_control_plane_receive_loop()
            )
            return snapshot
        except BaseException:
            self._reset_session_resources()
            raise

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

        self._reset_session_resources()
        if has_active_connection:
            self._publish_client_event(
                "session_disconnected",
                self._build_disconnected_event_payload(str(DisconnectReason.USER_REQUESTED)),
            )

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
            return self._injected_data_plane_udp_socket

        udp_data_plane_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_data_plane_socket.setblocking(False)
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
                elif raw_frame.header.message_type == ControlPlaneMessageType.DISCONNECT:
                    disconnect_reason = str(validate_disconnect_payload(payload_dictionary))
                    break
                elif raw_frame.header.message_type == ControlPlaneMessageType.ERROR:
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
            self._is_connected = False
            self._reset_session_resources()
            if is_unexpected_disconnect:
                self._publish_client_event(
                    "session_disconnected",
                    self._build_disconnected_event_payload(disconnect_reason),
                )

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
