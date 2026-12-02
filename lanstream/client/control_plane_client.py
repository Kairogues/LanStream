"""Explicit raw-socket asyncio Client Control Plane and UDP Data Plane Session manager."""

from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass, field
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
from lanstream.client.network_telemetry import (
    SESSION_CIPHER_SUITE_LABEL,
    ClientNetworkTelemetrySnapshot,
    NetworkStreamTelemetryEntry,
)
from lanstream.client.server_discovery import (
    DEFAULT_SERVER_DISCOVERY_TIMEOUT_SECONDS,
    DiscoveredServerEndpoint,
    discover_lan_servers,
)
from lanstream.protocol import (
    DEFAULT_HEARTBEAT_INTERVAL_SECONDS,
    DEFAULT_SERVER_DISCOVERY_BROADCAST_ADDRESS,
    DEFAULT_SERVER_DISCOVERY_PORT,
    DEFAULT_SESSION_INACTIVITY_TIMEOUT_SECONDS,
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
    INITIAL_RETRANSMISSION_TIMEOUT_SECONDS,
    DataPlaneSessionLink,
    DataPlaneStreamTelemetrySnapshot,
    DeliveredFileStreamSegment,
    DeliveredStreamMessage,
    disable_windows_udp_connection_reset,
)

CLIENT_SOCKET_READ_CHUNK_SIZE_BYTES: int = 16_384
CLIENT_UDP_RECEIVE_BUFFER_BYTES: int = 65_535
DEFAULT_CONNECT_TIMEOUT_SECONDS: float = 5.0
DEFAULT_MESSAGE_DELIVERY_TIMEOUT_SECONDS: float = 5.0
DEFAULT_FILE_TRANSFER_TIMEOUT_SECONDS: float = 30.0
DEFAULT_TELEMETRY_PUBLISH_INTERVAL_SECONDS: float = 0.5
MINIMUM_EVENT_DRIVEN_TELEMETRY_INTERVAL_SECONDS: float = 0.05
DEFAULT_CLIENT_DOWNLOAD_DIRECTORY: Path = Path("downloads")
HEARTBEAT_TIMEOUT_DISCONNECT_REASON: str = "heartbeat_timeout"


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


@dataclass(frozen=True)
class _ReconnectCredentials:
    """In-memory credentials retained during OfflineReconnecting to allow one-click reconnect."""

    server_host: str
    server_control_plane_port: int
    username: str
    password: str = field(repr=False)
    last_session_snapshot: ClientSessionSnapshot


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
        heartbeat_interval_seconds: float = DEFAULT_HEARTBEAT_INTERVAL_SECONDS,
        inactivity_timeout_seconds: float = DEFAULT_SESSION_INACTIVITY_TIMEOUT_SECONDS,
        telemetry_publish_interval_seconds: float = DEFAULT_TELEMETRY_PUBLISH_INTERVAL_SECONDS,
    ) -> None:
        """Initialize a Client with optional raw TCP/UDP socket dependency injection."""
        if heartbeat_interval_seconds <= 0:
            raise ValueError("heartbeat_interval_seconds must be > 0.")
        if inactivity_timeout_seconds <= 0:
            raise ValueError("inactivity_timeout_seconds must be > 0.")
        if telemetry_publish_interval_seconds <= 0:
            raise ValueError("telemetry_publish_interval_seconds must be > 0.")
        self._injected_control_plane_socket: socket.socket | None = control_plane_socket
        self._injected_data_plane_udp_socket: socket.socket | None = data_plane_udp_socket
        self._should_close_control_plane_socket: bool = control_plane_socket is None
        self._should_close_data_plane_udp_socket: bool = data_plane_udp_socket is None
        self._connect_timeout_seconds: float = connect_timeout_seconds
        self._server_discovery_port: int = server_discovery_port
        self._server_discovery_broadcast_address: str = server_discovery_broadcast_address
        self._server_discovery_timeout_seconds: float = server_discovery_timeout_seconds
        self._download_directory: Path = download_directory
        self._heartbeat_interval_seconds: float = heartbeat_interval_seconds
        self._inactivity_timeout_seconds: float = inactivity_timeout_seconds
        self._telemetry_publish_interval_seconds: float = telemetry_publish_interval_seconds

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
                on_active_streams_changed=self._handle_active_streams_changed,
            )
        )
        self._outbound_delivery_futures: dict[str, asyncio.Future[None]] = {}
        self._inflight_outbound_records: dict[str, ChatMessageRecord] = {}
        self._offline_outbox: deque[ChatMessageRecord] = deque()
        self._download_request_lock: asyncio.Lock = asyncio.Lock()

        self._frame_buffer: ControlPlaneFrameBuffer = ControlPlaneFrameBuffer()
        self._send_lock: asyncio.Lock = asyncio.Lock()
        self._receive_loop_task: asyncio.Task[None] | None = None
        self._udp_receive_loop_task: asyncio.Task[None] | None = None
        self._heartbeat_loop_task: asyncio.Task[None] | None = None
        self._telemetry_publish_loop_task: asyncio.Task[None] | None = None
        self._last_telemetry_publish_monotonic_seconds: float = 0.0
        self._last_published_retransmission_count: int = 0
        self._has_published_round_trip_time_sample: bool = False
        self._last_server_activity_monotonic_seconds: float = 0.0
        self._disconnect_reason_override: str | None = None
        self._presence_queues: set[asyncio.Queue[tuple[OnlineUserPresence, ...]]] = set()
        self._incoming_message_queues: set[asyncio.Queue[ClientChatMessage]] = set()
        self._file_card_queues: set[asyncio.Queue[ClientFileCard]] = set()
        self._event_queues: set[asyncio.Queue[ClientSessionEvent]] = set()
        self._is_connected: bool = False
        self._is_server_unreachable: bool = False
        self._reconnect_credentials: _ReconnectCredentials | None = None

    @property
    def is_connected(self) -> bool:
        """Return True when this Client currently holds an active authenticated Session."""
        return self._is_connected

    @property
    def is_server_unreachable(self) -> bool:
        """Return True when an authenticated Session dropped and is waiting to reconnect."""
        return self._is_server_unreachable

    @property
    def offline_session_snapshot(self) -> ClientSessionSnapshot | None:
        """Return the last authenticated Session snapshot while in OfflineReconnecting mode."""
        if not self._is_server_unreachable or self._reconnect_credentials is None:
            return None
        return self._reconnect_credentials.last_session_snapshot

    @property
    def offline_outbox_count(self) -> int:
        """Return the number of text messages waiting in the in-memory Offline Outbox."""
        return len(self._offline_outbox)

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

    @property
    def heartbeats_sent_count(self) -> int:
        """Return the number of UDP HEARTBEAT packets sent on the active Data Plane link."""
        if self._data_plane_link is None:
            return 0
        return self._data_plane_link.heartbeats_sent_count

    @property
    def heartbeats_acknowledged_count(self) -> int:
        """Return the number of UDP HEARTBEAT_ACK packets received on the active link."""
        if self._data_plane_link is None:
            return 0
        return self._data_plane_link.heartbeats_acknowledged_count

    def get_verified_download_file(self, file_id: str) -> tuple[str, Path] | None:
        """Return `(filename, verified_file_path)` when file_id has been downloaded and verified."""
        return self._file_transfer_manager.get_verified_download_file(file_id)

    @staticmethod
    def _build_stream_telemetry_entry(
        *,
        stream_id: int,
        stream_kind: str,
        label: str,
        state: str,
        stream_metrics: DataPlaneStreamTelemetrySnapshot | None,
        file_id: str | None = None,
        progress_percentage: float | None = None,
    ) -> NetworkStreamTelemetryEntry:
        """Assemble a NetworkStreamTelemetryEntry from optional per-Stream link counters."""
        return NetworkStreamTelemetryEntry(
            stream_id=stream_id,
            stream_kind=stream_kind,
            label=label,
            state=state,
            in_flight_packet_count=(
                stream_metrics.in_flight_packet_count if stream_metrics is not None else 0
            ),
            queued_unsent_packet_count=(
                stream_metrics.queued_unsent_packet_count
                if stream_metrics is not None
                else 0
            ),
            highest_acknowledged_sequence_number=(
                stream_metrics.highest_acknowledged_sequence_number
                if stream_metrics is not None
                else 0
            ),
            cumulative_received_sequence_number=(
                stream_metrics.cumulative_received_sequence_number
                if stream_metrics is not None
                else 0
            ),
            out_of_order_buffered_packet_count=(
                stream_metrics.out_of_order_buffered_packet_count
                if stream_metrics is not None
                else 0
            ),
            file_id=file_id,
            progress_percentage=progress_percentage,
        )

    @staticmethod
    def _build_inactive_network_telemetry_snapshot(
        *,
        control_plane_state: str,
        captured_at_iso: str,
        offline_snapshot: ClientSessionSnapshot | None = None,
        offline_outbox_count: int = 0,
    ) -> ClientNetworkTelemetrySnapshot:
        """Construct a zeroed Network Inspector snapshot for offline or disconnected states."""
        return ClientNetworkTelemetrySnapshot(
            control_plane_state=control_plane_state,
            is_encrypted=False,
            cipher_suite=None,
            session_key_fingerprint=(
                offline_snapshot.session_key_fingerprint
                if offline_snapshot is not None
                else None
            ),
            session_id=(
                offline_snapshot.session_id if offline_snapshot is not None else None
            ),
            server_control_plane_endpoint=(
                f"{offline_snapshot.server_host}:"
                f"{offline_snapshot.server_control_plane_port}"
                if offline_snapshot is not None
                else None
            ),
            local_control_plane_endpoint=None,
            local_data_plane_udp_endpoint=None,
            server_data_plane_udp_endpoint=(
                f"{offline_snapshot.server_host}:"
                f"{offline_snapshot.server_data_plane_udp_port}"
                if offline_snapshot is not None
                else None
            ),
            congestion_window_packets=0.0,
            available_window_packet_count=0,
            slow_start_threshold_packets=0.0,
            congestion_phase="idle",
            in_flight_packet_count=0,
            smoothed_round_trip_time_milliseconds=None,
            retransmission_timeout_milliseconds=(
                INITIAL_RETRANSMISSION_TIMEOUT_SECONDS * 1000.0
            ),
            sack_fast_retransmission_count=0,
            timeout_retransmission_count=0,
            total_retransmission_count=0,
            heartbeats_sent_count=0,
            heartbeats_acknowledged_count=0,
            offline_outbox_count=offline_outbox_count,
            active_streams=(),
            captured_at_iso=captured_at_iso,
        )

    def build_network_telemetry_snapshot(self) -> ClientNetworkTelemetrySnapshot:
        """Build an immutable live Network Inspector snapshot without exposing raw key material."""
        captured_at_iso = _format_utc_timestamp_iso()
        if (
            self._is_connected
            and self._session_snapshot is not None
            and self._data_plane_link is not None
        ):
            session_snapshot = self._session_snapshot
            link_telemetry = self._data_plane_link.build_telemetry_snapshot()
            stream_metrics_by_id = self._data_plane_link.build_stream_telemetry_snapshots()
            active_streams: list[NetworkStreamTelemetryEntry] = [
                self._build_stream_telemetry_entry(
                    stream_id=static_stream_id,
                    stream_kind=static_kind,
                    label=static_label,
                    state="open",
                    stream_metrics=stream_metrics_by_id.get(static_stream_id),
                )
                for static_stream_id, static_kind, static_label in (
                    (GLOBAL_ROOM_STREAM_ID, "global_chat", "Global Room"),
                    (DIRECT_MESSAGE_STREAM_ID, "direct_chat", "Direct Messages"),
                )
            ]

            for transfer_summary in self._file_transfer_manager.active_transfer_stream_summaries():
                transfer_metrics = stream_metrics_by_id.get(transfer_summary.stream_id)
                stream_kind = (
                    "file_upload"
                    if transfer_summary.transfer_direction == "upload"
                    else "file_download"
                )
                stream_state = (
                    "reset"
                    if transfer_metrics is not None and transfer_metrics.is_reset
                    else "open"
                )
                active_streams.append(
                    self._build_stream_telemetry_entry(
                        stream_id=transfer_summary.stream_id,
                        stream_kind=stream_kind,
                        label=transfer_summary.filename,
                        state=stream_state,
                        stream_metrics=transfer_metrics,
                        file_id=transfer_summary.file_id or None,
                        progress_percentage=transfer_summary.progress_percentage,
                    )
                )

            congestion_phase = (
                "slow_start"
                if link_telemetry.congestion_window_packets
                < link_telemetry.slow_start_threshold_packets
                else "congestion_avoidance"
            )
            smoothed_round_trip_time_milliseconds = (
                link_telemetry.smoothed_round_trip_time_seconds * 1000.0
                if link_telemetry.smoothed_round_trip_time_seconds is not None
                else None
            )
            return ClientNetworkTelemetrySnapshot(
                control_plane_state="connected",
                is_encrypted=session_snapshot.is_encrypted,
                cipher_suite=(
                    SESSION_CIPHER_SUITE_LABEL if session_snapshot.is_encrypted else None
                ),
                session_key_fingerprint=session_snapshot.session_key_fingerprint,
                session_id=session_snapshot.session_id,
                server_control_plane_endpoint=(
                    f"{session_snapshot.server_host}:"
                    f"{session_snapshot.server_control_plane_port}"
                ),
                local_control_plane_endpoint=(
                    f"{session_snapshot.local_ip_address}:"
                    f"{session_snapshot.local_control_plane_tcp_port}"
                ),
                local_data_plane_udp_endpoint=(
                    f"{session_snapshot.local_ip_address}:"
                    f"{session_snapshot.local_data_plane_udp_port}"
                ),
                server_data_plane_udp_endpoint=(
                    f"{session_snapshot.server_host}:"
                    f"{session_snapshot.server_data_plane_udp_port}"
                ),
                congestion_window_packets=link_telemetry.congestion_window_packets,
                available_window_packet_count=link_telemetry.available_window_packet_count,
                slow_start_threshold_packets=link_telemetry.slow_start_threshold_packets,
                congestion_phase=congestion_phase,
                in_flight_packet_count=link_telemetry.in_flight_packet_count,
                smoothed_round_trip_time_milliseconds=smoothed_round_trip_time_milliseconds,
                retransmission_timeout_milliseconds=(
                    link_telemetry.retransmission_timeout_seconds * 1000.0
                ),
                sack_fast_retransmission_count=link_telemetry.fast_retransmission_count,
                timeout_retransmission_count=link_telemetry.timeout_retransmission_count,
                total_retransmission_count=link_telemetry.total_retransmission_count,
                heartbeats_sent_count=self._data_plane_link.heartbeats_sent_count,
                heartbeats_acknowledged_count=(
                    self._data_plane_link.heartbeats_acknowledged_count
                ),
                offline_outbox_count=len(self._offline_outbox),
                active_streams=tuple(active_streams),
                captured_at_iso=captured_at_iso,
            )

        if self._is_server_unreachable and self._reconnect_credentials is not None:
            return self._build_inactive_network_telemetry_snapshot(
                control_plane_state="offline_reconnecting",
                captured_at_iso=captured_at_iso,
                offline_snapshot=self._reconnect_credentials.last_session_snapshot,
                offline_outbox_count=len(self._offline_outbox),
            )

        return self._build_inactive_network_telemetry_snapshot(
            control_plane_state="disconnected",
            captured_at_iso=captured_at_iso,
        )

    def _publish_network_telemetry_snapshot(self, *, should_force: bool = False) -> None:
        """Publish a live `network_telemetry` SSE event, throttling high-frequency packet ticks."""
        if not self._event_queues:
            return
        try:
            current_monotonic_seconds = asyncio.get_running_loop().time()
        except RuntimeError:
            current_monotonic_seconds = 0.0

        telemetry_snapshot = self.build_network_telemetry_snapshot()
        has_retransmission_change = (
            telemetry_snapshot.total_retransmission_count
            != self._last_published_retransmission_count
        )
        has_first_round_trip_time_sample = (
            not self._has_published_round_trip_time_sample
            and telemetry_snapshot.smoothed_round_trip_time_milliseconds is not None
        )
        elapsed_since_last_seconds = (
            current_monotonic_seconds - self._last_telemetry_publish_monotonic_seconds
        )
        if (
            not should_force
            and not has_retransmission_change
            and not has_first_round_trip_time_sample
            and elapsed_since_last_seconds
            < MINIMUM_EVENT_DRIVEN_TELEMETRY_INTERVAL_SECONDS
        ):
            return

        self._last_telemetry_publish_monotonic_seconds = current_monotonic_seconds
        self._last_published_retransmission_count = (
            telemetry_snapshot.total_retransmission_count
        )
        self._has_published_round_trip_time_sample = (
            telemetry_snapshot.smoothed_round_trip_time_milliseconds is not None
        )
        self._publish_client_event(
            "network_telemetry",
            {"telemetry": telemetry_snapshot.to_dictionary()},
        )

    def _handle_data_plane_telemetry_changed(self) -> None:
        """Respond to DataPlaneSessionLink ACK, heartbeat, or retransmission changes."""
        self._publish_network_telemetry_snapshot(should_force=False)

    def _handle_active_streams_changed(self) -> None:
        """Immediately publish telemetry when a File Transfer Stream opens, resets, or closes."""
        self._publish_network_telemetry_snapshot(should_force=True)

    async def _run_telemetry_publish_loop(self) -> None:
        """Periodically publish fresh live Network Inspector telemetry while connected."""
        while self._is_connected:
            await asyncio.sleep(self._telemetry_publish_interval_seconds)
            if not self._is_connected:
                break
            self._publish_network_telemetry_snapshot(should_force=True)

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

    def _build_disconnected_event_payload(
        self,
        disconnect_reason: str,
        *,
        is_server_unreachable: bool = False,
    ) -> dict[str, object]:
        """Construct the standardized session_disconnected event payload."""
        if is_server_unreachable and self._reconnect_credentials is not None:
            return {
                "reason": disconnect_reason,
                "is_connected": False,
                "is_encrypted": False,
                "is_server_unreachable": True,
                "session": None,
                "offline_session": (
                    self._reconnect_credentials.last_session_snapshot.to_dictionary()
                ),
                "offline_outbox_count": len(self._offline_outbox),
                "online_users": [],
                "global_room_messages": [
                    message_record.to_dictionary()
                    for message_record in self._chat_history_store.global_room_messages
                ],
                "direct_messages": {
                    other_username: [
                        message_record.to_dictionary()
                        for message_record in thread_messages
                    ]
                    for other_username, thread_messages in (
                        self._chat_history_store.direct_messages_by_username.items()
                    )
                },
                "file_cards": [
                    file_card.to_dictionary()
                    for file_card in self._chat_history_store.file_cards
                ],
            }
        return {
            "reason": disconnect_reason,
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

    async def reconnect(self) -> ClientSessionSnapshot:
        """Re-run X25519 handshake and authentication after Server outage and flush Offline Outbox."""
        if self._is_connected:
            raise ClientControlPlaneError(
                "Client already holds an active Session.",
                error_code="ALREADY_CONNECTED",
            )
        if self._reconnect_credentials is None:
            raise ClientControlPlaneError(
                "No previous Session available to reconnect.",
                error_code="NO_RECONNECT_SESSION",
            )
        credentials = self._reconnect_credentials
        return await self.connect_and_authenticate(
            server_host=credentials.server_host,
            server_control_plane_port=credentials.server_control_plane_port,
            username=credentials.username,
            password=credentials.password,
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

        is_resuming_offline_session = (
            self._is_server_unreachable
            and self._reconnect_credentials is not None
            and self._reconnect_credentials.username == username
        )

        event_loop = asyncio.get_running_loop()
        self._frame_buffer = ControlPlaneFrameBuffer()
        self._online_users = ()
        if not is_resuming_offline_session:
            self._is_server_unreachable = False
            self._reconnect_credentials = None
            self._offline_outbox.clear()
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
                on_authenticated_activity=self._record_server_activity,
                on_telemetry_changed=self._handle_data_plane_telemetry_changed,
            )
            await data_plane_link.start()
            self._data_plane_link = data_plane_link
            self._session_snapshot = snapshot
            self._reconnect_credentials = _ReconnectCredentials(
                server_host=server_host,
                server_control_plane_port=server_control_plane_port,
                username=snapshot.username,
                password=password,
                last_session_snapshot=snapshot,
            )
            self._is_server_unreachable = False
            self._disconnect_reason_override = None
            self._last_server_activity_monotonic_seconds = event_loop.time()
            self._last_telemetry_publish_monotonic_seconds = 0.0
            self._last_published_retransmission_count = 0
            self._has_published_round_trip_time_sample = False
            self._is_connected = True
            self._publish_client_event(
                "session_connected",
                {
                    "is_connected": True,
                    "is_encrypted": snapshot.is_encrypted,
                    "is_server_unreachable": False,
                    "is_resumed_session": is_resuming_offline_session,
                    "offline_outbox_count": len(self._offline_outbox),
                    "session": snapshot.to_dictionary(),
                },
            )
            self._publish_network_telemetry_snapshot(should_force=True)
            self._udp_receive_loop_task = event_loop.create_task(
                self._run_data_plane_receive_loop()
            )
            self._receive_loop_task = event_loop.create_task(
                self._run_control_plane_receive_loop()
            )
            self._heartbeat_loop_task = event_loop.create_task(
                self._run_heartbeat_loop()
            )
            self._telemetry_publish_loop_task = event_loop.create_task(
                self._run_telemetry_publish_loop()
            )
            self._flush_offline_outbox()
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
        if self._is_server_unreachable:
            raise ServerUnreachableError(
                "Server unreachable — reconnect before uploading files."
            )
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
        if self._is_server_unreachable:
            raise ServerUnreachableError(
                "Server unreachable — reconnect before downloading files."
            )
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
        """Gracefully send STREAM_RESET on active transfers, send DISCONNECT, and close sockets."""
        has_active_connection = self._is_connected
        has_unreachable_server_state = self._is_server_unreachable
        self._is_connected = False
        self._is_server_unreachable = False
        self._reconnect_credentials = None
        self._offline_outbox.clear()
        self._inflight_outbound_records.clear()

        await self._stop_data_plane_runtime(should_mark_interrupted=False)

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
        self._clear_conversation_history()
        if has_active_connection or has_unreachable_server_state:
            self._publish_client_event(
                "session_disconnected",
                self._build_disconnected_event_payload(
                    str(DisconnectReason.USER_REQUESTED),
                    is_server_unreachable=False,
                ),
            )
            self._publish_network_telemetry_snapshot(should_force=True)

    def _start_outbound_chat_message(
        self,
        *,
        scope: ChatScope,
        recipient_username: str | None,
        body: str,
    ) -> ClientChatMessage:
        """Validate, store, publish, and either dispatch over UDP or queue in Offline Outbox."""
        active_username: str | None = None
        is_dispatching_online = False
        if (
            self._is_connected
            and self._session_snapshot is not None
            and self._data_plane_link is not None
        ):
            active_username = self._session_snapshot.username
            is_dispatching_online = True
        elif self._is_server_unreachable and self._reconnect_credentials is not None:
            active_username = self._reconnect_credentials.username
            is_dispatching_online = False
        else:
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
        if scope == ChatScope.DIRECT:
            if not isinstance(recipient_username, str):
                raise ValueError("Direct Message requires a recipient username.")
            validated_recipient = validate_username(recipient_username.strip())
            if validated_recipient == active_username:
                raise ValueError("Direct Messages must target another User.")

        wire_record = ChatMessageRecord(
            message_id=str(uuid.uuid4()),
            sender_username=active_username,
            scope=scope,
            body=body,
            sent_at_iso=_format_utc_timestamp_iso(),
            recipient_username=validated_recipient,
        )
        initial_delivery_state = (
            MessageDeliveryState.SENDING
            if is_dispatching_online
            else MessageDeliveryState.QUEUED
        )
        initial_client_message = ClientChatMessage.from_wire_record(
            wire_record,
            delivery_state=initial_delivery_state,
        )
        self._chat_history_store.store_message(
            initial_client_message,
            local_username=active_username,
        )
        if not is_dispatching_online:
            self._offline_outbox.append(wire_record)
            self._publish_client_event(
                "chat_message",
                {
                    "message": initial_client_message.to_dictionary(),
                    "offline_outbox_count": len(self._offline_outbox),
                },
            )
            self._publish_network_telemetry_snapshot(should_force=True)
            return initial_client_message

        self._publish_client_event(
            "chat_message",
            {"message": initial_client_message.to_dictionary()},
        )
        self._enqueue_wire_chat_record_on_data_plane(wire_record)
        return initial_client_message

    def _enqueue_wire_chat_record_on_data_plane(
        self,
        wire_record: ChatMessageRecord,
    ) -> None:
        """Enqueue a validated ChatMessageRecord onto Stream 0 or Stream 1 and track ACK."""
        if self._data_plane_link is None:
            return
        target_stream_id = (
            DIRECT_MESSAGE_STREAM_ID
            if wire_record.scope == ChatScope.DIRECT
            else GLOBAL_ROOM_STREAM_ID
        )
        self._inflight_outbound_records[wire_record.message_id] = wire_record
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

    def _update_and_publish_delivery_state(
        self,
        *,
        message_id: str,
        delivery_state: MessageDeliveryState,
    ) -> None:
        """Update delivery_state in local history and publish a message_delivery SSE event."""
        updated_message = self._chat_history_store.update_delivery_state(
            message_id=message_id,
            delivery_state=delivery_state,
        )
        if updated_message is not None:
            self._publish_client_event(
                "message_delivery",
                {
                    "message_id": updated_message.message_id,
                    "scope": str(updated_message.scope),
                    "recipient_username": updated_message.recipient_username,
                    "delivery_state": str(updated_message.delivery_state),
                    "offline_outbox_count": len(self._offline_outbox),
                },
            )

    def _flush_offline_outbox(self) -> None:
        """Flush queued in-memory Offline Outbox messages in strict FIFO order after reconnect."""
        if not self._is_connected or self._data_plane_link is None:
            return
        while self._offline_outbox:
            queued_wire_record = self._offline_outbox.popleft()
            self._update_and_publish_delivery_state(
                message_id=queued_wire_record.message_id,
                delivery_state=MessageDeliveryState.SENDING,
            )
            self._enqueue_wire_chat_record_on_data_plane(queued_wire_record)

    def _requeue_unacknowledged_outbound_messages(self) -> None:
        """Preserve any unacknowledged in-flight chat messages at the front of Offline Outbox."""
        if not self._inflight_outbound_records:
            return
        unacknowledged_records = list(self._inflight_outbound_records.values())
        self._inflight_outbound_records.clear()
        self._outbound_delivery_futures.clear()
        existing_queued_ids = {record.message_id for record in self._offline_outbox}
        for unacknowledged_record in reversed(unacknowledged_records):
            if unacknowledged_record.message_id in existing_queued_ids:
                continue
            self._offline_outbox.appendleft(unacknowledged_record)
            self._update_and_publish_delivery_state(
                message_id=unacknowledged_record.message_id,
                delivery_state=MessageDeliveryState.QUEUED,
            )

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
        self._inflight_outbound_records.pop(message_id, None)
        self._update_and_publish_delivery_state(
            message_id=message_id,
            delivery_state=MessageDeliveryState.DELIVERED,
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
        self._inflight_outbound_records.clear()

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

    def _record_server_activity(self) -> None:
        """Refresh the timestamp of the last authenticated Server packet or frame."""
        try:
            self._last_server_activity_monotonic_seconds = asyncio.get_running_loop().time()
        except RuntimeError:
            pass

    async def _run_heartbeat_loop(self) -> None:
        """Send periodic encrypted UDP HEARTBEAT packets and detect Server inactivity timeouts."""
        event_loop = asyncio.get_running_loop()
        check_interval_seconds = min(
            self._heartbeat_interval_seconds,
            max(0.05, self._inactivity_timeout_seconds / 4.0),
        )
        next_heartbeat_monotonic_seconds = (
            event_loop.time() + self._heartbeat_interval_seconds
        )
        while self._is_connected:
            await asyncio.sleep(check_interval_seconds)
            if not self._is_connected:
                break
            current_monotonic_seconds = event_loop.time()
            if (
                current_monotonic_seconds - self._last_server_activity_monotonic_seconds
                >= self._inactivity_timeout_seconds
            ):
                self._disconnect_reason_override = HEARTBEAT_TIMEOUT_DISCONNECT_REASON
                if self._control_plane_socket is not None:
                    try:
                        self._control_plane_socket.close()
                    except OSError:
                        pass
                if (
                    self._receive_loop_task is not None
                    and not self._receive_loop_task.done()
                ):
                    self._receive_loop_task.cancel()
                break
            if (
                current_monotonic_seconds >= next_heartbeat_monotonic_seconds
                and self._data_plane_link is not None
            ):
                try:
                    self._data_plane_link.send_heartbeat()
                except (DataPlanePacketError, ConnectionError, OSError):
                    pass
                next_heartbeat_monotonic_seconds = (
                    current_monotonic_seconds + self._heartbeat_interval_seconds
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
                self._record_server_activity()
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
            if self._disconnect_reason_override != HEARTBEAT_TIMEOUT_DISCONNECT_REASON:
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
            resolved_disconnect_reason = (
                self._disconnect_reason_override
                if self._disconnect_reason_override is not None
                else disconnect_reason
            )
            self._disconnect_reason_override = None
            await self._stop_data_plane_runtime(
                should_mark_interrupted=is_unexpected_disconnect,
            )
            self._is_connected = False
            self._reset_session_resources()
            if is_unexpected_disconnect and self._reconnect_credentials is not None:
                self._is_server_unreachable = True
                self._requeue_unacknowledged_outbound_messages()
                self._publish_client_event(
                    "session_disconnected",
                    self._build_disconnected_event_payload(
                        resolved_disconnect_reason,
                        is_server_unreachable=True,
                    ),
                )
                self._publish_network_telemetry_snapshot(should_force=True)
            else:
                self._clear_conversation_history()
                if is_unexpected_disconnect:
                    self._publish_client_event(
                        "session_disconnected",
                        self._build_disconnected_event_payload(
                            resolved_disconnect_reason,
                            is_server_unreachable=False,
                        ),
                    )
                    self._publish_network_telemetry_snapshot(should_force=True)

    async def _stop_data_plane_runtime(
        self,
        *,
        should_mark_interrupted: bool = False,
    ) -> None:
        """Cancel heartbeats, active File Transfers, UDP receive loop, and DataPlaneSessionLink."""
        if self._heartbeat_loop_task is not None:
            current_running_task = asyncio.current_task()
            if self._heartbeat_loop_task is not current_running_task:
                self._heartbeat_loop_task.cancel()
                await asyncio.gather(self._heartbeat_loop_task, return_exceptions=True)
            self._heartbeat_loop_task = None
        if self._telemetry_publish_loop_task is not None:
            current_running_task = asyncio.current_task()
            if self._telemetry_publish_loop_task is not current_running_task:
                self._telemetry_publish_loop_task.cancel()
                await asyncio.gather(
                    self._telemetry_publish_loop_task,
                    return_exceptions=True,
                )
            self._telemetry_publish_loop_task = None
        await self._file_transfer_manager.stop_all_transfers(
            data_plane_link=self._data_plane_link,
            should_mark_interrupted=should_mark_interrupted,
        )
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
