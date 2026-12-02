"""Per-Session reliable multi-stream UDP Data Plane link."""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
import socket
import time

from lanstream.protocol import (
    DATA_PLANE_FLAG_RETRANSMISSION,
    FIRST_CLIENT_FILE_TRANSFER_STREAM_ID,
    GLOBAL_ROOM_STREAM_ID,
    AuthenticatedDataPlanePacket,
    DataPlanePacketError,
    DataPlanePacketType,
    RawDataPlaneDatagram,
    SelectiveAcknowledgmentExtension,
    StreamResetRecord,
    decode_heartbeat_timestamp_payload,
    decrypt_data_plane_datagram,
    encode_encrypted_data_plane_packet,
    encode_heartbeat_timestamp_payload,
    parse_raw_data_plane_datagram,
)
from lanstream.security import AesGcmSessionCipher, CryptographicVerificationError
from lanstream.transport.cubic_congestion import (
    INITIAL_CONGESTION_WINDOW_PACKETS,
    MAXIMUM_CONGESTION_WINDOW_PACKETS,
    MINIMUM_CONGESTION_WINDOW_PACKETS,
    CubicCongestionController,
)
from lanstream.transport.round_trip_time_estimator import (
    INITIAL_RETRANSMISSION_TIMEOUT_SECONDS,
    AdaptiveRoundTripTimeEstimator,
)
from lanstream.transport.selective_acknowledgment import (
    DeliveredFileStreamSegment,
    DeliveredStreamMessage,
    OutboundStreamSegment,
    StreamReceiveBuffer,
    StreamSendTracker,
)

DEFAULT_RETRANSMISSION_CHECK_INTERVAL_SECONDS: float = 0.025


def disable_windows_udp_connection_reset(udp_socket: socket.socket) -> None:
    """Suppress Windows ICMP Port Unreachable WinError 10054 on a bound UDP socket."""
    if hasattr(socket, "SIO_UDP_CONNRESET"):
        try:
            udp_socket.ioctl(socket.SIO_UDP_CONNRESET, False)
        except OSError:
            pass


class DataPlaneLinkClosedError(ConnectionError):
    """Raised when an outbound Data Plane message is cancelled due to Session teardown."""


@dataclass(frozen=True)
class DataPlaneTelemetrySnapshot:
    """Live congestion control, round-trip time, and SACK retransmission telemetry for one link."""

    session_id: int
    congestion_window_packets: float
    available_window_packet_count: int
    slow_start_threshold_packets: float
    smoothed_round_trip_time_seconds: float | None
    retransmission_timeout_seconds: float
    in_flight_packet_count: int
    fast_retransmission_count: int
    timeout_retransmission_count: int

    @property
    def total_retransmission_count(self) -> int:
        """Return total packets selectively retransmitted via SACK fast-retransmit or timeout."""
        return self.fast_retransmission_count + self.timeout_retransmission_count


@dataclass(frozen=True)
class DataPlaneStreamTelemetrySnapshot:
    """Live per-Stream packet window and ordering counters on a DataPlaneSessionLink."""

    stream_id: int
    in_flight_packet_count: int
    queued_unsent_packet_count: int
    highest_acknowledged_sequence_number: int
    cumulative_received_sequence_number: int
    out_of_order_buffered_packet_count: int
    is_reset: bool


MessageDeliveredCallback = Callable[[DeliveredStreamMessage], None]
FileStreamSegmentCallback = Callable[[DeliveredFileStreamSegment], None]
StreamResetCallback = Callable[[int, StreamResetRecord], None]
AuthenticatedActivityCallback = Callable[[], None]
TelemetryChangedCallback = Callable[[], None]


class DataPlaneSessionLink:
    """Reliable, encrypted multi-stream UDP endpoint pairing SACK, RFC 6298 timeout, and CUBIC."""

    def __init__(
        self,
        *,
        session_id: int,
        session_cipher: AesGcmSessionCipher,
        udp_socket: socket.socket,
        remote_udp_address: tuple[str, int],
        on_message_delivered: MessageDeliveredCallback | None = None,
        on_file_stream_segment: FileStreamSegmentCallback | None = None,
        on_stream_reset: StreamResetCallback | None = None,
        on_authenticated_activity: AuthenticatedActivityCallback | None = None,
        on_telemetry_changed: TelemetryChangedCallback | None = None,
        initial_retransmission_timeout_seconds: float = INITIAL_RETRANSMISSION_TIMEOUT_SECONDS,
        retransmission_check_interval_seconds: float = DEFAULT_RETRANSMISSION_CHECK_INTERVAL_SECONDS,
        initial_congestion_window_packets: float = INITIAL_CONGESTION_WINDOW_PACKETS,
        minimum_congestion_window_packets: float = MINIMUM_CONGESTION_WINDOW_PACKETS,
        maximum_congestion_window_packets: float = MAXIMUM_CONGESTION_WINDOW_PACKETS,
    ) -> None:
        """Configure per-Session UDP transport over an explicit non-blocking raw UDP socket."""
        self._session_id: int = session_id
        self._session_cipher: AesGcmSessionCipher = session_cipher
        self._udp_socket: socket.socket = udp_socket
        self._remote_udp_address: tuple[str, int] = remote_udp_address
        self._on_message_delivered: MessageDeliveredCallback | None = on_message_delivered
        self._on_file_stream_segment: FileStreamSegmentCallback | None = (
            on_file_stream_segment
        )
        self._on_stream_reset: StreamResetCallback | None = on_stream_reset
        self._on_authenticated_activity: AuthenticatedActivityCallback | None = (
            on_authenticated_activity
        )
        self._on_telemetry_changed: TelemetryChangedCallback | None = (
            on_telemetry_changed
        )
        self._retransmission_check_interval_seconds: float = (
            retransmission_check_interval_seconds
        )

        self._round_trip_time_estimator: AdaptiveRoundTripTimeEstimator = (
            AdaptiveRoundTripTimeEstimator(
                initial_retransmission_timeout_seconds=initial_retransmission_timeout_seconds
            )
        )
        self._cubic_controller: CubicCongestionController = CubicCongestionController(
            initial_congestion_window_packets=initial_congestion_window_packets,
            minimum_congestion_window_packets=minimum_congestion_window_packets,
            maximum_congestion_window_packets=maximum_congestion_window_packets,
        )
        self._send_trackers_by_stream: dict[int, StreamSendTracker] = {}
        self._receive_buffers_by_stream: dict[int, StreamReceiveBuffer] = {}
        self._reset_stream_ids: set[int] = set()
        self._round_robin_stream_schedule: deque[int] = deque()
        self._scheduled_stream_ids: set[int] = set()

        self._next_link_transmission_order: int = 0
        self._next_heartbeat_sequence_number: int = 1
        self._heartbeats_sent_count: int = 0
        self._heartbeats_acknowledged_count: int = 0
        self._fast_retransmission_count: int = 0
        self._timeout_retransmission_count: int = 0
        self._timer_task: asyncio.Task[None] | None = None
        self._background_send_tasks: set[asyncio.Task[None]] = set()
        self._is_running: bool = False

    @property
    def session_id(self) -> int:
        """Return the Session identifier authenticated by this Data Plane link."""
        return self._session_id

    @property
    def remote_udp_address(self) -> tuple[str, int]:
        """Return the remote `(ip_address, udp_port)` bound to this Data Plane link."""
        return self._remote_udp_address

    @property
    def in_flight_packet_count(self) -> int:
        """Return total transmitted unacknowledged packets across all Streams on this link."""
        return sum(
            stream_tracker.in_flight_segment_count
            for stream_tracker in self._send_trackers_by_stream.values()
        )

    @property
    def heartbeats_sent_count(self) -> int:
        """Return total UDP HEARTBEAT keepalive packets transmitted by this link."""
        return self._heartbeats_sent_count

    @property
    def heartbeats_acknowledged_count(self) -> int:
        """Return total UDP HEARTBEAT_ACK responses authenticated by this link."""
        return self._heartbeats_acknowledged_count

    def build_telemetry_snapshot(self) -> DataPlaneTelemetrySnapshot:
        """Capture an immutable snapshot of CUBIC window, round-trip time, and SACK retransmissions."""
        return DataPlaneTelemetrySnapshot(
            session_id=self._session_id,
            congestion_window_packets=self._cubic_controller.congestion_window_packets,
            available_window_packet_count=self._cubic_controller.available_window_packet_count,
            slow_start_threshold_packets=self._cubic_controller.slow_start_threshold_packets,
            smoothed_round_trip_time_seconds=(
                self._round_trip_time_estimator.smoothed_round_trip_time_seconds
            ),
            retransmission_timeout_seconds=(
                self._round_trip_time_estimator.retransmission_timeout_seconds
            ),
            in_flight_packet_count=self.in_flight_packet_count,
            fast_retransmission_count=self._fast_retransmission_count,
            timeout_retransmission_count=self._timeout_retransmission_count,
        )

    def build_stream_telemetry_snapshots(self) -> dict[int, DataPlaneStreamTelemetrySnapshot]:
        """Capture per-Stream in-flight, queued, and ordering counters across known Streams."""
        known_stream_ids = (
            set(self._send_trackers_by_stream.keys())
            | set(self._receive_buffers_by_stream.keys())
            | self._reset_stream_ids
        )
        snapshots_by_stream: dict[int, DataPlaneStreamTelemetrySnapshot] = {}
        for stream_id in sorted(known_stream_ids):
            send_tracker = self._send_trackers_by_stream.get(stream_id)
            receive_buffer = self._receive_buffers_by_stream.get(stream_id)
            snapshots_by_stream[stream_id] = DataPlaneStreamTelemetrySnapshot(
                stream_id=stream_id,
                in_flight_packet_count=(
                    send_tracker.in_flight_segment_count if send_tracker is not None else 0
                ),
                queued_unsent_packet_count=(
                    send_tracker.queued_unsent_segment_count
                    if send_tracker is not None
                    else 0
                ),
                highest_acknowledged_sequence_number=(
                    send_tracker.highest_acknowledged_sequence_number
                    if send_tracker is not None
                    else 0
                ),
                cumulative_received_sequence_number=(
                    receive_buffer.cumulative_acknowledgment_number
                    if receive_buffer is not None
                    else 0
                ),
                out_of_order_buffered_packet_count=(
                    receive_buffer.out_of_order_buffered_segment_count
                    if receive_buffer is not None
                    else 0
                ),
                is_reset=stream_id in self._reset_stream_ids,
            )
        return snapshots_by_stream

    async def start(self) -> None:
        """Start the periodic per-packet timeout expiration check task on the running loop."""
        if self._is_running:
            return
        self._is_running = True
        event_loop = asyncio.get_running_loop()
        self._timer_task = event_loop.create_task(self._run_retransmission_timer_loop())

    async def stop(self) -> None:
        """Stop the timeout loop and cancel any unresolved outbound message futures."""
        self._is_running = False
        if self._timer_task is not None:
            self._timer_task.cancel()
            await asyncio.gather(self._timer_task, return_exceptions=True)
            self._timer_task = None

        pending_send_tasks = list(self._background_send_tasks)
        for send_task in pending_send_tasks:
            send_task.cancel()
        if pending_send_tasks:
            await asyncio.gather(*pending_send_tasks, return_exceptions=True)
        self._background_send_tasks.clear()

        closed_error = DataPlaneLinkClosedError(
            f"Data Plane link for Session {self._session_id} closed before acknowledgment."
        )
        for stream_tracker in self._send_trackers_by_stream.values():
            stream_tracker.cancel_all_pending(closed_error)
        self._round_robin_stream_schedule.clear()
        self._scheduled_stream_ids.clear()

    def enqueue_reliable_message(
        self,
        *,
        stream_id: int,
        payload_bytes: bytes,
    ) -> asyncio.Future[None]:
        """Segment payload_bytes onto stream_id, transmit within congestion window, and return Future."""
        event_loop = asyncio.get_running_loop()
        completion_future: asyncio.Future[None] = event_loop.create_future()
        if not self._is_running:
            completion_future.set_exception(
                DataPlaneLinkClosedError("Data Plane link is not running.")
            )
            return completion_future
        if stream_id in self._reset_stream_ids:
            completion_future.set_exception(
                DataPlaneLinkClosedError(f"Stream {stream_id} has been reset.")
            )
            return completion_future

        stream_tracker = self._get_or_create_send_tracker(stream_id)
        stream_tracker.enqueue_message_segments(payload_bytes, completion_future)
        self._schedule_stream_if_needed(stream_id)
        self._flush_send_window(event_loop.time())
        return completion_future

    async def send_reliable_message(
        self,
        *,
        stream_id: int,
        payload_bytes: bytes,
    ) -> None:
        """Send payload_bytes reliably on stream_id and await full acknowledgment."""
        completion_future = self.enqueue_reliable_message(
            stream_id=stream_id,
            payload_bytes=payload_bytes,
        )
        await completion_future

    def enqueue_stream_segment(
        self,
        *,
        stream_id: int,
        packet_type: DataPlanePacketType,
        payload_bytes: bytes,
        base_flags: int = 0,
    ) -> asyncio.Future[None]:
        """Enqueue one sequenced segment (`DATA` or `STREAM_FIN`) on a File Transfer Stream (`>= 2`)."""
        if stream_id < FIRST_CLIENT_FILE_TRANSFER_STREAM_ID:
            raise DataPlanePacketError(
                f"enqueue_stream_segment requires stream_id >= {FIRST_CLIENT_FILE_TRANSFER_STREAM_ID}."
            )
        event_loop = asyncio.get_running_loop()
        completion_future: asyncio.Future[None] = event_loop.create_future()
        if not self._is_running:
            completion_future.set_exception(
                DataPlaneLinkClosedError("Data Plane link is not running.")
            )
            return completion_future
        if stream_id in self._reset_stream_ids:
            completion_future.set_exception(
                DataPlaneLinkClosedError(f"Stream {stream_id} has been reset.")
            )
            return completion_future

        stream_tracker = self._get_or_create_send_tracker(stream_id)
        stream_tracker.enqueue_single_segment(
            packet_type=packet_type,
            payload_bytes=payload_bytes,
            base_flags=base_flags,
            completion_future=completion_future,
        )
        self._schedule_stream_if_needed(stream_id)
        self._flush_send_window(event_loop.time())
        return completion_future

    def send_heartbeat(
        self,
        utc_timestamp_milliseconds: int | None = None,
    ) -> int:
        """Transmit an encrypted UDP HEARTBEAT carrying an 8-byte UTC millisecond timestamp."""
        if not self._is_running:
            raise DataPlaneLinkClosedError("Data Plane link is not running.")
        heartbeat_sequence_number = self._next_heartbeat_sequence_number
        self._next_heartbeat_sequence_number += 1
        resolved_timestamp_milliseconds = (
            utc_timestamp_milliseconds
            if utc_timestamp_milliseconds is not None
            else int(time.time() * 1000)
        )
        heartbeat_packet_bytes = encode_encrypted_data_plane_packet(
            packet_type=DataPlanePacketType.HEARTBEAT,
            session_id=self._session_id,
            stream_id=GLOBAL_ROOM_STREAM_ID,
            sequence_number=heartbeat_sequence_number,
            plaintext_bytes=encode_heartbeat_timestamp_payload(
                resolved_timestamp_milliseconds
            ),
            session_cipher=self._session_cipher,
        )
        self._transmit_datagram_bytes(heartbeat_packet_bytes)
        self._heartbeats_sent_count += 1
        return heartbeat_sequence_number

    def send_stream_reset(self, *, stream_id: int, reason_payload_bytes: bytes) -> None:
        """Send an immediate `STREAM_RESET` (`sequence_number = 0`) and abort queued outbound segments."""
        if stream_id < FIRST_CLIENT_FILE_TRANSFER_STREAM_ID:
            raise DataPlanePacketError("STREAM_RESET is valid only for File Transfer Streams >= 2.")
        self._reset_stream_ids.add(stream_id)
        existing_tracker = self._send_trackers_by_stream.pop(stream_id, None)
        if existing_tracker is not None:
            existing_tracker.cancel_all_pending(
                DataPlaneLinkClosedError(f"Stream {stream_id} reset.")
            )
        if not self._is_running:
            return
        reset_packet_bytes = encode_encrypted_data_plane_packet(
            packet_type=DataPlanePacketType.STREAM_RESET,
            session_id=self._session_id,
            stream_id=stream_id,
            sequence_number=0,
            plaintext_bytes=reason_payload_bytes,
            session_cipher=self._session_cipher,
        )
        self._transmit_datagram_bytes(reset_packet_bytes)

    def receive_raw_datagram(self, raw_datagram_bytes: bytes) -> None:
        """Parse, authenticate, and process a raw UDP datagram; drop invalid or tampered bytes."""
        try:
            raw_datagram = parse_raw_data_plane_datagram(raw_datagram_bytes)
        except DataPlanePacketError:
            return

        if raw_datagram.header.session_id != self._session_id:
            return

        self.receive_parsed_raw_datagram(raw_datagram)

    def receive_parsed_raw_datagram(self, raw_datagram: RawDataPlaneDatagram) -> bool:
        """Verify AES-256-GCM AAD + tag on a pre-parsed datagram and update link/Stream state."""
        try:
            authenticated_packet = decrypt_data_plane_datagram(
                raw_datagram=raw_datagram,
                session_cipher=self._session_cipher,
            )
        except CryptographicVerificationError:
            # Discard tampered headers or ciphertext without altering stream or congestion state.
            return False

        current_monotonic_seconds = asyncio.get_running_loop().time()
        self._handle_authenticated_packet(
            authenticated_packet=authenticated_packet,
            current_monotonic_seconds=current_monotonic_seconds,
        )
        return True

    def check_and_retransmit_expired_packets(
        self,
        current_monotonic_seconds: float,
    ) -> int:
        """Retransmit any unacknowledged segments whose RFC 6298 timeout deadline has elapsed."""
        retransmitted_packet_count = 0
        for stream_id in sorted(self._send_trackers_by_stream.keys()):
            stream_tracker = self._send_trackers_by_stream[stream_id]
            expired_segments = stream_tracker.collect_expired_segments(
                current_monotonic_seconds
            )
            for expired_segment in expired_segments:
                has_reduced_window = self._cubic_controller.on_packet_loss(
                    lost_packet_transmission_order=(
                        expired_segment.last_transmission_link_order
                    ),
                    highest_link_transmission_order=self._next_link_transmission_order,
                    current_monotonic_seconds=current_monotonic_seconds,
                )
                if has_reduced_window:
                    self._round_trip_time_estimator.apply_timeout_backoff()
                self._retransmit_segment(
                    segment=expired_segment,
                    current_monotonic_seconds=current_monotonic_seconds,
                )
                self._timeout_retransmission_count += 1
                retransmitted_packet_count += 1
        if retransmitted_packet_count > 0 and self._on_telemetry_changed is not None:
            self._on_telemetry_changed()
        return retransmitted_packet_count

    async def _run_retransmission_timer_loop(self) -> None:
        """Periodically scan in-flight segments for RFC 6298 timeout expiration."""
        event_loop = asyncio.get_running_loop()
        while self._is_running:
            await asyncio.sleep(self._retransmission_check_interval_seconds)
            if not self._is_running:
                break
            self.check_and_retransmit_expired_packets(event_loop.time())

    def _handle_authenticated_packet(
        self,
        *,
        authenticated_packet: AuthenticatedDataPlanePacket,
        current_monotonic_seconds: float,
    ) -> None:
        """Dispatch a decrypted Data Plane packet to its Stream or heartbeat handler."""
        if self._on_authenticated_activity is not None:
            self._on_authenticated_activity()

        packet_header = authenticated_packet.header
        if packet_header.packet_type == DataPlanePacketType.HEARTBEAT:
            try:
                decode_heartbeat_timestamp_payload(
                    authenticated_packet.plaintext_bytes
                )
            except DataPlanePacketError:
                return
            heartbeat_acknowledgment_packet_bytes = encode_encrypted_data_plane_packet(
                packet_type=DataPlanePacketType.HEARTBEAT_ACK,
                session_id=self._session_id,
                stream_id=packet_header.stream_id,
                sequence_number=packet_header.sequence_number,
                plaintext_bytes=authenticated_packet.plaintext_bytes,
                session_cipher=self._session_cipher,
            )
            self._transmit_datagram_bytes(heartbeat_acknowledgment_packet_bytes)
            return

        if packet_header.packet_type == DataPlanePacketType.HEARTBEAT_ACK:
            try:
                decode_heartbeat_timestamp_payload(
                    authenticated_packet.plaintext_bytes
                )
            except DataPlanePacketError:
                return
            self._heartbeats_acknowledged_count += 1
            if self._on_telemetry_changed is not None:
                self._on_telemetry_changed()
            return

        if packet_header.packet_type in (
            DataPlanePacketType.DATA,
            DataPlanePacketType.STREAM_FIN,
        ):
            receive_buffer = self._get_or_create_receive_buffer(packet_header.stream_id)
            if packet_header.stream_id >= FIRST_CLIENT_FILE_TRANSFER_STREAM_ID:
                selective_acknowledgment, ready_file_segments = (
                    receive_buffer.accept_ordered_file_segment(
                        header=packet_header,
                        plaintext_bytes=authenticated_packet.plaintext_bytes,
                    )
                )
                self._send_acknowledgment_packet(
                    stream_id=packet_header.stream_id,
                    echoed_sequence_number=packet_header.sequence_number,
                    selective_acknowledgment=selective_acknowledgment,
                )
                if self._on_file_stream_segment is not None:
                    for ready_segment in ready_file_segments:
                        self._on_file_stream_segment(ready_segment)
                return

            if packet_header.packet_type != DataPlanePacketType.DATA:
                return
            selective_acknowledgment, ready_messages = receive_buffer.accept_segment(
                header=packet_header,
                plaintext_bytes=authenticated_packet.plaintext_bytes,
            )
            self._send_acknowledgment_packet(
                stream_id=packet_header.stream_id,
                echoed_sequence_number=packet_header.sequence_number,
                selective_acknowledgment=selective_acknowledgment,
            )
            if self._on_message_delivered is not None:
                for ready_message in ready_messages:
                    self._on_message_delivered(ready_message)
            return

        if packet_header.packet_type == DataPlanePacketType.STREAM_RESET:
            if packet_header.stream_id < FIRST_CLIENT_FILE_TRANSFER_STREAM_ID:
                return
            try:
                parsed_reset_record = StreamResetRecord.from_wire_json_bytes(
                    authenticated_packet.plaintext_bytes
                )
            except DataPlanePacketError:
                return
            self._reset_stream_ids.add(packet_header.stream_id)
            aborted_tracker = self._send_trackers_by_stream.pop(
                packet_header.stream_id,
                None,
            )
            if aborted_tracker is not None:
                aborted_tracker.cancel_all_pending(
                    DataPlaneLinkClosedError(
                        f"Remote endpoint reset Stream {packet_header.stream_id}: "
                        f"{parsed_reset_record.reason}."
                    )
                )
            if self._on_stream_reset is not None:
                self._on_stream_reset(
                    packet_header.stream_id,
                    parsed_reset_record,
                )
            return

        if packet_header.packet_type == DataPlanePacketType.ACK:
            if authenticated_packet.selective_acknowledgment is None:
                return
            stream_tracker = self._send_trackers_by_stream.get(packet_header.stream_id)
            if stream_tracker is None:
                return
            acknowledgment_outcome = stream_tracker.process_acknowledgment(
                echoed_sequence_number=packet_header.sequence_number,
                selective_acknowledgment=authenticated_packet.selective_acknowledgment,
                current_monotonic_seconds=current_monotonic_seconds,
            )
            if acknowledgment_outcome.measured_round_trip_time_seconds is not None:
                self._round_trip_time_estimator.record_round_trip_time_sample(
                    acknowledgment_outcome.measured_round_trip_time_seconds
                )
            if acknowledgment_outcome.newly_acknowledged_count > 0:
                self._cubic_controller.on_packets_acknowledged(
                    newly_acknowledged_packet_count=(
                        acknowledgment_outcome.newly_acknowledged_count
                    ),
                    current_monotonic_seconds=current_monotonic_seconds,
                    smoothed_round_trip_time_seconds=(
                        self._round_trip_time_estimator.smoothed_round_trip_time_seconds
                    ),
                )
            for missing_segment in acknowledgment_outcome.fast_retransmit_segments:
                self._cubic_controller.on_packet_loss(
                    lost_packet_transmission_order=(
                        missing_segment.last_transmission_link_order
                    ),
                    highest_link_transmission_order=self._next_link_transmission_order,
                    current_monotonic_seconds=current_monotonic_seconds,
                )
                self._retransmit_segment(
                    segment=missing_segment,
                    current_monotonic_seconds=current_monotonic_seconds,
                )
                self._fast_retransmission_count += 1

            self._flush_send_window(current_monotonic_seconds)
            if self._on_telemetry_changed is not None:
                self._on_telemetry_changed()

    def _flush_send_window(self, current_monotonic_seconds: float) -> None:
        """Transmit unsent segments in priority + round-robin Stream order up to the CUBIC window."""
        current_in_flight_count = self.in_flight_packet_count
        maximum_allowed_in_flight_count = (
            self._cubic_controller.available_window_packet_count
        )
        # Keep 1 congestion-window packet slot reserved for real-time chat Streams (0, 1)
        # so bulk File Transfer Streams (>= 2) can never cause sender-side HoL blocking.
        bulk_stream_window_limit_packets = max(1, maximum_allowed_in_flight_count - 1)
        deferred_bulk_stream_ids: list[int] = []

        while (
            current_in_flight_count < maximum_allowed_in_flight_count
            and self._round_robin_stream_schedule
        ):
            scheduled_stream_id = self._round_robin_stream_schedule.popleft()
            self._scheduled_stream_ids.discard(scheduled_stream_id)
            stream_tracker = self._send_trackers_by_stream.get(scheduled_stream_id)
            if stream_tracker is None or not stream_tracker.has_unsent_segments:
                continue

            is_bulk_file_stream = (
                scheduled_stream_id >= FIRST_CLIENT_FILE_TRANSFER_STREAM_ID
            )
            if (
                is_bulk_file_stream
                and current_in_flight_count >= bulk_stream_window_limit_packets
            ):
                deferred_bulk_stream_ids.append(scheduled_stream_id)
                continue

            next_segment = stream_tracker.pop_next_unsent_segment()
            if next_segment is None:
                continue

            self._next_link_transmission_order += 1
            stream_tracker.mark_segment_transmitted(
                next_segment,
                current_monotonic_seconds=current_monotonic_seconds,
                retransmission_timeout_seconds=(
                    self._round_trip_time_estimator.retransmission_timeout_seconds
                ),
                link_transmission_order=self._next_link_transmission_order,
            )
            serialized_packet_bytes = encode_encrypted_data_plane_packet(
                packet_type=next_segment.packet_type,
                session_id=self._session_id,
                stream_id=next_segment.stream_id,
                sequence_number=next_segment.sequence_number,
                plaintext_bytes=next_segment.plaintext_bytes,
                session_cipher=self._session_cipher,
                extra_flags=next_segment.base_flags,
            )
            self._transmit_datagram_bytes(serialized_packet_bytes)
            current_in_flight_count += 1

            if stream_tracker.has_unsent_segments:
                if (
                    is_bulk_file_stream
                    and current_in_flight_count >= bulk_stream_window_limit_packets
                ):
                    deferred_bulk_stream_ids.append(scheduled_stream_id)
                else:
                    self._schedule_stream_if_needed(scheduled_stream_id)

        for deferred_stream_id in deferred_bulk_stream_ids:
            deferred_tracker = self._send_trackers_by_stream.get(deferred_stream_id)
            if deferred_tracker is not None and deferred_tracker.has_unsent_segments:
                self._schedule_stream_if_needed(deferred_stream_id)

    def _retransmit_segment(
        self,
        *,
        segment: OutboundStreamSegment,
        current_monotonic_seconds: float,
    ) -> None:
        """Retransmit a missing segment with FLAG_RETRANSMISSION and a fresh 12-byte GCM nonce."""
        self._next_link_transmission_order += 1
        segment.record_retransmission(
            current_monotonic_seconds=current_monotonic_seconds,
            retransmission_timeout_seconds=(
                self._round_trip_time_estimator.retransmission_timeout_seconds
            ),
            link_transmission_order=self._next_link_transmission_order,
        )
        retransmitted_packet_bytes = encode_encrypted_data_plane_packet(
            packet_type=segment.packet_type,
            session_id=self._session_id,
            stream_id=segment.stream_id,
            sequence_number=segment.sequence_number,
            plaintext_bytes=segment.plaintext_bytes,
            session_cipher=self._session_cipher,
            extra_flags=segment.base_flags | DATA_PLANE_FLAG_RETRANSMISSION,
        )
        self._transmit_datagram_bytes(retransmitted_packet_bytes)

    def _send_acknowledgment_packet(
        self,
        *,
        stream_id: int,
        echoed_sequence_number: int,
        selective_acknowledgment: SelectiveAcknowledgmentExtension,
    ) -> None:
        """Transmit an encrypted ACK packet authenticating the 32-byte header+SACK as AAD."""
        acknowledgment_packet_bytes = encode_encrypted_data_plane_packet(
            packet_type=DataPlanePacketType.ACK,
            session_id=self._session_id,
            stream_id=stream_id,
            sequence_number=echoed_sequence_number,
            plaintext_bytes=b"",
            session_cipher=self._session_cipher,
            selective_acknowledgment=selective_acknowledgment,
        )
        self._transmit_datagram_bytes(acknowledgment_packet_bytes)

    def _transmit_datagram_bytes(self, raw_datagram_bytes: bytes) -> None:
        """Send one UDP datagram non-blockingly over the explicit raw UDP socket."""
        try:
            self._udp_socket.sendto(raw_datagram_bytes, self._remote_udp_address)
        except BlockingIOError:
            event_loop = asyncio.get_running_loop()
            fallback_task = event_loop.create_task(
                self._async_sendto_fallback(raw_datagram_bytes)
            )
            self._background_send_tasks.add(fallback_task)
            fallback_task.add_done_callback(self._background_send_tasks.discard)
        except OSError:
            pass

    async def _async_sendto_fallback(self, raw_datagram_bytes: bytes) -> None:
        """Fallback async UDP transmission if the kernel datagram buffer reported EWOULDBLOCK."""
        event_loop = asyncio.get_running_loop()
        try:
            await event_loop.sock_sendto(
                self._udp_socket,
                raw_datagram_bytes,
                self._remote_udp_address,
            )
        except OSError:
            pass

    def _get_or_create_send_tracker(self, stream_id: int) -> StreamSendTracker:
        """Return or initialize the independent outbound StreamSendTracker for stream_id."""
        existing_tracker = self._send_trackers_by_stream.get(stream_id)
        if existing_tracker is None:
            existing_tracker = StreamSendTracker(stream_id)
            self._send_trackers_by_stream[stream_id] = existing_tracker
        return existing_tracker

    def _get_or_create_receive_buffer(self, stream_id: int) -> StreamReceiveBuffer:
        """Return or initialize the independent inbound StreamReceiveBuffer for stream_id."""
        existing_buffer = self._receive_buffers_by_stream.get(stream_id)
        if existing_buffer is None:
            existing_buffer = StreamReceiveBuffer(stream_id)
            self._receive_buffers_by_stream[stream_id] = existing_buffer
        return existing_buffer

    def _schedule_stream_if_needed(self, stream_id: int) -> None:
        """Enqueue stream_id into the scheduler, prioritizing interactive chat Streams (0, 1)."""
        if stream_id not in self._scheduled_stream_ids:
            self._scheduled_stream_ids.add(stream_id)
            if stream_id < FIRST_CLIENT_FILE_TRANSFER_STREAM_ID:
                self._round_robin_stream_schedule.appendleft(stream_id)
            else:
                self._round_robin_stream_schedule.append(stream_id)
