"""Immutable Client Network Inspector telemetry snapshots for UI Bridge SSE streaming."""

from __future__ import annotations

from dataclasses import dataclass

SESSION_CIPHER_SUITE_LABEL: str = "AES-256-GCM (X25519 + HKDF-SHA256)"


@dataclass(frozen=True)
class ActiveFileTransferStreamSummary:
    """Read-only summary of one active File Transfer Stream (`stream_id >= 2`)."""

    stream_id: int
    transfer_direction: str
    file_id: str
    filename: str
    progress_percentage: float
    transfer_state: str


@dataclass(frozen=True)
class NetworkStreamTelemetryEntry:
    """Immutable telemetry record describing one active Data Plane Stream."""

    stream_id: int
    stream_kind: str
    label: str
    state: str
    in_flight_packet_count: int
    queued_unsent_packet_count: int
    highest_acknowledged_sequence_number: int
    cumulative_received_sequence_number: int
    out_of_order_buffered_packet_count: int
    file_id: str | None = None
    progress_percentage: float | None = None

    def to_dictionary(self) -> dict[str, object]:
        """Serialize this Stream telemetry record into a JSON-compatible dictionary."""
        return {
            "stream_id": self.stream_id,
            "stream_kind": self.stream_kind,
            "label": self.label,
            "state": self.state,
            "in_flight_packet_count": self.in_flight_packet_count,
            "queued_unsent_packet_count": self.queued_unsent_packet_count,
            "highest_acknowledged_sequence_number": (
                self.highest_acknowledged_sequence_number
            ),
            "cumulative_received_sequence_number": (
                self.cumulative_received_sequence_number
            ),
            "out_of_order_buffered_packet_count": (
                self.out_of_order_buffered_packet_count
            ),
            "file_id": self.file_id,
            "progress_percentage": (
                round(self.progress_percentage, 1)
                if self.progress_percentage is not None
                else None
            ),
        }


@dataclass(frozen=True)
class ClientNetworkTelemetrySnapshot:
    """Live Control Plane, Data Plane, CUBIC, RTT, SACK, and encryption fingerprint snapshot."""

    control_plane_state: str
    is_encrypted: bool
    cipher_suite: str | None
    session_key_fingerprint: str | None
    session_id: int | None
    server_control_plane_endpoint: str | None
    local_control_plane_endpoint: str | None
    local_data_plane_udp_endpoint: str | None
    server_data_plane_udp_endpoint: str | None
    congestion_window_packets: float
    available_window_packet_count: int
    slow_start_threshold_packets: float
    congestion_phase: str
    in_flight_packet_count: int
    smoothed_round_trip_time_milliseconds: float | None
    retransmission_timeout_milliseconds: float
    sack_fast_retransmission_count: int
    timeout_retransmission_count: int
    total_retransmission_count: int
    heartbeats_sent_count: int
    heartbeats_acknowledged_count: int
    offline_outbox_count: int
    active_streams: tuple[NetworkStreamTelemetryEntry, ...]
    captured_at_iso: str

    def to_dictionary(self) -> dict[str, object]:
        """Serialize this Network Inspector telemetry snapshot into a JSON dictionary."""
        return {
            "control_plane_state": self.control_plane_state,
            "is_encrypted": self.is_encrypted,
            "cipher_suite": self.cipher_suite,
            "session_key_fingerprint": self.session_key_fingerprint,
            "session_id": self.session_id,
            "server_control_plane_endpoint": self.server_control_plane_endpoint,
            "local_control_plane_endpoint": self.local_control_plane_endpoint,
            "local_data_plane_udp_endpoint": self.local_data_plane_udp_endpoint,
            "server_data_plane_udp_endpoint": self.server_data_plane_udp_endpoint,
            "congestion_window_packets": round(self.congestion_window_packets, 2),
            "available_window_packet_count": self.available_window_packet_count,
            "slow_start_threshold_packets": round(
                self.slow_start_threshold_packets, 2
            ),
            "congestion_phase": self.congestion_phase,
            "in_flight_packet_count": self.in_flight_packet_count,
            "smoothed_round_trip_time_milliseconds": (
                round(self.smoothed_round_trip_time_milliseconds, 2)
                if self.smoothed_round_trip_time_milliseconds is not None
                else None
            ),
            "retransmission_timeout_milliseconds": round(
                self.retransmission_timeout_milliseconds, 1
            ),
            "sack_fast_retransmission_count": self.sack_fast_retransmission_count,
            "timeout_retransmission_count": self.timeout_retransmission_count,
            "total_retransmission_count": self.total_retransmission_count,
            "heartbeats_sent_count": self.heartbeats_sent_count,
            "heartbeats_acknowledged_count": self.heartbeats_acknowledged_count,
            "offline_outbox_count": self.offline_outbox_count,
            "active_streams": [
                stream_entry.to_dictionary() for stream_entry in self.active_streams
            ],
            "captured_at_iso": self.captured_at_iso,
        }
