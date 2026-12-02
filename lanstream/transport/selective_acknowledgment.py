"""Per-Stream ordering, reorder buffers, and 64-bit Selective Acknowledgment (SACK) tracking."""

from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass, field

from lanstream.protocol import (
    DATA_PLANE_FLAG_END_OF_MESSAGE,
    DATA_PLANE_FLAG_FILE_METADATA,
    MAXIMUM_DATA_PLANE_PAYLOAD_BYTES,
    DataPlanePacketError,
    DataPlanePacketHeader,
    DataPlanePacketType,
    SelectiveAcknowledgmentExtension,
)
from lanstream.transport.cubic_congestion import MAXIMUM_CONGESTION_WINDOW_PACKETS

SELECTIVE_ACKNOWLEDGMENT_WINDOW_BITS_COUNT: int = 64
FAST_RETRANSMIT_DUPLICATE_ACKNOWLEDGMENT_THRESHOLD_COUNT: int = 3
MAXIMUM_REASSEMBLED_MESSAGE_SIZE_BYTES: int = 262_144
MAXIMUM_REORDER_BUFFER_SEGMENTS_COUNT: int = int(MAXIMUM_CONGESTION_WINDOW_PACKETS)


@dataclass(frozen=True)
class DeliveredStreamMessage:
    """Complete ordered message reassembled from one or more DATA segments on a Stream."""

    stream_id: int
    payload_bytes: bytes


@dataclass(frozen=True)
class DeliveredFileStreamSegment:
    """Ordered segment (`DATA` or `STREAM_FIN`) delivered on a File Transfer Stream (`>= 2`)."""

    stream_id: int
    sequence_number: int
    packet_type: DataPlanePacketType
    flags: int
    payload_bytes: bytes

    @property
    def is_file_metadata(self) -> bool:
        """Return True when this segment carries sequence 1 JSON FileTransferMetadata."""
        return bool(self.flags & DATA_PLANE_FLAG_FILE_METADATA)

    @property
    def is_stream_fin(self) -> bool:
        """Return True when this segment is the sequenced STREAM_FIN completion marker."""
        return self.packet_type == DataPlanePacketType.STREAM_FIN


@dataclass(frozen=True)
class BufferedInboundSegment:
    """Single decrypted reliable segment held in a Stream reorder buffer."""

    sequence_number: int
    packet_type: DataPlanePacketType
    flags: int
    plaintext_bytes: bytes


class StreamReceiveBuffer:
    """Independent per-Stream receive buffer computing 64-bit SACK bitmasks and ordered delivery."""

    def __init__(self, stream_id: int) -> None:
        """Initialize contiguous sequence state (`C = 0`) and empty reorder buffer for stream_id."""
        self._stream_id: int = stream_id
        self._cumulative_acknowledgment_number: int = 0
        self._out_of_order_segments_by_sequence: dict[int, BufferedInboundSegment] = {}
        self._reassembly_buffer_bytes: bytearray = bytearray()

    @property
    def stream_id(self) -> int:
        """Return the Stream identifier owned by this receive buffer."""
        return self._stream_id

    @property
    def cumulative_acknowledgment_number(self) -> int:
        """Return the highest contiguous sequence_number received without gaps."""
        return self._cumulative_acknowledgment_number

    @property
    def out_of_order_buffered_segment_count(self) -> int:
        """Return the count of out-of-order segments waiting in this Stream reorder buffer."""
        return len(self._out_of_order_segments_by_sequence)

    def compute_selective_acknowledgment(self) -> SelectiveAcknowledgmentExtension:
        """Build the cumulative acknowledgment number and 64-bit SACK bitmask (docs/PROTOCOL.md §4.6)."""
        bitmask_value = 0
        first_sackable_sequence = self._cumulative_acknowledgment_number + 2
        for bit_offset in range(SELECTIVE_ACKNOWLEDGMENT_WINDOW_BITS_COUNT):
            candidate_sequence_number = first_sackable_sequence + bit_offset
            if candidate_sequence_number in self._out_of_order_segments_by_sequence:
                bitmask_value |= 1 << bit_offset
        return SelectiveAcknowledgmentExtension(
            cumulative_acknowledgment_number=self._cumulative_acknowledgment_number,
            selective_acknowledgment_bitmask=bitmask_value,
        )

    def accept_segment(
        self,
        header: DataPlanePacketHeader,
        plaintext_bytes: bytes,
    ) -> tuple[SelectiveAcknowledgmentExtension, list[DeliveredStreamMessage]]:
        """Insert a reliable DATA segment, advance contiguous state, and return SACK + ready messages."""
        delivered_messages: list[DeliveredStreamMessage] = []
        for ordered_segment in self._accept_and_pop_contiguous_segments(
            header=header,
            plaintext_bytes=plaintext_bytes,
        ):
            if ordered_segment.packet_type == DataPlanePacketType.DATA:
                self._append_ordered_data_segment(
                    ordered_segment,
                    delivered_messages,
                )
        return self.compute_selective_acknowledgment(), delivered_messages

    def accept_ordered_file_segment(
        self,
        header: DataPlanePacketHeader,
        plaintext_bytes: bytes,
    ) -> tuple[SelectiveAcknowledgmentExtension, list[DeliveredFileStreamSegment]]:
        """Insert a reliable file Stream segment (`DATA` or `STREAM_FIN`) and emit ordered segments."""
        delivered_segments = [
            DeliveredFileStreamSegment(
                stream_id=self._stream_id,
                sequence_number=ordered_segment.sequence_number,
                packet_type=ordered_segment.packet_type,
                flags=ordered_segment.flags,
                payload_bytes=ordered_segment.plaintext_bytes,
            )
            for ordered_segment in self._accept_and_pop_contiguous_segments(
                header=header,
                plaintext_bytes=plaintext_bytes,
            )
        ]
        return self.compute_selective_acknowledgment(), delivered_segments

    def _accept_and_pop_contiguous_segments(
        self,
        *,
        header: DataPlanePacketHeader,
        plaintext_bytes: bytes,
    ) -> list[BufferedInboundSegment]:
        """Buffer an inbound sequenced packet within window bounds and drain newly contiguous segments."""
        sequence_number = header.sequence_number
        if sequence_number <= self._cumulative_acknowledgment_number:
            return []

        maximum_accepted_sequence = (
            self._cumulative_acknowledgment_number + MAXIMUM_REORDER_BUFFER_SEGMENTS_COUNT
        )
        if sequence_number > maximum_accepted_sequence:
            return []

        if sequence_number not in self._out_of_order_segments_by_sequence:
            self._out_of_order_segments_by_sequence[sequence_number] = (
                BufferedInboundSegment(
                    sequence_number=sequence_number,
                    packet_type=header.packet_type,
                    flags=header.flags,
                    plaintext_bytes=plaintext_bytes,
                )
            )

        contiguous_segments: list[BufferedInboundSegment] = []
        while (
            self._cumulative_acknowledgment_number + 1
            in self._out_of_order_segments_by_sequence
        ):
            next_contiguous_sequence = self._cumulative_acknowledgment_number + 1
            ordered_segment = self._out_of_order_segments_by_sequence.pop(
                next_contiguous_sequence
            )
            self._cumulative_acknowledgment_number = next_contiguous_sequence
            contiguous_segments.append(ordered_segment)
        return contiguous_segments

    def _append_ordered_data_segment(
        self,
        ordered_segment: BufferedInboundSegment,
        delivered_messages: list[DeliveredStreamMessage],
    ) -> None:
        """Append ordered DATA bytes and emit a DeliveredStreamMessage upon FLAG_END_OF_MESSAGE."""
        if (
            len(self._reassembly_buffer_bytes) + len(ordered_segment.plaintext_bytes)
            > MAXIMUM_REASSEMBLED_MESSAGE_SIZE_BYTES
        ):
            self._reassembly_buffer_bytes.clear()
            return

        self._reassembly_buffer_bytes.extend(ordered_segment.plaintext_bytes)
        if ordered_segment.flags & DATA_PLANE_FLAG_END_OF_MESSAGE:
            completed_payload_bytes = bytes(self._reassembly_buffer_bytes)
            self._reassembly_buffer_bytes.clear()
            delivered_messages.append(
                DeliveredStreamMessage(
                    stream_id=self._stream_id,
                    payload_bytes=completed_payload_bytes,
                )
            )


@dataclass
class OutboundStreamSegment:
    """Single reliable packet queued or in flight on a Stream."""

    stream_id: int
    sequence_number: int
    packet_type: DataPlanePacketType
    base_flags: int
    plaintext_bytes: bytes
    has_been_transmitted: bool = False
    is_acknowledged: bool = False
    retransmission_count: int = 0
    has_fast_retransmitted: bool = False
    first_sent_monotonic_seconds: float = 0.0
    last_sent_monotonic_seconds: float = 0.0
    retransmission_deadline_monotonic_seconds: float = 0.0
    last_transmission_link_order: int = 0

    def record_initial_transmission(
        self,
        *,
        current_monotonic_seconds: float,
        retransmission_timeout_seconds: float,
        link_transmission_order: int,
    ) -> None:
        """Record timestamps and deadline when transmitting this segment for the first time."""
        self.has_been_transmitted = True
        self.first_sent_monotonic_seconds = current_monotonic_seconds
        self.last_sent_monotonic_seconds = current_monotonic_seconds
        self.retransmission_deadline_monotonic_seconds = (
            current_monotonic_seconds + retransmission_timeout_seconds
        )
        self.last_transmission_link_order = link_transmission_order

    def record_retransmission(
        self,
        *,
        current_monotonic_seconds: float,
        retransmission_timeout_seconds: float,
        link_transmission_order: int,
    ) -> None:
        """Increment retransmission count and refresh timeout deadline on resend."""
        self.retransmission_count += 1
        self.last_sent_monotonic_seconds = current_monotonic_seconds
        self.retransmission_deadline_monotonic_seconds = (
            current_monotonic_seconds + retransmission_timeout_seconds
        )
        self.last_transmission_link_order = link_transmission_order


@dataclass
class PendingOutboundMessageCompletion:
    """Tracks unacknowledged sequence numbers belonging to one logical outbound message."""

    remaining_sequence_numbers: set[int]
    completion_future: asyncio.Future[None]


@dataclass(frozen=True)
class AcknowledgmentProcessingOutcome:
    """Summary of newly acknowledged segments, round-trip sample, and fast-retransmit candidates."""

    newly_acknowledged_count: int
    measured_round_trip_time_seconds: float | None
    fast_retransmit_segments: list[OutboundStreamSegment] = field(default_factory=list)


class StreamSendTracker:
    """Per-Stream outbound sequence allocator, unacknowledged window, and 64-bit SACK processor."""

    def __init__(self, stream_id: int) -> None:
        """Initialize outbound sequence numbering starting at 1 for stream_id."""
        self._stream_id: int = stream_id
        self._next_sequence_number: int = 1
        self._unsent_segments_queue: deque[OutboundStreamSegment] = deque()
        self._unacknowledged_segments_by_sequence: dict[int, OutboundStreamSegment] = {}
        self._message_completions_by_sequence: dict[
            int, PendingOutboundMessageCompletion
        ] = {}
        self._highest_cumulative_acknowledgment_seen: int = 0
        self._duplicate_acknowledgment_count: int = 0

    @property
    def stream_id(self) -> int:
        """Return the Stream identifier owned by this send tracker."""
        return self._stream_id

    @property
    def has_unsent_segments(self) -> bool:
        """Return True if queued segments are waiting for congestion window capacity."""
        return len(self._unsent_segments_queue) > 0

    @property
    def in_flight_segment_count(self) -> int:
        """Return the count of transmitted, not-yet-acknowledged segments on this Stream."""
        return len(self._unacknowledged_segments_by_sequence)

    @property
    def queued_unsent_segment_count(self) -> int:
        """Return the count of segments queued behind the congestion window on this Stream."""
        return len(self._unsent_segments_queue)

    @property
    def highest_acknowledged_sequence_number(self) -> int:
        """Return the highest cumulative sequence number acknowledged by the remote endpoint."""
        return self._highest_cumulative_acknowledgment_seen

    def enqueue_message_segments(
        self,
        payload_bytes: bytes,
        completion_future: asyncio.Future[None],
    ) -> list[OutboundStreamSegment]:
        """Split payload_bytes into <=1,200-byte DATA segments with FLAG_END_OF_MESSAGE on the last."""
        if len(payload_bytes) == 0:
            raise DataPlanePacketError("Reliable DATA message payload cannot be empty.")

        created_segments: list[OutboundStreamSegment] = []
        total_byte_count = len(payload_bytes)
        for chunk_start_offset_bytes in range(
            0,
            total_byte_count,
            MAXIMUM_DATA_PLANE_PAYLOAD_BYTES,
        ):
            chunk_end_offset_bytes = min(
                chunk_start_offset_bytes + MAXIMUM_DATA_PLANE_PAYLOAD_BYTES,
                total_byte_count,
            )
            is_final_chunk = chunk_end_offset_bytes == total_byte_count
            segment_flags = DATA_PLANE_FLAG_END_OF_MESSAGE if is_final_chunk else 0
            allocated_sequence_number = self._next_sequence_number
            self._next_sequence_number += 1
            outbound_segment = OutboundStreamSegment(
                stream_id=self._stream_id,
                sequence_number=allocated_sequence_number,
                packet_type=DataPlanePacketType.DATA,
                base_flags=segment_flags,
                plaintext_bytes=payload_bytes[
                    chunk_start_offset_bytes:chunk_end_offset_bytes
                ],
            )
            created_segments.append(outbound_segment)
            self._unsent_segments_queue.append(outbound_segment)

        pending_completion = PendingOutboundMessageCompletion(
            remaining_sequence_numbers={
                segment.sequence_number for segment in created_segments
            },
            completion_future=completion_future,
        )
        for segment in created_segments:
            self._message_completions_by_sequence[segment.sequence_number] = (
                pending_completion
            )
        return created_segments

    def enqueue_single_segment(
        self,
        *,
        packet_type: DataPlanePacketType,
        payload_bytes: bytes,
        base_flags: int = 0,
        completion_future: asyncio.Future[None],
    ) -> OutboundStreamSegment:
        """Enqueue one `<= 1,200`-byte reliable segment (`DATA` or `STREAM_FIN`) on this Stream."""
        if packet_type not in (DataPlanePacketType.DATA, DataPlanePacketType.STREAM_FIN):
            raise DataPlanePacketError(
                f"Only DATA and STREAM_FIN use sequenced StreamSendTracker, received {packet_type.name}."
            )
        if len(payload_bytes) == 0:
            raise DataPlanePacketError("Reliable Stream segment payload cannot be empty.")
        if len(payload_bytes) > MAXIMUM_DATA_PLANE_PAYLOAD_BYTES:
            raise DataPlanePacketError(
                f"Segment payload {len(payload_bytes)} exceeds "
                f"{MAXIMUM_DATA_PLANE_PAYLOAD_BYTES}-byte MTU budget."
            )

        allocated_sequence_number = self._next_sequence_number
        self._next_sequence_number += 1
        outbound_segment = OutboundStreamSegment(
            stream_id=self._stream_id,
            sequence_number=allocated_sequence_number,
            packet_type=packet_type,
            base_flags=base_flags,
            plaintext_bytes=payload_bytes,
        )
        self._unsent_segments_queue.append(outbound_segment)
        self._message_completions_by_sequence[allocated_sequence_number] = (
            PendingOutboundMessageCompletion(
                remaining_sequence_numbers={allocated_sequence_number},
                completion_future=completion_future,
            )
        )
        return outbound_segment

    def pop_next_unsent_segment(self) -> OutboundStreamSegment | None:
        """Pop the next unsent segment in FIFO order to transmit onto the wire."""
        if not self._unsent_segments_queue:
            return None
        return self._unsent_segments_queue.popleft()

    def mark_segment_transmitted(
        self,
        segment: OutboundStreamSegment,
        *,
        current_monotonic_seconds: float,
        retransmission_timeout_seconds: float,
        link_transmission_order: int,
    ) -> None:
        """Record initial transmission metadata and insert into the unacknowledged map."""
        segment.record_initial_transmission(
            current_monotonic_seconds=current_monotonic_seconds,
            retransmission_timeout_seconds=retransmission_timeout_seconds,
            link_transmission_order=link_transmission_order,
        )
        self._unacknowledged_segments_by_sequence[segment.sequence_number] = segment

    def process_acknowledgment(
        self,
        *,
        echoed_sequence_number: int,
        selective_acknowledgment: SelectiveAcknowledgmentExtension,
        current_monotonic_seconds: float,
    ) -> AcknowledgmentProcessingOutcome:
        """Apply cumulative acknowledgment + 64-bit SACK bitmask, sample Karn round-trip time, and detect gaps."""
        cumulative_acknowledgment_number = (
            selective_acknowledgment.cumulative_acknowledgment_number
        )
        selective_acknowledgment_bitmask = (
            selective_acknowledgment.selective_acknowledgment_bitmask
        )

        # Karn's algorithm: sample round-trip time only if the echoed sequence was still
        # unacknowledged prior to this ACK and has never been retransmitted.
        measured_round_trip_time_seconds: float | None = None
        echoed_segment = self._unacknowledged_segments_by_sequence.get(
            echoed_sequence_number
        )
        if echoed_segment is not None and echoed_segment.retransmission_count == 0:
            is_echoed_covered_by_cumulative = (
                echoed_sequence_number <= cumulative_acknowledgment_number
            )
            echoed_sack_bit_offset = (
                echoed_sequence_number - cumulative_acknowledgment_number - 2
            )
            is_echoed_covered_by_sack = (
                0
                <= echoed_sack_bit_offset
                < SELECTIVE_ACKNOWLEDGMENT_WINDOW_BITS_COUNT
                and bool(
                    selective_acknowledgment_bitmask & (1 << echoed_sack_bit_offset)
                )
            )
            if is_echoed_covered_by_cumulative or is_echoed_covered_by_sack:
                measured_round_trip_time_seconds = max(
                    0.0,
                    current_monotonic_seconds - echoed_segment.first_sent_monotonic_seconds,
                )

        newly_acknowledged_sequences: list[int] = []
        for pending_sequence_number in list(
            self._unacknowledged_segments_by_sequence.keys()
        ):
            if pending_sequence_number <= cumulative_acknowledgment_number:
                newly_acknowledged_sequences.append(pending_sequence_number)
                continue
            sack_bit_offset = (
                pending_sequence_number - cumulative_acknowledgment_number - 2
            )
            if (
                0 <= sack_bit_offset < SELECTIVE_ACKNOWLEDGMENT_WINDOW_BITS_COUNT
                and (selective_acknowledgment_bitmask & (1 << sack_bit_offset))
            ):
                newly_acknowledged_sequences.append(pending_sequence_number)

        for acknowledged_sequence_number in newly_acknowledged_sequences:
            acknowledged_segment = self._unacknowledged_segments_by_sequence.pop(
                acknowledged_sequence_number,
                None,
            )
            if acknowledged_segment is not None:
                acknowledged_segment.is_acknowledged = True
            self._resolve_message_completion_for_sequence(acknowledged_sequence_number)

        sacked_sequence_numbers: list[int] = [
            cumulative_acknowledgment_number + 2 + bit_offset
            for bit_offset in range(SELECTIVE_ACKNOWLEDGMENT_WINDOW_BITS_COUNT)
            if selective_acknowledgment_bitmask & (1 << bit_offset)
        ]

        if (
            cumulative_acknowledgment_number
            > self._highest_cumulative_acknowledgment_seen
        ):
            self._highest_cumulative_acknowledgment_seen = (
                cumulative_acknowledgment_number
            )
            # On a partial ACK that still carries SACKed packets above a remaining gap,
            # seed duplicate count from the SACKed set so multi-loss flights recover without stalling.
            self._duplicate_acknowledgment_count = len(sacked_sequence_numbers)
        elif (
            cumulative_acknowledgment_number
            == self._highest_cumulative_acknowledgment_seen
            and selective_acknowledgment_bitmask != 0
        ):
            self._duplicate_acknowledgment_count += 1

        fast_retransmit_segments: list[OutboundStreamSegment] = []
        if (
            self._duplicate_acknowledgment_count
            >= FAST_RETRANSMIT_DUPLICATE_ACKNOWLEDGMENT_THRESHOLD_COUNT
            and sacked_sequence_numbers
        ):
            highest_sacked_sequence_number = sacked_sequence_numbers[-1]
            for missing_sequence_number in sorted(
                self._unacknowledged_segments_by_sequence.keys()
            ):
                if missing_sequence_number >= highest_sacked_sequence_number:
                    break
                sacked_packets_above_count = sum(
                    1
                    for sacked_sequence in sacked_sequence_numbers
                    if sacked_sequence > missing_sequence_number
                )
                missing_segment = self._unacknowledged_segments_by_sequence[
                    missing_sequence_number
                ]
                if (
                    sacked_packets_above_count
                    >= FAST_RETRANSMIT_DUPLICATE_ACKNOWLEDGMENT_THRESHOLD_COUNT
                    and not missing_segment.has_fast_retransmitted
                ):
                    missing_segment.has_fast_retransmitted = True
                    fast_retransmit_segments.append(missing_segment)

        return AcknowledgmentProcessingOutcome(
            newly_acknowledged_count=len(newly_acknowledged_sequences),
            measured_round_trip_time_seconds=measured_round_trip_time_seconds,
            fast_retransmit_segments=fast_retransmit_segments,
        )

    def collect_expired_segments(
        self,
        current_monotonic_seconds: float,
    ) -> list[OutboundStreamSegment]:
        """Return unacknowledged segments whose timeout deadline has expired, in sequence order."""
        expired_segments: list[OutboundStreamSegment] = []
        for sequence_number in sorted(self._unacknowledged_segments_by_sequence.keys()):
            candidate_segment = self._unacknowledged_segments_by_sequence[sequence_number]
            if (
                current_monotonic_seconds
                >= candidate_segment.retransmission_deadline_monotonic_seconds
            ):
                expired_segments.append(candidate_segment)
        return expired_segments

    def cancel_all_pending(self, cancellation_error: Exception) -> None:
        """Fail all unresolved message completion futures when the Session closes."""
        unique_completions = list(
            {
                id(completion): completion
                for completion in self._message_completions_by_sequence.values()
            }.values()
        )
        self._message_completions_by_sequence.clear()
        self._unsent_segments_queue.clear()
        self._unacknowledged_segments_by_sequence.clear()
        for pending_completion in unique_completions:
            if not pending_completion.completion_future.done():
                pending_completion.completion_future.set_exception(cancellation_error)

    def _resolve_message_completion_for_sequence(self, sequence_number: int) -> None:
        """Mark sequence_number acknowledged and resolve its message Future when complete."""
        pending_completion = self._message_completions_by_sequence.pop(
            sequence_number,
            None,
        )
        if pending_completion is None:
            return
        pending_completion.remaining_sequence_numbers.discard(sequence_number)
        if (
            not pending_completion.remaining_sequence_numbers
            and not pending_completion.completion_future.done()
        ):
            pending_completion.completion_future.set_result(None)
