"""Loopback UDP proxy tests for the Data Plane wire contract, 64-bit SACK, RTT/RTO, and CUBIC."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
import os
import socket
import struct

from lanstream.protocol import (
    DATA_PLANE_ACKNOWLEDGMENT_HEADER_TOTAL_SIZE_BYTES,
    DATA_PLANE_COMMON_HEADER_SIZE_BYTES,
    DATA_PLANE_COMMON_HEADER_STRUCT_FORMAT,
    DATA_PLANE_FLAG_ENCRYPTED,
    DATA_PLANE_FLAG_END_OF_MESSAGE,
    DATA_PLANE_FLAG_RETRANSMISSION,
    DATA_PLANE_SELECTIVE_ACKNOWLEDGMENT_STRUCT_FORMAT,
    DIRECT_MESSAGE_STREAM_ID,
    GLOBAL_ROOM_STREAM_ID,
    MAXIMUM_DATA_PLANE_PAYLOAD_BYTES,
    PROTOCOL_MAGIC_BYTES,
    PROTOCOL_VERSION,
    DataPlanePacketError,
    DataPlanePacketHeader,
    DataPlanePacketType,
    encode_encrypted_data_plane_packet,
)
from lanstream.security import AES_GCM_NONCE_SIZE_BYTES, AesGcmSessionCipher
from lanstream.transport import (
    CubicCongestionController,
    DataPlaneSessionLink,
    DeliveredStreamMessage,
    StreamReceiveBuffer,
    disable_windows_udp_connection_reset,
)


@dataclass(frozen=True)
class CapturedUdpDatagram:
    """Wire-level inspection record of a single UDP datagram traversing the test socket proxy."""

    raw_datagram_bytes: bytes
    destination_udp_address: tuple[str, int]
    magic_bytes: bytes
    protocol_version: int
    packet_type: int
    flags: int
    session_id: int
    stream_id: int
    sequence_number: int
    payload_length_bytes: int
    cumulative_acknowledgment_number: int | None
    selective_acknowledgment_bitmask: int | None
    aes_gcm_nonce_bytes: bytes


def inspect_udp_datagram(
    raw_datagram_bytes: bytes,
    destination_udp_address: tuple[str, int],
) -> CapturedUdpDatagram:
    """Unpack the plaintext LS header (and SACK extension when ACK) from raw UDP bytes."""
    (
        magic_bytes,
        protocol_version,
        packet_type,
        flags,
        session_id,
        stream_id,
        sequence_number,
        payload_length_bytes,
    ) = struct.unpack(
        DATA_PLANE_COMMON_HEADER_STRUCT_FORMAT,
        raw_datagram_bytes[:DATA_PLANE_COMMON_HEADER_SIZE_BYTES],
    )
    if packet_type == int(DataPlanePacketType.ACK):
        cumulative_acknowledgment_number, selective_acknowledgment_bitmask = struct.unpack(
            DATA_PLANE_SELECTIVE_ACKNOWLEDGMENT_STRUCT_FORMAT,
            raw_datagram_bytes[
                DATA_PLANE_COMMON_HEADER_SIZE_BYTES:DATA_PLANE_ACKNOWLEDGMENT_HEADER_TOTAL_SIZE_BYTES
            ],
        )
        wire_payload_offset_bytes = DATA_PLANE_ACKNOWLEDGMENT_HEADER_TOTAL_SIZE_BYTES
    else:
        cumulative_acknowledgment_number = None
        selective_acknowledgment_bitmask = None
        wire_payload_offset_bytes = DATA_PLANE_COMMON_HEADER_SIZE_BYTES

    aes_gcm_nonce_bytes = raw_datagram_bytes[
        wire_payload_offset_bytes : wire_payload_offset_bytes + AES_GCM_NONCE_SIZE_BYTES
    ]
    return CapturedUdpDatagram(
        raw_datagram_bytes=raw_datagram_bytes,
        destination_udp_address=destination_udp_address,
        magic_bytes=magic_bytes,
        protocol_version=protocol_version,
        packet_type=packet_type,
        flags=flags,
        session_id=session_id,
        stream_id=stream_id,
        sequence_number=sequence_number,
        payload_length_bytes=payload_length_bytes,
        cumulative_acknowledgment_number=cumulative_acknowledgment_number,
        selective_acknowledgment_bitmask=selective_acknowledgment_bitmask,
        aes_gcm_nonce_bytes=aes_gcm_nonce_bytes,
    )


OutboundDatagramFilter = Callable[[CapturedUdpDatagram], bytes | None]


class FaultInjectingUdpSocketProxy(socket.socket):
    """Test-only raw UDP socket wrapper recording, dropping, reordering, or mutating datagrams."""

    def __init__(
        self,
        outbound_filter: OutboundDatagramFilter | None = None,
    ) -> None:
        """Bind a non-blocking loopback IPv4 UDP socket with an optional outbound packet filter."""
        super().__init__(socket.AF_INET, socket.SOCK_DGRAM)
        self.setblocking(False)
        disable_windows_udp_connection_reset(self)
        self.bind(("127.0.0.1", 0))
        self.captured_outbound_datagrams: list[CapturedUdpDatagram] = []
        self._outbound_filter: OutboundDatagramFilter | None = outbound_filter
        self._deferred_datagrams: list[tuple[bytes, tuple[str, int]]] = []

    def defer_datagram(
        self,
        raw_datagram_bytes: bytes,
        destination_udp_address: tuple[str, int],
    ) -> None:
        """Hold a datagram aside to flush later for deterministic out-of-order delivery tests."""
        self._deferred_datagrams.append((raw_datagram_bytes, destination_udp_address))

    def flush_deferred_datagrams(self) -> None:
        """Transmit all previously deferred datagrams onto the underlying OS UDP socket."""
        pending_items = list(self._deferred_datagrams)
        self._deferred_datagrams.clear()
        for raw_datagram_bytes, destination_udp_address in pending_items:
            super().sendto(raw_datagram_bytes, destination_udp_address)

    def sendto(  # type: ignore[override]
        self,
        raw_datagram_bytes: bytes,
        destination_udp_address: tuple[str, int],
    ) -> int:
        """Inspect outbound UDP bytes and apply deterministic drop/tamper rules."""
        captured_datagram = inspect_udp_datagram(
            bytes(raw_datagram_bytes),
            destination_udp_address,
        )
        self.captured_outbound_datagrams.append(captured_datagram)
        if self._outbound_filter is not None:
            filtered_bytes = self._outbound_filter(captured_datagram)
            if filtered_bytes is None:
                return len(raw_datagram_bytes)
            return super().sendto(filtered_bytes, destination_udp_address)
        return super().sendto(raw_datagram_bytes, destination_udp_address)


async def pump_udp_socket_into_link(
    udp_socket: socket.socket,
    session_link: DataPlaneSessionLink,
) -> None:
    """Continuously read raw UDP datagrams from udp_socket and feed them into session_link."""
    event_loop = asyncio.get_running_loop()
    while True:
        try:
            raw_datagram_bytes, _ = await event_loop.sock_recvfrom(
                udp_socket,
                65_535,
            )
        except asyncio.CancelledError:
            raise
        except OSError:
            continue
        session_link.receive_raw_datagram(raw_datagram_bytes)


def test_data_plane_encrypts_ls_packets_with_fresh_nonces_and_drops_tampered_aad_or_ciphertext() -> None:
    """Every UDP packet uses the LS header as AES-256-GCM AAD; tampered headers or ciphertext are dropped."""

    async def run_scenario() -> None:
        shared_key_bytes = os.urandom(32)
        sender_cipher = AesGcmSessionCipher(shared_key_bytes)
        receiver_cipher = AesGcmSessionCipher(shared_key_bytes)
        received_messages: list[DeliveredStreamMessage] = []

        has_corrupted_aad_once = False
        has_corrupted_ciphertext_once = False

        def tamper_first_two_transmissions(captured_datagram: CapturedUdpDatagram) -> bytes | None:
            nonlocal has_corrupted_aad_once, has_corrupted_ciphertext_once
            if (
                captured_datagram.packet_type == int(DataPlanePacketType.DATA)
                and captured_datagram.sequence_number == 1
                and not has_corrupted_aad_once
            ):
                has_corrupted_aad_once = True
                mutated_aad_datagram = bytearray(captured_datagram.raw_datagram_bytes)
                # Flip stream_id byte inside the unencrypted 20-byte AAD header.
                mutated_aad_datagram[13] ^= 0x01
                return bytes(mutated_aad_datagram)

            if (
                captured_datagram.packet_type == int(DataPlanePacketType.DATA)
                and captured_datagram.sequence_number == 2
                and not has_corrupted_ciphertext_once
            ):
                has_corrupted_ciphertext_once = True
                mutated_cipher_datagram = bytearray(captured_datagram.raw_datagram_bytes)
                # Flip the final byte inside the 16-byte AES-256-GCM authentication tag.
                mutated_cipher_datagram[-1] ^= 0x01
                return bytes(mutated_cipher_datagram)

            return captured_datagram.raw_datagram_bytes

        sender_socket = FaultInjectingUdpSocketProxy(
            outbound_filter=tamper_first_two_transmissions
        )
        receiver_socket = FaultInjectingUdpSocketProxy()
        sender_address = ("127.0.0.1", int(sender_socket.getsockname()[1]))
        receiver_address = ("127.0.0.1", int(receiver_socket.getsockname()[1]))

        sender_link = DataPlaneSessionLink(
            session_id=7,
            session_cipher=sender_cipher,
            udp_socket=sender_socket,
            remote_udp_address=receiver_address,
        )
        receiver_link = DataPlaneSessionLink(
            session_id=7,
            session_cipher=receiver_cipher,
            udp_socket=receiver_socket,
            remote_udp_address=sender_address,
            on_message_delivered=received_messages.append,
        )

        sender_pump_task = asyncio.create_task(
            pump_udp_socket_into_link(sender_socket, sender_link)
        )
        receiver_pump_task = asyncio.create_task(
            pump_udp_socket_into_link(receiver_socket, receiver_link)
        )
        await sender_link.start()
        await receiver_link.start()
        try:
            # Also inject malformed magic, unsupported version, and wrong session_id directly.
            sender_socket.getsockname()
            raw_attacker_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                raw_attacker_socket.sendto(b"XX\x01\x01" + b"\x00" * 44, receiver_address)
                bad_version_header = struct.pack(
                    DATA_PLANE_COMMON_HEADER_STRUCT_FORMAT,
                    PROTOCOL_MAGIC_BYTES,
                    99,
                    int(DataPlanePacketType.DATA),
                    DATA_PLANE_FLAG_ENCRYPTED | DATA_PLANE_FLAG_END_OF_MESSAGE,
                    7,
                    GLOBAL_ROOM_STREAM_ID,
                    1,
                    28,
                )
                raw_attacker_socket.sendto(bad_version_header + os.urandom(28), receiver_address)
            finally:
                raw_attacker_socket.close()

            first_secret_payload = b'{"body":"secret-alpha-payload"}'
            second_secret_payload = b'{"body":"secret-bravo-payload"}'
            await asyncio.gather(
                sender_link.send_reliable_message(
                    stream_id=GLOBAL_ROOM_STREAM_ID,
                    payload_bytes=first_secret_payload,
                ),
                sender_link.send_reliable_message(
                    stream_id=GLOBAL_ROOM_STREAM_ID,
                    payload_bytes=second_secret_payload,
                ),
            )
            await sender_link.send_reliable_message(
                stream_id=DIRECT_MESSAGE_STREAM_ID,
                payload_bytes=b'{"body":"direct-charlie-payload"}',
            )

            assert [(item.stream_id, item.payload_bytes) for item in received_messages] == [
                (GLOBAL_ROOM_STREAM_ID, first_secret_payload),
                (GLOBAL_ROOM_STREAM_ID, second_secret_payload),
                (DIRECT_MESSAGE_STREAM_ID, b'{"body":"direct-charlie-payload"}'),
            ]

            # Inspect wire bytes: plaintext never appears on wire, LS magic + fresh 12B nonces everywhere.
            all_captured = (
                sender_socket.captured_outbound_datagrams
                + receiver_socket.captured_outbound_datagrams
            )
            observed_nonces: set[bytes] = set()
            retransmitted_packets: list[CapturedUdpDatagram] = []
            for datagram in all_captured:
                assert datagram.magic_bytes == PROTOCOL_MAGIC_BYTES
                assert datagram.protocol_version == PROTOCOL_VERSION
                assert datagram.flags & DATA_PLANE_FLAG_ENCRYPTED
                assert b"secret-alpha-payload" not in datagram.raw_datagram_bytes
                assert b"secret-bravo-payload" not in datagram.raw_datagram_bytes
                assert len(datagram.aes_gcm_nonce_bytes) == AES_GCM_NONCE_SIZE_BYTES
                observed_nonces.add(datagram.aes_gcm_nonce_bytes)
                if datagram.flags & DATA_PLANE_FLAG_RETRANSMISSION:
                    retransmitted_packets.append(datagram)

            assert len(observed_nonces) == len(all_captured)
            assert len(retransmitted_packets) >= 2
        finally:
            await sender_link.stop()
            await receiver_link.stop()
            sender_pump_task.cancel()
            receiver_pump_task.cancel()
            await asyncio.gather(sender_pump_task, receiver_pump_task, return_exceptions=True)
            sender_socket.close()
            receiver_socket.close()

    asyncio.run(run_scenario())


def test_sack_fast_retransmit_resends_only_missing_segment_on_three_duplicate_acks() -> None:
    """Dropping packet 3 while 1, 2, 4, 5, 6 arrive produces SACK 0x1/0x3/0x7 and resends only packet 3."""

    async def run_scenario() -> None:
        shared_key_bytes = os.urandom(32)
        sender_cipher = AesGcmSessionCipher(shared_key_bytes)
        receiver_cipher = AesGcmSessionCipher(shared_key_bytes)
        delivered_messages: list[DeliveredStreamMessage] = []

        has_dropped_sequence_three = False

        def drop_sequence_three_once(captured_datagram: CapturedUdpDatagram) -> bytes | None:
            nonlocal has_dropped_sequence_three
            if (
                captured_datagram.packet_type == int(DataPlanePacketType.DATA)
                and captured_datagram.stream_id == GLOBAL_ROOM_STREAM_ID
                and captured_datagram.sequence_number == 3
                and not has_dropped_sequence_three
            ):
                has_dropped_sequence_three = True
                return None
            return captured_datagram.raw_datagram_bytes

        sender_socket = FaultInjectingUdpSocketProxy(
            outbound_filter=drop_sequence_three_once
        )
        receiver_socket = FaultInjectingUdpSocketProxy()
        sender_address = ("127.0.0.1", int(sender_socket.getsockname()[1]))
        receiver_address = ("127.0.0.1", int(receiver_socket.getsockname()[1]))

        # Keep initial RTO at 2.0s so fast retransmit (<200ms) is unmistakably driven by 3 dup ACKs, not RTO.
        sender_link = DataPlaneSessionLink(
            session_id=12,
            session_cipher=sender_cipher,
            udp_socket=sender_socket,
            remote_udp_address=receiver_address,
            initial_retransmission_timeout_seconds=2.0,
        )
        receiver_link = DataPlaneSessionLink(
            session_id=12,
            session_cipher=receiver_cipher,
            udp_socket=receiver_socket,
            remote_udp_address=sender_address,
            on_message_delivered=delivered_messages.append,
        )

        sender_pump_task = asyncio.create_task(
            pump_udp_socket_into_link(sender_socket, sender_link)
        )
        receiver_pump_task = asyncio.create_task(
            pump_udp_socket_into_link(receiver_socket, receiver_link)
        )
        await sender_link.start()
        await receiver_link.start()
        try:
            # Six 1,200-byte segments (7,200 bytes total) travel as sequence numbers 1..6 on Stream 0.
            segmented_message_bytes = b"".join(
                f"segment-{segment_index:02d}-".encode("ascii")
                + (b"x" * (MAXIMUM_DATA_PLANE_PAYLOAD_BYTES - 11))
                for segment_index in range(1, 7)
            )
            assert len(segmented_message_bytes) == 6 * MAXIMUM_DATA_PLANE_PAYLOAD_BYTES

            start_monotonic_seconds = asyncio.get_running_loop().time()
            await asyncio.wait_for(
                sender_link.send_reliable_message(
                    stream_id=GLOBAL_ROOM_STREAM_ID,
                    payload_bytes=segmented_message_bytes,
                ),
                timeout=0.5,
            )
            elapsed_seconds = asyncio.get_running_loop().time() - start_monotonic_seconds
            assert elapsed_seconds < 0.5

            assert len(delivered_messages) == 1
            assert delivered_messages[0].payload_bytes == segmented_message_bytes

            data_transmissions_by_sequence: dict[int, int] = {}
            retransmitted_sequences: list[int] = []
            for datagram in sender_socket.captured_outbound_datagrams:
                if datagram.packet_type == int(DataPlanePacketType.DATA):
                    data_transmissions_by_sequence[datagram.sequence_number] = (
                        data_transmissions_by_sequence.get(datagram.sequence_number, 0) + 1
                    )
                    if datagram.flags & DATA_PLANE_FLAG_RETRANSMISSION:
                        retransmitted_sequences.append(datagram.sequence_number)

            # Packet 3 was sent twice (initial + 1 selective fast retransmit); 1, 2, 4, 5, 6 only once!
            assert data_transmissions_by_sequence == {
                1: 1,
                2: 1,
                3: 2,
                4: 1,
                5: 1,
                6: 1,
            }
            assert retransmitted_sequences == [3]

            observed_sack_pairs = [
                (
                    datagram.cumulative_acknowledgment_number,
                    datagram.selective_acknowledgment_bitmask,
                )
                for datagram in receiver_socket.captured_outbound_datagrams
                if datagram.packet_type == int(DataPlanePacketType.ACK)
            ]
            assert (2, 0x1) in observed_sack_pairs
            assert (2, 0x3) in observed_sack_pairs
            assert (2, 0x7) in observed_sack_pairs
            assert observed_sack_pairs[-1] == (6, 0x0)

            telemetry = sender_link.build_telemetry_snapshot()
            assert telemetry.fast_retransmission_count == 1
            assert telemetry.timeout_retransmission_count == 0
        finally:
            await sender_link.stop()
            await receiver_link.stop()
            sender_pump_task.cancel()
            receiver_pump_task.cancel()
            await asyncio.gather(sender_pump_task, receiver_pump_task, return_exceptions=True)
            sender_socket.close()
            receiver_socket.close()

    asyncio.run(run_scenario())


def test_multi_stream_independence_and_rto_expiration_recovery() -> None:
    """Loss on Stream 0 never blocks Stream 1 delivery, and tail packet loss recovers via clamped RFC 6298 RTO."""

    async def run_scenario() -> None:
        shared_key_bytes = os.urandom(32)
        sender_cipher = AesGcmSessionCipher(shared_key_bytes)
        receiver_cipher = AesGcmSessionCipher(shared_key_bytes)
        delivery_timeline: list[tuple[int, bytes, float]] = []

        event_loop = asyncio.get_running_loop()

        def record_delivery(delivered_message: DeliveredStreamMessage) -> None:
            delivery_timeline.append(
                (
                    delivered_message.stream_id,
                    delivered_message.payload_bytes,
                    event_loop.time(),
                )
            )

        has_dropped_stream_zero_tail = False

        def drop_stream_zero_packet_once(
            captured_datagram: CapturedUdpDatagram,
        ) -> bytes | None:
            nonlocal has_dropped_stream_zero_tail
            if (
                captured_datagram.packet_type == int(DataPlanePacketType.DATA)
                and captured_datagram.stream_id == GLOBAL_ROOM_STREAM_ID
                and captured_datagram.sequence_number == 1
                and not has_dropped_stream_zero_tail
            ):
                has_dropped_stream_zero_tail = True
                return None
            return captured_datagram.raw_datagram_bytes

        sender_socket = FaultInjectingUdpSocketProxy(
            outbound_filter=drop_stream_zero_packet_once
        )
        receiver_socket = FaultInjectingUdpSocketProxy()
        sender_address = ("127.0.0.1", int(sender_socket.getsockname()[1]))
        receiver_address = ("127.0.0.1", int(receiver_socket.getsockname()[1]))

        sender_link = DataPlaneSessionLink(
            session_id=21,
            session_cipher=sender_cipher,
            udp_socket=sender_socket,
            remote_udp_address=receiver_address,
            initial_retransmission_timeout_seconds=0.20,
        )
        receiver_link = DataPlaneSessionLink(
            session_id=21,
            session_cipher=receiver_cipher,
            udp_socket=receiver_socket,
            remote_udp_address=sender_address,
            on_message_delivered=record_delivery,
        )

        sender_pump_task = asyncio.create_task(
            pump_udp_socket_into_link(sender_socket, sender_link)
        )
        receiver_pump_task = asyncio.create_task(
            pump_udp_socket_into_link(receiver_socket, receiver_link)
        )
        await sender_link.start()
        await receiver_link.start()
        try:
            stream_zero_future = sender_link.enqueue_reliable_message(
                stream_id=GLOBAL_ROOM_STREAM_ID,
                payload_bytes=b"delayed-stream-0-tail-packet",
            )
            stream_one_future = sender_link.enqueue_reliable_message(
                stream_id=DIRECT_MESSAGE_STREAM_ID,
                payload_bytes=b"instant-stream-1-direct-message",
            )

            await asyncio.wait_for(stream_one_future, timeout=0.15)
            assert len(delivery_timeline) == 1
            assert delivery_timeline[0][0] == DIRECT_MESSAGE_STREAM_ID
            assert delivery_timeline[0][1] == b"instant-stream-1-direct-message"

            await asyncio.wait_for(stream_zero_future, timeout=1.0)
            assert [entry[0] for entry in delivery_timeline] == [
                DIRECT_MESSAGE_STREAM_ID,
                GLOBAL_ROOM_STREAM_ID,
            ]
            assert delivery_timeline[1][2] > delivery_timeline[0][2]

            telemetry = sender_link.build_telemetry_snapshot()
            assert telemetry.timeout_retransmission_count == 1
            assert 0.150 <= telemetry.retransmission_timeout_seconds <= 2.000
            assert telemetry.smoothed_round_trip_time_seconds is not None
        finally:
            await sender_link.stop()
            await receiver_link.stop()
            sender_pump_task.cancel()
            receiver_pump_task.cancel()
            await asyncio.gather(sender_pump_task, receiver_pump_task, return_exceptions=True)
            sender_socket.close()
            receiver_socket.close()

    asyncio.run(run_scenario())


def test_cubic_congestion_window_grows_reduces_by_beta_once_per_epoch_and_recovers() -> None:
    """CUBIC starts at cwnd=10, grows on ACKs, drops once by beta=0.7 on loss burst, and recovers within [2, 256]."""

    async def run_scenario() -> None:
        shared_key_bytes = os.urandom(32)
        sender_cipher = AesGcmSessionCipher(shared_key_bytes)
        receiver_cipher = AesGcmSessionCipher(shared_key_bytes)
        delivered_messages: list[DeliveredStreamMessage] = []

        dropped_loss_burst_sequences: set[int] = set()

        def drop_two_packets_in_second_burst(
            captured_datagram: CapturedUdpDatagram,
        ) -> bytes | None:
            if (
                captured_datagram.packet_type == int(DataPlanePacketType.DATA)
                and captured_datagram.sequence_number in (12, 14)
                and captured_datagram.sequence_number not in dropped_loss_burst_sequences
            ):
                dropped_loss_burst_sequences.add(captured_datagram.sequence_number)
                return None
            return captured_datagram.raw_datagram_bytes

        sender_socket = FaultInjectingUdpSocketProxy(
            outbound_filter=drop_two_packets_in_second_burst
        )
        receiver_socket = FaultInjectingUdpSocketProxy()
        sender_address = ("127.0.0.1", int(sender_socket.getsockname()[1]))
        receiver_address = ("127.0.0.1", int(receiver_socket.getsockname()[1]))

        sender_link = DataPlaneSessionLink(
            session_id=33,
            session_cipher=sender_cipher,
            udp_socket=sender_socket,
            remote_udp_address=receiver_address,
            initial_retransmission_timeout_seconds=1.5,
        )
        receiver_link = DataPlaneSessionLink(
            session_id=33,
            session_cipher=receiver_cipher,
            udp_socket=receiver_socket,
            remote_udp_address=sender_address,
            on_message_delivered=delivered_messages.append,
        )

        sender_pump_task = asyncio.create_task(
            pump_udp_socket_into_link(sender_socket, sender_link)
        )
        receiver_pump_task = asyncio.create_task(
            pump_udp_socket_into_link(receiver_socket, receiver_link)
        )
        await sender_link.start()
        await receiver_link.start()
        try:
            initial_telemetry = sender_link.build_telemetry_snapshot()
            assert initial_telemetry.congestion_window_packets == 10.0

            # Phase 1: Acknowledge 10 clean 1,200-byte segments -> Slow Start grows cwnd from 10.0 to 20.0.
            ten_segment_payload = b"a" * (10 * MAXIMUM_DATA_PLANE_PAYLOAD_BYTES)
            await sender_link.send_reliable_message(
                stream_id=GLOBAL_ROOM_STREAM_ID,
                payload_bytes=ten_segment_payload,
            )
            after_slow_start_telemetry = sender_link.build_telemetry_snapshot()
            assert after_slow_start_telemetry.congestion_window_packets == 20.0

            # Phase 2: Send 8 segments (seq 11..18) where BOTH seq 12 and seq 14 drop in the same flight.
            eight_segment_payload = b"b" * (8 * MAXIMUM_DATA_PLANE_PAYLOAD_BYTES)
            await sender_link.send_reliable_message(
                stream_id=GLOBAL_ROOM_STREAM_ID,
                payload_bytes=eight_segment_payload,
            )
            after_loss_telemetry = sender_link.build_telemetry_snapshot()
            # Pre-loss cwnd reached ~24..26 before fast retransmit, so single-epoch beta=0.7 yields ssthresh >= 14.0
            # (whereas a buggy double-reduction 0.7 * 0.7 would have crushed ssthresh below 13.0).
            assert 14.0 <= after_loss_telemetry.slow_start_threshold_packets <= 19.0
            assert after_loss_telemetry.fast_retransmission_count == 2
            assert 2.0 <= after_loss_telemetry.congestion_window_packets <= 256.0

            # Phase 3: Elapsed time + sustained clean acknowledgments grow cwnd upward in Congestion Avoidance.
            window_right_after_loss = after_loss_telemetry.congestion_window_packets
            await asyncio.sleep(0.05)
            await sender_link.send_reliable_message(
                stream_id=GLOBAL_ROOM_STREAM_ID,
                payload_bytes=b"c" * (6 * MAXIMUM_DATA_PLANE_PAYLOAD_BYTES),
            )
            recovered_telemetry = sender_link.build_telemetry_snapshot()
            assert recovered_telemetry.congestion_window_packets > window_right_after_loss
            assert recovered_telemetry.congestion_window_packets <= 256.0
            assert len(delivered_messages) == 3
        finally:
            await sender_link.stop()
            await receiver_link.stop()
            sender_pump_task.cancel()
            receiver_pump_task.cancel()
            await asyncio.gather(sender_pump_task, receiver_pump_task, return_exceptions=True)
            sender_socket.close()
            receiver_socket.close()

    asyncio.run(run_scenario())


def test_sixty_four_bit_sack_high_bit_boundary_and_cubic_min_max_window_clamping() -> None:
    """Bit 63 (`C + 65`) packs cleanly in `!IQ` SACK, packet invariants hold, and CUBIC clamps within [2, 256]."""
    sample_cipher = AesGcmSessionCipher(os.urandom(32))
    # STREAM_RESET enforces sequence_number == 0; HEARTBEAT enforces 8-byte `!Q` payload.
    try:
        encode_encrypted_data_plane_packet(
            packet_type=DataPlanePacketType.STREAM_RESET,
            session_id=1,
            stream_id=2,
            sequence_number=5,
            plaintext_bytes=b'{"reason":"aborted"}',
            session_cipher=sample_cipher,
        )
        raise AssertionError("Expected DataPlanePacketError for non-zero STREAM_RESET sequence_number")
    except DataPlanePacketError:
        pass

    try:
        encode_encrypted_data_plane_packet(
            packet_type=DataPlanePacketType.HEARTBEAT,
            session_id=1,
            stream_id=0,
            sequence_number=1,
            plaintext_bytes=b"short",
            session_cipher=sample_cipher,
        )
        raise AssertionError("Expected DataPlanePacketError for non-8-byte HEARTBEAT payload")
    except DataPlanePacketError:
        pass

    receive_buffer = StreamReceiveBuffer(stream_id=GLOBAL_ROOM_STREAM_ID)
    # Deliver sequence_number = 1 (`C = 1`), miss sequence_number = 2, and deliver sequence_number = 66 (`bit 63`).
    header_one = DataPlanePacketHeader(
        packet_type=DataPlanePacketType.DATA,
        flags=DATA_PLANE_FLAG_ENCRYPTED | DATA_PLANE_FLAG_END_OF_MESSAGE,
        session_id=1,
        stream_id=GLOBAL_ROOM_STREAM_ID,
        sequence_number=1,
        payload_length_bytes=29,
    )
    sack_after_one, ready_after_one = receive_buffer.accept_segment(header_one, b"1")
    assert sack_after_one.cumulative_acknowledgment_number == 1
    assert sack_after_one.selective_acknowledgment_bitmask == 0
    assert len(ready_after_one) == 1

    header_sixty_six = DataPlanePacketHeader(
        packet_type=DataPlanePacketType.DATA,
        flags=DATA_PLANE_FLAG_ENCRYPTED | DATA_PLANE_FLAG_END_OF_MESSAGE,
        session_id=1,
        stream_id=GLOBAL_ROOM_STREAM_ID,
        sequence_number=66,
        payload_length_bytes=29,
    )
    sack_after_sixty_six, ready_after_sixty_six = receive_buffer.accept_segment(
        header_sixty_six,
        b"6",
    )
    assert ready_after_sixty_six == []
    assert sack_after_sixty_six.cumulative_acknowledgment_number == 1
    assert sack_after_sixty_six.selective_acknowledgment_bitmask == (1 << 63)
    serialized_sack = sack_after_sixty_six.serialize_extension()
    assert len(serialized_sack) == 12

    cubic_controller = CubicCongestionController()
    assert cubic_controller.congestion_window_packets == 10.0
    # Sustained Slow Start acknowledgments cap strictly at max_window = 256.0.
    cubic_controller.on_packets_acknowledged(
        newly_acknowledged_packet_count=400,
        current_monotonic_seconds=1.0,
        smoothed_round_trip_time_seconds=0.010,
    )
    assert cubic_controller.congestion_window_packets == 256.0

    # Repeated distinct congestion epochs never drop below min_cwnd = 2.0.
    for epoch_index in range(1, 35):
        cubic_controller.on_packet_loss(
            lost_packet_transmission_order=epoch_index * 10,
            highest_link_transmission_order=epoch_index * 10,
            current_monotonic_seconds=1.0 + epoch_index,
        )
    assert cubic_controller.congestion_window_packets == 2.0
    assert cubic_controller.available_window_packet_count == 2


def test_partial_acknowledgment_fast_retransmits_second_missing_segment_without_waiting_for_timeout() -> None:
    """When packets 2 and 6 drop in a single flight, partial ACK advancing C to 5 immediately fast-retransmits 6."""

    async def run_scenario() -> None:
        shared_key_bytes = os.urandom(32)
        sender_cipher = AesGcmSessionCipher(shared_key_bytes)
        receiver_cipher = AesGcmSessionCipher(shared_key_bytes)
        delivered_messages: list[DeliveredStreamMessage] = []

        dropped_once_sequences: set[int] = set()

        def drop_two_widely_spaced_segments(
            captured_datagram: CapturedUdpDatagram,
        ) -> bytes | None:
            if (
                captured_datagram.packet_type == int(DataPlanePacketType.DATA)
                and captured_datagram.sequence_number in (2, 6)
                and captured_datagram.sequence_number not in dropped_once_sequences
            ):
                dropped_once_sequences.add(captured_datagram.sequence_number)
                return None
            return captured_datagram.raw_datagram_bytes

        sender_socket = FaultInjectingUdpSocketProxy(
            outbound_filter=drop_two_widely_spaced_segments
        )
        receiver_socket = FaultInjectingUdpSocketProxy()
        sender_address = ("127.0.0.1", int(sender_socket.getsockname()[1]))
        receiver_address = ("127.0.0.1", int(receiver_socket.getsockname()[1]))

        sender_link = DataPlaneSessionLink(
            session_id=44,
            session_cipher=sender_cipher,
            udp_socket=sender_socket,
            remote_udp_address=receiver_address,
            initial_retransmission_timeout_seconds=2.0,
        )
        receiver_link = DataPlaneSessionLink(
            session_id=44,
            session_cipher=receiver_cipher,
            udp_socket=receiver_socket,
            remote_udp_address=sender_address,
            on_message_delivered=delivered_messages.append,
        )

        sender_pump_task = asyncio.create_task(
            pump_udp_socket_into_link(sender_socket, sender_link)
        )
        receiver_pump_task = asyncio.create_task(
            pump_udp_socket_into_link(receiver_socket, receiver_link)
        )
        await sender_link.start()
        await receiver_link.start()
        try:
            # Nine segments (1..9): 2 and 6 drop; 7, 8, 9 SACK above 6 -> both 2 and 6 recover via fast retransmit (<0.5s, 0 timeouts).
            nine_segment_payload = b"m" * (9 * MAXIMUM_DATA_PLANE_PAYLOAD_BYTES)
            await asyncio.wait_for(
                sender_link.send_reliable_message(
                    stream_id=GLOBAL_ROOM_STREAM_ID,
                    payload_bytes=nine_segment_payload,
                ),
                timeout=0.5,
            )
            assert len(delivered_messages) == 1
            telemetry = sender_link.build_telemetry_snapshot()
            assert telemetry.fast_retransmission_count == 2
            assert telemetry.timeout_retransmission_count == 0
        finally:
            await sender_link.stop()
            await receiver_link.stop()
            sender_pump_task.cancel()
            receiver_pump_task.cancel()
            await asyncio.gather(sender_pump_task, receiver_pump_task, return_exceptions=True)
            sender_socket.close()
            receiver_socket.close()

    asyncio.run(run_scenario())
