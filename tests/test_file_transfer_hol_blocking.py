"""Separated UDP socket proxy tests proving HoL-blocking elimination during File Transfers."""

from __future__ import annotations

import asyncio
import hashlib
import os

from lanstream.protocol import (
    DATA_PLANE_FLAG_FILE_METADATA,
    DATA_PLANE_FLAG_RETRANSMISSION,
    FIRST_CLIENT_FILE_TRANSFER_STREAM_ID,
    GLOBAL_ROOM_STREAM_ID,
    MAXIMUM_DATA_PLANE_PAYLOAD_BYTES,
    ChatScope,
    DataPlanePacketType,
    FileTransferMetadata,
    StreamFinRecord,
    compute_total_chunk_count,
)
from lanstream.security import AesGcmSessionCipher
from lanstream.transport import (
    DataPlaneSessionLink,
    DeliveredFileStreamSegment,
    DeliveredStreamMessage,
)
from tests.test_data_plane_transport import (
    CapturedUdpDatagram,
    FaultInjectingUdpSocketProxy,
    pump_udp_socket_into_link,
)


def test_stream_zero_chat_delivers_immediately_while_file_transfer_stream_recovers_dropped_chunks_via_sack() -> None:
    """Global Room chat on Stream 0 delivers without HoL blocking while Stream 2 file chunks drop and recover via SACK."""

    async def run_scenario() -> None:
        shared_key_bytes = os.urandom(32)
        sender_cipher = AesGcmSessionCipher(shared_key_bytes)
        receiver_cipher = AesGcmSessionCipher(shared_key_bytes)

        delivered_chat_events: list[tuple[DeliveredStreamMessage, int]] = []
        delivered_file_segments: list[tuple[DeliveredFileStreamSegment, int]] = []
        delivery_event_counter = 0
        file_segments_delivered_when_chat_arrived = -1

        def record_chat_delivery(delivered_message: DeliveredStreamMessage) -> None:
            nonlocal delivery_event_counter, file_segments_delivered_when_chat_arrived
            delivery_event_counter += 1
            file_segments_delivered_when_chat_arrived = len(delivered_file_segments)
            delivered_chat_events.append((delivered_message, delivery_event_counter))

        def record_file_segment(delivered_segment: DeliveredFileStreamSegment) -> None:
            nonlocal delivery_event_counter
            delivery_event_counter += 1
            delivered_file_segments.append((delivered_segment, delivery_event_counter))

        dropped_file_sequences_once: set[int] = set()

        def drop_file_stream_chunks_once(
            captured_datagram: CapturedUdpDatagram,
        ) -> bytes | None:
            if (
                captured_datagram.stream_id == FIRST_CLIENT_FILE_TRANSFER_STREAM_ID
                and captured_datagram.packet_type == int(DataPlanePacketType.DATA)
                and captured_datagram.sequence_number in (3, 5)
                and captured_datagram.sequence_number not in dropped_file_sequences_once
            ):
                dropped_file_sequences_once.add(captured_datagram.sequence_number)
                return None
            return captured_datagram.raw_datagram_bytes

        sender_socket = FaultInjectingUdpSocketProxy(
            outbound_filter=drop_file_stream_chunks_once
        )
        receiver_socket = FaultInjectingUdpSocketProxy()
        sender_address = ("127.0.0.1", int(sender_socket.getsockname()[1]))
        receiver_address = ("127.0.0.1", int(receiver_socket.getsockname()[1]))

        # Use a long 2.0s initial RTO so Stream 2 recovery (<0.5s) is strictly SACK fast-retransmit,
        # and verify Stream 0 chat arrives even before Stream 2 completes recovery.
        sender_link = DataPlaneSessionLink(
            session_id=51,
            session_cipher=sender_cipher,
            udp_socket=sender_socket,
            remote_udp_address=receiver_address,
            initial_retransmission_timeout_seconds=2.0,
        )
        receiver_link = DataPlaneSessionLink(
            session_id=51,
            session_cipher=receiver_cipher,
            udp_socket=receiver_socket,
            remote_udp_address=sender_address,
            on_message_delivered=record_chat_delivery,
            on_file_stream_segment=record_file_segment,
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
            raw_file_bytes = b"".join(
                f"chunk-{chunk_index:03d}-".encode("ascii")
                + bytes([(chunk_index * 17) % 251]) * (MAXIMUM_DATA_PLANE_PAYLOAD_BYTES - 10)
                for chunk_index in range(1, 13)
            )
            expected_sha256_hex = hashlib.sha256(raw_file_bytes).hexdigest()
            total_chunk_count = compute_total_chunk_count(len(raw_file_bytes))
            assert total_chunk_count == 12

            metadata_record = FileTransferMetadata(
                file_id="11111111-2222-4333-8444-555555555555",
                filename="sprint-demo.bin",
                file_size_bytes=len(raw_file_bytes),
                total_chunk_count=total_chunk_count,
                chunk_size_bytes=MAXIMUM_DATA_PLANE_PAYLOAD_BYTES,
                scope=ChatScope.GLOBAL,
                recipient_username=None,
                sha256_hex_digest=expected_sha256_hex,
            )
            fin_record = StreamFinRecord(
                file_id=metadata_record.file_id,
                sha256_hex_digest=expected_sha256_hex,
            )

            file_segment_futures: list[asyncio.Future[None]] = [
                sender_link.enqueue_stream_segment(
                    stream_id=FIRST_CLIENT_FILE_TRANSFER_STREAM_ID,
                    packet_type=DataPlanePacketType.DATA,
                    payload_bytes=metadata_record.to_wire_json_bytes(),
                    base_flags=DATA_PLANE_FLAG_FILE_METADATA,
                )
            ]
            for chunk_offset in range(
                0,
                len(raw_file_bytes),
                MAXIMUM_DATA_PLANE_PAYLOAD_BYTES,
            ):
                chunk_slice = raw_file_bytes[
                    chunk_offset : chunk_offset + MAXIMUM_DATA_PLANE_PAYLOAD_BYTES
                ]
                file_segment_futures.append(
                    sender_link.enqueue_stream_segment(
                        stream_id=FIRST_CLIENT_FILE_TRANSFER_STREAM_ID,
                        packet_type=DataPlanePacketType.DATA,
                        payload_bytes=chunk_slice,
                    )
                )
            file_segment_futures.append(
                sender_link.enqueue_stream_segment(
                    stream_id=FIRST_CLIENT_FILE_TRANSFER_STREAM_ID,
                    packet_type=DataPlanePacketType.STREAM_FIN,
                    payload_bytes=fin_record.to_wire_json_bytes(),
                )
            )

            # Immediately enqueue an urgent Global Room chat message on Stream 0 while Stream 2 has 14 segments queued/in-flight!
            urgent_chat_payload = b'{"message_id":"urgent-1","sender_username":"alice","scope":"global","body":"Instant chat during loss","sent_at_iso":"2026-12-01T00:00:00Z"}'
            chat_future = sender_link.enqueue_reliable_message(
                stream_id=GLOBAL_ROOM_STREAM_ID,
                payload_bytes=urgent_chat_payload,
            )

            await asyncio.wait_for(chat_future, timeout=0.15)
            assert len(delivered_chat_events) == 1
            assert delivered_chat_events[0][0].payload_bytes == urgent_chat_payload

            await asyncio.wait_for(
                asyncio.gather(*file_segment_futures),
                timeout=0.75,
            )

            # Stream 0 chat arrived while Stream 2 was still stalled at C=2 waiting on dropped seq=3,
            # strictly before Stream 2 recovered via SACK and delivered STREAM_FIN.
            chat_delivery_order = delivered_chat_events[0][1]
            stream_fin_delivery_order = delivered_file_segments[-1][1]
            assert file_segments_delivered_when_chat_arrived == 2
            assert chat_delivery_order < stream_fin_delivery_order

            # Verify exact contiguous sequence delivery 1..14 on Stream 2 (metadata, 12 chunks, STREAM_FIN).
            assert [
                segment.sequence_number for segment, _ in delivered_file_segments
            ] == list(range(1, 15))
            assert delivered_file_segments[0][0].is_file_metadata is True
            assert (
                FileTransferMetadata.from_wire_json_bytes(
                    delivered_file_segments[0][0].payload_bytes
                )
                == metadata_record
            )
            reassembled_file_bytes = b"".join(
                segment.payload_bytes for segment, _ in delivered_file_segments[1:13]
            )
            assert hashlib.sha256(reassembled_file_bytes).hexdigest() == expected_sha256_hex
            assert delivered_file_segments[13][0].is_stream_fin is True
            assert (
                StreamFinRecord.from_wire_json_bytes(
                    delivered_file_segments[13][0].payload_bytes
                )
                == fin_record
            )

            # Verify selective SACK retransmission resent ONLY dropped sequence numbers 3 and 5 on Stream 2.
            retransmitted_stream_two_sequences = sorted(
                datagram.sequence_number
                for datagram in sender_socket.captured_outbound_datagrams
                if datagram.stream_id == FIRST_CLIENT_FILE_TRANSFER_STREAM_ID
                and (datagram.flags & DATA_PLANE_FLAG_RETRANSMISSION)
            )
            assert retransmitted_stream_two_sequences == [3, 5]
            assert sender_link.build_telemetry_snapshot().timeout_retransmission_count == 0
        finally:
            await sender_link.stop()
            await receiver_link.stop()
            sender_pump_task.cancel()
            receiver_pump_task.cancel()
            await asyncio.gather(sender_pump_task, receiver_pump_task, return_exceptions=True)
            sender_socket.close()
            receiver_socket.close()

    asyncio.run(run_scenario())


def test_end_to_end_global_chat_delivers_immediately_while_concurrent_file_upload_drops_chunks() -> None:
    """End-to-end Global Room chat on Stream 0 reaches Bob immediately while Alice's Stream 2 upload recovers via SACK."""
    from pathlib import Path
    import tempfile

    from lanstream.client import LanStreamClient
    from lanstream.server import LanStreamServer, ServerConfiguration

    async def run_scenario(workspace_directory: Path) -> None:
        storage_directory = workspace_directory / "server_data"
        source_file_path = workspace_directory / "concurrent-asset.bin"
        raw_file_bytes = os.urandom(24 * MAXIMUM_DATA_PLANE_PAYLOAD_BYTES)
        expected_sha256 = hashlib.sha256(raw_file_bytes).hexdigest()
        source_file_path.write_bytes(raw_file_bytes)

        # Defer packet 2 of Stream 2 for 180ms on first send (or drop packets 2 and 4 once)
        # with a 1.5s initial RTO via SACK recovery while Stream 0 chat passes unimpeded!
        dropped_upload_sequences: set[int] = set()

        def drop_upload_chunks_two_and_four_once(
            captured_datagram: CapturedUdpDatagram,
        ) -> bytes | None:
            if (
                captured_datagram.stream_id == FIRST_CLIENT_FILE_TRANSFER_STREAM_ID
                and captured_datagram.packet_type == int(DataPlanePacketType.DATA)
                and captured_datagram.sequence_number in (2, 4)
                and captured_datagram.sequence_number not in dropped_upload_sequences
            ):
                dropped_upload_sequences.add(captured_datagram.sequence_number)
                return None
            return captured_datagram.raw_datagram_bytes

        alice_udp_proxy = FaultInjectingUdpSocketProxy(
            outbound_filter=drop_upload_chunks_two_and_four_once
        )
        server_configuration = ServerConfiguration(
            bind_address="127.0.0.1",
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
        )
        try:
            async with LanStreamServer(server_configuration) as server:
                async with (
                    LanStreamClient(data_plane_udp_socket=alice_udp_proxy) as alice_client,
                    LanStreamClient() as bob_client,
                ):
                    bob_chat_queue = bob_client.subscribe_incoming_messages()
                    bob_file_card_queue = bob_client.subscribe_file_cards()

                    await alice_client.connect_and_authenticate(
                        server_host="127.0.0.1",
                        server_control_plane_port=server.control_plane_port,
                        username="alice",
                        password="alice-password",
                    )
                    await bob_client.connect_and_authenticate(
                        server_host="127.0.0.1",
                        server_control_plane_port=server.control_plane_port,
                        username="bob",
                        password="bob-password",
                    )

                    upload_task = asyncio.create_task(
                        alice_client.upload_file(source_file_path, scope=ChatScope.GLOBAL)
                    )
                    # Let Stream 2 transmit its initial burst and drop chunks 2 and 4.
                    while len(dropped_upload_sequences) < 2:
                        await asyncio.sleep(0.002)

                    await alice_client.send_global_message("Zero HoL blocking on Stream 0!")
                    received_chat = await asyncio.wait_for(bob_chat_queue.get(), timeout=0.5)
                    assert received_chat.body == "Zero HoL blocking on Stream 0!"

                    committed_card = await asyncio.wait_for(upload_task, timeout=5.0)
                    bob_notified_card = await asyncio.wait_for(
                        bob_file_card_queue.get(),
                        timeout=2.0,
                    )
                    assert committed_card.sha256_hex_digest == expected_sha256
                    assert bob_notified_card.file_id == committed_card.file_id

                    retransmitted_stream_two = sorted(
                        datagram.sequence_number
                        for datagram in alice_udp_proxy.captured_outbound_datagrams
                        if datagram.stream_id == FIRST_CLIENT_FILE_TRANSFER_STREAM_ID
                        and (datagram.flags & DATA_PLANE_FLAG_RETRANSMISSION)
                    )
                    assert 2 in retransmitted_stream_two
                    assert 4 in retransmitted_stream_two
        finally:
            alice_udp_proxy.close()

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name)))
