"""End-to-end loopback tests for 1-to-1 UDP File Transfers, Server Storage, and File Cards."""

from __future__ import annotations

import asyncio
import hashlib
import os
from pathlib import Path
import tempfile

from lanstream.client import ClientFileCard, LanStreamClient
from lanstream.protocol import (
    FIRST_CLIENT_FILE_TRANSFER_STREAM_ID,
    MAXIMUM_DATA_PLANE_PAYLOAD_BYTES,
    ChatScope,
    DataPlanePacketType,
)
from lanstream.server import LanStreamServer, ServerConfiguration
from tests.test_data_plane_transport import FaultInjectingUdpSocketProxy


async def wait_for_file_card(
    file_card_queue: asyncio.Queue[ClientFileCard],
    expected_file_id: str,
    *,
    timeout_seconds: float = 5.0,
) -> ClientFileCard:
    """Await incoming ClientFileCard notifications until expected_file_id arrives."""
    event_loop = asyncio.get_running_loop()
    deadline_seconds = event_loop.time() + timeout_seconds
    while True:
        remaining_seconds = deadline_seconds - event_loop.time()
        assert remaining_seconds > 0, f"Timed out waiting for File Card {expected_file_id!r}."
        candidate_card = await asyncio.wait_for(
            file_card_queue.get(),
            timeout=remaining_seconds,
        )
        if candidate_card.file_id == expected_file_id:
            return candidate_card


def test_global_and_direct_file_uploads_stream_chunks_commit_to_server_storage_and_sync_file_cards() -> None:
    """Client uploads stream <=1,200B chunks on even Streams >=2, verify .part SHA-256, and scope File Cards."""

    async def run_scenario(workspace_directory: Path) -> None:
        storage_directory = workspace_directory / "server_data"
        source_directory = workspace_directory / "source_files"
        source_directory.mkdir(parents=True, exist_ok=True)

        global_file_bytes = b"".join(
            f"global-block-{block_index:04d}-".encode("ascii")
            + bytes([(block_index * 31) % 256]) * 239
            for block_index in range(95)
        )
        direct_file_bytes = b"Confidential architecture diagram payload\n" * 180
        global_expected_sha256 = hashlib.sha256(global_file_bytes).hexdigest()
        direct_expected_sha256 = hashlib.sha256(direct_file_bytes).hexdigest()

        global_source_path = source_directory / "network-topology.bin"
        direct_source_path = source_directory / "private-notes.txt"
        global_source_path.write_bytes(global_file_bytes)
        direct_source_path.write_bytes(direct_file_bytes)

        server_configuration = ServerConfiguration(
            bind_address="127.0.0.1",
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
        )
        alice_udp_proxy = FaultInjectingUdpSocketProxy()
        try:
            async with LanStreamServer(server_configuration) as server:
                async with (
                    LanStreamClient(data_plane_udp_socket=alice_udp_proxy) as alice_client,
                    LanStreamClient() as bob_client,
                    LanStreamClient() as charlie_client,
                ):
                    bob_file_cards_queue = bob_client.subscribe_file_cards()
                    charlie_file_cards_queue = charlie_client.subscribe_file_cards()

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
                    await charlie_client.connect_and_authenticate(
                        server_host="127.0.0.1",
                        server_control_plane_port=server.control_plane_port,
                        username="charlie",
                        password="charlie-password",
                    )

                    # 1. Global Room upload streams on Stream 2 in <=1,200B chunks and notifies Alice, Bob, and Charlie.
                    uploaded_global_card = await alice_client.upload_file(
                        global_source_path,
                        scope=ChatScope.GLOBAL,
                    )
                    assert uploaded_global_card.filename == "network-topology.bin"
                    assert uploaded_global_card.file_size_bytes == len(global_file_bytes)
                    assert uploaded_global_card.sender_username == "alice"
                    assert uploaded_global_card.scope == ChatScope.GLOBAL
                    assert uploaded_global_card.recipient_username is None
                    assert uploaded_global_card.sha256_hex_digest == global_expected_sha256

                    bob_global_card = await wait_for_file_card(
                        bob_file_cards_queue,
                        uploaded_global_card.file_id,
                    )
                    charlie_global_card = await wait_for_file_card(
                        charlie_file_cards_queue,
                        uploaded_global_card.file_id,
                    )
                    assert bob_global_card.sha256_hex_digest == global_expected_sha256
                    assert charlie_global_card.filename == "network-topology.bin"

                    # 2. Direct Message upload to Diana (currently offline!) streams on Stream 4;
                    #    online Bob and Charlie do NOT receive private DM File Cards meant for Diana.
                    uploaded_direct_card = await alice_client.upload_file(
                        direct_source_path,
                        scope=ChatScope.DIRECT,
                        recipient_username="diana",
                    )
                    assert uploaded_direct_card.scope == ChatScope.DIRECT
                    assert uploaded_direct_card.recipient_username == "diana"
                    assert uploaded_direct_card.sha256_hex_digest == direct_expected_sha256
                    await asyncio.sleep(0.05)
                    assert bob_file_cards_queue.empty()
                    assert charlie_file_cards_queue.empty()

                    # Verify wire-level stream IDs (even >= 2: 2 and 4) and MTU-safe <=1,200B plaintext chunks.
                    upload_data_packets = [
                        datagram
                        for datagram in alice_udp_proxy.captured_outbound_datagrams
                        if datagram.packet_type == int(DataPlanePacketType.DATA)
                        and datagram.stream_id >= FIRST_CLIENT_FILE_TRANSFER_STREAM_ID
                    ]
                    observed_upload_streams = sorted(
                        {datagram.stream_id for datagram in upload_data_packets}
                    )
                    assert observed_upload_streams == [2, 4]
                    for datagram in upload_data_packets:
                        # Wire payload is 12B nonce + <=1,200B ciphertext + 16B GCM tag <= 1,228 bytes.
                        assert datagram.payload_length_bytes <= MAXIMUM_DATA_PLANE_PAYLOAD_BYTES + 28

                    # Verify Server Storage committed final files and left zero .part files behind.
                    stored_files_directory = storage_directory / "files"
                    assert list(stored_files_directory.glob("*.part")) == []
                    committed_global_path = stored_files_directory / uploaded_global_card.file_id
                    committed_direct_path = stored_files_directory / uploaded_direct_card.file_id
                    assert committed_global_path.read_bytes() == global_file_bytes
                    assert committed_direct_path.read_bytes() == direct_file_bytes

            # 3. Restart Server and connect late-joining Diana and Evan:
            #    Diana sees BOTH Global and her Direct File Card; Evan sees ONLY the Global File Card.
            async with LanStreamServer(server_configuration) as restarted_server:
                async with (
                    LanStreamClient() as diana_client,
                    LanStreamClient() as evan_client,
                ):
                    await diana_client.connect_and_authenticate(
                        server_host="127.0.0.1",
                        server_control_plane_port=restarted_server.control_plane_port,
                        username="diana",
                        password="diana-password",
                    )
                    await evan_client.connect_and_authenticate(
                        server_host="127.0.0.1",
                        server_control_plane_port=restarted_server.control_plane_port,
                        username="evan",
                        password="evan-password",
                    )
                    for _ in range(50):
                        if len(diana_client.file_cards) == 2 and len(evan_client.file_cards) == 1:
                            break
                        await asyncio.sleep(0.01)

                    assert [card.filename for card in diana_client.file_cards] == [
                        "network-topology.bin",
                        "private-notes.txt",
                    ]
                    assert [card.filename for card in evan_client.file_cards] == [
                        "network-topology.bin",
                    ]
        finally:
            alice_udp_proxy.close()

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name)))


def test_on_demand_download_verifies_sha256_enforces_access_control_and_rejects_corrupt_uploads() -> None:
    """Clients pull stored files on odd UDP Streams >=3 with SHA-256 verification while corrupt or unauthorized transfers fail cleanly."""
    from lanstream.client import ClientControlPlaneError
    from lanstream.protocol import (
        FIRST_SERVER_FILE_TRANSFER_STREAM_ID,
        STANDARD_CONTROL_PLANE_ERROR_MESSAGES,
        ControlPlaneErrorCode,
        FileTransferMetadata,
    )
    from lanstream.server import ServerStorage

    async def run_scenario(workspace_directory: Path) -> None:
        storage_directory = workspace_directory / "server_data"
        source_directory = workspace_directory / "sources"
        bob_downloads_directory = workspace_directory / "bob_downloads"
        diana_downloads_directory = workspace_directory / "diana_downloads"
        source_directory.mkdir(parents=True, exist_ok=True)

        binary_payload_bytes = os.urandom(27_850)
        expected_binary_sha256 = hashlib.sha256(binary_payload_bytes).hexdigest()
        source_binary_path = source_directory / "firmware-image.bin"
        source_binary_path.write_bytes(binary_payload_bytes)

        direct_message_payload_bytes = b"Direct PDF bytes\x00\xff\xfe\x10" * 620
        expected_direct_message_sha256 = hashlib.sha256(
            direct_message_payload_bytes
        ).hexdigest()
        source_direct_message_path = source_directory / "team-contract.pdf"
        source_direct_message_path.write_bytes(direct_message_payload_bytes)

        server_udp_proxy = FaultInjectingUdpSocketProxy()
        server_configuration = ServerConfiguration(
            bind_address="127.0.0.1",
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
        )
        try:
            async with LanStreamServer(
                server_configuration,
                data_plane_udp_socket=server_udp_proxy,
            ) as server:
                async with (
                    LanStreamClient() as alice_client,
                    LanStreamClient(download_directory=bob_downloads_directory) as bob_client,
                    LanStreamClient() as evan_client,
                ):
                    bob_file_cards = bob_client.subscribe_file_cards()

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
                    await evan_client.connect_and_authenticate(
                        server_host="127.0.0.1",
                        server_control_plane_port=server.control_plane_port,
                        username="evan",
                        password="evan-password",
                    )

                    global_card = await alice_client.upload_file(
                        source_binary_path,
                        scope=ChatScope.GLOBAL,
                    )
                    direct_card = await alice_client.upload_file(
                        source_direct_message_path,
                        scope=ChatScope.DIRECT,
                        recipient_username="diana",
                    )
                    await wait_for_file_card(bob_file_cards, global_card.file_id)

                    # 1. Bob downloads the Global Room file on demand over odd Stream 3.
                    downloaded_global = await bob_client.download_file(global_card.file_id)
                    assert downloaded_global.local_file_path.is_file()
                    assert downloaded_global.local_file_path.read_bytes() == binary_payload_bytes
                    assert (
                        hashlib.sha256(downloaded_global.local_file_path.read_bytes()).hexdigest()
                        == expected_binary_sha256
                    )
                    assert downloaded_global.file_card.is_sha256_verified is True
                    assert downloaded_global.file_card.stream_id == FIRST_SERVER_FILE_TRANSFER_STREAM_ID
                    assert list(bob_downloads_directory.glob("*.part")) == []

                    # Verify Server streamed outbound download packets on odd Stream 3.
                    server_download_streams = {
                        datagram.stream_id
                        for datagram in server_udp_proxy.captured_outbound_datagrams
                        if datagram.packet_type == int(DataPlanePacketType.DATA)
                        and datagram.stream_id >= FIRST_SERVER_FILE_TRANSFER_STREAM_ID
                    }
                    assert FIRST_SERVER_FILE_TRANSFER_STREAM_ID in server_download_streams

                    # 2. Unknown file_id and unauthorized private DM file_id return FILE_NOT_FOUND without dropping Evan's Session.
                    for forbidden_file_id in ("00000000-0000-4000-8000-000000000000", direct_card.file_id):
                        try:
                            await evan_client.download_file(forbidden_file_id)
                            raise AssertionError("Expected ClientControlPlaneError(FILE_NOT_FOUND)")
                        except ClientControlPlaneError as download_error:
                            assert download_error.error_code == str(
                                ControlPlaneErrorCode.FILE_NOT_FOUND
                            )
                            assert (
                                download_error.error_message
                                == STANDARD_CONTROL_PLANE_ERROR_MESSAGES[
                                    ControlPlaneErrorCode.FILE_NOT_FOUND
                                ]
                            )
                    assert evan_client.is_connected is True

                    # 3. End-to-end UDP upload whose bytes mutate mid-stream fails SHA-256 on STREAM_FIN,
                    #    deletes Server .part, emits STREAM_RESET, and marks Alice's File Card Interrupted.
                    #    (Uses >32 chunks so the second disk-read batch observes the mutated tail bytes.)
                    mutating_source_path = source_directory / "mutated-mid-flight.bin"
                    original_fifty_chunk_bytes = b"A" * (50 * MAXIMUM_DATA_PLANE_PAYLOAD_BYTES)
                    mutating_source_path.write_bytes(original_fifty_chunk_bytes)

                    initial_mutating_card = await alice_client.start_file_upload(
                        mutating_source_path,
                        scope=ChatScope.GLOBAL,
                    )
                    # Overwrite the tail bytes on disk before the final batch is read, causing SHA-256 mismatch at STREAM_FIN.
                    with mutating_source_path.open("r+b") as mutating_handle:
                        mutating_handle.seek(49 * MAXIMUM_DATA_PLANE_PAYLOAD_BYTES)
                        mutating_handle.write(b"Z" * MAXIMUM_DATA_PLANE_PAYLOAD_BYTES)

                    for _ in range(100):
                        matching_cards = [
                            card
                            for card in alice_client.file_cards
                            if card.file_id == initial_mutating_card.file_id
                        ]
                        if matching_cards and str(matching_cards[0].transfer_state) == "interrupted":
                            break
                        await asyncio.sleep(0.02)

                    alice_interrupted_cards = [
                        card
                        for card in alice_client.file_cards
                        if card.file_id == initial_mutating_card.file_id
                    ]
                    assert len(alice_interrupted_cards) == 1
                    assert str(alice_interrupted_cards[0].transfer_state) == "interrupted"
                    assert not (
                        storage_directory / "files" / initial_mutating_card.file_id
                    ).exists()
                    assert list((storage_directory / "files").glob("*.part")) == []
                    assert bob_file_cards.empty()

                    # Duplicate file_id commit attempt cannot overwrite an already-committed Server Storage file.
                    isolated_storage = ServerStorage(workspace_directory / "tamper_check_storage")
                    await isolated_storage.initialize()
                    protected_file_id = "99999999-8888-4777-8666-555555555555"
                    valid_bytes = b"0123456789"
                    first_part_path = isolated_storage.create_temporary_part_file_path(
                        protected_file_id,
                        session_id=1,
                        stream_id=2,
                    )
                    first_part_path.write_bytes(valid_bytes)
                    first_committed = await isolated_storage.commit_uploaded_file(
                        temporary_part_file_path=first_part_path,
                        metadata=FileTransferMetadata(
                            file_id=protected_file_id,
                            filename="first.bin",
                            file_size_bytes=len(valid_bytes),
                            total_chunk_count=1,
                            chunk_size_bytes=MAXIMUM_DATA_PLANE_PAYLOAD_BYTES,
                            scope=ChatScope.GLOBAL,
                            recipient_username=None,
                            sha256_hex_digest=hashlib.sha256(valid_bytes).hexdigest(),
                        ),
                        sender_username="alice",
                    )
                    assert first_committed is not None

                    colliding_bytes = b"9999999999"
                    colliding_part_path = isolated_storage.create_temporary_part_file_path(
                        protected_file_id,
                        session_id=2,
                        stream_id=2,
                    )
                    colliding_part_path.write_bytes(colliding_bytes)
                    colliding_result = await isolated_storage.commit_uploaded_file(
                        temporary_part_file_path=colliding_part_path,
                        metadata=FileTransferMetadata(
                            file_id=protected_file_id,
                            filename="overwrite.bin",
                            file_size_bytes=len(colliding_bytes),
                            total_chunk_count=1,
                            chunk_size_bytes=MAXIMUM_DATA_PLANE_PAYLOAD_BYTES,
                            scope=ChatScope.GLOBAL,
                            recipient_username=None,
                            sha256_hex_digest=hashlib.sha256(colliding_bytes).hexdigest(),
                        ),
                        sender_username="bob",
                    )
                    assert colliding_result is None
                    assert not colliding_part_path.exists()
                    assert (
                        isolated_storage.files_directory / protected_file_id
                    ).read_bytes() == valid_bytes

                    # 4. Late-joining Diana logs in and downloads her private DM file byte-for-byte.
                    async with LanStreamClient(
                        download_directory=diana_downloads_directory
                    ) as diana_client:
                        await diana_client.connect_and_authenticate(
                            server_host="127.0.0.1",
                            server_control_plane_port=server.control_plane_port,
                            username="diana",
                            password="diana-password",
                        )
                        for _ in range(50):
                            if any(
                                card.file_id == direct_card.file_id
                                for card in diana_client.file_cards
                            ):
                                break
                            await asyncio.sleep(0.01)

                        downloaded_direct_file = await diana_client.download_file(
                            direct_card.file_id
                        )
                        assert (
                            downloaded_direct_file.local_file_path.read_bytes()
                            == direct_message_payload_bytes
                        )
                        assert (
                            hashlib.sha256(
                                downloaded_direct_file.local_file_path.read_bytes()
                            ).hexdigest()
                            == expected_direct_message_sha256
                        )
                        assert downloaded_direct_file.file_card.is_sha256_verified is True
        finally:
            server_udp_proxy.close()

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name)))


def test_ui_bridge_streams_file_upload_download_live_sse_progress_and_browser_download_endpoint() -> None:
    """UI Bridge streams >1 MiB file upload without RAM cap, emits live SSE chunk/MB/s/% progress, verifies SHA-256, and serves GET /api/downloads/<file_id>."""
    from urllib.parse import quote

    from lanstream.ui_bridge import LOCALHOST_BIND_ADDRESS, UiBridgeServer
    from tests.test_ui_bridge import (
        LoopbackSseClient,
        send_raw_http_request,
        wait_for_sse_event_matching,
    )

    async def run_scenario(workspace_directory: Path) -> None:
        storage_directory = workspace_directory / "server_data"
        bob_downloads_directory = workspace_directory / "bob_downloads"
        charlie_downloads_directory = workspace_directory / "charlie_downloads"

        # 1.25 MiB payload (> 1 MiB JSON body ceiling) proves streaming HTTP upload without 413 or JSON RAM buffering!
        large_file_bytes = os.urandom(1_310_720)
        expected_large_sha256 = hashlib.sha256(large_file_bytes).hexdigest()
        expected_total_chunks = (
            len(large_file_bytes) + MAXIMUM_DATA_PLANE_PAYLOAD_BYTES - 1
        ) // MAXIMUM_DATA_PLANE_PAYLOAD_BYTES

        server_configuration = ServerConfiguration(
            bind_address=LOCALHOST_BIND_ADDRESS,
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
        )
        async with LanStreamServer(server_configuration) as server:
            server_address = f"{LOCALHOST_BIND_ADDRESS}:{server.control_plane_port}"
            async with (
                LanStreamClient() as alice_client,
                LanStreamClient(download_directory=bob_downloads_directory) as bob_client,
                LanStreamClient(download_directory=charlie_downloads_directory) as charlie_client,
            ):
                async with (
                    UiBridgeServer(client=alice_client, ui_bridge_port=0) as alice_bridge,
                    UiBridgeServer(client=bob_client, ui_bridge_port=0) as bob_bridge,
                    UiBridgeServer(client=charlie_client, ui_bridge_port=0) as charlie_bridge,
                ):
                    # Uploading or downloading while disconnected returns 409 NOT_CONNECTED.
                    disconnected_upload = await send_raw_http_request(
                        alice_bridge.bound_port,
                        "POST",
                        "/api/files/upload?filename=offline.bin&scope=global",
                        raw_body_bytes=b"offline-bytes",
                        extra_headers={"Content-Type": "application/octet-stream"},
                    )
                    assert disconnected_upload.status_code == 409

                    alice_sse = LoopbackSseClient(alice_bridge.bound_port)
                    bob_sse = LoopbackSseClient(bob_bridge.bound_port)
                    charlie_sse = LoopbackSseClient(charlie_bridge.bound_port)
                    try:
                        await alice_sse.connect()
                        await bob_sse.connect()
                        await charlie_sse.connect()
                        await alice_sse.read_next_event()
                        await bob_sse.read_next_event()
                        await charlie_sse.read_next_event()

                        for bridge, username in (
                            (alice_bridge, "alice"),
                            (bob_bridge, "bob"),
                        ):
                            connect_result = await send_raw_http_request(
                                bridge.bound_port,
                                "POST",
                                "/api/connect",
                                json_body={
                                    "server_address": server_address,
                                    "username": username,
                                    "password": f"{username}-password",
                                },
                            )
                            assert connect_result.status_code == 200

                        await wait_for_sse_event_matching(alice_sse, "session_connected")
                        await wait_for_sse_event_matching(bob_sse, "session_connected")

                        # 1. Alice uploads 1.25 MiB file via streaming POST /api/files/upload.
                        upload_filename = "sprint report v1.pdf"
                        upload_response = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            f"/api/files/upload?filename={quote(upload_filename)}&scope=global",
                            raw_body_bytes=large_file_bytes,
                            extra_headers={"Content-Type": "application/octet-stream"},
                        )
                        assert upload_response.status_code == 200
                        upload_json = upload_response.parse_json_body()
                        assert upload_json["ok"] is True
                        initial_upload_card = upload_json["file_card"]
                        assert isinstance(initial_upload_card, dict)
                        file_id = str(initial_upload_card["file_id"])
                        assert initial_upload_card["total_chunk_count"] == expected_total_chunks

                        # Observe Alice's live SSE upload progress events including chunk X / Y, %, transferred/total, and MB/s.
                        observed_upload_progress_events: list[dict[str, object]] = []
                        while True:
                            event_name, event_payload = await alice_sse.read_next_event(
                                timeout_seconds=10.0
                            )
                            if event_name == "file_transfer_progress":
                                card_payload = event_payload.get("file_card")
                                if (
                                    isinstance(card_payload, dict)
                                    and card_payload.get("file_id") == file_id
                                ):
                                    observed_upload_progress_events.append(card_payload)
                            elif event_name == "file_card":
                                card_payload = event_payload.get("file_card")
                                if (
                                    isinstance(card_payload, dict)
                                    and card_payload.get("file_id") == file_id
                                    and card_payload.get("transfer_state") == "available"
                                ):
                                    break

                        assert len(observed_upload_progress_events) >= 2
                        final_upload_progress = observed_upload_progress_events[-1]
                        assert final_upload_progress["progress_percentage"] == 100.0
                        assert final_upload_progress["transferred_bytes"] == len(large_file_bytes)
                        assert final_upload_progress["file_size_bytes"] == len(large_file_bytes)
                        assert (
                            final_upload_progress["chunk_progress_label"]
                            == f"chunk {expected_total_chunks} / {expected_total_chunks}"
                        )
                        assert float(final_upload_progress["transfer_speed_megabytes_per_second"]) > 0.0

                        # 2. Bob receives the File Card over SSE without auto-downloading!
                        bob_notified = await wait_for_sse_event_matching(
                            bob_sse,
                            "file_card",
                            lambda payload: (
                                isinstance(payload.get("file_card"), dict)
                                and payload["file_card"].get("file_id") == file_id
                            ),
                        )
                        assert bob_notified["file_card"]["sha256_hex_digest"] == expected_large_sha256
                        assert bob_notified["file_card"]["is_sha256_verified"] is False
                        assert not bob_downloads_directory.exists()

                        # Browser download endpoint returns 404 BEFORE Bob clicks Download.
                        premature_browser_get = await send_raw_http_request(
                            bob_bridge.bound_port,
                            "GET",
                            f"/api/downloads/{file_id}",
                        )
                        assert premature_browser_get.status_code == 404

                        # Unknown file_id on POST /api/files/download returns 404 FILE_NOT_FOUND.
                        missing_download_post = await send_raw_http_request(
                            bob_bridge.bound_port,
                            "POST",
                            "/api/files/download",
                            json_body={"file_id": "00000000-0000-4000-8000-000000000000"},
                        )
                        assert missing_download_post.status_code == 404
                        assert (
                            missing_download_post.parse_json_body()["error_code"]
                            == "FILE_NOT_FOUND"
                        )

                        # 3. Bob triggers on-demand download via POST /api/files/download and watches SSE progress -> verified!
                        trigger_download = await send_raw_http_request(
                            bob_bridge.bound_port,
                            "POST",
                            "/api/files/download",
                            json_body={"file_id": file_id},
                        )
                        assert trigger_download.status_code == 200

                        observed_download_progress: list[dict[str, object]] = []
                        verified_card_payload: dict[str, object] | None = None
                        while True:
                            event_name, event_payload = await bob_sse.read_next_event(
                                timeout_seconds=10.0
                            )
                            if event_name == "file_transfer_progress":
                                card_payload = event_payload.get("file_card")
                                if (
                                    isinstance(card_payload, dict)
                                    and card_payload.get("file_id") == file_id
                                ):
                                    observed_download_progress.append(card_payload)
                                    if card_payload.get("is_sha256_verified") is True:
                                        verified_card_payload = card_payload
                                        break

                        assert len(observed_download_progress) >= 2
                        assert verified_card_payload is not None
                        assert verified_card_payload["transfer_state"] == "verified"
                        assert verified_card_payload["progress_percentage"] == 100.0
                        assert (
                            verified_card_payload["chunk_progress_label"]
                            == f"chunk {expected_total_chunks} / {expected_total_chunks}"
                        )
                        assert float(verified_card_payload["transfer_speed_megabytes_per_second"]) > 0.0
                        download_url = str(verified_card_payload["download_url"])
                        assert download_url == f"/api/downloads/{file_id}"

                        # 4. One-click browser download GET /api/downloads/<file_id> serves exact verified bytes + Content-Disposition.
                        browser_file_response = await send_raw_http_request(
                            bob_bridge.bound_port,
                            "GET",
                            download_url,
                        )
                        assert browser_file_response.status_code == 200
                        assert (
                            browser_file_response.headers["content-type"]
                            == "application/octet-stream"
                        )
                        assert "attachment" in browser_file_response.headers["content-disposition"]
                        assert browser_file_response.body_bytes == large_file_bytes
                        assert (
                            hashlib.sha256(browser_file_response.body_bytes).hexdigest()
                            == expected_large_sha256
                        )

                        # 5. Late-joining Charlie connects via UI Bridge and receives the File Card in SSE history_sync.
                        assert (
                            await send_raw_http_request(
                                charlie_bridge.bound_port,
                                "POST",
                                "/api/connect",
                                json_body={
                                    "server_address": server_address,
                                    "username": "charlie",
                                    "password": "charlie-password",
                                },
                            )
                        ).status_code == 200
                        charlie_sync = await wait_for_sse_event_matching(
                            charlie_sse,
                            "history_sync",
                        )
                        assert [
                            card_entry["file_id"]
                            for card_entry in charlie_sync["file_cards"]
                        ] == [file_id]
                    finally:
                        alice_sse.close()
                        bob_sse.close()
                        charlie_sse.close()

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name)))


def test_web_ui_assets_expose_drag_and_drop_file_upload_file_cards_progress_and_sha256_verified_badge() -> None:
    """Served Web UI HTML, CSS, and JS expose file picker, drag-and-drop, File Cards, live metrics, and SHA-256 Verified badge."""
    from lanstream.ui_bridge import UiBridgeServer
    from tests.test_ui_bridge import send_raw_http_request

    async def run_scenario() -> None:
        async with LanStreamClient() as client:
            async with UiBridgeServer(client=client, ui_bridge_port=0) as ui_bridge:
                html_text = (
                    await send_raw_http_request(ui_bridge.bound_port, "GET", "/")
                ).body_bytes.decode("utf-8")
                css_text = (
                    await send_raw_http_request(ui_bridge.bound_port, "GET", "/styles.css")
                ).body_bytes.decode("utf-8")
                js_text = (
                    await send_raw_http_request(ui_bridge.bound_port, "GET", "/application.js")
                ).body_bytes.decode("utf-8")

                assert 'id="file-upload-input"' in html_text
                assert 'id="attach-file-button"' in html_text
                assert 'id="file-drop-overlay"' in html_text
                assert "https://" not in html_text
                assert "http://" not in html_text

                assert ".file-card" in css_text
                assert ".file-card-progress-bar" in css_text
                assert ".file-card-verified-badge" in css_text
                assert ".file-drop-overlay" in css_text

                assert "/api/files/upload" in js_text
                assert "/api/files/download" in js_text
                assert "/api/downloads/" in js_text
                assert "file_card" in js_text
                assert "file_transfer_progress" in js_text
                assert "SHA-256 Verified" in js_text
                assert "MB/s" in js_text
                assert "chunk " in js_text
                assert "dragover" in js_text
                assert "drop" in js_text

    asyncio.run(run_scenario())
