"""End-to-end loopback tests for Ticket #8 network resilience seams."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
import os
from pathlib import Path
import socket
import struct
import tempfile

from lanstream.client import (
    ClientAuthenticationError,
    FileTransferState,
    LanStreamClient,
)
from lanstream.protocol import (
    CONTROL_PLANE_FLAG_NONE,
    CONTROL_PLANE_HEADER_STRUCT_FORMAT,
    FIRST_CLIENT_FILE_TRANSFER_STREAM_ID,
    FIRST_SERVER_FILE_TRANSFER_STREAM_ID,
    PROTOCOL_MAGIC_BYTES,
    ControlPlaneErrorCode,
    ControlPlaneFrameBuffer,
    ControlPlaneMessageType,
    DataPlanePacketType,
    OnlineUserPresence,
    RegistrationStatus,
    decode_control_plane_frame_payload,
    encode_encrypted_control_plane_frame,
    encode_json_payload_bytes,
)
from lanstream.security import EphemeralX25519Handshake
from lanstream.server import LanStreamServer, ServerConfiguration, parse_server_arguments
from lanstream.ui_bridge import LOCALHOST_BIND_ADDRESS, UiBridgeServer
from tests.test_data_plane_transport import (
    CapturedUdpDatagram,
    FaultInjectingUdpSocketProxy,
)
from tests.test_ui_bridge import (
    LoopbackSseClient,
    send_raw_http_request,
    wait_for_sse_event_matching,
)


async def _wait_until_presence_usernames(
    presence_queue: asyncio.Queue[tuple[OnlineUserPresence, ...]],
    expected_usernames: list[str],
    *,
    timeout_seconds: float = 5.0,
) -> None:
    """Wait until presence_queue yields a snapshot matching expected_usernames."""
    event_loop = asyncio.get_running_loop()
    deadline_seconds = event_loop.time() + timeout_seconds
    while True:
        remaining_seconds = deadline_seconds - event_loop.time()
        assert remaining_seconds > 0, (
            f"Timed out waiting for presence snapshot {expected_usernames!r}."
        )
        snapshot = await asyncio.wait_for(presence_queue.get(), timeout=remaining_seconds)
        observed_usernames = sorted(entry.username for entry in snapshot)
        if observed_usernames == sorted(expected_usernames):
            return


async def _authenticate_silent_raw_tcp_client(
    server_control_plane_port: int,
    username: str,
    password: str,
) -> socket.socket:
    """Open an authenticated raw TCP Session that intentionally sends zero UDP heartbeats."""
    event_loop = asyncio.get_running_loop()
    control_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    control_socket.setblocking(False)
    await event_loop.sock_connect(control_socket, ("127.0.0.1", server_control_plane_port))

    client_handshake = EphemeralX25519Handshake()
    hello_body_bytes = encode_json_payload_bytes(
        {
            "protocol_version": 1,
            "client_x25519_public_key_base64": client_handshake.public_key_base64,
            "client_nonce_hex": client_handshake.handshake_nonce_hex,
        }
    )
    hello_header_bytes = struct.pack(
        CONTROL_PLANE_HEADER_STRUCT_FORMAT,
        PROTOCOL_MAGIC_BYTES,
        1,
        int(ControlPlaneMessageType.HELLO),
        CONTROL_PLANE_FLAG_NONE,
        len(hello_body_bytes),
    )
    await event_loop.sock_sendall(control_socket, hello_header_bytes + hello_body_bytes)

    frame_buffer = ControlPlaneFrameBuffer()
    while True:
        server_hello_frame = frame_buffer.pop_next_raw_frame()
        if server_hello_frame is not None:
            break
        received_chunk = await event_loop.sock_recv(control_socket, 4096)
        assert received_chunk
        frame_buffer.append_received_bytes(received_chunk)

    server_hello_payload = decode_control_plane_frame_payload(
        raw_frame=server_hello_frame,
        session_cipher=None,
    )
    session_cipher = client_handshake.derive_session_cipher_as_client(
        server_public_key_base64=server_hello_payload["server_x25519_public_key_base64"],
        server_nonce_hex=server_hello_payload["server_nonce_hex"],
    )

    authentication_frame_bytes = encode_encrypted_control_plane_frame(
        message_type=ControlPlaneMessageType.AUTH_REQUEST,
        payload_dictionary={
            "username": username,
            "password": password,
            "client_data_plane_udp_port": 49999,
        },
        session_cipher=session_cipher,
    )
    await event_loop.sock_sendall(control_socket, authentication_frame_bytes)

    while True:
        authentication_response_frame = frame_buffer.pop_next_raw_frame()
        if authentication_response_frame is not None:
            break
        received_chunk = await event_loop.sock_recv(control_socket, 4096)
        assert received_chunk
        frame_buffer.append_received_bytes(received_chunk)

    authentication_payload = decode_control_plane_frame_payload(
        raw_frame=authentication_response_frame,
        session_cipher=session_cipher,
    )
    assert authentication_payload["is_authenticated"] is True
    return control_socket


def test_heartbeats_keep_active_session_alive_while_silent_session_is_evicted() -> None:
    """Periodic UDP HEARTBEAT/HEARTBEAT_ACK keeps active Client alive; inactive Session is evicted."""

    async def run_scenario(storage_directory: Path) -> None:
        server_configuration = ServerConfiguration(
            bind_address="127.0.0.1",
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
            session_inactivity_timeout_seconds=0.45,
        )
        async with LanStreamServer(server_configuration) as server:
            async with LanStreamClient(
                heartbeat_interval_seconds=0.10,
                inactivity_timeout_seconds=0.45,
            ) as alice_client:
                alice_presence_queue = alice_client.subscribe_presence_updates()
                await alice_client.connect_and_authenticate(
                    server_host="127.0.0.1",
                    server_control_plane_port=server.control_plane_port,
                    username="alice",
                    password="alice-password",
                )
                await _wait_until_presence_usernames(alice_presence_queue, ["alice"])

                silent_bob_socket = await _authenticate_silent_raw_tcp_client(
                    server_control_plane_port=server.control_plane_port,
                    username="bob_silent",
                    password="bob-password",
                )
                try:
                    await _wait_until_presence_usernames(
                        alice_presence_queue,
                        ["alice", "bob_silent"],
                    )
                    assert server.active_session_count == 2

                    # Wait past the inactivity timeout: Bob (no heartbeats) must be evicted,
                    # while Alice (sending periodic HEARTBEATs) must remain active and receive
                    # the updated presence snapshot without Bob.
                    await _wait_until_presence_usernames(
                        alice_presence_queue,
                        ["alice"],
                        timeout_seconds=3.0,
                    )
                    assert server.active_session_count == 1
                    assert alice_client.is_connected is True
                    assert alice_client.heartbeats_sent_count >= 2
                    assert alice_client.heartbeats_acknowledged_count >= 2
                finally:
                    silent_bob_socket.close()

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name) / "server_data"))


def test_abrupt_tcp_reset_evicts_session_immediately_and_client_detects_heartbeat_timeout() -> None:
    """Abrupt TCP close evicts a Session immediately; silent UDP blackhole triggers Client heartbeat_timeout."""

    async def run_scenario(storage_directory: Path) -> None:
        server_configuration = ServerConfiguration(
            bind_address="127.0.0.1",
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
            session_inactivity_timeout_seconds=5.0,
        )
        async with LanStreamServer(server_configuration) as server:
            async with LanStreamClient(
                heartbeat_interval_seconds=0.10,
                inactivity_timeout_seconds=5.0,
            ) as alice_client:
                alice_presence_queue = alice_client.subscribe_presence_updates()
                await alice_client.connect_and_authenticate(
                    server_host="127.0.0.1",
                    server_control_plane_port=server.control_plane_port,
                    username="alice",
                    password="alice-password",
                )
                await _wait_until_presence_usernames(alice_presence_queue, ["alice"])

                abrupt_socket = await _authenticate_silent_raw_tcp_client(
                    server_control_plane_port=server.control_plane_port,
                    username="charlie_reset",
                    password="charlie-password",
                )
                await _wait_until_presence_usernames(
                    alice_presence_queue,
                    ["alice", "charlie_reset"],
                )
                assert server.active_session_count == 2

                # Force an immediate TCP RST / abrupt close without sending DISCONNECT.
                abrupt_socket.setsockopt(
                    socket.SOL_SOCKET,
                    socket.SO_LINGER,
                    struct.pack("hh", 1, 0),
                )
                abrupt_socket.close()

                await _wait_until_presence_usernames(
                    alice_presence_queue,
                    ["alice"],
                    timeout_seconds=2.0,
                )
                assert server.active_session_count == 1
                assert alice_client.is_connected is True

            # Verify Client-side heartbeat wire exchange and heartbeat_timeout when UDP is blackholed.
            is_udp_blackholed = False
            observed_client_packet_types: list[int] = []

            def client_udp_filter(captured_datagram: CapturedUdpDatagram) -> bytes | None:
                observed_client_packet_types.append(captured_datagram.packet_type)
                if is_udp_blackholed:
                    return None
                return captured_datagram.raw_datagram_bytes

            blackhole_udp_socket = FaultInjectingUdpSocketProxy(
                outbound_filter=client_udp_filter
            )
            try:
                async with LanStreamClient(
                    data_plane_udp_socket=blackhole_udp_socket,
                    heartbeat_interval_seconds=0.08,
                    inactivity_timeout_seconds=0.35,
                ) as dave_client:
                    dave_events = dave_client.subscribe_client_events()
                    await dave_client.connect_and_authenticate(
                        server_host="127.0.0.1",
                        server_control_plane_port=server.control_plane_port,
                        username="dave",
                        password="dave-password",
                    )
                    # Wait for at least one HEARTBEAT + HEARTBEAT_ACK round trip first.
                    await _wait_until_condition(
                        lambda: dave_client.heartbeats_acknowledged_count >= 1,
                        timeout_seconds=2.0,
                        failure_message="Expected at least one HEARTBEAT_ACK before blackholing UDP.",
                    )
                    assert dave_client.heartbeats_sent_count >= 1
                    assert int(DataPlanePacketType.HEARTBEAT) in observed_client_packet_types

                    # Blackhole all outbound UDP packets so Server receives no heartbeats
                    # and Client receives no HEARTBEAT_ACKs.
                    is_udp_blackholed = True

                    event_loop = asyncio.get_running_loop()
                    deadline_seconds = event_loop.time() + 3.0
                    disconnected_event_payload: dict[str, object] | None = None
                    while event_loop.time() < deadline_seconds:
                        remaining_seconds = deadline_seconds - event_loop.time()
                        event = await asyncio.wait_for(
                            dave_events.get(),
                            timeout=remaining_seconds,
                        )
                        if event.event_type == "session_disconnected":
                            disconnected_event_payload = event.payload
                            break

                    assert disconnected_event_payload is not None
                    assert disconnected_event_payload["reason"] == "heartbeat_timeout"
                    assert dave_client.is_connected is False
            finally:
                blackhole_udp_socket.close()

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name) / "server_data"))


async def _wait_until_condition(
    predicate: Callable[[], bool],
    *,
    timeout_seconds: float = 5.0,
    poll_interval_seconds: float = 0.02,
    failure_message: str = "Timed out waiting for condition.",
) -> None:
    """Poll a zero-argument predicate until True or timeout_seconds elapses."""
    event_loop = asyncio.get_running_loop()
    deadline_seconds = event_loop.time() + timeout_seconds
    while event_loop.time() < deadline_seconds:
        if predicate():
            return
        await asyncio.sleep(poll_interval_seconds)
    assert predicate(), failure_message


def test_mid_upload_disconnect_sends_stream_reset_deletes_part_file_and_spares_other_sessions() -> None:
    """Disconnecting mid-upload sends STREAM_RESET, unlinks Server .part file, and leaves Bob unaffected."""

    async def run_scenario(workspace_directory: Path) -> None:
        storage_directory = workspace_directory / "server_data"
        upload_source_path = workspace_directory / "partial_upload.bin"
        upload_source_path.write_bytes(os.urandom(60_000))

        observed_client_packet_types: list[int] = []

        def pause_upload_after_chunk_five(
            captured_datagram: CapturedUdpDatagram,
        ) -> bytes | None:
            observed_client_packet_types.append(captured_datagram.packet_type)
            if (
                captured_datagram.stream_id == FIRST_CLIENT_FILE_TRANSFER_STREAM_ID
                and captured_datagram.packet_type == int(DataPlanePacketType.DATA)
                and captured_datagram.sequence_number >= 7
            ):
                return None
            return captured_datagram.raw_datagram_bytes

        alice_udp_socket = FaultInjectingUdpSocketProxy(
            outbound_filter=pause_upload_after_chunk_five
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
                    LanStreamClient(data_plane_udp_socket=alice_udp_socket) as alice_client,
                    LanStreamClient() as bob_client,
                ):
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

                    await alice_client.start_file_upload(upload_source_path)

                    files_directory = storage_directory / "files"
                    await _wait_until_condition(
                        lambda: len(list(files_directory.glob("*.part"))) == 1,
                        failure_message="Expected Server .part staging file during upload.",
                    )

                    # Disconnect Alice mid-upload.
                    await alice_client.disconnect()

                    await _wait_until_condition(
                        lambda: len(list(files_directory.glob("*.part"))) == 0,
                        failure_message="Server .part file was not deleted after mid-upload disconnect.",
                    )
                    assert list(files_directory.iterdir()) == []
                    assert (
                        int(DataPlanePacketType.STREAM_RESET)
                        in observed_client_packet_types
                    )

                    # Bob's Session must remain active and fully functional.
                    await _wait_until_condition(
                        lambda: server.active_session_count == 1,
                        failure_message="Expected Server to evict Alice's disconnected Session.",
                    )
                    assert bob_client.is_connected is True
                    delivered_bob_message = await bob_client.send_global_message(
                        "Still online after Alice dropped mid-upload!"
                    )
                    assert delivered_bob_message.body == (
                        "Still online after Alice dropped mid-upload!"
                    )
        finally:
            alice_udp_socket.close()

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name)))


def test_mid_download_server_disconnect_sends_stream_reset_deletes_part_file_and_marks_interrupted() -> None:
    """Server shutdown mid-download sends STREAM_RESET, deletes Client .part, and marks File Card Interrupted."""

    async def run_scenario(workspace_directory: Path) -> None:
        storage_directory = workspace_directory / "server_data"
        bob_downloads_directory = workspace_directory / "bob_downloads"
        upload_source_path = workspace_directory / "download_interrupt.bin"
        upload_source_path.write_bytes(os.urandom(60_000))

        observed_server_packet_types: list[int] = []

        def pause_download_after_chunk_five(
            captured_datagram: CapturedUdpDatagram,
        ) -> bytes | None:
            observed_server_packet_types.append(captured_datagram.packet_type)
            if (
                captured_datagram.stream_id == FIRST_SERVER_FILE_TRANSFER_STREAM_ID
                and captured_datagram.packet_type == int(DataPlanePacketType.DATA)
                and captured_datagram.sequence_number >= 7
            ):
                return None
            return captured_datagram.raw_datagram_bytes

        server_udp_socket = FaultInjectingUdpSocketProxy(
            outbound_filter=pause_download_after_chunk_five
        )
        server_configuration = ServerConfiguration(
            bind_address="127.0.0.1",
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
        )
        server = LanStreamServer(
            server_configuration,
            data_plane_udp_socket=server_udp_socket,
        )
        try:
            await server.start()
            async with (
                LanStreamClient() as alice_client,
                LanStreamClient(download_directory=bob_downloads_directory) as bob_client,
            ):
                await alice_client.connect_and_authenticate(
                    server_host="127.0.0.1",
                    server_control_plane_port=server.control_plane_port,
                    username="alice",
                    password="alice-password",
                )
                bob_events = bob_client.subscribe_client_events()
                bob_card_queue = bob_client.subscribe_file_cards()
                await bob_client.connect_and_authenticate(
                    server_host="127.0.0.1",
                    server_control_plane_port=server.control_plane_port,
                    username="bob",
                    password="bob-password",
                )

                uploaded_card = await alice_client.upload_file(upload_source_path)
                bob_notified_card = await asyncio.wait_for(
                    bob_card_queue.get(),
                    timeout=5.0,
                )
                assert bob_notified_card.file_id == uploaded_card.file_id

                await bob_client.start_file_download(uploaded_card.file_id)
                await _wait_until_condition(
                    lambda: len(list(bob_downloads_directory.glob("*.part"))) == 1,
                    failure_message="Expected Bob local .part file during download.",
                )

                # Stop the Server mid-download.
                await server.stop()

                await _wait_until_condition(
                    lambda: len(list(bob_downloads_directory.glob("*.part"))) == 0,
                    failure_message="Client .part file was not deleted after mid-download interruption.",
                )
                assert (
                    int(DataPlanePacketType.STREAM_RESET)
                    in observed_server_packet_types
                )

                has_observed_interrupted_event = False
                event_loop = asyncio.get_running_loop()
                deadline_seconds = event_loop.time() + 3.0
                while event_loop.time() < deadline_seconds:
                    remaining_seconds = deadline_seconds - event_loop.time()
                    try:
                        session_event = await asyncio.wait_for(
                            bob_events.get(),
                            timeout=min(0.2, remaining_seconds),
                        )
                    except TimeoutError:
                        break
                    if session_event.event_type in (
                        "file_transfer_progress",
                        "file_card",
                    ):
                        raw_card = session_event.payload.get("file_card")
                        if (
                            isinstance(raw_card, dict)
                            and raw_card.get("file_id") == uploaded_card.file_id
                            and raw_card.get("transfer_state")
                            == str(FileTransferState.INTERRUPTED)
                        ):
                            has_observed_interrupted_event = True
                            break

                assert has_observed_interrupted_event is True
        finally:
            await server.stop()
            server_udp_socket.close()

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name)))


def test_server_restart_preserves_storage_and_reset_flag_wipes_storage_cleanly() -> None:
    """Restarting without --reset preserves Users, history, and files; --reset wipes Server Storage."""

    async def run_scenario(workspace_directory: Path) -> None:
        storage_directory = workspace_directory / "server_data"
        bob_downloads_directory = workspace_directory / "bob_downloads"
        original_file_bytes = os.urandom(18_500)
        upload_source_path = workspace_directory / "persisted_spec.bin"
        upload_source_path.write_bytes(original_file_bytes)

        # Phase 1: Populate Users, Global chat, Direct Message, and an uploaded file.
        first_configuration = ServerConfiguration(
            bind_address="127.0.0.1",
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
        )
        uploaded_file_id = ""
        async with LanStreamServer(first_configuration) as first_server:
            async with LanStreamClient() as alice_client, LanStreamClient() as bob_client:
                alice_initial = await alice_client.connect_and_authenticate(
                    server_host="127.0.0.1",
                    server_control_plane_port=first_server.control_plane_port,
                    username="alice",
                    password="alice-initial-password",
                )
                bob_initial = await bob_client.connect_and_authenticate(
                    server_host="127.0.0.1",
                    server_control_plane_port=first_server.control_plane_port,
                    username="bob",
                    password="bob-initial-password",
                )
                assert alice_initial.registration_status == RegistrationStatus.REGISTERED
                assert bob_initial.registration_status == RegistrationStatus.REGISTERED

                await alice_client.send_global_message("Persisted Global Message")
                await alice_client.send_direct_message("bob", "Persisted Direct Message")
                uploaded_card = await alice_client.upload_file(upload_source_path)
                uploaded_file_id = uploaded_card.file_id

        # Simulate a stale orphaned .part file left behind before restart.
        stale_part_path = storage_directory / "files" / "orphan.part"
        stale_part_path.write_bytes(b"incomplete-bytes")

        # Phase 2: Restart WITHOUT --reset -> Users, history, and stored files survive; stale .part purged.
        preserved_cli_configuration = parse_server_arguments(
            [
                "--host",
                "127.0.0.1",
                "--storage-dir",
                str(storage_directory),
            ]
        )
        assert preserved_cli_configuration.should_reset_storage is False
        second_configuration = ServerConfiguration(
            bind_address=preserved_cli_configuration.bind_address,
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=preserved_cli_configuration.server_storage_directory,
            should_reset_storage=preserved_cli_configuration.should_reset_storage,
        )
        async with LanStreamServer(second_configuration) as second_server:
            assert not stale_part_path.exists()
            assert (storage_directory / "files" / uploaded_file_id).is_file()

            async with (
                LanStreamClient() as wrong_password_client,
                LanStreamClient() as alice_client,
                LanStreamClient(download_directory=bob_downloads_directory) as bob_client,
            ):
                try:
                    await wrong_password_client.connect_and_authenticate(
                        server_host="127.0.0.1",
                        server_control_plane_port=second_server.control_plane_port,
                        username="alice",
                        password="wrong-password",
                    )
                    raise AssertionError("Expected INVALID_PASSWORD for returning User.")
                except ClientAuthenticationError as authentication_error:
                    assert authentication_error.error_code == str(
                        ControlPlaneErrorCode.INVALID_PASSWORD
                    )

                alice_returning = await alice_client.connect_and_authenticate(
                    server_host="127.0.0.1",
                    server_control_plane_port=second_server.control_plane_port,
                    username="alice",
                    password="alice-initial-password",
                )
                assert alice_returning.registration_status == RegistrationStatus.LOGGED_IN
                await _wait_until_condition(
                    lambda: (
                        len(alice_client.global_room_messages) == 1
                        and len(alice_client.direct_messages_by_username.get("bob", ())) == 1
                        and len(alice_client.file_cards) == 1
                    ),
                    failure_message="Expected HISTORY_SYNC to restore messages and File Cards.",
                )
                assert alice_client.global_room_messages[0].body == "Persisted Global Message"
                assert (
                    alice_client.direct_messages_by_username["bob"][0].body
                    == "Persisted Direct Message"
                )
                assert alice_client.file_cards[0].file_id == uploaded_file_id

                bob_returning = await bob_client.connect_and_authenticate(
                    server_host="127.0.0.1",
                    server_control_plane_port=second_server.control_plane_port,
                    username="bob",
                    password="bob-initial-password",
                )
                assert bob_returning.registration_status == RegistrationStatus.LOGGED_IN
                completed_download = await bob_client.download_file(uploaded_file_id)
                assert completed_download.local_file_path.read_bytes() == original_file_bytes

        # Phase 3: Restart WITH --reset -> Server Storage is wiped completely clean.
        reset_cli_configuration = parse_server_arguments(
            [
                "--host",
                "127.0.0.1",
                "--storage-dir",
                str(storage_directory),
                "--reset",
            ]
        )
        assert reset_cli_configuration.should_reset_storage is True
        third_configuration = ServerConfiguration(
            bind_address=reset_cli_configuration.bind_address,
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=reset_cli_configuration.server_storage_directory,
            should_reset_storage=reset_cli_configuration.should_reset_storage,
        )
        async with LanStreamServer(third_configuration) as third_server:
            assert list((storage_directory / "files").iterdir()) == []
            async with LanStreamClient() as fresh_alice_client:
                fresh_events = fresh_alice_client.subscribe_client_events()
                fresh_snapshot = await fresh_alice_client.connect_and_authenticate(
                    server_host="127.0.0.1",
                    server_control_plane_port=third_server.control_plane_port,
                    username="alice",
                    password="brand-new-password-after-reset",
                )
                assert fresh_snapshot.registration_status == RegistrationStatus.REGISTERED
                event_loop = asyncio.get_running_loop()
                deadline_seconds = event_loop.time() + 3.0
                has_received_history_sync = False
                while event_loop.time() < deadline_seconds:
                    session_event = await asyncio.wait_for(
                        fresh_events.get(),
                        timeout=deadline_seconds - event_loop.time(),
                    )
                    if session_event.event_type == "history_sync":
                        assert session_event.payload["global_room_messages"] == []
                        assert session_event.payload["direct_messages"] == {}
                        assert session_event.payload["file_cards"] == []
                        has_received_history_sync = True
                        break
                assert has_received_history_sync is True

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name)))


def test_offline_outbox_queues_messages_while_server_unreachable_and_flushes_in_order_on_reconnect() -> None:
    """UI Bridge stays alive offline, disables uploads, queues text messages, and flushes FIFO on reconnect."""

    async def run_scenario(workspace_directory: Path) -> None:
        storage_directory = workspace_directory / "server_data"
        initial_server_configuration = ServerConfiguration(
            bind_address=LOCALHOST_BIND_ADDRESS,
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
        )
        first_server = LanStreamServer(initial_server_configuration)
        await first_server.start()
        reusable_control_plane_port = first_server.control_plane_port
        server_address = f"{LOCALHOST_BIND_ADDRESS}:{reusable_control_plane_port}"

        restarted_server: LanStreamServer | None = None
        try:
            async with (
                LanStreamClient(connect_timeout_seconds=0.5) as alice_client,
                LanStreamClient(connect_timeout_seconds=0.5) as bob_client,
            ):
                async with UiBridgeServer(
                    client=alice_client,
                    ui_bridge_port=0,
                ) as alice_bridge:
                    # Verify served Web UI assets expose offline reconnect banner & queued label.
                    html_text = (
                        await send_raw_http_request(alice_bridge.bound_port, "GET", "/")
                    ).body_bytes.decode("utf-8")
                    javascript_text = (
                        await send_raw_http_request(
                            alice_bridge.bound_port,
                            "GET",
                            "/application.js",
                        )
                    ).body_bytes.decode("utf-8")
                    assert "Server unreachable — Reconnect" in html_text
                    assert 'id="reconnect-button"' in html_text
                    assert "Queued — waiting for server" in javascript_text
                    assert "/api/reconnect" in javascript_text

                    alice_sse_client = LoopbackSseClient(alice_bridge.bound_port)
                    try:
                        await alice_sse_client.connect()
                        await alice_sse_client.read_next_event()

                        connect_response = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            "/api/connect",
                            json_body={
                                "server_address": server_address,
                                "username": "alice",
                                "password": "alice-password",
                            },
                        )
                        assert connect_response.status_code == 200
                        initial_fingerprint = str(
                            connect_response.parse_json_body()["session"][  # type: ignore[index]
                                "session_key_fingerprint"
                            ]
                        )
                        await wait_for_sse_event_matching(
                            alice_sse_client,
                            "session_connected",
                        )

                        await bob_client.connect_and_authenticate(
                            server_host=LOCALHOST_BIND_ADDRESS,
                            server_control_plane_port=reusable_control_plane_port,
                            username="bob",
                            password="bob-password",
                        )

                        # Stop the Server so Alice enters OfflineReconnecting mode.
                        await first_server.stop()

                        disconnected_payload = await wait_for_sse_event_matching(
                            alice_sse_client,
                            "session_disconnected",
                        )
                        assert disconnected_payload["is_connected"] is False
                        assert disconnected_payload["is_server_unreachable"] is True
                        assert alice_client.is_server_unreachable is True

                        # File uploads are rejected cleanly while offline.
                        offline_upload_response = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            "/api/files/upload?filename=blocked.bin&scope=global",
                            raw_body_bytes=b"12345",
                            extra_headers={"Content-Type": "application/octet-stream"},
                        )
                        assert offline_upload_response.status_code == 503
                        assert (
                            offline_upload_response.parse_json_body()["error_code"]
                            == "SERVER_UNREACHABLE"
                        )

                        # Reconnect attempt while Server is still down fails cleanly without crashing.
                        still_down_response = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            "/api/reconnect",
                        )
                        assert still_down_response.status_code == 503
                        assert (
                            still_down_response.parse_json_body()["error_code"]
                            == "SERVER_UNREACHABLE"
                        )
                        assert alice_client.is_server_unreachable is True

                        # Queue 3 Global Room messages and 1 Direct Message while offline.
                        queued_message_ids: list[str] = []
                        for queued_body in (
                            "offline-global-1",
                            "offline-global-2",
                            "offline-global-3",
                        ):
                            queued_response = await send_raw_http_request(
                                alice_bridge.bound_port,
                                "POST",
                                "/api/messages",
                                json_body={"scope": "global", "body": queued_body},
                            )
                            assert queued_response.status_code == 200
                            queued_payload = queued_response.parse_json_body()
                            assert queued_payload["ok"] is True
                            message_dict = queued_payload["message"]
                            assert isinstance(message_dict, dict)
                            assert message_dict["delivery_state"] == "queued"
                            queued_message_ids.append(str(message_dict["message_id"]))

                        queued_direct_message_response = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            "/api/messages",
                            json_body={
                                "scope": "direct",
                                "recipient_username": "bob",
                                "body": "offline-dm-bob",
                            },
                        )
                        assert queued_direct_message_response.status_code == 200
                        queued_direct_message_dictionary = (
                            queued_direct_message_response.parse_json_body()["message"]
                        )
                        assert isinstance(queued_direct_message_dictionary, dict)
                        assert queued_direct_message_dictionary["delivery_state"] == "queued"
                        queued_message_ids.append(
                            str(queued_direct_message_dictionary["message_id"])
                        )
                        assert alice_client.offline_outbox_count == 4

                        # Restart the Server on the same port and reconnect Bob first.
                        restarted_configuration = ServerConfiguration(
                            bind_address=LOCALHOST_BIND_ADDRESS,
                            control_plane_port=reusable_control_plane_port,
                            data_plane_port=0,
                            server_discovery_port=0,
                            server_storage_directory=storage_directory,
                        )
                        restarted_server = LanStreamServer(restarted_configuration)
                        await restarted_server.start()

                        await bob_client.disconnect()
                        bob_incoming_queue = bob_client.subscribe_incoming_messages()
                        await bob_client.connect_and_authenticate(
                            server_host=LOCALHOST_BIND_ADDRESS,
                            server_control_plane_port=reusable_control_plane_port,
                            username="bob",
                            password="bob-password",
                        )

                        # Reconnect Alice via POST /api/reconnect.
                        reconnect_response = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            "/api/reconnect",
                        )
                        assert reconnect_response.status_code == 200
                        reconnect_payload = reconnect_response.parse_json_body()
                        assert reconnect_payload["ok"] is True
                        assert reconnect_payload["is_connected"] is True
                        assert reconnect_payload["is_encrypted"] is True
                        assert reconnect_payload["is_server_unreachable"] is False
                        reconnected_session = reconnect_payload["session"]
                        assert isinstance(reconnected_session, dict)
                        assert (
                            reconnected_session["session_key_fingerprint"]
                            != initial_fingerprint
                        )

                        # All 4 queued messages must flush and flip to "delivered" over SSE.
                        delivered_ids: set[str] = set()
                        event_loop = asyncio.get_running_loop()
                        deadline_seconds = event_loop.time() + 5.0
                        while len(delivered_ids) < len(queued_message_ids):
                            remaining_seconds = deadline_seconds - event_loop.time()
                            assert remaining_seconds > 0, (
                                f"Timed out waiting for queued messages to deliver: {delivered_ids!r}"
                            )
                            delivery_payload = await wait_for_sse_event_matching(
                                alice_sse_client,
                                "message_delivery",
                                timeout_seconds=remaining_seconds,
                            )
                            if (
                                delivery_payload.get("delivery_state") == "delivered"
                                and str(delivery_payload.get("message_id"))
                                in queued_message_ids
                            ):
                                delivered_ids.add(str(delivery_payload["message_id"]))

                        assert alice_client.offline_outbox_count == 0

                        # Bob must receive the 3 Global Room messages in strict FIFO order + the DM.
                        received_global_bodies: list[str] = []
                        received_direct_bodies: list[str] = []
                        bob_deadline_seconds = event_loop.time() + 5.0
                        while (
                            len(received_global_bodies) < 3
                            or len(received_direct_bodies) < 1
                        ):
                            remaining_seconds = bob_deadline_seconds - event_loop.time()
                            assert remaining_seconds > 0
                            incoming_message = await asyncio.wait_for(
                                bob_incoming_queue.get(),
                                timeout=remaining_seconds,
                            )
                            if str(incoming_message.scope) == "global":
                                received_global_bodies.append(incoming_message.body)
                            else:
                                received_direct_bodies.append(incoming_message.body)

                        assert received_global_bodies == [
                            "offline-global-1",
                            "offline-global-2",
                            "offline-global-3",
                        ]
                        assert received_direct_bodies == ["offline-dm-bob"]
                    finally:
                        alice_sse_client.close()
        finally:
            await first_server.stop()
            if restarted_server is not None:
                await restarted_server.stop()

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name)))
