"""End-to-end loopback tests for UDP Global/Direct chat, history sync, and UI Bridge threads."""

from __future__ import annotations

import asyncio
from pathlib import Path
import tempfile

from lanstream.client import ClientChatMessage, LanStreamClient
from lanstream.protocol import (
    DATA_PLANE_FLAG_RETRANSMISSION,
    DIRECT_MESSAGE_STREAM_ID,
    GLOBAL_ROOM_STREAM_ID,
    ChatScope,
    DataPlanePacketType,
    MessageDeliveryState,
)
from lanstream.server import LanStreamServer, ServerConfiguration
from tests.test_data_plane_transport import (
    CapturedUdpDatagram,
    FaultInjectingUdpSocketProxy,
)


async def wait_for_client_message(
    message_queue: asyncio.Queue[ClientChatMessage],
    expected_body: str,
    *,
    timeout_seconds: float = 5.0,
) -> ClientChatMessage:
    """Await incoming ClientChatMessage updates until expected_body arrives."""
    event_loop = asyncio.get_running_loop()
    deadline_seconds = event_loop.time() + timeout_seconds
    while True:
        remaining_seconds = deadline_seconds - event_loop.time()
        assert remaining_seconds > 0, f"Timed out waiting for chat message {expected_body!r}."
        candidate_message = await asyncio.wait_for(
            message_queue.get(),
            timeout=remaining_seconds,
        )
        if candidate_message.body == expected_body:
            return candidate_message


def test_global_room_and_private_direct_messages_route_over_encrypted_udp_streams() -> None:
    """Global Room broadcasts on Stream 0 to all online Users while Direct Messages on Stream 1 reach only the recipient."""

    async def run_scenario(storage_directory: Path) -> None:
        server_configuration = ServerConfiguration(
            bind_address="127.0.0.1",
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
        )
        async with LanStreamServer(server_configuration) as server:
            dropped_once_streams: set[int] = set()

            def drop_first_packet_per_stream(
                captured_datagram: CapturedUdpDatagram,
            ) -> bytes | None:
                if (
                    captured_datagram.packet_type == int(DataPlanePacketType.DATA)
                    and captured_datagram.stream_id not in dropped_once_streams
                ):
                    dropped_once_streams.add(captured_datagram.stream_id)
                    return None
                return captured_datagram.raw_datagram_bytes

            alice_udp_proxy = FaultInjectingUdpSocketProxy(
                outbound_filter=drop_first_packet_per_stream
            )
            try:
                async with (
                    LanStreamClient(data_plane_udp_socket=alice_udp_proxy) as alice_client,
                    LanStreamClient() as bob_client,
                    LanStreamClient() as charlie_client,
                ):
                    bob_incoming_queue = bob_client.subscribe_incoming_messages()
                    charlie_incoming_queue = charlie_client.subscribe_incoming_messages()
                    alice_incoming_queue = alice_client.subscribe_incoming_messages()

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

                    # 1. Global Room message from Alice travels on Stream 0 and reaches Bob and Charlie.
                    sent_global = await alice_client.send_global_message(
                        "Hello Global LAN Room!"
                    )
                    assert sent_global.scope == ChatScope.GLOBAL
                    assert sent_global.sender_username == "alice"
                    assert sent_global.delivery_state == MessageDeliveryState.DELIVERED

                    bob_global = await wait_for_client_message(
                        bob_incoming_queue,
                        "Hello Global LAN Room!",
                    )
                    charlie_global = await wait_for_client_message(
                        charlie_incoming_queue,
                        "Hello Global LAN Room!",
                    )
                    assert bob_global.message_id == sent_global.message_id
                    assert charlie_global.message_id == sent_global.message_id

                    # 2. Private Direct Message from Alice to Bob travels on Stream 1; Charlie never receives it.
                    sent_direct = await alice_client.send_direct_message(
                        recipient_username="bob",
                        body="Private report link for Bob only",
                    )
                    assert sent_direct.scope == ChatScope.DIRECT
                    assert sent_direct.recipient_username == "bob"
                    assert sent_direct.delivery_state == MessageDeliveryState.DELIVERED

                    bob_direct = await wait_for_client_message(
                        bob_incoming_queue,
                        "Private report link for Bob only",
                    )
                    assert bob_direct.sender_username == "alice"
                    assert bob_direct.recipient_username == "bob"

                    # Bob replies privately to Alice.
                    await bob_client.send_direct_message(
                        recipient_username="alice",
                        body="Got it Alice, reviewing now.",
                    )
                    alice_reply = await wait_for_client_message(
                        alice_incoming_queue,
                        "Got it Alice, reviewing now.",
                    )
                    assert alice_reply.sender_username == "bob"
                    assert alice_reply.recipient_username == "alice"

                    # Confirm Charlie's Direct Message store has zero messages from Alice or Bob.
                    assert charlie_client.direct_messages_by_username == {}
                    assert charlie_incoming_queue.empty()

                    # Verify wire-level Stream IDs and RTO retransmission flags on Alice's UDP proxy.
                    observed_streams = {
                        datagram.stream_id
                        for datagram in alice_udp_proxy.captured_outbound_datagrams
                        if datagram.packet_type == int(DataPlanePacketType.DATA)
                    }
                    assert observed_streams == {
                        GLOBAL_ROOM_STREAM_ID,
                        DIRECT_MESSAGE_STREAM_ID,
                    }
                    retransmitted_streams = {
                        datagram.stream_id
                        for datagram in alice_udp_proxy.captured_outbound_datagrams
                        if datagram.flags & DATA_PLANE_FLAG_RETRANSMISSION
                    }
                    assert retransmitted_streams == {
                        GLOBAL_ROOM_STREAM_ID,
                        DIRECT_MESSAGE_STREAM_ID,
                    }
            finally:
                alice_udp_proxy.close()

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name) / "server_data"))


def test_bounded_server_storage_persists_history_across_restart_for_late_joining_users() -> None:
    """Server persists bounded recent Global and Direct history and syncs it via HISTORY_SYNC on login."""

    async def run_scenario(storage_directory: Path) -> None:
        first_configuration = ServerConfiguration(
            bind_address="127.0.0.1",
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
            maximum_history_messages_per_thread_count=3,
        )
        async with LanStreamServer(first_configuration) as first_server:
            async with LanStreamClient() as alice_client:
                await alice_client.connect_and_authenticate(
                    server_host="127.0.0.1",
                    server_control_plane_port=first_server.control_plane_port,
                    username="alice",
                    password="alice-password",
                )
                for message_number in range(1, 6):
                    await alice_client.send_global_message(
                        f"Global message #{message_number}"
                    )
                for direct_message_number in range(1, 5):
                    await alice_client.send_direct_message(
                        recipient_username="diana",
                        body=f"Offline DM #{direct_message_number} for Diana",
                    )
                await alice_client.send_direct_message(
                    recipient_username="evan",
                    body="Unrelated DM for Evan",
                )

        history_file_path = storage_directory / "history.json"
        assert history_file_path.is_file()

        # Restart Server on the same Server Storage directory and connect late-joining Diana.
        restarted_configuration = ServerConfiguration(
            bind_address="127.0.0.1",
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
            maximum_history_messages_per_thread_count=3,
        )
        async with LanStreamServer(restarted_configuration) as restarted_server:
            async with LanStreamClient() as diana_client:
                await diana_client.connect_and_authenticate(
                    server_host="127.0.0.1",
                    server_control_plane_port=restarted_server.control_plane_port,
                    username="diana",
                    password="diana-password",
                )
                # Wait briefly for post-auth HISTORY_SYNC frame to be processed by Diana's receive loop.
                for _ in range(50):
                    if len(diana_client.global_room_messages) == 3:
                        break
                    await asyncio.sleep(0.01)

                assert [
                    record.body for record in diana_client.global_room_messages
                ] == [
                    "Global message #3",
                    "Global message #4",
                    "Global message #5",
                ]
                assert set(diana_client.direct_messages_by_username.keys()) == {"alice"}
                assert [
                    record.body
                    for record in diana_client.direct_messages_by_username["alice"]
                ] == [
                    "Offline DM #2 for Diana",
                    "Offline DM #3 for Diana",
                    "Offline DM #4 for Diana",
                ]

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name) / "server_data"))


def test_ui_bridge_messages_api_and_sse_stream_delivery_states_and_history_sync() -> None:
    """UI Bridge POST /api/messages and /api/events stream sending->delivered states, DMs, and late-joiner history."""
    from lanstream.ui_bridge import LOCALHOST_BIND_ADDRESS, UiBridgeServer
    from tests.test_ui_bridge import (
        LoopbackSseClient,
        send_raw_http_request,
        wait_for_sse_event_matching,
    )

    async def run_scenario(storage_directory: Path) -> None:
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
                LanStreamClient() as bob_client,
                LanStreamClient() as charlie_client,
            ):
                async with (
                    UiBridgeServer(client=alice_client, ui_bridge_port=0) as alice_bridge,
                    UiBridgeServer(client=bob_client, ui_bridge_port=0) as bob_bridge,
                    UiBridgeServer(client=charlie_client, ui_bridge_port=0) as charlie_bridge,
                ):
                    # Sending before connecting returns 409 NOT_CONNECTED; GET /api/messages returns 405.
                    wrong_method_response = await send_raw_http_request(
                        alice_bridge.bound_port,
                        "GET",
                        "/api/messages",
                    )
                    assert wrong_method_response.status_code == 405

                    disconnected_send_response = await send_raw_http_request(
                        alice_bridge.bound_port,
                        "POST",
                        "/api/messages",
                        json_body={"scope": "global", "body": "Offline attempt"},
                    )
                    assert disconnected_send_response.status_code == 409
                    assert (
                        disconnected_send_response.parse_json_body()["error_code"]
                        == "NOT_CONNECTED"
                    )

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

                        assert (
                            await send_raw_http_request(
                                alice_bridge.bound_port,
                                "POST",
                                "/api/connect",
                                json_body={
                                    "server_address": server_address,
                                    "username": "alice",
                                    "password": "alice-password",
                                },
                            )
                        ).status_code == 200
                        assert (
                            await send_raw_http_request(
                                bob_bridge.bound_port,
                                "POST",
                                "/api/connect",
                                json_body={
                                    "server_address": server_address,
                                    "username": "bob",
                                    "password": "bob-password",
                                },
                            )
                        ).status_code == 200

                        await wait_for_sse_event_matching(alice_sse, "session_connected")
                        await wait_for_sse_event_matching(bob_sse, "session_connected")

                        # Validation errors: empty body, bad scope, and self Direct Message.
                        empty_body_response = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            "/api/messages",
                            json_body={"scope": "global", "body": "   "},
                        )
                        assert empty_body_response.status_code == 400

                        self_direct_message_response = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            "/api/messages",
                            json_body={
                                "scope": "direct",
                                "recipient_username": "alice",
                                "body": "Talking to myself",
                            },
                        )
                        assert self_direct_message_response.status_code == 400

                        # Alice posts to Global Room -> Sending on HTTP/SSE, then Delivered via SSE, and Bob receives it.
                        global_post_response = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            "/api/messages",
                            json_body={
                                "scope": "global",
                                "body": "Ship check on Stream 0",
                            },
                        )
                        assert global_post_response.status_code == 200
                        global_post_payload = global_post_response.parse_json_body()
                        assert global_post_payload["ok"] is True
                        posted_global_message = global_post_payload["message"]
                        assert isinstance(posted_global_message, dict)
                        global_message_id = str(posted_global_message["message_id"])
                        assert posted_global_message["scope"] == "global"
                        assert posted_global_message["delivery_state"] in (
                            "sending",
                            "delivered",
                        )

                        await wait_for_sse_event_matching(
                            alice_sse,
                            "chat_message",
                            lambda payload: (
                                isinstance(payload.get("message"), dict)
                                and payload["message"]["message_id"] == global_message_id
                            ),
                        )
                        await wait_for_sse_event_matching(
                            alice_sse,
                            "message_delivery",
                            lambda payload: (
                                payload.get("message_id") == global_message_id
                                and payload.get("delivery_state") == "delivered"
                            ),
                        )
                        bob_received_global = await wait_for_sse_event_matching(
                            bob_sse,
                            "chat_message",
                            lambda payload: (
                                isinstance(payload.get("message"), dict)
                                and payload["message"]["message_id"] == global_message_id
                            ),
                        )
                        assert bob_received_global["message"]["delivery_state"] == "delivered"

                        # Alice sends a private Direct Message to Bob on Stream 1.
                        direct_post_response = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            "/api/messages",
                            json_body={
                                "scope": "direct",
                                "recipient_username": "bob",
                                "body": "Private ping on Stream 1",
                            },
                        )
                        assert direct_post_response.status_code == 200
                        direct_message_id = str(
                            direct_post_response.parse_json_body()["message"]["message_id"]
                        )
                        await wait_for_sse_event_matching(
                            alice_sse,
                            "message_delivery",
                            lambda payload: (
                                payload.get("message_id") == direct_message_id
                                and payload.get("delivery_state") == "delivered"
                            ),
                        )
                        bob_received_direct = await wait_for_sse_event_matching(
                            bob_sse,
                            "chat_message",
                            lambda payload: (
                                isinstance(payload.get("message"), dict)
                                and payload["message"]["message_id"] == direct_message_id
                            ),
                        )
                        assert bob_received_direct["message"]["sender_username"] == "alice"
                        assert bob_received_direct["message"]["recipient_username"] == "bob"

                        # Late-joining Charlie signs in and receives Global history via SSE history_sync, without private DMs.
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
                        charlie_history_event = await wait_for_sse_event_matching(
                            charlie_sse,
                            "history_sync",
                        )
                        assert [
                            entry["body"]
                            for entry in charlie_history_event["global_room_messages"]
                        ] == ["Ship check on Stream 0"]
                        assert charlie_history_event["direct_messages"] == {}

                        # Reloading Bob's browser SSE stream hydrates both Global and Direct threads in state_snapshot.
                        reloaded_bob_sse = LoopbackSseClient(bob_bridge.bound_port)
                        try:
                            await reloaded_bob_sse.connect()
                            snapshot_event_name, snapshot_payload = (
                                await reloaded_bob_sse.read_next_event()
                            )
                            assert snapshot_event_name == "state_snapshot"
                            assert [
                                entry["body"]
                                for entry in snapshot_payload["global_room_messages"]
                            ] == ["Ship check on Stream 0"]
                            assert [
                                entry["body"]
                                for entry in snapshot_payload["direct_messages"]["alice"]
                            ] == ["Private ping on Stream 1"]
                        finally:
                            reloaded_bob_sse.close()
                    finally:
                        alice_sse.close()
                        bob_sse.close()
                        charlie_sse.close()

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name) / "server_data"))


def test_browser_workspace_assets_expose_global_room_dm_threads_unread_badges_and_delivery_states() -> None:
    """Web UI assets expose `# Global Room`, `@username` threads, unread badges, and delivery state indicators."""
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

                assert "Global Room" in html_text
                assert "Channels" not in html_text
                assert 'id="global-room-thread-button"' in html_text
                assert 'id="global-room-unread-badge"' in html_text
                assert 'id="direct-threads-list"' in html_text
                assert 'id="active-thread-title"' in html_text
                assert 'id="message-list"' in html_text
                assert 'id="message-composer-form"' in html_text
                assert 'id="message-body-input"' in html_text
                assert 'id="send-message-button"' in html_text
                assert "https://" not in html_text
                assert "http://" not in html_text

                assert ".unread-badge" in css_text
                assert ".message-bubble" in css_text
                assert ".delivery-state-badge" in css_text

                assert "/api/messages" in js_text
                assert "history_sync" in js_text
                assert "chat_message" in js_text
                assert "message_delivery" in js_text
                assert "Sending" in js_text
                assert "Delivered" in js_text
                assert "Queued" in js_text

    asyncio.run(run_scenario())


def test_history_sync_payload_stays_within_one_mib_control_plane_frame_budget() -> None:
    """Large persisted multi-thread chat histories trim cleanly inside the 1 MiB Control Plane limit."""
    from lanstream.protocol import (
        MAXIMUM_CHAT_MESSAGE_CHARACTER_COUNT,
        MAXIMUM_CONTROL_PLANE_PAYLOAD_BYTES,
        ChatMessageRecord,
        encode_json_payload_bytes,
    )
    from lanstream.server import ServerStorage

    async def run_scenario(storage_directory: Path) -> None:
        storage = ServerStorage(
            storage_directory,
            maximum_history_messages_per_thread_count=120,
        )
        await storage.initialize()
        large_body = "W" * MAXIMUM_CHAT_MESSAGE_CHARACTER_COUNT
        for message_index in range(120):
            await storage.append_chat_message(
                ChatMessageRecord(
                    message_id=f"global-{message_index}",
                    sender_username="alice",
                    scope=ChatScope.GLOBAL,
                    body=large_body,
                    sent_at_iso="2026-11-30T12:00:00Z",
                )
            )
            await storage.append_chat_message(
                ChatMessageRecord(
                    message_id=f"direct-bob-{message_index}",
                    sender_username="alice",
                    recipient_username="bob",
                    scope=ChatScope.DIRECT,
                    body=large_body,
                    sent_at_iso="2026-11-30T12:00:01Z",
                )
            )
            await storage.append_chat_message(
                ChatMessageRecord(
                    message_id=f"direct-charlie-{message_index}",
                    sender_username="alice",
                    recipient_username="charlie",
                    scope=ChatScope.DIRECT,
                    body=large_body,
                    sent_at_iso="2026-11-30T12:00:02Z",
                )
            )

        synced_payload = storage.build_history_sync_payload_for_user("alice")
        encoded_bytes = encode_json_payload_bytes(synced_payload)
        assert len(encoded_bytes) + 28 <= MAXIMUM_CONTROL_PLANE_PAYLOAD_BYTES
        assert len(synced_payload["global_room_messages"]) > 0  # type: ignore[arg-type]

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name) / "server_data"))
