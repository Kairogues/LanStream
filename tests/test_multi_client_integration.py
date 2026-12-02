"""Full-stack multi-client loopback integration tests for LanStream (Ticket #10).

Primary Seam under test:
    `LanStreamServer` + 3+ simultaneous `LanStreamClient` + `UiBridgeServer`
    instances on `127.0.0.1`, exercised strictly through external HTTP/1.1
    requests, SSE `/api/events` streams, UDP Server Discovery probes, and
    filesystem assertions on persisted Server Storage and Client downloads.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
from pathlib import Path
import socket
import tempfile
from urllib.parse import quote

from lanstream.client import LanStreamClient
from lanstream.protocol import MAXIMUM_DATA_PLANE_PAYLOAD_BYTES, ControlPlaneErrorCode
from lanstream.server import LanStreamServer, ServerConfiguration
from lanstream.ui_bridge import LOCALHOST_BIND_ADDRESS, UiBridgeServer
from tests.test_ui_bridge import (
    LoopbackSseClient,
    send_raw_http_request,
    wait_for_sse_event_matching,
)


def _allocate_reusable_loopback_port(socket_kind: socket.SocketKind) -> int:
    """Bind an ephemeral loopback socket briefly so a restarting Server can reuse the port."""
    with socket.socket(socket.AF_INET, socket_kind) as probe_socket:
        probe_socket.bind((LOCALHOST_BIND_ADDRESS, 0))
        return int(probe_socket.getsockname()[1])


def _has_file_card_in_state(
    client: LanStreamClient,
    file_id: str,
    expected_transfer_state: str,
    *,
    require_sha256_verified: bool = False,
) -> bool:
    """Return True when client holds a File Card matching file_id and expected_transfer_state."""
    return any(
        card.file_id == file_id
        and str(card.transfer_state) == expected_transfer_state
        and (not require_sha256_verified or card.is_sha256_verified is True)
        for card in client.file_cards
    )


async def _wait_for_condition(
    predicate_description: str,
    condition_callable: object,
    *,
    timeout_seconds: float = 8.0,
) -> None:
    """Poll a synchronous predicate on the asyncio loop until true or timeout."""
    assert callable(condition_callable)
    event_loop = asyncio.get_running_loop()
    deadline_seconds = event_loop.time() + timeout_seconds
    while not condition_callable():
        if event_loop.time() >= deadline_seconds:
            raise AssertionError(f"Timed out waiting for condition: {predicate_description}")
        await asyncio.sleep(0.02)


def test_three_plus_clients_end_to_end_discovery_chat_file_transfer_and_restart_recovery() -> None:
    """Verify 3 simultaneous Clients + late-joining 4th Client across discovery, chat, files, and Server restart."""

    async def run_scenario(workspace_directory: Path) -> None:
        storage_directory = workspace_directory / "server_data"
        alice_downloads_directory = workspace_directory / "alice_downloads"
        bob_downloads_directory = workspace_directory / "bob_downloads"
        charlie_downloads_directory = workspace_directory / "charlie_downloads"
        dave_downloads_directory = workspace_directory / "dave_downloads"

        reusable_control_port = _allocate_reusable_loopback_port(socket.SOCK_STREAM)
        reusable_data_port = _allocate_reusable_loopback_port(socket.SOCK_DGRAM)
        reusable_discovery_port = _allocate_reusable_loopback_port(socket.SOCK_DGRAM)

        global_file_bytes = os.urandom((MAXIMUM_DATA_PLANE_PAYLOAD_BYTES * 6) + 321)
        direct_file_bytes = os.urandom((MAXIMUM_DATA_PLANE_PAYLOAD_BYTES * 5) + 123)
        expected_global_sha256_hex_digest = hashlib.sha256(global_file_bytes).hexdigest()
        expected_direct_sha256_hex_digest = hashlib.sha256(direct_file_bytes).hexdigest()

        initial_server = LanStreamServer(
            ServerConfiguration(
                bind_address=LOCALHOST_BIND_ADDRESS,
                control_plane_port=reusable_control_port,
                data_plane_port=reusable_data_port,
                server_discovery_port=reusable_discovery_port,
                server_storage_directory=storage_directory,
            )
        )
        await initial_server.start()
        try:
            async with (
                LanStreamClient(
                    server_discovery_port=reusable_discovery_port,
                    server_discovery_broadcast_address=LOCALHOST_BIND_ADDRESS,
                    server_discovery_timeout_seconds=0.35,
                    download_directory=alice_downloads_directory,
                ) as alice_client,
                LanStreamClient(
                    server_discovery_port=reusable_discovery_port,
                    server_discovery_broadcast_address=LOCALHOST_BIND_ADDRESS,
                    server_discovery_timeout_seconds=0.35,
                    download_directory=bob_downloads_directory,
                ) as bob_client,
                LanStreamClient(
                    server_discovery_port=reusable_discovery_port,
                    server_discovery_broadcast_address=LOCALHOST_BIND_ADDRESS,
                    server_discovery_timeout_seconds=0.35,
                    download_directory=charlie_downloads_directory,
                ) as charlie_client,
            ):
                async with (
                    UiBridgeServer(client=alice_client, ui_bridge_port=0) as alice_bridge,
                    UiBridgeServer(client=bob_client, ui_bridge_port=0) as bob_bridge,
                    UiBridgeServer(client=charlie_client, ui_bridge_port=0) as charlie_bridge,
                ):
                    alice_sse_client = LoopbackSseClient(alice_bridge.bound_port)
                    bob_sse_client = LoopbackSseClient(bob_bridge.bound_port)
                    charlie_sse_client = LoopbackSseClient(charlie_bridge.bound_port)
                    sse_clients = (alice_sse_client, bob_sse_client, charlie_sse_client)
                    try:
                        await asyncio.gather(
                            *(sse_client.connect() for sse_client in sse_clients)
                        )
                        await asyncio.gather(
                            *(sse_client.read_next_event() for sse_client in sse_clients)
                        )

                        # 1. All 3 Clients discover the Server over UDP broadcast via UI Bridge.
                        discovery_responses = await asyncio.gather(
                            send_raw_http_request(alice_bridge.bound_port, "POST", "/api/discover"),
                            send_raw_http_request(bob_bridge.bound_port, "POST", "/api/discover"),
                            send_raw_http_request(
                                charlie_bridge.bound_port, "POST", "/api/discover"
                            ),
                        )
                        discovered_addresses: list[str] = []
                        for discovery_response in discovery_responses:
                            assert discovery_response.status_code == 200
                            discovery_response_dictionary = discovery_response.parse_json_body()
                            assert discovery_response_dictionary["ok"] is True
                            servers_list = discovery_response_dictionary["discovered_servers"]
                            assert isinstance(servers_list, list) and len(servers_list) == 1
                            server_entry = servers_list[0]
                            assert isinstance(server_entry, dict)
                            assert server_entry["control_plane_port"] == reusable_control_port
                            assert server_entry["data_plane_port"] == reusable_data_port
                            discovered_addresses.append(str(server_entry["server_address"]))

                        # 2. Authenticate all 3 Clients concurrently using discovered addresses.
                        connect_responses = await asyncio.gather(
                            send_raw_http_request(
                                alice_bridge.bound_port,
                                "POST",
                                "/api/connect",
                                json_body={
                                    "server_address": discovered_addresses[0],
                                    "username": "alice",
                                    "password": "alice-password",
                                },
                            ),
                            send_raw_http_request(
                                bob_bridge.bound_port,
                                "POST",
                                "/api/connect",
                                json_body={
                                    "server_address": discovered_addresses[1],
                                    "username": "bob",
                                    "password": "bob-password",
                                },
                            ),
                            send_raw_http_request(
                                charlie_bridge.bound_port,
                                "POST",
                                "/api/connect",
                                json_body={
                                    "server_address": discovered_addresses[2],
                                    "username": "charlie",
                                    "password": "charlie-password",
                                },
                            ),
                        )
                        initial_fingerprints: dict[str, str] = {}
                        for username, connect_response in zip(
                            ("alice", "bob", "charlie"),
                            connect_responses,
                            strict=True,
                        ):
                            assert connect_response.status_code == 200
                            connect_response_dictionary = connect_response.parse_json_body()
                            assert connect_response_dictionary["is_connected"] is True
                            assert connect_response_dictionary["is_encrypted"] is True
                            session_dictionary = connect_response_dictionary["session"]
                            assert isinstance(session_dictionary, dict)
                            initial_fingerprints[username] = str(
                                session_dictionary["session_key_fingerprint"]
                            )
                        assert len(set(initial_fingerprints.values())) == 3

                        await asyncio.gather(
                            *(
                                wait_for_sse_event_matching(sse_client, "session_connected")
                                for sse_client in sse_clients
                            )
                        )
                        await _wait_for_condition(
                            "all 3 Clients observe full presence roster",
                            lambda: (
                                sorted(entry.username for entry in alice_client.online_users)
                                == ["alice", "bob", "charlie"]
                                and sorted(entry.username for entry in bob_client.online_users)
                                == ["alice", "bob", "charlie"]
                                and sorted(entry.username for entry in charlie_client.online_users)
                                == ["alice", "bob", "charlie"]
                            ),
                        )

                        # 3. Concurrent Global Room chat and private Direct Messages.
                        message_responses = await asyncio.gather(
                            send_raw_http_request(
                                alice_bridge.bound_port,
                                "POST",
                                "/api/messages",
                                json_body={"scope": "global", "body": "global-from-alice"},
                            ),
                            send_raw_http_request(
                                bob_bridge.bound_port,
                                "POST",
                                "/api/messages",
                                json_body={"scope": "global", "body": "global-from-bob"},
                            ),
                            send_raw_http_request(
                                charlie_bridge.bound_port,
                                "POST",
                                "/api/messages",
                                json_body={"scope": "global", "body": "global-from-charlie"},
                            ),
                            send_raw_http_request(
                                alice_bridge.bound_port,
                                "POST",
                                "/api/messages",
                                json_body={
                                    "scope": "direct",
                                    "recipient_username": "bob",
                                    "body": "dm-alice-to-bob",
                                },
                            ),
                            send_raw_http_request(
                                bob_bridge.bound_port,
                                "POST",
                                "/api/messages",
                                json_body={
                                    "scope": "direct",
                                    "recipient_username": "charlie",
                                    "body": "dm-bob-to-charlie",
                                },
                            ),
                            send_raw_http_request(
                                charlie_bridge.bound_port,
                                "POST",
                                "/api/messages",
                                json_body={
                                    "scope": "direct",
                                    "recipient_username": "alice",
                                    "body": "dm-charlie-to-alice",
                                },
                            ),
                        )
                        for message_response in message_responses:
                            assert message_response.status_code == 200

                        expected_global_bodies = {
                            "global-from-alice",
                            "global-from-bob",
                            "global-from-charlie",
                        }
                        await _wait_for_condition(
                            "all 3 Clients receive concurrent Global and Direct messages",
                            lambda: (
                                {
                                    message_record.body
                                    for message_record in alice_client.global_room_messages
                                }
                                == expected_global_bodies
                                and {
                                    message_record.body
                                    for message_record in bob_client.global_room_messages
                                }
                                == expected_global_bodies
                                and {
                                    message_record.body
                                    for message_record in charlie_client.global_room_messages
                                }
                                == expected_global_bodies
                                and [
                                    message_record.body
                                    for message_record in bob_client.direct_messages_by_username.get(
                                        "alice", ()
                                    )
                                ]
                                == ["dm-alice-to-bob"]
                                and [
                                    message_record.body
                                    for message_record in charlie_client.direct_messages_by_username.get(
                                        "bob", ()
                                    )
                                ]
                                == ["dm-bob-to-charlie"]
                                and [
                                    message_record.body
                                    for message_record in alice_client.direct_messages_by_username.get(
                                        "charlie", ()
                                    )
                                ]
                                == ["dm-charlie-to-alice"]
                            ),
                        )
                        # Confirm Direct Message isolation across third-party Clients.
                        assert "dm-alice-to-bob" not in {
                            message_record.body
                            for thread in charlie_client.direct_messages_by_username.values()
                            for message_record in thread
                        }
                        assert "dm-bob-to-charlie" not in {
                            message_record.body
                            for thread in alice_client.direct_messages_by_username.values()
                            for message_record in thread
                        }

                        # 4. Concurrent 1-to-1 File Transfers (Global + Direct) via HTTP streaming.
                        global_upload_response, direct_upload_response = await asyncio.gather(
                            send_raw_http_request(
                                alice_bridge.bound_port,
                                "POST",
                                f"/api/files/upload?filename={quote('team-plan.bin')}&scope=global",
                                raw_body_bytes=global_file_bytes,
                                extra_headers={"Content-Type": "application/octet-stream"},
                            ),
                            send_raw_http_request(
                                bob_bridge.bound_port,
                                "POST",
                                (
                                    f"/api/files/upload?filename={quote('private-keynote.bin')}"
                                    "&scope=direct&recipient_username=charlie"
                                ),
                                raw_body_bytes=direct_file_bytes,
                                extra_headers={"Content-Type": "application/octet-stream"},
                            ),
                        )
                        assert global_upload_response.status_code == 200
                        assert direct_upload_response.status_code == 200

                        global_card_dictionary = global_upload_response.parse_json_body()[
                            "file_card"
                        ]
                        direct_card_dictionary = direct_upload_response.parse_json_body()[
                            "file_card"
                        ]
                        assert isinstance(global_card_dictionary, dict)
                        assert isinstance(direct_card_dictionary, dict)
                        global_file_id = str(global_card_dictionary["file_id"])
                        direct_file_id = str(direct_card_dictionary["file_id"])

                        await _wait_for_condition(
                            "File Cards synchronize across authorized Clients",
                            lambda: (
                                _has_file_card_in_state(bob_client, global_file_id, "available")
                                and _has_file_card_in_state(
                                    charlie_client, global_file_id, "available"
                                )
                                and _has_file_card_in_state(
                                    charlie_client, direct_file_id, "available"
                                )
                            ),
                        )
                        # Alice must not receive Bob->Charlie's private File Card.
                        assert all(
                            card.file_id != direct_file_id for card in alice_client.file_cards
                        )

                        # Bob & Charlie download Global file; Charlie downloads Direct file concurrently.
                        (
                            bob_download_start_response,
                            charlie_global_download_start_response,
                            charlie_direct_download_start_response,
                        ) = await asyncio.gather(
                            send_raw_http_request(
                                bob_bridge.bound_port,
                                "POST",
                                "/api/files/download",
                                json_body={"file_id": global_file_id},
                            ),
                            send_raw_http_request(
                                charlie_bridge.bound_port,
                                "POST",
                                "/api/files/download",
                                json_body={"file_id": global_file_id},
                            ),
                            send_raw_http_request(
                                charlie_bridge.bound_port,
                                "POST",
                                "/api/files/download",
                                json_body={"file_id": direct_file_id},
                            ),
                        )
                        assert bob_download_start_response.status_code == 200
                        assert charlie_global_download_start_response.status_code == 200
                        assert charlie_direct_download_start_response.status_code == 200

                        await _wait_for_condition(
                            "all 3 concurrent UDP File Transfer downloads complete and verify SHA-256",
                            lambda: (
                                _has_file_card_in_state(
                                    bob_client,
                                    global_file_id,
                                    "verified",
                                    require_sha256_verified=True,
                                )
                                and _has_file_card_in_state(
                                    charlie_client,
                                    global_file_id,
                                    "verified",
                                    require_sha256_verified=True,
                                )
                                and _has_file_card_in_state(
                                    charlie_client,
                                    direct_file_id,
                                    "verified",
                                    require_sha256_verified=True,
                                )
                            ),
                        )

                        (
                            bob_browser_download_response,
                            charlie_global_download_response,
                            charlie_direct_download_response,
                        ) = await asyncio.gather(
                            send_raw_http_request(
                                bob_bridge.bound_port,
                                "GET",
                                f"/api/downloads/{global_file_id}",
                            ),
                            send_raw_http_request(
                                charlie_bridge.bound_port,
                                "GET",
                                f"/api/downloads/{global_file_id}",
                            ),
                            send_raw_http_request(
                                charlie_bridge.bound_port,
                                "GET",
                                f"/api/downloads/{direct_file_id}",
                            ),
                        )
                        assert bob_browser_download_response.status_code == 200
                        assert bob_browser_download_response.body_bytes == global_file_bytes
                        assert charlie_global_download_response.status_code == 200
                        assert charlie_global_download_response.body_bytes == global_file_bytes
                        assert charlie_direct_download_response.status_code == 200
                        assert charlie_direct_download_response.body_bytes == direct_file_bytes
                        assert (
                            hashlib.sha256(charlie_direct_download_response.body_bytes).hexdigest()
                            == expected_direct_sha256_hex_digest
                        )

                        # Unauthorized download attempt by Alice returns FILE_NOT_FOUND cleanly.
                        unauthorized_download_response = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            "/api/files/download",
                            json_body={"file_id": direct_file_id},
                        )
                        assert unauthorized_download_response.status_code == 404
                        assert unauthorized_download_response.parse_json_body()["error_code"] == str(
                            ControlPlaneErrorCode.FILE_NOT_FOUND
                        )
                        assert alice_client.is_connected is True

                        # Confirm zero leftover .part files across Server Storage and download directories.
                        assert list((storage_directory / "files").glob("*.part")) == []
                        assert list(bob_downloads_directory.glob("*.part")) == []
                        assert list(charlie_downloads_directory.glob("*.part")) == []

                        # 5. Stop Server -> Clients enter Offline Outbox mode -> Queue messages -> Restart Server -> Reconnect & flush.
                        await initial_server.stop()

                        await asyncio.gather(
                            *(
                                wait_for_sse_event_matching(
                                    sse_client,
                                    "session_disconnected",
                                    lambda payload: payload.get("is_server_unreachable") is True,
                                )
                                for sse_client in sse_clients
                            )
                        )

                        queued_alice_first = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            "/api/messages",
                            json_body={"scope": "global", "body": "queued-global-1"},
                        )
                        queued_alice_second = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            "/api/messages",
                            json_body={"scope": "global", "body": "queued-global-2"},
                        )
                        queued_bob_direct = await send_raw_http_request(
                            bob_bridge.bound_port,
                            "POST",
                            "/api/messages",
                            json_body={
                                "scope": "direct",
                                "recipient_username": "charlie",
                                "body": "queued-dm-to-charlie",
                            },
                        )
                        assert (
                            queued_alice_first.parse_json_body()["message"]["delivery_state"]  # type: ignore[index]
                            == "queued"
                        )
                        assert (
                            queued_alice_second.parse_json_body()["message"]["delivery_state"]  # type: ignore[index]
                            == "queued"
                        )
                        assert (
                            queued_bob_direct.parse_json_body()["message"]["delivery_state"]  # type: ignore[index]
                            == "queued"
                        )
                        assert alice_client.offline_outbox_count == 2
                        assert bob_client.offline_outbox_count == 1

                        # Restart Server against the same persisted Server Storage and ports.
                        restarted_server = LanStreamServer(
                            ServerConfiguration(
                                bind_address=LOCALHOST_BIND_ADDRESS,
                                control_plane_port=reusable_control_port,
                                data_plane_port=reusable_data_port,
                                server_discovery_port=reusable_discovery_port,
                                server_storage_directory=storage_directory,
                            )
                        )
                        async with restarted_server:
                            # Reconnect Charlie first so he is online when Alice & Bob flush Offline Outboxes.
                            charlie_reconnect_response = await send_raw_http_request(
                                charlie_bridge.bound_port,
                                "POST",
                                "/api/reconnect",
                            )
                            assert charlie_reconnect_response.status_code == 200

                            alice_reconnect_response, bob_reconnect_response = await asyncio.gather(
                                send_raw_http_request(
                                    alice_bridge.bound_port,
                                    "POST",
                                    "/api/reconnect",
                                ),
                                send_raw_http_request(
                                    bob_bridge.bound_port,
                                    "POST",
                                    "/api/reconnect",
                                ),
                            )
                            assert alice_reconnect_response.status_code == 200
                            assert bob_reconnect_response.status_code == 200

                            # Confirm fresh ephemeral X25519 keys rotated on reconnect.
                            assert (
                                alice_reconnect_response.parse_json_body()["session"][  # type: ignore[index]
                                    "session_key_fingerprint"
                                ]
                                != initial_fingerprints["alice"]
                            )
                            assert (
                                bob_reconnect_response.parse_json_body()["session"][  # type: ignore[index]
                                    "session_key_fingerprint"
                                ]
                                != initial_fingerprints["bob"]
                            )
                            assert (
                                charlie_reconnect_response.parse_json_body()["session"][  # type: ignore[index]
                                    "session_key_fingerprint"
                                ]
                                != initial_fingerprints["charlie"]
                            )

                            expected_post_restart_global_bodies = [
                                "global-from-alice",
                                "global-from-bob",
                                "global-from-charlie",
                                "queued-global-1",
                                "queued-global-2",
                            ]
                            await _wait_for_condition(
                                "Offline Outboxes flush in order after Server restart",
                                lambda: (
                                    alice_client.offline_outbox_count == 0
                                    and bob_client.offline_outbox_count == 0
                                    and set(expected_post_restart_global_bodies).issubset(
                                        {
                                            message_record.body
                                            for message_record in charlie_client.global_room_messages
                                        }
                                    )
                                    and [
                                        message_record.body
                                        for message_record in charlie_client.global_room_messages
                                        if message_record.body
                                        in {"queued-global-1", "queued-global-2"}
                                    ]
                                    == ["queued-global-1", "queued-global-2"]
                                    and [
                                        message_record.body
                                        for message_record in charlie_client.direct_messages_by_username.get(
                                            "bob", ()
                                        )
                                    ]
                                    == ["dm-bob-to-charlie", "queued-dm-to-charlie"]
                                ),
                            )

                            # 6. Late-joining 4th Client (Dave) connects post-restart, receives HISTORY_SYNC,
                            #    and downloads the persisted Global File from Server Storage.
                            async with LanStreamClient(
                                download_directory=dave_downloads_directory,
                            ) as dave_client:
                                dave_session = await dave_client.connect_and_authenticate(
                                    server_host=LOCALHOST_BIND_ADDRESS,
                                    server_control_plane_port=restarted_server.control_plane_port,
                                    username="dave",
                                    password="dave-password",
                                )
                                assert dave_session.is_authenticated is True
                                await _wait_for_condition(
                                    "Dave receives persisted Global history and File Card",
                                    lambda: (
                                        set(expected_post_restart_global_bodies).issubset(
                                            {
                                                message_record.body
                                                for message_record in dave_client.global_room_messages
                                            }
                                        )
                                        and _has_file_card_in_state(
                                            dave_client, global_file_id, "available"
                                        )
                                    ),
                                )
                                # Private DMs and private File Cards remain excluded from Dave's sync.
                                assert all(
                                    card.file_id != direct_file_id for card in dave_client.file_cards
                                )
                                assert dave_client.direct_messages_by_username == {}

                                dave_downloaded = await dave_client.download_file(global_file_id)
                                assert (
                                    dave_downloaded.local_file_path.read_bytes()
                                    == global_file_bytes
                                )
                                assert (
                                    dave_downloaded.file_card.sha256_hex_digest
                                    == expected_global_sha256_hex_digest
                                )
                                assert dave_downloaded.file_card.is_sha256_verified is True
                    finally:
                        for sse_client in sse_clients:
                            sse_client.close()
        finally:
            await initial_server.stop()

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name)))
