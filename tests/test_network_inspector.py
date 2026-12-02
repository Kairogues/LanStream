"""End-to-end loopback tests for Ticket #9 live Network Inspector telemetry and UI polish."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import re
import tempfile

from lanstream.client import LanStreamClient
from lanstream.protocol import (
    DATA_PLANE_FLAG_RETRANSMISSION,
    FIRST_CLIENT_FILE_TRANSFER_STREAM_ID,
    FIRST_SERVER_FILE_TRANSFER_STREAM_ID,
    DataPlanePacketType,
)
from lanstream.server import LanStreamServer, ServerConfiguration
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

SESSION_KEY_FINGERPRINT_PATTERN: re.Pattern[str] = re.compile(
    r"^[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$"
)
FORBIDDEN_RAW_KEY_FIELDS: frozenset[str] = frozenset(
    {
        "session_encryption_key",
        "session_key_bytes",
        "session_key_hex",
        "session_key_base64",
        "raw_key",
        "private_key",
        "shared_secret",
        "password",
    }
)


def _assert_no_raw_key_material_in_payload(telemetry_payload: dict[str, object]) -> None:
    """Assert that telemetry payloads never expose raw cryptographic key material or secrets."""
    serialized_text = json.dumps(telemetry_payload, sort_keys=True)
    lowered_text = serialized_text.lower()
    for forbidden_field in FORBIDDEN_RAW_KEY_FIELDS:
        assert forbidden_field not in lowered_text, (
            f"Telemetry payload exposed forbidden cryptographic field {forbidden_field!r}."
        )
    fingerprint_value = telemetry_payload.get("session_key_fingerprint")
    if fingerprint_value is not None:
        assert isinstance(fingerprint_value, str)
        assert SESSION_KEY_FINGERPRINT_PATTERN.match(fingerprint_value) is not None, (
            f"Expected truncated 16-hex grouped fingerprint, got {fingerprint_value!r}."
        )


def test_ui_bridge_sse_streams_live_network_telemetry_across_connect_chat_and_disconnect() -> None:
    """UI Bridge SSE emits live Control Plane, Data Plane, Stream, CUBIC, RTT, SACK, and fingerprint telemetry."""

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
                LanStreamClient(telemetry_publish_interval_seconds=0.1) as alice_client,
                LanStreamClient(telemetry_publish_interval_seconds=0.1) as bob_client,
            ):
                async with (
                    UiBridgeServer(client=alice_client, ui_bridge_port=0) as alice_bridge,
                    UiBridgeServer(client=bob_client, ui_bridge_port=0) as bob_bridge,
                ):
                    alice_sse_client = LoopbackSseClient(alice_bridge.bound_port)
                    try:
                        await alice_sse_client.connect()
                        initial_event_name, initial_snapshot = (
                            await alice_sse_client.read_next_event()
                        )
                        assert initial_event_name == "state_snapshot"

                        initial_telemetry = initial_snapshot.get("network_telemetry")
                        assert isinstance(initial_telemetry, dict)
                        assert initial_telemetry["control_plane_state"] == "disconnected"
                        assert initial_telemetry["is_encrypted"] is False
                        assert initial_telemetry["session_key_fingerprint"] is None
                        assert initial_telemetry["active_streams"] == []
                        _assert_no_raw_key_material_in_payload(initial_telemetry)

                        # Connect Alice and Bob over the loopback UI Bridge.
                        alice_connect = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            "/api/connect",
                            json_body={
                                "server_address": server_address,
                                "username": "alice",
                                "password": "alice-password",
                            },
                        )
                        assert alice_connect.status_code == 200
                        alice_session = alice_connect.parse_json_body()["session"]
                        assert isinstance(alice_session, dict)

                        bob_connect = await send_raw_http_request(
                            bob_bridge.bound_port,
                            "POST",
                            "/api/connect",
                            json_body={
                                "server_address": server_address,
                                "username": "bob",
                                "password": "bob-password",
                            },
                        )
                        assert bob_connect.status_code == 200

                        connected_telemetry_event = await wait_for_sse_event_matching(
                            alice_sse_client,
                            "network_telemetry",
                            lambda payload: (
                                isinstance(payload.get("telemetry"), dict)
                                and payload["telemetry"].get("control_plane_state") == "connected"
                            ),
                        )
                        connected_telemetry = connected_telemetry_event["telemetry"]
                        assert isinstance(connected_telemetry, dict)
                        assert (
                            connected_telemetry["server_control_plane_endpoint"] == server_address
                        )
                        assert connected_telemetry["local_data_plane_udp_endpoint"] == (
                            f"{alice_session['local_ip_address']}:"
                            f"{alice_session['local_data_plane_udp_port']}"
                        )
                        assert connected_telemetry["server_data_plane_udp_endpoint"] == (
                            f"{LOCALHOST_BIND_ADDRESS}:{server.data_plane_port}"
                        )
                        assert connected_telemetry["is_encrypted"] is True
                        assert (
                            connected_telemetry["session_key_fingerprint"]
                            == alice_session["session_key_fingerprint"]
                        )
                        active_stream_ids = [
                            stream_entry["stream_id"]
                            for stream_entry in connected_telemetry["active_streams"]
                        ]
                        assert 0 in active_stream_ids
                        assert 1 in active_stream_ids
                        assert float(connected_telemetry["congestion_window_packets"]) >= 2.0
                        assert int(connected_telemetry["sack_fast_retransmission_count"]) == 0
                        assert int(connected_telemetry["timeout_retransmission_count"]) == 0
                        assert int(connected_telemetry["total_retransmission_count"]) == 0
                        _assert_no_raw_key_material_in_payload(connected_telemetry)

                        # Send Global Room and Direct Messages to generate real UDP ACK + RTT + cwnd growth.
                        global_send = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            "/api/messages",
                            json_body={
                                "scope": "global",
                                "body": "Telemetry check on Stream 0",
                            },
                        )
                        assert global_send.status_code == 200

                        direct_send = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            "/api/messages",
                            json_body={
                                "scope": "direct",
                                "recipient_username": "bob",
                                "body": "Telemetry check on Stream 1",
                            },
                        )
                        assert direct_send.status_code == 200

                        sampled_telemetry_event = await wait_for_sse_event_matching(
                            alice_sse_client,
                            "network_telemetry",
                            lambda payload: (
                                isinstance(payload.get("telemetry"), dict)
                                and payload["telemetry"].get(
                                    "smoothed_round_trip_time_milliseconds"
                                )
                                is not None
                                and float(payload["telemetry"]["congestion_window_packets"]) >= 12.0
                            ),
                        )
                        sampled_telemetry = sampled_telemetry_event["telemetry"]
                        assert isinstance(sampled_telemetry, dict)
                        assert float(sampled_telemetry["smoothed_round_trip_time_milliseconds"]) >= 0.0
                        assert (
                            150.0
                            <= float(sampled_telemetry["retransmission_timeout_milliseconds"])
                            <= 2000.0
                        )
                        assert sampled_telemetry["congestion_phase"] in (
                            "slow_start",
                            "congestion_avoidance",
                        )
                        _assert_no_raw_key_material_in_payload(sampled_telemetry)

                        # Disconnect Alice and verify SSE transitions telemetry cleanly back to disconnected.
                        disconnect_response = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            "/api/disconnect",
                        )
                        assert disconnect_response.status_code == 200

                        disconnected_telemetry_event = await wait_for_sse_event_matching(
                            alice_sse_client,
                            "network_telemetry",
                            lambda payload: (
                                isinstance(payload.get("telemetry"), dict)
                                and payload["telemetry"].get("control_plane_state")
                                == "disconnected"
                            ),
                        )
                        disconnected_telemetry = disconnected_telemetry_event["telemetry"]
                        assert isinstance(disconnected_telemetry, dict)
                        assert disconnected_telemetry["is_encrypted"] is False
                        assert disconnected_telemetry["session_key_fingerprint"] is None
                        assert disconnected_telemetry["active_streams"] == []
                        _assert_no_raw_key_material_in_payload(disconnected_telemetry)
                    finally:
                        alice_sse_client.close()

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name) / "server_data"))


def test_ui_bridge_sse_emits_active_file_transfer_streams_sack_retransmissions_and_cubic_telemetry() -> None:
    """SSE telemetry reports active upload/download Streams, SACK fast retransmits, and CUBIC adaptation."""

    async def run_scenario(working_directory: Path) -> None:
        storage_directory = working_directory / "server_data"
        bob_downloads_directory = working_directory / "bob_downloads"
        server_configuration = ServerConfiguration(
            bind_address=LOCALHOST_BIND_ADDRESS,
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
        )

        dropped_chunk_sequence_numbers: set[int] = set()

        def drop_first_chunk_three_on_upload_stream(
            captured_datagram: CapturedUdpDatagram,
        ) -> bytes | None:
            is_first_transmission = not bool(
                captured_datagram.flags & DATA_PLANE_FLAG_RETRANSMISSION
            )
            if (
                captured_datagram.packet_type == int(DataPlanePacketType.DATA)
                and captured_datagram.stream_id == FIRST_CLIENT_FILE_TRANSFER_STREAM_ID
                and captured_datagram.sequence_number == 3
                and is_first_transmission
                and 3 not in dropped_chunk_sequence_numbers
            ):
                dropped_chunk_sequence_numbers.add(3)
                return None
            return captured_datagram.raw_datagram_bytes

        alice_udp_proxy = FaultInjectingUdpSocketProxy(
            outbound_filter=drop_first_chunk_three_on_upload_stream
        )
        try:
            async with LanStreamServer(server_configuration) as server:
                server_address = f"{LOCALHOST_BIND_ADDRESS}:{server.control_plane_port}"
                async with (
                    LanStreamClient(
                        data_plane_udp_socket=alice_udp_proxy,
                        telemetry_publish_interval_seconds=0.1,
                    ) as alice_client,
                    LanStreamClient(
                        download_directory=bob_downloads_directory,
                        telemetry_publish_interval_seconds=0.1,
                    ) as bob_client,
                ):
                    async with (
                        UiBridgeServer(client=alice_client, ui_bridge_port=0) as alice_bridge,
                        UiBridgeServer(client=bob_client, ui_bridge_port=0) as bob_bridge,
                    ):
                        alice_sse_client = LoopbackSseClient(alice_bridge.bound_port)
                        bob_sse_client = LoopbackSseClient(bob_bridge.bound_port)
                        try:
                            await alice_sse_client.connect()
                            await bob_sse_client.connect()
                            await alice_sse_client.read_next_event()
                            await bob_sse_client.read_next_event()

                            alice_connect = await send_raw_http_request(
                                alice_bridge.bound_port,
                                "POST",
                                "/api/connect",
                                json_body={
                                    "server_address": server_address,
                                    "username": "alice",
                                    "password": "alice-password",
                                },
                            )
                            assert alice_connect.status_code == 200

                            bob_connect = await send_raw_http_request(
                                bob_bridge.bound_port,
                                "POST",
                                "/api/connect",
                                json_body={
                                    "server_address": server_address,
                                    "username": "bob",
                                    "password": "bob-password",
                                },
                            )
                            assert bob_connect.status_code == 200

                            # Upload a multi-chunk file (~60 KiB -> ~52 chunks) so SACK fast retransmit fires.
                            upload_payload_bytes = os.urandom(60 * 1024)
                            upload_response = await send_raw_http_request(
                                alice_bridge.bound_port,
                                "POST",
                                "/api/files/upload?filename=telemetry-report.bin&scope=global",
                                raw_body_bytes=upload_payload_bytes,
                                extra_headers={"Content-Type": "application/octet-stream"},
                            )
                            assert upload_response.status_code == 200
                            upload_card = upload_response.parse_json_body()["file_card"]
                            assert isinstance(upload_card, dict)
                            uploaded_file_id = str(upload_card["file_id"])

                            observed_alice_telemetry: list[dict[str, object]] = []
                            has_observed_upload_stream = False
                            has_observed_sack_retransmit = False
                            has_observed_upload_completed_card = False

                            while not (
                                has_observed_upload_stream
                                and has_observed_sack_retransmit
                                and has_observed_upload_completed_card
                            ):
                                event_name, event_payload = (
                                    await alice_sse_client.read_next_event(
                                        timeout_seconds=10.0
                                    )
                                )
                                if event_name == "network_telemetry":
                                    telemetry = event_payload.get("telemetry")
                                    assert isinstance(telemetry, dict)
                                    _assert_no_raw_key_material_in_payload(telemetry)
                                    observed_alice_telemetry.append(telemetry)
                                    active_streams = telemetry.get("active_streams")
                                    assert isinstance(active_streams, list)
                                    for stream_entry in active_streams:
                                        if (
                                            isinstance(stream_entry, dict)
                                            and stream_entry.get("stream_id")
                                            == FIRST_CLIENT_FILE_TRANSFER_STREAM_ID
                                            and stream_entry.get("stream_kind")
                                            == "file_upload"
                                        ):
                                            assert (
                                                stream_entry.get("label")
                                                == "telemetry-report.bin"
                                            )
                                            has_observed_upload_stream = True
                                    if int(telemetry["sack_fast_retransmission_count"]) >= 1:
                                        has_observed_sack_retransmit = True
                                elif event_name == "file_card":
                                    card_payload = event_payload.get("file_card")
                                    if (
                                        isinstance(card_payload, dict)
                                        and card_payload.get("file_id") == uploaded_file_id
                                        and card_payload.get("transfer_state") == "available"
                                    ):
                                        has_observed_upload_completed_card = True

                            assert has_observed_upload_stream
                            assert has_observed_sack_retransmit
                            assert any(
                                telemetry["congestion_phase"] == "congestion_avoidance"
                                and float(telemetry["slow_start_threshold_packets"]) < 256.0
                                and telemetry["smoothed_round_trip_time_milliseconds"]
                                is not None
                                for telemetry in observed_alice_telemetry
                            )

                            # After upload concludes, Stream 2 closes out of active_streams while 0 and 1 stay open.
                            post_upload_telemetry_event = await wait_for_sse_event_matching(
                                alice_sse_client,
                                "network_telemetry",
                                lambda payload: (
                                    isinstance(payload.get("telemetry"), dict)
                                    and all(
                                        stream_entry["stream_id"]
                                        != FIRST_CLIENT_FILE_TRANSFER_STREAM_ID
                                        for stream_entry in payload["telemetry"][
                                            "active_streams"
                                        ]
                                    )
                                ),
                            )
                            post_upload_telemetry = post_upload_telemetry_event["telemetry"]
                            assert isinstance(post_upload_telemetry, dict)
                            assert (
                                int(post_upload_telemetry["sack_fast_retransmission_count"])
                                >= 1
                            )
                            assert (
                                int(post_upload_telemetry["total_retransmission_count"]) >= 1
                            )

                            # Bob receives the File Card and triggers on-demand download over odd Stream 3.
                            await wait_for_sse_event_matching(
                                bob_sse_client,
                                "file_card",
                                lambda payload: (
                                    isinstance(payload.get("file_card"), dict)
                                    and payload["file_card"].get("file_id")
                                    == uploaded_file_id
                                ),
                            )
                            download_response = await send_raw_http_request(
                                bob_bridge.bound_port,
                                "POST",
                                "/api/files/download",
                                json_body={"file_id": uploaded_file_id},
                            )
                            assert download_response.status_code == 200

                            has_observed_download_stream = False
                            has_observed_verified_download = False
                            while not (
                                has_observed_download_stream
                                and has_observed_verified_download
                            ):
                                event_name, event_payload = (
                                    await bob_sse_client.read_next_event(
                                        timeout_seconds=10.0
                                    )
                                )
                                if event_name == "network_telemetry":
                                    telemetry = event_payload.get("telemetry")
                                    assert isinstance(telemetry, dict)
                                    _assert_no_raw_key_material_in_payload(telemetry)
                                    for stream_entry in telemetry["active_streams"]:
                                        if (
                                            isinstance(stream_entry, dict)
                                            and stream_entry.get("stream_id")
                                            == FIRST_SERVER_FILE_TRANSFER_STREAM_ID
                                            and stream_entry.get("stream_kind")
                                            == "file_download"
                                        ):
                                            assert (
                                                stream_entry.get("label")
                                                == "telemetry-report.bin"
                                            )
                                            has_observed_download_stream = True
                                elif event_name == "file_transfer_progress":
                                    card_payload = event_payload.get("file_card")
                                    if (
                                        isinstance(card_payload, dict)
                                        and card_payload.get("file_id") == uploaded_file_id
                                        and card_payload.get("is_sha256_verified") is True
                                    ):
                                        has_observed_verified_download = True

                            assert has_observed_download_stream
                            assert has_observed_verified_download
                        finally:
                            alice_sse_client.close()
                            bob_sse_client.close()
        finally:
            alice_udp_proxy.close()

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name)))


def test_ui_bridge_sse_telemetry_reflects_offline_outbox_and_ephemeral_key_rotation_on_reconnect() -> None:
    """Telemetry transitions to offline_reconnecting with Offline Outbox counts and rotates key fingerprint on reconnect."""

    async def run_scenario(storage_directory: Path) -> None:
        initial_server_configuration = ServerConfiguration(
            bind_address=LOCALHOST_BIND_ADDRESS,
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
        )
        server_first_run = LanStreamServer(initial_server_configuration)
        await server_first_run.start()
        reused_control_port = server_first_run.control_plane_port
        reused_data_port = server_first_run.data_plane_port
        server_address = f"{LOCALHOST_BIND_ADDRESS}:{reused_control_port}"
        server_second_run: LanStreamServer | None = None

        try:
            async with LanStreamClient(
                telemetry_publish_interval_seconds=0.1
            ) as alice_client:
                async with UiBridgeServer(
                    client=alice_client,
                    ui_bridge_port=0,
                ) as alice_bridge:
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
                        first_telemetry_event = await wait_for_sse_event_matching(
                            alice_sse_client,
                            "network_telemetry",
                            lambda payload: (
                                isinstance(payload.get("telemetry"), dict)
                                and payload["telemetry"].get("control_plane_state")
                                == "connected"
                            ),
                        )
                        first_fingerprint = first_telemetry_event["telemetry"][
                            "session_key_fingerprint"
                        ]
                        assert isinstance(first_fingerprint, str)

                        # Stop the Server; telemetry transitions to offline_reconnecting.
                        await server_first_run.stop()
                        offline_telemetry_event = await wait_for_sse_event_matching(
                            alice_sse_client,
                            "network_telemetry",
                            lambda payload: (
                                isinstance(payload.get("telemetry"), dict)
                                and payload["telemetry"].get("control_plane_state")
                                == "offline_reconnecting"
                            ),
                        )
                        offline_telemetry = offline_telemetry_event["telemetry"]
                        assert isinstance(offline_telemetry, dict)
                        assert offline_telemetry["is_encrypted"] is False
                        assert offline_telemetry["active_streams"] == []
                        assert int(offline_telemetry["offline_outbox_count"]) == 0
                        _assert_no_raw_key_material_in_payload(offline_telemetry)

                        # Queue a text message while offline; telemetry updates offline_outbox_count.
                        queued_response = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            "/api/messages",
                            json_body={
                                "scope": "global",
                                "body": "Queued while offline for telemetry check",
                            },
                        )
                        assert queued_response.status_code == 200
                        queued_telemetry_event = await wait_for_sse_event_matching(
                            alice_sse_client,
                            "network_telemetry",
                            lambda payload: (
                                isinstance(payload.get("telemetry"), dict)
                                and int(payload["telemetry"]["offline_outbox_count"]) == 1
                            ),
                        )
                        assert (
                            queued_telemetry_event["telemetry"]["control_plane_state"]
                            == "offline_reconnecting"
                        )

                        # Restart the Server on the same ports and reconnect.
                        restarted_server_configuration = ServerConfiguration(
                            bind_address=LOCALHOST_BIND_ADDRESS,
                            control_plane_port=reused_control_port,
                            data_plane_port=reused_data_port,
                            server_discovery_port=0,
                            server_storage_directory=storage_directory,
                        )
                        server_second_run = LanStreamServer(restarted_server_configuration)
                        await server_second_run.start()

                        reconnect_response = await send_raw_http_request(
                            alice_bridge.bound_port,
                            "POST",
                            "/api/reconnect",
                        )
                        assert reconnect_response.status_code == 200

                        reconnected_telemetry_event = await wait_for_sse_event_matching(
                            alice_sse_client,
                            "network_telemetry",
                            lambda payload: (
                                isinstance(payload.get("telemetry"), dict)
                                and payload["telemetry"].get("control_plane_state")
                                == "connected"
                                and int(payload["telemetry"]["offline_outbox_count"]) == 0
                            ),
                        )
                        reconnected_telemetry = reconnected_telemetry_event["telemetry"]
                        assert isinstance(reconnected_telemetry, dict)
                        assert reconnected_telemetry["is_encrypted"] is True
                        second_fingerprint = reconnected_telemetry["session_key_fingerprint"]
                        assert isinstance(second_fingerprint, str)
                        assert second_fingerprint != first_fingerprint
                        _assert_no_raw_key_material_in_payload(reconnected_telemetry)
                    finally:
                        alice_sse_client.close()
        finally:
            await server_first_run.stop()
            if server_second_run is not None:
                await server_second_run.stop()

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name) / "server_data"))


def test_ui_bridge_serves_polished_workspace_and_collapsible_network_inspector_assets() -> None:
    """Served HTML, CSS, and vanilla JS deliver the light precision-workspace and collapsible Network Inspector."""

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
                    await send_raw_http_request(
                        ui_bridge.bound_port,
                        "GET",
                        "/application.js",
                    )
                ).body_bytes.decode("utf-8")

                # Pure offline vanilla assets: zero external CDNs or frameworks.
                assert "https://" not in html_text
                assert "http://" not in html_text
                assert "color-scheme: light" in css_text
                assert "tabular-nums" in css_text

                # Workspace header toggle + collapsible right-hand Network Inspector drawer.
                assert 'id="network-inspector-toggle-button"' in html_text
                assert 'aria-controls="network-inspector-drawer"' in html_text
                assert 'id="network-inspector-drawer"' in html_text
                assert 'id="network-inspector-close-button"' in html_text

                # Live telemetry readout hooks inside the Network Inspector drawer.
                for required_element_id in (
                    "inspector-control-plane-state",
                    "inspector-control-plane-endpoint",
                    "inspector-local-udp-endpoint",
                    "inspector-server-udp-endpoint",
                    "inspector-cubic-cwnd",
                    "inspector-cubic-phase",
                    "inspector-cubic-sparkline",
                    "inspector-smoothed-rtt",
                    "inspector-rto-ms",
                    "inspector-sack-retransmits",
                    "inspector-retransmit-breakdown",
                    "inspector-active-streams-list",
                    "inspector-cipher-suite",
                    "inspector-key-fingerprint",
                ):
                    assert f'id="{required_element_id}"' in html_text, (
                        f"Missing Network Inspector element id={required_element_id!r}."
                    )

                # Smooth collapsible drawer CSS + responsive polish.
                assert ".network-inspector-drawer" in css_text
                assert ".network-inspector-open" in css_text

                # Vanilla JS subscribes to network_telemetry SSE events and toggles drawer smoothly.
                assert '"network_telemetry"' in js_text
                assert "network-inspector-toggle-button" in js_text
                assert "network-inspector-drawer" in js_text
                assert "session_key_fingerprint" in js_text
                assert "congestion_window_packets" in js_text
                assert "smoothed_round_trip_time_milliseconds" in js_text
                assert "sack_fast_retransmission_count" in js_text

    asyncio.run(run_scenario())
