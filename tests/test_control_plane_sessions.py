"""End-to-end loopback tests for the encrypted TCP Control Plane and multi-client Sessions."""

from __future__ import annotations

import asyncio
import re
import socket
import struct
import tempfile
from pathlib import Path

from lanstream.client import ClientAuthenticationError, LanStreamClient
from lanstream.protocol import (
    CONTROL_PLANE_FLAG_ENCRYPTED,
    CONTROL_PLANE_FLAG_NONE,
    CONTROL_PLANE_HEADER_STRUCT_FORMAT,
    PROTOCOL_MAGIC_BYTES,
    ControlPlaneErrorCode,
    ControlPlaneFrameBuffer,
    ControlPlaneMessageType,
    OnlineUserPresence,
    STANDARD_CONTROL_PLANE_ERROR_MESSAGES,
    decode_control_plane_frame_payload,
    encode_encrypted_control_plane_frame,
    encode_json_payload_bytes,
)
from lanstream.security import (
    AES_GCM_NONCE_SIZE_BYTES,
    AesGcmSessionCipher,
    EphemeralX25519Handshake,
)
from lanstream.server import LanStreamServer, ServerConfiguration

FINGERPRINT_PATTERN: re.Pattern[str] = re.compile(r"^[0-9A-F]{4}(?:-[0-9A-F]{4}){3}$")


def test_handshake_derives_unique_encrypted_sessions_over_raw_sockets() -> None:
    """Clients complete LS HELLO/SERVER_HELLO over raw TCP sockets and derive unique Session keys."""

    async def run_scenario(storage_directory: Path) -> None:
        server_configuration = ServerConfiguration(
            bind_address="127.0.0.1",
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
        )
        async with LanStreamServer(server_configuration) as server:
            assert server.control_plane_port >= 1
            assert server.data_plane_port >= 1

            async with LanStreamClient() as alice_client, LanStreamClient() as bob_client:
                alice_snapshot = await alice_client.connect_and_authenticate(
                    server_host="127.0.0.1",
                    server_control_plane_port=server.control_plane_port,
                    username="alice",
                    password="correct-horse-battery-staple",
                )
                bob_snapshot = await bob_client.connect_and_authenticate(
                    server_host="127.0.0.1",
                    server_control_plane_port=server.control_plane_port,
                    username="bob",
                    password="solar-wind-lunar-orbit",
                )

                assert alice_snapshot.is_authenticated is True
                assert alice_snapshot.is_encrypted is True
                assert bob_snapshot.is_authenticated is True
                assert bob_snapshot.is_encrypted is True

                assert alice_snapshot.session_id >= 1
                assert bob_snapshot.session_id >= 1
                assert alice_snapshot.session_id != bob_snapshot.session_id

                assert alice_snapshot.server_data_plane_udp_port == server.data_plane_port
                assert bob_snapshot.server_data_plane_udp_port == server.data_plane_port
                assert alice_snapshot.local_data_plane_udp_port >= 1
                assert bob_snapshot.local_data_plane_udp_port >= 1
                assert (
                    alice_snapshot.local_data_plane_udp_port
                    != bob_snapshot.local_data_plane_udp_port
                )

                assert FINGERPRINT_PATTERN.match(alice_snapshot.session_key_fingerprint)
                assert FINGERPRINT_PATTERN.match(bob_snapshot.session_key_fingerprint)
                assert (
                    alice_snapshot.session_key_fingerprint
                    != bob_snapshot.session_key_fingerprint
                )

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name) / "server_data"))


class LoopbackTcpWireTap:
    """Test-only raw TCP loopback forwarder recording exact client/server wire bytes."""

    def __init__(self, target_host: str, target_port: int) -> None:
        """Bind an ephemeral loopback listener forwarding to target_host:target_port."""
        self._target_host: str = target_host
        self._target_port: int = target_port
        self._listener_socket: socket.socket = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM,
        )
        self._listener_socket.setblocking(False)
        self._listener_socket.bind(("127.0.0.1", 0))
        self._listener_socket.listen(16)
        self.listen_port: int = int(self._listener_socket.getsockname()[1])
        self.client_to_server_bytes: bytearray = bytearray()
        self.server_to_client_bytes: bytearray = bytearray()
        self._accept_task: asyncio.Task[None] | None = None
        self._forwarding_tasks: set[asyncio.Task[None]] = set()
        self._open_sockets: set[socket.socket] = set()

    async def start(self) -> None:
        """Start accepting and forwarding loopback TCP connections."""
        event_loop = asyncio.get_running_loop()
        self._accept_task = event_loop.create_task(self._accept_connections())

    async def stop(self) -> None:
        """Cancel forwarding tasks and close all proxy sockets."""
        if self._accept_task is not None:
            self._accept_task.cancel()
            await asyncio.gather(self._accept_task, return_exceptions=True)
        for forwarding_task in list(self._forwarding_tasks):
            forwarding_task.cancel()
        if self._forwarding_tasks:
            await asyncio.gather(*self._forwarding_tasks, return_exceptions=True)
        for open_socket in list(self._open_sockets):
            open_socket.close()
        self._listener_socket.close()

    async def _accept_connections(self) -> None:
        """Accept client connections and forward bytes bidirectionally to the Server."""
        event_loop = asyncio.get_running_loop()
        while True:
            inbound_socket, _ = await event_loop.sock_accept(self._listener_socket)
            inbound_socket.setblocking(False)
            outbound_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            outbound_socket.setblocking(False)
            await event_loop.sock_connect(
                outbound_socket,
                (self._target_host, self._target_port),
            )
            self._open_sockets.add(inbound_socket)
            self._open_sockets.add(outbound_socket)
            upstream_task = event_loop.create_task(
                self._forward_byte_stream(
                    source_socket=inbound_socket,
                    destination_socket=outbound_socket,
                    transcript_buffer=self.client_to_server_bytes,
                )
            )
            downstream_task = event_loop.create_task(
                self._forward_byte_stream(
                    source_socket=outbound_socket,
                    destination_socket=inbound_socket,
                    transcript_buffer=self.server_to_client_bytes,
                )
            )
            self._forwarding_tasks.update({upstream_task, downstream_task})

    @staticmethod
    async def _forward_byte_stream(
        source_socket: socket.socket,
        destination_socket: socket.socket,
        transcript_buffer: bytearray,
    ) -> None:
        """Copy raw TCP stream bytes while appending them to transcript_buffer."""
        event_loop = asyncio.get_running_loop()
        try:
            while True:
                chunk_bytes = await event_loop.sock_recv(source_socket, 16_384)
                if not chunk_bytes:
                    try:
                        destination_socket.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    break
                transcript_buffer.extend(chunk_bytes)
                await event_loop.sock_sendall(destination_socket, chunk_bytes)
        except OSError:
            pass


def extract_all_frames(transcript_bytes: bytes) -> list[tuple[int, int, bytes]]:
    """Extract (message_type, flags, payload_bytes) tuples from a raw TCP byte transcript."""
    frame_buffer = ControlPlaneFrameBuffer()
    frame_buffer.append_received_bytes(transcript_bytes)
    extracted_frames: list[tuple[int, int, bytes]] = []
    while True:
        raw_frame = frame_buffer.pop_next_raw_frame()
        if raw_frame is None:
            break
        extracted_frames.append(
            (
                int(raw_frame.header.message_type),
                raw_frame.header.flags,
                raw_frame.raw_payload_bytes,
            )
        )
    return extracted_frames


def test_post_handshake_frames_are_encrypted_with_unique_nonces_and_hide_credentials() -> None:
    """Wire capture proves plaintext HELLO/SERVER_HELLO and AES-256-GCM post-handshake frames."""

    async def run_scenario(storage_directory: Path) -> None:
        secret_password = "super-secret-lan-password-9942"
        server_configuration = ServerConfiguration(
            bind_address="127.0.0.1",
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
        )
        async with LanStreamServer(server_configuration) as server:
            wire_tap = LoopbackTcpWireTap("127.0.0.1", server.control_plane_port)
            await wire_tap.start()
            try:
                async with LanStreamClient() as client:
                    await client.connect_and_authenticate(
                        server_host="127.0.0.1",
                        server_control_plane_port=wire_tap.listen_port,
                        username="charlie",
                        password=secret_password,
                    )
            finally:
                await asyncio.sleep(0.05)
                await wire_tap.stop()

            combined_wire_bytes = bytes(wire_tap.client_to_server_bytes) + bytes(
                wire_tap.server_to_client_bytes
            )
            assert secret_password.encode("utf-8") not in combined_wire_bytes
            assert b"is_authenticated" not in combined_wire_bytes

            upstream_frames = extract_all_frames(bytes(wire_tap.client_to_server_bytes))
            downstream_frames = extract_all_frames(bytes(wire_tap.server_to_client_bytes))

            assert upstream_frames[0][0] == ControlPlaneMessageType.HELLO
            assert upstream_frames[0][1] == CONTROL_PLANE_FLAG_NONE
            assert downstream_frames[0][0] == ControlPlaneMessageType.SERVER_HELLO
            assert downstream_frames[0][1] == CONTROL_PLANE_FLAG_NONE

            encrypted_frames = upstream_frames[1:] + downstream_frames[1:]
            assert len(encrypted_frames) >= 3
            observed_nonces: set[bytes] = set()
            for _, frame_flags, payload_bytes in encrypted_frames:
                assert frame_flags == CONTROL_PLANE_FLAG_ENCRYPTED
                frame_nonce_bytes = payload_bytes[:AES_GCM_NONCE_SIZE_BYTES]
                assert len(frame_nonce_bytes) == AES_GCM_NONCE_SIZE_BYTES
                observed_nonces.add(frame_nonce_bytes)

            assert len(observed_nonces) == len(encrypted_frames)

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name) / "server_data"))


def test_tampered_aad_header_or_ciphertext_and_protocol_violations_are_rejected() -> None:
    """Server rejects tampered AAD headers, tampered ciphertext, bad versions, and unauthenticated requests."""

    async def open_raw_handshake_session(
        server_port: int,
    ) -> tuple[socket.socket, ControlPlaneFrameBuffer, AesGcmSessionCipher]:
        event_loop = asyncio.get_running_loop()
        raw_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw_socket.setblocking(False)
        await event_loop.sock_connect(raw_socket, ("127.0.0.1", server_port))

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
        await event_loop.sock_sendall(raw_socket, hello_header_bytes + hello_body_bytes)

        frame_buffer = ControlPlaneFrameBuffer()
        while True:
            server_hello_frame = frame_buffer.pop_next_raw_frame()
            if server_hello_frame is not None:
                break
            chunk_bytes = await event_loop.sock_recv(raw_socket, 4096)
            assert chunk_bytes
            frame_buffer.append_received_bytes(chunk_bytes)

        server_hello_payload = decode_control_plane_frame_payload(
            raw_frame=server_hello_frame,
            session_cipher=None,
        )
        session_cipher = client_handshake.derive_session_cipher_as_client(
            server_public_key_base64=server_hello_payload["server_x25519_public_key_base64"],
            server_nonce_hex=server_hello_payload["server_nonce_hex"],
        )
        return raw_socket, frame_buffer, session_cipher

    async def run_scenario(storage_directory: Path) -> None:
        event_loop = asyncio.get_running_loop()
        server_configuration = ServerConfiguration(
            bind_address="127.0.0.1",
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
        )
        async with LanStreamServer(server_configuration) as server:
            # 1. Tampering with the unencrypted 10-byte LS header (AAD) is rejected.
            aad_socket, _, aad_cipher = await open_raw_handshake_session(
                server.control_plane_port
            )
            try:
                valid_auth_frame = bytearray(
                    encode_encrypted_control_plane_frame(
                        message_type=ControlPlaneMessageType.AUTH_REQUEST,
                        payload_dictionary={
                            "username": "tampered_header_user",
                            "password": "valid-password",
                            "client_data_plane_udp_port": 9500,
                        },
                        session_cipher=aad_cipher,
                    )
                )
                # Mutate message_type byte (offset 3) in the unencrypted AAD header.
                valid_auth_frame[3] = int(ControlPlaneMessageType.DISCONNECT)
                await event_loop.sock_sendall(aad_socket, bytes(valid_auth_frame))
                remaining_bytes = await event_loop.sock_recv(aad_socket, 4096)
                assert remaining_bytes == b""
                assert server.active_session_count == 0
            finally:
                aad_socket.close()

            # 2. Tampering with AES-256-GCM ciphertext/tag is rejected.
            cipher_socket, _, body_cipher = await open_raw_handshake_session(
                server.control_plane_port
            )
            try:
                tampered_ciphertext_frame = bytearray(
                    encode_encrypted_control_plane_frame(
                        message_type=ControlPlaneMessageType.AUTH_REQUEST,
                        payload_dictionary={
                            "username": "tampered_cipher_user",
                            "password": "valid-password",
                            "client_data_plane_udp_port": 9501,
                        },
                        session_cipher=body_cipher,
                    )
                )
                tampered_ciphertext_frame[-1] ^= 0x01
                await event_loop.sock_sendall(
                    cipher_socket,
                    bytes(tampered_ciphertext_frame),
                )
                remaining_bytes = await event_loop.sock_recv(cipher_socket, 4096)
                assert remaining_bytes == b""
                assert server.active_session_count == 0
            finally:
                cipher_socket.close()

            # 3. Unsupported protocol_version in HELLO returns structured plaintext PROTOCOL_ERROR.
            version_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            version_socket.setblocking(False)
            await event_loop.sock_connect(
                version_socket,
                ("127.0.0.1", server.control_plane_port),
            )
            try:
                bad_version_body = encode_json_payload_bytes({"protocol_version": 99})
                bad_version_header = struct.pack(
                    CONTROL_PLANE_HEADER_STRUCT_FORMAT,
                    PROTOCOL_MAGIC_BYTES,
                    99,
                    int(ControlPlaneMessageType.HELLO),
                    CONTROL_PLANE_FLAG_NONE,
                    len(bad_version_body),
                )
                await event_loop.sock_sendall(
                    version_socket,
                    bad_version_header + bad_version_body,
                )
                version_buffer = ControlPlaneFrameBuffer()
                while True:
                    error_frame = version_buffer.pop_next_raw_frame()
                    if error_frame is not None:
                        break
                    chunk_bytes = await event_loop.sock_recv(version_socket, 4096)
                    assert chunk_bytes
                    version_buffer.append_received_bytes(chunk_bytes)

                assert error_frame.header.message_type == ControlPlaneMessageType.ERROR
                assert error_frame.header.is_encrypted is False
                error_payload = decode_control_plane_frame_payload(error_frame, None)
                assert error_payload == {
                    "error_code": ControlPlaneErrorCode.PROTOCOL_ERROR,
                    "message": STANDARD_CONTROL_PLANE_ERROR_MESSAGES[
                        ControlPlaneErrorCode.PROTOCOL_ERROR
                    ],
                }
            finally:
                version_socket.close()

            # 4. Post-handshake request before AUTH_RESPONSE returns encrypted UNAUTHORIZED.
            (
                unauthenticated_socket,
                unauthenticated_buffer,
                unauthenticated_cipher,
            ) = await open_raw_handshake_session(server.control_plane_port)
            try:
                premature_frame = encode_encrypted_control_plane_frame(
                    message_type=ControlPlaneMessageType.REQUEST_FILE_DOWNLOAD,
                    payload_dictionary={"file_id": "00000000-0000-0000-0000-000000000000"},
                    session_cipher=unauthenticated_cipher,
                )
                await event_loop.sock_sendall(unauthenticated_socket, premature_frame)
                while True:
                    unauthenticated_error_frame = (
                        unauthenticated_buffer.pop_next_raw_frame()
                    )
                    if unauthenticated_error_frame is not None:
                        break
                    chunk_bytes = await event_loop.sock_recv(
                        unauthenticated_socket,
                        4096,
                    )
                    assert chunk_bytes
                    unauthenticated_buffer.append_received_bytes(chunk_bytes)

                assert (
                    unauthenticated_error_frame.header.message_type
                    == ControlPlaneMessageType.ERROR
                )
                assert unauthenticated_error_frame.header.is_encrypted is True
                unauthenticated_payload = decode_control_plane_frame_payload(
                    unauthenticated_error_frame,
                    unauthenticated_cipher,
                )
                assert unauthenticated_payload == {
                    "error_code": ControlPlaneErrorCode.UNAUTHORIZED,
                    "message": STANDARD_CONTROL_PLANE_ERROR_MESSAGES[
                        ControlPlaneErrorCode.UNAUTHORIZED
                    ],
                }
                assert server.active_session_count == 0
            finally:
                unauthenticated_socket.close()

            # 5. Boolean protocol_version in HELLO and non-string AUTH_REQUEST schema return PROTOCOL_ERROR.
            boolean_version_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            boolean_version_socket.setblocking(False)
            await event_loop.sock_connect(
                boolean_version_socket,
                ("127.0.0.1", server.control_plane_port),
            )
            try:
                boolean_hello_body = encode_json_payload_bytes(
                    {
                        "protocol_version": True,
                        "client_x25519_public_key_base64": "AAAA",
                        "client_nonce_hex": "00" * 16,
                    }
                )
                boolean_hello_header = struct.pack(
                    CONTROL_PLANE_HEADER_STRUCT_FORMAT,
                    PROTOCOL_MAGIC_BYTES,
                    1,
                    int(ControlPlaneMessageType.HELLO),
                    CONTROL_PLANE_FLAG_NONE,
                    len(boolean_hello_body),
                )
                await event_loop.sock_sendall(
                    boolean_version_socket,
                    boolean_hello_header + boolean_hello_body,
                )
                boolean_version_buffer = ControlPlaneFrameBuffer()
                while True:
                    boolean_error_frame = boolean_version_buffer.pop_next_raw_frame()
                    if boolean_error_frame is not None:
                        break
                    chunk_bytes = await event_loop.sock_recv(
                        boolean_version_socket,
                        4096,
                    )
                    assert chunk_bytes
                    boolean_version_buffer.append_received_bytes(chunk_bytes)
                assert decode_control_plane_frame_payload(
                    boolean_error_frame,
                    None,
                )["error_code"] == ControlPlaneErrorCode.PROTOCOL_ERROR
            finally:
                boolean_version_socket.close()

            schema_socket, schema_buffer, schema_cipher = await open_raw_handshake_session(
                server.control_plane_port
            )
            try:
                bad_schema_authentication_frame = encode_encrypted_control_plane_frame(
                    message_type=ControlPlaneMessageType.AUTH_REQUEST,
                    payload_dictionary={
                        "username": 12345,
                        "password": "valid-password",
                        "client_data_plane_udp_port": 9502,
                    },
                    session_cipher=schema_cipher,
                )
                await event_loop.sock_sendall(
                    schema_socket,
                    bad_schema_authentication_frame,
                )
                while True:
                    schema_error_frame = schema_buffer.pop_next_raw_frame()
                    if schema_error_frame is not None:
                        break
                    chunk_bytes = await event_loop.sock_recv(schema_socket, 4096)
                    assert chunk_bytes
                    schema_buffer.append_received_bytes(chunk_bytes)
                assert decode_control_plane_frame_payload(
                    schema_error_frame,
                    schema_cipher,
                )["error_code"] == ControlPlaneErrorCode.PROTOCOL_ERROR
            finally:
                schema_socket.close()

            # 6. Post-authentication malformed DISCONNECT reason returns encrypted PROTOCOL_ERROR.
            (
                post_authentication_socket,
                post_authentication_buffer,
                post_authentication_cipher,
            ) = await open_raw_handshake_session(server.control_plane_port)
            try:
                valid_authentication_bytes = encode_encrypted_control_plane_frame(
                    message_type=ControlPlaneMessageType.AUTH_REQUEST,
                    payload_dictionary={
                        "username": "post_authentication_check",
                        "password": "valid-password",
                        "client_data_plane_udp_port": 9503,
                    },
                    session_cipher=post_authentication_cipher,
                )
                await event_loop.sock_sendall(
                    post_authentication_socket,
                    valid_authentication_bytes,
                )
                # Drain AUTH_RESPONSE, initial HISTORY_SYNC, and initial PRESENCE_UPDATE.
                received_message_types: list[ControlPlaneMessageType] = []
                while len(received_message_types) < 3:
                    next_frame = post_authentication_buffer.pop_next_raw_frame()
                    if next_frame is None:
                        chunk_bytes = await event_loop.sock_recv(
                            post_authentication_socket,
                            4096,
                        )
                        assert chunk_bytes
                        post_authentication_buffer.append_received_bytes(chunk_bytes)
                        continue
                    decode_control_plane_frame_payload(
                        next_frame,
                        post_authentication_cipher,
                    )
                    received_message_types.append(next_frame.header.message_type)

                invalid_disconnect_bytes = encode_encrypted_control_plane_frame(
                    message_type=ControlPlaneMessageType.DISCONNECT,
                    payload_dictionary={"reason": "unexpected_reason"},
                    session_cipher=post_authentication_cipher,
                )
                await event_loop.sock_sendall(
                    post_authentication_socket,
                    invalid_disconnect_bytes,
                )
                while True:
                    post_authentication_error_frame = (
                        post_authentication_buffer.pop_next_raw_frame()
                    )
                    if post_authentication_error_frame is not None:
                        break
                    chunk_bytes = await event_loop.sock_recv(
                        post_authentication_socket,
                        4096,
                    )
                    assert chunk_bytes
                    post_authentication_buffer.append_received_bytes(chunk_bytes)
                assert (
                    post_authentication_error_frame.header.message_type
                    == ControlPlaneMessageType.ERROR
                )
                assert decode_control_plane_frame_payload(
                    post_authentication_error_frame,
                    post_authentication_cipher,
                )["error_code"] == ControlPlaneErrorCode.PROTOCOL_ERROR
            finally:
                post_authentication_socket.close()

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name) / "server_data"))


def test_registration_persists_salted_hashes_verifies_returning_logins_and_supports_reset() -> None:
    """New Users auto-register with salted scrypt hashes, returning Users authenticate, and --reset wipes storage."""

    async def run_scenario(storage_directory: Path) -> None:
        initial_password = "initial-mercury-venus-password"

        first_server_configuration = ServerConfiguration(
            bind_address="127.0.0.1",
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
        )
        async with LanStreamServer(first_server_configuration) as first_server:
            async with LanStreamClient() as registration_client:
                first_snapshot = await registration_client.connect_and_authenticate(
                    server_host="127.0.0.1",
                    server_control_plane_port=first_server.control_plane_port,
                    username="alice",
                    password=initial_password,
                )
                assert first_snapshot.registration_status == "registered"

            # Blank username must return structured INVALID_USERNAME error.
            async with LanStreamClient() as invalid_username_client:
                try:
                    await invalid_username_client.connect_and_authenticate(
                        server_host="127.0.0.1",
                        server_control_plane_port=first_server.control_plane_port,
                        username="   ",
                        password=initial_password,
                    )
                    raise AssertionError("Expected ClientAuthenticationError for blank username")
                except ClientAuthenticationError as authentication_error:
                    assert authentication_error.error_code == ControlPlaneErrorCode.INVALID_USERNAME
                    assert (
                        authentication_error.error_message
                        == STANDARD_CONTROL_PLANE_ERROR_MESSAGES[
                            ControlPlaneErrorCode.INVALID_USERNAME
                        ]
                    )

        users_file_path = storage_directory / "users.json"
        assert users_file_path.is_file()
        persisted_users_content = users_file_path.read_text(encoding="utf-8")
        assert initial_password not in persisted_users_content

        # Restart Server against existing Server Storage: returning login succeeds, wrong password fails.
        restarted_server_configuration = ServerConfiguration(
            bind_address="127.0.0.1",
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
        )
        async with LanStreamServer(restarted_server_configuration) as restarted_server:
            async with LanStreamClient() as wrong_password_client:
                try:
                    await wrong_password_client.connect_and_authenticate(
                        server_host="127.0.0.1",
                        server_control_plane_port=restarted_server.control_plane_port,
                        username="alice",
                        password="incorrect-password-attempt",
                    )
                    raise AssertionError("Expected ClientAuthenticationError for wrong password")
                except ClientAuthenticationError as authentication_error:
                    assert authentication_error.error_code == ControlPlaneErrorCode.INVALID_PASSWORD
                    assert (
                        authentication_error.error_message
                        == STANDARD_CONTROL_PLANE_ERROR_MESSAGES[
                            ControlPlaneErrorCode.INVALID_PASSWORD
                        ]
                    )

            async with LanStreamClient() as returning_client:
                returning_snapshot = await returning_client.connect_and_authenticate(
                    server_host="127.0.0.1",
                    server_control_plane_port=restarted_server.control_plane_port,
                    username="alice",
                    password=initial_password,
                )
                assert returning_snapshot.registration_status == "logged_in"

        # Restart Server with should_reset_storage=True: persisted credentials are wiped cleanly.
        reset_server_configuration = ServerConfiguration(
            bind_address="127.0.0.1",
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
            should_reset_storage=True,
        )
        watched_client = LanStreamClient()
        try:
            async with LanStreamServer(reset_server_configuration) as reset_server:
                reset_snapshot = await watched_client.connect_and_authenticate(
                    server_host="127.0.0.1",
                    server_control_plane_port=reset_server.control_plane_port,
                    username="alice",
                    password="brand-new-password-after-reset",
                )
                assert reset_snapshot.registration_status == "registered"
                assert watched_client.is_connected is True

            # After Server shutdown DISCONNECT, Client closes sockets and clears Session state.
            for _ in range(50):
                if not watched_client.is_connected:
                    break
                await asyncio.sleep(0.01)
            assert watched_client.is_connected is False
            assert watched_client.session_snapshot is None
            assert watched_client.online_users == ()
        finally:
            await watched_client.disconnect()

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name) / "server_data"))


def test_duplicate_active_login_is_rejected_without_disturbing_existing_session() -> None:
    """Second login for an online User fails with USERNAME_ALREADY_ACTIVE while keeping original Session alive."""

    async def run_scenario(storage_directory: Path) -> None:
        alice_password = "jupiter-saturn-uranus-neptune"
        server_configuration = ServerConfiguration(
            bind_address="127.0.0.1",
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
        )
        async with LanStreamServer(server_configuration) as server:
            primary_alice_client = LanStreamClient()
            primary_snapshot = await primary_alice_client.connect_and_authenticate(
                server_host="127.0.0.1",
                server_control_plane_port=server.control_plane_port,
                username="alice",
                password=alice_password,
            )
            try:
                async with LanStreamClient() as duplicate_alice_client:
                    try:
                        await duplicate_alice_client.connect_and_authenticate(
                            server_host="127.0.0.1",
                            server_control_plane_port=server.control_plane_port,
                            username="alice",
                            password=alice_password,
                        )
                        raise AssertionError(
                            "Expected ClientAuthenticationError for duplicate active login"
                        )
                    except ClientAuthenticationError as authentication_error:
                        assert (
                            authentication_error.error_code
                            == ControlPlaneErrorCode.USERNAME_ALREADY_ACTIVE
                        )
                        assert authentication_error.error_message == "Username already active"

                assert primary_alice_client.is_connected is True
                assert server.active_session_count == 1
                online_users = server.get_online_users()
                assert len(online_users) == 1
                assert online_users[0].username == "alice"
                assert online_users[0].session_id == primary_snapshot.session_id
            finally:
                await primary_alice_client.disconnect()

            # Wait briefly for Server TCP disconnect processing, then verify re-login works.
            for _ in range(50):
                if server.active_session_count == 0:
                    break
                await asyncio.sleep(0.01)
            assert server.active_session_count == 0

            async with LanStreamClient() as reconnected_alice_client:
                reconnected_snapshot = (
                    await reconnected_alice_client.connect_and_authenticate(
                        server_host="127.0.0.1",
                        server_control_plane_port=server.control_plane_port,
                        username="alice",
                        password=alice_password,
                    )
                )
                assert reconnected_snapshot.registration_status == "logged_in"
                assert reconnected_snapshot.session_id > primary_snapshot.session_id

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name) / "server_data"))


def test_concurrent_multi_client_presence_broadcasts_across_eighteen_sessions() -> None:
    """Eighteen concurrent Clients authenticate and receive live PRESENCE_UPDATE broadcasts on join and leave."""

    async def wait_for_expected_usernames(
        presence_queue: asyncio.Queue[tuple[OnlineUserPresence, ...]],
        expected_usernames: set[str],
    ) -> list[OnlineUserPresence]:
        while True:
            presence_snapshot = await asyncio.wait_for(
                presence_queue.get(),
                timeout=5.0,
            )
            observed_usernames = {entry.username for entry in presence_snapshot}
            if observed_usernames == expected_usernames:
                return list(presence_snapshot)

    async def run_scenario(storage_directory: Path) -> None:
        concurrent_client_count = 18
        server_configuration = ServerConfiguration(
            bind_address="127.0.0.1",
            control_plane_port=0,
            data_plane_port=0,
            server_discovery_port=0,
            server_storage_directory=storage_directory,
        )
        async with LanStreamServer(server_configuration) as server:
            clients = [LanStreamClient() for _ in range(concurrent_client_count)]
            presence_queues = [
                client_instance.subscribe_presence_updates()
                for client_instance in clients
            ]
            usernames = [
                f"lan_user_{client_index:02d}"
                for client_index in range(1, concurrent_client_count + 1)
            ]

            try:
                session_snapshots = await asyncio.gather(
                    *(
                        client_instance.connect_and_authenticate(
                            server_host="127.0.0.1",
                            server_control_plane_port=server.control_plane_port,
                            username=username,
                            password=f"password-for-{username}",
                        )
                        for client_instance, username in zip(
                            clients,
                            usernames,
                            strict=True,
                        )
                    )
                )

                assert server.active_session_count == concurrent_client_count
                for tracked_session in server.active_sessions:
                    assert tracked_session.client_ip_address == "127.0.0.1"
                    assert tracked_session.control_plane_socket.fileno() >= 0
                    assert tracked_session.data_plane_udp_port >= 1
                expected_all_usernames = set(usernames)

                converged_snapshots = await asyncio.gather(
                    *(
                        wait_for_expected_usernames(
                            presence_queue,
                            expected_all_usernames,
                        )
                        for presence_queue in presence_queues
                    )
                )

                snapshots_by_username = {
                    snapshot.username: snapshot for snapshot in session_snapshots
                }
                assert len({snapshot.session_id for snapshot in session_snapshots}) == (
                    concurrent_client_count
                )

                for client_presence_list in converged_snapshots:
                    assert len(client_presence_list) == concurrent_client_count
                    for presence_entry in client_presence_list:
                        matching_snapshot = snapshots_by_username[
                            presence_entry.username
                        ]
                        assert presence_entry.ip_address == "127.0.0.1"
                        assert (
                            presence_entry.data_plane_udp_port
                            == matching_snapshot.local_data_plane_udp_port
                        )
                        assert (
                            presence_entry.session_id
                            == matching_snapshot.session_id
                        )

                # Gracefully disconnect 6 Clients concurrently and verify remaining 12 update live.
                departing_count = 6
                departing_clients = clients[:departing_count]
                remaining_clients = clients[departing_count:]
                remaining_queues = presence_queues[departing_count:]
                expected_remaining_usernames = set(usernames[departing_count:])

                await asyncio.gather(
                    *(
                        departing_client.disconnect()
                        for departing_client in departing_clients
                    )
                )

                post_leave_snapshots = await asyncio.gather(
                    *(
                        wait_for_expected_usernames(
                            presence_queue,
                            expected_remaining_usernames,
                        )
                        for presence_queue in remaining_queues
                    )
                )
                for remaining_presence_list in post_leave_snapshots:
                    assert len(remaining_presence_list) == (
                        concurrent_client_count - departing_count
                    )
                for remaining_client in remaining_clients:
                    assert {
                        entry.username for entry in remaining_client.online_users
                    } == expected_remaining_usernames
                assert server.active_session_count == (
                    concurrent_client_count - departing_count
                )
            finally:
                await asyncio.gather(
                    *(client_instance.disconnect() for client_instance in clients),
                    return_exceptions=True,
                )

    with tempfile.TemporaryDirectory() as temporary_directory_name:
        asyncio.run(run_scenario(Path(temporary_directory_name) / "server_data"))
