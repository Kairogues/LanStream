"""Active Session tracking and presence snapshot registry for the LanStream Server."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import socket

from lanstream.protocol import (
    ControlPlaneMessageType,
    FIRST_SERVER_FILE_TRANSFER_STREAM_ID,
    OnlineUserPresence,
    RegistrationStatus,
    encode_encrypted_control_plane_frame,
)
from lanstream.security import AesGcmSessionCipher
from lanstream.transport import DataPlaneSessionLink


@dataclass
class ActiveSession:
    """Server-side authenticated Session binding a User to TCP and UDP endpoints."""

    session_id: int
    username: str
    client_ip_address: str
    client_control_plane_tcp_port: int
    control_plane_socket: socket.socket
    data_plane_udp_port: int
    session_cipher: AesGcmSessionCipher
    data_plane_link: DataPlaneSessionLink | None = field(default=None, repr=False)
    last_activity_monotonic_seconds: float = 0.0
    control_plane_handler_task: asyncio.Task[None] | None = field(
        default=None,
        repr=False,
    )
    _next_outbound_download_stream_id: int = field(
        default=FIRST_SERVER_FILE_TRANSFER_STREAM_ID,
        repr=False,
    )
    _send_lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)
    _has_sent_auth_response: asyncio.Event = field(
        default_factory=asyncio.Event,
        repr=False,
    )

    def record_activity(self, current_monotonic_seconds: float) -> None:
        """Refresh this Session's last observed authenticated Control or Data Plane timestamp."""
        self.last_activity_monotonic_seconds = current_monotonic_seconds

    def allocate_outbound_download_stream_id(self) -> int:
        """Allocate a monotonic odd Stream identifier (`3, 5, 7, ...`) for Server -> Client downloads."""
        allocated_stream_id = self._next_outbound_download_stream_id
        self._next_outbound_download_stream_id += 2
        return allocated_stream_id

    @property
    def session_key_fingerprint(self) -> str:
        """Return the truncated SHA-256 fingerprint for this Session's encryption key."""
        return self.session_cipher.session_key_fingerprint

    def to_presence_entry(self) -> OnlineUserPresence:
        """Build the OnlineUserPresence record advertised in PRESENCE_UPDATE frames."""
        return OnlineUserPresence(
            username=self.username,
            ip_address=self.client_ip_address,
            data_plane_udp_port=self.data_plane_udp_port,
            session_id=self.session_id,
        )

    async def send_authentication_response(
        self,
        event_loop: asyncio.AbstractEventLoop,
        registration_status: RegistrationStatus,
    ) -> None:
        """Send AUTH_RESPONSE first on this socket before allowing broadcast frames."""
        serialized_frame_bytes = encode_encrypted_control_plane_frame(
            message_type=ControlPlaneMessageType.AUTH_RESPONSE,
            payload_dictionary={
                "is_authenticated": True,
                "session_id": self.session_id,
                "username": self.username,
                "registration_status": str(registration_status),
                "session_key_fingerprint": self.session_key_fingerprint,
            },
            session_cipher=self.session_cipher,
        )
        try:
            async with self._send_lock:
                await event_loop.sock_sendall(
                    self.control_plane_socket,
                    serialized_frame_bytes,
                )
        finally:
            self._has_sent_auth_response.set()

    async def send_encrypted_frame(
        self,
        event_loop: asyncio.AbstractEventLoop,
        message_type: ControlPlaneMessageType,
        payload_dictionary: dict[str, object],
    ) -> bool:
        """Send an encrypted Control Plane frame after AUTH_RESPONSE under the Session lock."""
        await self._has_sent_auth_response.wait()
        serialized_frame_bytes = encode_encrypted_control_plane_frame(
            message_type=message_type,
            payload_dictionary=payload_dictionary,
            session_cipher=self.session_cipher,
        )
        async with self._send_lock:
            try:
                await event_loop.sock_sendall(
                    self.control_plane_socket,
                    serialized_frame_bytes,
                )
                return True
            except OSError:
                return False


class SessionRegistry:
    """In-memory registry of currently active authenticated Sessions on the Server."""

    def __init__(self) -> None:
        """Initialize an empty Session registry with monotonic session_id allocation."""
        self._next_session_id: int = 1
        self._sessions_by_id: dict[int, ActiveSession] = {}
        self._sessions_by_username: dict[str, ActiveSession] = {}

    @property
    def active_session_count(self) -> int:
        """Return the number of currently active authenticated Sessions."""
        return len(self._sessions_by_id)

    def is_username_active(self, username: str) -> bool:
        """Return True if the given username already owns an active Session."""
        return username in self._sessions_by_username

    def get_session_by_id(self, session_id: int) -> ActiveSession | None:
        """Return the ActiveSession for session_id, or None when inactive."""
        return self._sessions_by_id.get(session_id)

    def get_session_by_username(self, username: str) -> ActiveSession | None:
        """Return the ActiveSession currently registered to username, or None when offline."""
        return self._sessions_by_username.get(username)

    def register_session(
        self,
        username: str,
        client_ip_address: str,
        client_control_plane_tcp_port: int,
        control_plane_socket: socket.socket,
        data_plane_udp_port: int,
        session_cipher: AesGcmSessionCipher,
        data_plane_link: DataPlaneSessionLink | None = None,
    ) -> ActiveSession:
        """Allocate a monotonic session_id and register a new ActiveSession."""
        if username in self._sessions_by_username:
            raise ValueError(f"Username {username!r} already owns an active Session.")
        allocated_session_id = self._next_session_id
        self._next_session_id += 1
        active_session = ActiveSession(
            session_id=allocated_session_id,
            username=username,
            client_ip_address=client_ip_address,
            client_control_plane_tcp_port=client_control_plane_tcp_port,
            control_plane_socket=control_plane_socket,
            data_plane_udp_port=data_plane_udp_port,
            session_cipher=session_cipher,
            data_plane_link=data_plane_link,
        )
        self._sessions_by_id[allocated_session_id] = active_session
        self._sessions_by_username[username] = active_session
        return active_session

    def remove_session(self, session_id: int) -> ActiveSession | None:
        """Remove and return the ActiveSession for session_id if still registered."""
        removed_session = self._sessions_by_id.pop(session_id, None)
        if removed_session is not None:
            current_owner = self._sessions_by_username.get(removed_session.username)
            if current_owner is removed_session:
                self._sessions_by_username.pop(removed_session.username, None)
        return removed_session

    def list_active_sessions(self) -> list[ActiveSession]:
        """Return a snapshot list of all currently active Sessions."""
        return list(self._sessions_by_id.values())

    def build_presence_snapshot(self) -> list[OnlineUserPresence]:
        """Build a deterministically ordered list of online Users for PRESENCE_UPDATE."""
        sorted_sessions = sorted(
            self._sessions_by_id.values(),
            key=lambda session_record: (
                session_record.username.lower(),
                session_record.username,
            ),
        )
        return [session_record.to_presence_entry() for session_record in sorted_sessions]
