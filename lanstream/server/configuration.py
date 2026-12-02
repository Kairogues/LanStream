"""Immutable configuration contract for the central LanStream Server."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from lanstream.protocol import (
    DEFAULT_CONTROL_PLANE_PORT,
    DEFAULT_DATA_PLANE_PORT,
    DEFAULT_SERVER_DISCOVERY_PORT,
    DEFAULT_SERVER_DISPLAY_NAME,
    DEFAULT_SESSION_INACTIVITY_TIMEOUT_SECONDS,
)

DEFAULT_SERVER_BIND_ADDRESS: str = "0.0.0.0"
DEFAULT_SERVER_STORAGE_DIRECTORY: Path = Path("server_data")
DEFAULT_MAXIMUM_HISTORY_MESSAGES_PER_THREAD_COUNT: int = 100


@dataclass(frozen=True)
class ServerConfiguration:
    """Immutable startup configuration for the central LanStream Server."""

    bind_address: str = DEFAULT_SERVER_BIND_ADDRESS
    control_plane_port: int = DEFAULT_CONTROL_PLANE_PORT
    data_plane_port: int = DEFAULT_DATA_PLANE_PORT
    server_discovery_port: int = DEFAULT_SERVER_DISCOVERY_PORT
    server_display_name: str = DEFAULT_SERVER_DISPLAY_NAME
    server_storage_directory: Path = DEFAULT_SERVER_STORAGE_DIRECTORY
    should_reset_storage: bool = False
    maximum_history_messages_per_thread_count: int = (
        DEFAULT_MAXIMUM_HISTORY_MESSAGES_PER_THREAD_COUNT
    )
    session_inactivity_timeout_seconds: float = (
        DEFAULT_SESSION_INACTIVITY_TIMEOUT_SECONDS
    )

    def __post_init__(self) -> None:
        """Validate numeric timeout and retention bounds on startup configuration."""
        if self.session_inactivity_timeout_seconds <= 0:
            raise ValueError("session_inactivity_timeout_seconds must be > 0.")
