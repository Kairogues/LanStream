"""Client domain module: Session runtime, Server Discovery, Offline Outbox, and CLI launcher."""

from __future__ import annotations

from lanstream.client.chat_history_store import (
    ClientChatHistoryStore,
    ClientChatMessage,
    ClientFileCard,
    FileTransferDirection,
    FileTransferState,
)
from lanstream.client.control_plane_client import (
    ClientAuthenticationError,
    ClientControlPlaneError,
    ClientSessionEvent,
    ClientSessionSnapshot,
    LanStreamClient,
    ServerUnreachableError,
)
from lanstream.client.entrypoint import (
    DEFAULT_DOWNLOAD_DIRECTORY,
    ClientConfiguration,
    build_client_argument_parser,
    parse_client_arguments,
    run_client_cli,
    run_client_coroutine,
)
from lanstream.client.file_transfer_manager import CompletedFileDownload
from lanstream.client.server_discovery import (
    DEFAULT_SERVER_DISCOVERY_TIMEOUT_SECONDS,
    MAXIMUM_SERVER_DISCOVERY_TIMEOUT_SECONDS,
    MINIMUM_SERVER_DISCOVERY_TIMEOUT_SECONDS,
    DiscoveredServerEndpoint,
    ServerDiscoveryError,
    discover_lan_servers,
    validate_discovery_timeout_seconds,
)

__all__: list[str] = [
    "ClientAuthenticationError",
    "ClientChatHistoryStore",
    "ClientChatMessage",
    "ClientConfiguration",
    "ClientControlPlaneError",
    "ClientFileCard",
    "ClientSessionEvent",
    "ClientSessionSnapshot",
    "CompletedFileDownload",
    "DEFAULT_DOWNLOAD_DIRECTORY",
    "DEFAULT_SERVER_DISCOVERY_TIMEOUT_SECONDS",
    "DiscoveredServerEndpoint",
    "FileTransferDirection",
    "FileTransferState",
    "LanStreamClient",
    "MAXIMUM_SERVER_DISCOVERY_TIMEOUT_SECONDS",
    "MINIMUM_SERVER_DISCOVERY_TIMEOUT_SECONDS",
    "ServerDiscoveryError",
    "ServerUnreachableError",
    "build_client_argument_parser",
    "discover_lan_servers",
    "parse_client_arguments",
    "run_client_cli",
    "run_client_coroutine",
    "validate_discovery_timeout_seconds",
]
