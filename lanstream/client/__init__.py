"""Client domain module: Session runtime, Server Discovery, Offline Outbox, and CLI launcher."""

from __future__ import annotations

from lanstream.client.chat_history_store import (
    ClientChatHistoryStore,
    ClientChatMessage,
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

__all__: list[str] = [
    "ClientAuthenticationError",
    "ClientChatHistoryStore",
    "ClientChatMessage",
    "ClientConfiguration",
    "ClientControlPlaneError",
    "ClientSessionEvent",
    "ClientSessionSnapshot",
    "DEFAULT_DOWNLOAD_DIRECTORY",
    "LanStreamClient",
    "ServerUnreachableError",
    "build_client_argument_parser",
    "parse_client_arguments",
    "run_client_cli",
    "run_client_coroutine",
]
