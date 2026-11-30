"""Server domain module: central hub, Session registry, Server Storage, and CLI launcher."""

from __future__ import annotations

from lanstream.server.configuration import (
    DEFAULT_SERVER_BIND_ADDRESS,
    DEFAULT_SERVER_STORAGE_DIRECTORY,
    ServerConfiguration,
)
from lanstream.server.control_plane_server import LanStreamServer
from lanstream.server.entrypoint import (
    build_server_argument_parser,
    parse_server_arguments,
    run_server_cli,
    run_server_coroutine,
)
from lanstream.server.session_registry import ActiveSession, SessionRegistry
from lanstream.server.storage import (
    InvalidUserPasswordError,
    PersistedUserRecord,
    ServerStorage,
)

__all__: list[str] = [
    "ActiveSession",
    "DEFAULT_SERVER_BIND_ADDRESS",
    "DEFAULT_SERVER_STORAGE_DIRECTORY",
    "InvalidUserPasswordError",
    "LanStreamServer",
    "PersistedUserRecord",
    "ServerConfiguration",
    "ServerStorage",
    "SessionRegistry",
    "build_server_argument_parser",
    "parse_server_arguments",
    "run_server_cli",
    "run_server_coroutine",
]
