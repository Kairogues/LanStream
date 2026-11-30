"""Command-line configuration and startup entrypoint for the LanStream Server."""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import dataclass
from pathlib import Path

from lanstream.protocol import (
    DEFAULT_CONTROL_PLANE_PORT,
    DEFAULT_DATA_PLANE_PORT,
    DEFAULT_SERVER_DISCOVERY_PORT,
    validate_network_port,
)

DEFAULT_SERVER_BIND_ADDRESS: str = "0.0.0.0"
DEFAULT_SERVER_STORAGE_DIRECTORY: Path = Path("server_data")


@dataclass(frozen=True)
class ServerConfiguration:
    """Immutable startup configuration for the central LanStream Server."""

    bind_address: str = DEFAULT_SERVER_BIND_ADDRESS
    control_plane_port: int = DEFAULT_CONTROL_PLANE_PORT
    data_plane_port: int = DEFAULT_DATA_PLANE_PORT
    server_discovery_port: int = DEFAULT_SERVER_DISCOVERY_PORT
    server_storage_directory: Path = DEFAULT_SERVER_STORAGE_DIRECTORY
    should_reset_storage: bool = False


def build_server_argument_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser for the LanStream Server."""
    argument_parser = argparse.ArgumentParser(
        prog="server.py",
        description="Start the LanStream central Server.",
    )
    argument_parser.add_argument(
        "--host",
        dest="bind_address",
        default=DEFAULT_SERVER_BIND_ADDRESS,
        help=f"Network interface address to bind (default: {DEFAULT_SERVER_BIND_ADDRESS}).",
    )
    argument_parser.add_argument(
        "--control-port",
        dest="control_plane_port",
        type=validate_network_port,
        default=DEFAULT_CONTROL_PLANE_PORT,
        help=f"TCP Control Plane port (default: {DEFAULT_CONTROL_PLANE_PORT}).",
    )
    argument_parser.add_argument(
        "--data-port",
        dest="data_plane_port",
        type=validate_network_port,
        default=DEFAULT_DATA_PLANE_PORT,
        help=f"UDP Data Plane port (default: {DEFAULT_DATA_PLANE_PORT}).",
    )
    argument_parser.add_argument(
        "--discovery-port",
        dest="server_discovery_port",
        type=validate_network_port,
        default=DEFAULT_SERVER_DISCOVERY_PORT,
        help=f"UDP Server Discovery broadcast port (default: {DEFAULT_SERVER_DISCOVERY_PORT}).",
    )
    argument_parser.add_argument(
        "--storage-dir",
        dest="server_storage_directory",
        type=Path,
        default=DEFAULT_SERVER_STORAGE_DIRECTORY,
        help=f"Path to Server Storage directory (default: {DEFAULT_SERVER_STORAGE_DIRECTORY}).",
    )
    argument_parser.add_argument(
        "--reset",
        dest="should_reset_storage",
        action="store_true",
        help="Clear persisted Server Storage before accepting Sessions.",
    )
    return argument_parser


def parse_server_arguments(
    command_line_arguments: list[str] | None = None,
) -> ServerConfiguration:
    """Parse command-line arguments into a validated ServerConfiguration."""
    argument_parser = build_server_argument_parser()
    parsed_arguments = argument_parser.parse_args(command_line_arguments)
    return ServerConfiguration(
        bind_address=parsed_arguments.bind_address,
        control_plane_port=parsed_arguments.control_plane_port,
        data_plane_port=parsed_arguments.data_plane_port,
        server_discovery_port=parsed_arguments.server_discovery_port,
        server_storage_directory=parsed_arguments.server_storage_directory,
        should_reset_storage=parsed_arguments.should_reset_storage,
    )


async def run_server_coroutine(server_configuration: ServerConfiguration) -> int:
    """Initialize the LanStream Server runtime under the asyncio event loop."""
    print(
        "LanStream Server ready "
        f"(Control Plane TCP {server_configuration.bind_address}:{server_configuration.control_plane_port}, "
        f"Data Plane UDP {server_configuration.bind_address}:{server_configuration.data_plane_port}, "
        f"Server Discovery UDP port {server_configuration.server_discovery_port}, "
        f"Server Storage {server_configuration.server_storage_directory})"
    )
    return 0


def run_server_cli(command_line_arguments: list[str] | None = None) -> int:
    """Parse CLI arguments and run the LanStream Server."""
    server_configuration = parse_server_arguments(command_line_arguments)
    return asyncio.run(run_server_coroutine(server_configuration))
