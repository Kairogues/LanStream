"""Command-line configuration and startup entrypoint for the LanStream Client."""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import dataclass
from pathlib import Path

from lanstream.protocol import (
    DEFAULT_CONTROL_PLANE_PORT,
    validate_network_port,
)
from lanstream.ui_bridge import (
    DEFAULT_UI_BRIDGE_PORT,
    LOCALHOST_BIND_ADDRESS,
)

DEFAULT_DOWNLOAD_DIRECTORY: Path = Path("downloads")


@dataclass(frozen=True)
class ClientConfiguration:
    """Immutable startup configuration for a LanStream Client process."""

    ui_bridge_port: int = DEFAULT_UI_BRIDGE_PORT
    server_host: str | None = None
    server_control_plane_port: int = DEFAULT_CONTROL_PLANE_PORT
    download_directory: Path = DEFAULT_DOWNLOAD_DIRECTORY


def build_client_argument_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser for a LanStream Client."""
    argument_parser = argparse.ArgumentParser(
        prog="client.py",
        description="Start a LanStream Client with its embedded localhost UI Bridge.",
    )
    argument_parser.add_argument(
        "--ui-port",
        dest="ui_bridge_port",
        type=validate_network_port,
        default=DEFAULT_UI_BRIDGE_PORT,
        help=(
            f"Localhost ({LOCALHOST_BIND_ADDRESS}) HTTP/1.1 UI Bridge port "
            f"(default: {DEFAULT_UI_BRIDGE_PORT})."
        ),
    )
    argument_parser.add_argument(
        "--server-host",
        dest="server_host",
        default=None,
        help="Optional Server IP address or hostname to pre-fill in the UI.",
    )
    argument_parser.add_argument(
        "--server-port",
        dest="server_control_plane_port",
        type=validate_network_port,
        default=DEFAULT_CONTROL_PLANE_PORT,
        help=f"Server TCP Control Plane port (default: {DEFAULT_CONTROL_PLANE_PORT}).",
    )
    argument_parser.add_argument(
        "--download-dir",
        dest="download_directory",
        type=Path,
        default=DEFAULT_DOWNLOAD_DIRECTORY,
        help=f"Directory for verified downloaded files (default: {DEFAULT_DOWNLOAD_DIRECTORY}).",
    )
    return argument_parser


def parse_client_arguments(
    command_line_arguments: list[str] | None = None,
) -> ClientConfiguration:
    """Parse command-line arguments into a validated ClientConfiguration."""
    argument_parser = build_client_argument_parser()
    parsed_arguments = argument_parser.parse_args(command_line_arguments)
    return ClientConfiguration(
        ui_bridge_port=parsed_arguments.ui_bridge_port,
        server_host=parsed_arguments.server_host,
        server_control_plane_port=parsed_arguments.server_control_plane_port,
        download_directory=parsed_arguments.download_directory,
    )


async def run_client_coroutine(client_configuration: ClientConfiguration) -> int:
    """Initialize the LanStream Client runtime under the asyncio event loop."""
    print(
        "LanStream Client ready "
        f"(UI Bridge http://{LOCALHOST_BIND_ADDRESS}:"
        f"{client_configuration.ui_bridge_port}, "
        f"downloads {client_configuration.download_directory})"
    )
    return 0


def run_client_cli(command_line_arguments: list[str] | None = None) -> int:
    """Parse CLI arguments and run the LanStream Client."""
    client_configuration = parse_client_arguments(command_line_arguments)
    return asyncio.run(run_client_coroutine(client_configuration))
