"""Command-line configuration and startup entrypoint for the LanStream Client."""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import dataclass
from pathlib import Path

from lanstream.client.control_plane_client import LanStreamClient
from lanstream.protocol import (
    DEFAULT_CONTROL_PLANE_PORT,
    DEFAULT_SERVER_DISCOVERY_PORT,
    validate_network_port,
)
from lanstream.ui_bridge import (
    DEFAULT_UI_BRIDGE_PORT,
    LOCALHOST_BIND_ADDRESS,
    UiBridgeServer,
)

DEFAULT_DOWNLOAD_DIRECTORY: Path = Path("downloads")


@dataclass(frozen=True)
class ClientConfiguration:
    """Immutable startup configuration for a LanStream Client process."""

    ui_bridge_port: int = DEFAULT_UI_BRIDGE_PORT
    server_host: str | None = None
    server_control_plane_port: int = DEFAULT_CONTROL_PLANE_PORT
    server_discovery_port: int = DEFAULT_SERVER_DISCOVERY_PORT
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
        "--discovery-port",
        dest="server_discovery_port",
        type=validate_network_port,
        default=DEFAULT_SERVER_DISCOVERY_PORT,
        help=f"UDP Server Discovery broadcast port (default: {DEFAULT_SERVER_DISCOVERY_PORT}).",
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
        server_discovery_port=parsed_arguments.server_discovery_port,
        download_directory=parsed_arguments.download_directory,
    )


async def run_client_coroutine(
    client_configuration: ClientConfiguration,
    *,
    shutdown_event: asyncio.Event | None = None,
) -> int:
    """Start the LanStream Client and its embedded localhost UI Bridge until shutdown."""
    resolved_shutdown_event = (
        shutdown_event if shutdown_event is not None else asyncio.Event()
    )
    async with LanStreamClient(
        server_discovery_port=client_configuration.server_discovery_port,
        download_directory=client_configuration.download_directory,
    ) as client:
        async with UiBridgeServer(
            client=client,
            ui_bridge_port=client_configuration.ui_bridge_port,
            default_server_host=client_configuration.server_host,
            default_server_control_plane_port=client_configuration.server_control_plane_port,
        ) as ui_bridge:
            print(
                "LanStream Client ready "
                f"(UI Bridge {ui_bridge.base_url}, "
                f"downloads {client_configuration.download_directory})",
                flush=True,
            )
            await resolved_shutdown_event.wait()
    return 0


def run_client_cli(command_line_arguments: list[str] | None = None) -> int:
    """Parse CLI arguments and run the LanStream Client until interrupted."""
    client_configuration = parse_client_arguments(command_line_arguments)
    try:
        return asyncio.run(run_client_coroutine(client_configuration))
    except KeyboardInterrupt:
        return 0
