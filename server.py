"""Thin top-level entrypoint for launching the LanStream Server."""

from __future__ import annotations

from lanstream.server import run_server_cli


def main() -> int:
    """Launch the LanStream Server CLI."""
    return run_server_cli()


if __name__ == "__main__":
    raise SystemExit(main())
