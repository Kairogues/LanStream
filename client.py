"""Thin top-level entrypoint for launching a LanStream Client."""

from __future__ import annotations

from lanstream.client import run_client_cli


def main() -> int:
    """Launch the LanStream Client CLI."""
    return run_client_cli()


if __name__ == "__main__":
    raise SystemExit(main())
