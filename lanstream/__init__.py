"""LanStream — server-routed LAN collaboration package."""

from __future__ import annotations

from lanstream.protocol import PROTOCOL_VERSION

APPLICATION_NAME: str = "LanStream"
PACKAGE_VERSION: str = "0.1.0"

__all__: list[str] = [
    "APPLICATION_NAME",
    "PACKAGE_VERSION",
    "PROTOCOL_VERSION",
]
