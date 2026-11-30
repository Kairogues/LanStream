"""UI Bridge domain module: localhost raw-socket HTTP/1.1 server and Server-Sent Events."""

from __future__ import annotations

DEFAULT_UI_BRIDGE_PORT: int = 8081
LOCALHOST_BIND_ADDRESS: str = "127.0.0.1"

__all__: list[str] = [
    "DEFAULT_UI_BRIDGE_PORT",
    "LOCALHOST_BIND_ADDRESS",
]
