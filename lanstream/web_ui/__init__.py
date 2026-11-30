"""Web UI domain module: static vanilla HTML, CSS, and JavaScript workspace assets."""

from __future__ import annotations

from pathlib import Path

WEB_UI_ASSETS_DIRECTORY: Path = Path(__file__).resolve().parent / "assets"

__all__: list[str] = [
    "WEB_UI_ASSETS_DIRECTORY",
]
