"""UI Bridge domain module: localhost raw-socket HTTP/1.1 server and Server-Sent Events."""

from __future__ import annotations

from lanstream.ui_bridge.http_protocol import (
    HTTP_HEADER_TERMINATOR_BYTES,
    MAXIMUM_FILE_UPLOAD_BODY_SIZE_BYTES,
    MAXIMUM_HTTP_BODY_SIZE_BYTES,
    MAXIMUM_HTTP_HEADER_SIZE_BYTES,
    HttpProtocolError,
    HttpRequest,
    HttpRequestHead,
    HttpResponse,
    build_binary_download_response_header_bytes,
    build_json_http_response,
    build_sse_stream_response_header_bytes,
    format_sse_event_bytes,
    format_sse_keepalive_comment_bytes,
    parse_http_request_head,
    serialize_http_response,
)
from lanstream.ui_bridge.server import (
    DEFAULT_UI_BRIDGE_PORT,
    LOCALHOST_BIND_ADDRESS,
    UiBridgeClientProtocol,
    UiBridgeDiscoveredServerProtocol,
    UiBridgeFileCardProtocol,
    UiBridgeNetworkTelemetryProtocol,
    UiBridgeServer,
    UiBridgeSessionEventProtocol,
    UiBridgeSessionSnapshotProtocol,
)

__all__: list[str] = [
    "DEFAULT_UI_BRIDGE_PORT",
    "HTTP_HEADER_TERMINATOR_BYTES",
    "HttpProtocolError",
    "HttpRequest",
    "HttpRequestHead",
    "HttpResponse",
    "LOCALHOST_BIND_ADDRESS",
    "MAXIMUM_FILE_UPLOAD_BODY_SIZE_BYTES",
    "MAXIMUM_HTTP_BODY_SIZE_BYTES",
    "MAXIMUM_HTTP_HEADER_SIZE_BYTES",
    "UiBridgeClientProtocol",
    "UiBridgeDiscoveredServerProtocol",
    "UiBridgeFileCardProtocol",
    "UiBridgeNetworkTelemetryProtocol",
    "UiBridgeServer",
    "UiBridgeSessionEventProtocol",
    "UiBridgeSessionSnapshotProtocol",
    "build_binary_download_response_header_bytes",
    "build_json_http_response",
    "build_sse_stream_response_header_bytes",
    "format_sse_event_bytes",
    "format_sse_keepalive_comment_bytes",
    "parse_http_request_head",
    "serialize_http_response",
]
