"""Sans-I/O HTTP/1.1 request parsing, response serialization, and SSE event formatting."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import re
from urllib.parse import quote, urlsplit

HTTP_HEADER_TERMINATOR_BYTES: bytes = b"\r\n\r\n"
MAXIMUM_HTTP_HEADER_SIZE_BYTES: int = 16_384
MAXIMUM_HTTP_BODY_SIZE_BYTES: int = 1_048_576
MAXIMUM_FILE_UPLOAD_BODY_SIZE_BYTES: int = 536_870_912

_NON_ASCII_ATTACHMENT_CHARACTER_PATTERN: re.Pattern[str] = re.compile(r'[^\x20-\x7e]|["\\]')

HTTP_REASON_PHRASES: dict[int, str] = {
    200: "OK",
    400: "Bad Request",
    401: "Unauthorized",
    404: "Not Found",
    405: "Method Not Allowed",
    409: "Conflict",
    413: "Payload Too Large",
    431: "Request Header Fields Too Large",
    500: "Internal Server Error",
    502: "Bad Gateway",
    503: "Service Unavailable",
}


class HttpProtocolError(ValueError):
    """Raised when an incoming raw HTTP/1.1 request is malformed or exceeds size limits."""

    def __init__(
        self,
        error_message: str,
        *,
        status_code: int = 400,
    ) -> None:
        """Record the HTTP status code and reason phrase for a malformed request."""
        super().__init__(error_message)
        self.status_code: int = status_code
        self.reason_phrase: str = HTTP_REASON_PHRASES.get(status_code, "Bad Request")


@dataclass(frozen=True)
class HttpRequestHead:
    """Parsed HTTP/1.1 request line, normalized headers, and expected body length."""

    method: str
    raw_target: str
    path: str
    http_version: str
    headers: dict[str, str]
    content_length_bytes: int
    query_string: str = ""


@dataclass(frozen=True)
class HttpRequest:
    """Complete parsed HTTP/1.1 request combining its parsed head and raw body bytes."""

    head: HttpRequestHead
    body_bytes: bytes

    @property
    def method(self) -> str:
        """Return the uppercase HTTP method from the parsed request head."""
        return self.head.method

    @property
    def path(self) -> str:
        """Return the normalized URL path from the parsed request head."""
        return self.head.path

    @property
    def query_string(self) -> str:
        """Return the raw URL query string from the parsed request head."""
        return self.head.query_string

    @property
    def headers(self) -> dict[str, str]:
        """Return the lowercased HTTP header mapping from the parsed request head."""
        return self.head.headers


@dataclass(frozen=True)
class HttpResponse:
    """HTTP/1.1 response ready for serialization onto a raw TCP socket."""

    status_code: int
    content_type: str
    body_bytes: bytes
    reason_phrase: str | None = None
    extra_headers: dict[str, str] = field(default_factory=dict)


def parse_http_request_head(raw_header_block_bytes: bytes) -> HttpRequestHead:
    """Parse raw HTTP/1.1 request-line and header bytes into an HttpRequestHead."""
    if len(raw_header_block_bytes) > MAXIMUM_HTTP_HEADER_SIZE_BYTES:
        raise HttpProtocolError(
            "HTTP request headers exceed maximum allowed byte length.",
            status_code=431,
        )

    try:
        header_block_text = raw_header_block_bytes.decode("iso-8859-1")
    except UnicodeDecodeError as decode_error:
        raise HttpProtocolError(
            "HTTP request header block is not valid ASCII/Latin-1."
        ) from decode_error

    header_lines = header_block_text.split("\r\n")
    if not header_lines or not header_lines[0]:
        raise HttpProtocolError("Missing HTTP request line.")

    request_line_parts = header_lines[0].split(" ")
    if len(request_line_parts) != 3:
        raise HttpProtocolError("Malformed HTTP request line.")

    method_text, raw_target, http_version = request_line_parts
    if not method_text or not method_text.isalpha():
        raise HttpProtocolError(f"Invalid HTTP method: {method_text!r}.")
    if http_version not in ("HTTP/1.1", "HTTP/1.0"):
        raise HttpProtocolError(f"Unsupported HTTP version: {http_version!r}.")
    if not raw_target.startswith("/"):
        raise HttpProtocolError(f"Invalid HTTP request target: {raw_target!r}.")

    parsed_headers: dict[str, str] = {}
    for header_line in header_lines[1:]:
        if not header_line:
            continue
        header_name, colon_separator, header_value = header_line.partition(":")
        if not colon_separator or not header_name.strip():
            raise HttpProtocolError(f"Malformed HTTP header line: {header_line!r}.")
        normalized_header_name = header_name.strip().lower()
        normalized_header_value = header_value.strip()
        if normalized_header_name in parsed_headers:
            parsed_headers[normalized_header_name] = (
                f"{parsed_headers[normalized_header_name]}, {normalized_header_value}"
            )
        else:
            parsed_headers[normalized_header_name] = normalized_header_value

    normalized_method = method_text.upper()
    split_target = urlsplit(raw_target)
    maximum_allowed_body_bytes = (
        MAXIMUM_FILE_UPLOAD_BODY_SIZE_BYTES
        if normalized_method == "POST" and split_target.path == "/api/files/upload"
        else MAXIMUM_HTTP_BODY_SIZE_BYTES
    )

    content_length_bytes = 0
    raw_content_length = parsed_headers.get("content-length")
    if raw_content_length is not None:
        try:
            content_length_bytes = int(raw_content_length)
        except ValueError as length_error:
            raise HttpProtocolError("Invalid Content-Length header.") from length_error
        if content_length_bytes < 0:
            raise HttpProtocolError("Content-Length cannot be negative.")
        if content_length_bytes > maximum_allowed_body_bytes:
            raise HttpProtocolError(
                "HTTP request body exceeds maximum allowed size.",
                status_code=413,
            )

    return HttpRequestHead(
        method=normalized_method,
        raw_target=raw_target,
        path=split_target.path,
        http_version=http_version,
        headers=parsed_headers,
        content_length_bytes=content_length_bytes,
        query_string=split_target.query,
    )


def serialize_http_response(http_response: HttpResponse) -> bytes:
    """Serialize an HttpResponse into raw HTTP/1.1 wire bytes."""
    resolved_reason_phrase = (
        http_response.reason_phrase
        if http_response.reason_phrase is not None
        else HTTP_REASON_PHRASES.get(http_response.status_code, "OK")
    )
    response_headers: dict[str, str] = {
        "Content-Type": http_response.content_type,
        "Content-Length": str(len(http_response.body_bytes)),
        "Cache-Control": "no-store",
        "Connection": "close",
    }
    response_headers.update(http_response.extra_headers)

    header_lines = [f"HTTP/1.1 {http_response.status_code} {resolved_reason_phrase}"]
    for header_name, header_value in response_headers.items():
        header_lines.append(f"{header_name}: {header_value}")
    serialized_head_bytes = ("\r\n".join(header_lines) + "\r\n\r\n").encode("ascii")
    return serialized_head_bytes + http_response.body_bytes


def build_json_http_response(
    status_code: int,
    payload_dictionary: dict[str, object],
    *,
    extra_headers: dict[str, str] | None = None,
) -> HttpResponse:
    """Encode payload_dictionary as UTF-8 JSON inside an HttpResponse."""
    encoded_json_bytes = json.dumps(
        payload_dictionary,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return HttpResponse(
        status_code=status_code,
        content_type="application/json; charset=utf-8",
        body_bytes=encoded_json_bytes,
        extra_headers=dict(extra_headers) if extra_headers is not None else {},
    )


def build_sse_stream_response_header_bytes() -> bytes:
    """Return raw HTTP/1.1 response headers opening a text/event-stream SSE feed."""
    header_lines = [
        "HTTP/1.1 200 OK",
        "Content-Type: text/event-stream; charset=utf-8",
        "Cache-Control: no-cache, no-store",
        "Connection: keep-alive",
        "X-Accel-Buffering: no",
    ]
    return ("\r\n".join(header_lines) + "\r\n\r\n").encode("ascii")


def format_sse_event_bytes(
    event_name: str,
    payload_dictionary: dict[str, object],
    *,
    event_identifier: int | None = None,
) -> bytes:
    """Format a named Server-Sent Event frame with JSON payload bytes."""
    encoded_payload_text = json.dumps(
        payload_dictionary,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    frame_lines: list[str] = []
    if event_identifier is not None:
        frame_lines.append(f"id: {event_identifier}")
    frame_lines.append(f"event: {event_name}")
    frame_lines.append(f"data: {encoded_payload_text}")
    return ("\n".join(frame_lines) + "\n\n").encode("utf-8")


def format_sse_keepalive_comment_bytes() -> bytes:
    """Return an SSE comment line used to keep idle event streams alive."""
    return b": keepalive\n\n"


def build_binary_download_response_header_bytes(
    *,
    file_size_bytes: int,
    display_filename: str,
) -> bytes:
    """Build HTTP/1.1 200 OK headers for streaming a verified binary file download."""
    ascii_fallback_filename = (
        _NON_ASCII_ATTACHMENT_CHARACTER_PATTERN.sub("_", display_filename).strip()
        or "download.bin"
    )
    percent_encoded_filename = quote(display_filename, safe="")
    content_disposition_value = (
        f'attachment; filename="{ascii_fallback_filename}"; '
        f"filename*=UTF-8''{percent_encoded_filename}"
    )
    header_lines = [
        "HTTP/1.1 200 OK",
        "Content-Type: application/octet-stream",
        f"Content-Length: {file_size_bytes}",
        f"Content-Disposition: {content_disposition_value}",
        "Cache-Control: no-store",
        "Connection: close",
    ]
    return ("\r\n".join(header_lines) + "\r\n\r\n").encode("ascii")
