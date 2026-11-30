# LanStream Coding Standards

This document defines the mandatory coding, naming, architectural, and testing standards for the **LanStream** codebase. Every production module, test file, and code review must conform to these rules alongside `GLOSSARY.md` and the Architecture Decision Records in `docs/adr/0001` through `0007`.

---

## 1. Verbose, Self-Documenting Naming (Mandatory)

Every module, class, function, method, parameter, local variable, constant, and dataclass field must use **clear, unabbreviated, purpose-revealing English names** so any line of code reads cleanly aloud during maintenance or oral technical defense.

### Naming Conventions

- **Modules & packages**: `snake_case` (e.g., `control_plane_framing.py`, `selective_acknowledgment.py`, `ui_bridge`).
- **Classes, Enums & Exceptions**: `PascalCase` (e.g., `ServerConfiguration`, `DataPlanePacketHeader`, `SessionAuthenticationError`).
- **Functions, methods, parameters & local variables**: `snake_case` (e.g., `retransmission_timeout_seconds`, `derive_session_encryption_key`).
- **Module-level constants**: `UPPER_SNAKE_CASE` (e.g., `PROTOCOL_MAGIC_BYTES`, `MAXIMUM_DATA_PLANE_PAYLOAD_BYTES`).
- **Boolean identifiers**: Prefix with `is_`, `has_`, `should_`, or `can_` when representing state or predicates (e.g., `is_encrypted`, `has_completed_handshake`, `should_reset_storage`).
- **Units in numeric names**: Include explicit unit suffixes on time, size, and count values (`_seconds`, `_milliseconds`, `_bytes`, `_packets`, `_count`, `_port`).

### Prohibited Naming Patterns

1. **Cryptic abbreviations are forbidden.** Do not shorten words to save keystrokes.
2. **Temporary or generic placeholder names are forbidden.** Never name variables `tmp`, `temp`, `data`, `info`, `obj`, `val`, `res`, `ret`, `foo`, `bar`, or single letters (`x`, `y`, `i`, `j`, `k`, `e`, `f`)—including inside loops, comprehensions, and `except` clauses (use `chunk_index`, `socket_error`, `file_handle`, etc.).
3. **Standard protocol and cryptographic acronyms** (`tcp`, `udp`, `ip`, `http`, `sse`, `json`, `utf8`, `sha256`, `x25519`, `hkdf`, `aes_gcm`, `mtu`, `lan`) are permitted **only** when combined with a descriptive domain noun (for example, `udp_data_plane_socket`, `sha256_hex_digest`, `tcp_control_plane_port`, `aes_gcm_nonce_bytes`).

### Bad vs. Good Reference Table

| Avoid (Forbidden) | Use Instead (Required) |
|---|---|
| `seq` | `sequence_number` |
| `hdr` | `packet_header` or `control_plane_header` |
| `ctx` | `session_context` |
| `rto` | `retransmission_timeout_seconds` |
| `rtt` / `srtt` | `measured_round_trip_time_seconds` / `smoothed_round_trip_time_seconds` |
| `cwnd` | `congestion_window_packets` |
| `sack` (bare variable) | `selective_acknowledgment_bitmask` |
| `pkt` | `data_plane_packet` |
| `msg` | `chat_message` or `control_plane_message` |
| `buf` | `receive_buffer` or `reorder_buffer` |
| `cfg` | `server_configuration` or `client_configuration` |
| `sock` | `control_plane_socket` or `data_plane_socket` |
| `addr` | `client_udp_address` or `server_tcp_address` |
| `fn` / `fp` / `f` | `filename` / `target_file_path` / `output_file_handle` |
| `err` / `e` | `socket_error` / `decryption_error` |
| `i` / `n` / `cnt` | `chunk_index` / `total_chunk_count` / `retransmission_count` |
| `tmp` / `data` / `res` | `temporary_part_file_path` / `decrypted_payload_bytes` / `authentication_response` |

---

## 2. Canonical Domain Vocabulary (`GLOSSARY.md`)

All identifiers, docstrings, error messages, log lines, UI labels, and test names must match the canonical vocabulary defined in `GLOSSARY.md`:

- Use **Server**, **Client**, **User**, **Session**, **Server Storage**, **Control Plane**, **Data Plane**, **Stream**, **Selective Acknowledgment (SACK)**, **File Transfer**, **File Card**, **Offline Outbox**, **Server Discovery**, **UI Bridge**, and **Network Inspector**.
- Never drift to avoided synonyms listed in `GLOSSARY.md` (such as *tracker*, *broker*, *relay*, *peer*, *node*, *agent*, *account*, *database*, *channel*, *pipe*, *NACK*, *blob*, *drafts*, *web server*, or *debug panel*).

---

## 3. Python 3.12, Typing & Allowed Dependencies

- **Target runtime**: Python 3.12+.
- **Type annotations**: Every public function, method, class attribute, dataclass field, and module-level constant must carry explicit type annotations. Use `from __future__ import annotations`, built-in generics (`list[str]`, `dict[int, Session]`), and PEP 604 unions (`Path | None`).
- **Allowed production dependencies**:
  - Python 3.12 standard library (`socket`, `asyncio`, `struct`, `hashlib`, `json`, `os`, `pathlib`, `argparse`, `dataclasses`, `enum`, `secrets`, etc.).
  - `cryptography` (for X25519 key agreement, HKDF-SHA256, and AES-256-GCM per ADR-0005).
- **Strictly prohibited dependencies** (ADR-0003, ADR-0006):
  - HTTP frameworks (`flask`, `django`, `fastapi`, `aiohttp`, `tornado`, `bottle`, `starlette`, `uvicorn`, `sanic`).
  - WebSocket libraries (`websockets`, `wsproto`, `python-socketio`).
  - Frontend frameworks or build bundlers (React, Vue, Vite, Webpack).
  - High-level networking shortcuts (`asyncio.start_server`, `asyncio.open_connection`) for LanStream **Control Plane**, **Data Plane**, or **UI Bridge** sockets—always construct explicit raw `socket.socket` instances driven by the `asyncio` event loop.

---

## 4. Seven-Module Architecture & Boundaries

Production source code lives in the `lanstream` package with seven cleanly separated domain modules plus two thin top-level launchers (`server.py` and `client.py`):

1. `lanstream.protocol` — Binary header layouts, wire constants, packet/frame serialization, and message schemas. Zero dependencies on runtime sockets, storage, or UI.
2. `lanstream.security` — Ephemeral X25519 key agreement, HKDF-SHA256 key derivation, AES-256-GCM authenticated encryption with AAD, key fingerprints, and salted password hashing.
3. `lanstream.transport` — Reliable multi-stream UDP **Data Plane** engine: per-**Stream** sequencing and reorder buffers, 64-bit **Selective Acknowledgment (SACK)**, RFC 6298 adaptive RTT/RTO timers, and simplified RFC 8312 CUBIC congestion control.
4. `lanstream.server` — Central **Server** hub: **Control Plane** TCP listener, **Data Plane** UDP router, **Session** registry, **Server Storage** persistence, **Server Discovery** responder, and server CLI entrypoint.
5. `lanstream.client` — **Client** runtime: **Control Plane** and **Data Plane** session manager, **Server Discovery** prober, **Offline Outbox**, local **File Transfer** handler, and client CLI entrypoint.
6. `lanstream.ui_bridge` — Localhost-only (`127.0.0.1`) raw-socket HTTP/1.1 server and Server-Sent Events (`text/event-stream`) streamer.
7. `lanstream.web_ui` — Static vanilla HTML, CSS, and JavaScript workspace assets and asset path lookup.

Keep `server.py` and `client.py` at the repository root thin: they parse no business logic directly and delegate immediately to `lanstream.server` and `lanstream.client`.

---

## 5. Strict Production / Test Separation

- **Zero test code in production modules**: Never add test hooks, fault-injection flags, `--test-mode` switches, simulated packet-loss toggles, mock branches, or test helper functions inside `lanstream/`, `server.py`, or `client.py`.
- **Clean dependency injection**: When a production component owns a raw socket, storage directory, or clock-driven configuration, accept it as a normal typed parameter with sensible production defaults so tests can wire loopback sockets or temporary directories without special test branches.
- **Dedicated test suite**: All automated tests, fixtures, and test-only raw UDP socket proxies live strictly inside `tests/` and execute via `pytest`.

---

## 6. Error Handling, Concurrency & Documentation

- **Non-blocking event loop**: Never block the `asyncio` loop on synchronous socket calls or unbounded disk reads/writes (ADR-0003).
- **Resilient network I/O**: Catch explicit socket and decoding exceptions (`OSError`, `ConnectionResetError`, `BrokenPipeError`, `TimeoutError`, `ValueError`, `InvalidTag`) at protocol boundaries so malformed packets or abrupt **Client** disconnects never crash the **Server** or **UI Bridge**. Never use bare `except:`.
- **Docstrings and comments**: Every public module, class, and function must include a concise docstring stating its contract. Inline comments must explain *why* (protocol invariants, RFC formulas, byte alignment, security constraints) rather than restating obvious code.
- **Formatting**: 4-space indentation, UTF-8 text encoding, explicit `__all__` exports in package `__init__.py` modules, and no dead code or unused imports.
