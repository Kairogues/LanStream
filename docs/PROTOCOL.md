# LanStream Protocol Specification (v1)

This document is the authoritative wire contract for **LanStream**. All terminology conforms to [`GLOSSARY.md`](../GLOSSARY.md), and all architectural decisions conform to [`docs/adr/0001`](adr/0001-server-routed-hub-topology.md) through [`docs/adr/0007`](adr/0007-server-stored-files-on-demand-download.md).

---

## 1. Architecture Overview & Transport Conventions

**LanStream** uses a strictly server-routed hub topology (ADR-0001) split across two transport planes (ADR-0002), driven by single-threaded `asyncio` over explicit raw `socket.socket` instances (ADR-0003):

1. **Control Plane (TCP)**: Persistent, length-prefixed binary-framed TCP stream between each **Client** and the **Server** carrying handshake, ephemeral X25519 key agreement, password authentication, **Session** lifecycle, presence broadcasts, conversation history sync, **File Card** notifications, and on-demand download negotiation.
2. **Data Plane (UDP)**: Custom reliable, multi-**Stream** UDP transport carrying Global Room chat (`stream_id = 0`), Direct Messages (`stream_id = 1`), 1-to-1 chunked **File Transfers** (`stream_id >= 2`), **Selective Acknowledgments (SACK)**, and keepalive heartbeats without head-of-line blocking (ADR-0004).
3. **Server Discovery (UDP Broadcast)**: Optional unencrypted LAN broadcast probe allowing a **Client** to locate the **Server**'s IP address and **Control Plane** port automatically.

### Global Wire Conventions

- **Byte Order**: All multi-byte binary integer fields use **network byte order (big-endian)**, encoded via Python `struct` format strings prefixed with `!`.
- **Magic Prefix**: Every **Control Plane** frame, **Data Plane** packet, and **Server Discovery** datagram begins with the 2-byte ASCII magic prefix `LS` (`0x4C 0x53`).
  - Wireshark display filter for all LanStream traffic: `tcp.payload[0:2] == 4c:53 or udp.payload[0:2] == 4c:53`.
- **Protocol Version**: `1` (`0x01`). Any endpoint receiving an unsupported version MUST reject the frame with a structured `ERROR` (on the **Control Plane**) or silently drop the datagram (on the **Data Plane**).
- **Default Ports** (all configurable via CLI flags):

| Service | Transport | Default Port | Notes |
|---|---|---|---|
| **Control Plane** | TCP | `9000` | Server listener (`--control-port`) |
| **Data Plane** | UDP | `9001` | Server UDP endpoint (`--data-port`) |
| **Server Discovery** | UDP Broadcast | `9002` | LAN discovery responder (`--discovery-port`) |
| **UI Bridge** | TCP (HTTP/1.1 + SSE) | `8081` | Client localhost-only (`127.0.0.1`, `--ui-port`) |

---

## 2. Cryptographic Layer (ADR-0005)

### 2.1 Ephemeral Key Agreement (X25519 + HKDF-SHA256)

1. During the plaintext TCP **Control Plane** handshake, the **Client** generates an ephemeral X25519 key pair and a 16-byte random `client_nonce`, sending both in `HELLO`.
2. The **Server** generates its own ephemeral X25519 key pair and a 16-byte random `server_nonce`, sending both in `SERVER_HELLO`.
3. Both endpoints compute the 32-byte raw X25519 shared secret and derive a unique 256-bit per-**Session** symmetric encryption key via `HKDF-SHA256`:
   - `input_key_material` = 32-byte X25519 shared secret
   - `salt` = `client_nonce_bytes || server_nonce_bytes` (32 bytes)
   - `info` = `b"LanStream-v1-session-key"`
   - `length` = `32` bytes (256 bits)
4. **Session Key Fingerprint**: For display in the **Network Inspector**, both sides compute `SHA-256(session_encryption_key)` and expose the first 16 uppercase hex characters grouped in 4-character blocks (e.g., `A1B2-C3D4-E5F6-0718`). Raw key material is never transmitted or displayed.

### 2.2 Authenticated Encryption with Headers as AAD (AES-256-GCM)

Every encrypted **Control Plane** frame and every **Data Plane** packet uses **AES-256-GCM**:

- **Nonce**: Fresh 12-byte cryptographically random nonce (`os.urandom(12)`) generated independently per transmission (including retransmissions), eliminating nonce-reuse risks.
- **Associated Authenticated Data (AAD)**: The exact raw bytes of the unencrypted binary header (10 bytes for **Control Plane** frames; 20 bytes for standard **Data Plane** packets; 32 bytes for **Data Plane** `ACK` packets including the 12-byte SACK header extension).
- **Wire Payload Format**:

```text
+-----------------------+-----------------------------------+-------------------------+
| Nonce (12 bytes)      | AES-256-GCM Ciphertext (N bytes)  | GCM Auth Tag (16 bytes) |
+-----------------------+-----------------------------------+-------------------------+
```

- **Overhead**: `12 + 16 = 28` bytes per encrypted frame or packet.
- **Tamper Rejection**: Any modification to the unencrypted header (AAD), nonce, ciphertext, or authentication tag causes AES-256-GCM verification to raise `InvalidTag`. The receiver MUST discard the packet without updating stream state, session state, or acknowledgments.

### 2.3 User Credential Hashing

**Server Storage** (`server_data/users.json`) persists each registered **User**'s password as a salted `scrypt` digest (`hashlib.scrypt`, 16-byte random salt per **User**, `n=16384`, `r=8`, `p=1`, `dklen=32`). Plaintext passwords are never written to disk or logged.

---

## 3. TCP Control Plane Wire Specification

### 3.1 Fixed Binary Frame Header (10 Bytes, Struct `!2sBBHI`)

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      magic = "LS" (0x4C53)    | version (1B)  | msg_type (1B) |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          flags (2B)           |    payload_length (upper 2B)  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    payload_length (lower 2B)  |   payload (payload_length B)  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Offset | Size (Bytes) | Struct | Field Name | Description |
|---:|---:|---|---|---|
| `0` | `2` | `2s` | `magic` | ASCII `LS` (`0x4C 0x53`). |
| `2` | `1` | `B` | `protocol_version` | Protocol version (`0x01`). |
| `3` | `1` | `B` | `message_type` | Control Plane message type code (Section 3.2). |
| `4` | `2` | `H` | `flags` | Bitmask: `0x0001` = `FLAG_ENCRYPTED`. All other bits reserved (`0`). |
| `6` | `4` | `I` | `payload_length` | Byte length of the payload following this 10-byte header (maximum `1_048_576` bytes / 1 MiB). |

- **Plaintext frames** (`FLAG_ENCRYPTED` clear): Payload is UTF-8 encoded JSON (`payload_length == len(json_bytes)`). Allowed **only** for `HELLO`, `SERVER_HELLO`, and pre-handshake handshake-failure `ERROR`.
- **Encrypted frames** (`FLAG_ENCRYPTED` set): Payload is `nonce (12B) || ciphertext (len(json_bytes)) || gcm_tag (16B)` with the 10-byte header authenticated as AAD. Mandatory for `AUTH_REQUEST` and all subsequent frames.

### 3.2 Control Plane Message Catalog

| Code | Name | Direction | Encrypted | JSON Body Schema |
|---|---|---|---|---|
| `0x01` | `HELLO` | Client → Server | No | `{"protocol_version": 1, "client_x25519_public_key_base64": "<b64>", "client_nonce_hex": "<32-hex>"}` |
| `0x02` | `SERVER_HELLO` | Server → Client | No | `{"protocol_version": 1, "server_x25519_public_key_base64": "<b64>", "server_nonce_hex": "<32-hex>", "data_plane_udp_port": 9001}` |
| `0x03` | `AUTH_REQUEST` | Client → Server | Yes | `{"username": "<str>", "password": "<str>", "client_data_plane_udp_port": <int>}` |
| `0x04` | `AUTH_RESPONSE` | Server → Client | Yes | `{"is_authenticated": true, "session_id": <uint32>, "username": "<str>", "registration_status": "registered" \| "logged_in", "session_key_fingerprint": "<hex>"}` |
| `0x05` | `PRESENCE_UPDATE` | Server → Client | Yes | `{"online_users": [{"username": "<str>", "ip_address": "<str>", "data_plane_udp_port": <int>, "session_id": <uint32>}]}` |
| `0x06` | `HISTORY_SYNC` | Server → Client | Yes | `{"global_room_messages": [<MessageRecord>], "direct_messages": {"<other_username>": [<MessageRecord>]}, "file_cards": [<FileCardRecord>]}` |
| `0x07` | `FILE_CARD_NOTIFY` | Server → Client | Yes | `{"file_id": "<uuid>", "filename": "<str>", "file_size_bytes": <int>, "sender_username": "<str>", "scope": "global" \| "direct", "recipient_username": "<str>" \| null, "sha256_hex_digest": "<64-hex>", "uploaded_at_iso": "<utc-iso8601>"}` |
| `0x08` | `REQUEST_FILE_DOWNLOAD` | Client → Server | Yes | `{"file_id": "<uuid>"}` |
| `0x09` | `DOWNLOAD_READY` | Server → Client | Yes | `{"file_id": "<uuid>", "stream_id": <uint32>, "filename": "<str>", "file_size_bytes": <int>, "total_chunk_count": <int>, "sha256_hex_digest": "<64-hex>"}` |
| `0x0A` | `DISCONNECT` | Client ↔ Server | Yes | `{"reason": "user_requested" \| "server_shutdown"}` |
| `0xFF` | `ERROR` | Server → Client | Post-handshake: Yes | `{"error_code": "<ErrorCode>", "message": "<human-readable description>"}` |

### 3.3 Standard Control Plane Error Codes

| `error_code` | Exact User-Facing Message | Trigger |
|---|---|---|
| `INVALID_PASSWORD` | `"Invalid username or password"` | Password verification failed for an existing registered **User**. |
| `USERNAME_ALREADY_ACTIVE` | `"Username already active"` | Second simultaneous login attempted for a **User** with an active **Session**. The existing **Session** remains undisturbed. |
| `INVALID_USERNAME` | `"Username must be 1–32 printable non-empty characters"` | Blank or malformed username in `AUTH_REQUEST`. |
| `PROTOCOL_ERROR` | `"Unsupported protocol version or malformed frame"` | Invalid magic, version, flags, or JSON schema. |
| `UNAUTHORIZED` | `"Authentication required"` | Post-handshake request received before `AUTH_RESPONSE` succeeded. |
| `FILE_NOT_FOUND` | `"Requested file is not available in Server Storage"` | `REQUEST_FILE_DOWNLOAD` references an unknown or deleted `file_id`. |

---

## 4. UDP Data Plane Wire Specification (ADR-0004)

### 4.1 Common Fixed Binary Packet Header (20 Bytes, Struct `!2sBBHIIIH`)

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      magic = "LS" (0x4C53)    | version (1B)  | pkt_type (1B) |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          flags (2B)           |      session_id (upper 2B)    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      session_id (lower 2B)    |      stream_id (upper 2B)     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      stream_id (lower 2B)     |   sequence_number (upper 2B)  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   sequence_number (lower 2B)  |      payload_length (2B)      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Offset | Size (Bytes) | Struct | Field Name | Description |
|---:|---:|---|---|---|
| `0` | `2` | `2s` | `magic` | ASCII `LS` (`0x4C 0x53`). |
| `2` | `1` | `B` | `protocol_version` | Protocol version (`0x01`). |
| `3` | `1` | `B` | `packet_type` | Data Plane packet type code (Section 4.3). |
| `4` | `2` | `H` | `flags` | Bitmask (Section 4.4). `FLAG_ENCRYPTED` (`0x0001`) is always set. |
| `6` | `4` | `I` | `session_id` | Server-assigned active **Session** identifier (`>= 1`). |
| `10` | `4` | `I` | `stream_id` | Independent **Stream** identifier (Section 4.5). |
| `14` | `4` | `I` | `sequence_number` | Monotonic per-**Stream** sequence number starting at `1` for reliable packets (`DATA`, `STREAM_FIN`); heartbeat counter for `HEARTBEAT`/`HEARTBEAT_ACK`; echoed `sequence_number` of the triggering `DATA` or `STREAM_FIN` packet for `ACK` (enabling Karn-compliant RTT sampling); `0` for `STREAM_RESET`. |
| `18` | `2` | `H` | `payload_length` | Byte length of the encrypted wire payload (`12 + len(plaintext) + 16`) immediately following the header (and SACK extension for `ACK`). |

### 4.2 MTU-Safe Datagram Budget

- Maximum application plaintext payload per `DATA` packet: **`1,200` bytes**.
- Total IPv4 datagram size for a maximum `DATA` packet:
  `20B IPv4 + 8B UDP + 20B LanStream Header + 12B Nonce + 1,200B Ciphertext + 16B GCM Tag = 1,276 bytes`.
- Stays safely below the standard 1,500-byte Ethernet MTU (and even the 1,280-byte minimum IPv6 MTU), preventing IP-level fragmentation on LAN links.

### 4.3 Data Plane Packet Types

| Code | Name | AAD Header Size | Encrypted Plaintext Contents | Purpose |
|---|---|---:|---|---|
| `0x01` | `DATA` | 20 bytes | Chat JSON (Streams `0`, `1`) or file metadata/raw bytes (Streams `>= 2`), `<= 1,200` bytes | Carries ordered application payload on `stream_id`. |
| `0x02` | `ACK` | 32 bytes (20B common + 12B SACK) | Empty (`0` bytes; wire `payload_length = 28`) | Carries cumulative acknowledgment and 64-bit **SACK** bitmask for `stream_id`, authenticated via AAD and directly inspectable in Wireshark. |
| `0x03` | `HEARTBEAT` | 20 bytes | 8-byte UTC millisecond timestamp (`!Q`) | Sent by **Client** every `3.0` seconds to verify liveness and refresh **Session** activity. |
| `0x04` | `HEARTBEAT_ACK` | 20 bytes | Echoed 8-byte UTC millisecond timestamp (`!Q`) | Sent by **Server** in response to `HEARTBEAT`. |
| `0x05` | `STREAM_FIN` | 20 bytes | UTF-8 JSON completion record (`{"file_id": "...", "sha256_hex_digest": "..."}`) | Reliable, sequenced end-of-stream marker concluding a **File Transfer** **Stream**. |
| `0x06` | `STREAM_RESET` | 20 bytes | UTF-8 JSON abort reason (`{"reason": "..."}`) | Immediately aborts an active **File Transfer** **Stream** and triggers `.part` cleanup. |

### 4.4 Data Plane Header Flags

| Bitmask | Constant Name | Meaning |
|---|---|---|
| `0x0001` | `FLAG_ENCRYPTED` | Always set (`1`) on all Data Plane packets; indicates AES-256-GCM wire payload. |
| `0x0002` | `FLAG_END_OF_MESSAGE` | Marks the final `DATA` packet of a logical chat message on Stream `0` or Stream `1`. |
| `0x0004` | `FLAG_FILE_METADATA` | Marks `sequence_number = 1` of a **File Transfer** **Stream** (`stream_id >= 2`) as carrying UTF-8 JSON file metadata rather than raw file bytes. |
| `0x0008` | `FLAG_RETRANSMISSION` | Set when retransmitting a previously sent packet (aids Wireshark analysis and Karn's algorithm RTT sampling). |

### 4.5 Multi-Stream Allocation (Head-of-Line Blocking Elimination)

Each **Session** maintains independent per-**Stream** sequence numbers, send buffers, and receive/reorder buffers so packet loss on one **Stream** never stalls delivery on any other **Stream**:

| `stream_id` | Purpose | Allocation Rule |
|---|---|---|
| `0` | Global Room chat messages | Reserved static **Stream**; always open for active **Sessions**. |
| `1` | Private Direct Messages | Reserved static **Stream**; always open for active **Sessions**. |
| Even `>= 2` (`2, 4, 6, ...`) | **Client** → **Server** upload **File Transfer** | Allocated monotonically by the **Client** per upload. |
| Odd `>= 3` (`3, 5, 7, ...`) | **Server** → **Client** download **File Transfer** | Allocated monotonically by the **Server** upon `REQUEST_FILE_DOWNLOAD` and announced in `DOWNLOAD_READY`. |

Using even IDs for **Client**-initiated **Streams** and odd IDs for **Server**-initiated **Streams** eliminates stream-ID collisions without extra round trips.

### 4.6 Selective Acknowledgment (SACK) Header Extension (12 Bytes, Struct `!IQ`)

For `packet_type == ACK (0x02)`, a 12-byte **SACK** header extension immediately follows the 20-byte common header and is included in the AES-256-GCM AAD (32 bytes total AAD):

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|            cumulative_acknowledgment_number (4B)              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       selective_acknowledgment_bitmask (upper 4B)             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       selective_acknowledgment_bitmask (lower 4B)             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- `cumulative_acknowledgment_number` ($C$): Highest contiguous `sequence_number` received without gaps on `stream_id` (`0` if `sequence_number = 1` has not arrived yet).
- `selective_acknowledgment_bitmask` ($M$, 64-bit unsigned integer): Bit $k$ ($0 \le k \le 63$, where bit `0` is `1 << 0`) equals `1` if and only if packet `sequence_number = C + 2 + k` has been received out of order. (Packet $C + 1$ is always missing by definition of $C$.)
- **Worked Example**: Suppose packets `{1, 2, 4, 5}` arrived on Stream `2` while packet `3` was lost.
  - $C = 2$ (contiguous through `2`; packet `3` is missing).
  - Packet `4` maps to bit `4 - 2 - 2 = 0` (`1 << 0 = 0x1`).
  - Packet `5` maps to bit `5 - 2 - 2 = 1` (`1 << 1 = 0x2`).
  - `selective_acknowledgment_bitmask = 0x0000000000000003`.
  - On receiving this `ACK`, the sender marks packets `1, 2, 4, 5` acknowledged and retransmits **only** packet `3`.
- **Fast Retransmit**: Receiving `3` duplicate ACKs with the same $C$ while higher packets are SACKed triggers immediate selective retransmission of missing packet(s) without waiting for RTO expiration.

### 4.7 Adaptive RTT/RTO (RFC 6298) & Simplified CUBIC Congestion Control (RFC 8312)

- **RTT / RTO Estimation** (Karn's algorithm—measure RTT only from non-retransmitted packets):
  - Initial `retransmission_timeout_seconds = 1.0`.
  - First RTT sample $R$: `SRTT = R`, `RTTVAR = R / 2`.
  - Subsequent samples $R$:
    - `RTTVAR = 0.75 * RTTVAR + 0.25 * |SRTT - R|`
    - `SRTT = 0.875 * SRTT + 0.125 * R`
  - `retransmission_timeout_seconds = clamp(SRTT + max(0.010, 4 * RTTVAR), 0.150, 2.000)`.
- **Simplified RFC 8312 CUBIC** (maintained per `Client ↔ Server` link across all **Streams** in that **Session**):
  - Constants: `initial_cwnd = 10` packets, `min_cwnd = 2` packets, `max_window = 256` packets, `initial_ssthresh = 256` packets (`max_window`), $\beta = 0.7$, $C = 0.4$.
  - **Slow Start** (`cwnd < ssthresh`): increment `cwnd` by `1` packet per newly acknowledged packet.
  - **Congestion Avoidance** (`cwnd >= ssthresh`): with elapsed time $t$ seconds since the last congestion event:
    - $K = \sqrt[3]{\frac{W_{\max}(1 - \beta)}{C}}$
    - $W_{\text{cubic}}(t) = C(t - K)^3 + W_{\max}$
    - Reno-friendly floor: $W_{\text{est}}(t) = W_{\max}\beta + \frac{3(1 - \beta)}{1 + \beta} \cdot \frac{t}{\text{SRTT}}$
    - `cwnd = clamp(max(W_cubic(t), W_est(t)), min_cwnd, max_window)`
  - **Loss Event** (fast retransmit or RTO expiration, once per congestion epoch):
    - `W_max = cwnd`
    - `ssthresh = max(min_cwnd, cwnd * 0.7)`
    - `cwnd = ssthresh`
    - Reset congestion epoch timestamp $t_0$.

### 4.8 Data Plane Application Payload Formats

- **Stream `0` (Global Room Chat)** (`DATA` payload, UTF-8 JSON, `FLAG_END_OF_MESSAGE` on final segment):
  ```json
  {
    "message_id": "<uuid>",
    "sender_username": "alice",
    "scope": "global",
    "body": "Hello LAN!",
    "sent_at_iso": "2026-11-30T12:00:00Z"
  }
  ```
- **Stream `1` (Direct Messages)** (`DATA` payload, UTF-8 JSON, `FLAG_END_OF_MESSAGE` on final segment):
  ```json
  {
    "message_id": "<uuid>",
    "sender_username": "alice",
    "recipient_username": "bob",
    "scope": "direct",
    "body": "Sending the report now.",
    "sent_at_iso": "2026-11-30T12:00:05Z"
  }
  ```
- **Streams `>= 2` (1-to-1 File Transfer)**:
  1. `sequence_number = 1` (`DATA` with `FLAG_FILE_METADATA`): UTF-8 JSON metadata:
     ```json
     {
       "file_id": "<uuid>",
       "filename": "architecture.pdf",
       "file_size_bytes": 5242880,
       "total_chunk_count": 4370,
       "chunk_size_bytes": 1200,
       "scope": "global",
       "recipient_username": null,
       "sha256_hex_digest": "<64-hex>"
     }
     ```
  2. `sequence_number = 2 .. total_chunk_count + 1` (`DATA`): raw file bytes (`<= 1,200` bytes per packet), streamed sequentially to a temporary `.part` file.
  3. `sequence_number = total_chunk_count + 2` (`STREAM_FIN`): completion JSON (`{"file_id": "<uuid>", "sha256_hex_digest": "<64-hex>"}`). Receiver verifies the computed SHA-256 digest of the `.part` file matches the announced digest before atomically moving it to its final destination.

### 4.9 Heartbeats, Timeouts & Resilience

- **Heartbeat Interval**: **Client** sends `HEARTBEAT` every **`3.0` seconds**; **Server** replies immediately with `HEARTBEAT_ACK`.
- **Inactivity Timeout**: **Server** evicts any **Session** that records zero **Control Plane** or **Data Plane** activity for **`10.0` seconds**, or immediately on TCP EOF/reset.
- **Mid-Transfer Interruption**: On disconnect or SHA-256 mismatch, the endpoint emits `STREAM_RESET`, deletes the incomplete `.part` file, and notifies the **UI Bridge** to mark the **File Card** as `"Interrupted"`.
- **Offline Outbox**: When the **Server** is unreachable, the **Client** retains its localhost **UI Bridge**, queues outgoing chat messages in memory (`"Queued — waiting for server"`), disables new file uploads, and flushes queued messages in FIFO order after reconnecting and re-authenticating.

---

## 5. UDP Server Discovery Wire Specification

**Server Discovery** uses unencrypted UDP broadcast packets prefixed with `LS` so Wireshark captures them alongside **Control Plane** and **Data Plane** traffic.

### Fixed Header (6 Bytes, Struct `!2sBBH`)

| Offset | Size (Bytes) | Struct | Field Name | Description |
|---:|---:|---|---|---|
| `0` | `2` | `2s` | `magic` | ASCII `LS` (`0x4C 0x53`). |
| `2` | `1` | `B` | `protocol_version` | Protocol version (`0x01`). |
| `3` | `1` | `B` | `discovery_type` | `0x10` = `DISCOVERY_PROBE`, `0x11` = `DISCOVERY_RESPONSE`. |
| `4` | `2` | `H` | `payload_length` | Byte length of the UTF-8 JSON body. |

- **`DISCOVERY_PROBE` (`0x10`)** (`Client → 255.255.255.255:9002`):
  `{"client_nonce_hex": "<16-hex>"}`
- **`DISCOVERY_RESPONSE` (`0x11`)** (`Server → Client source IP:port`):
  `{"client_nonce_hex": "<16-hex>", "server_name": "LanStream Server", "control_plane_port": 9000, "data_plane_port": 9001, "protocol_version": 1}`

---

## 6. State Diagrams

### 6.1 Session State Machine

```mermaid
stateDiagram-v2
    [*] --> Disconnected
    Disconnected --> TcpConnecting: User initiates connect
    TcpConnecting --> Handshaking: Raw TCP connected
    TcpConnecting --> Disconnected: Connect timeout / refused

    Handshaking --> Authenticating: HELLO & SERVER_HELLO exchanged\n(X25519 + HKDF key derived)
    Handshaking --> Closed: Protocol error / EOF

    Authenticating --> Active: AUTH_RESPONSE is_authenticated=true\n(Session ID & UDP endpoint bound)
    Authenticating --> Closed: ERROR (INVALID_PASSWORD /\nUSERNAME_ALREADY_ACTIVE)

    Active --> Disconnecting: User clicks Disconnect\n(send DISCONNECT)
    Active --> OfflineReconnecting: TCP EOF / reset or\n10s heartbeat timeout
    OfflineReconnecting --> TcpConnecting: User clicks Reconnect\n(flush Offline Outbox after auth)

    Disconnecting --> Closed: Socket closed & Session evicted
    Closed --> [*]
```

### 6.2 Per-Stream State Machine (Data Plane)

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Open: Stream allocated\n(0=Global, 1=Direct, >=2=File Transfer)

    Open --> Open: Exchange encrypted DATA &\n64-bit SACK ACK packets
    Open --> FinPending: All chunks sent (send STREAM_FIN)\nor STREAM_FIN received in order
    Open --> Reset: Endpoint disconnect, timeout,\nor SHA-256 mismatch (send/recv STREAM_RESET)

    FinPending --> Closed: STREAM_FIN acknowledged &\nSHA-256 verified (.part committed)
    FinPending --> Reset: Timeout or SHA-256 mismatch

    Reset --> Closed: Incomplete .part deleted &\nFile Card marked Interrupted
    Closed --> [*]
```

---

## 7. Sequence Diagrams

### 7.1 Discovery, Handshake, Authentication & Real-Time Messaging

```mermaid
sequenceDiagram
    participant ClientA as Client A (Alice)
    participant Server as LanStream Server
    participant ClientB as Client B (Bob)

    Note over ClientA,Server: Optional UDP Broadcast Server Discovery (Port 9002)
    ClientA->>Server: UDP DISCOVERY_PROBE (LS magic, client_nonce)
    Server-->>ClientA: UDP DISCOVERY_RESPONSE (control_plane_port=9000, data_plane_port=9001)

    Note over ClientA,Server: TCP Control Plane Handshake & X25519 Key Agreement (Port 9000)
    ClientA->>Server: TCP HELLO [plaintext] (client X25519 pubkey, client_nonce)
    Server-->>ClientA: TCP SERVER_HELLO [plaintext] (server X25519 pubkey, server_nonce, udp_port)
    Note over ClientA,Server: Both derive 256-bit Session key via HKDF-SHA256

    Note over ClientA,Server: Encrypted Authentication & Endpoint Binding (AES-256-GCM + Header AAD)
    ClientA->>Server: TCP AUTH_REQUEST [encrypted] (username="alice", password, udp_port)
    Server-->>ClientA: TCP AUTH_RESPONSE [encrypted] (session_id, key_fingerprint)
    Server-->>ClientA: TCP HISTORY_SYNC [encrypted] (recent Global/DM messages & File Cards)
    Server-->>ClientA: TCP PRESENCE_UPDATE [encrypted] (online_users: [alice, bob])
    Server-->>ClientB: TCP PRESENCE_UPDATE [encrypted] (online_users: [alice, bob])

    Note over ClientA,ClientB: Reliable Multi-Stream UDP Data Plane Messaging (Port 9001)
    ClientA->>Server: UDP DATA [Stream 0, seq=1, encrypted] (Global Room message)
    Server-->>ClientA: UDP ACK [Stream 0, C=1, SACK=0x0]
    Server->>ClientB: UDP DATA [Stream 0, seq=1, encrypted] (routed Global Room message)
    ClientB-->>Server: UDP ACK [Stream 0, C=1, SACK=0x0]

    ClientA->>Server: UDP DATA [Stream 1, seq=1, encrypted] (Direct Message to bob)
    Server-->>ClientA: UDP ACK [Stream 1, C=1, SACK=0x0]
    Server->>ClientB: UDP DATA [Stream 1, seq=1, encrypted] (routed Direct Message from alice)
    ClientB-->>Server: UDP ACK [Stream 1, C=1, SACK=0x0]
```

### 7.2 1-to-1 Reliable File Transfer (Upload → File Card → On-Demand Download)

```mermaid
sequenceDiagram
    participant ClientA as Client A (Uploader)
    participant Server as LanStream Server (Server Storage)
    participant ClientB as Client B (Downloader)

    Note over ClientA,Server: Phase 1 — 1-to-1 Upload over Dedicated Even Stream (stream_id = 2)
    ClientA->>Server: UDP DATA [Stream 2, seq=1, FLAG_FILE_METADATA] (filename, size, sha256)
    Server-->>ClientA: UDP ACK [Stream 2, C=1, SACK=0x0]
    ClientA->>Server: UDP DATA [Stream 2, seq=2] (chunk 1, 1200B)
    ClientA-xServer: UDP DATA [Stream 2, seq=3] (chunk 2 — dropped on LAN)
    ClientA->>Server: UDP DATA [Stream 2, seq=4] (chunk 3, 1200B)
    Server-->>ClientA: UDP ACK [Stream 2, echo=4, C=2, SACK=0x1] (dup ACK 1)
    ClientA->>Server: UDP DATA [Stream 2, seq=5] (chunk 4, 1200B)
    Server-->>ClientA: UDP ACK [Stream 2, echo=5, C=2, SACK=0x3] (dup ACK 2)
    ClientA->>Server: UDP DATA [Stream 2, seq=6] (chunk 5, 1200B)
    Server-->>ClientA: UDP ACK [Stream 2, echo=6, C=2, SACK=0x7] (dup ACK 3 -> fast retransmit)
    Note over ClientA,Server: Stream 0 chat continues unblocked (zero HoL blocking)
    ClientA->>Server: UDP DATA [Stream 2, seq=3, FLAG_RETRANSMISSION] (selective resend of chunk 2 only)
    Server-->>ClientA: UDP ACK [Stream 2, echo=3, C=6, SACK=0x0]
    ClientA->>Server: UDP STREAM_FIN [Stream 2, seq=7] (sha256_hex_digest)
    Server-->>ClientA: UDP ACK [Stream 2, echo=7, C=7, SACK=0x0]

    Note over Server: Verify SHA-256 of .part file -> commit to server_data/files/
    Server-->>ClientA: TCP FILE_CARD_NOTIFY [encrypted] (file_id, filename, size, sha256)
    Server-->>ClientB: TCP FILE_CARD_NOTIFY [encrypted] (file_id, filename, size, sha256)

    Note over Server,ClientB: Phase 2 — On-Demand 1-to-1 Download over Dedicated Odd Stream (stream_id = 3)
    ClientB->>Server: TCP REQUEST_FILE_DOWNLOAD [encrypted] (file_id)
    Server-->>ClientB: TCP DOWNLOAD_READY [encrypted] (file_id, stream_id=3, total_chunk_count, sha256)
    Server->>ClientB: UDP DATA [Stream 3, seq=1..N+1] (metadata + 1200B chunks)
    ClientB-->>Server: UDP ACK [Stream 3, C=..., SACK=...]
    Server->>ClientB: UDP STREAM_FIN [Stream 3, seq=N+2] (sha256_hex_digest)
    ClientB-->>Server: UDP ACK [Stream 3, C=N+2, SACK=0x0]
    Note over ClientB: Verify SHA-256 of local .part -> finalize file -> notify UI Bridge
```
