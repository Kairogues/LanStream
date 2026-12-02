# LanStream

**LanStream** is a self-hosted, server-routed LAN collaboration application written in Python 3.12 using explicit raw `socket.socket` networking driven by `asyncio`. A central **Server** authenticates **Users**, tracks active **Sessions**, persists credentials, recent conversation history, and uploaded files in **Server Storage**, and routes collaboration traffic across two planes:

- **Control Plane (TCP, default port `9000`)**: Explicit handshake (`HELLO` / `SERVER_HELLO`), ephemeral X25519 + HKDF-SHA256 key agreement, AES-256-GCM encrypted password authentication, presence updates, conversation history sync, **File Card** notifications, and on-demand download negotiation.
- **Data Plane (UDP, default port `9001`)**: Custom reliable multi-**Stream** binary UDP transport (`LS` magic prefix, `<= 1,200`-byte MTU-safe payloads) with 64-bit **Selective Acknowledgments (SACK)**, RFC 6298 adaptive RTT/RTO estimation, simplified RFC 8312 CUBIC congestion control, and per-packet AES-256-GCM authenticated encryption (header bytes authenticated as AAD).
- **Server Discovery (UDP broadcast, default port `9002`)**: Broadcast probe allowing **Clients** to locate the **Server** automatically on a LAN.
- **UI Bridge & Web UI (localhost `127.0.0.1`, default port `8081`)**: Raw-socket HTTP/1.1 + Server-Sent Events (`text/event-stream`) server embedded in each **Client**, serving a zero-dependency vanilla HTML/CSS/JavaScript workspace with live **Network Inspector** telemetry.

For canonical terminology, wire contracts, coding standards, and architectural decisions, see:
- [`GLOSSARY.md`](GLOSSARY.md)
- [`docs/PROTOCOL.md`](docs/PROTOCOL.md)
- [`CODING_STANDARDS.md`](CODING_STANDARDS.md)
- Architecture Decision Records: [`docs/adr/`](docs/adr/)

---

## 1. Prerequisites & Installation

- **Python**: `3.12` or newer
- **Runtime dependency**: `cryptography>=42.0.0` (X25519, HKDF-SHA256, AES-256-GCM)
- **Test dependency (optional)**: `pytest>=8.0.0`

Create a virtual environment and install dependencies:

```bash
python -m venv .venv
```

Activate the virtual environment and install packages:

- **Windows (PowerShell)**:
  ```powershell
  .\.venv\Scripts\Activate.ps1
  pip install -r requirements.txt
  ```
- **Linux / macOS**:
  ```bash
  source .venv/bin/activate
  pip install -r requirements.txt
  ```

To also install `pytest` for running the automated test suite:

```bash
pip install -e .[dev]
```

---

## 2. Launching the Server

Run `server.py` from the repository root:

```bash
python server.py
```

Default ports and paths:
- `--host`: Network interface to bind (default: `0.0.0.0`)
- `--control-port`: TCP **Control Plane** port (default: `9000`)
- `--data-port`: UDP **Data Plane** port (default: `9001`)
- `--discovery-port`: UDP **Server Discovery** broadcast port (default: `9002`)
- `--storage-dir`: **Server Storage** directory path (default: `server_data`)
- `--reset`: Clear all persisted **Server Storage** (`users.json`, history, and uploaded files) before accepting **Sessions**

Examples:

```bash
# Start with default ports and persistent Server Storage (./server_data)
python server.py

# Start with a clean slate by wiping persisted Server Storage first
python server.py --reset

# Bind explicitly to loopback on custom ports
python server.py --host 127.0.0.1 --control-port 9000 --data-port 9001 --discovery-port 9002
```

When ready, the **Server** prints:

```text
LanStream Server ready (Control Plane TCP 0.0.0.0:9000, Data Plane UDP 0.0.0.0:9001, Server Discovery UDP port 9002, Server Storage server_data)
```

---

## 3. Launching Multiple Clients on Distinct UI Bridge Ports

Each **Client** runs its own localhost-only (`127.0.0.1`) **UI Bridge**, so multiple **Clients** can run side by side on the same machine by passing distinct `--ui-port` (and optionally `--download-dir`) arguments.

Open separate terminals for each **User**:

```bash
# Terminal 1 — Client A (Alice) on http://127.0.0.1:8081
python client.py --ui-port 8081 --download-dir downloads_alice

# Terminal 2 — Client B (Bob) on http://127.0.0.1:8082
python client.py --ui-port 8082 --download-dir downloads_bob

# Terminal 3 — Client C (Charlie) on http://127.0.0.1:8083
python client.py --ui-port 8083 --download-dir downloads_charlie
```

Available `client.py` flags:
- `--ui-port`: Localhost (`127.0.0.1`) HTTP/1.1 **UI Bridge** port (default: `8081`)
- `--server-host`: Optional **Server** IP address or hostname to pre-fill in the login form
- `--server-port`: **Server** TCP **Control Plane** port (default: `9000`)
- `--discovery-port`: UDP **Server Discovery** broadcast port (default: `9002`)
- `--download-dir`: Directory for SHA-256-verified downloaded files (default: `downloads`)

If running **Clients** on separate LAN machines, run `python client.py` on each machine (each can keep the default `--ui-port 8081` since each **UI Bridge** is bound locally to `127.0.0.1`).

---

## 4. Connecting and Collaborating via Browser

1. Open each **Client**'s **UI Bridge** URL in your browser (for example, `http://127.0.0.1:8081`, `http://127.0.0.1:8082`, and `http://127.0.0.1:8083`).
2. **Locate the Server**:
   - Click **Scan LAN** to broadcast a UDP **Server Discovery** probe (`DISCOVERY_PROBE`) and auto-fill the **Server** address (`<ip>:9000`), or
   - Enter `127.0.0.1:9000` (or the **Server**'s LAN IPv4 address and port) manually.
3. **Sign In / Register**:
   - Enter a username (1–32 printable characters) and password, then click **Connect & Sign In**.
   - New usernames register automatically on first sign-in using salted `scrypt` hashes in `server_data/users.json`. Returning **Users** must provide the same password, and simultaneous duplicate logins for an already-active username are rejected (`"Username already active"`).
4. **Collaborate**:
   - **Global Room (`Stream 0`)** & **Direct Messages (`Stream 1`)**: Switch threads in the left sidebar and send messages in real time over the encrypted UDP **Data Plane**.
   - **1-to-1 File Transfers (`Stream >= 2`)**: Drop or choose a file in the active conversation to upload it in `<= 1,200`-byte chunks to **Server Storage**. Recipients see a **File Card** and click **Download** to stream and SHA-256-verify the file on demand.
   - **Offline Outbox & Restart Recovery**: If the **Server** stops or becomes unreachable, **Clients** keep their local workspace open, queue outgoing messages in the **Offline Outbox** (`"Queued — waiting for server"`), and flush them in FIFO order when you click **Reconnect** after the **Server** returns.
   - **Network Inspector**: Toggle the right-hand **Network Inspector** drawer to view the active **Session** encryption fingerprint, active **Streams**, measured RTT/RTO, CUBIC `cwnd` / `ssthresh`, and cumulative **SACK** retransmissions.

---

## 5. Inspecting `LS` Binary Packets with Wireshark

Every **LanStream** packet across the TCP **Control Plane**, UDP **Data Plane**, and UDP **Server Discovery** begins with the 2-byte ASCII magic prefix `LS` (`0x4C 0x53`), allowing one display filter to isolate all **LanStream** traffic.

### Wireshark Capture & Display Filters

1. **Select Capture Interface**:
   - **Same-machine testing**: Capture on **Adapter for loopback traffic capture** (Windows / Npcap) or **`lo`** (Linux).
   - **Multi-machine LAN testing**: Capture on your active Ethernet or Wi-Fi adapter.
2. **Optional Capture Filter**:
   ```text
   tcp port 9000 or udp port 9001 or udp port 9002
   ```
3. **Display Filter (all `LS`-prefixed LanStream traffic)**:
   ```text
   tcp.payload[0:2] == 4c:53 or udp.payload[0:2] == 4c:53
   ```
   Or isolate individual planes:
   - **Control Plane (TCP)**: `tcp.payload[0:2] == 4c:53`
   - **Data Plane (UDP)**: `udp.port == 9001 and udp.payload[0:2] == 4c:53`
   - **Server Discovery (UDP)**: `udp.port == 9002 and udp.payload[0:2] == 4c:53`

### What to Observe in the Packet Bytes Pane

1. **UDP Server Discovery (`!2sBBH`)**:
   - Bytes `0..1`: `4c 53` (`LS`)
   - Byte `2`: `01` (protocol version `1`)
   - Byte `3`: `10` (`DISCOVERY_PROBE`) or `11` (`DISCOVERY_RESPONSE`)
   - Bytes `4..5`: payload length, followed by UTF-8 JSON carrying `client_nonce_hex` and discovered ports.
2. **TCP Control Plane (`!2sBBHI`, 10-byte header)**:
   - `HELLO` (`msg_type = 0x01`) and `SERVER_HELLO` (`msg_type = 0x02`) have `flags = 0x0000` (plaintext JSON with ephemeral X25519 public keys and handshake nonces).
   - `AUTH_REQUEST` (`0x03`) and all subsequent frames set `flags = 0x0001` (`FLAG_ENCRYPTED`). The 10-byte header remains visible in plaintext (authenticated via AES-256-GCM AAD), while the payload bytes hold `nonce (12B) || ciphertext || gcm_tag (16B)`—confirming passwords and messages never appear in cleartext.
3. **UDP Data Plane (`!2sBBHIIIH`, 20-byte common header)**:
   - Bytes `0..1`: `4c 53` (`LS`), byte `2`: `01`, byte `3`: packet type (`01` `DATA`, `02` `ACK`, `03` `HEARTBEAT`, `04` `HEARTBEAT_ACK`, `05` `STREAM_FIN`, `06` `STREAM_RESET`).
   - Bytes `4..5`: `flags` (`0x0001` encrypted, `0x0002` end-of-message, `0x0004` file metadata, `0x0008` retransmission).
   - Bytes `6..9`: `session_id`, bytes `10..13`: `stream_id` (`0` = Global Room, `1` = Direct Message, even `>= 2` = upload, odd `>= 3` = download), bytes `14..17`: `sequence_number`, bytes `18..19`: `payload_length`.
   - For `ACK` (`0x02`) packets, bytes `20..31` expose the 12-byte **SACK** header extension (`cumulative_acknowledgment_number` + 64-bit `selective_acknowledgment_bitmask`), followed by the encrypted 28-byte empty-plaintext AES-GCM envelope (`12B nonce + 16B tag`).

### Optional Fault-Injection Verification (Clumsy on Windows)

To observe **SACK** selective retransmission and zero head-of-line blocking live in Wireshark + **Network Inspector**:
1. Launch **Clumsy** with filter `udp.DstPort == 9001 or udp.SrcPort == 9001` and enable e.g. `10%` Drop and `50 ms` Lag.
2. Start a multi-megabyte **File Transfer** (`Stream >= 2`) while sending Global Room chat messages (`Stream 0`).
3. Observe `Stream 0` chat delivering immediately, while Wireshark shows `ACK` packets carrying non-zero **SACK** bitmasks and `DATA` packets with `FLAG_RETRANSMISSION` (`0x0008`) resending only dropped chunks.

---

## 6. Architecture & Repository Layout

```text
├── server.py                  # Thin Server CLI launcher
├── client.py                  # Thin Client CLI launcher
├── lanstream/
│   ├── protocol/              # Binary headers, framing, message & discovery schemas
│   ├── security/              # X25519 ECDH, HKDF-SHA256, AES-256-GCM AAD, scrypt
│   ├── transport/             # Multi-stream UDP engine, 64-bit SACK, RTT/RTO, CUBIC
│   ├── server/                # Central Server hub, Session registry, Server Storage
│   ├── client/                # Client session runtime, Offline Outbox, File Transfers
│   ├── ui_bridge/             # Localhost raw-socket HTTP/1.1 + SSE UI Bridge
│   └── web_ui/                # Static vanilla HTML, CSS, and JavaScript workspace
├── tests/                     # Automated pytest unit, transport, UI Bridge, and multi-client tests
└── docs/                      # Wire specification (PROTOCOL.md) and ADRs (0001–0007)
```

---

## 7. Running the Automated Test Suite

Run the full `pytest` suite from the repository root:

```bash
pytest
```

All tests run on loopback (`127.0.0.1`) using temporary directories and clean up automatically without leaving files in `server_data/` or `downloads/`.
