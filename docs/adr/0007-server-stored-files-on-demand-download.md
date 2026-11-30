# Server-Stored Files with On-Demand Download

Uploaded files are streamed 1-to-1 from the sender Client to the Server over a dedicated Data Plane Stream, verified via SHA-256, and persisted in Server Storage (`server_data/files/`). Instead of auto-pushing file bytes to recipients, the Server posts a lightweight File Card in Global Room or the target Direct Message thread so online and later-joining offline Users can explicitly choose whether to download the file on demand over a 1-to-1 Server-to-Client UDP Stream.

## Considered Options

- **Server-Stored + On-Demand Download (Chosen)**: Eliminates complex 1-to-N live UDP fan-out pacing when recipients have different loss/latency profiles, lets offline Users access files later alongside persisted recent chat history, and prevents unwanted auto-downloads.
- **Live Server Fan-Out + Auto-Download**: Requires less storage code, but forces the Server to pace multiple simultaneous outbound UDP streams per upload and loses files/messages for offline Users.

## Consequences

- Every File Transfer is strictly 1-to-1 (`Client → Server` upload or `Server → Client` download), keeping CUBIC congestion control and SACK retransmission clean and easy to demonstrate in Wireshark.
- The Server maintains a `server_data/` directory (users, recent history, uploaded files) and provides a `--reset` CLI flag for starting clean demos.
