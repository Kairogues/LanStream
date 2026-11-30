# Binary UDP Data Plane with Independent Streams, 64-bit SACK, and Simplified CUBIC

The Data Plane uses a fixed network-byte-order binary header prefixed with 2-byte ASCII magic (`LS`), independent per-stream sequencing (Stream `0` global chat, Stream `1` direct messages, Stream `>= 2` one stream per File Transfer), 64-bit Selective Acknowledgment (SACK) bitmasks for missing-segment-only retransmission, simplified RFC 8312 CUBIC congestion control, and SHA-256 verification on reassembled files.

## Considered Options

- **Binary header + independent Streams + 64-bit SACK + simplified CUBIC (Chosen)**: Directly addresses HoL-blocking elimination, selective retransmission, and BBR/CUBIC congestion control while keeping Wireshark traces compact and filterable by the `LS` magic prefix.
- **Plain AIMD congestion control**: Simpler, but departs from the assignment's explicit BBR/CUBIC requirement.
- **JSON UDP headers**: Human-readable, but wasteful per chunk and less faithful to QUIC/GameNetworkingSockets-style transport framing.
- **Built-in packet-loss simulator**: Deliberately omitted because the grading rubric discourages self-written test harnesses that must themselves be proven trustworthy; external tools (Clumsy + Wireshark) provide objective proof during the demo.

## Consequences

- Every Data Plane packet carries its `session_id`, `stream_id`, and per-stream `sequence_number` in the fixed header so packet loss on a file stream never stalls chat delivery.
- Congestion window state is maintained per peer link (`Client ↔ Server`), while flow-control/reorder buffers are maintained per `stream_id`.
