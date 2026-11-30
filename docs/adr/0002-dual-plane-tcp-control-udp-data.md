# Dual-Plane Transport (TCP Control + Custom Reliable Multi-Stream UDP Data)

The rubric requires both a TCP client-server handshake (Step 2) and a custom application-layer UDP streaming protocol with sliding-window ordering, selective retransmission, HoL-blocking avoidance, congestion control, and reliable file transfer (Steps 5–6). We split responsibilities across two planes: a TCP Control Plane for handshake, authentication, session/presence state, and Data Plane negotiation, and a single custom reliable multi-stream UDP Data Plane for chat messages, chunked file transfers, and heartbeats.

## Considered Options

- **Dual-Plane Split (Chosen)**: One custom reliable multi-stream UDP engine powers both time-sensitive messaging and reliable file transfer on independent streams, cleanly demonstrating HoL-blocking elimination (a large file stream never blocks chat streams).
- **TCP for Control + Chat, Custom UDP only for Files/Heartbeats**: Simpler messaging path, but risks losing Step 5 rubric credit if messaging is expected to exercise the custom HoL-free UDP streaming layer.

## Consequences

- Each Client session binds a Control Plane TCP connection to a registered Data Plane UDP endpoint (IP + port) during authentication.
- Payload encryption (Step 8) must protect Data Plane UDP packets cleanly (AEAD per packet) in addition to Control Plane messages.
