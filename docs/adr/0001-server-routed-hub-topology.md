# Server-Routed Hub Topology

The assignment prompt mixes client-server language (Steps 2–5: server tracks users and broadcasts/forwards messages) with peer-to-peer phrasing in the introduction. We chose a strictly server-routed hub topology where all control traffic, chat messages, and file transfers flow through the central Server, rather than a hybrid tracker with direct client-to-client UDP transfers.

## Considered Options

- **Server-Routed Hub (Chosen)**: Every Client opens one Control Plane TCP socket and one Data Plane UDP endpoint to the Server. Simplifies multi-client demos on `localhost`, aligns directly with Rubric Steps 2–6, and produces clean, inspectable Wireshark traces.
- **Hybrid Tracker + Direct P2P**: Server manages auth/presence while private messages and files go directly between Clients. Adds NAT/port-discovery complexity and risks diverging from Step 5 ("server to broadcast or forward").

## Consequences

- File transfer throughput passes through the Server twice (sender → Server → receiver), which is acceptable for LAN demos with 10–20 concurrent Clients.
- Optional UDP broadcast discovery is scoped solely to locating the Server's IP and Control Plane port on a LAN.
