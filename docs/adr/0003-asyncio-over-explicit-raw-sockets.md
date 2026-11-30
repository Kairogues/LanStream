# Asyncio Event Loop Driving Explicit Raw Sockets

Both the Server and Client use Python 3.12's `asyncio` single-threaded event loop driving explicit raw `socket.socket` instances (`loop.sock_accept`, `loop.sock_recv`, `loop.sock_sendall`, and raw UDP `socket.socket` endpoints) rather than multi-threading with locks or high-level `asyncio.start_server` abstractions.

## Considered Options

- **`asyncio` + explicit raw `socket.socket` (Chosen)**: Unmistakably obeys the raw-socket technical requirement while providing non-blocking async stream reads and eliminating thread-locking races across sliding windows, retransmission timers, CUBIC state, and SSE UI connections.
- **`threading` + `selectors` with locks**: Classic thread-per-client model, but introduces shared-state mutex complexity and deadlock risks across Control Plane, Data Plane, and timer threads.

## Consequences

- All network, timer, and UI Bridge handlers must avoid blocking calls (file disk I/O for large transfers should be bounded or offloaded cleanly so heartbeats and chat streams never stall).
