# Local Raw-Socket HTTP/1.1 UI Bridge with Server-Sent Events

The assignment prohibits HTTP frameworks (Flask, Django) and WebSockets (Section I.8) while requiring an HTTP-based UI with client-side JavaScript only (Rubric Step 9). Each Client embeds a minimal raw-socket HTTP/1.1 server bound to `127.0.0.1` that serves static vanilla HTML/CSS/JS assets, accepts user actions via `fetch()` HTTP POST requests, and pushes real-time incoming messages, active user lists, and file progress updates over raw HTTP Server-Sent Events (`text/event-stream`).

## Considered Options

- **Raw-socket HTTP/1.1 + SSE + vanilla JS (Chosen)**: Zero prohibited frameworks or WebSockets, sub-millisecond real-time UI updates for chat and file progress bars, and zero frontend build tooling.
- **Raw-socket HTTP/1.1 + short polling**: Stateless HTTP only, slightly simpler socket code, but introduces visible polling jitter on progress bars and incoming messages.

## Consequences

- Multi-client local demos simply launch multiple Client processes on distinct localhost UI ports (e.g., `8081`, `8082`, `8083`) and open them in side-by-side browser windows.
- Because the UI Bridge is bound to `127.0.0.1` only, all inter-host LAN traffic still flows exclusively over the custom LanStream Control Plane and Data Plane protocols.
