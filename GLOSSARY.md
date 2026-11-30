# LanStream

A server-routed LAN collaboration application providing authenticated messaging and reliable file transfer over a TCP control plane and a custom reliable multi-stream UDP data plane.

## Language

### Core Topology

**Server**:
The central hub process that authenticates **Clients**, tracks active **Sessions**, persists **Server Storage**, and routes all **Control Plane** and **Data Plane** traffic between them.
_Avoid_: Tracker, broker, relay, host

**Client**:
A running endpoint process representing a **User** that connects to the **Server** over both the **Control Plane** and **Data Plane** and hosts a local **UI Bridge**.
_Avoid_: Peer, node, agent

**User**:
An authenticated human identity recognized by the **Server** during a **Session**.
_Avoid_: Account, member, participant

**Session**:
A stateful, authenticated binding on the **Server** associating a **User** with a **Control Plane** TCP connection, a **Data Plane** UDP endpoint, a unique session identifier, and a derived per-session encryption key.
_Avoid_: Connection, login, socket

**Server Storage**:
The local `server_data/` directory on the **Server** persisting registered **User** credential hashes, recent conversation history, and uploaded files across **Server** restarts.
_Avoid_: Database, cache, vault

### Transport & Protocol

**Control Plane**:
The TCP connection between a **Client** and the **Server** carrying handshake, key agreement, authentication, **Session** lifecycle, presence updates, and **Data Plane** endpoint binding.
_Avoid_: Signaling channel, command socket

**Data Plane**:
The custom reliable multi-stream UDP transport between a **Client** and the **Server** carrying time-sensitive messages, chunked **File Transfers**, and heartbeats without head-of-line blocking.
_Avoid_: Media channel, payload socket

**Stream**:
An independent, monotonically ordered sequence of **Data Plane** packets identified by a stream identifier within a **Session**, preventing head-of-line blocking across concurrent global chat, direct messages, and **File Transfers**.
_Avoid_: Channel, pipe, flow

**Selective Acknowledgment (SACK)**:
A **Data Plane** acknowledgment carrying a cumulative sequence number and a 64-bit bitmask of out-of-order received packets so the sender retransmits only missing segments.
_Avoid_: NACK, resend request

**File Transfer**:
A 1-to-1 chunked, SHA-256-verified transmission of a file over a dedicated **Stream** (`stream_id >= 2`), either uploaded from a **Client** to **Server Storage** or downloaded on demand from **Server Storage** to a **Client**.
_Avoid_: Upload, attachment, blob

**File Card**:
A lightweight conversation entry posted by the **Server** after a file upload completes, showing metadata (filename, size, sender, SHA-256 digest) so online or returning **Users** can choose whether to start a download **File Transfer**.
_Avoid_: File notification, download link, file stub

**Offline Outbox**:
An in-memory queue on a **Client** holding text messages composed while the **Server** is unreachable, which are automatically sent in order once the **Session** reconnects.
_Avoid_: Drafts, retry buffer, local queue

**Server Discovery**:
A UDP broadcast probe sent by a **Client** on the local network to locate the **Server**'s IP address and **Control Plane** port automatically.
_Avoid_: Ping, scan, beacon

### User Interface

**UI Bridge**:
The localhost raw-socket HTTP/1.1 server embedded in each **Client** that serves the browser interface and streams live **Session** events via Server-Sent Events without HTTP frameworks or WebSockets.
_Avoid_: Web server, backend, API gateway

**Network Inspector**:
The collapsible telemetry drawer in the browser UI displaying live **Control Plane** and **Data Plane** metrics (active **Streams**, CUBIC congestion window, RTT, **SACK** retransmissions, and session encryption fingerprint).
_Avoid_: Debug panel, stats sidebar, console
