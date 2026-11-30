# X25519 ECDH Key Agreement and AES-256-GCM with Headers as AAD

During the Control Plane TCP handshake, Client and Server perform an ephemeral X25519 Diffie-Hellman key exchange and derive a unique per-Session 256-bit symmetric key via HKDF-SHA256. All subsequent Control Plane payloads and Data Plane UDP payloads are encrypted with AES-256-GCM, authenticating the unencrypted packet headers as Associated Authenticated Data (AAD). User authentication uses username + password (register-or-login with salted password hashes on the Server), allowing one active Session per User.

## Considered Options

- **X25519 ECDH + AES-256-GCM with headers as AAD (Chosen)**: Provides forward-secret per-session encryption and tamper-proof headers while keeping protocol headers visible in Wireshark so the same packet capture proves both custom transport mechanics (Step 5–6) and encrypted payloads (Step 8).
- **Pre-Shared Key (PSK) AES-256-GCM**: Simpler handshake, weaker security story if questioned during oral defense.
- **TLS (`ssl`) on TCP + PSK on UDP**: Obfuscates custom Control Plane handshake frames inside TLS records in Wireshark.

## Consequences

- Requires the `cryptography` Python package (already available in the workspace environment).
- Every encrypted Control Plane frame and Data Plane packet carries an explicit 12-byte random nonce (`os.urandom(12)`) alongside its ciphertext and 16-byte GCM authentication tag. This adds 12 bytes per packet (<1% overhead on a 1,200-byte chunk) in exchange for eliminating nonce-reuse bugs on retransmissions and keeping the cryptography straightforward to explain.
