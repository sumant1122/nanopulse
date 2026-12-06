# Security Policy

## Cryptographic Design

`nanopulse` uses the following cryptographic primitives for remote telemetry streaming:

- **Key Exchange:** Ephemeral **X25519** (`x25519-dalek`) for forward secrecy on every session.
- **Authentication:** Constant-time **HMAC-SHA256** (`subtle::ConstantTimeEq`) over each party's ephemeral public key using the pre-shared secret token, with a 5-second handshake timeout.
- **Session Encryption:** **ChaCha20-Poly1305** AEAD (`chacha20poly1305`) with independent directional 256-bit keys bound to both ephemeral public keys and monotonic 64-bit sequence counters, zeroized on drop (`zeroize`).

## Best Practices for Users

- Always generate a strong random secret using `nanopulse keygen` (256 bits of entropy) and pass it via `NANOPULSE_SECRET` rather than command-line flags on shared multi-user systems.
- Bind `--prom-bind` to `127.0.0.1` (default) or behind an internal network/VPN, as the Prometheus `/metrics` endpoint is unauthenticated HTTP.

## Reporting a Vulnerability

If you discover a security vulnerability in `nanopulse`, please report it privately via [GitHub Security Advisories](https://github.com/sumant1122/nanopulse/security/advisories/new) rather than opening a public issue.
