# nanopulse 🦀

[![CI](https://github.com/sumant1122/nanopulse/actions/workflows/ci.yml/badge.svg)](https://github.com/sumant1122/nanopulse/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021%20Edition-orange.svg)](https://www.rust-lang.org/)

**nanopulse** is an ultra-lightweight, unified **Node & Container Telemetry Agent** written in Rust. It collects host metrics (`/proc`), container metrics (`cgroup v2` for [Nucleus](https://github.com/sumant1122/Nucleus) and Docker/containerd), and ring-buffered logs ([Conveyor](https://github.com/sumant1122/Conveyor) and custom files), streaming them over a **1-RTT X25519 + ChaCha20-Poly1305** encrypted channel in ~3 MB of RAM.

![nanopulse live telemetry TUI](assets/demo.png)

---

## Table of Contents

- [Highlights](#-highlights)
- [Architecture](#-architecture)
- [Quickstart](#-quickstart)
- [Integrations (perfdeck & Prometheus)](#-integrations)
- [Running Tests](#-running-tests)
- [Systemd Service](#-systemd-service)
- [Contributing & Security](#-contributing--security)

---

## ⚡ Highlights

- **Tiny Footprint:** ~3.2 MB Resident Memory (RSS) with zero runtime C dependencies.
- **Zero-Dependency Collectors:** Reads Linux `/proc` and `cgroup v2` directly—no heavy daemons, no Docker socket polling overhead.
- **1-RTT Encrypted Streaming:** Ephemeral X25519 key exchange + constant-time HMAC-SHA256 authentication + ChaCha20-Poly1305 AEAD, with 20s keepalives and auto-reconnecting `top` TUI.
- **Container-Aware:** First-class support for **Nucleus** containers, **Podman** (rootful & rootless `libpod-*`), and standard **Docker/containerd** cgroup v2 hierarchies.
- **Backpressure-Safe Log Tailing:** Ring-buffered log tailer with drop counters, dynamic new-file discovery, and inode-aware log rotation so slow clients never cause memory spikes.
- **Flexible Consumers:** Built-in `nanopulse top` TUI, `--json` newline-delimited stream, local Unix socket for **[perfdeck](https://github.com/sumant1122/perfdeck)**, and optional Prometheus `/metrics`.

---

## 🏗 Architecture

```mermaid
flowchart LR
    subgraph Target["Target Node (nanopulse agent)"]
        PROC["/proc Host Collector"] --> SNAP["TelemetrySnapshot"]
        CG["cgroup v2 / Nucleus"] --> SNAP
        LOG["RingLogTailer (Conveyor / files)"] --> BCAST["Broadcast Channel"]
        SNAP --> BCAST
        BCAST --> ENC["1-RTT X25519 + ChaCha20-Poly1305"]
        BCAST --> UNIX["Unix Socket (NDJSON)"]
        SNAP --> PROM["HTTP /metrics (Optional)"]
    end

    ENC -->|Encrypted TCP| TOP["nanopulse top / --json"]
    UNIX --> PERF["perfdeck TUI"]
```

---

## 🚀 Quickstart

### 1. Build
```bash
cargo build --release
```

### 2. Generate a Secret Token
```bash
./target/release/nanopulse keygen
```
Save it to `~/.nanopulse/secret` (`chmod 600 ~/.nanopulse/secret`), or pass it via `--secret`, `--secret-file`, or `NANOPULSE_SECRET`.

### 3. Start the Agent
```bash
NANOPULSE_SECRET="<YOUR_SECRET>" ./target/release/nanopulse agent --bind 0.0.0.0:9200
```

### 4. View Live Telemetry (`top` or `--json`)
```bash
# Interactive TUI
NANOPULSE_SECRET="<YOUR_SECRET>" ./target/release/nanopulse top --connect 192.168.1.50:9200

# Newline-delimited JSON stream
NANOPULSE_SECRET="<YOUR_SECRET>" ./target/release/nanopulse top --connect 192.168.1.50:9200 --json
```

---

## 🔌 Integrations

- **perfdeck (Unix Domain Socket):**
  ```bash
  nanopulse agent --unix-sock /tmp/nanopulse.sock
  ```
- **Prometheus `/metrics`:**
  ```bash
  nanopulse agent --prom-bind 127.0.0.1:9100
  ```

---

## 🧪 Running Tests

```bash
cargo test
cargo build --release
./scripts/test_suite.sh
```

---

## 🐧 Systemd Service

Create `/etc/systemd/system/nanopulse.service`:

```ini
[Unit]
Description=nanopulse lightweight telemetry agent
After=network.target

[Service]
Type=simple
Environment="NANOPULSE_SECRET=your_generated_secret_key"
ExecStart=/usr/local/bin/nanopulse agent --bind 0.0.0.0:9200
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

---

## 🤝 Contributing & Security

- See [CONTRIBUTING.md](CONTRIBUTING.md) for development and PR guidelines.
- See [SECURITY.md](SECURITY.md) for cryptographic details and vulnerability reporting.
- Release history is tracked in [CHANGELOG.md](CHANGELOG.md).
- Licensed under the [MIT License](LICENSE).
