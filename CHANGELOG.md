# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-06

### Added
- Initial release of `nanopulse` in Rust.
- Zero-dependency Linux `/proc` host telemetry collector (CPU, load, RAM/swap, disk I/O, network RX/TX, FDs, top processes).
- `cgroup v2` container collector supporting [Nucleus](https://github.com/sumant1122/Nucleus) and Docker/containerd.
- Ring-buffered log tailer with drop tracking for [Conveyor](https://github.com/sumant1122/Conveyor) and custom log files.
- 1-RTT X25519 + constant-time HMAC-SHA256 + ChaCha20-Poly1305 encrypted telemetry stream.
- Built-in `top` TUI viewer, `--json` newline-delimited stream, local Unix socket stream (for [perfdeck](https://github.com/sumant1122/perfdeck)), and optional Prometheus `/metrics` endpoint.
- `keygen` subcommand and automated end-to-end test suite (`scripts/test_suite.sh`).
