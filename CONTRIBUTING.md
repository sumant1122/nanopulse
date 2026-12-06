# Contributing to nanopulse

Thank you for your interest in contributing to **nanopulse**! Our primary design goals are **minimal memory footprint**, **zero runtime dependencies**, **1-RTT encrypted telemetry**, and **clean, auditable Rust**.

## Running Tests & Checks

Before opening a pull request, please ensure all checks pass:

```bash
# 1. Format code
cargo fmt --all

# 2. Lint with clippy (zero warnings allowed)
cargo clippy --all-targets -- -D warnings

# 3. Run unit tests
cargo test

# 4. Build release binary and run the end-to-end test suite
cargo build --release
./scripts/test_suite.sh
```

## Pull Request Guidelines

- Keep dependencies minimal: avoid adding heavy crates that bloat the binary size or memory footprint.
- Any changes to `/proc`, `cgroup v2`, or wire protocol (`src/protocol.rs`, `src/crypto.rs`) must include unit tests.
- Keep PRs focused on a single bug fix or feature.

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
