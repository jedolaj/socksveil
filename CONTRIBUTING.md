# Contributing

Thanks for your interest in improving socksveil. This project is an unofficial SOCKS5 proxy over Mullvad WireGuard tunnels and Obscura QUIC WireGuard tunnels. It is not affiliated with Mullvad VPN AB or Sovereign Engineering.

## Development setup

Requirements:

- Rust 1.95.0+ (see `rust-toolchain.toml`)
- `protobuf-compiler` (needed by Mullvad API crates)
- A Mullvad account only if you run the live e2e scripts

Build and run checks:

```sh
cargo build
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo deny check
```

## Project layout

| Path | Role |
|------|------|
| `src/main.rs` | CLI entry and process bootstrap |
| `src/daemon/` | Background process, health checks, reconnect |
| `src/proxy/` | SOCKS5 TCP/UDP handling |
| `src/tunnel/` | Tunnel backends (userspace, TUN, kernel-wg) |
| `src/relay/` | Relay list, selection, fallbacks |
| `src/account/` | Mullvad account and device credentials |
| `src/obscura/` | Obscura API, QUIC WireGuard session, and TUN device |
| `src/ipc/` | Local control socket protocol |
| `src/service/` | launchd / systemd integration |
| `tests/` | Manual account-backed e2e scripts |

## Coding guidelines

- Prefer small, focused changes with clear intent.
- Match existing module boundaries and error-handling style (`thiserror` for typed errors, `anyhow` at boundaries).
- Do not add comments that restate the code; comment non-obvious invariants only.
- Keep secrets out of logs, tests, commits, and CI. Account numbers and device keys must never be checked in.
- Default SOCKS bind remains loopback-oriented unless the change deliberately documents a different threat model.

## Tests

Unit and integration tests that need no credentials run in CI via `cargo test --locked`.

Live connection coverage lives in:

- `tests/e2e_connections.sh`
- `tests/relay_selection_test.sh`

Those scripts require a real Mullvad account and network access, so they are intentionally **not** run in GitHub Actions. Run them locally before large tunnel or relay changes:

```sh
# example: see each script for flags and env vars
./tests/relay_selection_test.sh
./tests/e2e_connections.sh
```

When you change pure logic (config parsing, relay selection, SOCKS framing, IPC protocol), prefer adding automated tests that do not need credentials.

## Pull requests

1. Open PRs against `main`.
2. Keep the diff reviewable; separate refactors from behavior changes when practical.
3. Ensure `fmt`, `clippy -D warnings`, `test --locked`, and `cargo deny check` pass.
4. Describe user-visible behavior, risk, and how you validated the change.
5. Fork PRs from outside the repository only run CI after a maintainer adds the `safe-to-test` label.

## License

By contributing, you agree that your contributions are licensed under **GPL-3.0-only**, the same license as the project.
