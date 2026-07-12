# mullvad-proxy

mullvad-proxy is an unofficial native SOCKS5 proxy that routes selected app traffic
through [Mullvad VPN](https://mullvad.net) WireGuard tunnels. It runs without
Docker or a container stack.

The WireGuard tunnel, SOCKS5 listener, and CLI are provided by one Rust binary.
Point a browser or app at `127.0.0.1:1080` to send its traffic through the tunnel.

This project is not affiliated with or endorsed by Mullvad VPN AB.

## Why this exists

Other proxy setups often use Docker or a full VPN client just to expose a local
SOCKS5 port. This project keeps that setup in one native binary. Userspace mode
does not require root, and only applications configured to use the proxy are routed.

| | |
|--|--|
| Runtime | One native binary; no Docker, compose, or Node |
| Privileges | **Userspace mode needs no root** |
| Scope | Per-app SOCKS5 only; not a full-system VPN |
| Tunnel | Built-in WireGuard with obfuscation, multihop, DAITA, PQ |

## Features

- One binary containing the daemon and CLI; runs directly on Linux and macOS
- SOCKS5 TCP CONNECT and UDP ASSOCIATE support with domain resolution through the tunnel
- Userspace, TUN, and platform WireGuard tunnel backends
- Shadowsocks, UDP-over-TCP, QUIC/MASQUE, and LWO obfuscation
- Multihop routing, DAITA, and post-quantum preshared key negotiation
- launchd and systemd service integration
- Bounded connection concurrency

## Requirements

- Rust 1.95.0+ to build from source, or a prebuilt release binary
- A [Mullvad account](https://mullvad.net/account)
- No Docker or Mullvad desktop app

## Building

```sh
cargo build --release
```

The binary is at `target/release/mullvad-proxy`. Copy it to a directory on
`PATH` if you want to run it from anywhere.

Prebuilt multi-arch archives (Linux x86_64/arm64, macOS arm64/x86_64) are published on the [Releases](https://github.com/J-O-A-B/mullvad-proxy/releases) page.

## Quick Start

```sh
# 1. Log in with your Mullvad account
mullvad-proxy account login <your-account-number>

# 2. Pick an exit country
mullvad-proxy set country se

# 3. Start the daemon
mullvad-proxy start

# 4. Use the SOCKS5 proxy (default: 127.0.0.1:1080)
curl --proxy socks5h://127.0.0.1:1080 https://am.i.mullvad.net/connected
```

## Tunnel Modes

The proxy supports three tunnel backends with different privilege and platform requirements.

### `userspace` (default)

```sh
mullvad-proxy set tunnel-mode userspace
```

- **No root required:** runs entirely in userspace
- Uses [gotatun](https://github.com/mullvad/gotatun) for WireGuard + [smoltcp](https://github.com/smoltcp-rs/smoltcp) for TCP/IP
- 16-way sharded networking stack to reduce mutex contention

### `tun`

```sh
mullvad-proxy set tunnel-mode tun
```

- **Requires root:** creates a kernel TUN device
- Uses gotatun for WireGuard, but delegates TCP/IP to the kernel

### `kernel-wg`

```sh
mullvad-proxy set tunnel-mode kernel-wg
```

- **Requires root** and WireGuard tooling
- Linux uses the kernel WireGuard implementation; macOS uses `wireguard-go`
- TCP/IP is handled by the operating system
- Does not support obfuscation, multihop, or DAITA

| Mode | WireGuard | TCP/IP | Root required | Limitations |
|------|-----------|--------|---------------|-------------|
| `userspace` | gotatun | smoltcp | No | Userspace networking |
| `tun` | gotatun | OS kernel through TUN | Yes | Requires TUN access |
| `kernel-wg` | Linux kernel or macOS `wireguard-go` | OS kernel | Yes | No obfuscation, multihop, or DAITA |

## CLI Reference

### Daemon Control

```sh
mullvad-proxy start             # Start daemon in background
mullvad-proxy stop              # Stop daemon
mullvad-proxy status            # Show connection status
mullvad-proxy daemon            # Run in foreground (for debugging)
```

### Settings

```sh
mullvad-proxy set country <code>           # Exit country (e.g. se, us, de)
mullvad-proxy set city <name>              # Exit city (e.g. Stockholm)
mullvad-proxy set port <port>              # SOCKS5 listen port (default: 1080)
mullvad-proxy set bind <addr>              # SOCKS5 bind address (default: 127.0.0.1)
mullvad-proxy set tunnel-mode <mode>       # userspace | tun | kernel-wg
mullvad-proxy set obfuscation <mode>       # auto | shadowsocks | udp2tcp | quic | lwo | off
mullvad-proxy set daita <on|off>           # DAITA traffic analysis defence
mullvad-proxy set multihop <on|off>        # Route through entry + exit relay
mullvad-proxy set multihop-entry <code>    # Entry country for multihop
mullvad-proxy set quantum-resistant <on|off>  # Post-quantum key exchange
```

Tunnel settings are applied immediately if the daemon is running. Proxy listener
address and port are saved immediately, but currently require a daemon restart
to rebind the SOCKS5 listener.

The proxy has no SOCKS5 authentication. Keep it bound to a loopback address unless
the surrounding network is trusted and access-controlled.

### Account Management

```sh
mullvad-proxy account login <number>    # Log in with Mullvad account number
mullvad-proxy account status            # Show account expiry and device info
mullvad-proxy account logout            # Log out and remove device
```

### Relay Management

```sh
mullvad-proxy relay list                    # List all available relays
mullvad-proxy relay list --country se       # Filter by country
mullvad-proxy relay update                  # Fetch latest relay list from Mullvad
```

### System Service

```sh
mullvad-proxy install-service       # Install as launchd/systemd service
mullvad-proxy uninstall-service     # Remove system service
```

## Obfuscation Modes

Obfuscation wraps WireGuard traffic to bypass network-level blocking.

| Mode | Implementation |
|------|----------------|
| `auto` | Selects an available obfuscation transport |
| `shadowsocks` | Wraps WireGuard traffic in Shadowsocks |
| `udp2tcp` | Carries WireGuard packets over TCP |
| `quic` | Uses MASQUE over QUIC |
| `lwo` | Uses Lightweight WireGuard Obfuscation |
| `off` | Sends WireGuard UDP directly |

## Configuration

Config file: `~/.config/mullvad-proxy/config.toml`

Use a different config file for any command with `--config`:

```sh
mullvad-proxy --config ./work.toml set country se
mullvad-proxy --config ./work.toml start
```

```toml
[account]
account_number = "<account-number>"

[proxy]
bind = "127.0.0.1"
port = 1080

[tunnel]
country = "se"
city = ""
daita = false
multihop = false
multihop_entry_country = ""
obfuscation = "auto"
quantum_resistant = false
tunnel_mode = "userspace"

[relay]
update_interval_hours = 1
```

## Data Directories

| Path | Contents |
|------|----------|
| `~/.config/mullvad-proxy/config.toml` | Configuration |
| `~/.cache/mullvad-proxy/relays.json` | Cached relay list |
| `~/.cache/mullvad-proxy/daemon.log` | Daemon log output |
| `$XDG_RUNTIME_DIR/mullvad-proxy.sock` | IPC socket on Linux |
| `~/Library/Caches/mullvad-proxy/run/mullvad-proxy.sock` | IPC socket on macOS |

## Logging

Control log verbosity with `RUST_LOG`:

```sh
# Default (info)
mullvad-proxy daemon

# Verbose debugging
RUST_LOG=mullvad_proxy=debug mullvad-proxy daemon

# Full packet-flow diagnostics
RUST_LOG=trace mullvad-proxy daemon
```

## Testing

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo deny check
```

The account-backed connection matrix in `tests/e2e_connections.sh` is intentionally
separate because it requires valid Mullvad credentials and live network access, so it
is not run in CI.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, coding guidelines, and PR expectations.
Security reports are covered in [SECURITY.md](SECURITY.md). Release notes live in [CHANGELOG.md](CHANGELOG.md).

## Architecture

```
SOCKS5 Client
    |
    v
ProxyServer (TCP listener, semaphore-limited)
    |
    v
TunnelBackend trait
    |
    +-- WgTunnel (userspace)
    |     gotatun WireGuard <-> 16x sharded smoltcp TCP/IP stacks
    |
    +-- TunTunnel (tun)
    |     gotatun WireGuard <-> kernel TUN device <-> kernel TCP/IP
    |
    +-- KernelWgTunnel (kernel-wg)
          Linux kernel WireGuard or macOS wireguard-go <-> kernel TCP/IP
    |
    v
Mullvad Relay (optionally via obfuscation layer)
```

## License

GPL-3.0-only
