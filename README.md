# socksveil

socksveil is a local SOCKS5 proxy. Traffic you send to it goes out through a VPN tunnel. Everything else on the machine stays on your normal connection.

Two providers are supported:

- [Mullvad VPN](https://mullvad.net), over WireGuard
- [Obscura VPN](https://obscura.net), using the QUIC WireGuard protocol from [obscuravpn-client](https://github.com/Sovereign-Engineering/obscuravpn-client)

The tunnel, the SOCKS5 listener, and the CLI live in one Rust binary. There is no Docker stack and no separate VPN app. The default tunnel runs entirely in userspace and does not need root.

This project is not affiliated with Mullvad VPN AB or Sovereign Engineering.

## What it does

- SOCKS5 TCP CONNECT and UDP ASSOCIATE, with DNS resolved inside the tunnel
- Mullvad in userspace, TUN, or kernel WireGuard
- Mullvad Shadowsocks, UDP-over-TCP, QUIC/MASQUE, and LWO obfuscation
- Mullvad multihop, DAITA, and post-quantum preshared keys
- Obscura over QUIC WireGuard into a kernel TUN device. Needs root. TCP stays in the kernel, the same way the official client does it
- launchd and systemd service install
- A cap on how many proxy connections run at once

The proxy has no SOCKS5 authentication. Leave it bound to a loopback address unless the network in front of it is already trusted.

## Requirements

- Rust 1.95.0 or newer to build from source, or a release binary
- A [Mullvad account](https://mullvad.net/account) or an [Obscura account](https://obscura.net)
- Linux or macOS
- Root for the Obscura provider, because it creates a TUN device. The Mullvad `userspace` mode does not need root

You do not need Docker, and you do not need the Mullvad or Obscura desktop app.

## Build

```sh
cargo build --release
```

The binary is `target/release/socksveil`. Put it on `PATH` if you want to run it from anywhere.

Prebuilt archives for Linux x86_64/arm64 and macOS arm64/x86_64 are on the [Releases](https://github.com/jedolaj/mullvad-proxy/releases) page.

## Mullvad

```sh
socksveil account login <account-number>
socksveil set country se
socksveil start
curl --proxy socks5h://127.0.0.1:1080 https://am.i.mullvad.net/connected
```

`set country` takes a two-letter country code. `socks5h` makes the proxy resolve the hostname, which is what you want.

## Obscura

Obscura is a separate account and a separate tunnel. Switch the provider, then log in with the Obscura account number. The number may be typed with or without the spaces and dashes.

```sh
socksveil set provider obscura
socksveil account login <account-number>
socksveil set country se
sudo socksveil start
curl --proxy socks5h://127.0.0.1:1080 https://am.i.mullvad.net/connected
```

Obscura exits are Mullvad servers reached through Obscura’s relay, so the same Mullvad check answers for both providers. Restart the daemon after `set provider`. The account you logged in with stays stored for each provider, so switching back to Mullvad does not erase the Obscura number.

The tunnel matches the official client: WireGuard datagrams inside QUIC, then IP packets written to a TUN device. The kernel handles TCP and UDP. Proxy sockets are bound to that interface, so only traffic sent to the SOCKS port uses the tunnel. This needs root. Mullvad settings for obfuscation, multihop, DAITA, and quantum resistance do not apply. `interface-name` does: it names the TUN device (`utun98` on macOS, `obscura0` on Linux, unless you set one).

`account status` reports whether the Obscura account is active. An unfunded account cannot open a tunnel.

## Tunnel modes

These modes are for Mullvad. Obscura always uses its own TUN device.

### `userspace` (default)

```sh
socksveil set tunnel-mode userspace
```

No root. WireGuard is [gotatun](https://github.com/mullvad/gotatun). TCP/IP is [smoltcp](https://github.com/smoltcp-rs/smoltcp), split across 16 stacks so one lock does not sit on every flow.

### `tun`

```sh
socksveil set tunnel-mode tun
```

Needs root. gotatun still does WireGuard. The kernel owns TCP/IP through a TUN device.

### `kernel-wg`

```sh
socksveil set tunnel-mode kernel-wg
```

Needs root and WireGuard tooling. Linux uses the kernel module. macOS uses `wireguard-go`. The operating system owns TCP/IP. This mode cannot do obfuscation, multihop, or DAITA.

| Mode | WireGuard | TCP/IP | Root | Limits |
|------|-----------|--------|------|--------|
| `userspace` | gotatun | smoltcp | No | Userspace networking |
| `tun` | gotatun | Kernel, via TUN | Yes | Needs a TUN device |
| `kernel-wg` | Kernel, or `wireguard-go` on macOS | Kernel | Yes | No obfuscation, multihop, or DAITA |

## Commands

### Daemon

```sh
socksveil start
socksveil stop
socksveil status
socksveil daemon
```

`start` backgrounds the daemon. `daemon` stays in the foreground, which is the useful one when you are reading logs.

### Settings

```sh
socksveil set provider <mullvad|obscura>
socksveil set country <code>
socksveil set city <name>
socksveil set port <port>
socksveil set bind <addr>
socksveil set tunnel-mode <userspace|tun|kernel-wg>
socksveil set interface-name <name>
socksveil set obfuscation <auto|shadowsocks|udp2tcp|quic|lwo|off>
socksveil set daita <on|off>
socksveil set multihop <on|off>
socksveil set multihop-entry <code>
socksveil set quantum-resistant <on|off>
```

Country, city, and the Mullvad tunnel settings apply immediately when the daemon is running. The listen address is saved immediately and takes effect on the next start. Changing `provider` needs a daemon restart.

### Account

```sh
socksveil account login <number>
socksveil account status
socksveil account logout
```

`login` and `logout` follow the provider currently selected. Mullvad login stores a Mullvad account number and registers a device on the next start. Obscura login stores the Obscura account number and creates a WireGuard key on the next start.

### Relays and exits

```sh
socksveil relay list
socksveil relay list --country se
socksveil relay update
```

With Mullvad this is the relay list. With Obscura it is the exit list. `relay update` needs the account for the selected provider.

### Service install

```sh
socksveil install-service
socksveil uninstall-service
```

launchd on macOS, systemd on Linux.

## Obscura notes

- Needs root, so start it with `sudo socksveil start`. The control socket then belongs to root, so `status`, `stop` and `set` need `sudo` too.
- DAITA, multihop, obfuscation, and quantum resistance are Mullvad features. They are ignored with Obscura.
- If no relay answers over QUIC (UDP), the daemon tries TCP.

## Mullvad obfuscation

| Mode | What it does |
|------|----------------|
| `auto` | Picks an obfuscation transport the relay offers |
| `shadowsocks` | Wraps WireGuard in Shadowsocks |
| `udp2tcp` | Carries WireGuard over TCP |
| `quic` | MASQUE over QUIC |
| `lwo` | Lightweight WireGuard Obfuscation |
| `off` | WireGuard UDP, directly |

`kernel-wg` cannot use these. Obscura has its own transport: WireGuard datagrams inside QUIC to an Obscura relay, then the exit you selected. That path is always on for the Obscura provider.

## Configuration

Default file: `~/.config/socksveil/config.toml`

`--config` picks a different file for that command:

```sh
socksveil --config ./work.toml set country se
socksveil --config ./work.toml start
```

Two Mullvad instances can share one device, or each can have its own `device_file`. Relative paths are next to the config file. Give simultaneous TUN or kernel-WireGuard instances different `interface_name` values. On Linux, also give them different `routing_table` values. Userspace does not create a host interface, so it does not need either.

```toml
provider = "mullvad"

[account]
account_number = "<mullvad-account-number>"
obscura_account_id = "<obscura-account-number>"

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

`obscura_account_id` is only used when `provider` is `obscura`. An Obscura-only file is the same shape with `provider = "obscura"` and a country code Obscura actually has.

A second Mullvad instance:

```toml
[instance]
device_file = "device-se.json"
runtime_dir = "./run-se"
routing_table = 51821

[tunnel]
tunnel_mode = "kernel-wg"
interface_name = "mvwg-se"
```

`runtime_dir` is the directory for the control socket. If you pass `--config` and leave it unset, one is derived from the config path. `routing_table` is Linux only.

## Files

| Path | Contents |
|------|----------|
| `~/.config/socksveil/config.toml` | Settings |
| `~/.config/socksveil/device.json` | Mullvad device key |
| `~/.config/socksveil/obscura-key.json` | Obscura WireGuard key |
| `~/.cache/socksveil/relays.json` | Cached Mullvad relays |
| `~/.cache/socksveil/obscura-exits.json` | Cached Obscura exits, or under the instance cache when `--config` is set |
| `~/.cache/socksveil/daemon.log` | Daemon log |
| `$XDG_RUNTIME_DIR/socksveil.sock` | Control socket on Linux |
| `~/Library/Caches/socksveil/run/socksveil.sock` | Control socket on macOS |

Custom configs get their own log and socket under `~/.cache/socksveil/instances/<id>/`.

## Logging

```sh
socksveil daemon
RUST_LOG=socksveil=debug socksveil daemon
RUST_LOG=trace socksveil daemon
```

The first is the normal info log. `debug` is the useful step up. `trace` includes packet flow and is noisy.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo deny check
```

`tests/e2e_connections.sh` talks to live Mullvad relays and is not part of CI. See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports go to [SECURITY.md](SECURITY.md). Release notes are in [CHANGELOG.md](CHANGELOG.md).

## Architecture

```
SOCKS5 client
    |
    v
Proxy listener
    |
    v
Tunnel
    |
    +-- Mullvad userspace: gotatun WireGuard, smoltcp
    +-- Mullvad TUN: gotatun WireGuard, kernel TCP/IP
    +-- Mullvad kernel-wg: kernel WireGuard or wireguard-go
    +-- Obscura: QUIC to a relay, WireGuard to the exit, kernel TUN
    |
    v
Mullvad relay or Obscura exit
```

## License

GPL-3.0-only.

The Obscura session code is adapted from [obscuravpn-client](https://github.com/Sovereign-Engineering/obscuravpn-client), which is GPL-3.0-only with a linking exception. The API types come from [obscuravpn-api](https://github.com/Sovereign-Engineering/obscuravpn-api).
