# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-31

### Added

- Obscura VPN as a second provider (`set provider obscura`), using the QUIC WireGuard protocol from obscuravpn-client, with TCP fallback

### Changed

- Renamed the project from `mullvad-proxy` to `socksveil`; the config directory is moved automatically. Reinstall any installed service

### Fixed

- Tunnels are no longer left on the Obscura account after a failed connect
- `kernel-wg` no longer deletes an interface it does not own
- Custom `--config` control socket paths fit within the macOS limit
- SIGTERM shuts the daemon down cleanly

### Security

- Replaced the forked QUIC library with a patched release and updated vulnerable dependencies
- Writes made as root no longer follow symlinks

## [0.1.1] - 2026-07-12

### Added

- Project governance docs: `CONTRIBUTING.md`, `SECURITY.md`, and this changelog
- `cargo-deny` configuration and CI check for advisories, licenses, and crate sources

## [0.1.0] - 2026-07-12

### Added

- SOCKS5 proxy with TCP CONNECT and UDP ASSOCIATE
- Three tunnel backends: `userspace` (gotatun + smoltcp), `tun`, and `kernel-wg`
- Traffic obfuscation: Shadowsocks, UDP-over-TCP, QUIC/MASQUE, LWO, and `auto`
- Multihop entry/exit routing
- DAITA support via gotatun
- Quantum-resistant preshared key negotiation with classic WireGuard fallback
- Daemon mode with local IPC control CLI
- launchd (macOS) and systemd (Linux) service install/uninstall
- Account login/logout and relay list update/selection
- CI (fmt, clippy, tests) and multi-platform release packaging
