# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Renamed the project from `mullvad-proxy` to `socksveil`; the config directory is moved automatically. Reinstall any installed service
- Obscura falls back to TCP when no relay answers over QUIC
- Fixed: Obscura commands panicked because no TLS provider was selected
- Fixed: Obscura tunnels were left on the account after failed connects
- Fixed: `kernel-wg` could delete an existing interface; long `--config` socket paths on macOS; writes followed symlinks
- Security: replaced the forked QUIC library with a patched release and updated vulnerable dependencies
- Obscura VPN as a second provider (`set provider obscura`), using the QUIC WireGuard protocol from obscuravpn-client
- Project governance docs: `CONTRIBUTING.md`, `SECURITY.md`, and this changelog
- `cargo-deny` configuration and CI check for advisories, licenses, and crate sources

### Changed

- Some .md stuff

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
