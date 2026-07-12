# Security Policy

## Supported versions

Security fixes are applied on a best-effort basis to the latest release on `main`. There is no long-term support branch yet.

## Scope and threat model

mullvad-proxy is a **local SOCKS5 proxy** that tunnels selected application traffic through Mullvad WireGuard relays. It is not a full-system VPN client.

Important implications:

- Only applications configured to use the SOCKS5 proxy are routed through Mullvad.
- There is **no kill switch** and no system-wide leak protection. Traffic that bypasses the proxy leaves via the normal network path.
- The proxy currently has **no SOCKS5 authentication**. Bind to loopback (`127.0.0.1`) unless the surrounding network is trusted and access-controlled.
- Account numbers and device credentials are stored on disk under the user config/cache directories with restricted permissions (`0600` where supported).
- The local IPC socket is permission-restricted and intended for the same user that runs the daemon.
- Tunnel modes `tun` and `kernel-wg` require elevated privileges; misuse of privileged modes expands the local attack surface.

This project is unofficial and unaffiliated with Mullvad VPN AB. Report issues in Mullvad's own products through [Mullvad's security process](https://mullvad.net/en/help/vulnerability-disclosure-policy/).

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security problems.

Prefer one of:

1. **GitHub Security Advisories** on this repository (private vulnerability report), if available
2. Contact the maintainer through the contact method listed on the GitHub profile for [J-O-A-B](https://github.com/J-O-A-B)

Include:

- Affected version or commit
- Impact (confidentiality, integrity, availability, credential exposure, remote vs local)
- Reproduction steps or a minimal proof of concept
- Any known workarounds

You should receive an acknowledgement when practical. Please give a reasonable window for assessment and fix before public disclosure.

## Non-security bugs

Functional bugs, feature requests, and documentation issues can be filed as ordinary GitHub issues.

## Supply chain

Dependencies are locked via `Cargo.lock`. CI runs `cargo deny check` (advisories, licenses, and source policy). Mullvad-related crates are pinned to specific git revisions in `Cargo.toml`.
