use crate::config::{ObfuscationMode, Provider, TunnelMode};
use crate::ipc::protocol::SettingUpdate;
use clap::{Parser, Subcommand};
use std::net::IpAddr;
use std::path::PathBuf;

/// Top-level CLI entry point for socksveil
#[derive(Parser)]
#[command(
    name = "socksveil",
    version,
    about = "SOCKS5 proxy through Mullvad or Obscura"
)]
pub struct Cli {
    /// Use this configuration file instead of the default config.toml
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level commands available to the user
#[derive(Subcommand)]
pub enum Command {
    /// Start the proxy daemon (connects to the daemon via IPC)
    Start,
    /// Stop the proxy daemon
    Stop,
    /// Show current connection status
    Status,
    /// Adjust proxy settings
    Set {
        #[command(subcommand)]
        setting: SetCommand,
    },
    /// Manage relay selection
    Relay {
        #[command(subcommand)]
        command: RelayCommand,
    },
    /// Manage the account for the selected provider
    Account {
        #[command(subcommand)]
        command: AccountCommand,
    },
    /// Run in daemon mode (foreground process)
    Daemon,
    /// Install the system service (launchd / systemd)
    InstallService,
    /// Uninstall the system service
    UninstallService,
}

/// Settings that can be adjusted at runtime
#[derive(Subcommand, Debug)]
pub enum SetCommand {
    /// Set the exit country by two-letter country code (e.g. `se`)
    Country {
        /// Two-letter ISO 3166-1 alpha-2 country code
        code: String,
    },
    /// Set the exit city by name (e.g. `Stockholm`)
    City {
        /// City name as shown in `relay list`
        name: String,
    },
    /// Set the local SOCKS5 proxy listening port
    Port {
        /// Port number (1–65535)
        port: u16,
    },
    /// Set the local bind address for the SOCKS5 listener
    Bind {
        /// IP address to bind to (e.g. `127.0.0.1`)
        addr: IpAddr,
    },
    /// Enable or disable DAITA (Defence Against AI-Guided Traffic Analysis)
    Daita {
        #[arg(value_parser = parse_on_off, action = clap::ArgAction::Set)]
        state: bool,
    },
    /// Enable or disable multihop routing
    Multihop {
        #[arg(value_parser = parse_on_off, action = clap::ArgAction::Set)]
        state: bool,
    },
    /// Set the multihop entry country by two-letter country code
    MultihopEntry {
        /// Two-letter ISO 3166-1 alpha-2 country code for the entry hop
        code: String,
    },
    /// Set WireGuard obfuscation mode
    Obfuscation {
        /// Obfuscation mode to use
        mode: ObfuscationMode,
    },
    /// Enable or disable quantum-resistant tunnels (PQ PSK exchange)
    QuantumResistant {
        #[arg(value_parser = parse_on_off, action = clap::ArgAction::Set)]
        state: bool,
    },
    /// Set the tunnel mode (userspace, tun, or kernel-wg)
    TunnelMode {
        /// Which tunnel backend to use
        mode: TunnelMode,
    },
    /// Set the TUN or kernel WireGuard interface name (`auto` restores the default)
    InterfaceName {
        /// Interface name, or `auto`
        #[arg(value_parser = parse_interface_name)]
        name: String,
    },
    /// Choose which VPN carries proxy traffic
    Provider {
        /// `mullvad` or `obscura`
        provider: Provider,
    },
}

fn parse_interface_name(name: &str) -> Result<String, String> {
    let valid = !name.is_empty()
        && name.len() <= 15
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if valid {
        Ok(name.to_string())
    } else {
        Err("use 1-15 letters, digits, '-' or '_', not starting with '-'".to_string())
    }
}

impl From<SetCommand> for SettingUpdate {
    fn from(value: SetCommand) -> Self {
        match value {
            SetCommand::Country { code } => SettingUpdate::Country(code),
            SetCommand::City { name } => SettingUpdate::City(name),
            SetCommand::Port { port } => SettingUpdate::Port(port),
            SetCommand::Bind { addr } => SettingUpdate::Bind(addr),
            SetCommand::Daita { state } => SettingUpdate::Daita(state),
            SetCommand::Multihop { state } => SettingUpdate::Multihop(state),
            SetCommand::MultihopEntry { code } => SettingUpdate::MultihopEntry(code),
            SetCommand::Obfuscation { mode } => SettingUpdate::Obfuscation(mode),
            SetCommand::QuantumResistant { state } => SettingUpdate::QuantumResistant(state),
            SetCommand::TunnelMode { mode } => SettingUpdate::TunnelMode(mode),
            SetCommand::InterfaceName { name } => {
                SettingUpdate::InterfaceName((name != "auto").then_some(name))
            }
            SetCommand::Provider { provider } => SettingUpdate::Provider(provider),
        }
    }
}

/// Relay list management commands
#[derive(Subcommand, Debug)]
pub enum RelayCommand {
    /// List available relays, optionally filtered by country
    List {
        /// Filter relays to this country code
        #[arg(long)]
        country: Option<String>,
    },
    /// Fetch the latest relay or exit list
    Update,
}

/// Account management for the selected provider
#[derive(Subcommand, Debug)]
pub enum AccountCommand {
    /// Log in with a Mullvad or Obscura account number
    Login {
        /// Account number for the provider selected with `set provider`
        number: String,
    },
    /// Show current account status and expiry
    Status,
    /// Log out and remove stored credentials
    Logout,
}

fn parse_on_off(s: &str) -> Result<bool, String> {
    if s.eq_ignore_ascii_case("on") || s.eq_ignore_ascii_case("true") || s == "1" {
        Ok(true)
    } else if s.eq_ignore_ascii_case("off") || s.eq_ignore_ascii_case("false") || s == "0" {
        Ok(false)
    } else {
        Err(format!(
            "Expected 'on', 'off', 'true', 'false', '1', or '0', got '{s}'"
        ))
    }
}
