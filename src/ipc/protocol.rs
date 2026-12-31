use crate::config::{Config, ObfuscationMode, Provider, TunnelMode};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SettingUpdate {
    Country(String),
    City(String),
    Port(u16),
    Bind(IpAddr),
    Daita(bool),
    Multihop(bool),
    MultihopEntry(String),
    Obfuscation(ObfuscationMode),
    QuantumResistant(bool),
    TunnelMode(TunnelMode),
    InterfaceName(Option<String>),
    Provider(Provider),
}

impl SettingUpdate {
    fn effect(&self) -> SettingEffect {
        match self {
            Self::Port(_) | Self::Bind(_) | Self::Provider(_) => SettingEffect::NextStart,
            _ => SettingEffect::TunnelReconnect,
        }
    }

    /// Settings Obscura has no equivalent for.
    pub fn is_mullvad_only(&self) -> bool {
        matches!(
            self,
            Self::Daita(_)
                | Self::Multihop(_)
                | Self::MultihopEntry(_)
                | Self::Obfuscation(_)
                | Self::QuantumResistant(_)
                | Self::TunnelMode(_)
        )
    }

    pub fn apply(&self, cfg: &mut Config) {
        match self {
            Self::Country(code) => cfg.tunnel.country = code.clone(),
            Self::City(name) => cfg.tunnel.city = name.clone(),
            Self::Port(port) => cfg.proxy.port = *port,
            Self::Bind(addr) => cfg.proxy.bind = *addr,
            Self::Daita(state) => cfg.tunnel.daita = *state,
            Self::Multihop(state) => cfg.tunnel.multihop = *state,
            Self::MultihopEntry(code) => cfg.tunnel.multihop_entry_country = code.clone(),
            Self::Obfuscation(mode) => cfg.tunnel.obfuscation = mode.clone(),
            Self::QuantumResistant(state) => cfg.tunnel.quantum_resistant = *state,
            Self::TunnelMode(mode) => cfg.tunnel.tunnel_mode = mode.clone(),
            Self::InterfaceName(name) => cfg.tunnel.interface_name = name.clone(),
            Self::Provider(provider) => cfg.provider = provider.clone(),
        }
    }

    pub fn reconnect_required(&self) -> bool {
        matches!(self.effect(), SettingEffect::TunnelReconnect)
    }

    pub fn success_message(&self) -> &'static str {
        match self.effect() {
            SettingEffect::NextStart => "Setting saved. Restart the daemon to apply it.",
            SettingEffect::TunnelReconnect => "Setting updated.",
        }
    }
}

enum SettingEffect {
    NextStart,
    TunnelReconnect,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum IpcRequest {
    Stop,
    GetStatus,
    Set(SettingUpdate),
}

#[derive(Debug, Serialize, Deserialize)]
pub enum IpcResponse {
    Ok,
    Error(String),
    Status(StatusInfo),
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
}

impl fmt::Display for ConnectionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConnectionState::Disconnected => write!(f, "disconnected"),
            ConnectionState::Connecting => write!(f, "connecting"),
            ConnectionState::Connected => write!(f, "connected"),
            ConnectionState::Reconnecting => write!(f, "reconnecting"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectedInfo {
    pub server_hostname: String,
    pub server_ip: IpAddr,
    pub country: String,
    pub city: String,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusInfo {
    pub state: ConnectionState,
    pub connected: Option<ConnectedInfo>,
    pub proxy_port: u16,
    pub proxy_bind: IpAddr,
    pub daita_enabled: bool,
    pub multihop_enabled: bool,
    pub obfuscation: ObfuscationMode,
    pub quantum_resistant: bool,
    pub tunnel_mode: TunnelMode,
    pub provider: Provider,
}
