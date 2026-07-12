use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

fn write_private_file(path: &std::path::Path, contents: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        file.write_all(contents)?;
    }
    #[cfg(not(unix))]
    std::fs::write(path, contents)?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum TunnelMode {
    #[default]
    Userspace,
    Tun,
    KernelWg,
}

impl fmt::Display for TunnelMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TunnelMode::Userspace => write!(f, "userspace"),
            TunnelMode::Tun => write!(f, "tun"),
            TunnelMode::KernelWg => write!(f, "kernel-wg"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum ObfuscationMode {
    #[default]
    Auto,
    #[value(alias = "ss")]
    Shadowsocks,
    #[value(name = "udp2tcp")]
    Udp2Tcp,
    Quic,
    Lwo,
    #[value(alias = "none")]
    Off,
}

impl fmt::Display for ObfuscationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ObfuscationMode::Auto => write!(f, "auto"),
            ObfuscationMode::Shadowsocks => write!(f, "shadowsocks"),
            ObfuscationMode::Udp2Tcp => write!(f, "udp2tcp"),
            ObfuscationMode::Quic => write!(f, "quic"),
            ObfuscationMode::Lwo => write!(f, "lwo"),
            ObfuscationMode::Off => write!(f, "off"),
        }
    }
}

impl std::str::FromStr for ObfuscationMode {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "shadowsocks" | "ss" => Ok(Self::Shadowsocks),
            "udp2tcp" => Ok(Self::Udp2Tcp),
            "quic" => Ok(Self::Quic),
            "lwo" => Ok(Self::Lwo),
            "off" | "none" => Ok(Self::Off),
            _ => Err(format!(
                "Unknown obfuscation mode '{s}'. Valid: auto, shadowsocks, udp2tcp, quic, lwo, off"
            )),
        }
    }
}

fn default_quantum_resistant() -> bool {
    false
}

fn default_proxy_bind() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

fn default_proxy_port() -> u16 {
    1080
}

fn default_relay_update_interval_hours() -> u64 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct AccountConfig {
    pub account_number: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxyConfig {
    #[serde(default = "default_proxy_bind")]
    pub bind: IpAddr,
    #[serde(default = "default_proxy_port")]
    pub port: u16,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            bind: default_proxy_bind(),
            port: default_proxy_port(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TunnelSettings {
    #[serde(default)]
    pub daita: bool,
    #[serde(default)]
    pub multihop: bool,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub multihop_entry_country: String,
    #[serde(default)]
    pub obfuscation: ObfuscationMode,
    #[serde(default = "default_quantum_resistant")]
    pub quantum_resistant: bool,
    #[serde(default)]
    pub tunnel_mode: TunnelMode,
}

impl Default for TunnelSettings {
    fn default() -> Self {
        Self {
            daita: false,
            multihop: false,
            country: String::new(),
            city: String::new(),
            multihop_entry_country: String::new(),
            obfuscation: ObfuscationMode::default(),
            quantum_resistant: default_quantum_resistant(),
            tunnel_mode: TunnelMode::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RelayConfig {
    #[serde(default = "default_relay_update_interval_hours")]
    pub update_interval_hours: u64,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            update_interval_hours: default_relay_update_interval_hours(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct Config {
    #[serde(default)]
    pub account: AccountConfig,
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub tunnel: TunnelSettings,
    #[serde(default)]
    pub relay: RelayConfig,
    #[serde(skip)]
    path: Option<PathBuf>,
}

impl Config {
    fn xdg_dir(env_var: &str, home_dir: &str, missing_message: &str) -> PathBuf {
        if let Some(path) = std::env::var_os(env_var)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
        {
            return path.join("mullvad-proxy");
        }
        if let Some(home) = dirs::home_dir() {
            return home.join(home_dir).join("mullvad-proxy");
        }
        tracing::warn!("{missing_message}; falling back to temporary directory");
        std::env::temp_dir().join("mullvad-proxy")
    }

    pub fn config_dir() -> PathBuf {
        Self::xdg_dir(
            "XDG_CONFIG_HOME",
            ".config",
            "Unable to determine config directory",
        )
    }

    pub fn config_path() -> PathBuf {
        Self::config_dir().join("config.toml")
    }

    pub fn load_from(path: &Path) -> Result<Self> {
        let path = path.to_path_buf();
        if !path.exists() {
            return Ok(Self {
                path: Some(path),
                ..Self::default()
            });
        }
        let contents = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        let mut config: Self =
            toml::from_str(&contents).with_context(|| format!("parsing {}", path.display()))?;
        config.path = Some(path);
        Ok(config)
    }

    pub fn cache_dir() -> PathBuf {
        Self::xdg_dir(
            "XDG_CACHE_HOME",
            ".cache",
            "Unable to determine cache directory",
        )
    }

    pub fn load() -> Result<Self> {
        Self::load_from(&Self::config_path())
    }

    pub fn save(&self) -> Result<()> {
        let path = self.path.clone().unwrap_or_else(Self::config_path);
        if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("creating config dir {}", dir.display()))?;
        }
        let contents = toml::to_string_pretty(self).context("serializing config")?;
        write_private_file(&path, contents.as_bytes())
            .with_context(|| format!("writing config to {}", path.display()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = Config::default();
        assert_eq!(config.proxy.bind, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(config.proxy.port, 1080);
        assert_eq!(config.relay.update_interval_hours, 1);
        assert!(!config.tunnel.daita);
        assert!(!config.tunnel.multihop);
        assert_eq!(config.tunnel.obfuscation, ObfuscationMode::Auto);
        assert!(!config.tunnel.quantum_resistant);
        assert!(config.account.account_number.is_none());
    }

    #[test]
    fn test_roundtrip_serialization() {
        let original = Config::default();
        let serialized = toml::to_string_pretty(&original).expect("serialize");
        let deserialized: Config = toml::from_str(&serialized).expect("deserialize");
        assert_eq!(original, deserialized);
    }

    #[test]
    fn custom_path_is_preserved_when_saving() {
        let path = std::env::temp_dir().join(format!(
            "mullvad-proxy-config-custom-{}.toml",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);

        let mut config = Config::load_from(&path).expect("load custom config");
        config.tunnel.country = "se".to_string();
        config.save().expect("save custom config");

        let saved = Config::load_from(&path).expect("reload custom config");
        assert_eq!(saved.tunnel.country, "se");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_partial_toml_uses_defaults() {
        let partial = r#"
[proxy]
port = 9050
"#;
        let config: Config = toml::from_str(partial).expect("parse partial toml");
        assert_eq!(config.proxy.port, 9050);
        assert_eq!(config.proxy.bind, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(config.relay.update_interval_hours, 1);
        assert!(!config.tunnel.daita);
        assert!(!config.tunnel.multihop);
        assert_eq!(config.tunnel.obfuscation, ObfuscationMode::Auto);
        assert!(!config.tunnel.quantum_resistant);
        assert!(config.account.account_number.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn private_file_is_owner_only_even_when_overwritten() {
        use std::os::unix::fs::PermissionsExt;

        let path = std::env::temp_dir().join(format!(
            "mullvad-proxy-config-permissions-{}",
            std::process::id()
        ));
        std::fs::write(&path, b"old").expect("create test file");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("set permissive mode");

        write_private_file(&path, b"secret").expect("write private file");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::read(&path).expect("read file"), b"secret");
        let _ = std::fs::remove_file(path);
    }
}
