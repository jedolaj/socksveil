use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

pub(crate) fn write_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    // As root we may be writing inside a user's home, where a planted symlink could
    // redirect the write. Ordinary users may symlink their own config.
    #[cfg(unix)]
    let follow_symlinks = unsafe { libc::geteuid() } != 0;
    #[cfg(not(unix))]
    let follow_symlinks = true;
    write_private(path, contents, follow_symlinks)
}

fn write_private(path: &Path, contents: &[u8], follow_symlinks: bool) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(if follow_symlinks { 0 } else { libc::O_NOFOLLOW })
            .open(path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        file.write_all(contents)?;
    }
    #[cfg(not(unix))]
    {
        let _ = follow_symlinks;
        std::fs::write(path, contents)?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    #[default]
    Mullvad,
    Obscura,
}

impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Provider::Mullvad => write!(f, "mullvad"),
            Provider::Obscura => write!(f, "obscura"),
        }
    }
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
    /// Obscura account number, stored without spaces or dashes.
    #[serde(default)]
    pub obscura_account_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct InstanceConfig {
    /// Path to the local credentials for this Mullvad device.
    pub device_file: Option<PathBuf>,
    /// Directory containing the IPC socket for this proxy instance.
    pub runtime_dir: Option<PathBuf>,
    /// Linux policy-routing table used by kernel-backed tunnels.
    pub routing_table: Option<u32>,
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
    #[serde(default)]
    pub interface_name: Option<String>,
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
            interface_name: None,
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
    pub provider: Provider,
    #[serde(default)]
    pub account: AccountConfig,
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub tunnel: TunnelSettings,
    #[serde(default)]
    pub relay: RelayConfig,
    #[serde(default)]
    pub instance: InstanceConfig,
    #[serde(skip)]
    path: Option<PathBuf>,
}

impl Config {
    fn xdg_dir(env_var: &str, home_dir: &str, missing_message: &str) -> PathBuf {
        if let Some(path) = std::env::var_os(env_var)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
        {
            return path.join("socksveil");
        }
        if let Some(home) = dirs::home_dir() {
            return home.join(home_dir).join("socksveil");
        }
        tracing::warn!("{missing_message}; falling back to temporary directory");
        std::env::temp_dir().join("socksveil")
    }

    pub fn config_dir() -> PathBuf {
        Self::xdg_dir(
            "XDG_CONFIG_HOME",
            ".config",
            "Unable to determine config directory",
        )
    }

    /// Moves settings and keys saved under the project's former name.
    pub fn migrate_legacy_dir() {
        let new = Self::config_dir();
        let old = new.with_file_name("mullvad-proxy");
        if new.exists() || !old.is_dir() {
            return;
        }
        match std::fs::rename(&old, &new) {
            Ok(()) => eprintln!("Moved settings from {} to {}", old.display(), new.display()),
            Err(error) => eprintln!("Could not move {}: {error}", old.display()),
        }
    }

    pub fn config_path() -> PathBuf {
        Self::config_dir().join("config.toml")
    }

    fn absolute_path(path: &Path) -> PathBuf {
        let joined = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|dir| dir.join(path))
                .unwrap_or_else(|_| path.to_path_buf())
        };
        // Drops `.` segments, so `./work.toml` and `work.toml` are the same instance.
        joined.components().collect()
    }

    fn uses_default_path(&self) -> bool {
        let path = self
            .path
            .as_deref()
            .map(Self::absolute_path)
            .unwrap_or_else(Self::config_path);
        Self::absolute_path(&path) == Self::absolute_path(&Self::config_path())
    }

    fn instance_key(&self) -> Option<String> {
        if self.uses_default_path()
            && self.instance.device_file.is_none()
            && self.instance.runtime_dir.is_none()
        {
            return None;
        }
        let path = self.path.clone().unwrap_or_else(Self::config_path);
        let mut key_source = Self::absolute_path(&path).to_string_lossy().into_owned();
        if let Some(device_file) = &self.instance.device_file {
            key_source.push('\0');
            key_source
                .push_str(&Self::absolute_path(&self.resolve_path(device_file)).to_string_lossy());
        }
        if let Some(runtime_dir) = &self.instance.runtime_dir {
            key_source.push('\0');
            key_source
                .push_str(&Self::absolute_path(&self.resolve_path(runtime_dir)).to_string_lossy());
        }
        // FNV-1a: stable across builds and short enough for a Unix socket path.
        let hash = key_source
            .bytes()
            .fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
                (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
            });
        Some(format!("{hash:016x}"))
    }

    fn resolve_path(&self, path: &Path) -> PathBuf {
        let text = path.to_string_lossy();
        if (text == "~" || text.starts_with("~/"))
            && let Some(home) = dirs::home_dir()
        {
            return if text == "~" {
                home
            } else {
                home.join(text.trim_start_matches("~/"))
            };
        }
        if path.is_absolute() {
            return path.to_path_buf();
        }
        if let Some(config_path) = &self.path
            && let Some(parent) = config_path.parent()
        {
            return parent.join(path);
        }
        Self::absolute_path(path)
    }

    pub fn device_path(&self) -> PathBuf {
        self.instance
            .device_file
            .as_deref()
            .map(|path| self.resolve_path(path))
            .unwrap_or_else(|| Self::config_dir().join("device.json"))
    }

    pub fn obscura_key_path(&self) -> PathBuf {
        self.device_path().with_file_name("obscura-key.json")
    }

    /// Gives each custom config its own process control socket and log file.
    pub fn instance_runtime_dir(&self) -> Option<PathBuf> {
        self.instance
            .runtime_dir
            .as_deref()
            .map(|path| self.resolve_path(path))
            .or_else(|| {
                self.instance_key()
                    .map(|key| Self::cache_dir().join("instances").join(key).join("run"))
            })
    }

    pub fn instance_cache_dir(&self) -> PathBuf {
        self.instance_key()
            .map(|key| Self::cache_dir().join("instances").join(key))
            .unwrap_or_else(Self::cache_dir)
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
        assert!(config.account.obscura_account_id.is_none());
        assert_eq!(config.provider, Provider::Mullvad);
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
            "socksveil-config-custom-{}.toml",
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
    fn custom_configs_have_distinct_instance_paths() {
        let first = Config::load_from(Path::new("./socksveil-first.toml"))
            .expect("load first custom config");
        let second = Config::load_from(Path::new("./socksveil-second.toml"))
            .expect("load second custom config");

        assert_ne!(first.instance_runtime_dir(), second.instance_runtime_dir());
        assert_ne!(first.instance_cache_dir(), second.instance_cache_dir());
        assert_eq!(
            first.device_path(),
            Config::config_dir().join("device.json")
        );
    }

    #[test]
    fn instance_paths_are_short_and_ignore_path_spelling() {
        let dotted = Config::load_from(Path::new("./some/deeply/nested/profile/work.toml"))
            .expect("load dotted path");
        let plain = Config::load_from(Path::new("some/deeply/nested/profile/work.toml"))
            .expect("load plain path");

        assert_eq!(dotted.instance_cache_dir(), plain.instance_cache_dir());
        let key = dotted.instance_cache_dir();
        assert_eq!(key.file_name().map(|name| name.len()), Some(16));
    }

    #[cfg(unix)]
    #[test]
    fn private_file_can_refuse_to_follow_a_symlink() {
        let dir = std::env::temp_dir().join(format!("nofollow-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create test dir");
        let target = dir.join("target");
        let link = dir.join("link");
        std::fs::write(&target, b"keep").expect("create target");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");

        assert!(write_private(&link, b"overwritten", false).is_err());
        assert_eq!(std::fs::read(&target).expect("read target"), b"keep");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn device_file_is_resolved_relative_to_config() {
        let config_path = Path::new("./profiles/se.toml");
        let mut config = Config::load_from(config_path).expect("load custom config");
        config.instance.device_file = Some(PathBuf::from("device.json"));

        assert_eq!(
            config.device_path(),
            PathBuf::from("./profiles/device.json")
        );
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
        assert!(config.account.obscura_account_id.is_none());
        assert_eq!(config.provider, Provider::Mullvad);
    }

    #[cfg(unix)]
    #[test]
    fn private_file_is_owner_only_even_when_overwritten() {
        use std::os::unix::fs::PermissionsExt;

        let path = std::env::temp_dir().join(format!(
            "socksveil-config-permissions-{}",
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
