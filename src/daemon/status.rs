use super::{Daemon, state::TunnelState};
use crate::config::{Config, Provider, TunnelMode};
use crate::ipc::protocol::{ConnectedInfo, ConnectionState, StatusInfo};
use chrono::Utc;

impl Daemon {
    fn status_from_config(config: &Config, state: ConnectionState) -> StatusInfo {
        StatusInfo {
            state,
            connected: None,
            proxy_port: config.proxy.port,
            proxy_bind: config.proxy.bind,
            daita_enabled: config.tunnel.daita,
            multihop_enabled: config.tunnel.multihop,
            obfuscation: config.tunnel.obfuscation.clone(),
            quantum_resistant: config.tunnel.quantum_resistant,
            tunnel_mode: if config.provider == Provider::Obscura {
                TunnelMode::Tun
            } else {
                config.tunnel.tunnel_mode.clone()
            },
            provider: config.provider.clone(),
        }
    }

    pub(super) fn status_info(config: &Config, tunnel_state: &TunnelState) -> StatusInfo {
        match tunnel_state {
            TunnelState::Connected {
                hostname,
                ip,
                country,
                city,
                since,
            } => {
                let uptime_secs = Utc::now()
                    .signed_duration_since(*since)
                    .num_seconds()
                    .max(0) as u64;
                StatusInfo {
                    connected: Some(ConnectedInfo {
                        server_hostname: hostname.clone(),
                        server_ip: *ip,
                        country: country.clone(),
                        city: city.clone(),
                        uptime_secs,
                    }),
                    ..Self::status_from_config(config, ConnectionState::Connected)
                }
            }
            TunnelState::Disconnected => {
                Self::status_from_config(config, ConnectionState::Disconnected)
            }
            TunnelState::Connecting => {
                Self::status_from_config(config, ConnectionState::Connecting)
            }
            TunnelState::Reconnecting => {
                Self::status_from_config(config, ConnectionState::Reconnecting)
            }
        }
    }
}
