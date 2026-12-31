use super::{Daemon, state::TunnelState};
use crate::account::DeviceData;
use crate::config::{ObfuscationMode, TunnelMode};
use crate::relay::{RelayInfo, RelayList};
use crate::tunnel::{SharedTunnel, TunnelBackend, TunnelConfig};
use chrono::Utc;
use std::net::Ipv4Addr;
use std::sync::Arc;

impl Daemon {
    fn relay_wg_endpoint(ipv4: Ipv4Addr) -> std::net::SocketAddr {
        std::net::SocketAddr::new(ipv4.into(), crate::tunnel::WIREGUARD_RELAY_PORT)
    }

    pub(super) async fn disconnect_tunnel(tunnel: &SharedTunnel, context: &str) {
        tracing::info!("Disconnecting {context}");
        if let Some(backend) = tunnel.write().await.take() {
            if let Err(e) = backend.disconnect().await {
                tracing::warn!("Error disconnecting {context}: {e}");
            } else {
                tracing::info!("{context} disconnected");
            }
        } else {
            tracing::debug!("No {context} to disconnect");
        }
    }

    pub(super) async fn store_connected_tunnel(
        &self,
        tunnel: &SharedTunnel,
        device: Option<&DeviceData>,
        relay_list: Option<&RelayList>,
    ) -> bool {
        match (device, relay_list) {
            (Some(device), Some(relay_list)) => {
                if let Some(backend) = self.connect_tunnel(device, relay_list).await {
                    *tunnel.write().await = Some(backend);
                    tracing::info!("Tunnel connected and stored");
                    true
                } else {
                    tracing::warn!("Tunnel connection failed");
                    self.state.set(TunnelState::Disconnected);
                    false
                }
            }
            (None, Some(_)) => {
                tracing::warn!("No device registered - running without tunnel");
                self.state.set(TunnelState::Disconnected);
                false
            }
            (_, None) => {
                tracing::warn!("No relay list available for reconnect");
                self.state.set(TunnelState::Disconnected);
                false
            }
        }
    }

    pub(super) async fn wait_for_initial_relay_list(
        relay_rx: &mut tokio::sync::watch::Receiver<Option<RelayList>>,
    ) -> Option<RelayList> {
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            loop {
                if let Some(list) = relay_rx.borrow().clone() {
                    return Some(list);
                }
                if relay_rx.changed().await.is_err() {
                    return None;
                }
            }
        })
        .await
        .ok()
        .flatten()
    }

    pub(super) async fn reconnect_tunnel(
        &self,
        tunnel: &SharedTunnel,
        device: Option<&DeviceData>,
        relay_list: Option<&RelayList>,
    ) -> bool {
        tracing::info!("Reconnect requested");
        self.state.set(TunnelState::Reconnecting);
        Self::disconnect_tunnel(tunnel, "old tunnel").await;
        let connected = self
            .store_connected_tunnel(tunnel, device, relay_list)
            .await;
        tracing::info!("Reconnect complete");
        connected
    }

    /// No tunnel, or one that knows it has stopped carrying traffic.
    pub(super) async fn tunnel_is_dead(tunnel: &SharedTunnel) -> bool {
        tunnel
            .read()
            .await
            .as_ref()
            .is_none_or(|backend| !backend.is_alive())
    }

    pub(super) async fn tunnel_is_healthy(tunnel: &SharedTunnel) -> bool {
        let backend = tunnel.read().await.clone();
        let Some(backend) = backend else {
            return false;
        };
        matches!(
            tokio::time::timeout(std::time::Duration::from_secs(10), backend.health_check()).await,
            Ok(Ok(_))
        )
    }

    fn set_connected_state(&self, relay: &RelayInfo, country: String, city: String) {
        self.state.set(TunnelState::Connected {
            hostname: relay.hostname.clone(),
            ip: std::net::IpAddr::V4(relay.ipv4),
            country,
            city,
            since: Utc::now(),
        });
    }

    async fn connect_backend(
        tunnel_mode: TunnelMode,
        tunnel_config: TunnelConfig,
    ) -> anyhow::Result<Arc<dyn TunnelBackend>> {
        match tunnel_mode {
            TunnelMode::Tun => crate::tunnel::tun_device::TunTunnel::connect(tunnel_config)
                .await
                .map(|tun| Arc::new(tun) as Arc<dyn TunnelBackend>)
                .map_err(|e| {
                    anyhow::anyhow!(
                        "TUN tunnel failed: {e}. \
                         Hint: TUN mode requires root - run with sudo. \
                         Or switch to userspace: socksveil set tunnel-mode userspace"
                    )
                }),
            TunnelMode::KernelWg => {
                crate::tunnel::kernel_wg::KernelWgTunnel::connect(tunnel_config)
                    .await
                    .map(|kwg| Arc::new(kwg) as Arc<dyn TunnelBackend>)
                    .map_err(|e| {
                        anyhow::anyhow!(
                            "Kernel WireGuard tunnel failed: {e}. \
                             Hint: kernel-wg requires root + wireguard-tools (wg). \
                             On macOS: brew install wireguard-tools wireguard-go. \
                             Or switch to: socksveil set tunnel-mode tun"
                        )
                    })
            }
            TunnelMode::Userspace => crate::tunnel::wireguard::WgTunnel::connect(tunnel_config)
                .await
                .map(|wg| {
                    Arc::new(crate::tunnel::userspace::UserspaceTunnel(wg))
                        as Arc<dyn TunnelBackend>
                })
                .map_err(|e| anyhow::anyhow!("Failed to connect tunnel: {e}")),
        }
    }

    async fn connect_tunnel(
        &self,
        device: &DeviceData,
        relay_list: &RelayList,
    ) -> Option<Arc<dyn TunnelBackend>> {
        let config = self.config.read().await;

        let exit_mode = if config.tunnel.multihop {
            ObfuscationMode::Off
        } else {
            config.tunnel.obfuscation.clone()
        };

        let relay = relay_list.find_relay_for_mode(
            &exit_mode,
            &config.tunnel.country,
            &config.tunnel.city,
            config.tunnel.daita,
        );

        let r = match relay {
            Some(r) => r.clone(),
            None => {
                let country = &config.tunnel.country;
                let city = &config.tunnel.city;
                if country.is_empty() {
                    tracing::warn!("No country configured. Run: socksveil set country <code>");
                } else {
                    tracing::warn!(
                        "No relay found for country={country} city={city} obfuscation={}",
                        config.tunnel.obfuscation
                    );
                }
                return None;
            }
        };

        tracing::info!(
            "Selected relay: {} ({}) lwo={} quic={} ss_extra={}",
            r.hostname,
            r.ipv4,
            r.lwo,
            r.quic.is_some(),
            r.shadowsocks_extra_addr_in.len()
        );
        self.state.set(TunnelState::Connecting);

        let peer_endpoint = Self::relay_wg_endpoint(r.ipv4);

        let (multihop_entry_endpoint, multihop_entry_public_key, transport_relay) =
            if config.tunnel.multihop && !config.tunnel.multihop_entry_country.is_empty() {
                let entry_relay = relay_list.find_relay_for_mode(
                    &config.tunnel.obfuscation,
                    &config.tunnel.multihop_entry_country,
                    "",
                    config.tunnel.daita,
                );
                match entry_relay {
                    Some(entry) => {
                        let entry_ep = Self::relay_wg_endpoint(entry.ipv4);
                        tracing::info!("Multihop entry relay: {} ({})", entry.hostname, entry.ipv4);
                        (Some(entry_ep), Some(entry.public_key.clone()), entry)
                    }
                    None => {
                        tracing::warn!(
                            "No entry relay found for multihop country={}",
                            config.tunnel.multihop_entry_country
                        );
                        (None, None, &r)
                    }
                }
            } else {
                (None, None, &r)
            };

        let tunnel_config = TunnelConfig {
            private_key: device.private_key.clone(),
            peer_public_key: r.public_key.clone(),
            peer_endpoint,
            tunnel_ipv4: device.ipv4_address.ip(),
            daita: config.tunnel.daita,
            multihop: config.tunnel.multihop,
            multihop_entry_endpoint,
            multihop_entry_public_key,
            obfuscation: config.tunnel.obfuscation.clone(),
            quantum_resistant: config.tunnel.quantum_resistant,
            shadowsocks_extra_addr_in: transport_relay.shadowsocks_extra_addr_in.clone(),
            quic_config: transport_relay.quic.clone(),
            lwo: transport_relay.lwo,
            shadowsocks_port_ranges: relay_list.shadowsocks_port_ranges.clone(),
            udp2tcp_ports: relay_list.udp2tcp_ports.clone(),
            interface_name: config.tunnel.interface_name.clone(),
            routing_table: config.instance.routing_table,
        };
        let country = config.tunnel.country.clone();
        let city = config.tunnel.city.clone();
        let tunnel_mode = config.tunnel.tunnel_mode.clone();
        drop(config);

        match Self::connect_backend(tunnel_mode.clone(), tunnel_config).await {
            Ok(backend) => {
                self.set_connected_state(&r, country, city);
                let mode_label = match tunnel_mode {
                    TunnelMode::Tun => "TUN device",
                    TunnelMode::KernelWg => "kernel WireGuard",
                    TunnelMode::Userspace => "userspace",
                };
                tracing::info!("Tunnel connected to {} ({mode_label})", r.hostname);
                Some(backend)
            }
            Err(e) => {
                tracing::error!("{e}");
                self.state.set(TunnelState::Disconnected);
                None
            }
        }
    }
}
