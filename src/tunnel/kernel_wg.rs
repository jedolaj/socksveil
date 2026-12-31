#[path = "kernel_wg/system.rs"]
mod system;

use anyhow::Result;
use async_trait::async_trait;
use std::net::{Ipv4Addr, SocketAddr};

use super::backend::{TunnelBackend, TunnelError, TunnelResult};
use super::kernel_net;
use super::platform::{base64_encode, setup_interface_routes, teardown_interface_routes};
use super::wireguard::bootstrap as wg_bootstrap;
use super::{TunnelConfig, TunnelStream, TunnelUdpSocket};
use crate::config::ObfuscationMode;
use system::{create_wg_interface, destroy_wg_interface};

pub struct KernelWgTunnel {
    iface_name: String,
    backend_label: String,
    tunnel_ipv4: Ipv4Addr,
    wg_endpoint: SocketAddr,
    routing_table: Option<u32>,
    dns_server: Ipv4Addr,
}

impl KernelWgTunnel {
    pub async fn connect(config: TunnelConfig) -> Result<Self> {
        tracing::info!(
            "Connecting WireGuard tunnel to {} (kernel WireGuard mode) pq={}",
            config.peer_endpoint,
            config.quantum_resistant,
        );

        if !matches!(
            config.obfuscation,
            ObfuscationMode::Off | ObfuscationMode::Auto
        ) {
            tracing::warn!(
                "Kernel WireGuard does not support obfuscation ({}). \
                 The kernel sends standard WireGuard UDP directly -- obfuscation \
                 modes require intercepting WireGuard traffic, which is not possible \
                 in this mode. Continuing without obfuscation.",
                config.obfuscation,
            );
        } else if matches!(config.obfuscation, ObfuscationMode::Auto) {
            tracing::info!(
                "Obfuscation mode is Auto, but kernel WireGuard does not support \
                 obfuscation. Proceeding with direct WireGuard UDP."
            );
        }

        if config.multihop {
            tracing::warn!(
                "Kernel WireGuard supports only a single peer. Multihop (entry + exit) \
                 is not supported in this mode. Continuing with single-hop to the exit relay."
            );
        }

        if config.daita {
            tracing::warn!(
                "DAITA (Defense Against AI-Guided Traffic Analysis) requires gotatun's \
                 special feature and is not available with kernel WireGuard. \
                 Continuing without DAITA."
            );
        }

        let wg_bootstrap::KeyMaterial {
            wg_private_key,
            peer_key_arr,
            preshared_key,
            ..
        } = wg_bootstrap::derive_key_material(&config).await?;

        let private_key_b64 = base64_encode(wg_private_key.to_bytes());
        let peer_pubkey_b64 = base64_encode(peer_key_arr);

        let tunnel_ipv4: Ipv4Addr = config.tunnel_ipv4;

        let peer_endpoint = config.peer_endpoint;

        let iface_name = create_wg_interface(
            &private_key_b64,
            &peer_pubkey_b64,
            peer_endpoint,
            tunnel_ipv4,
            preshared_key.as_ref(),
            config.interface_name.as_deref(),
        )
        .await?;

        tracing::info!(
            "Kernel WireGuard interface {iface_name} configured with IP {tunnel_ipv4}/32"
        );

        if let Err(e) = setup_interface_routes(
            &iface_name,
            tunnel_ipv4,
            peer_endpoint,
            config.routing_table,
        )
        .await
        {
            tracing::warn!(
                "Failed to set up routes for {iface_name}: {e}. \
                 Proxy may need manual route configuration."
            );
        }

        tracing::info!(
            "Kernel WireGuard tunnel setup complete to {} via {iface_name} with IP {tunnel_ipv4} [pq={}]",
            peer_endpoint,
            config.quantum_resistant,
        );

        let backend_label = format!("kernel WG ({iface_name})");
        let tunnel = Self {
            iface_name,
            backend_label,
            tunnel_ipv4,
            wg_endpoint: peer_endpoint,
            routing_table: config.routing_table,
            dns_server: crate::tunnel::MULLVAD_DNS_SERVER,
        };

        wg_bootstrap::verify_default_handshake(
            "Possible causes: relay not responding, key mismatch, or wg tool misconfiguration.",
            tunnel.dns_resolve("mullvad.net"),
        )
        .await;

        Ok(tunnel)
    }
}

#[async_trait]
impl TunnelBackend for KernelWgTunnel {
    async fn tcp_connect(&self, addr: SocketAddr) -> TunnelResult<TunnelStream> {
        kernel_net::tcp_connect(
            self.tunnel_ipv4,
            addr,
            &self.backend_label,
            Some(&self.iface_name),
        )
        .await
        .map_err(TunnelError::classify_tcp)
    }

    async fn udp_bind(&self, local_port: Option<u16>) -> TunnelResult<TunnelUdpSocket> {
        Ok(kernel_net::udp_bind(
            self.tunnel_ipv4,
            local_port,
            &self.backend_label,
            Some(&self.iface_name),
        )
        .await?)
    }

    async fn dns_resolve(&self, hostname: &str) -> TunnelResult<std::net::IpAddr> {
        let dns_server: SocketAddr = (self.dns_server, 53).into();
        Ok(kernel_net::dns_resolve(
            self.tunnel_ipv4,
            dns_server,
            hostname,
            &self.backend_label,
            Some(&self.iface_name),
        )
        .await?)
    }

    async fn disconnect(&self) -> TunnelResult<()> {
        tracing::info!(
            "Kernel WG tunnel disconnect: tearing down routes for {}",
            self.iface_name,
        );

        if let Err(e) = teardown_interface_routes(
            &self.iface_name,
            self.tunnel_ipv4,
            self.wg_endpoint,
            self.routing_table,
        )
        .await
        {
            tracing::warn!("Failed to tear down routes: {e}");
        }

        tracing::info!(
            "Kernel WG tunnel disconnect: destroying interface {}",
            self.iface_name,
        );

        if let Err(e) = destroy_wg_interface(&self.iface_name).await {
            tracing::warn!("Failed to destroy WG interface {}: {e}", self.iface_name);
        }

        tracing::info!("Kernel WireGuard tunnel disconnected");
        Ok(())
    }
}
