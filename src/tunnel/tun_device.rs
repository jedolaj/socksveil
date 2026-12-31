use anyhow::{Context, Result};
use async_trait::async_trait;
use bytes::BytesMut;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

use super::backend::{TunnelBackend, TunnelError, TunnelResult};
use super::kernel_net;
use super::platform::{setup_interface_routes, teardown_interface_routes};
use super::wireguard::bootstrap as wg_bootstrap;
use super::{TunnelConfig, TunnelStream, TunnelUdpSocket};

struct TunIpSend {
    writer: Arc<Mutex<tun::DeviceWriter>>,
}

impl gotatun::tun::IpSend for TunIpSend {
    async fn send(
        &mut self,
        packet: gotatun::packet::Packet<gotatun::packet::Ip>,
    ) -> std::io::Result<()> {
        let bytes: gotatun::packet::Packet<[u8]> = packet.into();
        let data = &*bytes;
        tracing::trace!(len = data.len(), "gotatun -> TUN fd: decrypted IP packet");
        let mut writer: tokio::sync::MutexGuard<'_, tun::DeviceWriter> = self.writer.lock().await;
        writer.write_all(data).await?;
        Ok(())
    }
}

struct TunIpRecv {
    reader: Arc<Mutex<tun::DeviceReader>>,
    mtu: gotatun::tun::MtuWatcher,
    read_buf: Vec<u8>,
}

impl gotatun::tun::IpRecv for TunIpRecv {
    async fn recv<'a>(
        &'a mut self,
        _pool: &mut gotatun::packet::PacketBufPool,
    ) -> std::io::Result<
        impl Iterator<Item = gotatun::packet::Packet<gotatun::packet::Ip>> + Send + 'a,
    > {
        self.read_buf.resize(1500, 0);
        let n = {
            let mut reader: tokio::sync::MutexGuard<'_, tun::DeviceReader> =
                self.reader.lock().await;
            reader.read(&mut self.read_buf).await?
        };
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "TUN device closed",
            ));
        }
        tracing::trace!(len = n, "TUN fd -> gotatun: IP packet to encrypt");
        let packet = gotatun::packet::Packet::from_bytes(BytesMut::from(&self.read_buf[..n]));
        let ip_packet = packet
            .try_into_ip()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        Ok(std::iter::once(ip_packet))
    }

    fn mtu(&self) -> gotatun::tun::MtuWatcher {
        self.mtu.clone()
    }
}

pub struct TunTunnel {
    config: TunnelConfig,
    tunnel_ip: Ipv4Addr,
    tun_name: String,
    _device: tokio::sync::Mutex<
        Option<
            gotatun::device::Device<(gotatun::udp::socket::UdpSocketFactory, TunIpSend, TunIpRecv)>,
        >,
    >,
    obfuscator_task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl TunTunnel {
    pub async fn connect(config: TunnelConfig) -> Result<Self> {
        tracing::info!(
            "Connecting WireGuard tunnel to {} (TUN device mode) obfuscation={} pq={}",
            config.peer_endpoint,
            config.obfuscation,
            config.quantum_resistant,
        );

        let wg_bootstrap::GotatunBootstrap {
            wg_private_key,
            transport:
                wg_bootstrap::TransportBootstrap {
                    effective_mode,
                    transport_endpoint,
                    wg_connect_endpoint,
                    obfuscator_task,
                },
            peer_plan,
            tunnel_ipv4,
        } = wg_bootstrap::prepare_gotatun_bootstrap(&config).await?;

        let mut tun_config = tun::Configuration::default();
        tun_config
            .address(tunnel_ipv4)
            .netmask((255, 255, 255, 0))
            .mtu(crate::tunnel::WIREGUARD_TUNNEL_MTU)
            .up();

        #[cfg(target_os = "macos")]
        tun_config.tun_name(config.interface_name.as_deref().unwrap_or("utun99"));

        #[cfg(target_os = "linux")]
        {
            tun_config.tun_name(config.interface_name.as_deref().unwrap_or("socksveil0"));
            tun_config.platform_config(|p| {
                p.ensure_root_privileges(true);
            });
        }

        let tun_dev = tun::create_as_async(&tun_config)
            .context("Failed to create TUN device (root/sudo required)")?;

        let tun_name =
            tun::AbstractDevice::tun_name(&*tun_dev).context("Failed to get TUN device name")?;
        tracing::info!(
            "TUN device created: {tun_name} with IP {tunnel_ipv4}/24, MTU {}",
            crate::tunnel::WIREGUARD_TUNNEL_MTU
        );

        let (writer, reader) = tun_dev.split().context("Failed to split TUN device")?;
        let reader = Arc::new(Mutex::new(reader));
        let writer = Arc::new(Mutex::new(writer));

        let mtu = gotatun::tun::MtuWatcher::new(crate::tunnel::WIREGUARD_TUNNEL_MTU);
        let ip_send = TunIpSend {
            writer: writer.clone(),
        };
        let ip_recv = TunIpRecv {
            reader: reader.clone(),
            mtu: mtu.clone(),
            read_buf: Vec::with_capacity(1500),
        };

        tracing::debug!(
            "Building gotatun device: UDP=default (real sockets), IP=TUN fd bridge, peer_endpoint={wg_connect_endpoint}"
        );
        let mut builder = gotatun::device::DeviceBuilder::new()
            .with_default_udp()
            .with_ip_pair(ip_send, ip_recv)
            .with_private_key(wg_private_key);

        builder = wg_bootstrap::apply_peer_plan(
            builder,
            peer_plan,
            config.multihop,
            wg_connect_endpoint,
            config.peer_endpoint,
        );

        let device = builder
            .build()
            .await
            .context("Failed to build gotatun device")?;

        if let Err(e) = setup_interface_routes(
            &tun_name,
            tunnel_ipv4,
            transport_endpoint,
            config.routing_table,
        )
        .await
        {
            tracing::warn!("Failed to set up TUN routes: {e}. Proxy may need manual route config.");
        }

        tracing::info!(
            "WireGuard TUN tunnel setup complete to {} via {} with IP {} [obfuscation={effective_mode}, pq={}]",
            config.peer_endpoint,
            wg_connect_endpoint,
            tunnel_ipv4,
            config.quantum_resistant,
        );

        let tunnel = Self {
            config,
            tunnel_ip: tunnel_ipv4,
            tun_name: tun_name.clone(),
            _device: tokio::sync::Mutex::new(Some(device)),
            obfuscator_task: tokio::sync::Mutex::new(obfuscator_task),
        };

        wg_bootstrap::verify_default_handshake(
            "Possible causes: obfuscation endpoint unreachable, relay not responding, or key mismatch.",
            tunnel.dns_resolve("mullvad.net"),
        )
        .await;

        Ok(tunnel)
    }
}

#[async_trait]
impl TunnelBackend for TunTunnel {
    async fn tcp_connect(&self, addr: SocketAddr) -> TunnelResult<TunnelStream> {
        kernel_net::tcp_connect(self.tunnel_ip, addr, "TUN (kernel)", Some(&self.tun_name))
            .await
            .map_err(TunnelError::classify_tcp)
    }

    async fn udp_bind(&self, local_port: Option<u16>) -> TunnelResult<TunnelUdpSocket> {
        Ok(kernel_net::udp_bind(
            self.tunnel_ip,
            local_port,
            "TUN (kernel)",
            Some(&self.tun_name),
        )
        .await?)
    }

    async fn dns_resolve(&self, hostname: &str) -> TunnelResult<std::net::IpAddr> {
        let dns_server: SocketAddr = (crate::tunnel::MULLVAD_DNS_SERVER, 53).into();
        Ok(kernel_net::dns_resolve(
            self.tunnel_ip,
            dns_server,
            hostname,
            "TUN",
            Some(&self.tun_name),
        )
        .await?)
    }

    async fn disconnect(&self) -> TunnelResult<()> {
        tracing::info!("TUN tunnel disconnect: tearing down routes");
        if let Err(e) = teardown_interface_routes(
            &self.tun_name,
            self.tunnel_ip,
            self.config.peer_endpoint,
            self.config.routing_table,
        )
        .await
        {
            tracing::warn!("Failed to tear down TUN routes: {e}");
        }

        let device = self._device.lock().await.take();
        if let Some(device) = device {
            tracing::info!("TUN tunnel disconnect: stopping gotatun device");
            device.stop().await;
            tracing::info!("TUN tunnel disconnect: gotatun device stopped");
        }

        let obfuscator_task = self.obfuscator_task.lock().await.take();
        if let Some(task) = obfuscator_task {
            tracing::info!("TUN tunnel disconnect: aborting obfuscator task");
            task.abort();
            let _ = task.await;
            tracing::info!("TUN tunnel disconnect: obfuscator task completed");
        }

        tracing::info!("WireGuard TUN tunnel disconnected");
        Ok(())
    }
}
