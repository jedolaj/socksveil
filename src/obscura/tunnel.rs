use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Context;
use async_trait::async_trait;
use quinn::rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::tunnel::backend::{TunnelBackend, TunnelError, TunnelResult};
use crate::tunnel::kernel_net;
use crate::tunnel::platform::{setup_interface_routes, teardown_interface_routes};
use crate::tunnel::{TunnelStream, TunnelUdpSocket};

use super::quicwg::{QuicWgConn, QuicWgConnPacketSender, TUNNEL_MTU};

const DEFAULT_ROUTING_TABLE: u32 = 51821;

pub struct ObscuraLink {
    pub backend: Arc<dyn TunnelBackend>,
    pub exit_id: String,
    pub relay_ip: IpAddr,
    pub country: String,
    pub city: String,
}

pub struct ObscuraSession {
    pub conn: Arc<QuicWgConn>,
    pub endpoint: quinn::Endpoint,
    pub tunnel_id: String,
    pub client_ipv4: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub dns: Ipv4Addr,
    pub relay_addr: SocketAddr,
    pub interface_name: Option<String>,
    pub routing_table: u32,
}

struct ObscuraTunnel {
    tunnel_ip: Ipv4Addr,
    dns: Ipv4Addr,
    tun_name: String,
    relay_addr: SocketAddr,
    routing_table: u32,
    pumps: tokio::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
    alive: Arc<AtomicBool>,
    _endpoint: quinn::Endpoint,
    tunnel_id: String,
    account_id: String,
}

pub async fn start(
    session: ObscuraSession,
    account_id: String,
    exit_id: String,
    relay_ip: IpAddr,
    country: String,
    city: String,
) -> anyhow::Result<ObscuraLink> {
    if !crate::tunnel::have_root_privileges() {
        anyhow::bail!("Obscura uses a TUN device and needs root. Run: sudo socksveil start");
    }

    let mut tun_config = tun::Configuration::default();
    tun_config
        .address(session.client_ipv4)
        .destination(session.gateway)
        .netmask((255, 255, 255, 255))
        .mtu(TUNNEL_MTU)
        .up();

    #[cfg(target_os = "macos")]
    tun_config.tun_name(session.interface_name.as_deref().unwrap_or("utun98"));

    #[cfg(target_os = "linux")]
    {
        tun_config.tun_name(session.interface_name.as_deref().unwrap_or("obscura0"));
        tun_config.platform_config(|config| {
            config.ensure_root_privileges(true);
        });
    }

    let tun_dev = tun::create_as_async(&tun_config)
        .context("Failed to create TUN device (root/sudo required)")?;
    let tun_name =
        tun::AbstractDevice::tun_name(&*tun_dev).context("Failed to get TUN device name")?;
    tracing::info!(
        "Obscura TUN {tun_name} address {}/32 MTU {TUNNEL_MTU}",
        session.client_ipv4
    );

    if let Err(error) = setup_interface_routes(
        &tun_name,
        session.client_ipv4,
        session.relay_addr,
        Some(session.routing_table),
    )
    .await
    {
        tracing::warn!("Failed to set up Obscura TUN routes: {error}");
    }

    let (writer, reader) = tun_dev.split().context("Failed to split TUN device")?;
    let conn = session.conn;
    let sender = QuicWgConnPacketSender::new(Some(&conn));
    let alive = Arc::new(AtomicBool::new(true));
    let from_tun_alive = Arc::clone(&alive);
    let from_tun = tokio::spawn(async move {
        let mut reader = reader;
        let mut buf = vec![0u8; 2048];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => sender.send(std::iter::once(&buf[..n])),
                Err(error) => {
                    tracing::warn!("Obscura TUN read ended: {error}");
                    break;
                }
            }
        }
        from_tun_alive.store(false, Ordering::Relaxed);
    });
    let pump_conn = Arc::clone(&conn);
    let to_tun_alive = Arc::clone(&alive);
    let to_tun = tokio::spawn(async move {
        let mut writer = writer;
        loop {
            match pump_conn.receive().await {
                Ok(packet) => {
                    if let Err(error) = writer.write_all(&packet).await {
                        tracing::warn!("Obscura TUN write ended: {error}");
                        break;
                    }
                }
                Err(error) => {
                    tracing::warn!("Obscura tunnel closed: {error}");
                    break;
                }
            }
        }
        to_tun_alive.store(false, Ordering::Relaxed);
    });

    let tunnel = ObscuraTunnel {
        alive,
        tunnel_ip: session.client_ipv4,
        dns: session.dns,
        tun_name,
        relay_addr: session.relay_addr,
        routing_table: session.routing_table,
        pumps: tokio::sync::Mutex::new(vec![from_tun, to_tun]),
        _endpoint: session.endpoint,
        tunnel_id: session.tunnel_id,
        account_id,
    };
    let dns_server = SocketAddr::from((tunnel.dns, 53));
    if let Err(error) = kernel_net::dns_resolve(
        tunnel.tunnel_ip,
        dns_server,
        "example.com",
        "Obscura TUN",
        Some(&tunnel.tun_name),
    )
    .await
    {
        tunnel.disconnect().await?;
        anyhow::bail!("Obscura tunnel came up but DNS through it failed: {error}");
    }

    Ok(ObscuraLink {
        backend: Arc::new(tunnel),
        exit_id,
        relay_ip,
        country,
        city,
    })
}

pub(crate) fn certificate(bytes: Vec<u8>) -> CertificateDer<'static> {
    CertificateDer::from(bytes)
}

#[async_trait]
impl TunnelBackend for ObscuraTunnel {
    async fn tcp_connect(&self, addr: SocketAddr) -> TunnelResult<TunnelStream> {
        kernel_net::tcp_connect(self.tunnel_ip, addr, "Obscura TUN", Some(&self.tun_name))
            .await
            .map_err(TunnelError::classify_tcp)
    }

    async fn udp_bind(&self, local_port: Option<u16>) -> TunnelResult<TunnelUdpSocket> {
        Ok(kernel_net::udp_bind(
            self.tunnel_ip,
            local_port,
            "Obscura TUN",
            Some(&self.tun_name),
        )
        .await?)
    }

    async fn dns_resolve(&self, hostname: &str) -> TunnelResult<IpAddr> {
        let dns_server = SocketAddr::from((self.dns, 53));
        Ok(kernel_net::dns_resolve(
            self.tunnel_ip,
            dns_server,
            hostname,
            "Obscura TUN",
            Some(&self.tun_name),
        )
        .await?)
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    async fn health_check(&self) -> TunnelResult<()> {
        self.dns_resolve("example.com").await.map(|_| ())
    }

    async fn disconnect(&self) -> TunnelResult<()> {
        let pumps = std::mem::take(&mut *self.pumps.lock().await);
        for pump in pumps {
            pump.abort();
            let _ = pump.await;
        }
        if let Err(error) = teardown_interface_routes(
            &self.tun_name,
            self.tunnel_ip,
            self.relay_addr,
            Some(self.routing_table),
        )
        .await
        {
            tracing::warn!("Failed to tear down Obscura TUN routes: {error}");
        }
        if let Ok(client) = super::open_client(&self.account_id) {
            let id = self.tunnel_id.clone();
            if let Err(error) = client.run(obscuravpn_api::cmd::DeleteTunnel { id }).await {
                tracing::warn!("Could not delete Obscura tunnel: {error}");
            }
        }
        Ok(())
    }
}

pub fn routing_table(configured: Option<u32>) -> u32 {
    configured.unwrap_or(DEFAULT_ROUTING_TABLE)
}
