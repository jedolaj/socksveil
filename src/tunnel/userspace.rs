use async_trait::async_trait;
use std::net::{IpAddr, SocketAddr};

use super::backend::{TunnelBackend, TunnelError, TunnelResult};
use super::wireguard::WgTunnel;
use super::{TunnelStream, TunnelUdpSocket};

pub struct UserspaceTunnel(pub WgTunnel);

#[async_trait]
impl TunnelBackend for UserspaceTunnel {
    async fn tcp_connect(&self, addr: SocketAddr) -> TunnelResult<TunnelStream> {
        self.0
            .tcp_connect(addr)
            .await
            .map(TunnelStream::Userspace)
            .map_err(TunnelError::classify_tcp)
    }

    async fn udp_bind(&self, local_port: Option<u16>) -> TunnelResult<TunnelUdpSocket> {
        Ok(TunnelUdpSocket::Userspace(
            self.0.udp_bind(local_port).await?,
        ))
    }

    async fn dns_resolve(&self, hostname: &str) -> TunnelResult<IpAddr> {
        Ok(self.0.dns_resolve(hostname).await?)
    }

    async fn health_check(&self) -> TunnelResult<()> {
        Ok(self.0.dns_probe("mullvad.net").await.map(|_| ())?)
    }

    async fn disconnect(&self) -> TunnelResult<()> {
        Ok(self.0.disconnect().await?)
    }
}
