use async_trait::async_trait;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::sync::RwLock;

use super::{TunnelStream, TunnelUdpSocket};

pub const COPY_BUF_SIZE: usize = 64 * 1024;

/// Preserves enough detail for RFC 1928 reply codes.
#[derive(Debug, thiserror::Error)]
pub enum TunnelError {
    #[error("connection refused: {0}")]
    ConnectionRefused(String),
    #[error("host unreachable: {0}")]
    HostUnreachable(String),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

pub type TunnelResult<T> = std::result::Result<T, TunnelError>;

impl TunnelError {
    pub fn classify_tcp(e: anyhow::Error) -> Self {
        for cause in e.chain() {
            if let Some(io) = cause.downcast_ref::<std::io::Error>() {
                match io.kind() {
                    std::io::ErrorKind::ConnectionRefused => {
                        return Self::ConnectionRefused(e.to_string());
                    }
                    std::io::ErrorKind::HostUnreachable
                    | std::io::ErrorKind::NetworkUnreachable => {
                        return Self::HostUnreachable(e.to_string());
                    }
                    _ => break,
                }
            }
        }
        Self::Other(e)
    }
}

#[async_trait]
pub trait TunnelBackend: Send + Sync {
    async fn tcp_connect(&self, addr: SocketAddr) -> TunnelResult<TunnelStream>;
    async fn udp_bind(&self, local_port: Option<u16>) -> TunnelResult<TunnelUdpSocket>;
    async fn dns_resolve(&self, hostname: &str) -> TunnelResult<IpAddr>;
    /// False once the backend knows its data path has stopped.
    fn is_alive(&self) -> bool {
        true
    }
    async fn health_check(&self) -> TunnelResult<()> {
        self.dns_resolve("mullvad.net").await.map(|_| ())
    }
    async fn disconnect(&self) -> TunnelResult<()>;
}

pub type SharedTunnel = Arc<RwLock<Option<Arc<dyn TunnelBackend>>>>;
