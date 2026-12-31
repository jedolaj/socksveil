pub mod backend;
pub(crate) mod kernel_net;
pub mod kernel_wg;
pub(crate) mod platform;
pub mod tun_device;
pub mod userspace;
pub mod wireguard;

use crate::config::{ObfuscationMode, TunnelMode};
use crate::relay::RelayQuicConfig;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use talpid_types::net::wireguard::{PrivateKey, PublicKey};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use wireguard::{VirtualTcpStream, VirtualUdpSocket};

pub const MULLVAD_DNS_SERVER: Ipv4Addr = Ipv4Addr::new(10, 64, 0, 1);
pub const WIREGUARD_RELAY_PORT: u16 = 51820;
pub const WIREGUARD_TUNNEL_MTU: u16 = 1420;
pub const EPHEMERAL_PORT_START: u16 = 49152;
pub const DEFAULT_OBFUSCATION_PORT: u16 = 443;

pub fn tunnel_mode_requires_root(mode: &TunnelMode) -> bool {
    matches!(mode, TunnelMode::Tun | TunnelMode::KernelWg)
}

pub fn have_root_privileges() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

pub fn validate_tunnel_mode_privileges(mode: &TunnelMode) -> std::result::Result<(), String> {
    if tunnel_mode_requires_root(mode) && !have_root_privileges() {
        return Err(format!(
            "Tunnel mode '{mode}' requires root. Run: sudo socksveil start"
        ));
    }
    Ok(())
}

pub use backend::{COPY_BUF_SIZE, SharedTunnel, TunnelBackend, TunnelError};

#[derive(Debug, Clone)]
pub struct TunnelConfig {
    pub private_key: PrivateKey,
    pub peer_public_key: PublicKey,
    pub peer_endpoint: SocketAddr,
    pub tunnel_ipv4: Ipv4Addr,
    pub daita: bool,
    pub multihop: bool,
    pub multihop_entry_endpoint: Option<SocketAddr>,
    pub multihop_entry_public_key: Option<PublicKey>,
    pub obfuscation: ObfuscationMode,
    pub quantum_resistant: bool,
    pub shadowsocks_extra_addr_in: Vec<std::net::IpAddr>,
    pub quic_config: Option<RelayQuicConfig>,
    pub lwo: bool,
    pub shadowsocks_port_ranges: Vec<(u16, u16)>,
    pub udp2tcp_ports: Vec<u16>,
    pub interface_name: Option<String>,
    pub routing_table: Option<u32>,
}

pub enum TunnelStream {
    Userspace(VirtualTcpStream),
    Kernel(tokio::net::TcpStream),
}

// Both variants are Unpin.
impl Unpin for TunnelStream {}

impl AsyncRead for TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            TunnelStream::Userspace(s) => Pin::new(s).poll_read(cx, buf),
            TunnelStream::Kernel(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            TunnelStream::Userspace(s) => Pin::new(s).poll_write(cx, buf),
            TunnelStream::Kernel(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            TunnelStream::Userspace(s) => Pin::new(s).poll_flush(cx),
            TunnelStream::Kernel(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            TunnelStream::Userspace(s) => Pin::new(s).poll_shutdown(cx),
            TunnelStream::Kernel(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

pub enum TunnelUdpSocket {
    Userspace(VirtualUdpSocket),
    Kernel(tokio::net::UdpSocket),
}

impl TunnelUdpSocket {
    pub async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
        match self {
            TunnelUdpSocket::Userspace(s) => s.send_to(buf, addr).await,
            TunnelUdpSocket::Kernel(s) => s.send_to(buf, addr).await,
        }
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        match self {
            TunnelUdpSocket::Userspace(s) => s.recv_from(buf).await,
            TunnelUdpSocket::Kernel(s) => s.recv_from(buf).await,
        }
    }
}
