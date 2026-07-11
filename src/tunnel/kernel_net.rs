use anyhow::{Context, Result, bail};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::time::timeout;

use super::wireguard::{build_dns_query, parse_dns_response, rand};
use super::{TunnelStream, TunnelUdpSocket};

pub(crate) async fn tcp_connect(
    tunnel_ip: Ipv4Addr,
    addr: SocketAddr,
    backend_label: &str,
) -> Result<TunnelStream> {
    let socket = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };

    let bind_addr: SocketAddr = (tunnel_ip, 0).into();
    socket
        .bind(bind_addr)
        .with_context(|| format!("failed to bind TCP socket to {bind_addr}"))?;

    let stream = socket
        .connect(addr)
        .await
        .with_context(|| format!("TCP connect to {addr} via {backend_label} failed"))?;

    tracing::debug!("TCP connected to {addr} via {backend_label}");
    Ok(TunnelStream::Kernel(stream))
}

pub(crate) async fn udp_bind(
    tunnel_ip: Ipv4Addr,
    local_port: Option<u16>,
    backend_label: &str,
) -> Result<TunnelUdpSocket> {
    let port = local_port.unwrap_or(0);
    let bind_addr: SocketAddr = (tunnel_ip, port).into();
    let socket = tokio::net::UdpSocket::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind UDP socket to {bind_addr}"))?;

    tracing::debug!("UDP bound to {} via {backend_label}", socket.local_addr()?);
    Ok(TunnelUdpSocket::Kernel(socket))
}

pub(crate) async fn dns_resolve(
    tunnel_ip: Ipv4Addr,
    dns_server: SocketAddr,
    hostname: &str,
    backend_label: &str,
) -> Result<IpAddr> {
    tracing::debug!("dns_resolve ({backend_label}): resolving {hostname} via {dns_server}");

    let query_id: u16 = rand::random();
    let query = build_dns_query(query_id, hostname).context("invalid DNS hostname")?;

    let bind_addr: SocketAddr = (tunnel_ip, 0).into();
    let socket = tokio::net::UdpSocket::bind(bind_addr)
        .await
        .context("failed to bind DNS UDP socket")?;

    socket
        .send_to(&query, dns_server)
        .await
        .context("failed to send DNS query")?;

    let mut buf = [0u8; 512];
    let result = timeout(Duration::from_secs(5), socket.recv_from(&mut buf)).await;

    match result {
        Ok(Ok((len, _src))) => parse_dns_response(query_id, &buf[..len]),
        Ok(Err(e)) => bail!("DNS recv error: {e}"),
        Err(_) => bail!("DNS query timed out after 5s"),
    }
}
