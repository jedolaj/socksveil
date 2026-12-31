use anyhow::{Context, Result, bail};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::time::timeout;

use super::wireguard::{build_dns_query, parse_dns_response, rand};
use super::{TunnelStream, TunnelUdpSocket};

#[cfg(unix)]
fn bind_socket_to_interface<T: std::os::fd::AsRawFd>(
    socket: &T,
    interface_name: Option<&str>,
    ipv6: bool,
) -> anyhow::Result<()> {
    let Some(interface_name) = interface_name else {
        return Ok(());
    };
    let interface_name =
        std::ffi::CString::new(interface_name).context("interface name contains a NUL byte")?;
    let fd = socket.as_raw_fd();
    // Linux binds by device name, so the address family only matters on macOS.
    #[cfg(target_os = "linux")]
    let _ = ipv6;

    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            interface_name.as_ptr().cast(),
            interface_name.as_bytes_with_nul().len() as libc::socklen_t,
        )
    };

    #[cfg(target_os = "macos")]
    let result = {
        let index = unsafe { libc::if_nametoindex(interface_name.as_ptr()) };
        if index == 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("interface {interface_name:?} was not found"));
        }
        let level = if ipv6 {
            libc::IPPROTO_IPV6
        } else {
            libc::IPPROTO_IP
        };
        let option = if ipv6 {
            libc::IPV6_BOUND_IF
        } else {
            libc::IP_BOUND_IF
        };
        unsafe {
            libc::setsockopt(
                fd,
                level,
                option,
                (&index as *const libc::c_uint).cast(),
                std::mem::size_of_val(&index) as libc::socklen_t,
            )
        }
    };

    if result != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("failed to bind socket to interface {interface_name:?}"));
    }
    Ok(())
}

#[cfg(not(unix))]
fn bind_socket_to_interface<T>(
    _socket: &T,
    _interface_name: Option<&str>,
    _ipv6: bool,
) -> anyhow::Result<()> {
    Ok(())
}

pub(crate) async fn tcp_connect(
    tunnel_ip: Ipv4Addr,
    addr: SocketAddr,
    backend_label: &str,
    interface_name: Option<&str>,
) -> Result<TunnelStream> {
    let socket = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };

    bind_socket_to_interface(&socket, interface_name, addr.is_ipv6())?;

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
    interface_name: Option<&str>,
) -> Result<TunnelUdpSocket> {
    let port = local_port.unwrap_or(0);
    let bind_addr: SocketAddr = (tunnel_ip, port).into();
    let socket = tokio::net::UdpSocket::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind UDP socket to {bind_addr}"))?;
    bind_socket_to_interface(&socket, interface_name, false)?;

    tracing::debug!("UDP bound to {} via {backend_label}", socket.local_addr()?);
    Ok(TunnelUdpSocket::Kernel(socket))
}

pub(crate) async fn dns_resolve(
    tunnel_ip: Ipv4Addr,
    dns_server: SocketAddr,
    hostname: &str,
    backend_label: &str,
    interface_name: Option<&str>,
) -> Result<IpAddr> {
    tracing::debug!("dns_resolve ({backend_label}): resolving {hostname} via {dns_server}");

    let query_id: u16 = rand::random();
    let query = build_dns_query(query_id, hostname).context("invalid DNS hostname")?;

    let bind_addr: SocketAddr = (tunnel_ip, 0).into();
    let socket = tokio::net::UdpSocket::bind(bind_addr)
        .await
        .context("failed to bind DNS UDP socket")?;
    bind_socket_to_interface(&socket, interface_name, false)
        .context("failed to bind DNS socket to tunnel interface")?;

    socket
        .connect(dns_server)
        .await
        .context("failed to set DNS server")?;
    socket
        .send(&query)
        .await
        .context("failed to send DNS query")?;

    let mut buf = [0u8; 512];
    let result = timeout(Duration::from_secs(5), socket.recv(&mut buf)).await;

    match result {
        Ok(Ok(len)) => parse_dns_response(query_id, &buf[..len]),
        Ok(Err(e)) => bail!("DNS recv error: {e}"),
        Err(_) => bail!("DNS query timed out after 5s"),
    }
}
