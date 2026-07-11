use anyhow::Result;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};

use super::socks5::{
    SOCKS5_REPLY_GENERAL_FAILURE, SOCKS5_REPLY_SUCCESS, TargetAddr, encode_addr, send_udp_reply,
};
use super::{TunnelUdpSocket, handle_connection_error, require_tunnel, resolve_target_via_tunnel};
use crate::tunnel::SharedTunnel;

const UDP_RELAY_BUF_SIZE: usize = 65536;

pub(super) async fn handle_udp_associate(
    stream: &mut TcpStream,
    client_addr: SocketAddr,
    tunnel: &SharedTunnel,
    _target: TargetAddr,
) -> Result<()> {
    tracing::info!("SOCKS5 UDP ASSOCIATE received from {client_addr}");

    let udp_socket = {
        let backend = require_tunnel(stream, tunnel, "UDP association").await?;

        match backend.udp_bind(None).await {
            Ok(s) => s,
            Err(e) => {
                return handle_connection_error(
                    stream,
                    SOCKS5_REPLY_GENERAL_FAILURE,
                    "Failed to bind UDP socket",
                    e,
                )
                .await;
            }
        }
    };

    let reply_ip = stream.local_addr()?.ip();
    let client_udp = match UdpSocket::bind(SocketAddr::new(reply_ip, 0)).await {
        Ok(s) => s,
        Err(e) => {
            return handle_connection_error(
                stream,
                SOCKS5_REPLY_GENERAL_FAILURE,
                "Failed to bind client UDP socket",
                e,
            )
            .await;
        }
    };

    let local_addr = client_udp.local_addr()?;
    tracing::debug!("UDP relay bound on {local_addr}");

    send_udp_reply(stream, SOCKS5_REPLY_SUCCESS, local_addr).await?;
    run_udp_relay(stream, client_udp, udp_socket, tunnel.clone()).await?;

    tracing::debug!("UDP association for {client_addr} closed");
    Ok(())
}

async fn run_udp_relay(
    tcp_stream: &mut TcpStream,
    client_udp: UdpSocket,
    tunnel_udp: TunnelUdpSocket,
    tunnel: SharedTunnel,
) -> Result<()> {
    let client_udp = Arc::new(client_udp);
    let tunnel_udp = Arc::new(tunnel_udp);

    tracing::info!("Starting UDP relay");

    let client_addr: Arc<std::sync::OnceLock<SocketAddr>> = Arc::new(std::sync::OnceLock::new());
    let client_addr_send = client_addr.clone();
    let client_addr_recv = client_addr.clone();

    let client_udp_recv = client_udp.clone();
    let tunnel_udp_recv = tunnel_udp.clone();
    let client_udp_send = client_udp.clone();
    let tunnel_for_resolve = tunnel.clone();

    let client_to_tunnel = tokio::spawn(async move {
        let mut buf = vec![0u8; UDP_RELAY_BUF_SIZE];
        tracing::info!("UDP client->tunnel task started");
        loop {
            match client_udp_recv.recv_from(&mut buf).await {
                Ok((len, from)) => {
                    tracing::debug!("UDP packet from client {from}: {len} bytes");

                    if let Some(expected) = client_addr_send.get() {
                        if *expected != from {
                            tracing::warn!(
                                "Dropping UDP packet from unexpected source {from}, expected {expected}"
                            );
                            continue;
                        }
                    } else if client_addr_send.set(from).is_ok() {
                        tracing::debug!("Stored client UDP address: {from}");
                    }

                    let Some((payload, target)) = parse_udp_request(&buf[..len]) else {
                        continue;
                    };

                    let dst_addr = match resolve_udp_target(target, &tunnel_for_resolve).await {
                        Some(addr) => addr,
                        None => continue,
                    };

                    tracing::debug!(
                        "Forwarding {payload_len} bytes to tunnel destination {dst_addr}",
                        payload_len = payload.len()
                    );

                    match tunnel_udp_recv.send_to(payload, dst_addr).await {
                        Ok(_) => tracing::debug!(
                            "Forwarded {payload_len} bytes to {dst_addr}",
                            payload_len = payload.len()
                        ),
                        Err(e) => tracing::warn!("Failed to send UDP to tunnel: {e}"),
                    }
                }
                Err(e) => {
                    tracing::warn!("UDP recv error from client: {e}");
                    break;
                }
            }
        }
    });

    let tunnel_to_client = tokio::spawn(async move {
        let mut buf = vec![0u8; UDP_RELAY_BUF_SIZE];
        let mut packet_buf = vec![0u8; UDP_RELAY_BUF_SIZE + 22];

        tracing::info!("UDP tunnel->client task started");
        loop {
            match tunnel_udp.recv_from(&mut buf).await {
                Ok((len, from)) => {
                    tracing::debug!("UDP from tunnel {from}: {len} bytes");

                    let Some(&client) = client_addr_recv.get() else {
                        tracing::debug!(
                            "Received UDP from tunnel but client address unknown yet - dropping"
                        );
                        continue;
                    };

                    let header_len = encode_udp_response_header(from, &mut packet_buf);
                    let packet_len = header_len + len;
                    if packet_len > packet_buf.len() {
                        tracing::warn!("UDP packet too large: {packet_len} bytes");
                        continue;
                    }

                    packet_buf[header_len..header_len + len].copy_from_slice(&buf[..len]);

                    match client_udp_send
                        .send_to(&packet_buf[..packet_len], client)
                        .await
                    {
                        Ok(_) => tracing::debug!("Forwarded {packet_len} bytes to client {client}"),
                        Err(e) => tracing::warn!("Failed to send UDP to client: {e}"),
                    }
                }
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut
                    {
                        continue;
                    }
                    tracing::warn!("UDP recv error from tunnel: {e}");
                    break;
                }
            }
        }
    });

    let mut tcp_buf = [0u8; 1];
    let _ = tcp_stream.read(&mut tcp_buf).await;

    tracing::info!("TCP connection closed, stopping UDP relay");

    client_to_tunnel.abort();
    tunnel_to_client.abort();

    Ok(())
}

fn parse_udp_request(buf: &[u8]) -> Option<(&[u8], TargetAddr)> {
    if buf.len() < 4 {
        tracing::warn!("UDP packet too short: {} bytes", buf.len());
        return None;
    }

    if buf[0] != 0x00 || buf[1] != 0x00 {
        tracing::warn!("Invalid SOCKS5 UDP RSV field: {}/{}", buf[0], buf[1]);
        return None;
    }

    if buf[2] != 0x00 {
        tracing::warn!("Fragmented UDP packets not supported");
        return None;
    }

    let (header_len, target) = match buf[3] {
        0x01 => {
            if buf.len() < 10 {
                tracing::warn!("UDP IPv4 packet too short: {} bytes", buf.len());
                return None;
            }
            let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            let port = u16::from_be_bytes([buf[8], buf[9]]);
            (
                10,
                TargetAddr::Socket(SocketAddr::V4(SocketAddrV4::new(ip, port))),
            )
        }
        0x03 => {
            if buf.len() < 5 {
                tracing::warn!("UDP domain header too short");
                return None;
            }
            let domain_len = buf[4] as usize;
            let header_len = 5 + domain_len + 2;
            if buf.len() < header_len {
                tracing::warn!("UDP domain packet shorter than header");
                return None;
            }
            let domain = match String::from_utf8(buf[5..5 + domain_len].to_vec()) {
                Ok(domain) => domain,
                Err(e) => {
                    tracing::warn!("Invalid UDP domain name: {e}");
                    return None;
                }
            };
            let port = u16::from_be_bytes([buf[5 + domain_len], buf[5 + domain_len + 1]]);
            (header_len, TargetAddr::Domain(domain, port))
        }
        0x04 => {
            if buf.len() < 22 {
                tracing::warn!("UDP IPv6 packet too short: {} bytes", buf.len());
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[4..20]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[20], buf[21]]);
            (
                22,
                TargetAddr::Socket(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0))),
            )
        }
        atyp => {
            tracing::warn!("Invalid SOCKS5 UDP ATYP: {atyp}");
            return None;
        }
    };

    Some((&buf[header_len..], target))
}

async fn resolve_udp_target(target: TargetAddr, tunnel: &SharedTunnel) -> Option<SocketAddr> {
    match resolve_target_via_tunnel(tunnel, target, "UDP domain resolution").await {
        Ok(addr) => Some(addr),
        Err(e) => {
            tracing::warn!("{e}");
            None
        }
    }
}

fn encode_udp_response_header(from: SocketAddr, packet_buf: &mut [u8]) -> usize {
    packet_buf[0] = 0x00;
    packet_buf[1] = 0x00;
    packet_buf[2] = 0x00;
    3 + encode_addr(&mut packet_buf[3..], from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_short_domain_udp_header() {
        let packet = [0, 0, 0, 3, 1, b'a', 0, 53, 9];
        let (payload, target) = parse_udp_request(&packet).expect("valid UDP request");
        assert_eq!(payload, &[9]);
        match target {
            TargetAddr::Domain(domain, port) => {
                assert_eq!(domain, "a");
                assert_eq!(port, 53);
            }
            TargetAddr::Socket(_) => panic!("expected domain target"),
        }
    }

    #[test]
    fn rejects_truncated_ipv4_udp_header() {
        assert!(parse_udp_request(&[0, 0, 0, 1, 127]).is_none());
    }
}
