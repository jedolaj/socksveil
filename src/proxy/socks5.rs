use anyhow::{Context, Result, bail};
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub(super) const SOCKS5_VERSION: u8 = 0x05;
const SOCKS5_AUTH_NONE: u8 = 0x00;
pub(super) const SOCKS5_CMD_CONNECT: u8 = 0x01;
pub(super) const SOCKS5_CMD_UDP_ASSOCIATE: u8 = 0x03;
const SOCKS5_ATYP_IPV4: u8 = 0x01;
const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
const SOCKS5_ATYP_IPV6: u8 = 0x04;
pub(super) const SOCKS5_REPLY_SUCCESS: u8 = 0x00;
pub(super) const SOCKS5_REPLY_GENERAL_FAILURE: u8 = 0x01;
pub(super) const SOCKS5_REPLY_HOST_UNREACHABLE: u8 = 0x04;
pub(super) const SOCKS5_REPLY_CONN_REFUSED: u8 = 0x05;
const SOCKS5_REPLY_CMD_NOT_SUPPORTED: u8 = 0x07;

pub(super) enum TargetAddr {
    Socket(SocketAddr),
    Domain(String, u16),
}

pub(super) fn encode_addr(buf: &mut [u8], addr: SocketAddr) -> usize {
    match addr {
        std::net::SocketAddr::V4(v4) => {
            buf[0] = SOCKS5_ATYP_IPV4;
            buf[1..5].copy_from_slice(&v4.ip().octets());
            buf[5..7].copy_from_slice(&v4.port().to_be_bytes());
            7
        }
        std::net::SocketAddr::V6(v6) => {
            buf[0] = SOCKS5_ATYP_IPV6;
            buf[1..17].copy_from_slice(&v6.ip().octets());
            buf[17..19].copy_from_slice(&v6.port().to_be_bytes());
            19
        }
    }
}

async fn read_port(stream: &mut TcpStream) -> Result<u16> {
    let mut port_bytes = [0u8; 2];
    stream.read_exact(&mut port_bytes).await?;
    Ok(u16::from_be_bytes(port_bytes))
}

async fn read_socket_addr_v4(stream: &mut TcpStream) -> Result<SocketAddr> {
    let mut ip_bytes = [0u8; 4];
    stream.read_exact(&mut ip_bytes).await?;
    Ok(SocketAddr::V4(std::net::SocketAddrV4::new(
        std::net::Ipv4Addr::from(ip_bytes),
        read_port(stream).await?,
    )))
}

async fn read_socket_addr_v6(stream: &mut TcpStream) -> Result<SocketAddr> {
    let mut ip_bytes = [0u8; 16];
    stream.read_exact(&mut ip_bytes).await?;
    Ok(SocketAddr::V6(std::net::SocketAddrV6::new(
        std::net::Ipv6Addr::from(ip_bytes),
        read_port(stream).await?,
        0,
        0,
    )))
}

async fn read_target_addr(stream: &mut TcpStream, atyp: u8) -> Result<TargetAddr> {
    match atyp {
        SOCKS5_ATYP_IPV4 => Ok(TargetAddr::Socket(read_socket_addr_v4(stream).await?)),
        SOCKS5_ATYP_IPV6 => Ok(TargetAddr::Socket(read_socket_addr_v6(stream).await?)),
        SOCKS5_ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let mut domain_bytes = vec![0u8; len_buf[0] as usize];
            stream.read_exact(&mut domain_bytes).await?;
            Ok(TargetAddr::Domain(
                String::from_utf8(domain_bytes).context("invalid domain name")?,
                read_port(stream).await?,
            ))
        }
        _ => {
            send_reply(stream, SOCKS5_REPLY_GENERAL_FAILURE).await?;
            bail!("Unknown SOCKS5 address type: {atyp}");
        }
    }
}

pub(super) async fn negotiate_auth(stream: &mut TcpStream) -> Result<()> {
    let mut header = [0u8; 2];
    stream
        .read_exact(&mut header)
        .await
        .context("read auth header")?;
    if header[0] != SOCKS5_VERSION {
        bail!("Not a SOCKS5 client (version={})", header[0]);
    }

    let mut methods = vec![0u8; header[1] as usize];
    stream
        .read_exact(&mut methods)
        .await
        .context("read auth methods")?;
    if !methods.contains(&SOCKS5_AUTH_NONE) {
        stream.write_all(&[SOCKS5_VERSION, 0xFF]).await?;
        bail!("Client does not support no-auth");
    }

    stream
        .write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_NONE])
        .await?;
    Ok(())
}

pub(super) async fn read_request_target(stream: &mut TcpStream) -> Result<(u8, TargetAddr)> {
    let mut req_header = [0u8; 4];
    stream
        .read_exact(&mut req_header)
        .await
        .context("read request header")?;
    if req_header[0] != SOCKS5_VERSION || req_header[2] != 0 {
        bail!("Invalid SOCKS5 request header");
    }

    let cmd = req_header[1];
    if cmd != SOCKS5_CMD_CONNECT && cmd != SOCKS5_CMD_UDP_ASSOCIATE {
        send_reply(stream, SOCKS5_REPLY_CMD_NOT_SUPPORTED).await?;
        bail!("Unsupported SOCKS5 command: {cmd}");
    }

    let target = read_target_addr(stream, req_header[3]).await?;
    Ok((cmd, target))
}

pub(super) async fn send_udp_reply(
    stream: &mut TcpStream,
    status: u8,
    bind_addr: SocketAddr,
) -> Result<()> {
    let mut buf = [0u8; 22];
    buf[0] = SOCKS5_VERSION;
    buf[1] = status;
    buf[2] = 0x00;
    let len = 3 + encode_addr(&mut buf[3..], bind_addr);

    stream
        .write_all(&buf[..len])
        .await
        .context("write SOCKS5 UDP reply")?;
    Ok(())
}

pub(super) async fn send_reply(stream: &mut TcpStream, status: u8) -> Result<()> {
    let reply = [
        SOCKS5_VERSION,
        status,
        0x00,
        SOCKS5_ATYP_IPV4,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    stream
        .write_all(&reply)
        .await
        .context("write SOCKS5 reply")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn stream_pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let addr = listener.local_addr().expect("listener address");
        let client = TcpStream::connect(addr);
        let server = listener.accept();
        let (client, server) = tokio::join!(client, server);
        let (server, _) = server.expect("accept client");
        (client.expect("connect client"), server)
    }

    #[tokio::test]
    async fn parses_domain_connect_request() {
        let (mut client, mut server) = stream_pair().await;
        client
            .write_all(&[5, 1, 0, 5, 1, 0, 3, 1, b'a', 0, 80])
            .await
            .expect("write request");

        negotiate_auth(&mut server).await.expect("negotiate auth");
        let (command, target) = read_request_target(&mut server)
            .await
            .expect("read request");
        assert_eq!(command, SOCKS5_CMD_CONNECT);
        match target {
            TargetAddr::Domain(domain, port) => {
                assert_eq!(domain, "a");
                assert_eq!(port, 80);
            }
            TargetAddr::Socket(_) => panic!("expected domain target"),
        }
    }

    #[tokio::test]
    async fn rejects_nonzero_reserved_byte() {
        let (mut client, mut server) = stream_pair().await;
        client
            .write_all(&[5, 1, 1, 1, 127, 0, 0, 1, 0, 80])
            .await
            .expect("write request");
        assert!(read_request_target(&mut server).await.is_err());
    }
}
