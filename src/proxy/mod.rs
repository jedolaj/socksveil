mod copy;
mod socks5;
mod udp;

use anyhow::{Context, Result, bail};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, broadcast};

use crate::daemon::state::DaemonState;
use crate::tunnel::{SharedTunnel, TunnelBackend, TunnelError, TunnelUdpSocket};
use copy::{CopyBufPool, copy_bidirectional_pooled, get_copy_buf, new_copy_buf_pool};
use socks5::{
    SOCKS5_CMD_CONNECT, SOCKS5_CMD_UDP_ASSOCIATE, SOCKS5_REPLY_CONN_REFUSED,
    SOCKS5_REPLY_GENERAL_FAILURE, SOCKS5_REPLY_HOST_UNREACHABLE, SOCKS5_REPLY_SUCCESS, TargetAddr,
    negotiate_auth, read_request_target, send_reply,
};
use udp::handle_udp_associate;

const MAX_CONCURRENT_CONNECTIONS: usize = 10_000;
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const COPY_BUF_POOL_SIZE: usize = 2048;

pub struct ProxyServer {
    bind_addr: SocketAddr,
    state: DaemonState,
    tunnel: SharedTunnel,
    copy_buf_pool: CopyBufPool,
}

impl ProxyServer {
    pub fn new(bind: IpAddr, port: u16, state: DaemonState, tunnel: SharedTunnel) -> Self {
        let bind_addr = SocketAddr::new(bind, port);
        Self {
            bind_addr,
            state,
            tunnel,
            copy_buf_pool: new_copy_buf_pool(),
        }
    }

    pub async fn bind(&self) -> Result<tokio::net::TcpListener> {
        if !self.bind_addr.ip().is_loopback() {
            tracing::warn!(
                "SOCKS5 has no authentication and is exposed on {}. Anyone who can reach this address can use the Mullvad tunnel.",
                self.bind_addr
            );
        }
        tokio::net::TcpListener::bind(self.bind_addr)
            .await
            .with_context(|| format!("Failed to bind SOCKS5 on {}", self.bind_addr))
    }

    pub async fn run(
        &self,
        listener: tokio::net::TcpListener,
        mut shutdown_rx: broadcast::Receiver<()>,
    ) -> Result<()> {
        tracing::info!("SOCKS5 proxy listening on {}", self.bind_addr);

        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

        loop {
            tokio::select! {
                accept = listener.accept() => {
                    match accept {
                        Ok((stream, addr)) => {
                            if semaphore.available_permits() == 0 {
                                tracing::warn!(
                                    "Connection limit reached ({MAX_CONCURRENT_CONNECTIONS}), \
                                     waiting for a slot before accepting client {addr}"
                                );
                            }
                            let permit = match semaphore.clone().acquire_owned().await {
                                Ok(p) => p,
                                Err(_) => break,
                            };
                            if let Err(e) = stream.set_nodelay(true) {
                                tracing::warn!("Failed to set TCP_NODELAY: {e}");
                            }
                            let state = self.state.clone();
                            let tunnel = self.tunnel.clone();
                            let pool = self.copy_buf_pool.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                if let Err(e) = handle_client(stream, addr, state, tunnel, pool).await {
                                    tracing::debug!("Client {addr} error: {e}");
                                }
                            });
                        }
                        Err(e) => tracing::warn!("Accept failed: {e}"),
                    }
                }
                _ = shutdown_rx.recv() => {
                    tracing::info!("SOCKS5 proxy shutting down");
                    break;
                }
            }
        }
        Ok(())
    }
}

async fn require_tunnel(
    stream: &mut TcpStream,
    tunnel: &SharedTunnel,
    context: &'static str,
) -> Result<Arc<dyn TunnelBackend>> {
    let backend = tunnel_backend(tunnel).await;
    match backend {
        Some(b) => Ok(b),
        None => {
            send_reply(stream, SOCKS5_REPLY_GENERAL_FAILURE).await?;
            bail!("Tunnel not available for {context}");
        }
    }
}

async fn tunnel_backend(tunnel: &SharedTunnel) -> Option<Arc<dyn TunnelBackend>> {
    tunnel.read().await.clone()
}

async fn resolve_target_via_tunnel(
    tunnel: &SharedTunnel,
    target: TargetAddr,
    context: &'static str,
) -> Result<SocketAddr> {
    match target {
        TargetAddr::Socket(addr) => Ok(addr),
        TargetAddr::Domain(domain, port) => {
            tracing::debug!("Resolving domain {domain} through tunnel DNS");
            let backend = tunnel_backend(tunnel).await;
            let Some(backend) = backend else {
                bail!("Tunnel not available for {context}");
            };
            let ip = backend
                .dns_resolve(&domain)
                .await
                .map_err(|e| anyhow::anyhow!("DNS resolution failed for {domain}: {e}"))?;
            tracing::debug!("Resolved {domain} -> {ip}");
            Ok(SocketAddr::new(ip, port))
        }
    }
}

async fn resolve_target_addr(
    stream: &mut TcpStream,
    tunnel: &SharedTunnel,
    target: TargetAddr,
) -> Result<SocketAddr> {
    match resolve_target_via_tunnel(tunnel, target, "DNS resolution").await {
        Ok(addr) => Ok(addr),
        Err(e) => {
            tracing::debug!("{e}");
            send_reply(stream, SOCKS5_REPLY_GENERAL_FAILURE).await?;
            Err(e)
        }
    }
}

async fn handle_client(
    mut stream: TcpStream,
    addr: SocketAddr,
    state: DaemonState,
    tunnel: SharedTunnel,
    copy_buf_pool: CopyBufPool,
) -> Result<()> {
    let tunnel_state = state.get();
    tracing::debug!("SOCKS5 client {addr} accepted with tunnel state {tunnel_state:?}");

    let (cmd, target) = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        negotiate_auth(&mut stream).await?;
        read_request_target(&mut stream).await
    })
    .await
    .context("SOCKS5 handshake timed out")??;

    match cmd {
        SOCKS5_CMD_CONNECT => {
            handle_tcp_connect(&mut stream, addr, &tunnel, target, &copy_buf_pool).await?;
        }
        SOCKS5_CMD_UDP_ASSOCIATE => {
            handle_udp_associate(&mut stream, addr, &tunnel, target).await?;
        }
        _ => unreachable!(),
    }

    Ok(())
}

async fn handle_tcp_connect(
    stream: &mut TcpStream,
    _client_addr: SocketAddr,
    tunnel: &SharedTunnel,
    target: TargetAddr,
    copy_buf_pool: &CopyBufPool,
) -> Result<()> {
    let target_addr = resolve_target_addr(stream, tunnel, target).await?;

    tracing::debug!("SOCKS5 CONNECT to {target_addr}");

    let mut tunnel_stream = {
        let backend = require_tunnel(stream, tunnel, "TCP connection").await?;

        match backend.tcp_connect(target_addr).await {
            Ok(s) => s,
            Err(e) => {
                let reply_code = match &e {
                    TunnelError::ConnectionRefused(_) => SOCKS5_REPLY_CONN_REFUSED,
                    TunnelError::HostUnreachable(_) => SOCKS5_REPLY_HOST_UNREACHABLE,
                    TunnelError::Other(_) => SOCKS5_REPLY_GENERAL_FAILURE,
                };
                return handle_connection_error(
                    stream,
                    reply_code,
                    &format!("Failed to connect to {target_addr}"),
                    e,
                )
                .await;
            }
        }
    };

    send_reply(stream, SOCKS5_REPLY_SUCCESS).await?;

    let buf_a = get_copy_buf(copy_buf_pool);
    let buf_b = get_copy_buf(copy_buf_pool);
    let pool = copy_buf_pool.clone();
    let result = copy_bidirectional_pooled(stream, &mut tunnel_stream, buf_a, buf_b, &pool).await;
    match result {
        Ok((to, from)) => {
            tracing::debug!(
                "Connection to {target_addr} finished: {to} bytes sent, {from} bytes received"
            );
        }
        Err(e) => {
            tracing::debug!("Bidirectional copy error for {target_addr}: {e}");
        }
    }

    Ok(())
}

async fn handle_connection_error(
    stream: &mut TcpStream,
    reply_code: u8,
    message: &str,
    error: impl std::fmt::Display,
) -> Result<()> {
    tracing::debug!("{message}: {error}");
    send_reply(stream, reply_code).await?;
    bail!("{message}: {error}");
}
