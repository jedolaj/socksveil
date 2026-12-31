#[path = "wireguard/bootstrap.rs"]
pub(crate) mod bootstrap;
#[path = "wireguard/control.rs"]
mod control;
#[path = "wireguard/dns.rs"]
mod dns;
#[path = "wireguard/stack.rs"]
mod stack;
#[path = "wireguard/virtual_socket.rs"]
mod virtual_socket;

use anyhow::{Context, Result};
use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::{Mutex, Notify};

use super::TunnelConfig;
use bootstrap as wg_bootstrap;
pub(crate) use dns::{build_dns_query, parse_dns_response, rand};
use stack::{
    ChannelIpRecv, ChannelIpSend, DEFAULT_IDLE_POLL_INTERVAL, NUM_SHARDS, PacketPool,
    PendingSocket, ShardedStack, SocketType, StackState, TCP_SOCKET_BUFFER_SIZE,
    UDP_PACKET_BUFFER_SIZE, UDP_PACKET_METADATA_COUNT, VirtualStack, WgSmoltcpDevice,
    parse_dst_port, smoltcp_now, socket_addr_to_ip_endpoint,
};
pub use virtual_socket::{VirtualTcpStream, VirtualUdpSocket};

const DNS_CACHE_TTL: Duration = Duration::from_secs(120);

pub struct WgTunnel {
    connected: Arc<AtomicBool>,
    stacks: Arc<ShardedStack>,
    dns_cache: dashmap::DashMap<String, (std::net::IpAddr, std::time::Instant)>,
    dns_server: Ipv4Addr,
    _device: tokio::sync::Mutex<
        Option<
            gotatun::device::Device<(
                gotatun::udp::socket::UdpSocketFactory,
                ChannelIpSend,
                ChannelIpRecv,
            )>,
        >,
    >,
    poll_tasks: tokio::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
    router_task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    obfuscator_task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

struct SpawnedUserspace {
    stacks: Arc<ShardedStack>,
    poll_tasks: Vec<tokio::task::JoinHandle<()>>,
    router_task: tokio::task::JoinHandle<()>,
    pool: Arc<PacketPool>,
    ingress: tokio::sync::mpsc::Sender<Vec<u8>>,
    egress: tokio::sync::mpsc::Receiver<Vec<u8>>,
}

impl WgTunnel {
    pub async fn connect(config: TunnelConfig) -> Result<Self> {
        tracing::info!(
            "Connecting WireGuard tunnel to {} (userspace, no TUN) obfuscation={} pq={}",
            config.peer_endpoint,
            config.obfuscation,
            config.quantum_resistant,
        );

        let wg_bootstrap::GotatunBootstrap {
            wg_private_key,
            transport:
                wg_bootstrap::TransportBootstrap {
                    effective_mode,
                    transport_endpoint: _transport_endpoint,
                    wg_connect_endpoint,
                    obfuscator_task,
                },
            peer_plan,
            tunnel_ipv4,
        } = wg_bootstrap::prepare_gotatun_bootstrap(&config).await?;

        let connected = Arc::new(AtomicBool::new(true));
        let network = spawn_userspace_network(
            tunnel_ipv4,
            crate::tunnel::MULLVAD_DNS_SERVER,
            crate::tunnel::WIREGUARD_TUNNEL_MTU,
            connected.clone(),
        )?;
        let mtu = gotatun::tun::MtuWatcher::new(crate::tunnel::WIREGUARD_TUNNEL_MTU);
        let ip_send = ChannelIpSend {
            tx: network.ingress,
            pool: network.pool.clone(),
        };
        let ip_recv = ChannelIpRecv {
            rx: network.egress,
            mtu,
            pool: network.pool,
        };

        tracing::debug!(
            "Building gotatun device: UDP=default (real sockets), IP=channel bridge, peer_endpoint={wg_connect_endpoint}"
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

        tracing::info!(
            "WireGuard tunnel setup complete to {} via {} with IP {} [obfuscation={effective_mode}, pq={}, shards={NUM_SHARDS}]",
            config.peer_endpoint,
            wg_connect_endpoint,
            tunnel_ipv4,
            config.quantum_resistant,
        );

        let tunnel = Self {
            connected,
            stacks: network.stacks,
            dns_cache: dashmap::DashMap::new(),
            dns_server: crate::tunnel::MULLVAD_DNS_SERVER,
            _device: tokio::sync::Mutex::new(Some(device)),
            poll_tasks: tokio::sync::Mutex::new(network.poll_tasks),
            router_task: tokio::sync::Mutex::new(Some(network.router_task)),
            obfuscator_task: tokio::sync::Mutex::new(obfuscator_task),
        };

        wg_bootstrap::verify_default_handshake(
            "Possible causes: obfuscation endpoint unreachable, relay not responding, or key mismatch.",
            tunnel.dns_resolve("mullvad.net"),
        )
        .await;

        Ok(tunnel)
    }

    async fn poll_loop(
        stack: Arc<VirtualStack>,
        connected: Arc<AtomicBool>,
        from_wg_rx: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
        to_wg_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    ) {
        let mut outgoing_buf: Vec<Vec<u8>> = Vec::new();
        let mut pending_pkt: Option<Vec<u8>> = None;

        let mut pkts_to_wg: u64 = 0;
        let mut pkts_from_wg: u64 = 0;
        let mut last_diag = tokio::time::Instant::now();

        tracing::info!("poll_loop: started");
        loop {
            if !connected.load(Ordering::Relaxed) {
                tracing::info!(
                    "poll_loop: disconnected, exiting (to_wg={pkts_to_wg} from_wg={pkts_from_wg})"
                );
                break;
            }

            // Never await while holding the stack; virtual I/O uses try_lock.
            let next_poll_delay = {
                let mut state = stack.state.lock().await;

                if let Some(pkt) = pending_pkt.take() {
                    pkts_from_wg += 1;
                    state.device.rx_queue.push_back(pkt);
                }

                while let Ok(pkt) = from_wg_rx.try_recv() {
                    pkts_from_wg += 1;
                    state.device.rx_queue.push_back(pkt);
                }

                let timestamp = smoltcp_now();
                let StackState {
                    ref mut device,
                    ref mut iface,
                    ref mut sockets,
                    ref mut pending_close,
                } = *state;
                iface.poll(timestamp, device, sockets);
                let next_poll_delay = iface
                    .poll_delay(timestamp, sockets)
                    .map(Into::into)
                    .unwrap_or(DEFAULT_IDLE_POLL_INTERVAL);

                while let Some(pkt) = device.tx_queue.pop_front() {
                    outgoing_buf.push(pkt);
                }

                while let Some(pending) = stack.pending_close_queue.pop() {
                    pending_close.push(pending);
                }

                let sockets_ref = &mut *sockets;
                pending_close.retain(|pending| match pending.socket_type {
                    SocketType::Tcp => {
                        let socket =
                            sockets_ref.get_mut::<smoltcp::socket::tcp::Socket>(pending.handle);
                        if socket.is_open() {
                            socket.close();
                        }
                        if socket.state() == smoltcp::socket::tcp::State::Closed {
                            sockets_ref.remove(pending.handle);
                            false
                        } else {
                            true
                        }
                    }
                    SocketType::Udp => {
                        sockets_ref.remove(pending.handle);
                        false
                    }
                });
                next_poll_delay
            };
            stack.wake_waiters();
            stack.notify.notify_waiters();

            for pkt in outgoing_buf.drain(..) {
                pkts_to_wg += 1;
                match to_wg_tx.try_send(pkt) {
                    Ok(_) => {}
                    Err(tokio::sync::mpsc::error::TrySendError::Full(pkt)) => {
                        if to_wg_tx.send(pkt).await.is_err() {
                            tracing::warn!("poll_loop: gotatun IP channel closed, exiting");
                            return;
                        }
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                        tracing::warn!("poll_loop: gotatun IP channel closed, exiting");
                        return;
                    }
                }
            }

            if last_diag.elapsed() >= std::time::Duration::from_secs(10)
                && (pkts_to_wg > 0 || pkts_from_wg > 0)
            {
                tracing::info!(
                    "poll_loop: to_wg(encrypt)={pkts_to_wg} from_wg(decrypt)={pkts_from_wg}{}",
                    if pkts_to_wg > 0 && pkts_from_wg == 0 {
                        " ⚠ packets sent but NONE received; WG handshake may have failed"
                    } else {
                        ""
                    }
                );
                last_diag = tokio::time::Instant::now();
            }

            tokio::select! {
                Some(pkt) = from_wg_rx.recv() => {
                    tracing::trace!(
                        len = pkt.len(),
                        "poll_loop: received decrypted packet from gotatun"
                    );
                    pending_pkt = Some(pkt);
                }
                _ = stack.notify.notified() => {
                }
                _ = tokio::time::sleep(next_poll_delay) => {
                }
            }
        }
    }

    pub async fn tcp_connect(&self, addr: SocketAddr) -> Result<VirtualTcpStream> {
        let local_port = self
            .stacks
            .next_ephemeral_port()
            .map_err(|e| anyhow::anyhow!(e))?;
        let shard_idx = self.stacks.pick_shard();
        let stack = self.stacks.shard(shard_idx).clone();

        tracing::debug!(
            "tcp_connect: initiating connection to {addr} from local_port={local_port} shard={shard_idx}"
        );

        let handle = {
            let mut state = stack.state.lock().await;

            let tcp_rx_buffer =
                smoltcp::socket::tcp::SocketBuffer::new(vec![0; TCP_SOCKET_BUFFER_SIZE]);
            let tcp_tx_buffer =
                smoltcp::socket::tcp::SocketBuffer::new(vec![0; TCP_SOCKET_BUFFER_SIZE]);
            let mut socket = smoltcp::socket::tcp::Socket::new(tcp_rx_buffer, tcp_tx_buffer);

            socket.set_timeout(Some(smoltcp::time::Duration::from_secs(30)));
            socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(15)));

            let cx = state.iface.context();

            let remote_endpoint = socket_addr_to_ip_endpoint(addr);

            socket
                .connect(cx, (remote_endpoint.addr, remote_endpoint.port), local_port)
                .map_err(|e| anyhow::anyhow!("smoltcp connect error: {e}"))?;

            state.sockets.add(socket)
        };

        self.stacks.register_port(local_port, shard_idx);

        stack.notify.notify_one();

        let stacks = self.stacks.clone();
        let stacks_clone = self.stacks.clone();
        let result = stack
            .poll_until(handle, 30, |sockets| {
                let socket = sockets.get::<smoltcp::socket::tcp::Socket>(handle);
                match socket.state() {
                    smoltcp::socket::tcp::State::Established => {
                        tracing::debug!("TCP connection established to {addr}");
                        Some(Ok(VirtualTcpStream {
                            handle,
                            stack: stack.clone(),
                            local_port,
                            stacks: stacks_clone.clone(),
                        }))
                    }
                    smoltcp::socket::tcp::State::Closed | smoltcp::socket::tcp::State::TimeWait => {
                        Some(Err(anyhow::anyhow!(
                            "TCP connection to {addr} failed (socket closed)"
                        )))
                    }
                    _ => None,
                }
            })
            .await;
        if result.is_err() {
            let mut state = stack.state.lock().await;
            let socket = state
                .sockets
                .get_mut::<smoltcp::socket::tcp::Socket>(handle);
            socket.close();
            state.pending_close.push(PendingSocket {
                handle,
                socket_type: SocketType::Tcp,
            });
            drop(state);
            stack.notify.notify_one();
            stack.wake_waiters();
            stacks.unregister_port(local_port);
        }
        result
    }

    async fn create_udp_socket_on_shard(
        &self,
        shard_idx: usize,
        local_port: Option<u16>,
        packet_buffer_size: usize,
    ) -> Result<VirtualUdpSocket> {
        let local_port = match local_port {
            Some(p) => p,
            None => self
                .stacks
                .next_ephemeral_port()
                .map_err(|e| anyhow::anyhow!(e))?,
        };
        let stack = self.stacks.shard(shard_idx).clone();

        let handle = {
            let mut state = stack.state.lock().await;

            let udp_rx_buffer = smoltcp::socket::udp::PacketBuffer::new(
                vec![smoltcp::socket::udp::PacketMetadata::EMPTY; UDP_PACKET_METADATA_COUNT],
                vec![0; packet_buffer_size],
            );
            let udp_tx_buffer = smoltcp::socket::udp::PacketBuffer::new(
                vec![smoltcp::socket::udp::PacketMetadata::EMPTY; UDP_PACKET_METADATA_COUNT],
                vec![0; packet_buffer_size],
            );
            let mut socket = smoltcp::socket::udp::Socket::new(udp_rx_buffer, udp_tx_buffer);

            socket
                .bind(local_port)
                .map_err(|e| anyhow::anyhow!("UDP bind error: {e}"))?;

            state.sockets.add(socket)
        };

        self.stacks.register_port(local_port, shard_idx);
        stack.notify.notify_one();

        Ok(VirtualUdpSocket::new(
            handle,
            stack,
            local_port,
            self.stacks.clone(),
        ))
    }

    pub async fn udp_bind(&self, local_port: Option<u16>) -> Result<VirtualUdpSocket> {
        let shard_idx = self.stacks.pick_shard();
        tracing::debug!("udp_bind: selecting shard={shard_idx}");
        self.create_udp_socket_on_shard(shard_idx, local_port, UDP_PACKET_BUFFER_SIZE)
            .await
    }

    pub async fn dns_resolve(&self, hostname: &str) -> Result<std::net::IpAddr> {
        if let Some(entry) = self.dns_cache.get(hostname) {
            let (ip, expiry) = *entry;
            if std::time::Instant::now() < expiry {
                tracing::debug!("dns_resolve: cache hit for {hostname} -> {ip}");
                return Ok(ip);
            }
            drop(entry);
            self.dns_cache.remove(hostname);
        }

        let result = self.dns_probe(hostname).await;

        if let Ok(ip) = &result {
            self.dns_cache.insert(
                hostname.to_string(),
                (*ip, std::time::Instant::now() + DNS_CACHE_TTL),
            );
        }

        result
    }

    pub(crate) async fn dns_probe(&self, hostname: &str) -> Result<std::net::IpAddr> {
        tracing::debug!(
            "dns_resolve: resolving {hostname} via tunnel DNS ({})",
            self.dns_server
        );

        let query_id: u16 = rand::random();
        let query = build_dns_query(query_id, hostname).context("invalid DNS hostname")?;

        let shard_idx = 0;
        let dns_server = SocketAddr::new(std::net::IpAddr::V4(self.dns_server), 53);
        let udp_socket = self
            .create_udp_socket_on_shard(shard_idx, None, 2048)
            .await?;
        udp_socket
            .send_to(&query, dns_server)
            .await
            .context("DNS send error")?;
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let mut buf = [0u8; 512];
            let (len, _) = udp_socket.recv_from(&mut buf).await?;
            let response = &buf[..len];
            parse_dns_response(query_id, response)
        })
        .await
        .map_err(|_| anyhow::anyhow!("DNS query timed out after 10s"))?
    }

    pub async fn disconnect(&self) -> Result<()> {
        tracing::info!("disconnect: setting connected=false");
        self.connected.store(false, Ordering::Relaxed);
        tracing::info!("disconnect: notifying all shards");
        for shard in &self.stacks.shards {
            shard.notify.notify_one();
        }

        let poll_tasks = {
            let mut guard = self.poll_tasks.lock().await;
            std::mem::take(&mut *guard)
        };
        for task in poll_tasks {
            task.abort();
            let _ = task.await;
        }
        tracing::info!("disconnect: all poll_tasks completed");

        let router_task = self.router_task.lock().await.take();
        if let Some(task) = router_task {
            task.abort();
            let _ = task.await;
            tracing::info!("disconnect: router_task completed");
        }

        let device = self._device.lock().await.take();
        if let Some(device) = device {
            tracing::info!("disconnect: stopping device");
            device.stop().await;
            tracing::info!("disconnect: device stopped");
        } else {
            tracing::info!("disconnect: no device to stop");
        }

        let obfuscator_task = self.obfuscator_task.lock().await.take();
        if let Some(task) = obfuscator_task {
            tracing::info!("disconnect: aborting obfuscator_task");
            task.abort();
            let _ = task.await;
            tracing::info!("disconnect: obfuscator_task completed");
        } else {
            tracing::info!("disconnect: no obfuscator_task to abort");
        }

        tracing::info!("WireGuard tunnel disconnected");
        Ok(())
    }
}

fn spawn_userspace_network(
    tunnel_ipv4: Ipv4Addr,
    gateway: Ipv4Addr,
    mtu: u16,
    connected: Arc<AtomicBool>,
) -> Result<SpawnedUserspace> {
    let packet_pool = Arc::new(PacketPool::new(1500, 4096));
    let (from_wg_tx, mut from_wg_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16384);
    let (to_wg_tx, to_wg_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16384);

    let mut shard_stacks = Vec::with_capacity(NUM_SHARDS);
    let mut poll_tasks = Vec::with_capacity(NUM_SHARDS);
    let mut shard_txs: Vec<tokio::sync::mpsc::Sender<Vec<u8>>> = Vec::with_capacity(NUM_SHARDS);

    for shard_idx in 0..NUM_SHARDS {
        let mut smoltcp_device = WgSmoltcpDevice {
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
            pool: packet_pool.clone(),
            mtu,
        };

        let smoltcp_config = smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip);
        let mut iface =
            smoltcp::iface::Interface::new(smoltcp_config, &mut smoltcp_device, smoltcp_now());

        iface.update_ip_addrs(|ip_addrs| {
            let _ = ip_addrs.push(smoltcp::wire::IpCidr::new(
                smoltcp::wire::IpAddress::Ipv4(tunnel_ipv4),
                32,
            ));
        });
        if iface
            .ip_addrs()
            .iter()
            .all(|cidr| cidr.address() != smoltcp::wire::IpAddress::Ipv4(tunnel_ipv4))
        {
            anyhow::bail!("failed to add tunnel IPv4 {tunnel_ipv4} to smoltcp interface");
        }

        if iface.routes_mut().add_default_ipv4_route(gateway).is_err() {
            anyhow::bail!("failed to configure default IPv4 route via {gateway}");
        }

        let sockets = smoltcp::iface::SocketSet::new(vec![]);
        let stack = Arc::new(VirtualStack {
            state: Mutex::new(StackState {
                device: smoltcp_device,
                iface,
                sockets,
                pending_close: Vec::new(),
            }),
            notify: Notify::new(),
            lock_waiters: std::sync::Mutex::new(Vec::new()),
            pending_close_queue: crossbeam_queue::SegQueue::new(),
        });

        let (shard_tx, mut shard_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4096);
        shard_txs.push(shard_tx);

        let poll_stack = stack.clone();
        let poll_connected = connected.clone();
        let poll_to_wg_tx = to_wg_tx.clone();
        let poll_task = tokio::spawn(async move {
            WgTunnel::poll_loop(poll_stack, poll_connected, &mut shard_rx, poll_to_wg_tx).await;
        });

        tracing::debug!("Shard {shard_idx}: smoltcp interface ready, poll_loop spawned");
        shard_stacks.push(stack);
        poll_tasks.push(poll_task);
    }

    let stacks = Arc::new(ShardedStack::new(shard_stacks));
    let router_stacks = stacks.clone();
    let router_task = tokio::spawn(async move {
        while let Some(pkt) = from_wg_rx.recv().await {
            let shard_idx = match parse_dst_port(&pkt) {
                Some(port) => router_stacks.shard_for_port(port).unwrap_or(0),
                None => 0,
            };
            if shard_txs[shard_idx].send(pkt).await.is_err() {
                break;
            }
        }
        tracing::debug!("Packet router task exited");
    });

    Ok(SpawnedUserspace {
        stacks,
        poll_tasks,
        router_task,
        pool: packet_pool,
        ingress: from_wg_tx,
        egress: to_wg_rx,
    })
}
