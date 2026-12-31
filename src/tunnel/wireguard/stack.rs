use anyhow::{Result, bail};
use bytes::BytesMut;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::task::Waker;
use std::time::Duration;
use tokio::sync::{Mutex, Notify};

pub(crate) struct PacketPool {
    pool: crossbeam_queue::ArrayQueue<Vec<u8>>,
    capacity: usize,
}

impl PacketPool {
    pub fn new(capacity: usize, prealloc: usize) -> Self {
        let pool = crossbeam_queue::ArrayQueue::new(prealloc.max(256));
        for _ in 0..prealloc {
            let _ = pool.push(Vec::with_capacity(capacity));
        }
        Self { pool, capacity }
    }

    pub fn get(&self) -> Vec<u8> {
        self.pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.capacity))
    }

    pub fn get_with_len(&self, len: usize) -> Vec<u8> {
        let mut buf = self.get();
        buf.resize(len, 0);
        buf
    }

    pub fn put(&self, mut buf: Vec<u8>) {
        buf.clear();
        if buf.capacity() >= self.capacity {
            let _ = self.pool.push(buf);
        }
    }
}

pub(crate) struct ChannelIpSend {
    pub(crate) tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    pub(crate) pool: Arc<PacketPool>,
}

impl gotatun::tun::IpSend for ChannelIpSend {
    async fn send(
        &mut self,
        packet: gotatun::packet::Packet<gotatun::packet::Ip>,
    ) -> std::io::Result<()> {
        let bytes: gotatun::packet::Packet<[u8]> = packet.into();
        let src = &*bytes;
        let mut data = self.pool.get_with_len(src.len());
        data.copy_from_slice(src);
        tracing::trace!(
            len = data.len(),
            "gotatun -> smoltcp: decrypted IP packet (IpSend)"
        );
        self.tx
            .send(data)
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "channel closed"))?;
        Ok(())
    }
}

pub(crate) struct ChannelIpRecv {
    pub(crate) rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    pub(crate) mtu: gotatun::tun::MtuWatcher,
    pub(crate) pool: Arc<PacketPool>,
}

impl gotatun::tun::IpRecv for ChannelIpRecv {
    async fn recv<'a>(
        &'a mut self,
        _pool: &mut gotatun::packet::PacketBufPool,
    ) -> std::io::Result<
        impl Iterator<Item = gotatun::packet::Packet<gotatun::packet::Ip>> + Send + 'a,
    > {
        let data = self.rx.recv().await.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "channel closed")
        })?;
        tracing::trace!(
            len = data.len(),
            "smoltcp -> gotatun: IP packet to encrypt (IpRecv)"
        );
        let packet = gotatun::packet::Packet::from_bytes(BytesMut::from(data.as_slice()));
        self.pool.put(data);
        let ip_packet = packet
            .try_into_ip()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        Ok(std::iter::once(ip_packet))
    }

    fn mtu(&self) -> gotatun::tun::MtuWatcher {
        self.mtu.clone()
    }
}

pub(crate) struct WgSmoltcpDevice {
    pub(crate) rx_queue: VecDeque<Vec<u8>>,
    pub(crate) tx_queue: VecDeque<Vec<u8>>,
    pub(crate) pool: Arc<PacketPool>,
    pub(crate) mtu: u16,
}

pub(crate) struct WgRxToken {
    packet: Vec<u8>,
    pool: Arc<PacketPool>,
}

pub(crate) struct WgTxToken<'a> {
    queue: &'a mut VecDeque<Vec<u8>>,
    pool: &'a PacketPool,
}

impl smoltcp::phy::Device for WgSmoltcpDevice {
    type RxToken<'a>
        = WgRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = WgTxToken<'a>
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: smoltcp::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx_queue.pop_front()?;
        let rx_pool = self.pool.clone();
        Some((
            WgRxToken {
                packet,
                pool: rx_pool,
            },
            WgTxToken {
                queue: &mut self.tx_queue,
                pool: &self.pool,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: smoltcp::time::Instant) -> Option<Self::TxToken<'_>> {
        Some(WgTxToken {
            queue: &mut self.tx_queue,
            pool: &self.pool,
        })
    }

    fn capabilities(&self) -> smoltcp::phy::DeviceCapabilities {
        let mut caps = smoltcp::phy::DeviceCapabilities::default();
        caps.medium = smoltcp::phy::Medium::Ip;
        caps.max_transmission_unit = usize::from(self.mtu);
        caps
    }
}

impl smoltcp::phy::RxToken for WgRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let WgRxToken { packet, pool } = self;
        let result = f(&packet);
        pool.put(packet);
        result
    }
}

impl<'a> smoltcp::phy::TxToken for WgTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = self.pool.get_with_len(len);
        let result = f(&mut buf);
        self.queue.push_back(buf);
        result
    }
}

pub(crate) enum SocketType {
    Tcp,
    Udp,
}

pub(crate) struct PendingSocket {
    pub(crate) handle: smoltcp::iface::SocketHandle,
    pub(crate) socket_type: SocketType,
}

pub(crate) struct StackState {
    pub(crate) device: WgSmoltcpDevice,
    pub(crate) iface: smoltcp::iface::Interface,
    pub(crate) sockets: smoltcp::iface::SocketSet<'static>,
    pub(crate) pending_close: Vec<PendingSocket>,
}

pub(crate) struct VirtualStack {
    pub(crate) state: Mutex<StackState>,
    pub(crate) notify: Notify,
    pub(crate) lock_waiters: std::sync::Mutex<Vec<Waker>>,
    pub(crate) pending_close_queue: crossbeam_queue::SegQueue<PendingSocket>,
}

impl VirtualStack {
    pub(crate) fn register_waiter(&self, waker: &Waker) {
        let mut waiters = self.lock_waiters.lock().unwrap_or_else(|e| e.into_inner());
        if !waiters.iter().any(|registered| registered.will_wake(waker)) {
            waiters.push(waker.clone());
        }
    }

    pub(crate) fn wake_waiters(&self) {
        let waiters = {
            let mut waiters = self.lock_waiters.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *waiters)
        };
        for waiter in waiters {
            waiter.wake();
        }
    }

    pub(crate) async fn poll_until<T>(
        &self,
        _socket_handle: smoltcp::iface::SocketHandle,
        timeout_secs: u64,
        mut check: impl FnMut(&mut smoltcp::iface::SocketSet) -> Option<Result<T>>,
    ) -> Result<T> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
        loop {
            let notified = self.notify.notified();
            {
                let mut state = self.state.lock().await;
                if let Some(result) = check(&mut state.sockets) {
                    return result;
                }
            }
            if tokio::time::Instant::now() >= deadline {
                bail!("Operation timed out after {timeout_secs}s");
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                bail!("Operation timed out after {timeout_secs}s");
            }
        }
    }
}

pub(crate) const NUM_SHARDS: usize = 16;
pub(crate) const TCP_SOCKET_BUFFER_SIZE: usize = 32 * 1024;
pub(crate) const UDP_PACKET_BUFFER_SIZE: usize = 65536;
pub(crate) const UDP_PACKET_METADATA_COUNT: usize = 64;
pub(crate) const DEFAULT_IDLE_POLL_INTERVAL: Duration = Duration::from_millis(5);

pub(crate) struct ShardedStack {
    pub(crate) shards: Vec<Arc<VirtualStack>>,
    pub(crate) port_to_shard: dashmap::DashMap<u16, usize>,
    pub(crate) next_shard: AtomicUsize,
    pub(crate) next_local_port: AtomicU16,
}

impl ShardedStack {
    pub(crate) fn new(shards: Vec<Arc<VirtualStack>>) -> Self {
        Self {
            shards,
            port_to_shard: dashmap::DashMap::new(),
            next_shard: AtomicUsize::new(0),
            next_local_port: AtomicU16::new(crate::tunnel::EPHEMERAL_PORT_START),
        }
    }

    pub(crate) fn next_ephemeral_port(&self) -> Result<u16, &'static str> {
        for _ in 0..16384 {
            let port = self.next_local_port.fetch_add(1, Ordering::Relaxed);
            if port < crate::tunnel::EPHEMERAL_PORT_START {
                self.next_local_port
                    .store(crate::tunnel::EPHEMERAL_PORT_START, Ordering::Relaxed);
                continue;
            }
            if !self.port_to_shard.contains_key(&port) {
                return Ok(port);
            }
        }
        Err("ephemeral port space exhausted")
    }

    pub(crate) fn pick_shard(&self) -> usize {
        self.next_shard.fetch_add(1, Ordering::Relaxed) % self.shards.len()
    }

    pub(crate) fn register_port(&self, port: u16, shard_idx: usize) {
        self.port_to_shard.insert(port, shard_idx);
    }

    pub(crate) fn unregister_port(&self, port: u16) {
        self.port_to_shard.remove(&port);
    }

    pub(crate) fn shard_for_port(&self, port: u16) -> Option<usize> {
        self.port_to_shard.get(&port).map(|r| *r)
    }

    pub(crate) fn shard(&self, idx: usize) -> &Arc<VirtualStack> {
        &self.shards[idx]
    }
}

pub(crate) fn parse_dst_port(packet: &[u8]) -> Option<u16> {
    if packet.is_empty() {
        return None;
    }
    let version = packet[0] >> 4;
    let (protocol, hdr_len) = match version {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = (packet[0] & 0x0F) as usize * 4;
            (packet[9], ihl)
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            (packet[6], 40)
        }
        _ => return None,
    };
    if protocol != 6 && protocol != 17 {
        return None;
    }
    if packet.len() < hdr_len + 4 {
        return None;
    }
    Some(u16::from_be_bytes([
        packet[hdr_len + 2],
        packet[hdr_len + 3],
    ]))
}

pub(crate) fn smoltcp_now() -> smoltcp::time::Instant {
    static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let epoch = EPOCH.get_or_init(std::time::Instant::now);
    smoltcp::time::Instant::from_millis(epoch.elapsed().as_millis() as i64)
}

pub(crate) fn socket_addr_to_ip_endpoint(addr: SocketAddr) -> smoltcp::wire::IpEndpoint {
    match addr {
        SocketAddr::V4(v4) => {
            let octets = v4.ip().octets();
            smoltcp::wire::IpEndpoint::new(
                smoltcp::wire::IpAddress::Ipv4(smoltcp::wire::Ipv4Address::new(
                    octets[0], octets[1], octets[2], octets[3],
                )),
                v4.port(),
            )
        }
        SocketAddr::V6(v6) => smoltcp::wire::IpEndpoint::new(
            smoltcp::wire::IpAddress::Ipv6(std::net::Ipv6Addr::from(v6.ip().octets())),
            v6.port(),
        ),
    }
}

pub(crate) fn ip_endpoint_to_socket_addr(endpoint: smoltcp::wire::IpEndpoint) -> SocketAddr {
    match endpoint.addr {
        smoltcp::wire::IpAddress::Ipv4(v4) => SocketAddr::V4(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::new(
                v4.octets()[0],
                v4.octets()[1],
                v4.octets()[2],
                v4.octets()[3],
            ),
            endpoint.port,
        )),
        smoltcp::wire::IpAddress::Ipv6(v6) => SocketAddr::V6(std::net::SocketAddrV6::new(
            std::net::Ipv6Addr::from(v6.octets()),
            endpoint.port,
            0,
            0,
        )),
    }
}
