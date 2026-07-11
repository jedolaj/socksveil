use super::stack::{
    PendingSocket, ShardedStack, SocketType, StackState, VirtualStack, ip_endpoint_to_socket_addr,
    socket_addr_to_ip_endpoint,
};
use anyhow::anyhow;
use std::sync::Arc;
use std::task::Poll;
use tokio::io::{AsyncRead, AsyncWrite};

pub struct VirtualTcpStream {
    pub(crate) handle: smoltcp::iface::SocketHandle,
    pub(crate) stack: Arc<VirtualStack>,
    pub(crate) local_port: u16,
    pub(crate) stacks: Arc<ShardedStack>,
}

impl VirtualTcpStream {
    fn try_lock_stack(
        &self,
        cx: &mut std::task::Context<'_>,
    ) -> Option<tokio::sync::MutexGuard<'_, StackState>> {
        match self.stack.state.try_lock() {
            Ok(state) => Some(state),
            Err(_) => {
                self.stack.register_waiter(cx.waker());
                self.stack.state.try_lock().ok()
            }
        }
    }

    fn enqueue_close(&self) {
        self.stack.pending_close_queue.push(PendingSocket {
            handle: self.handle,
            socket_type: SocketType::Tcp,
        });
        self.stack.notify.notify_one();
        self.stack.wake_waiters();
    }
}

impl Drop for VirtualTcpStream {
    fn drop(&mut self) {
        self.stacks.unregister_port(self.local_port);
        self.enqueue_close();
    }
}

impl AsyncRead for VirtualTcpStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();

        let mut state = match this.try_lock_stack(cx) {
            Some(state) => state,
            None => return Poll::Pending,
        };

        let socket = state
            .sockets
            .get_mut::<smoltcp::socket::tcp::Socket>(this.handle);

        let result = if socket.can_recv() {
            match socket.recv(|data| {
                let len = data.len().min(buf.remaining());
                buf.put_slice(&data[..len]);
                (len, len)
            }) {
                Ok(_) => {
                    this.stack.notify.notify_one();
                    Poll::Ready(Ok(()))
                }
                Err(smoltcp::socket::tcp::RecvError::Finished) => Poll::Ready(Ok(())),
                Err(smoltcp::socket::tcp::RecvError::InvalidState) => {
                    Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::NotConnected,
                        "tcp socket in invalid state for recv",
                    )))
                }
            }
        } else if !socket.is_open() || socket.state() == smoltcp::socket::tcp::State::CloseWait {
            Poll::Ready(Ok(()))
        } else {
            socket.register_recv_waker(cx.waker());
            this.stack.notify.notify_one();
            Poll::Pending
        };

        drop(state);
        this.stack.wake_waiters();
        result
    }
}

impl AsyncWrite for VirtualTcpStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();

        let mut state = match this.try_lock_stack(cx) {
            Some(state) => state,
            None => return Poll::Pending,
        };

        let socket = state
            .sockets
            .get_mut::<smoltcp::socket::tcp::Socket>(this.handle);

        let result = if socket.can_send() {
            match socket.send_slice(buf) {
                Ok(n) => {
                    this.stack.notify.notify_one();
                    Poll::Ready(Ok(n))
                }
                Err(smoltcp::socket::tcp::SendError::InvalidState) => {
                    Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::NotConnected,
                        "tcp socket in invalid state for send",
                    )))
                }
            }
        } else if !socket.is_open() {
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "tcp socket closed",
            )))
        } else {
            socket.register_send_waker(cx.waker());
            this.stack.notify.notify_one();
            Poll::Pending
        };

        drop(state);
        this.stack.wake_waiters();
        result
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.stack.notify.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let mut state = match this.try_lock_stack(cx) {
            Some(state) => state,
            None => return Poll::Pending,
        };
        let socket = state
            .sockets
            .get_mut::<smoltcp::socket::tcp::Socket>(this.handle);
        socket.close();
        this.stack.notify.notify_one();
        drop(state);
        this.stack.wake_waiters();
        Poll::Ready(Ok(()))
    }
}

pub struct VirtualUdpSocket {
    handle: smoltcp::iface::SocketHandle,
    stack: Arc<VirtualStack>,
    local_port: u16,
    stacks: Arc<ShardedStack>,
}

impl VirtualUdpSocket {
    pub(crate) fn new(
        handle: smoltcp::iface::SocketHandle,
        stack: Arc<VirtualStack>,
        local_port: u16,
        stacks: Arc<ShardedStack>,
    ) -> Self {
        Self {
            handle,
            stack,
            local_port,
            stacks,
        }
    }

    pub async fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> std::io::Result<(usize, std::net::SocketAddr)> {
        self.stack
            .poll_until(self.handle, 30, |sockets| {
                let socket = sockets.get_mut::<smoltcp::socket::udp::Socket>(self.handle);
                if socket.can_recv() {
                    match socket.recv_slice(buf) {
                        Ok((len, metadata)) => {
                            Some(Ok((len, ip_endpoint_to_socket_addr(metadata.endpoint))))
                        }
                        Err(e) => Some(Err(anyhow!("UDP recv error: {e}"))),
                    }
                } else {
                    None
                }
            })
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))
    }

    pub async fn send_to(&self, buf: &[u8], addr: std::net::SocketAddr) -> std::io::Result<usize> {
        let endpoint = socket_addr_to_ip_endpoint(addr);

        let len = buf.len();

        let result = self
            .stack
            .poll_until(self.handle, 30, |sockets| {
                let socket = sockets.get_mut::<smoltcp::socket::udp::Socket>(self.handle);
                if socket.can_send() {
                    match socket.send_slice(buf, endpoint) {
                        Ok(()) => Some(Ok(len)),
                        Err(e) => Some(Err(anyhow!("UDP send error: {e}"))),
                    }
                } else {
                    None
                }
            })
            .await;

        result.map_err(|e| std::io::Error::other(e.to_string()))
    }
}

impl Drop for VirtualUdpSocket {
    fn drop(&mut self) {
        self.stacks.unregister_port(self.local_port);
        self.stack.pending_close_queue.push(PendingSocket {
            handle: self.handle,
            socket_type: SocketType::Udp,
        });
        self.stack.notify.notify_one();
        self.stack.wake_waiters();
    }
}
