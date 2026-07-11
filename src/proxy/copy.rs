use super::COPY_BUF_POOL_SIZE;
use crate::tunnel::COPY_BUF_SIZE;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{self, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(super) type CopyBufPool = Arc<crossbeam_queue::ArrayQueue<Box<[u8]>>>;

pub(super) fn new_copy_buf_pool() -> CopyBufPool {
    let pool = crossbeam_queue::ArrayQueue::new(COPY_BUF_POOL_SIZE);
    for _ in 0..COPY_BUF_POOL_SIZE {
        let _ = pool.push(vec![0u8; COPY_BUF_SIZE].into_boxed_slice());
    }
    Arc::new(pool)
}

pub(super) fn get_copy_buf(pool: &CopyBufPool) -> Box<[u8]> {
    pool.pop()
        .unwrap_or_else(|| vec![0u8; COPY_BUF_SIZE].into_boxed_slice())
}

fn return_copy_buf(pool: &CopyBufPool, buf: Box<[u8]>) {
    let _ = pool.push(buf);
}

struct CopyBuffer {
    buf: Box<[u8]>,
    pos: usize,
    cap: usize,
    amt: u64,
    read_done: bool,
}

impl CopyBuffer {
    fn from_pooled(buf: Box<[u8]>) -> Self {
        Self {
            buf,
            pos: 0,
            cap: 0,
            amt: 0,
            read_done: false,
        }
    }

    fn poll_copy<R, W>(
        &mut self,
        cx: &mut task::Context<'_>,
        reader: &mut Pin<&mut R>,
        writer: &mut Pin<&mut W>,
    ) -> Poll<std::io::Result<u64>>
    where
        R: AsyncRead + ?Sized,
        W: AsyncWrite + ?Sized,
    {
        loop {
            if self.pos < self.cap {
                match writer
                    .as_mut()
                    .poll_write(cx, &self.buf[self.pos..self.cap])
                {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "write zero",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.pos += n;
                        self.amt += n as u64;
                        continue;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            if self.read_done {
                return match writer.as_mut().poll_flush(cx) {
                    Poll::Ready(Ok(())) => Poll::Ready(Ok(self.amt)),
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Pending => Poll::Pending,
                };
            }

            self.pos = 0;
            self.cap = 0;
            let mut read_buf = ReadBuf::new(&mut self.buf);
            match reader.as_mut().poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let n = read_buf.filled().len();
                    if n == 0 {
                        self.read_done = true;
                    } else {
                        self.cap = n;
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

pub(super) async fn copy_bidirectional_pooled<A, B>(
    a: &mut A,
    b: &mut B,
    buf_a: Box<[u8]>,
    buf_b: Box<[u8]>,
    pool: &CopyBufPool,
) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut a_to_b = CopyBuffer::from_pooled(buf_a);
    let mut b_to_a = CopyBuffer::from_pooled(buf_b);
    let mut a_to_b_done = false;
    let mut b_to_a_done = false;
    let mut a_to_b_amt = 0u64;
    let mut b_to_a_amt = 0u64;

    let result = std::future::poll_fn(|cx| {
        if !a_to_b_done {
            let mut a_pin = Pin::new(&mut *a);
            let mut b_pin = Pin::new(&mut *b);
            match a_to_b.poll_copy(cx, &mut a_pin, &mut b_pin) {
                Poll::Ready(Ok(amt)) => {
                    a_to_b_done = true;
                    a_to_b_amt = amt;
                    let _ = Pin::new(&mut *b).poll_shutdown(cx);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }
        }

        if !b_to_a_done {
            let mut b_pin = Pin::new(&mut *b);
            let mut a_pin = Pin::new(&mut *a);
            match b_to_a.poll_copy(cx, &mut b_pin, &mut a_pin) {
                Poll::Ready(Ok(amt)) => {
                    b_to_a_done = true;
                    b_to_a_amt = amt;
                    let _ = Pin::new(&mut *a).poll_shutdown(cx);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }
        }

        if a_to_b_done && b_to_a_done {
            Poll::Ready(Ok((a_to_b_amt, b_to_a_amt)))
        } else {
            Poll::Pending
        }
    })
    .await;

    return_copy_buf(pool, a_to_b.buf);
    return_copy_buf(pool, b_to_a.buf);

    result
}
