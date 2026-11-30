//! Closing a client connection without resetting it. `close(2)` on a socket
//! holding unread input (a request body nobody read) sends an RST, which
//! discards the response bytes still queued for the client. Both backends
//! therefore half-close first and drain what the client still sends, within
//! these bounds: `sendfile_conn::graceful_close` on its socket, hyper through
//! `LingeringClose`, since hyper shuts its stream down and drops it itself.

use std::time::Duration;

/// Input drained at most: a hostile client must not pin the connection.
pub(crate) const DRAIN_BUDGET: usize = 64 * 1024;
/// How long to wait for the client's input and its FIN.
pub(crate) const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

#[cfg(feature = "hyper")]
pub(crate) use hyper_stream::{Linger, LingeringClose};

#[cfg(feature = "hyper")]
mod hyper_stream {
    use std::{
        future::Future as _,
        io::IoSlice,
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::{Context, Poll, ready},
    };

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use super::{DRAIN_BUDGET, DRAIN_TIMEOUT};

    /// Whether the connection's shutdown drains; shared with the service,
    /// which sets it for every request.
    #[derive(Clone, Default)]
    pub(crate) struct Linger(Arc<AtomicBool>);

    impl Linger {
        pub(crate) fn set(&self, linger: bool) {
            self.0.store(linger, Ordering::Relaxed);
        }
    }

    /// Client stream wrapper whose shutdown drains pending input while its
    /// [`Linger`] is set (see the module doc). A tunnel must take it off
    /// ([`Self::into_inner`]): its shutdown is only a half-close, and the
    /// input that follows is tunnel data.
    pub(crate) struct LingeringClose<S> {
        inner: S,
        linger: Linger,
        /// Set once the write side is shut down and the drain has begun.
        deadline: Option<Pin<Box<tokio::time::Sleep>>>,
        drained: usize,
    }

    impl<S> LingeringClose<S> {
        pub(crate) const fn new(inner: S, linger: Linger) -> Self {
            Self {
                inner,
                linger,
                deadline: None,
                drained: 0,
            }
        }

        pub(crate) fn into_inner(self) -> S {
            let Self {
                inner,
                linger: _,
                deadline: _,
                drained: _,
            } = self;
            inner
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for LingeringClose<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for LingeringClose<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
        }

        fn is_write_vectored(&self) -> bool {
            self.inner.is_write_vectored()
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            let this = &mut *self;
            if this.deadline.is_none() {
                ready!(Pin::new(&mut this.inner).poll_shutdown(cx))?;
                if !this.linger.0.load(Ordering::Relaxed) {
                    return Poll::Ready(Ok(()));
                }
            }
            let deadline = this
                .deadline
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(DRAIN_TIMEOUT)));
            let mut scratch = [0u8; 4096];
            while this.drained < DRAIN_BUDGET {
                let mut buf = ReadBuf::new(&mut scratch);
                match Pin::new(&mut this.inner).poll_read(cx, &mut buf) {
                    Poll::Ready(Ok(())) if !buf.filled().is_empty() => {
                        this.drained += buf.filled().len();
                    }
                    // The client's FIN, or nothing left to protect: the
                    // response is already flushed and shut down.
                    Poll::Ready(Ok(()) | Err(_)) => return Poll::Ready(Ok(())),
                    Poll::Pending => return deadline.as_mut().poll(cx).map(Ok),
                }
            }
            Poll::Ready(Ok(()))
        }
    }

    #[cfg(test)]
    mod tests {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        use super::{DRAIN_BUDGET, DRAIN_TIMEOUT, Linger, LingeringClose};

        fn linger(on: bool) -> Linger {
            let linger = Linger::default();
            linger.set(on);
            linger
        }

        #[tokio::test(start_paused = true)]
        async fn late_input_is_drained_after_the_fin() {
            let (mut client, server) = tokio::io::duplex(64);
            let mut server = LingeringClose::new(server, linger(true));
            let closing = tokio::spawn(async move {
                server.shutdown().await.expect("shutdown");
                server.drained
            });
            // The client sees the FIN while the server still drains.
            assert_eq!(client.read(&mut [0; 1]).await.expect("read"), 0);
            assert!(!closing.is_finished());
            client.write_all(&[0; 16]).await.expect("late body");
            drop(client);
            assert_eq!(closing.await.expect("closing"), 16);
        }

        #[tokio::test(start_paused = true)]
        async fn a_shutdown_without_linger_leaves_the_input_unread() {
            let (mut client, server) = tokio::io::duplex(64);
            let mut server = LingeringClose::new(server, linger(false));
            client.write_all(b"unread").await.expect("write");
            server.shutdown().await.expect("shutdown");
            let mut data = [0; 6];
            server.read_exact(&mut data).await.expect("read");
            assert_eq!(&data, b"unread");
        }

        #[tokio::test(start_paused = true)]
        async fn the_drain_is_bounded_in_time_and_bytes() {
            let (_silent, server) = tokio::io::duplex(64);
            let start = tokio::time::Instant::now();
            let mut server = LingeringClose::new(server, linger(true));
            server.shutdown().await.expect("shutdown");
            assert!(start.elapsed() >= DRAIN_TIMEOUT);

            let (mut client, server) = tokio::io::duplex(2 * DRAIN_BUDGET);
            client
                .write_all(&vec![0; 2 * DRAIN_BUDGET])
                .await
                .expect("flood");
            let start = tokio::time::Instant::now();
            let mut server = LingeringClose::new(server, linger(true));
            server.shutdown().await.expect("shutdown");
            assert_eq!(server.drained, DRAIN_BUDGET);
            assert!(start.elapsed() < DRAIN_TIMEOUT);
        }
    }
}
