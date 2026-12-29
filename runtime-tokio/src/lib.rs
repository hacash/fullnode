//! Explicit Tokio adapter for the host's selected runtime.
#![forbid(unsafe_code)]

#[cfg(feature = "http")]
pub use http_axum::Axum;

use futures::future::BoxFuture;
use runtime::{Executor, Listener, Network, Runtime, Stream, TcpListener, TcpStream, Timer};
use std::{future::Future, io, net::SocketAddr, pin::Pin, time::Duration};
use tokio::runtime::Handle;
use tokio_util::compat::{Compat, TokioAsyncReadCompatExt};

struct Backend {
    handle: Handle,
    owner: Option<tokio::runtime::Runtime>,
}

pub fn runtime(handle: Handle) -> Runtime {
    Runtime::new(Backend {
        handle,
        owner: None,
    })
}

pub fn owned(owner: tokio::runtime::Runtime) -> Runtime {
    Runtime::new(Backend {
        handle: owner.handle().clone(),
        owner: Some(owner),
    })
}

impl Drop for Backend {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.take() {
            owner.shutdown_background();
        }
    }
}

// Enter the supplied reactor only for the duration of each poll. A cancelled
// bind or connect drops the underlying operation immediately.
fn on_driver<T: 'static>(
    handle: Handle,
    operation: impl Future<Output = T> + Send + 'static,
) -> BoxFuture<'static, T> {
    let mut operation = Box::pin(operation);
    Box::pin(std::future::poll_fn(move |cx| {
        let _guard = handle.enter();
        operation.as_mut().poll(cx)
    }))
}

impl Executor for Backend {
    fn block_on(&self, task: Pin<&mut dyn Future<Output = ()>>) {
        match &self.owner {
            Some(owner) => owner.block_on(task),
            None => self.handle.block_on(task),
        }
    }

    fn spawn(&self, task: BoxFuture<'static, ()>) {
        self.handle.spawn(task);
    }

    fn spawn_blocking(&self, task: Box<dyn FnOnce() + Send>) {
        self.handle.spawn_blocking(task);
    }
}

impl Timer for Backend {
    fn sleep(&self, duration: Duration) -> BoxFuture<'static, ()> {
        let _guard = self.handle.enter();
        Box::pin(tokio::time::sleep(duration))
    }
}

impl Network for Backend {
    fn bind(&self, address: SocketAddr) -> BoxFuture<'static, io::Result<TcpListener>> {
        on_driver(self.handle.clone(), async move {
            tokio::net::TcpListener::bind(address)
                .await
                .map(|socket| TcpListener::new(SocketListener(socket)))
        })
    }

    fn connect(&self, address: SocketAddr) -> BoxFuture<'static, io::Result<TcpStream>> {
        on_driver(self.handle.clone(), async move {
            let stream = tokio::net::TcpStream::connect(address).await?;
            Ok(TcpStream::new(Socket(stream.compat())))
        })
    }
}

struct SocketListener(tokio::net::TcpListener);

impl Listener for SocketListener {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    fn accept(&self) -> BoxFuture<'_, io::Result<(TcpStream, SocketAddr)>> {
        Box::pin(async move {
            let (stream, address) = self.0.accept().await?;
            Ok((TcpStream::new(Socket(stream.compat())), address))
        })
    }
}

struct Socket(Compat<tokio::net::TcpStream>);

impl Stream for Socket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.get_ref().local_addr()
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.0.get_ref().peer_addr()
    }

    fn set_nodelay(&self, enabled: bool) -> io::Result<()> {
        self.0.get_ref().set_nodelay(enabled)
    }
}

impl futures::io::AsyncRead for Socket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> std::task::Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl futures::io::AsyncWrite for Socket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_close(cx)
    }
}
