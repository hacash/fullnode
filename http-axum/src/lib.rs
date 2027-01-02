//! HTTP/1 transport for the mainnet host.
#![forbid(unsafe_code)]

use axum::extract::{ConnectInfo, Request, State};
use axum::response::Response;
pub use server::http::Server;
use server::http::{Executor, Routes, ServerConfig, Service, ServiceTask, StatusCode};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use sys::shutdown::ShutdownHandle;
use sys::{errf, Ret};
use tokio::runtime::Handle;

#[derive(Clone)]
pub struct Axum {
    handle: Handle,
}

impl Axum {
    /// Select the runtime that owns the listener and request tasks.
    ///
    /// ```compile_fail,E0061
    /// http_axum::Axum::new();
    /// ```
    pub fn new(handle: Handle) -> Self {
        Self { handle }
    }
}

impl Executor for Axum {
    fn spawn_blocking(&self, work: Box<dyn FnOnce() + Send>) {
        self.handle.spawn_blocking(work);
    }

    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        let _guard = self.handle.enter();
        Box::pin(tokio::time::sleep(duration))
    }
}

impl Server for Axum {
    fn serve(
        &self,
        routes: Routes,
        config: ServerConfig,
        max_body: usize,
        stop: ShutdownHandle,
    ) -> Ret<ServiceTask> {
        let address = SocketAddr::new(config.listen_ip, config.listen_port);
        let socket = std::net::TcpListener::bind(address).map_err(|e| errf!("bind API: {e}"))?;
        socket
            .set_nonblocking(true)
            .map_err(|e| errf!("API socket: {e}"))?;
        let _guard = self.handle.enter();
        let listener =
            tokio::net::TcpListener::from_std(socket).map_err(|e| errf!("API listener: {e}"))?;
        let service = Service::new(routes, Arc::new(self.clone()), max_body, stop.clone());
        let router = axum::Router::new()
            .fallback(dispatch)
            .with_state(Arc::new(service));
        let server = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { stop.cancelled().await });
        let handle = self.handle.clone();
        let mut task = Box::pin(std::future::IntoFuture::into_future(server));
        Ok(Box::pin(std::future::poll_fn(move |cx| {
            let _guard = handle.enter();
            task.as_mut()
                .poll(cx)
                .map(|result| result.map_err(|e| errf!("serve API: {e}")))
        })))
    }
}

async fn dispatch(
    State(service): State<Arc<Service>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    service
        .dispatch_with_headers(
            parts.method,
            parts.uri,
            parts.headers,
            peer,
            |limit| async move {
                axum::body::to_bytes(body, limit).await.map_err(|error| {
                    if std::error::Error::source(&error)
                        .is_some_and(|cause| cause.is::<http_body_util::LengthLimitError>())
                    {
                        StatusCode::PAYLOAD_TOO_LARGE
                    } else {
                        StatusCode::BAD_REQUEST
                    }
                })
            },
        )
        .await
        .map(axum::body::Body::from)
}
