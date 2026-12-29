//! Mainnet host wiring for standalone processes and embedded nodes.

use crate::{App, RuntimeConfig};
use sys::{errc, Ret};
use tokio::runtime::{Builder, Runtime};

pub fn build(config: &RuntimeConfig) -> Ret<Runtime> {
    Builder::new_multi_thread()
        .worker_threads(config.worker_threads())
        .max_blocking_threads(config.max_blocking_threads())
        .enable_all()
        .build()
        .map_err(|error| errc("app_runtime", format!("start runtime: {error}")))
}

/// Attach the mainnet drivers to the selected Tokio runtime.
pub fn from_runtime(runtime: Runtime) -> App {
    #[cfg(feature = "http-api")]
    let http = runtime_tokio::Axum::new(runtime.handle().clone());
    let app = App::new(runtime_tokio::owned(runtime));
    #[cfg(feature = "http-api")]
    let app = app.with_http(std::sync::Arc::new(http));
    app
}

/// Embedded nodes use the owner's shutdown handle.
pub fn app(config: &RuntimeConfig) -> Ret<App> {
    Ok(from_runtime(build(config)?))
}

/// Install process signals before opening storage or starting services.
pub fn process(config: &RuntimeConfig) -> Ret<App> {
    with_signals(build(config)?)
}

pub fn with_signals(runtime: Runtime) -> Ret<App> {
    let mut signal = Box::pin(process_signal());
    let initial = runtime.block_on(std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::future::Future::poll(signal.as_mut(), cx))
    }));
    let mut app = from_runtime(runtime);
    match initial {
        std::task::Poll::Ready(result) => {
            result.map_err(|error| errc("app_signal", format!("shutdown signal: {error}")))?;
            app.handle().request_stop();
        }
        std::task::Poll::Pending => app.listen_for_stop(signal)?,
    }
    Ok(app)
}

#[cfg(unix)]
async fn process_signal() -> std::io::Result<()> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let signal = tokio::select! {
        signal = interrupt.recv() => signal,
        signal = terminate.recv() => signal,
    };
    signal.ok_or_else(|| std::io::Error::other("signal stream closed"))
}

#[cfg(not(unix))]
async fn process_signal() -> std::io::Result<()> {
    tokio::signal::ctrl_c().await
}
