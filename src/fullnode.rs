//! Access the opened node and miners, register extensions and release resources on drop.

use super::Fullnode;
#[cfg(feature = "http-api")]
use super::Routes;
use app::shutdown::ShutdownHandle;
use mainnet::MainnetNode;
#[cfg(feature = "mining")]
use miner::{BlockMiner, DiamondMiner};
use std::future::Future;
use std::sync::Arc;
use sys::Ret;

impl Fullnode {
    /// Share the opened node and extend the lifetime of its database.
    /// Stop external writes and release the handle before host shutdown.
    pub fn node(&self) -> Arc<MainnetNode> {
        Arc::clone(&self.node)
    }

    /// Obtain the configured block miner, if enabled.
    #[cfg(feature = "mining")]
    pub fn block_miner(&self) -> Option<Arc<BlockMiner>> {
        self.block_miner.clone()
    }

    /// Obtain the configured diamond miner, if enabled.
    #[cfg(feature = "mining")]
    pub fn diamond_miner(&self) -> Option<Arc<DiamondMiner>> {
        self.diamond_miner.clone()
    }

    /// Obtain a handle for cooperative shutdown.
    pub fn shutdown_handle(&self) -> ShutdownHandle {
        self.host.as_ref().expect("prepared host").shutdown_handle()
    }

    /// Register an external service to be prepared synchronously, in registration order.
    pub fn with_service<F>(
        mut self,
        service: impl FnOnce(ShutdownHandle) -> Ret<F> + Send + 'static,
    ) -> Self
    where
        F: Future<Output = sys::Rerr> + Send + 'static,
    {
        self.host
            .as_mut()
            .expect("prepared host")
            .add_service(service);
        self
    }

    #[cfg(feature = "http-api")]
    pub fn with_routes(mut self, extend: impl FnOnce(&mut Routes) + Send + 'static) -> Self {
        self.api_extensions.push(Box::new(extend));
        self
    }

    /// Add a host policy for HTTP block and miner submissions, checked in registration order.
    #[cfg(feature = "http-api")]
    pub fn with_block_submit_gate(
        mut self,
        gate: impl Fn() -> sys::Rerr + Send + Sync + 'static,
    ) -> Self {
        self.submit_gates.push(Arc::new(gate));
        self
    }

    #[cfg(feature = "mining")]
    pub(super) fn stop_miners(&mut self) {
        if let Some(miner) = self.block_miner.take() {
            miner.stop();
        }
        if let Some(miner) = self.diamond_miner.take() {
            miner.stop();
        }
    }
}

impl Drop for Fullnode {
    fn drop(&mut self) {
        if let Some(host) = &self.host {
            host.shutdown_handle().request_stop();
        }
        #[cfg(feature = "mining")]
        self.stop_miners();
    }
}
