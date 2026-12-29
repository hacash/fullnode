//! Start services only after the node opens. Join them even on partial startup failure.

mod startup;

#[cfg(feature = "http-api")]
use std::sync::Arc;

use app::host::{report_cleanup, Extensions};
use app::shutdown::{ShutdownHandle, StopReason};
use app::{App, ServiceTask};
#[cfg(feature = "mining")]
use miner::DiamondAutoBidder;
use sys::Ret;

use crate::display::{status_line, DisplayService};
use crate::Fullnode;

impl Fullnode {
    /// Start all configured services and wait for readiness, outside the runtime.
    pub fn start(mut self) -> Ret<RunningFullnode> {
        let prepared = self.host.take().expect("prepared host");
        let services = RunningServices {
            #[cfg(feature = "http-api")]
            peers: prepared.network().map(|n| Box::new(n.peer_count()) as _),
            #[cfg(feature = "http-api")]
            peer_list: prepared.network().map(|n| Box::new(n.peer_list()) as _),
            host: self,
            display: None,
            api: None,
            #[cfg(all(unix, any(feature = "leveldb", feature = "redb")))]
            snapshot: None,
            #[cfg(feature = "mining")]
            auto_bid: None,
        };
        Ok(RunningFullnode(prepared.start_with(services)?))
    }

    /// Start and wait for shutdown, outside the runtime.
    pub fn run(self) -> sys::Rerr {
        let handle = self.shutdown_handle();
        match self.start() {
            Ok(running) => running.wait(),
            Err(error)
                if error.is("host_start_cancelled")
                    && matches!(handle.reason(), Some(StopReason::Requested)) =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}

/// Owns the running host and its services. Wait, shut down, and drop this
/// handle from outside the runtime where blocking is permitted.
pub struct RunningFullnode(
    app::host::Running<mainnet::MainnetChain, mainnet::MainnetNetworkConfig, RunningServices>,
);

impl RunningFullnode {
    pub fn shutdown_handle(&self) -> ShutdownHandle {
        self.0.shutdown_handle()
    }
    pub fn wait(self) -> sys::Rerr {
        self.0.wait()
    }
    pub fn shutdown(self) -> sys::Rerr {
        self.0.shutdown()
    }
}

struct RunningServices {
    host: Fullnode,
    #[cfg(feature = "http-api")]
    peers: Option<Box<dyn Fn() -> usize + Send + Sync>>,
    #[cfg(feature = "http-api")]
    peer_list: Option<Box<dyn Fn() -> Vec<node::network::PeerInfo> + Send + Sync>>,
    #[cfg(all(unix, any(feature = "leveldb", feature = "redb")))]
    snapshot: Option<db::online::SnapshotService>,
    display: Option<DisplayService>,
    #[cfg(feature = "mining")]
    auto_bid: Option<DiamondAutoBidder>,
    api: Option<ServiceTask>,
}

#[cfg(feature = "http-api")]
fn submit_gate(gates: Vec<fullnode_api::SubmitGate>) -> Option<fullnode_api::SubmitGate> {
    if gates.is_empty() {
        return None;
    }
    Some(Arc::new(move || {
        for gate in &gates {
            gate()?;
        }
        Ok(())
    }))
}

#[cfg(feature = "test-support")]
impl Fullnode {
    pub fn storage_name(&self) -> &'static str {
        self.storage
    }
    pub fn has_network(&self) -> bool {
        self.host.as_ref().unwrap().network().is_some()
    }
    #[cfg(feature = "mining")]
    pub fn has_auto_bidder(&self) -> bool {
        self.auto_bidder.is_some()
    }
    #[cfg(feature = "http-api")]
    pub fn server_enabled(&self) -> bool {
        self.server.enable
    }
    #[cfg(feature = "http-api")]
    pub fn take_submit_gate(&mut self) -> Option<fullnode_api::SubmitGate> {
        submit_gate(std::mem::take(&mut self.submit_gates))
    }
}
