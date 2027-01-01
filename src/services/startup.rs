//! Start each enabled service and wait for readiness before declaring the node live.

use super::RunningServices;
use super::{report_cleanup, status_line, App, Extensions};
use crate::display::DisplayService;
use crate::Fullnode;
use app::host::check_running;
use sys::display::{flush, write, Message};

impl Fullnode {
    fn miner_availability(&self) -> (bool, bool) {
        #[cfg(feature = "mining")]
        {
            (self.block_miner.is_some(), self.diamond_miner.is_some())
        }
        #[cfg(not(feature = "mining"))]
        {
            (false, false)
        }
    }
}

impl Extensions<mainnet::MainnetChain> for RunningServices {
    fn indexed(&mut self, app: &App) -> sys::Rerr {
        let host = &self.host;
        let handle = &app.handle();
        let node = &host.node;
        if host.display.enable {
            if let Ok(head) = node.node.reader().head() {
                status_line(&format!(
                    "[Chain] Opened {} at height {}",
                    host.storage, head.height
                ));
            }
            self.display = Some(DisplayService::start(node, &host.display)?);
        }
        check_running(handle)?;
        #[cfg(all(unix, any(feature = "leveldb", feature = "redb")))]
        if let Some(dir) = &host.snapshot_dir {
            let reader = node.node.reader().clone();
            match db::online::SnapshotService::start(dir, move |socket, stop| {
                let stable = reader.stable_blocks()?;
                db::online::send(
                    socket,
                    stop,
                    stable.snapshot(),
                    &mainnet::supply::audit_keys().each_ref().map(Vec::as_slice),
                )
            }) {
                Ok(service) => self.snapshot = Some(service),
                Err(e) => sys::notice!("[Snapshot] online audit unavailable: {e}"),
            }
        }
        Ok(())
    }

    fn connected(
        &mut self,
        app: &App,
        _network: Option<&hacash_net::Service<mainnet::MainnetChain>>,
    ) -> sys::Rerr {
        #[cfg(any(feature = "http-api", feature = "mining"))]
        let host = &mut self.host;
        let handle = &app.handle();
        #[cfg(feature = "http-api")]
        let (peers, peer_list) = (self.peers.take(), self.peer_list.take());
        #[cfg(feature = "mining")]
        if let Some(bidder) = &host.auto_bidder {
            let failure = handle.clone();
            self.auto_bid = Some(
                bidder.start_with_display(host.display.enable, move |error| {
                    failure.report_failure("diamond bidder", error)
                })?,
            );
        }
        check_running(handle)?;
        #[cfg(feature = "http-api")]
        let config = host.server;
        #[cfg(feature = "http-api")]
        if config.enable && config.listen_port != 0 {
            let services = fullnode_api::Services {
                blocks: _network.map(|n| n.block_announcements()),
                relay: _network.map(|n| n.tx_relay()),
                #[cfg(feature = "mining")]
                block_miner: host.block_miner(),
                #[cfg(feature = "mining")]
                diamond_miner: host.diamond_miner(),
                submit_gate: super::submit_gate(std::mem::take(&mut host.submit_gates)),
                log_delete_auth_hash: host.log_delete_auth_hash.take(),
                ..Default::default()
            };
            let mut routes = fullnode_api::routes_for_host(
                host.node.clone(),
                config,
                services,
                move || peers.as_ref().map_or(0, |count| count()),
                move || peer_list.as_ref().map_or_else(Vec::new, |list| list()),
                fullnode_api::HostCapabilities {
                    mining: cfg!(feature = "mining"),
                },
            );
            for extend in host.api_extensions.drain(..) {
                extend(&mut routes);
            }
            let http = app.http()?;
            self.api = Some(app.start_service("API", move |stop| {
                http.serve(
                    routes,
                    config,
                    2 * (mainnet::params::MAX_BLOCK_SIZE + 100),
                    stop.into(),
                )
            })?);
        }
        Ok(())
    }

    fn ready(
        &self,
        network: Option<&hacash_net::Service<mainnet::MainnetChain>>,
        index: bool,
        external: bool,
    ) -> sys::Rerr {
        let host = &self.host;
        #[cfg(feature = "mining")]
        let auto_bid = self.auto_bid.is_some();
        #[cfg(not(feature = "mining"))]
        let auto_bid = false;
        let status = host.node.node.status()?;
        if host.display.enable {
            use node::SyncStatus::*;
            let sync = match status.sync {
                LocalReady => "local chain ready",
                NetworkPending | NetworkReady => "waiting for peers",
                Synchronizing => "synchronizing",
                Synced => "synced",
                HeightLimited => "height limit reached",
                Publishing => "publishing chain head",
            };
            let mode = if network.is_some() {
                "online"
            } else {
                "offline"
            };
            let production = if status.production_allowed {
                "allowed"
            } else {
                "paused"
            };
            let mut message = Message::default();
            write!(
                message,
                "[Node] Ready ({mode}) | {sync} | block production {production}"
            );
            #[cfg(feature = "http-api")]
            if self.api.is_some() {
                let address =
                    std::net::SocketAddr::new(host.server.listen_ip, host.server.listen_port);
                write!(message, "\n[API] Listening on http://{address}");
            }
            let (block, diamond) = host.miner_availability();
            let services = [
                (index, "indexer"),
                (external, "external service"),
                (block, "block miner"),
                (diamond, "diamond miner"),
                (auto_bid, "auto bid"),
            ]
            .into_iter()
            .filter_map(|(enabled, name)| enabled.then_some(name))
            .collect::<Vec<_>>();
            if !services.is_empty() {
                write!(message, "\n[Services] {}", services.join(", "));
            }
            flush!(message);
        }
        Ok(())
    }

    fn stop(&mut self) {
        #[cfg(feature = "mining")]
        {
            self.host.stop_miners();
            if let Some(auto_bid) = &self.auto_bid {
                auto_bid.stop();
            }
        }
    }

    fn join(&mut self, app: &App) {
        let handle = &app.handle();
        if let Some(task) = self.api.take() {
            report_cleanup(handle, "API shutdown", app.runtime().block_on(task.join()));
        }
        #[cfg(feature = "mining")]
        if let Some(auto_bid) = self.auto_bid.take() {
            report_cleanup(handle, "diamond bidder", auto_bid.join());
        }
    }

    fn join_indexed(&mut self, app: &App) {
        let handle = &app.handle();
        #[cfg(all(unix, any(feature = "leveldb", feature = "redb")))]
        drop(self.snapshot.take());
        if let Some(display) = self.display.take() {
            report_cleanup(handle, "block display shutdown", display.join());
        }
    }

    fn stopped(&mut self) {
        if self.host.display.enable {
            status_line("[Node] Stopped");
        }
    }
}
