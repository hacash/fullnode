//! Open the chain, attach the pool and prepare network and mining services in dependency
//! order.

use super::{check_running, display};
use crate::{Fullnode, FullnodeConfig};
use app::shutdown::ShutdownHandle;
use app::App;
use mainnet::PoolPolicyConfig;
#[cfg(feature = "mining")]
use miner::{BlockMiner, DiamondBidder, DiamondMiner};
#[cfg(feature = "mining")]
use std::sync::Arc;
use sys::Ret;

impl FullnodeConfig {
    pub(super) fn prepare(self, app: App, handle: &ShutdownHandle) -> Ret<Fullnode> {
        let Self {
            storage,
            chain,
            pool_groups,
            minimum_fee_purity,
            p2p,
            #[cfg(feature = "mining")]
            mining,
            #[cfg(feature = "http-api")]
            server,
            #[cfg(feature = "http-api")]
            log_delete_auth_hash,
            display,
            indexer,
            pool_policy: replacement,
            ..
        } = self;
        check_running(handle)?;
        let pool_policy = PoolPolicyConfig {
            #[cfg(not(feature = "mining"))]
            miner_reward: None,
            minimum_fee_purity,
            #[cfg(feature = "mining")]
            miner_reward: mining.block.as_ref().map(|block| block.reward()),
        };
        let supply_audit = chain.supply_audit;
        let (host, node) = super::open_node(
            app,
            app::host::Plan {
                storage: &storage,
                network: p2p,
                service_bits: mainnet::DIAMOND_RELAY_SERVICE_BIT,
                indexer,
            },
            |store, stop| {
                display::with_recovery(display.enable, |notify| {
                    mainnet::boot_chain_with_options(
                        store,
                        chain.unstable_block,
                        || stop.is_stopping(),
                        chain.options,
                        chain.diamond_form,
                        notify,
                    )
                })
            },
            pool_groups,
            pool_policy,
            replacement,
        )?;
        if supply_audit {
            check_running(handle)?;
            if display.enable {
                sys::display::line("[SupplyAudit] Checking restored canonical state...");
            }
            let result = node.node.reader().read_canonical(|head, state| {
                let tip = head.tip();
                let mut audit = mainnet::supply::Audit::new(tip.height, tip.block_hash, state)?;
                head.scan_state(|key, raw| {
                    check_running(handle)?;
                    audit.observe(key, raw).map(|_| ())
                })?;
                audit.finish()
            });
            check_running(handle)?;
            match result {
                Ok(report) if report.balanced => {
                    if display.enable {
                        sys::display::line(&report.summary);
                    }
                }
                Ok(report) => sys::notice!("{}", report.summary),
                Err(error) => sys::notice!("[SupplyAudit] ERROR: {error}"),
            }
        }
        #[cfg(feature = "mining")]
        let network = host.network();
        #[cfg(feature = "mining")]
        let block_miner = mining
            .block
            .map(|config| {
                BlockMiner::new(
                    Arc::clone(&node),
                    config,
                    network
                        .as_ref()
                        .map(|network| network.block_announcements()),
                )
            })
            .transpose()?
            .map(Arc::new);
        #[cfg(feature = "mining")]
        let (auto_bidder, diamond_miner) = if let Some(bid) = mining.bid {
            let bidder = Arc::new(DiamondBidder::new(
                Arc::clone(&node),
                bid.account,
                bid.config,
                network.as_ref().map(|network| network.tx_relay()),
            )?);
            let diamond = bid
                .diamond
                .then(|| DiamondMiner::new(Arc::clone(&bidder)))
                .transpose()?
                .map(Arc::new);
            (bid.auto_bid.then_some(bidder), diamond)
        } else {
            (None, None)
        };
        check_running(handle)?;
        Ok(Fullnode {
            #[cfg(feature = "http-api")]
            server,
            #[cfg(feature = "http-api")]
            log_delete_auth_hash,
            storage: storage.name(),
            #[cfg(all(unix, any(feature = "leveldb", feature = "redb")))]
            snapshot_dir: storage
                .data_dir()
                .map(|root| db::state_dir(root, mainnet::STATE_DB_VERSION)),
            node,
            host: Some(host),
            #[cfg(feature = "mining")]
            block_miner,
            #[cfg(feature = "mining")]
            diamond_miner,
            #[cfg(feature = "mining")]
            auto_bidder,
            #[cfg(feature = "http-api")]
            api_extensions: Vec::new(),
            #[cfg(feature = "http-api")]
            submit_gates: Vec::new(),
            display,
        })
    }
}
