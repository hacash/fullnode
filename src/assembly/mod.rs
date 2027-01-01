//! Restore storage and assemble the mainnet node. Check for cancellation
//! between stages so startup and service failures share one shutdown path.

mod prepare;
use std::panic::{catch_unwind, AssertUnwindSafe};

use app::host::{check_running, report_start};
use app::App;
use std::sync::Arc;
use sys::Ret;

use crate::display::{self, status_line};
use crate::{Fullnode, FullnodeConfig};

impl FullnodeConfig {
    /// Rebuild stable receipts offline from the canonical block archive.
    pub fn rebuild_receipts(&self, stopping: impl Fn() -> bool + Sync) -> sys::Rerr {
        let store = self.storage.open()?;
        display::with_recovery(self.display.enable, |notify| {
            mainnet::Chain::rebuild_receipts(
                store.as_ref(),
                mainnet::STATE_DB_VERSION,
                || mainnet::Mainnet {
                    diamond_form: self.chain.diamond_form,
                },
                stopping,
                notify,
            )
        })
    }

    pub fn runtime_config(&self) -> &crate::RuntimeConfig {
        &self.runtime
    }

    /// Transfer ownership of the application and its runtime to the host.
    /// The caller may obtain the shutdown handle before opening. Drive this
    /// synchronous entry point and Fullnode::run outside async runtime tasks.
    ///
    /// ```compile_fail,E0061
    /// fn missing_host(config: fullnode::FullnodeConfig) {
    ///     config.open();
    /// }
    /// ```
    pub fn open(self, app: App) -> Ret<Fullnode> {
        let handle = app.handle();
        let display_enabled = self.display.enable;
        let result = catch_unwind(AssertUnwindSafe(|| self.prepare(app, &handle)));
        match report_start(result, &handle) {
            Some(host) => Ok(host),
            None => {
                if display_enabled {
                    status_line("[Node] Stopped");
                }
                if let Some(reason) = handle.reason() {
                    reason.result()?;
                }
                Err(sys::errc("host_start_cancelled", "startup cancelled"))
            }
        }
    }
}

pub(crate) type PolicyFactory<E> = Box<
    dyn FnOnce(
        &chain::Chain<mainnet::HacashChain<E>>,
        mainnet::PoolPolicyConfig,
    ) -> Ret<Arc<dyn node::transactions::PoolPolicy<mainnet::HacashChain<E>>>>,
>;

pub(crate) type Host<E> =
    app::host::Prepared<mainnet::HacashChain<E>, mainnet::HacashNetworkConfig<E>>;

/// Both entry points use exactly this combination of network, pool, and
/// shutdown gate; the chain factory alone selects identity and history.
pub(crate) fn open_node<E: mainnet::HacashEngine>(
    app: App,
    plan: app::host::Plan<'_, mainnet::HacashChain<E>>,
    recover: impl FnOnce(
        &dyn engine::storage::BootStore,
        &app::shutdown::ShutdownHandle,
    ) -> Ret<chain::Chain<mainnet::HacashChain<E>>>,
    groups: Vec<txpool::GroupConfig>,
    defaults: mainnet::PoolPolicyConfig,
    replacement: Option<PolicyFactory<E>>,
) -> Ret<(Host<E>, Arc<mainnet::HacashNode<E>>)> {
    plan.open(
        app,
        recover,
        || txpool::MemTxPool::new(groups),
        |chain, pool, network, handle| {
            let admission = handle.clone();
            let failure = handle.clone();
            let config = mainnet::MainnetNodeConfig {
                pool: defaults,
                requires_network_for_production: network,
                try_hold: Some(Box::new(move || admission.try_hold())),
                on_failure: Some(Box::new(move |error| failure.report_failure("node", error))),
            };
            let pool = Arc::new(pool);
            let node = Arc::new(if let Some(factory) = replacement {
                let policy = factory(&chain, defaults)?;
                if (network || defaults.miner_reward.is_some())
                    && policy.ready_group() != Some(mainnet::HACD_MINT)
                {
                    return Err(sys::errc(
                        "hacash_pool_incompatible",
                        "the diamond relay and block producer require the HACD mint pool group",
                    ));
                }
                mainnet::HacashNode::open_with_policy(chain, pool, config, policy)?
            } else {
                mainnet::HacashNode::open(chain, pool, config)?
            });
            Ok((node.node.clone(), node.transactions.clone(), node))
        },
    )
}
