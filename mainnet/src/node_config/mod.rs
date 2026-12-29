//! Open the node with mainnet network and transaction pool settings.

use std::sync::Arc;

use field::Hash;
use node::transactions::NodeTransactions;
use node::{LocalChain, NodeConfig};
use sys::shutdown::HoldGuard;
use sys::Ret;
use txpool::TxPool;

use crate::bidding::DiamondBidding;
use crate::{HacashChain, HacashEngine, Mainnet};
use node::transactions::PoolPolicy;

mod pool_policy;
pub use pool_policy::{HacashPoolPolicy, PoolPolicyConfig};

#[derive(Default)]
pub struct MainnetNodeConfig {
    pub pool: PoolPolicyConfig,
    pub requires_network_for_production: bool,
    pub try_hold: Option<Box<dyn Fn() -> Option<HoldGuard> + Send + Sync>>,
    pub on_failure: Option<Box<dyn Fn(sys::Error) + Send + Sync>>,
}

pub const DIAMOND_RELAY_SERVICE_BIT: u64 = 1 << 3;

pub type MainnetNetworkConfig = HacashNetworkConfig<Mainnet>;
pub type MainnetNode = HacashNode<Mainnet>;

pub struct HacashNetworkConfig<E> {
    identity: (u32, Hash),
    max_tx_bytes: usize,
    marker: std::marker::PhantomData<E>,
    requires_network_for_production: bool,
}

impl<E: HacashEngine> NodeConfig for HacashNetworkConfig<E> {
    type Chain = LocalChain<HacashChain<E>>;

    fn identity(&self) -> (u32, Hash) {
        self.identity
    }

    fn requires_network_for_production(&self) -> bool {
        self.requires_network_for_production
    }

    fn max_tx_bytes(&self) -> usize {
        self.max_tx_bytes
    }
}

pub struct HacashNode<E: HacashEngine> {
    bidding: Arc<DiamondBidding<E::Action>>,
    pub node: Arc<node::Node<HacashNetworkConfig<E>>>,
    pub transactions: Arc<NodeTransactions<HacashChain<E>>>,
}

impl<E: HacashEngine> HacashNode<E> {
    pub fn open(
        chain: chain::Chain<HacashChain<E>>,
        pool: Arc<dyn TxPool<E>>,
        config: MainnetNodeConfig,
    ) -> Ret<Self> {
        let policy = Arc::new(HacashPoolPolicy::new(&chain, config.pool));
        Self::open_with_policy(chain, pool, config, policy)
    }

    /// Replace the local policy without changing network identity or pool storage.
    pub fn open_with_policy(
        chain: chain::Chain<HacashChain<E>>,
        pool: Arc<dyn TxPool<E>>,
        config: MainnetNodeConfig,
        policy: Arc<dyn PoolPolicy<HacashChain<E>>>,
    ) -> Ret<Self> {
        let network = HacashNetworkConfig {
            requires_network_for_production: config.requires_network_for_production,
            identity: chain.codec().identity(),
            max_tx_bytes: chain.codec().mint_params().max_tx_size,
            marker: std::marker::PhantomData,
        };
        let bidding = Arc::clone(chain.admission().bidding());
        let mut local = LocalChain::new(chain)?;
        if let Some(try_hold) = config.try_hold {
            local = local.with_admission(try_hold);
        }
        let (mut node, transactions) =
            node::Node::open_with_pool(network, Arc::new(local), pool, policy)?;
        if let Some(on_failure) = config.on_failure {
            node.set_failure_handler(on_failure);
        }
        Ok(Self {
            bidding,
            node: Arc::new(node),
            transactions,
        })
    }

    pub fn pending_replay_count(&self) -> usize {
        self.bidding.pending_count()
    }

    pub fn average_fee_purity(&self) -> Ret<u64> {
        let minimum = self.transactions.minimum_fee_purity();
        let samples = self.node.reader().fee_samples()?;
        if samples.is_empty() {
            return Ok(minimum);
        }
        let total: u128 = samples
            .iter()
            .map(|sample| {
                if sample.tx_count >= 30 {
                    sample.middle_third_fee_purity.unwrap_or(minimum) as u128
                } else {
                    minimum as u128
                }
            })
            .sum();
        Ok((total / samples.len() as u128) as u64)
    }
}
