//! Bind one action set and block prelude to the shared node stack.
//!
//! Consensus owns block validity. Execution supplies the VM and host calls.
//! Admission and bidding control which candidates the local node accepts.

mod actions;
mod consensus;
pub mod params;
pub mod supply;
pub use actions::{AstIf, AstSelect, MainnetAction};
#[cfg(feature = "chain")]
pub use consensus::MainnetRules;
pub use consensus::{block_hash, block_hash_repeat, diamond, CoinbaseTx, X16rs};
#[cfg(feature = "headers")]
pub use consensus::{difficulty_target, headers};
pub use hacash_params::receipt;
pub use params::{MAX_TX_SIZE, MINIMUM_FEE_PURITY};

#[cfg(feature = "chain")]
mod admission;
#[cfg(feature = "chain")]
mod bidding;
#[cfg(feature = "chain")]
mod chain_config;
#[cfg(feature = "execute")]
mod execution;
#[cfg(feature = "chain")]
pub use admission::MainnetHooks;
#[cfg(feature = "chain")]
pub use bidding::{diamond_mint, DiamondBidding, MintAction};
#[cfg(feature = "chain")]
pub use chain_config::{boot_chain, boot_chain_with_options, HacashChain, HacashEngine};
#[cfg(feature = "execute")]
pub use execution::diamond_mint::execute_hacd_mint;
#[cfg(feature = "chain")]
pub use protocol::mainnet::hacd::HacdMint;

#[cfg(feature = "node")]
mod node_config;
#[cfg(feature = "node")]
pub mod production;
#[cfg(feature = "txpool")]
mod txpool;

#[cfg(feature = "txpool")]
pub use self::txpool::{MainnetTxPool, PoolConfig, HACD_MINT, NORMAL};
#[cfg(feature = "node")]
pub use node_config::{
    HacashNetworkConfig, HacashNode, HacashPoolPolicy, MainnetNetworkConfig, MainnetNode,
    MainnetNodeConfig, PoolPolicyConfig, DIAMOND_RELAY_SERVICE_BIT,
};
#[derive(Clone, Copy, Default)]
pub struct Mainnet {
    /// Maintain the address-to-diamond index for this state database.
    pub diamond_form: bool,
}

/// Default configuration for callers that only need the standard chain.
#[allow(non_upper_case_globals)]
pub const Mainnet: Mainnet = Mainnet { diamond_form: false };

base::chain_types! {
    config: Mainnet,
    action: MainnetAction,
    prelude: CoinbaseTx,
    engine,
    #[cfg(feature = "chain")]
    chain: MainnetChain,
    node("node"): node_config::MainnetNetworkConfig,
}

#[cfg(feature = "chain")]
pub type MainnetChain = HacashChain<Mainnet>;
pub const STATE_DB_VERSION: u32 = 2;

#[cfg(feature = "chain")]
pub use execution::DerivedEngine;
