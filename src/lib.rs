//! Hacash mainnet application.
//!
//! 1. Supply [`FullnodeSettings`] or use [`launch`] for CLI and INI input.
//! 2. [`FullnodeConfig::new`] validates settings before any resources open.
//! 3. [`FullnodeConfig::open`] restores the chain and prepares the node.
//! 4. Register routes and services before [`Fullnode::start`] or [`Fullnode::run`].
//! 5. [`RunningFullnode`] owns the running services until shutdown.

mod assembly;
mod cli;
mod config;
mod display;
mod fullnode;
mod services;
mod settings;
#[cfg(feature = "tokio-host")]
pub mod tokio_host;
pub use app::App;

pub use app::config::RuntimeConfig;
pub use cli::{launch, launch_with_policy};
#[cfg(all(target_os = "linux", feature = "leveldb"))]
pub use db::configure_node_process;
pub use db::{Backend, StoragePlan};
pub use mainnet::params::{GENESIS_HASH as MAINNET_GENESIS, MAINNET_CHAIN_ID};
#[cfg(feature = "mining")]
pub use settings::{BidSettings, MiningConfig};
pub use settings::{ChainSettings, DisplayConfig, FullnodeSettings, PoolCapacities};

#[cfg(feature = "http-api")]
pub use server::http::ServerConfig;
#[cfg(feature = "http-api")]
pub use server::http::{Output, Routes};
pub use services::RunningFullnode;

use std::sync::Arc;

use mainnet::MainnetNode;
#[cfg(feature = "mining")]
use miner::{BlockMiner, DiamondBidder, DiamondMiner};

/// Canonical lowercase genesis hash used by Next HTTP clients.
pub fn mainnet_genesis_hex() -> &'static str {
    use sys::ToHex;
    static HEX: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| MAINNET_GENESIS.to_hex());
    HEX.as_str()
}

type IndexFactory = app::host::IndexFactory<mainnet::MainnetChain>;
#[cfg(feature = "http-api")]
type ApiExtension = Box<dyn FnOnce(&mut Routes) + Send>;

/// Validated settings and optional index factory consumed by [`FullnodeConfig::open`].
pub struct FullnodeConfig {
    #[cfg(feature = "http-api")]
    server: ServerConfig,
    #[cfg(feature = "http-api")]
    log_delete_auth_hash: Option<String>,
    runtime: RuntimeConfig,
    storage: StoragePlan,
    chain: ChainSettings,
    pool_groups: Vec<txpool::GroupConfig>,
    minimum_fee_purity: u64,
    p2p: hacash_net::ValidatedConfig,
    #[cfg(feature = "mining")]
    mining: MiningConfig,
    display: DisplayConfig,
    indexer: Option<IndexFactory>,
    pool_policy: Option<assembly::PolicyFactory<mainnet::Mainnet>>,
}

type PreparedHost = app::host::Prepared<mainnet::MainnetChain, mainnet::MainnetNetworkConfig>;

/// The opened node and its components. Background services are started by start or run.
pub struct Fullnode {
    #[cfg(feature = "http-api")]
    server: ServerConfig,
    #[cfg(feature = "http-api")]
    log_delete_auth_hash: Option<String>,
    storage: &'static str,
    #[cfg(all(unix, any(feature = "leveldb", feature = "redb")))]
    snapshot_dir: Option<std::path::PathBuf>,
    node: Arc<MainnetNode>,
    host: Option<PreparedHost>,
    #[cfg(feature = "mining")]
    block_miner: Option<Arc<BlockMiner>>,
    #[cfg(feature = "mining")]
    diamond_miner: Option<Arc<DiamondMiner>>,
    #[cfg(feature = "mining")]
    auto_bidder: Option<Arc<DiamondBidder>>,
    #[cfg(feature = "http-api")]
    api_extensions: Vec<ApiExtension>,
    #[cfg(feature = "http-api")]
    submit_gates: Vec<fullnode_api::SubmitGate>,
    display: DisplayConfig,
}

mod derived;
pub use derived::DerivedConfig;

#[cfg(feature = "test-support")]
pub use cli::test_support;
