//! Caller settings, defaults, boot nodes and mining options before validation.

use crate::StoragePlan;
use app::config::RuntimeConfig;
use mainnet::{PoolConfig, PoolPolicyConfig};

/// Fullnode configuration independent of CLI, environment and INI files.
pub struct FullnodeSettings {
    pub runtime: RuntimeConfig,
    pub storage: StoragePlan,
    pub chain: ChainSettings,
    pub pool: PoolCapacities,
    pub minimum_fee_purity: u64,
    pub p2p: hacash_net::Config,
    #[cfg(feature = "mining")]
    pub mining: MiningConfig,
    pub display: DisplayConfig,
    #[cfg(feature = "http-api")]
    pub server: crate::ServerConfig,
    /// Literal credential for contract log deletion over the loopback API.
    #[cfg(feature = "http-api")]
    pub log_delete_auth_hash: Option<String>,
}

#[derive(Default)]
pub struct PoolCapacities {
    /// None selects the usual capacity based on whether block mining is enabled.
    /// Zero means unlimited.
    pub normal: Option<usize>,
    pub diamond: Option<usize>,
}

impl PoolCapacities {
    pub(crate) fn resolve(&self, mining: bool) -> PoolConfig {
        let (normal, diamond) = if mining { (2000, 100) } else { (10, 10) };
        PoolConfig::new(
            self.normal.unwrap_or(normal),
            self.diamond.unwrap_or(diamond),
        )
    }
}

pub struct ChainSettings {
    /// Scan the restored mainnet head once before network services start.
    pub supply_audit: bool,
    /// Maintain the address-to-HACD index. Fixed at state initialization.
    pub diamond_form: bool,
    pub unstable_block: u64,
    pub options: chain::ChainOptions,
}

impl Default for ChainSettings {
    fn default() -> Self {
        Self {
            supply_audit: false,
            diamond_form: false,
            unstable_block: 4,
            options: Default::default(),
        }
    }
}

pub struct DisplayConfig {
    /// Enable routine node, network, block, audit and bidding output. Warnings remain visible.
    pub enable: bool,
    pub show_miner_name: bool,
}

impl Default for DisplayConfig {
    fn default() -> Self {
        Self {
            enable: true,
            show_miner_name: false,
        }
    }
}

#[derive(Default)]
#[cfg(feature = "mining")]
pub struct MiningConfig {
    pub block: Option<miner::BlockMinerConfig>,
    pub bid: Option<BidSettings>,
}

pub(crate) const MAINNET_BOOT_NODES: [&str; 4] = [
    "182.92.163.225:3337",
    "3.145.123.7:3337",
    "54.219.80.127:3337",
    "194.163.146.166:3337",
];

impl FullnodeSettings {
    /// Mainnet settings with temporary storage. P2P is enabled with the
    /// mainnet boot peers by default; set p2p.enable to false for offline use.
    pub fn memory() -> Self {
        Self::new(StoragePlan::Memory { receipts: None })
    }

    pub fn new(storage: StoragePlan) -> Self {
        Self {
            runtime: RuntimeConfig::default(),
            storage,
            chain: ChainSettings::default(),
            pool: PoolCapacities::default(),
            minimum_fee_purity: PoolPolicyConfig::default().minimum_fee_purity,
            p2p: hacash_net::Config {
                user_agent: "hacash/0.1",
                // Each outstanding range retains decoded blocks and its wire buffer.
                // Bound both small-block object counts and large-block payloads.
                sync_window: 5,
                sync_max_blocks: 2048,
                sync_max_bytes: 8 * 1024 * 1024,
                boot_nodes: MAINNET_BOOT_NODES
                    .iter()
                    .map(|node| (*node).to_owned())
                    .collect(),
                ..Default::default()
            },
            #[cfg(feature = "mining")]
            mining: MiningConfig::default(),
            display: DisplayConfig::default(),
            #[cfg(feature = "http-api")]
            server: crate::ServerConfig {
                listen_port: 8081,
                ..Default::default()
            },
            #[cfg(feature = "http-api")]
            log_delete_auth_hash: None,
        }
    }
}

impl Default for FullnodeSettings {
    fn default() -> Self {
        Self::memory()
    }
}

#[cfg(feature = "mining")]
pub struct BidSettings {
    pub config: miner::BidConfig,
    pub account: sys::Account,
    pub diamond: bool,
    pub auto_bid: bool,
}
