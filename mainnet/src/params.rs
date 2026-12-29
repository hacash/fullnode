pub use hacash_params::{
    mint_params, reward_table, address_policy, COMPUTE_LIMIT_BYTE, DIFFICULTY_ADJUST_BLOCKS,
    DIFFICULTY_GROUP_BLOCKS, EACH_BLOCK_TARGET_TIME, GENESIS_HASH, MAINNET_CHAIN_ID,
    MAX_BLOCK_SIZE, MAX_BLOCK_TXS, RESOURCE_LIMIT_BYTE, STORAGE_LIMIT_BYTE,
};

pub const MAX_TX_SIZE: usize = hacash_params::MAX_TX_SIZE as usize;
pub const MINIMUM_FEE_PURITY: u64 = 6_024_000_000;

#[cfg(feature = "execute")]
pub use mainnet_exec_params::{execution_params as param_table, flags_at, protocol_rules_at};

pub const MINIMUM_BID_AFTER: u32 = 107_000;

pub fn block_reward_number(height: u64) -> sys::Ret<u64> {
    hacash_params::reward_table().reward_at(height)
}
