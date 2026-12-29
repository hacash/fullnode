use ::txpool::{GroupConfig, TxGroupId, TxOrdering};
use sys::{errc, Ret};

use crate::MAX_TX_SIZE;

pub type MainnetTxPool = ::txpool::MemTxPool<crate::Mainnet>;

pub const NORMAL: TxGroupId = TxGroupId(0);
pub const HACD_MINT: TxGroupId = TxGroupId(1);

#[derive(Clone, Copy, Debug)]
pub struct PoolConfig {
    pub normal_capacity: usize,
    pub diamond_capacity: usize,
}

impl PoolConfig {
    pub fn new(normal_capacity: usize, diamond_capacity: usize) -> Self {
        Self {
            normal_capacity,
            diamond_capacity,
        }
    }

    pub fn groups(&self) -> Ret<Vec<GroupConfig>> {
        self.groups_for(MAX_TX_SIZE)
    }

    /// Local byte budgets are a function of this chain's ingress limit.
    pub fn groups_for(&self, max_tx_size: usize) -> Ret<Vec<GroupConfig>> {
        let group = |id, ordering, capacity: usize| -> Ret<GroupConfig> {
            let (max_transactions, max_bytes) = if capacity == 0 {
                (usize::MAX, usize::MAX)
            } else {
                let max_bytes = capacity.checked_mul(max_tx_size).ok_or_else(|| {
                    errc(
                        "mainnet_txpool_capacity",
                        "[txpool].maxs exceeds the byte limit",
                    )
                })?;
                (capacity, max_bytes)
            };
            Ok(GroupConfig {
                id,
                ordering,
                max_transactions,
                max_bytes,
            })
        };
        Ok(vec![
            group(NORMAL, TxOrdering::FeePurity, self.normal_capacity)?,
            group(HACD_MINT, TxOrdering::Fee, self.diamond_capacity)?,
        ])
    }
}
