//! Extract the mint from a block and check placement and minimum bid.

use crate::{actions::MainnetAction, params, CoinbaseTx};
use base::types::{Block, TxRef};
use protocol::mainnet::hacd::HacdMint;

/// Closed action sets opt in explicitly. A chain without this business
/// capability must install its own admission and pool policies.
pub trait MintAction: base::ActionConf + Clone + 'static {
    fn hacd_mint(&self) -> Option<&HacdMint>;
}

/// Bind the standard mint variant. A missing or differently typed variant
/// fails at compile time, instead of classifying all bids as regular transfers.
#[macro_export]
macro_rules! bind_hacd_mint {
    ($action:ty) => {
        impl $crate::MintAction for $action {
            fn hacd_mint(&self) -> Option<&$crate::HacdMint> {
                match self {
                    Self::HacdMint(mint) => Some(mint),
                    _ => None,
                }
            }
        }
    };
}
crate::bind_hacd_mint!(MainnetAction);

use base::types::TxProtocol;
use field::{Amount, Hash};
use sys::{codes, errc, Rerr, Ret};

/// The first mint in transaction order. Its index determines placement,
/// its fee competes with local bids, and the hash identifies the winning bid.
pub(super) struct BlockMintHit {
    pub(super) tx_index: usize,
    pub(super) tx_id: Hash,
    pub(super) fee: Amount,
    pub(super) number: u32,
}

pub(super) fn check_diamond_bid(height: u64, hit: &BlockMintHit, mainnet_history: bool) -> Rerr {
    if hit.tx_index != 1 && (!mainnet_history || height > 600_000) {
        return Err(errc(
            codes::LEDGER_RULE,
            "diamond mint transaction must be the first tx in block",
        ));
    }
    check_minimum_bid(height, &hit.fee, hit.number)
}

pub fn minimum_diamond_bid(height: u64, number: u32) -> Ret<Amount> {
    let minimum = Amount::mei(params::block_reward_number(height)?);
    Ok(if number > params::MINIMUM_BID_AFTER {
        minimum
    } else {
        Amount::zero()
    })
}

pub(crate) fn check_minimum_bid(height: u64, fee: &Amount, number: u32) -> Rerr {
    let minimum = minimum_diamond_bid(height, number)?;
    let threshold = params::MINIMUM_BID_AFTER;
    if fee < &minimum && number > threshold {
        return Err(errc(
            codes::LEDGER_RULE,
            format!(
                "diamond bidding fee {} cannot be less than {} after number {}",
                fee.to_fin_string(),
                minimum.to_fin_string(),
                threshold
            ),
        ));
    }
    Ok(())
}

pub(crate) fn diamond_number<A: MintAction>(tx: &TxRef<A, CoinbaseTx>) -> Option<u32> {
    diamond_mint(tx).map(|mint| mint.d.number.uint())
}

pub fn diamond_mint<A: MintAction>(tx: &TxRef<A, CoinbaseTx>) -> Option<&HacdMint> {
    tx.tx().actions().iter().find_map(MintAction::hacd_mint)
}

pub(super) fn find_diamond_mint<A: MintAction>(
    block: &Block<A, CoinbaseTx>,
) -> Option<BlockMintHit> {
    block.txs.iter().enumerate().find_map(|(idx, tx)| {
        diamond_number(tx).map(|number| BlockMintHit {
            tx_index: idx,
            tx_id: tx.id(),
            fee: tx.tx().fee().clone(),
            number,
        })
    })
}
