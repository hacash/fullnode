use base::consensus::BlockHistory;
use base::corestate::CoreStateRead;
use base::state::StateRead;
use base::types::BlockHeader;
use chain::ParentBind;
use field::{Address, Amount, Bool, DiamondNumber, Fixed16, Hash, Timestamp, Uint1, Uint5};
use node::transactions::PackingGroup;
pub use protocol::mainnet::hacd::HacdMint;
use sys::{errc, Ret};

pub use crate::bidding::{diamond_mint, minimum_diamond_bid};
pub use crate::consensus::coinbase::verify_coinbase_privakey;
use crate::consensus::difficulty::HistoryTarget;
use crate::consensus::difficulty::{claimed_target, DifficultyGnr, LOWEST_DIFFICULTY};
pub use crate::diamond::{verify_diamond_reward, DiamondRound};
use crate::params::{block_reward_number, mint_params, MAX_BLOCK_TXS};
use crate::{CoinbaseTx, HACD_MINT, NORMAL};

pub fn coinbase(height: u64, reward: Address, message: Fixed16) -> Ret<CoinbaseTx> {
    verify_coinbase_privakey(Some(reward))?;
    Ok(CoinbaseTx {
        address: reward,
        reward: Amount::mei(block_reward_number(height)?),
        message,
        exist: Bool::new(true),
        miner_nonce: Hash::default(),
        witness_count: Uint1::default(),
    })
}

pub fn next_header(
    parent: ParentBind,
    previous: &BlockHeader,
    history: &dyn BlockHistory,
    now: u64,
) -> Ret<(BlockHeader, Hash)> {
    next_header_with_params(parent, previous, history, now, &mint_params(), true)
}

/// Use the same mint parameters and history mode as the originating chain.
pub fn next_header_with_params(
    parent: ParentBind,
    previous: &BlockHeader,
    history: &dyn BlockHistory,
    now: u64,
    mint: &base::consensus::MintParams,
    mainnet_history: bool,
) -> Ret<(BlockHeader, Hash)> {
    if previous.height != parent.height {
        return Err(errc(
            "mainnet_mining_parent",
            "parent header height does not match the production anchor",
        ));
    }
    let height = parent
        .height
        .checked_add(1)
        .filter(|height| *height <= Uint5::MAX)
        .ok_or_else(|| errc("mainnet_mining_height", "next block height is out of range"))?;
    let parent_time = previous.timestamp.value();
    if now <= parent_time || now > Uint5::MAX {
        return Err(errc(
            "mainnet_mining_time",
            "no valid candidate timestamp at the current time",
        ));
    }

    let difficulty = DifficultyGnr::from_mint_params(mint);
    let compact = if difficulty.is_asert_height(height) {
        difficulty
            .target_asert(previous.difficulty, height, now, history)?
            .num
    } else if previous.difficulty == 0 {
        LOWEST_DIFFICULTY
    } else {
        previous.difficulty
    };
    let header = BlockHeader {
        height,
        timestamp: Timestamp::from(now),
        prev_hash: parent.block_hash,
        difficulty: compact,
        ..BlockHeader::default()
    };
    let target = if mainnet_history {
        claimed_target(height, compact)
    } else {
        crate::difficulty_target(compact)
    };
    Ok((header, Hash::from(target)))
}

const MAX_PENDING: usize = MAX_BLOCK_TXS - 1;
const MAX_CANDIDATES: usize = if MAX_PENDING < 4096 {
    MAX_PENDING
} else {
    4096
};
const MAX_NORMAL_SCANS: usize = if MAX_CANDIDATES * 4 < 64 {
    64
} else {
    MAX_CANDIDATES * 4
};

const NORMAL_GROUP: PackingGroup = PackingGroup {
    id: NORMAL,
    max_candidates: MAX_NORMAL_SCANS,
    max_included: MAX_PENDING,
};
const DIAMOND_GROUP: PackingGroup = PackingGroup {
    id: HACD_MINT,
    max_candidates: MAX_CANDIDATES,
    max_included: 1,
};

pub fn packing_groups(height: u64) -> &'static [PackingGroup] {
    if height.is_multiple_of(5) {
        &[DIAMOND_GROUP, NORMAL_GROUP]
    } else {
        &[NORMAL_GROUP]
    }
}

pub fn diamond_round(state: &dyn StateRead) -> Ret<DiamondRound> {
    diamond_round_for(state, Hash::from(crate::consensus::genesis::GENESIS_HASH))
}

/// Seed the first mining round with the selected chain's own genesis hash.
pub fn diamond_round_for(state: &dyn StateRead, genesis: Hash) -> Ret<DiamondRound> {
    let latest = CoreStateRead::wrap(state).latest_diamond()?;
    let previous_number = latest.as_ref().map_or(0, |diamond| diamond.number.uint());
    let number = previous_number
        .checked_add(1)
        .filter(|number| *number <= DiamondNumber::MAX)
        .ok_or_else(|| {
            errc(
                "mainnet_diamond_number",
                "next diamond number is out of range",
            )
        })?;
    let prev_hash = latest.map_or(genesis, |diamond| diamond.born_hash);
    Ok(DiamondRound {
        number: DiamondNumber::from(number),
        prev_hash,
    })
}
