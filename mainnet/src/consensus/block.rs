use sys::{codes, errc, Rerr};

use super::headers;
use base::consensus::{BlockHistory, MintParams};
use base::state::StateRead;
use base::types::{BlockPkgView, TxProtocol as _};
use chain::BlockValidator;

use crate::consensus::coinbase;
use crate::consensus::difficulty::DifficultyGnr;
use crate::consensus::difficulty::HistoryTarget;
use crate::params;
use crate::CoinbaseTx;
use base::types::{BlockRef, Transaction};

/// The deterministic mainnet rules.
#[derive(Clone, Debug)]
pub struct MainnetRules {
    difficulty: DifficultyGnr,
    mainnet_history: bool,
}

impl MainnetRules {
    /// Rules over the mainnet mint parameters.
    pub fn new() -> Self {
        Self::from_mint_params(&params::mint_params())
    }

    /// New chains use current PoW encoding and enforce coinbase and parent
    /// difficulty from height one. Only the historical mainnet skips these checks.
    pub fn derived(mint: &MintParams) -> Self {
        Self {
            mainnet_history: false,
            ..Self::from_mint_params(mint)
        }
    }

    pub(crate) fn from_mint_params(mint: &MintParams) -> Self {
        Self {
            difficulty: DifficultyGnr::from_mint_params(mint),
            mainnet_history: true,
        }
    }
}

impl Default for MainnetRules {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: base::ActionConf + Clone + 'static> BlockValidator<A, CoinbaseTx> for MainnetRules {
    /// Check the PoW bound against the header’s claimed difficulty.
    fn validate_stateless(&self, block: &BlockRef<A, CoinbaseTx>, _mint: &MintParams) -> Rerr {
        let header = &block.block().header;
        if self.mainnet_history {
            return headers::check_claim(header, block.hash());
        }
        let target = super::difficulty::difficulty_target(header.difficulty);
        if super::difficulty::hash_bigger_than(block.hash().as_ref(), &target) {
            return Err(errc(
                codes::LEDGER_RULE,
                "PoW hash exceeds claimed difficulty target",
            ));
        }
        Ok(())
    }

    fn validate_block_time(
        &self,
        header: &base::types::BlockHeader,
        parent: &base::types::BlockHeader,
        validation_time: u64,
    ) -> Rerr {
        headers::check_time(header, parent, validation_time)
    }

    /// Old `check_block_before_execute` (coinbase
    /// reward, PRIVAKEY author, ASERT target + PoW bound).
    fn validate_against_parent(
        &self,
        block: &BlockRef<A, CoinbaseTx>,
        parent: &dyn BlockPkgView,
        history: &dyn BlockHistory,
        _validation_time: u64,
        _flags: base::upgrade::UpgradeFlags,
    ) -> Rerr {
        let gnr = &self.difficulty;
        let header = &block.block().header;
        let curhei = header.height;

        let Some(first) = block.block().txs.first() else {
            return Err(errc(
                codes::LEDGER_RULE,
                "block has no transactions; a prelude transaction is required",
            ));
        };
        let Transaction::Prelude(ptx) = first.tx() else {
            return Err(errc(
                codes::LEDGER_RULE,
                "mainnet prelude tx must be coinbase",
            ));
        };

        // Old `verify_coinbase`: reward == scheduled reward at `curhei`.
        coinbase::verify_coinbase(curhei, &ptx.reward)?;

        // Old pre-ASERT branch: the PRIVAKEY author check only applies from
        // `adjust_blocks * 200` on; below that the whole difficulty domain
        // is unchecked on mainnet.
        let author = ptx.author();
        if gnr.is_pre_asert_mainnet(curhei) {
            if !self.mainnet_history {
                let previous = parent.header().difficulty;
                let expected = if previous == 0 {
                    super::difficulty::LOWEST_DIFFICULTY
                } else {
                    previous
                };
                if header.difficulty != expected {
                    return Err(errc(codes::LEDGER_RULE, "unexpected pre-ASERT difficulty"));
                }
            }
            if !self.mainnet_history || curhei >= gnr.adjust_blocks().saturating_mul(200) {
                coinbase::verify_coinbase_privakey(author)?;
            }
            return Ok(());
        }

        // ASERT heights: PRIVAKEY author always, then the ASERT target and
        // the PoW bound (old `difficulty.target` dispatches to
        // `target_asert` here).
        coinbase::verify_coinbase_privakey(author)?;
        let target = gnr.target_asert(
            parent.header().difficulty,
            curhei,
            header.timestamp.value(),
            history,
        )?;
        headers::check_target(header, &target, || block.hash())
    }

    /// Bidding-book checks are handled by the chain admission hooks.
    fn verify_after_state(
        &self,
        _block: &BlockRef<A, CoinbaseTx>,
        _new_state: &dyn StateRead,
        _parent_state: &dyn StateRead,
    ) -> Rerr {
        Ok(())
    }
}
