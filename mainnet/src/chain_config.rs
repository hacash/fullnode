//! Assemble the live writer with the mainnet validator, local admission policy and fork
//! choice.

use crate::{params, Chain, Mainnet, MainnetHooks, MainnetRules, STATE_DB_VERSION};

/// Execution capability required by the default Hacash admission and pool rules.
pub trait HacashEngine:
    engine::ExecutionConfig<Prelude = crate::CoinbaseTx, Action: crate::MintAction>
{
}
impl<T> HacashEngine for T where
    T: engine::ExecutionConfig<Prelude = crate::CoinbaseTx, Action: crate::MintAction>
{
}

pub struct HacashChain<E>(std::marker::PhantomData<E>);

impl<E: HacashEngine> chain::ChainConfig for HacashChain<E> {
    type Engine = E;
    type Validator = MainnetRules;
    type Admission = MainnetHooks<E::Action>;
    type Choice = base::consensus::LongestHeightForkChoice;
}

pub fn boot_chain(
    store: &dyn engine::storage::BootStore,
    window: u64,
    stopping: impl Fn() -> bool + Sync,
) -> sys::Ret<Chain> {
    boot_chain_with_options(store, window, stopping, Default::default(), false, |_| {})
}

pub fn boot_chain_with_options(
    store: &dyn engine::storage::BootStore,
    window: u64,
    stopping: impl Fn() -> bool + Sync,
    options: chain::ChainOptions,
    diamond_form: bool,
    notify: impl Fn(chain::RecoveryProgress),
) -> sys::Ret<Chain> {
    Chain::boot_with_options(
        store,
        STATE_DB_VERSION,
        || Mainnet { diamond_form },
        MainnetRules::new(),
        MainnetHooks::live(params::mint_params()),
        base::consensus::LongestHeightForkChoice,
        window,
        stopping,
        options,
        notify,
    )
}

impl<E: HacashEngine + Clone> HacashChain<E> {
    /// Boot a new network. The mainnet historical validator, hooks and
    /// identity remain exclusive to boot_chain_with_options.
    pub fn boot_derived(
        engine: E,
        store: &dyn engine::storage::BootStore,
        window: u64,
        stopping: impl Fn() -> bool + Sync,
        options: chain::ChainOptions,
        notify: impl Fn(chain::RecoveryProgress),
    ) -> sys::Ret<chain::Chain<Self>> {
        let mint = engine.mint_params();
        Self::validate_derived(&engine)?;
        chain::Chain::boot_with_options(
            store,
            STATE_DB_VERSION,
            || engine.clone(),
            MainnetRules::derived(&mint),
            MainnetHooks::derived(mint),
            base::consensus::LongestHeightForkChoice,
            window,
            stopping,
            options,
            notify,
        )
    }

    pub fn validate_derived(engine: &E) -> sys::Rerr {
        if engine.chain_id() == params::MAINNET_CHAIN_ID
            || engine.genesis()?.hash() == field::Hash::from(params::GENESIS_HASH)
        {
            return Err(sys::errc(
                "derived_identity",
                "choose an independent chain ID and genesis",
            ));
        }
        let mint = engine.mint_params();
        if mint.difficulty_adjust_blocks == 0
            || mint.difficulty_group_blocks == 0
            || !mint
                .difficulty_adjust_blocks
                .is_multiple_of(mint.difficulty_group_blocks)
            || mint.each_block_target_time == 0
            || mint.max_block_txs == 0
            || mint.max_block_size == 0
            || mint.max_tx_size == 0
            || mint.max_tx_size > mint.max_block_size
        {
            return Err(sys::errc(
                "derived_params",
                "invalid Hacash mint limits or difficulty window",
            ));
        }
        Ok(())
    }
}
