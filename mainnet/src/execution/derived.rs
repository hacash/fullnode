//! HVM and standard Hacash rules for an independently identified action set.
//! The caller supplies its genesis and dispatch table. Historical duplicate
//! allowances and the mainnet genesis allocation never enter this engine.

use super::transaction_rules::bind_hvm;
use crate::{CoinbaseTx, Mainnet, MintAction, X16rs};
use base::consensus::MintParams;
use base::params::ParamTable;
use base::state::StateLayer;
use base::types::BlockRef;
use base::upgrade::UpgradeFlags;
use engine::{EngineConfig, ExecutionConfig};
use hvm::{HvmConfig, HvmTx};
use std::sync::Arc;
use sys::{Rerr, Ret};

#[derive(Clone)]
pub struct DerivedEngine<A> {
    chain_id: u32,
    genesis: BlockRef<A, CoinbaseTx>,
    initial_state: Arc<Vec<(Vec<u8>, Vec<u8>)>>,
    host: fn(u16) -> Option<hvm::ActionCall>,
}

impl<A: MintAction> DerivedEngine<A> {
    pub fn new(
        chain_id: u32,
        genesis: BlockRef<A, CoinbaseTx>,
        initial_state: Vec<(Vec<u8>, Vec<u8>)>,
        host: fn(u16) -> Option<hvm::ActionCall>,
    ) -> Ret<Self> {
        if chain_id == crate::params::MAINNET_CHAIN_ID
            || genesis.hash() == field::Hash::from(crate::params::GENESIS_HASH)
        {
            return Err(sys::errc(
                "derived_identity",
                "choose an independent chain ID and genesis",
            ));
        }
        let body = genesis.block();
        if body.header.height != 0
            || body.header.version != base::types::header::BLOCK_VERSION
            || body.header.prev_hash != field::Hash::default()
            || !matches!(
                body.txs.first().map(|tx| tx.tx()),
                Some(base::types::Transaction::Prelude(_))
            )
            || genesis.hash() != crate::block_hash(0, &body.header.encode_intro())
            || body.txs.len() != body.header.tx_count as usize
            || base::types::calculate_mrklroot(&body.tx_hashes()) != body.header.mrkl_root
        {
            return Err(sys::errc(
                "derived_genesis",
                "invalid genesis block or hash",
            ));
        }
        hvm::HostTable::bind_standard(host)?;
        Ok(Self {
            chain_id,
            genesis,
            initial_state: Arc::new(initial_state),
            host,
        })
    }
}

impl<A: MintAction> base::ProtocolTypes for DerivedEngine<A> {
    type Action = A;
    type Prelude = CoinbaseTx;
}

impl<A: MintAction> EngineConfig for DerivedEngine<A> {
    type Hasher = X16rs;
    fn address_policy(&self) -> chain_policy::ChainPolicy {
        Mainnet.address_policy()
    }
    fn params(&self) -> Ret<ParamTable> {
        Mainnet.params()
    }
    fn chain_id(&self) -> u32 {
        self.chain_id
    }
    fn mint_params(&self) -> MintParams {
        Mainnet.mint_params()
    }
    fn flags_at(&self, _: u64) -> UpgradeFlags {
        // No historical FitSH disable window on a newly created network.
        mainnet_exec_params::current_flags()
    }
    fn genesis(&self) -> Ret<BlockRef<A, CoinbaseTx>> {
        Ok(self.genesis.clone())
    }
    fn genesis_state_rows(&self) -> Ret<Vec<(Vec<u8>, Vec<u8>)>> {
        Ok(self.initial_state.as_ref().clone())
    }
}

impl<A: MintAction + base::ActionDispatch<TxExt = HvmTx>> ExecutionConfig for DerivedEngine<A> {
    type Shared = Arc<HvmConfig>;
    type TxExt = HvmTx;

    fn bind_execution(
        &self,
        table: &ParamTable,
        policy: &chain_policy::ChainPolicy,
    ) -> Ret<Self::Shared> {
        bind_hvm(table, policy, self.host)
    }
    fn new_extension(shared: &Self::Shared) -> HvmTx {
        Mainnet::new_extension(shared)
    }
    fn begin_block(shared: &Self::Shared, layer: &mut dyn StateLayer, height: u64) -> Rerr {
        Mainnet::begin_block(shared, layer, height)
    }
    fn end_block(
        shared: &Self::Shared,
        layer: &mut dyn StateLayer,
        height: u64,
        fast: bool,
    ) -> Rerr {
        Mainnet::end_block(shared, layer, height, fast)
    }
}
