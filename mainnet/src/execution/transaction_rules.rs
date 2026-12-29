//! Select the transaction VM and recognize the historical duplicate by height and transaction ID.

use std::sync::Arc;

use protocol::exec::{TxRuleContext, TxRules};

use crate::{Mainnet, MainnetAction};
use base::params::ParamTable;
use base::state::StateLayer;
use hvm::{HvmConfig, HvmTx};
use sys::{Rerr, Ret};

pub(super) fn bind_hvm(
    table: &ParamTable,
    policy: &chain_policy::ChainPolicy,
    host: fn(u16) -> Option<hvm::ActionCall>,
) -> Ret<Arc<HvmConfig>> {
    let proto = table.get_shared::<protocol::params::ProtocolParams>()?;
    let [compute, resource, storage] =
        mainnet_exec_params::LIMITS.map(|limit| proto.decode_gas_budget(limit));
    let gas = hvm::gas::GasExtra::new(0, compute, resource, storage);
    HvmConfig::bind(
        hvm::rt::SpaceCap::new(0),
        gas,
        hvm::rt::GasTable::new(0),
        hvm::HostTable::bind_standard(host)?,
        hvm::Builtin,
        table,
        policy.clone(),
    )
}

impl engine::ExecutionConfig for Mainnet {
    type Shared = Arc<HvmConfig>;
    type TxExt = HvmTx;

    fn bind_execution(
        &self,
        table: &ParamTable,
        policy: &chain_policy::ChainPolicy,
    ) -> Ret<Self::Shared> {
        bind_hvm(table, policy, MainnetAction::host_fn)
    }

    fn new_extension(shared: &Self::Shared) -> HvmTx {
        HvmTx::new(Arc::clone(shared))
    }

    fn begin_block(shared: &Self::Shared, layer: &mut dyn StateLayer, height: u64) -> Rerr {
        shared.begin_block(layer, height)
    }

    fn end_block(
        shared: &Self::Shared,
        layer: &mut dyn StateLayer,
        height: u64,
        fast: bool,
    ) -> Rerr {
        shared.end_block(layer, height, fast)
    }

    fn tx_rules(&self) -> &dyn TxRules {
        &MainnetTxRules
    }
}

struct MainnetTxRules;

impl TxRules for MainnetTxRules {
    fn allow_duplicate(&self, _: &TxRuleContext, tx_id: &field::Hash, seen_height: u64) -> bool {
        const HISTORICAL_DUPLICATE_TX: [u8; field::Hash::SIZE] = [
            0xf2, 0x2d, 0xeb, 0x27, 0xdd, 0x28, 0x93, 0x39, 0x7c, 0x2b, 0xc2, 0x03, 0xdd, 0xc9,
            0xbc, 0x90, 0x34, 0xe4, 0x55, 0xfe, 0x63, 0x0d, 0x8e, 0xe3, 0x10, 0xe8, 0xb5, 0xec,
            0xc6, 0xdc, 0x56, 0x28,
        ];
        seen_height == 63_448 && *tx_id == field::Hash::from(HISTORICAL_DUPLICATE_TX)
    }
}
