//! The engine configuration selects the mainnet hash function, parameters, genesis and
//! host catalog.

pub(crate) mod diamond_mint;
mod transaction_rules;

use crate::consensus::genesis;
use base::consensus::MintParams;
use base::params::ParamTable;
use base::tx_view::ProtocolRules;
use base::upgrade::UpgradeFlags;
use engine::EngineConfig;
use sys::Ret;

use crate::{BlockRef, Mainnet, X16rs};
use mainnet_exec_params as params;

impl EngineConfig for Mainnet {
    fn address_policy(&self) -> chain_policy::ChainPolicy {
        hacash_params::address_policy()
    }
    type Hasher = X16rs;

    fn params(&self) -> Ret<ParamTable> {
        let table = params::execution_profile().params;
        hvm::validate_params(&table)?;
        Ok(table)
    }

    fn chain_id(&self) -> u32 {
        params::MAINNET_CHAIN_ID
    }

    fn mint_params(&self) -> MintParams {
        params::mint_params()
    }

    fn flags_at(&self, height: u64) -> UpgradeFlags {
        params::flags_at(height)
    }

    fn protocol_rules_at(&self, height: u64) -> ProtocolRules {
        params::protocol_rules_at(height)
    }

    fn genesis(&self) -> Ret<BlockRef> {
        genesis::genesis()
    }

    fn genesis_state_rows(&self) -> Ret<Vec<(Vec<u8>, Vec<u8>)>> {
        genesis::genesis_state_rows()
    }
}

#[cfg(feature = "chain")]
mod derived;
#[cfg(feature = "chain")]
pub use derived::DerivedEngine;
