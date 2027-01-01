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
        let mut flags = params::flags_at(height);
        if self.diamond_form {
            flags.0 |= hacash_params::DIAMOND_FORM_FLAG;
        }
        flags
    }

    fn protocol_rules_at(&self, height: u64) -> ProtocolRules {
        params::protocol_rules_at(height)
    }

    fn genesis(&self) -> Ret<BlockRef> {
        genesis::genesis()
    }

    fn genesis_state_rows(&self) -> Ret<Vec<(Vec<u8>, Vec<u8>)>> {
        genesis::genesis_state_rows(self.diamond_form)
    }

    fn validate_state(&self, state: &dyn engine::state::StateRead) -> sys::Rerr {
        self.validate_diamond_form(state.get(base::corestate::DIAMOND_FORM_KEY)?.as_deref())
    }
}

impl Mainnet {
    /// Check the same persistent marker at startup and during offline inspection.
    pub fn validate_diamond_form(&self, marker: Option<&[u8]>) -> sys::Rerr {
        let stored = match marker {
            Some([0]) => false,
            Some([1]) => true,
            _ => {
                return Err(sys::errc(
                    "diamond_form_invalid",
                    "missing or invalid diamond_form state marker",
                ))
            }
        };
        if stored != self.diamond_form {
            return Err(sys::errc("diamond_form_mismatch", format!(
                "[chain].diamond_form={} conflicts with this database (diamond_form={stored}). Restore the original setting or initialize a separate data directory.",
                self.diamond_form
            )));
        }
        Ok(())
    }
}

#[cfg(feature = "chain")]
mod derived;
#[cfg(feature = "chain")]
pub use derived::DerivedEngine;
