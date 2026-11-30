//! VM top-level transaction actions: `ContractDeploy` (40), `ContractUpdate` (41),
//! `ContractMainCall` (44), `P2SHScriptProve` (46); params come from `Registry.vm_params()`.
pub(crate) mod contract;
#[cfg(feature = "execute")]
pub(crate) mod contract_exec;
pub(crate) mod maincall;
#[cfg(feature = "execute")]
pub(crate) mod maincall_exec;
pub(crate) mod p2sh;
#[cfg(feature = "execute")]
pub(crate) mod p2sh_exec;
pub(crate) mod p2sh_tool;

pub use contract::{
    CONTRACT_DEPLOY_CHARGE_OVERHEAD_BYTES, ContractDeploy, ContractStoreAnalysis, ContractUpdate,
    ContractUpdateAnalysis, contract_deploy_charge_bytes,
};
#[cfg(feature = "execute")]
pub use contract_exec::{
    ContractStorageFeeQuote, analyze_contract_store, analyze_contract_update,
    contract_protocol_cost_min, quote_contract_storage_fee,
};
pub use maincall::ContractMainCall;
pub use p2sh::{
    MerkelStuffs, P2SHScriptProve, P2shEntryPayload, PosiHash, ScriptmhCalc, UnlockScript,
};
pub use p2sh_tool::{P2shLeaf, P2shLeafSpec, P2shMerkleTree, P2shTool, P2shTreeCalc};

/// `codeconf` type bits. Authority: `crate::rt::CodeType::TYPE_MASK`.
pub const CODECONF_TYPE_MASK: u8 = crate::rt::CodeType::TYPE_MASK;
/// `codeconf` reserved bits (must be zero). Authority: `crate::rt::CodeConf::RESERVED_MASK`.
pub const CODECONF_RESERVED_MASK: u8 = crate::rt::CodeConf::RESERVED_MASK;

/// Public code-type name for a full `codeconf` byte. Reserved bits and unknown
/// type bits fail via `CodeConf::parse`; callers that need a hard error use this
/// before formatting an infallible description.
pub fn codeconf_type_name(raw: u8) -> crate::rt::VmrtRes<&'static str> {
    Ok(match crate::rt::CodeConf::parse(raw)?.code_type() {
        crate::rt::CodeType::Bytecode => "bytecode",
        crate::rt::CodeType::IRNode => "irnode",
        crate::rt::CodeType::RV64IM => "rv64im",
    })
}
