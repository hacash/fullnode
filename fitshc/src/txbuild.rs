//! T6: compile-time name table and transaction assembly for the test runner.
//!
//! Names resolve only here: account names and deployed contract names →
//! addresses (PLAN observation surface). Transactions are standard wire objects built and
//! signed exactly like production ones (`StdTransaction` + `fill_sign_account`),
//! so the simulation chain executes them unmodified.
//!
//! Addrlist layout (PLAN): `[0]` = the `by` account, then the contracts the
//! call body touches (first-appearance order), then signers not already
//! present. The lib table handed to `vm::fitshc::call_body` mirrors this
//! list, so CALLEXT indices equal addrlist indices.

use std::collections::BTreeMap;

use field::{Address, Amount};
use hacash_params::TX_TYPE_3;
use protocol::action_std::{
    Blob, Message, RequiredSigners, TransferAssetFromTo, TransferAssetTo, TransferHacFromTo,
    TransferHacTo, TransferHacdFromTo, TransferSatFromTo, TransferSatTo,
};
use protocol::tx_std::StdTransaction;
use sys::Account;
use vm::action::{ContractDeploy, ContractMainCall, ContractUpdate, P2SHScriptProve};
use vm::contract::{
    ContractAbstCallList, ContractAddrReplaceAt, ContractAddrReplaceAtList, ContractEdit,
    ContractSto, ContractUserFuncList,
};
use vm::fitshc::call_body::CallBodyLib;

/// The built-in account every file falls back to.
pub const CALLER_NAME: &str = "caller";
pub const CALLER_PASS: &str = "fitshc-caller";

/// Compile-time name table: account names and contract names → addresses.
///
/// WP-R4 (REFACTOR-LIST §4): the table also carries the world-layer base
/// (`state.json` `names`). Fixed anchors with ACCOUNT-version addresses have
/// no passphrase — they live in the third map `passless` (the "Account
/// passphrase Option" landing: pass-missing entries sit alongside pass
/// entries, the `accounts` value type stays untouched, and the frozen
/// track's consumer surface is unchanged). They resolve everywhere `addr_of`
/// does (resolution projection) but can never sign: `account()` reports them
/// with the decision 5 signing-time fault text.
#[derive(Clone, Default)]
pub struct Names {
    pub accounts: BTreeMap<String, Account>,
    pub contracts: BTreeMap<String, Address>,
    /// Fixed world-layer anchors with account-version addresses and no
    /// passphrase (REFACTOR-LIST §4.4). Empty on the frozen track.
    pub passless: BTreeMap<String, Address>,
}

impl Names {
    /// Empty table with only the built-in `caller` account.
    pub fn with_caller() -> Result<Self, String> {
        let mut me = Names::default();
        me.add_account(CALLER_NAME, CALLER_PASS.as_bytes().to_vec(), 0)?;
        Ok(me)
    }

    pub fn add_account(&mut self, name: &str, pass: Vec<u8>, line: u32) -> Result<(), String> {
        if self.accounts.contains_key(name)
            || self.contracts.contains_key(name)
            || self.passless.contains_key(name)
        {
            return Err(format!(
                "line {line}: duplicate name '{name}' (accounts and contracts share one namespace)"
            ));
        }
        let pass = String::from_utf8(pass)
            .map_err(|_| format!("line {line}: account '{name}' passphrase must be UTF-8"))?;
        let acc = Account::create_by(&pass).map_err(|e| {
            format!("line {line}: account '{name}' cannot be derived from its passphrase: {e}")
        })?;
        self.accounts.insert(name.to_string(), acc);
        Ok(())
    }

    pub fn set_contract(&mut self, name: &str, addr: Address, line: u32) -> Result<(), String> {
        if self.accounts.contains_key(name) || self.passless.contains_key(name) {
            return Err(format!(
                "line {line}: contract name '{name}' collides with an account name"
            ));
        }
        self.contracts.insert(name.to_string(), addr);
        Ok(())
    }

    /// Bind a fixed anchor with an account-version address and no passphrase
    /// (REFACTOR-LIST §4.4: passless account entries). Resolves through
    /// [`Names::addr_of`]; signing faults in [`Names::account`].
    pub fn add_passless(&mut self, name: &str, addr: Address, line: u32) -> Result<(), String> {
        if self.accounts.contains_key(name)
            || self.contracts.contains_key(name)
            || self.passless.contains_key(name)
        {
            return Err(format!(
                "line {line}: duplicate name '{name}' (accounts and contracts share one namespace)"
            ));
        }
        self.passless.insert(name.to_string(), addr);
        Ok(())
    }

    /// Declaration-layer override (REFACTOR-LIST §4.3 same-name in-place replace):
    /// clear the name from every table, then bind per the declared form.
    /// A section-level `account X = "pass"` replacing a world-layer anchor of
    /// either form is the sanctioned override — not a redeclaration.
    pub fn override_account(&mut self, name: &str, pass: Vec<u8>, line: u32) -> Result<(), String> {
        self.remove_name(name);
        self.add_account(name, pass, line)
    }

    /// Declaration-layer contract override (same-name deploy / explicit
    /// library replacing a world-layer binding).
    pub fn override_contract(
        &mut self,
        name: &str,
        addr: Address,
        line: u32,
    ) -> Result<(), String> {
        self.remove_name(name);
        self.set_contract(name, addr, line)
    }

    fn remove_name(&mut self, name: &str) {
        self.accounts.remove(name);
        self.contracts.remove(name);
        self.passless.remove(name);
    }

    /// Address of an account or contract name (for `addr(<name>)` and annotations).
    pub fn addr_of(&self, name: &str) -> Option<Address> {
        if let Some(acc) = self.accounts.get(name) {
            return Some(Address::from(*acc.address()));
        }
        if let Some(addr) = self.passless.get(name) {
            return Some(*addr);
        }
        self.contracts.get(name).copied()
    }

    pub fn account(&self, name: &str) -> Result<&Account, String> {
        if let Some(acc) = self.accounts.get(name) {
            return Ok(acc);
        }
        if self.passless.contains_key(name) {
            // Decision 5 (REFACTOR-LIST §0.2): a no-passphrase world anchor selected
            // as by/signer = signing-time runtime fault — no compile-time
            // check exists by design.
            return Err(format!(
                "account '{name}' is a fixed world-layer anchor without a passphrase; \
                 it cannot sign (test.by / test.signers need a pass-derived account)"
            ));
        }
        Err(format!("unknown account '{name}'"))
    }
}

/// Build the addrlist per PLAN order and the aligned lib table.
///
/// `contracts_used` lists contract names in first-appearance order (the same
/// order the runner passed to `compile_call_body`).
pub fn call_addrlist(
    names: &Names,
    by: &str,
    signers: &[String],
    contracts_used: &[String],
) -> Result<(Vec<Address>, Vec<CallBodyLib>), String> {
    let main = names
        .addr_of(by)
        .ok_or_else(|| format!("unknown account '{by}' for call 'by'"))?;
    let mut addrs = vec![main];
    for name in contracts_used {
        let addr = names
            .addr_of(name)
            .ok_or_else(|| format!("unknown contract '{name}' used in call body"))?;
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }
    for signer in signers {
        let addr = names
            .addr_of(signer)
            .ok_or_else(|| format!("unknown account '{signer}' in signers"))?;
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }
    // Lib table mirrors the addrlist; slot 0 (the by account) is an
    // addressless dummy binding no call body can reference by name.
    let mut libs = vec![CallBodyLib {
        name: "__main__".to_string(),
        slot: 0,
        addr: None,
    }];
    for (i, addr) in addrs.iter().enumerate().skip(1) {
        // Only contracts get a real binding; signer accounts occupy their
        // addrlist slot as addressless dummies (lib addresses must be
        // CONTRACT-type, and no call body can name them anyway).
        let name = names
            .contracts
            .iter()
            .find(|(_, a)| *a == addr)
            .map(|(n, _)| n.clone())
            .unwrap_or_else(|| format!("__acct_{}", addr.to_readable()));
        let addr = if addr.is_contract() {
            Some(*addr)
        } else {
            None
        };
        libs.push(CallBodyLib {
            name,
            slot: i as u8,
            addr,
        });
    }
    Ok((addrs, libs))
}

/// One same-tx transfer attached to a main-call submission (FIX WP10 F10.2).
///
/// The minimal multi-action shape is **1 main call + N transfers** in one
/// type-3 transaction, in declaration order. Only the three "from the
/// transaction main address" transfer actions are exposed — no arbitrary
/// action types, no action scripts.
///
/// Production topology allows both positions: `TransferHacTo` /
/// `TransferSatTo` / `TransferAssetTo` are `CALL`-scope actions whose `top`
/// rule is `None`, and `ContractMainCall` is `AST` scope (also top-legal), so
/// neither ordering needs a protocol change
/// (`protocol::level::tests::deploy_transfer_main_call_is_the_pool_funding_combination`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransferSpec {
    /// `TransferHacTo` (kind 1): main → `to`, `amount` HAC.
    Hac { to: Address, amount: Amount },
    /// `TransferSatTo` (kind 10): main → `to`, `satoshi` SAT.
    Sat { to: Address, satoshi: u64 },
    /// `TransferAssetTo` (kind 17): main → `to`, `atoms` atoms of `serial`.
    Asset {
        to: Address,
        serial: u64,
        atoms: u64,
    },
    /// `TransferHacFromTo` (kind 14): `from` → `to`.
    HacFromTo {
        from: Address,
        to: Address,
        amount: Amount,
    },
    /// `TransferSatFromTo` (kind 12): `from` → `to`.
    SatFromTo {
        from: Address,
        to: Address,
        satoshi: u64,
    },
    /// `TransferAssetFromTo` (kind 19): `from` → `to`.
    AssetFromTo {
        from: Address,
        to: Address,
        serial: u64,
        atoms: u64,
    },
}

impl TransferSpec {
    /// The destination address (addrlist bookkeeping for the caller).
    pub fn to(&self) -> &Address {
        match self {
            TransferSpec::Hac { to, .. }
            | TransferSpec::Sat { to, .. }
            | TransferSpec::Asset { to, .. }
            | TransferSpec::HacFromTo { to, .. }
            | TransferSpec::SatFromTo { to, .. }
            | TransferSpec::AssetFromTo { to, .. } => to,
        }
    }

    /// Source address of a FromTo transfer.
    pub fn from_addr(&self) -> Option<&Address> {
        match self {
            TransferSpec::HacFromTo { from, .. }
            | TransferSpec::SatFromTo { from, .. }
            | TransferSpec::AssetFromTo { from, .. } => Some(from),
            _ => None,
        }
    }

    fn to_action(&self) -> Result<base::ActionRef, String> {
        Ok(match self {
            TransferSpec::Hac { to, amount } => {
                std::sync::Arc::new(TransferHacTo::new(*to, amount.clone()))
            }
            TransferSpec::Sat { to, satoshi } => {
                std::sync::Arc::new(TransferSatTo::new(*to, field::Satoshi::from(*satoshi)))
            }
            TransferSpec::Asset { to, serial, atoms } => {
                std::sync::Arc::new(TransferAssetTo::new(*to, asset_amt(*serial, *atoms)?))
            }
            TransferSpec::HacFromTo { from, to, amount } => {
                std::sync::Arc::new(TransferHacFromTo::new(*from, *to, amount.clone()))
            }
            TransferSpec::SatFromTo { from, to, satoshi } => std::sync::Arc::new(
                TransferSatFromTo::new(*from, *to, field::Satoshi::from(*satoshi)),
            ),
            TransferSpec::AssetFromTo {
                from,
                to,
                serial,
                atoms,
            } => std::sync::Arc::new(TransferAssetFromTo::new(
                *from,
                *to,
                asset_amt(*serial, *atoms)?,
            )),
        })
    }
}

fn asset_amt(serial: u64, atoms: u64) -> Result<field::AssetAmt, String> {
    Ok(field::AssetAmt {
        serial: field::Fold64::from(serial).map_err(|e| format!("asset serial: {e}"))?,
        amount: field::Fold64::from(atoms).map_err(|e| format!("asset atoms: {e}"))?,
    })
}

/// The `ContractDeploy` action shared by [`assemble_deploy_tx`] and
/// [`build_deploy_tx`] (same fields, same argv-too-large error).
fn deploy_action(
    protocol_cost: Amount,
    nonce: u32,
    construct_argv: Vec<u8>,
    sto: ContractSto,
) -> Result<ContractDeploy, String> {
    Ok(ContractDeploy {
        protocol_cost,
        nonce: field::Uint4::from(nonce),
        construct_argv: field::BytesW2::from(construct_argv)
            .map_err(|e| format!("construct argv too large: {e}"))?,
        contract: sto,
        ..Default::default()
    })
}

/// Assemble and sign one ContractMainCall transaction.
#[allow(clippy::too_many_arguments)]
pub fn build_call_tx(
    names: &Names,
    by: &str,
    signers: &[String],
    gas_max: u8,
    fee: &Amount,
    messages: &[Vec<u8>],
    blobs: &[Vec<u8>],
    p2sh_proves: &[P2SHScriptProve],
    transfers_before: &[TransferSpec],
    transfers_after: &[TransferSpec],
    main_codes: Vec<u8>,
    addrlist: Vec<Address>,
    timestamp: u64,
) -> Result<StdTransaction, String> {
    let main = names
        .addr_of(by)
        .ok_or_else(|| format!("unknown account '{by}' for call 'by'"))?;
    let mut tx = StdTransaction::new_by(TX_TYPE_3, main, fee.clone(), timestamp);
    tx.addrlist =
        field::AddrOrList::from_list(addrlist).map_err(|e| format!("addrlist invalid: {e}"))?;
    tx.gas_max = field::Uint1::from(gas_max);

    // Static signers ride a RequiredSigners action (E in D = R0 ∪ E), using
    // addrlist references so the wire stays compact. The `by` account is
    // already an intrinsic signer — listing it again is a protocol overlap.
    if !signers.is_empty() {
        let mut ptrs = Vec::new();
        for signer in signers {
            let addr = names
                .addr_of(signer)
                .ok_or_else(|| format!("unknown account '{signer}' in signers"))?;
            if addr == main {
                continue;
            }
            let idx = tx
                .addrlist
                .to_list()
                .iter()
                .position(|a| a == &addr)
                .ok_or_else(|| {
                    format!("signer '{signer}' missing from the addrlist (internal error)")
                })?;
            ptrs.push(field::AddrOrPtr::from_ptr(idx as u8));
        }
        if !ptrs.is_empty() {
            let act = RequiredSigners::create_by(ptrs).map_err(|e| format!("signers: {e}"))?;
            tx.push_action_in(std::sync::Arc::new(act));
        }
    }
    for msg in messages {
        let data =
            field::BytesW1::from(msg.clone()).map_err(|e| format!("message too large: {e}"))?;
        let act = Message::new(data);
        tx.push_action_in(std::sync::Arc::new(act));
    }
    for blob in blobs {
        let data =
            field::BytesW2::from(blob.clone()).map_err(|e| format!("blob too large: {e}"))?;
        let act = Blob::new(data);
        tx.push_action_in(std::sync::Arc::new(act));
    }
    // P2SH unlock proofs (kind 46, TOP) sit before transfers so
    // `run_transfer_authorize` sees the scriptmh in `p2sh_set`.
    for prove in p2sh_proves {
        tx.push_action_in(std::sync::Arc::new(prove.clone()));
    }
    // F10.2: attached transfers keep their declaration order and sit on the
    // declared side of the main call. The whole transaction is atomic in the
    // production executor (a failed action rolls the draft back), so a failing
    // transfer leaves the main call without effect and vice versa.
    for spec in transfers_before {
        tx.push_action_in(spec.to_action()?);
    }
    let call =
        ContractMainCall::from_bytecode(main_codes).map_err(|e| format!("main call: {e}"))?;
    tx.push_action_in(std::sync::Arc::new(call));
    for spec in transfers_after {
        tx.push_action_in(spec.to_action()?);
    }

    // Sign: by-account first (fee-hashed digest), then each declared signer.
    let by_acc = names.account(by)?;
    tx.fill_sign_account(by_acc)
        .map_err(|e| format!("signing as '{by}': {e}"))?;
    for signer in signers {
        if signer == by {
            continue;
        }
        let acc = names.account(signer)?;
        tx.fill_sign_account(acc)
            .map_err(|e| format!("signing as '{signer}': {e}"))?;
    }
    use base::TransactionSign;
    tx.verify_signature()
        .map_err(|e| format!("assembled transaction fails signature check: {e}"))?;
    Ok(tx)
}

/// Derive the `ContractEdit` payload that turns `old` into `new` at revision
/// `new_revision` (FIX WP10 F10.1).
///
/// The wire format is a **delta**, not a replacement: `ContractUpdate.edit` is
/// applied to the stored contract by `ContractSto::apply_edit`, and the
/// executor classifies the result as a structural `Change` or a purely
/// additive `Append` (which decides which on-chain authorization hook runs).
/// This builder mirrors `apply_edit` exactly:
///
/// - **inherit** is immutable after deployment (any difference is refused —
///   the wire fields exist but the executor rejects them);
/// - **library** slots compare positionally (`library_replace_at`); a longer
///   list appends its tail (`library_add`); a shorter list has no wire form
///   and is refused;
/// - **functions merge by sign**: a byte-identical entry is *omitted* (so a
///   purely additive edit keeps `did_structural_change == false` and rides
///   the `Append` hook), a differing entry is a replacement, a new sign is an
///   append; a removed sign has no wire form and is refused;
/// - **abst calls** merge the same way (any abst entry marks the edit
///   structural, per the executor);
/// - **calc kernels** never activate (`calcfuncs` must stay empty) and
///   `morextend` must stay zero.
///
/// The revision must be `old.metas.revision + 1` (the executor's only input
/// for the new revision); the caller reads it from the chain.
pub fn build_update_payload(
    old: &ContractSto,
    new: &ContractSto,
    new_revision: u16,
) -> Result<ContractEdit, String> {
    if old.inherit.as_list() != new.inherit.as_list() {
        return Err(
            "contract inherit cannot be changed after deployment (v0 inheritance is fixed)"
                .to_string(),
        );
    }
    if new.morextend.uint() != 0 {
        return Err("contract morextend must stay zero".to_string());
    }
    if !new.calcfuncs.as_list().is_empty() {
        return Err("calc kernels are not activatable (calcfuncs must stay empty)".to_string());
    }
    let mut edit = ContractEdit {
        new_revision: field::Uint2::from(new_revision),
        ..Default::default()
    };

    // ---- library links ----
    let old_libs = old.library.as_list();
    let new_libs = new.library.as_list();
    if new_libs.len() < old_libs.len() {
        return Err(format!(
            "update cannot remove library links ({} -> {} entries; the wire has no removal)",
            old_libs.len(),
            new_libs.len()
        ));
    }
    let mut lib_replaces = Vec::new();
    for (idx, (o, n)) in old_libs.iter().zip(new_libs.iter()).enumerate() {
        if o != n {
            let slot = u8::try_from(idx)
                .map_err(|_| format!("library slot {idx} exceeds the u8 wire index"))?;
            lib_replaces.push(ContractAddrReplaceAt {
                idx: field::Uint1::from(slot),
                addr: *n,
            });
        }
    }
    let lib_add: Vec<_> = new_libs.iter().skip(old_libs.len()).copied().collect();
    edit.library_replace_at = ContractAddrReplaceAtList::from(lib_replaces)
        .map_err(|e| format!("library replacements: {e}"))?;
    edit.library_add = vm::contract::ContractAddrListW1::from(lib_add)
        .map_err(|e| format!("library adds: {e}"))?;

    // ---- abstract hooks ----
    let mut abst: Vec<_> = Vec::new();
    for n in new.abstcalls.as_list() {
        match old.abstcalls.as_list().iter().find(|o| o.sign == n.sign) {
            Some(o) if o == n => {}          // identical: keep the edit additive
            Some(_) => abst.push(n.clone()), // replacement
            None => abst.push(n.clone()),    // append
        }
    }
    for o in old.abstcalls.as_list() {
        if !new.abstcalls.as_list().iter().any(|n| n.sign == o.sign) {
            return Err(format!(
                "update cannot remove the abstract hook 0x{} (the wire has no removal)",
                hex::encode(o.sign.as_bytes())
            ));
        }
    }
    edit.abstcalls =
        ContractAbstCallList::from(abst).map_err(|e| format!("abstract hooks: {e}"))?;

    // ---- user functions ----
    let mut funcs: Vec<_> = Vec::new();
    for n in new.userfuncs.as_list() {
        match old.userfuncs.as_list().iter().find(|o| o.sign == n.sign) {
            Some(o) if o == n => {}           // identical: keep the edit additive
            Some(_) => funcs.push(n.clone()), // replacement (structural)
            None => funcs.push(n.clone()),    // append (additive)
        }
    }
    for o in old.userfuncs.as_list() {
        if !new.userfuncs.as_list().iter().any(|n| n.sign == o.sign) {
            return Err(format!(
                "update cannot remove the user function 0x{} (the wire has no removal)",
                hex::encode(o.sign.as_bytes())
            ));
        }
    }
    edit.userfuncs =
        ContractUserFuncList::from(funcs).map_err(|e| format!("user functions: {e}"))?;

    if edit.inherit_add.as_list().is_empty()
        && edit.inherit_replace_at.as_list().is_empty()
        && edit.library_add.as_list().is_empty()
        && edit.library_replace_at.as_list().is_empty()
        && edit.abstcalls.as_list().is_empty()
        && edit.userfuncs.as_list().is_empty()
        && edit.calcfuncs.as_list().is_empty()
    {
        return Err(
            "no differences between the stored contract and the update source \
             (the edit payload must not be empty)"
                .to_string(),
        );
    }
    Ok(edit)
}

/// Assemble and sign one ContractUpdate transaction (FIX WP10 F10.1).
///
/// Update scope is `TOP_ONLY_CAN_WITH_GUARD`: the transaction carries exactly
/// one non-guard top action (this update), so it must NOT be combined with
/// transfers or other top actions (`protocol::level::check_top_rule`). The
/// address is the deployed contract's address; the executor reads the stored
/// contract and applies `edit` to it.
// P1 exception (clippy::too_many_arguments): fitshc tx-construction / test-front parameter table (toolchain)
#[allow(clippy::too_many_arguments)]
pub fn build_update_tx(
    names: &Names,
    by: &str,
    gas_max: u8,
    fee: &Amount,
    protocol_cost: Amount,
    address: Address,
    edit: ContractEdit,
    timestamp: u64,
) -> Result<StdTransaction, String> {
    let main = names
        .addr_of(by)
        .ok_or_else(|| format!("unknown account '{by}' for update 'by'"))?;
    let mut tx = StdTransaction::new_by(TX_TYPE_3, main, fee.clone(), timestamp);
    tx.addrlist = field::AddrOrList::from_addr(main);
    tx.gas_max = field::Uint1::from(gas_max);
    let mut action = ContractUpdate::new();
    action.protocol_cost = protocol_cost;
    action.address = address;
    action.edit = edit;
    tx.push_action_in(std::sync::Arc::new(action));
    let by_acc = names.account(by)?;
    tx.fill_sign_account(by_acc)
        .map_err(|e| format!("signing update as '{by}': {e}"))?;
    use base::TransactionSign;
    tx.verify_signature()
        .map_err(|e| format!("update transaction fails signature check: {e}"))?;
    Ok(tx)
}

/// Assemble one ContractUpdate transaction and stop before the signature.
/// `TOP_ONLY_CAN_WITH_GUARD`: no transfers may be attached.
#[allow(clippy::too_many_arguments)]
pub fn assemble_update_tx(
    main: Address,
    fee: &Amount,
    gas_max: u8,
    timestamp: u64,
    protocol_cost: Amount,
    address: Address,
    edit: ContractEdit,
) -> Result<StdTransaction, String> {
    let mut tx = StdTransaction::new_by(TX_TYPE_3, main, fee.clone(), timestamp);
    tx.addrlist = field::AddrOrList::from_addr(main);
    tx.gas_max = field::Uint1::from(gas_max);
    let mut action = ContractUpdate::new();
    action.protocol_cost = protocol_cost;
    action.address = address;
    action.edit = edit;
    tx.push_action_in(std::sync::Arc::new(action));
    Ok(tx)
}

/// Assemble one ContractDeploy transaction and stop before the signature.
// P1 exception (clippy::too_many_arguments): fitshc tx-construction / test-front parameter table (toolchain)
#[allow(clippy::too_many_arguments)]
pub fn assemble_deploy_tx(
    main: Address,
    fee: &Amount,
    gas_max: u8,
    timestamp: u64,
    protocol_cost: Amount,
    nonce: u32,
    construct_argv: Vec<u8>,
    sto: ContractSto,
) -> Result<StdTransaction, String> {
    let mut tx = StdTransaction::new_by(TX_TYPE_3, main, fee.clone(), timestamp);
    tx.addrlist = field::AddrOrList::from_addr(main);
    tx.gas_max = field::Uint1::from(gas_max);
    tx.push_action_in(std::sync::Arc::new(deploy_action(
        protocol_cost,
        nonce,
        construct_argv,
        sto,
    )?));
    Ok(tx)
}

/// Assemble one lockscript spend and stop before the signature.
/// The prove action comes first so a following transfer sees the script.
// P1 exception (clippy::too_many_arguments): fitshc tx-construction / test-front parameter table (toolchain)
#[allow(clippy::too_many_arguments)]
pub fn assemble_unlock_tx(
    main: Address,
    script: Address,
    fee: &Amount,
    gas_max: u8,
    timestamp: u64,
    prove: P2SHScriptProve,
    hac: &[(Address, Amount)],
    sat: &[(Address, u64)],
    asset: &[(Address, u64, u64)],
    diamonds: &[(Address, Vec<field::DiamondName>)],
    signers: &[Address],
) -> Result<StdTransaction, String> {
    let mut listed = vec![main];
    for signer in signers {
        if *signer != main && !listed.contains(signer) {
            listed.push(*signer);
        }
    }
    let mut tx = StdTransaction::new_by(TX_TYPE_3, main, fee.clone(), timestamp);
    tx.addrlist =
        field::AddrOrList::from_list(listed.clone()).map_err(|e| format!("addrlist: {e}"))?;
    tx.gas_max = field::Uint1::from(gas_max);
    let mut ptrs = Vec::new();
    for signer in signers {
        if *signer == main {
            continue;
        }
        let idx = listed
            .iter()
            .position(|a| a == signer)
            .ok_or("signer missing from the addrlist")?;
        ptrs.push(field::AddrOrPtr::from_ptr(idx as u8));
    }
    if !ptrs.is_empty() {
        let act = RequiredSigners::create_by(ptrs).map_err(|e| format!("signers: {e}"))?;
        tx.push_action_in(std::sync::Arc::new(act));
    }
    tx.push_action_in(std::sync::Arc::new(prove));
    for (to, amount) in hac {
        tx.push_action_in(std::sync::Arc::new(TransferHacFromTo::new(
            script,
            *to,
            amount.clone(),
        )));
    }
    for (to, amount) in sat {
        tx.push_action_in(std::sync::Arc::new(TransferSatFromTo::new(
            script,
            *to,
            field::Satoshi::from(*amount),
        )));
    }
    for (to, serial, atoms) in asset {
        tx.push_action_in(std::sync::Arc::new(TransferAssetFromTo::new(
            script,
            *to,
            asset_amt(*serial, *atoms)?,
        )));
    }
    for (to, names) in diamonds {
        let list = field::DiamondNameListMax200::from(names.clone())
            .map_err(|e| format!("diamonds: {e}"))?;
        tx.push_action_in(std::sync::Arc::new(TransferHacdFromTo::new(
            script, *to, list,
        )));
    }
    Ok(tx)
}

/// One address that must sign the unsigned transaction, and the hash it signs.
pub struct SignerHash {
    pub address: String,
    pub hash: String,
    /// Main address signs `hash_with_fee`. Every other declared signer signs `hash`.
    pub with_fee: bool,
}

pub fn signer_hashes(tx: &StdTransaction, main: &Address, signers: &[Address]) -> Vec<SignerHash> {
    use base::TransactionSign;
    let fee_hash = hex::encode(tx.hash_with_fee().as_bytes());
    let body_hash = hex::encode(tx.hash().as_bytes());
    let mut out = vec![SignerHash {
        address: main.to_readable(),
        hash: fee_hash,
        with_fee: true,
    }];
    for signer in signers {
        if signer == main {
            continue;
        }
        out.push(SignerHash {
            address: signer.to_readable(),
            hash: body_hash.clone(),
            with_fee: false,
        });
    }
    out
}

/// Hex of the hash the transaction main address signs (`hash_with_fee`).
pub fn main_sign_hash(tx: &StdTransaction) -> String {
    use base::TransactionSign;
    hex::encode(tx.hash_with_fee().as_bytes())
}

/// Assemble and sign one ContractDeploy transaction.
// P1 exception (clippy::too_many_arguments): fitshc tx-construction / test-front parameter table (toolchain)
#[allow(clippy::too_many_arguments)]
pub fn build_deploy_tx(
    names: &Names,
    by: &str,
    gas_max: u64,
    fee: &Amount,
    protocol_cost: Amount,
    nonce: u32,
    construct_argv: Vec<u8>,
    sto: vm::contract::ContractSto,
    timestamp: u64,
) -> Result<StdTransaction, String> {
    let main = names
        .addr_of(by)
        .ok_or_else(|| format!("unknown account '{by}' for deploy 'by'"))?;
    let mut tx = StdTransaction::new_by(TX_TYPE_3, main, fee.clone(), timestamp);
    tx.addrlist = field::AddrOrList::from_addr(main);
    // Golden T7 C6: the deploy gas slot carries any declared width; the
    // protocol's own 1-byte gas encoding is the ceiling, and exceeding it is
    // a deterministic RUNTIME error here (no compile-time u8 bound check).
    tx.gas_max = field::Uint1::from_usize(gas_max as usize)
        .map_err(|e| format!("deploy gas_max out of range: {e}"))?;
    tx.push_action_in(std::sync::Arc::new(deploy_action(
        protocol_cost,
        nonce,
        construct_argv,
        sto,
    )?));
    let by_acc = names.account(by)?;
    tx.fill_sign_account(by_acc)
        .map_err(|e| format!("signing deploy as '{by}': {e}"))?;
    use base::TransactionSign;
    tx.verify_signature()
        .map_err(|e| format!("deploy transaction fails signature check: {e}"))?;
    Ok(tx)
}

#[cfg(test)]
mod txbuild_tests {
    use super::*;

    fn names() -> Names {
        let mut n = Names::with_caller().unwrap();
        n.add_account("alice", b"alice-pass".to_vec(), 1).unwrap();
        n.add_account("bob", b"bob-pass".to_vec(), 2).unwrap();
        let mut bytes = [1u8; Address::SIZE];
        bytes[3] = 1;
        n.set_contract("Pool", Address::from(bytes), 3).unwrap();
        n
    }

    #[test]
    fn addrlist_order_is_by_contracts_signers() {
        let n = names();
        let (addrs, libs) = call_addrlist(&n, "alice", &["bob".into()], &["Pool".into()])
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(addrs.len(), 3);
        assert_eq!(addrs[0], n.addr_of("alice").unwrap());
        assert_eq!(addrs[1], n.addr_of("Pool").unwrap());
        assert_eq!(addrs[2], n.addr_of("bob").unwrap());
        // Lib table mirrors the addrlist.
        assert_eq!(libs.len(), 3);
        assert_eq!(libs[0].name, "__main__");
        assert_eq!(libs[1].name, "Pool");
        assert_eq!(libs[1].addr, Some(addrs[1]));
        // Dedup: signer already present does not repeat.
        let (addrs2, _) = call_addrlist(&n, "alice", &["alice".into()], &["Pool".into()])
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(addrs2.len(), 2);
    }

    #[test]
    fn call_tx_signs_and_verifies() {
        let n = names();
        let codes = vec![0x00]; // minimal payload; execution is not run here
        let (addrs, _) = call_addrlist(&n, "alice", &["bob".into()], &["Pool".into()]).unwrap();
        let tx = build_call_tx(
            &n,
            "alice",
            &["bob".into()],
            17,
            &Amount::mei(1),
            &[b"Hello".to_vec()],
            &[],
            &[],
            &[],
            &[],
            codes,
            addrs,
            1000,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        use base::TransactionSign;
        tx.verify_signature().unwrap();
        assert_eq!(tx.addrlist.to_list().len(), 3);
        assert_eq!(tx.actions.len(), 3); // RequiredSigners + Message + main call
    }

    /// F10.2: attached transfers are real top actions, keep their declaration
    /// order, and sit on the declared side of the main call.
    #[test]
    fn call_tx_orders_attached_transfers_around_the_main_call() {
        let n = names();
        let alice = n.addr_of("alice").unwrap();
        let bob = n.addr_of("bob").unwrap();
        let before = vec![
            TransferSpec::Hac {
                to: alice,
                amount: Amount::mei(2),
            },
            TransferSpec::Sat {
                to: bob,
                satoshi: 7,
            },
        ];
        let after = vec![TransferSpec::Asset {
            to: bob,
            serial: 36,
            atoms: 5,
        }];
        let (addrs, _) = call_addrlist(&n, "alice", &[], &["Pool".into()]).unwrap();
        let tx = build_call_tx(
            &n,
            "alice",
            &[],
            17,
            &Amount::mei(1),
            &[],
            &[],
            &[],
            &before,
            &after,
            vec![0x00],
            addrs,
            1000,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        use base::TransactionSign;
        tx.verify_signature().unwrap();
        let kinds: Vec<u16> = tx.actions.iter().map(|a| a.kind()).collect();
        assert_eq!(
            kinds,
            vec![
                TransferHacTo::KIND,
                TransferSatTo::KIND,
                ContractMainCall::KIND,
                TransferAssetTo::KIND
            ],
            "declaration order, transfers on the declared side of the main call"
        );
    }

    /// F10.2: a transfer action is exactly the production wire shape its
    /// `.to` address carries (absolute address, no addrlist dependency).
    #[test]
    fn attached_transfer_actions_carry_the_destination_address() {
        let n = names();
        let bob = n.addr_of("bob").unwrap();
        let spec = TransferSpec::Sat {
            to: bob,
            satoshi: 9,
        };
        let act = spec.to_action().unwrap();
        assert_eq!(act.kind(), TransferSatTo::KIND);
        assert_eq!(spec.to(), &bob);
        let err = TransferSpec::Asset {
            to: bob,
            serial: 1,
            atoms: u64::MAX,
        }
        .to_action();
        assert!(err.is_err(), "Fold64 overflow must be refused");
    }

    /// F10.1: one update transaction = exactly one top action (scope
    /// `TOP_ONLY_CAN_WITH_GUARD` forbids combining with transfers).
    #[test]
    fn update_tx_carries_a_single_top_action_and_signs() {
        let n = names();
        let target = n.addr_of("Pool").unwrap();
        let mut edit = ContractEdit::default();
        edit.new_revision = field::Uint2::from(1u16);
        let mut cb = [1u8; Address::SIZE];
        cb[3] = 3;
        edit.library_add = vm::contract::ContractAddrListW1::from(vec![
            vm::ContractAddress::from_addr(Address::from(cb)).unwrap(),
        ])
        .unwrap();
        let tx = build_update_tx(
            &n,
            "alice",
            17,
            &Amount::mei(1),
            Amount::mei(2),
            target,
            edit,
            1000,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        use base::TransactionSign;
        tx.verify_signature().unwrap();
        assert_eq!(tx.actions.len(), 1);
        assert_eq!(tx.actions[0].kind(), ContractUpdate::KIND);
    }

    #[test]
    fn deploy_tx_signs_and_verifies() {
        use vm::contract::Contract;
        let n = names();
        let sto = Contract::new().into_sto();
        let tx = build_deploy_tx(
            &n,
            "alice",
            17,
            &Amount::mei(1),
            Amount::mei(1),
            1,
            vec![0x01],
            sto,
            1000,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        use base::TransactionSign;
        tx.verify_signature().unwrap();
    }

    #[test]
    fn duplicate_names_rejected() {
        let mut n = Names::with_caller().unwrap();
        n.add_account("dup", b"a".to_vec(), 1).unwrap();
        let err = n.add_account("dup", b"b".to_vec(), 2).unwrap_err();
        assert!(err.contains("duplicate name"), "{err}");
        let err = n.set_contract("dup", Address::default(), 3).unwrap_err();
        assert!(err.contains("collides"), "{err}");
    }

    /// WP-R4 (REFACTOR-LIST §4.4): passless world anchors resolve everywhere
    /// but can never sign (decision 5 = signing-time fault, no compile-time check).
    #[test]
    fn passless_anchor_resolves_but_cannot_sign() {
        let mut n = Names::with_caller().unwrap();
        let mut bytes = [0u8; Address::SIZE]; // account-version anchor
        bytes[9] = 5;
        let anchor = Address::from(bytes);
        n.add_passless("vault", anchor, 4).unwrap();
        assert_eq!(n.addr_of("vault"), Some(anchor));
        let err = match n.account("vault") {
            Ok(_) => panic!("passless anchor must not yield a signing account"),
            Err(e) => e,
        };
        assert!(
            err.contains("fixed world-layer anchor") && err.contains("cannot sign"),
            "{err}"
        );
        // namespace collisions across all three tables
        let err = n.add_account("vault", b"p".to_vec(), 5).unwrap_err();
        assert!(err.contains("duplicate name"), "{err}");
        let err = n.set_contract("vault", anchor, 6).unwrap_err();
        assert!(err.contains("collides"), "{err}");
    }

    /// WP-R4 (REFACTOR-LIST §4.3): declaration-layer same-name override —
    /// clear every table, rebind per the declared form.
    #[test]
    fn declaration_overrides_world_binding_in_place() {
        let mut n = Names::with_caller().unwrap();
        let mut cbytes = [1u8; Address::SIZE]; // contract-version anchor
        cbytes[1] = 7;
        let canchor = Address::from(cbytes);
        n.set_contract("whub", canchor, 1).unwrap(); // world contract anchor
        n.add_passless("wacct", Address::default(), 2).unwrap();
        // section redeclares both names with its own forms
        n.override_account("wacct", b"declared-pass".to_vec(), 3)
            .unwrap();
        n.override_contract("whub", Address::from([1u8; Address::SIZE]), 4)
            .unwrap();
        assert!(n.accounts.contains_key("wacct") && n.passless.is_empty());
        assert_eq!(
            n.contracts.get("whub").copied(),
            Some(Address::from([1u8; Address::SIZE]))
        );
        assert_eq!(
            n.addr_of("wacct"),
            Some(Address::from(*n.accounts["wacct"].address()))
        );
    }
}

/// FIX WP10 F10.1: the update payload is a **delta derived from two real
/// compiled contract objects** — the exact classification the on-chain
/// executor performs (structural replacement vs purely additive append).
///
/// These tests compile the checked-in fixtures through the same path
/// `test.deploy` uses, so the diff is exercised on wire objects, not stubs.
#[cfg(test)]
mod wp10_payload_tests {
    use super::*;
    use crate::testrt_front::{BackfillScope, DeployCounters, compile_deploy_source};
    use std::path::PathBuf;

    /// Temporary loading face after fixture inlining: contract sources come
    /// from `crate::testdata` constants (formerly tests/wp10_fixtures; the
    /// directory moved to the corpus repo), written to disk under (pid,seq)
    /// with **a brand-new directory per call**. Parallel-race law (same as
    /// r1_draft_entry): when test threads share a (pid,name) path, another
    /// thread's `read_to_string` can land inside `fs::write`'s `O_TRUNC`
    /// window — compiling a "successful but truncated" contract (userfuncs
    /// missing), which is exactly why the wp10 family intermittently went red
    /// under default parallelism; the unique directory gives concurrent
    /// write/read zero sharing, and fixed contents need no idempotency.
    fn fixture(name: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let src = match name {
            "UpdCounter" => crate::testdata::WP10_UPD_COUNTER,
            "UpdCounterV2Append" => crate::testdata::WP10_UPD_V2_APPEND,
            _ => crate::testdata::WP10_UPD_V2_CHANGE,
        };
        let dir = std::env::temp_dir().join(format!(
            "fitshc-txbuild-{}-{}-{name}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(format!("{name}.fitsh"));
        std::fs::write(&p, src).unwrap();
        p
    }

    fn names() -> Names {
        let mut n = Names::with_caller().unwrap();
        n.add_account("alice", b"wp10-alice-pass".to_vec(), 1)
            .unwrap();
        n
    }

    fn compile(n: &Names, name: &str) -> ContractSto {
        let by = n.addr_of("alice").unwrap();
        let mut counters = DeployCounters::default();
        let empty_bound = std::collections::BTreeSet::new();
        let empty_rt = std::collections::BTreeMap::new();
        let empty_cli = std::collections::BTreeMap::new();
        let empty_world = std::collections::HashMap::new();
        let scope = BackfillScope {
            prelude_bound: &empty_bound,
            names: n,
            runtime_deploys: &empty_rt,
            addr_cli: &empty_cli,
            world_forms: &empty_world,
        };
        compile_deploy_source(
            &fixture(name),
            &by,
            &mut counters,
            &scope,
            false,
            None,
            false,
            false,
            vm::lang::syntax::GuardLevel::L2,
            Vec::new(),
            Vec::new(),
        )
        .unwrap_or_else(|e| panic!("compile {name}: {e}"))
    }

    #[test]
    fn identical_sources_yield_no_payload() {
        let n = names();
        let v1 = compile(&n, "UpdCounter");
        let err = build_update_payload(&v1, &v1, 1).unwrap_err();
        assert!(err.contains("no differences"), "{err}");
    }

    #[test]
    fn replaced_functions_form_the_structural_edit() {
        let n = names();
        let v1 = compile(&n, "UpdCounter");
        let v2 = compile(&n, "UpdCounterV2Change");
        let edit = build_update_payload(&v1, &v2, 1).unwrap();
        assert_eq!(edit.new_revision.uint(), 1);
        assert!(edit.library_add.as_list().is_empty());
        assert!(edit.library_replace_at.as_list().is_empty());
        assert!(edit.inherit_add.as_list().is_empty());
        assert!(
            edit.abstcalls.as_list().is_empty(),
            "the hooks are unchanged: {:?}",
            edit.abstcalls.as_list().len()
        );
        // `add` + `version` were replaced; every other function is byte-identical
        // and therefore omitted (a replacement marks the edit structural).
        let signs: Vec<[u8; 4]> = edit
            .userfuncs
            .as_list()
            .iter()
            .map(|f| f.sign.into_array())
            .collect();
        assert_eq!(signs.len(), 2, "expected add + version only");
        for f in v2.userfuncs.as_list() {
            let changed = !v1
                .userfuncs
                .as_list()
                .iter()
                .any(|o| o.sign == f.sign && o == f);
            assert_eq!(
                signs.contains(&f.sign.into_array()),
                changed,
                "the edit must carry exactly the differing functions"
            );
        }
    }

    #[test]
    fn an_appended_function_is_the_only_edit_entry() {
        let n = names();
        let v1 = compile(&n, "UpdCounter");
        let v2 = compile(&n, "UpdCounterV2Append");
        let edit = build_update_payload(&v1, &v2, 1).unwrap();
        let new_signs: Vec<[u8; 4]> = v2
            .userfuncs
            .as_list()
            .iter()
            .filter(|f| !v1.userfuncs.as_list().iter().any(|o| o.sign == f.sign))
            .map(|f| f.sign.into_array())
            .collect();
        assert_eq!(
            new_signs.len(),
            1,
            "the fixture appends exactly one function"
        );
        assert_eq!(edit.userfuncs.as_list().len(), 1);
        assert_eq!(
            edit.userfuncs.as_list()[0].sign.into_array(),
            new_signs[0],
            "the payload must be the appended function alone"
        );
        assert!(edit.abstcalls.as_list().is_empty());
        assert!(edit.library_add.as_list().is_empty());
    }

    #[test]
    fn inherit_or_removal_differences_are_refused() {
        let n = names();
        let v1 = compile(&n, "UpdCounter");
        let v2 = compile(&n, "UpdCounterV2Append");
        // Removing a user function has no wire form.
        let mut shrunk = v2.clone();
        let first = shrunk.userfuncs.as_list()[0].clone();
        let kept: Vec<_> = shrunk
            .userfuncs
            .as_list()
            .iter()
            .filter(|f| f.sign != first.sign)
            .cloned()
            .collect();
        shrunk.userfuncs = ContractUserFuncList::from(kept).unwrap();
        let err = build_update_payload(&v1, &shrunk, 1).unwrap_err();
        assert!(err.contains("cannot remove"), "{err}");
        // Inherit is fixed after deployment.
        let mut inherited = v2.clone();
        let mut ib = [1u8; Address::SIZE];
        ib[3] = 7;
        inherited.inherit = vm::contract::ContractAddrListW1::from(vec![
            vm::ContractAddress::from_addr(Address::from(ib)).unwrap(),
        ])
        .unwrap();
        let err = build_update_payload(&v1, &inherited, 1).unwrap_err();
        assert!(err.contains("inherit cannot be changed"), "{err}");
    }

    /// FLAKE REGRESSION PIN (the wp10 parallel-flake fix): `fixture()` must
    /// hand every caller its own file. The old (pid,name)-shared path let one
    /// thread's `fs::write` `O_TRUNC` window fall into another thread's
    /// `read_to_string`, compiling a truncated source into a "successful" but
    /// function-less contract — the flake's exact shape (txbuild.rs:1143
    /// `index out of bounds: len 0` and friends). Concurrent writers + readers
    /// here must never observe anything but the full constant bytes.
    #[test]
    fn fixture_publication_is_race_free_under_concurrency() {
        let src = crate::testdata::WP10_UPD_COUNTER;
        let (tx, rx) = std::sync::mpsc::channel::<PathBuf>();
        std::thread::scope(|s| {
            for _ in 0..4 {
                let tx = tx.clone();
                s.spawn(move || {
                    for _ in 0..25 {
                        let p = fixture("UpdCounter");
                        let got = std::fs::read_to_string(&p).unwrap();
                        assert_eq!(
                            got, src,
                            "a concurrent fixture publication truncated the read"
                        );
                        tx.send(p).unwrap();
                    }
                });
            }
        });
        drop(tx);
        // every publication lives in its own directory: no two paths repeat
        let mut dirs: Vec<PathBuf> = rx
            .iter()
            .map(|p| p.parent().unwrap().to_path_buf())
            .collect();
        dirs.sort();
        dirs.dedup();
        assert_eq!(
            dirs.len(),
            100,
            "each fixture() call must get a fresh directory"
        );
    }
}
