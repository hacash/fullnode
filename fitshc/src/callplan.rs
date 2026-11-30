//! T6: `fitshc call` / `fitshc gas` preparation — BTP T6 makes this a thin
//! face over the TEST frontend: one parser (`testrt_front::
//! parse_section_body`), one planner (`PreludeCtx`), one executor
//! (`execute_prelude`). Release artifacts under the Release overlay, no
//! assert-line receipts; the debug sections' ordered preludes run in file
//! order on one chain, `--deploy Name=path` extras ride after them, and a
//! source with no debug sections deploys the entry contract through the
//! same planner (bare-name dependencies auto-deploy). Plus one driver
//! transaction compiled from `--args`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use field::{Address, Amount};
use vm::fitshc::call_body::CallBodyLib;

use crate::driver::{self, RETURN_TOPIC};
use crate::plan::{DEFAULT_FEE_TEXT, DEFAULT_GAS_MAX};
use crate::testrt_front::{self, PreparedStep};
use crate::txbuild::Names;

pub struct CallRun {
    pub names: Names,
    /// The union state.json key-resolution map (every section's names).
    pub state_names: std::collections::HashMap<String, Address>,
    /// Every section's ordered prelude steps (+ extras / the entry deploy),
    /// in file order — executed by `testrt_front::execute_prelude`.
    pub steps: Vec<PreparedStep>,
    /// Every planned deploy's compiled contract, by name (`.code` loads
    /// absent) — the driver's function-table lookup.
    pub stos: BTreeMap<String, vm::contract::ContractSto>,
    /// Deploy names in submission order (target selection).
    pub deploy_order: Vec<String>,
    /// The target contract name the driver calls.
    pub target: String,
    /// Driver bytecode.
    pub codes: Vec<u8>,
    /// addrlist + by account.
    pub by: String,
    pub addrlist: Vec<Address>,
    pub gas_max: u8,
    pub fee: Amount,
    pub messages: Vec<Vec<u8>>,
    pub blobs: Vec<Vec<u8>>,
}

/// Resolve the function selector for the driver: a name or `0x` + 8 hex.
fn normalize_func(func: &str) -> Result<String, String> {
    if let Some(h) = func.strip_prefix("0x") {
        if h.len() == 8 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(func.to_string());
        }
        return Err(format!(
            "selector '{func}' must be 0x + 8 hex digits or a function name"
        ));
    }
    if func.is_empty() || !func.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(format!("invalid function name '{func}'"));
    }
    Ok(func.to_string())
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_call(
    entry: &Path,
    state_text: &str,
    func: &str,
    args: &str,
    extra_deploys: &[(String, PathBuf)],
    gas_max: Option<u8>,
    unbounded: bool,
    messages: &[Vec<u8>],
    blobs: &[Vec<u8>],
) -> Result<CallRun, String> {
    let file = entry.display().to_string();

    // BTP T6: the shared frontend plans the whole prelude (one parser, one
    // planner, one executor — release artifacts, Release overlay, no assert
    // lines).
    let prelude = testrt_front::prepare_call_prelude(entry, state_text, extra_deploys)?;

    // Driver target: the entry file's own contract when one of the deploys
    // carries its name (the classic `fitshc call c.fitsh func` shape), else
    // the first planned deploy. (The old track's selection rule, kept.)
    let entry_contracts = &prelude.entry_contracts;
    let target = prelude
        .deploy_order
        .iter()
        .find(|n| entry_contracts.contains(n))
        .cloned()
        .or_else(|| prelude.deploy_order.first().cloned())
        .ok_or_else(|| "no deploy targets".to_string())?;

    // Driver form follows the target: external functions take the Edit
    // form `<name>.f()`, non-external ones the View form `<name>:f()` (a View call
    // of a write function is rejected by the effect ladder). A 0x selector
    // resolves against the deployed function table the same way. Function
    // lookup walks the inherit chain first-match ([shell, parent, ..], the
    // same dispatch contract calls use): an inherited function is callable
    // through the shell's name too.
    let selector = normalize_func(func)?;
    let target_addr = prelude
        .names
        .contracts
        .get(&target)
        .copied()
        .ok_or("target missing")?;
    let target_sto = prelude.stos.get(&target).cloned();
    // inherit address → that deploy's sto (chain walking below).
    let mut stos_by_addr: BTreeMap<Address, &vm::contract::ContractSto> = BTreeMap::new();
    for name in &prelude.deploy_order {
        if let (Some(sto), Some(addr)) = (prelude.stos.get(name), prelude.names.contracts.get(name))
        {
            stos_by_addr.insert(*addr, sto);
        }
    }
    let edit_form = match &target_sto {
        Some(sto) => {
            let sign = match selector_is_raw(&selector) {
                true => selector_hex_sign(&selector)?,
                false => vm::calc_func_sign(&selector).into(),
            };
            find_userfunc_in_chain(sto, &sign, &stos_by_addr)
                .map(|f| f.fncnf.as_bytes()[0] & 0b1000_0000 != 0)
                .ok_or_else(|| {
                    format!("function '{func}' not found in contract '{target}' or its inherited contracts")
                })?
        }
        None => true,
    };
    let _ = edit_form;
    // Driver lib table: `__main__` dummy + the target + every other
    // deployed contract (the inherit/library surface the driver body may
    // reach — the test track's root_libs law; BTP T6 auto-deployed
    // dependencies must be addressable from the synthesized call body).
    let mut libs = vec![
        CallBodyLib {
            name: "__main__".to_string(),
            addr: None,
        },
        CallBodyLib {
            name: target.clone(),
            addr: Some(target_addr),
        },
    ];
    for name in &prelude.deploy_order {
        if name == &target {
            continue;
        }
        if let Some(addr) = prelude.names.contracts.get(name) {
            libs.push(CallBodyLib {
                name: name.clone(),
                addr: Some(*addr),
            });
        }
    }
    let codes = driver::compile_driver(&target, &selector, args, !edit_form, &libs, &file)?;

    let by_addr = prelude.names.addr_of(&prelude.by).ok_or("by account")?;
    let addrlist = vec![by_addr, target_addr];

    let gas = if unbounded {
        0
    } else {
        gas_max.unwrap_or(DEFAULT_GAS_MAX)
    };
    if gas > 99 {
        return Err("--gas-max must be 0..=99".to_string());
    }

    Ok(CallRun {
        names: prelude.names,
        state_names: prelude.state_names,
        steps: prelude.steps,
        stos: prelude.stos,
        deploy_order: prelude.deploy_order,
        target,
        codes,
        by: prelude.by,
        addrlist,
        gas_max: gas,
        fee: Amount::from(DEFAULT_FEE_TEXT).unwrap(),
        messages: messages.to_vec(),
        blobs: blobs.to_vec(),
    })
}

fn selector_is_raw(s: &str) -> bool {
    s.starts_with("0x")
}

/// First-match user-function lookup over `sto` and its inherit chain
/// (own table first, then each inherited contract, depth-first in list
/// order — the dispatch contract calls use). `stos_by_addr` resolves an
/// inherit address to its deployed sto; addresses with no sto in this run
/// (`.code` loads carry no function table) end that branch.
fn find_userfunc_in_chain<'a>(
    sto: &'a vm::contract::ContractSto,
    sign: &[u8],
    stos_by_addr: &BTreeMap<Address, &'a vm::contract::ContractSto>,
) -> Option<&'a vm::contract::ContractUserFunc> {
    let mut visited: std::collections::BTreeSet<Address> = std::collections::BTreeSet::new();
    find_userfunc_walk(sto, sign, stos_by_addr, &mut visited)
}

fn find_userfunc_walk<'a>(
    sto: &'a vm::contract::ContractSto,
    sign: &[u8],
    stos_by_addr: &BTreeMap<Address, &'a vm::contract::ContractSto>,
    visited: &mut std::collections::BTreeSet<Address>,
) -> Option<&'a vm::contract::ContractUserFunc> {
    // Own table first.
    if let Some(f) = sto
        .userfuncs
        .as_list()
        .iter()
        .find(|f| f.sign.0.to_vec() == sign)
    {
        return Some(f);
    }
    // Then the inherit chain, first-match in list order (cycle-safe).
    for addr in sto.inherit.as_list() {
        let addr = addr.to_addr();
        if !visited.insert(addr) {
            continue;
        }
        let Some(parent) = stos_by_addr.get(&addr) else {
            continue;
        };
        if let Some(f) = find_userfunc_walk(parent, sign, stos_by_addr, visited) {
            return Some(f);
        }
    }
    None
}

fn selector_hex_sign(s: &str) -> Result<Vec<u8>, String> {
    let h = s.strip_prefix("0x").unwrap_or(s);
    hex::decode(h).map_err(|e| format!("selector hex: {e}"))
}

/// Format one driver log for output: the `fitshc.return` topic renders as
/// `return <value>`, other logs print as `log <parts>`.
pub fn format_driver_log(parts: &[String]) -> Option<String> {
    if parts.len() >= 2 && parts[0] == format!("0x{}", hex::encode(RETURN_TOPIC)) {
        return Some(format!("return {}", parts[parts.len() - 1]));
    }
    Some(format!("log {}", crate::runner::log_record_parts(parts)))
}
