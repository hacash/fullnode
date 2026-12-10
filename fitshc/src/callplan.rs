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
    cli: &testrt_front::RunOverrides,
) -> Result<CallRun, String> {
    prepare_call_ex(
        entry,
        state_text,
        func,
        args,
        extra_deploys,
        gas_max,
        unbounded,
        messages,
        blobs,
        cli,
        None,
        false,
        None,
        testrt_front::CallRunPolicy::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn prepare_call_ex(
    entry: &Path,
    state_text: &str,
    func: &str,
    args: &str,
    extra_deploys: &[(String, PathBuf)],
    gas_max: Option<u8>,
    unbounded: bool,
    messages: &[Vec<u8>],
    blobs: &[Vec<u8>],
    cli: &testrt_front::RunOverrides,
    entry_code: Option<PathBuf>,
    verbose: bool,
    by_override: Option<String>,
    policy: testrt_front::CallRunPolicy,
) -> Result<CallRun, String> {
    let file = entry.display().to_string();

    // BTP T6: the shared frontend plans the whole prelude (one parser, one
    // planner, one executor — release artifacts, Release overlay, no assert
    // lines).
    let mut prelude = testrt_front::prepare_call_prelude_ex(
        entry,
        state_text,
        extra_deploys,
        cli,
        entry_code,
        verbose,
        policy,
    )?;
    if let Some(by) = by_override {
        prelude.by = by;
    }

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
    // Slots run SEQUENTIALLY after the target: dependency-first planning
    // puts an auto-deployed dependency ahead of the entry contract in
    // `deploy_order`, so the old `slot = i + 1` arithmetic collided with the
    // target's slot 1 whenever the target was not deploy_order[0]
    // ("lib index 1 binding already exists"). On every currently-green
    // shape (target first) the numbering is unchanged.
    let mut libs = vec![
        CallBodyLib {
            name: "__main__".to_string(),
            slot: 0,
            addr: None,
        },
        CallBodyLib {
            name: target.clone(),
            slot: 1,
            addr: Some(target_addr),
        },
    ];
    let mut next_slot = 2u8;
    for name in &prelude.deploy_order {
        if name == &target {
            continue;
        }
        if let Some(addr) = prelude.names.contracts.get(name) {
            libs.push(CallBodyLib {
                name: name.clone(),
                slot: next_slot,
                addr: Some(*addr),
            });
            next_slot += 1;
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

#[cfg(test)]
mod imp2_call_override_tests {
    use super::*;

    fn scratch_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("fitshc-imp2-call-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn run_prepared(prepared: &CallRun, state_text: &str) -> Vec<String> {
        let mut exec =
            crate::simexec::SimExec::from_state_json(Some(state_text), &prepared.state_names)
                .expect("simexec");
        testrt_front::execute_prelude(
            &mut exec,
            &prepared.steps,
            &prepared.names,
            &prepared.fee,
            false,
        )
        .expect("execute_prelude");
        let tx = crate::txbuild::build_call_tx(
            &prepared.names,
            &prepared.by,
            &[],
            prepared.gas_max,
            &prepared.fee,
            &prepared.messages,
            &prepared.blobs,
            &[],
            &[],
            &[],
            prepared.codes.clone(),
            prepared.addrlist.clone(),
            exec.alloc_timestamp(),
        )
        .expect("build_call_tx");
        let receipt = crate::runner::ExecChain::execute_tx(&mut exec, tx);
        assert!(receipt.ok, "call tx failed: {:?}", receipt.error);
        receipt
            .logs
            .iter()
            .filter_map(|l| format_driver_log(&l.parts))
            .collect()
    }

    /// `fitshc call` with `--const` feeds a value-less contract const
    /// end-to-end, honors CLI > state.json > fitsh.toml priority, and never
    /// serves stale COMPILE_CACHE entries across distinct `--const` values.
    #[test]
    fn call_const_feeds_valueless_const_and_keys_cache() {
        let dir = scratch_dir("const");
        let entry = dir.join("VConst.fitsh");
        std::fs::write(
            &entry,
            r#"pragma fitsh 1.0.0
contract VConst {
    const X: u64
    function external get_x() -> u64 {
        return X
    }
}
"#,
        )
        .unwrap();

        let state_empty = r#"{
  "height": 100000,
  "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
  "balances": { "caller": { "hac": "100:248" } }
}"#;

        // Without any const value, prepare_call fails at compile time.
        let err = prepare_call(
            &entry,
            state_empty,
            "get_x",
            "",
            &[],
            Some(99),
            false,
            &[],
            &[],
            &testrt_front::RunOverrides::default(),
        )
        .err()
        .expect("missing const value must error");
        assert!(err.contains("no initial value"), "{err}");

        // `--const X=42` supplies the value end-to-end.
        let mut cli42 = testrt_front::RunOverrides::default();
        cli42.parse_const_arg("X=42").unwrap();
        let run42 = prepare_call(
            &entry,
            state_empty,
            "get_x",
            "",
            &[],
            Some(99),
            false,
            &[],
            &[],
            &cli42,
        )
        .expect("prepare_call with X=42");
        let logs42 = run_prepared(&run42, state_empty);
        assert!(
            logs42.iter().any(|l| l == "return 42"),
            "expected return 42, got {logs42:?}"
        );

        // Same file path, same thread, `--const X=99` beats state.json (55) and
        // does NOT hit a stale COMPILE_CACHE entry from X=42.
        let state_55 = r#"{
  "height": 100000,
  "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
  "const": { "X": "55" },
  "balances": { "caller": { "hac": "100:248" } }
}"#;
        let mut cli99 = testrt_front::RunOverrides::default();
        cli99.parse_const_arg("X=99").unwrap();
        let run99 = prepare_call(
            &entry,
            state_55,
            "get_x",
            "",
            &[],
            Some(99),
            false,
            &[],
            &[],
            &cli99,
        )
        .expect("prepare_call with X=99");
        let logs99 = run_prepared(&run99, state_55);
        assert!(
            logs99.iter().any(|l| l == "return 99"),
            "CLI --const must beat state.json and miss X=42 cache, got {logs99:?}"
        );
    }

    /// `fitshc gas` / `fitshc call` with `--addr` redirects a `library [LibA]`
    /// reference away from the sibling `LibA.fitsh` to a different deployed
    /// library contract (`LibB`).
    #[test]
    fn gas_addr_redirects_library_name_end_to_end() {
        let dir = scratch_dir("addr");
        let lib_a = dir.join("LibA.fitsh");
        let lib_b = dir.join("LibB.fitsh");
        let entry = dir.join("App.fitsh");
        std::fs::write(
            &lib_a,
            "pragma fitsh 1.0.0\ncontract LibA {\n    function external val() -> u64 { return 11 }\n}\n",
        )
        .unwrap();
        std::fs::write(
            &lib_b,
            "pragma fitsh 1.0.0\ncontract LibB {\n    function external val() -> u64 { return 77 }\n}\n",
        )
        .unwrap();
        std::fs::write(
            &entry,
            "pragma fitsh 1.0.0\ncontract App {\n    library [LibA]\n    function external run() -> u64 { return LibA.val() }\n}\n",
        )
        .unwrap();

        let state = r#"{
  "height": 100000,
  "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
  "balances": { "caller": { "hac": "100:248" } }
}"#;

        // Baseline without `--addr`: implicit deploy of sibling LibA.fitsh -> returns 11.
        let base = prepare_call(
            &entry,
            state,
            "run",
            "",
            &[],
            Some(99),
            false,
            &[],
            &[],
            &testrt_front::RunOverrides::default(),
        )
        .expect("baseline prepare_call");
        let base_logs = run_prepared(&base, state);
        assert!(
            base_logs.iter().any(|l| l == "return 11"),
            "baseline must return 11, got {base_logs:?}"
        );

        // Redirect `LibA` via `--addr` to `LibB`'s deterministic address
        // (`--deploy LibB=LibB.fitsh` lands at caller's nonce 1).
        let caller = Names::with_caller()
            .unwrap()
            .addr_of(crate::txbuild::CALLER_NAME)
            .unwrap();
        let lib_b_addr =
            vm::ContractAddress::calculate(&caller, &field::Uint4::from(1u32)).to_addr();
        let mut cli = testrt_front::RunOverrides::default();
        cli.parse_addr_arg(&format!("LibA={}", lib_b_addr.to_readable()))
            .unwrap();

        let redirected = prepare_call(
            &entry,
            state,
            "run",
            "",
            &[("LibB".to_string(), lib_b)],
            Some(99),
            false,
            &[],
            &[],
            &cli,
        )
        .expect("redirected prepare_call");
        assert_eq!(
            redirected.deploy_order,
            vec!["LibB".to_string(), "App".to_string()],
            "LibA must NOT be implicitly deployed when pinned by --addr"
        );
        let redir_logs = run_prepared(&redirected, state);
        assert!(
            redir_logs.iter().any(|l| l == "return 77"),
            "--addr redirect must route LibA to LibB (77), got {redir_logs:?}"
        );
    }
}
