//! Lockscript compile / instantiate helpers for `fitshc build` and the
//! test frontend (`testrt_front`).
//!
//! Responsibility: turn a `<script>.fitsh` source into a
//! `CompiledLockscript` — through the burn law when bindings exist
//! (template compile → [`crate::burn_wire`] plan → burn), or a plain
//! recompile otherwise — plus the manifest faces the CLI consumes
//! (`<unit>.lockscript.json` read/write shapes, the per-leaf `prove`
//! builder). Dependency direction: this module sits ABOVE
//! `crate::burn_wire`, `crate::fitshcfg` (the `[const]` chain) and
//! `crate::txbuild::Names` (the run's deployment layer); the vm owns the
//! lockscript encoding and merkle rebuild.
use std::path::Path;

use field::Address;
use serde_json::{Value, json};
use vm::fitshc::{CompiledLockscript, ConstOverride};

use crate::txbuild::Names;
use crate::{BuildConfig, compile_fitsh_tests_with_calcs};

/// One const binding in `account name = Lockscript { CONST: value }`.
/// A name is resolved as an account (address). The other arms are the
/// scalar overlays `[const]` already accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstanceConst {
    Account(String),
    Bool(bool),
    Int(u128),
    Address(Address),
}

/// Compile `name.fitsh` as a lockscript with library addresses backfilled
/// from `names` and the listed const overrides. Flavor follows `debug_flavor`.
///
/// C9 wire-B (plan tasks 4/8): bindings present → the burn law first — the
/// TEMPLATE compiles with an empty chain (value-less consts on their burn
/// placeholders), `build_lockscript_burn_plan` pairs the leaf relocation
/// records with the lockboxes, and `burn_lockscript` patches the lockboxes +
/// rebuilds the merkle (`finish_lockscript` → new address and proofs, the
/// C9-prep differential law). Any binding the slots decline falls back to
/// the full recompile below, with a warning (explicit braces included).
///
/// C9 wire-C (plan task 11): the template also compiles with EMPTY library
/// addresses — bare `library [X]` names sit on their deterministic test-mode
/// placeholders, and the resolved table (`names.contracts` — the run's
/// deployment layer — plus the brace lib bindings) burns into the leaves'
/// `libs` before the merkle rebuild. The wire-B compile-time backfill of the
/// template pass is retired; the fallback recompile keeps its backfill.
// P1 exception (clippy::too_many_arguments): fitshc tx-construction / test-front parameter table (toolchain)
#[allow(clippy::too_many_arguments)]
/// The burn attempt's resolved inputs, bundled so the helper stays off the
/// parameter-table exception list.
struct LockscriptBurnInputs<'a> {
    script: &'a str,
    path: &'a Path,
    source: &'a str,
    names: &'a Names,
    /// The merged binding table (folded `[const]` chain + braces).
    effective: &'a [(String, ConstOverride)],
    /// The folded `[const]` chain alone (the recompile-fallback address
    /// law reads it).
    chain: &'a [(String, ConstOverride)],
    /// The instance braces alone (the classifier's input).
    explicit: &'a [(String, ConstOverride)],
    debug_flavor: bool,
    line: u32,
}

/// Outcome of the burn-law attempt.
enum BurnAttempt {
    /// The bindings burned: the artifact is final (any record already
    /// reached the sink).
    Burned(CompiledLockscript),
    /// Fall through to the full recompile; a `Recompile` outcome hands its
    /// record over (the caller fills the output/source hashes), every
    /// other fall-through carries `None`.
    Fallback(Option<crate::burn_wire::BurnRecord>),
}

/// The burn-law attempt (plan tasks 8/9/11): compile the TEMPLATE (empty
/// binding chain, empty library addresses), build the leaf plan and apply
/// the bindings. Compile/plan errors and invalid bindings (D3: hard) are
/// `Err`; the unbound-placeholder gate, an empty binding table or a
/// `Recompile` outcome fall through (the reason is warned here, wording
/// unchanged).
fn try_burn_lockscript(
    inp: &LockscriptBurnInputs,
    base_cfg: &BuildConfig,
) -> Result<BurnAttempt, String> {
    let LockscriptBurnInputs {
        script,
        path,
        source,
        names,
        effective,
        chain,
        explicit,
        debug_flavor,
        line,
    } = inp;
    if effective.is_empty() {
        return Ok(BurnAttempt::Fallback(None));
    }
    // The burn law (plan task 8): template compile → plan → burn. The
    // template carries NO library addresses (wire-C, task 11): bare
    // names sit on placeholders and the resolved table burns in.
    let cfg_t = BuildConfig {
        const_overrides: Vec::new(),
        placeholder_missing_consts: true,
        ..base_cfg.clone()
    };
    let tc_t = compile_fitsh_tests_with_calcs(source, path, &cfg_t, &[])
        .map_err(|e| format!("line {line}: lockscript '{script}': {e}"))?;
    let tests_t = if *debug_flavor {
        &tc_t.tests_debug
    } else {
        &tc_t.tests_release
    };
    let script_t = tests_t
        .lockscripts
        .iter()
        .find(|s| s.name == *script)
        .ok_or_else(|| {
            format!(
                "line {line}: '{script}' is not a lockscript in {}",
                path.display()
            )
        })?;
    let bs = if *debug_flavor {
        &tc_t.burn_debug
    } else {
        &tc_t.burn_release
    };
    let plan = crate::burn_wire::build_lockscript_burn_plan(script_t, bs)
        .map_err(|e| format!("line {line}: lockscript '{script}': burn plan: {e}"))?;
    // The unbound-placeholder gate (plan task 12's law preserved): a
    // value-less const no binding covers falls back to the real compile,
    // which answers the directed error.
    let unbound_placeholder = bs
        .placeholder_consts
        .iter()
        .any(|n| !effective.iter().any(|(bn, _)| bn == n));
    if unbound_placeholder {
        return Ok(BurnAttempt::Fallback(None));
    }
    // The braces split against the plan's slot tables (plan task 9:
    // an unknown brace name is a directed error, a lib slot takes a
    // contract address) — the same law the contract lane applies.
    let (exp_values, exp_addrs) =
        crate::burn_wire::classify_lockscript_explicit_bindings(&plan, explicit, script)
            .map_err(|e| format!("line {line}: lockscript '{script}': {e}"))?;
    // The run's deployment layer for the lib slots (plan task 9's
    // "this run's deployments and bindings" rung).
    let chain_addrs: Vec<(String, Address)> = plan
        .lib_slots
        .iter()
        .filter_map(|s| names.contracts.get(&s.name).map(|a| (s.name.clone(), *a)))
        .collect();
    // D3 ruling (2026-12-07): a name-only lib slot no layer covers
    // is a hard error — the burned merkle must never carry a
    // template placeholder address. The value road (`[const]` /
    // brace Address values, already folded into `effective`) counts
    // as coverage; `exp_addrs` is the brace layer (highest).
    let unbound = crate::burn_wire::unbound_addr_slot_names(
        plan.lib_slots
            .iter()
            .map(|s| (s.name.as_str(), s.default_addr.is_none())),
        &chain_addrs,
        effective,
    );
    if !unbound.is_empty() {
        return Err(crate::burn_wire::unbound_addr_slot_error(script, &unbound));
    }
    let mut scratch = std::collections::BTreeSet::new();
    match crate::burn_wire::burn_lockscript_bindings(
        script,
        script_t,
        &plan,
        &exp_values,
        &exp_addrs,
        chain,
        &chain_addrs,
        &mut scratch,
    ) {
        crate::burn_wire::BurnOutcome::Burned { artifact, record } => {
            if let Some(mut r) = record {
                r.source_sha256 = crate::burn_wire::sha256_hex(source.as_bytes());
                crate::testrt_front::burn_record_sink(r);
            }
            Ok(BurnAttempt::Burned(artifact))
        }
        crate::burn_wire::BurnOutcome::Recompile { reason, record } => {
            eprintln!(
                "fitshc: warning: lockscript '{script}' at line {line}: the bindings \
                 did not burn — serving a full recompile ({reason})"
            );
            Ok(BurnAttempt::Fallback(Some(record)))
        }
        crate::burn_wire::BurnOutcome::Invalid { reason } => Err(format!(
            "line {line}: lockscript '{script}': invalid binding: {reason}"
        )),
    }
}

// P1 exception (clippy::too_many_arguments): fitshc tx-construction / test-front parameter table (toolchain)
#[allow(clippy::too_many_arguments)]
pub fn instantiate_lockscript(
    script: &str,
    dir: &Path,
    names: &Names,
    const_overrides: &[(String, InstanceConst)],
    require_as_assert: bool,
    debug_flavor: bool,
    assert_lines: bool,
    line: u32,
) -> Result<CompiledLockscript, String> {
    let path = dir.join(format!("{script}.fitsh"));
    if !path.exists() {
        return Err(format!(
            "line {line}: lockscript '{script}': no '{}/{script}.fitsh'",
            dir.display()
        ));
    }
    let source = std::fs::read_to_string(&path)
        .map_err(|e| format!("line {line}: reading {}: {e}", path.display()))?;
    // The brace layer (wins over `[const]` — plan task 9 priority).
    let mut explicit: Vec<(String, ConstOverride)> = Vec::new();
    for (cname, bind) in const_overrides {
        let over = match bind {
            InstanceConst::Account(acct) => {
                let addr = names.addr_of(acct).ok_or_else(|| {
                    format!(
                        "line {line}: lockscript '{script}' const '{cname}': unknown name '{acct}'"
                    )
                })?;
                ConstOverride::Address(addr)
            }
            InstanceConst::Bool(b) => ConstOverride::Bool(*b),
            InstanceConst::Int(n) => ConstOverride::Int(*n),
            InstanceConst::Address(addr) => ConstOverride::Address(*addr),
        };
        explicit.push((cname.clone(), over));
    }
    let toml = crate::fitshcfg::load_for_entry_flavor(&path, crate::fitshcfg::TomlFlavor::Debug)?;
    let chain = crate::fitshcfg::const_scalar_overrides(&toml)
        .map_err(|e| format!("line {line}: lockscript '{script}': {e}"))?;
    let effective = crate::testrt_front::merge_bindings(&chain, &explicit);
    // The recompile fallback's address table (D2/D3 rulings, 2026-12-07):
    // the value road (`[const]` Address values) is the lowest layer, the
    // run's deployments (`names.contracts`) are address-specific and win
    // over it, and the instance braces are highest. Pushing in this order
    // makes the later entry win in the compiler's bound table.
    let mut addr_overrides: Vec<(String, Address)> = Vec::new();
    for (n, v) in &chain {
        if let ConstOverride::Address(a) = v {
            addr_overrides.push((n.clone(), *a));
        }
    }
    for (n, addr) in &names.contracts {
        addr_overrides.push((n.clone(), *addr));
    }
    for (n, v) in &explicit {
        if let ConstOverride::Address(a) = v {
            addr_overrides.push((n.clone(), *a));
        }
    }
    let base_cfg = BuildConfig {
        emit_artifacts: false,
        require_as_assert,
        debug_flavor,
        assert_lines,
        src_map: toml.src.clone(),
        ..Default::default()
    };
    let fallback_record = match try_burn_lockscript(
        &LockscriptBurnInputs {
            script,
            path: &path,
            source: &source,
            names,
            effective: &effective,
            chain: &chain,
            explicit: &explicit,
            debug_flavor,
            line,
        },
        &base_cfg,
    )? {
        BurnAttempt::Burned(artifact) => return Ok(artifact),
        BurnAttempt::Fallback(record) => record,
    };
    let cfg = BuildConfig {
        const_overrides: effective,
        ..base_cfg
    };
    let tc = compile_fitsh_tests_with_calcs(&source, &path, &cfg, &addr_overrides)
        .map_err(|e| format!("line {line}: lockscript '{script}': {e}"))?;
    let tests = if debug_flavor {
        tc.tests_debug
    } else {
        tc.tests_release
    };
    let script = tests
        .lockscripts
        .into_iter()
        .find(|s| s.name == script)
        .ok_or_else(|| {
            format!(
                "line {line}: '{script}' is not a lockscript in {}",
                path.display()
            )
        })?;
    // The recompile-fallback record's output hash fills here (the same law
    // the contract lane applies).
    if let Some(mut record) = fallback_record {
        record.output_sha256 =
            crate::burn_wire::sha256_hex(&vm::fitshc::lockscript::encode_lockscript_bytes(&script));
        record.source_sha256 = crate::burn_wire::sha256_hex(source.as_bytes());
        record.recompiled = true;
        crate::testrt_front::burn_record_sink(record);
    }
    Ok(script)
}

pub fn lockscript_manifest_json(script: &CompiledLockscript) -> Value {
    let leaves: Vec<Value> = script
        .leaves
        .iter()
        .map(|leaf| {
            let proof: Vec<Value> = leaf
                .proof
                .as_list()
                .iter()
                .map(|p| {
                    json!({
                        "posi": p.posi.uint(),
                        "hash": format!("0x{}", hex::encode(p.hash.as_bytes())),
                    })
                })
                .collect();
            let libs: Vec<String> = leaf.libs.iter().map(|a| a.to_readable()).collect();
            json!({
                "index": leaf.index,
                "name": leaf.name,
                "lockbox": format!("0x{}", hex::encode(&leaf.lockbox)),
                "leaf_hash": format!("0x{}", hex::encode(leaf.leaf_hash.as_bytes())),
                "proof": proof,
                "libs": libs,
            })
        })
        .collect();
    json!({
        "lockscript": script.name,
        "address": script.address.to_readable(),
        "codeconf": script.codeconf,
        "leaves": leaves,
    })
}

// IA-UNLOCK-01: `write_lockscript_manifest` used to live here — dead code
// (zero callers across the workspace, verified by grep before deletion).
// If revived it would have bypassed the Publish transaction with raw
// `std::fs::write` (plus a `to_string_pretty().unwrap()`); the real writer
// stages `{unit}.lockscript` + the manifest through `publish::Publish` in
// `bin/fitshc.rs` (cmd_test deploy half) via `lockscript_manifest_json`.

#[cfg(test)]
mod tests {
    #[test]
    fn asset_payload_cannot_declare_a_type() {
        let src = r#"pragma fitsh 1.0.0
lockscript L {
    function bad(w: bytes, kind: u16, to: address, sat: u64) {
        require 1, kind == 12
    }
}
"#;
        let err = match vm::fitshc::compile(src) {
            Ok(_) => panic!("typed asset parameter must be rejected"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("must not declare a type"), "{err}");
    }

    #[test]
    fn asset_payload_requires_a_kind_comparison() {
        let src = r#"pragma fitsh 1.0.0
lockscript L {
    function bad(w: bytes, kind: u16, to: address, sat) {
        require 1, sat <= 1
    }
}
"#;
        let err = match vm::fitshc::compile(src) {
            Ok(_) => panic!("asset parameter without a kind comparison must be rejected"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("requires a comparison"), "{err}");
    }
}

/// One leaf read back from `<unit>.lockscript.json`.
#[derive(Debug, Clone)]
pub struct PublishedLeaf {
    pub name: String,
    pub index: usize,
    pub lockbox: Vec<u8>,
    pub libs: Vec<Address>,
    pub proof: vm::action::MerkelStuffs,
}

/// Address, shared codeconf, and leaves of a built lockscript manifest.
pub fn read_lockscript_manifest(
    text: &str,
) -> Result<(String, Address, u8, Vec<PublishedLeaf>), String> {
    let doc: Value = serde_json::from_str(text).map_err(|e| format!("lockscript json: {e}"))?;
    let name = doc
        .get("lockscript")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let address = doc
        .get("address")
        .and_then(|v| v.as_str())
        .ok_or("lockscript json is missing address")?;
    let address =
        Address::from_readable(address).map_err(|e| format!("lockscript address: {e}"))?;
    let codeconf = doc
        .get("codeconf")
        .and_then(|v| v.as_u64())
        .ok_or("lockscript json is missing codeconf")? as u8;
    let leaves = doc
        .get("leaves")
        .and_then(|v| v.as_array())
        .ok_or("lockscript json is missing leaves")?;
    let mut out = Vec::new();
    for leaf in leaves {
        let name = leaf
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let index = leaf.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        let lockbox = decode_hex_field(
            leaf.get("lockbox").and_then(|v| v.as_str()).unwrap_or(""),
            "lockbox",
        )?;
        let libs = leaf
            .get("libs")
            .and_then(|v| v.as_array())
            .ok_or("leaf is missing libs")?
            .iter()
            .map(|v| {
                let text = v.as_str().unwrap_or("");
                Address::from_readable(text).map_err(|e| format!("leaf lib {text}: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let steps = leaf
            .get("proof")
            .and_then(|v| v.as_array())
            .ok_or("leaf is missing proof")?;
        let mut path = Vec::new();
        for step in steps {
            let posi = step.get("posi").and_then(|v| v.as_u64()).unwrap_or(2);
            if posi > 1 {
                return Err(format!("leaf '{name}' proof posi {posi} is not 0 or 1"));
            }
            let hash = decode_hex_field(
                step.get("hash").and_then(|v| v.as_str()).unwrap_or(""),
                "proof hash",
            )?;
            if hash.len() != 32 {
                return Err(format!("leaf '{name}' proof hash is {} bytes", hash.len()));
            }
            let mut raw = [0u8; 32];
            raw.copy_from_slice(&hash);
            path.push(vm::action::PosiHash {
                posi: field::Uint1::from(posi as u8),
                hash: field::Hash::from(raw),
            });
        }
        let proof = vm::action::MerkelStuffs::from(path)
            .map_err(|e| format!("leaf '{name}' proof: {e}"))?;
        out.push(PublishedLeaf {
            name,
            index,
            lockbox,
            libs,
            proof,
        });
    }
    Ok((name, address, codeconf, out))
}

pub fn prove_for_leaf(
    leaf: &PublishedLeaf,
    codeconf: u8,
    witness: Vec<u8>,
) -> Result<vm::action::P2SHScriptProve, String> {
    use vm::ContractAddress;
    let addrs = leaf
        .libs
        .iter()
        .map(|a| ContractAddress::from_addr(*a).map_err(|e| format!("lib: {e}")))
        .collect::<Result<Vec<_>, _>>()?;
    let mut prove = vm::action::P2SHScriptProve::new();
    prove.argvkey = field::BytesW2::from(witness).map_err(|e| format!("argv: {e}"))?;
    prove.adrlibs =
        vm::contract::ContractAddrListW1::from(addrs).map_err(|e| format!("libs: {e}"))?;
    prove.codeconf = field::Uint1::from(codeconf);
    prove.lockbox =
        field::BytesW2::from(leaf.lockbox.clone()).map_err(|e| format!("lockbox: {e}"))?;
    prove.merkels = leaf.proof.clone();
    Ok(prove)
}

fn decode_hex_field(raw: &str, what: &str) -> Result<Vec<u8>, String> {
    let hexpart = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if hexpart.is_empty() {
        return Ok(Vec::new());
    }
    hex::decode(hexpart).map_err(|e| format!("{what}: {e}"))
}
