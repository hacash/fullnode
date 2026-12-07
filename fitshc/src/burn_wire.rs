//! C9 wire-B (plan tasks 8/9/10): THE one burn application — every lane
//! (test-track deploy braces, the runtime `test.deploy` / `test.update`
//! hooks, lockscript instantiation, `fitshc build` / `verify`) resolves its
//! bindings through this module, so "burned when all bindings hit burnable
//! slots, recompiled with a warning otherwise, explicit burn included" is
//! one law, not four.
//!
//! The consumer side only: the pure machinery lives in
//! `vm::fitshc::burn` (untouched law); the table builder in
//! `vm::fitshc::compiler`. This module never patches bytes itself — it
//! classifies bindings, calls `burn_contract` / `burn_lockscript`, and
//! renders the plan-C9-task-10 record.

use std::collections::BTreeSet;

use field::Encode;
use serde_json::{Value, json};
use vm::fitshc::ConstOverride;
use vm::fitshc::burn::{self, BurnRejectionKind};
use vm::fitshc::compiler::{self, BurnRelocation};

/// Outcome of applying one unit's bindings through the burn law.
pub enum BurnOutcome<T> {
    /// The artifact is the template with the bindings burned in (or the
    /// untouched template when there was nothing to apply).
    Burned {
        artifact: T,
        record: Option<BurnRecord>,
    },
    /// The TEMPLATE cannot take one of the bindings (non-burnable slot,
    /// jump out of i16 range, post-burn verification) — the caller
    /// recompiles with the real bindings and warns with `reason`. The
    /// record fields are already resolved, so the fallback path can still
    /// write the plan-task-10 record.
    Recompile { reason: String, record: BurnRecord },
    /// The BINDING ITSELF is invalid user input (names no slot, type
    /// incompatibility, non-contract address, duplicate resolved address).
    /// D3 ruling (2026-12-07): this is a hard error — never fall back to a
    /// compile that would silently ignore or reinterpret the binding.
    Invalid { reason: String },
}

/// The plan-task-10 burn record: template hash, relocation-table hash,
/// resolved binding values, artifact hash. Only addresses are recorded —
/// never a passphrase (the binding table has no passphrases by construction;
/// this doc pins the law).
#[derive(Debug, Clone)]
pub struct BurnRecord {
    pub unit: String,
    pub template_sha256: String,
    pub relocation_sha256: String,
    /// D6 ruling (2026-12-07): the SOURCE file's SHA-256. Filled by the
    /// lane that owns the source text; empty on records assembled without
    /// it (test-support paths). The record is not a proof without the
    /// source hash.
    pub source_sha256: String,
    /// Resolved binding values in (name, rendered value) form, sorted by
    /// name (the merged table, not the source layers).
    pub bindings: Vec<(String, String)>,
    pub output_sha256: String,
    /// `false` = the artifact is the burned template; `true` = the recompile
    /// fallback served the artifact (plan task 8: the output must say so).
    pub recompiled: bool,
    /// Why the recompile fallback fired (None on a burned artifact).
    pub reason: Option<String>,
}

impl BurnRecord {
    pub fn to_json(&self) -> Value {
        let bindings: Vec<Value> = self
            .bindings
            .iter()
            .map(|(n, v)| json!({ "name": n, "value": v }))
            .collect();
        json!({
            "unit": self.unit,
            "fitshc": env!("CARGO_PKG_VERSION"),
            "source_sha256": self.source_sha256,
            "template_sha256": self.template_sha256,
            "relocation_sha256": self.relocation_sha256,
            "bindings": bindings,
            "output_sha256": self.output_sha256,
            "recompiled": self.recompiled,
            "reason": self.reason,
        })
    }

    /// The one-line lock-file face (`# burn <unit> <template8> <reloc8>
    /// <output8> burned|recompiled[ <reason>]`) — provenance only, the
    /// entries pin the behavior. Short hashes slice defensively: a record
    /// assembled before its hashes fill (the zero-hit template face) must
    /// render, never panic.
    pub fn lock_line(&self) -> String {
        let short = |h: &str| h.get(..8).unwrap_or(h).to_string();
        let mut line = format!(
            "# burn {} {} {} {} {}",
            self.unit,
            short(&self.template_sha256),
            short(&self.relocation_sha256),
            short(&self.output_sha256),
            if self.recompiled {
                "recompiled"
            } else {
                "burned"
            },
        );
        if let Some(r) = &self.reason {
            line.push_str(&format!(" — {r}"));
        }
        line
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(vm::calc::sha256_bytes(bytes))
}

/// Render one resolved binding value (the record face; addresses readable,
/// no passphrases exist on this path).
pub(crate) fn render_binding(over: &ConstOverride) -> String {
    match over {
        ConstOverride::Bool(b) => b.to_string(),
        ConstOverride::Int(n) => n.to_string(),
        ConstOverride::Address(a) => a.to_readable(),
        ConstOverride::Bytes(b) => format!("0x{}", hex::encode(b)),
    }
}

/// The unified unbound-address-slot gate (D3 ruling, 2026-12-07): slots
/// whose source face is name-only (`default_addr: None` — no source default
/// exists) and whose name no binding layer covers. Both the value road
/// (`ConstOverride::Address`, the `[const]`/`--const`/state faces) and the
/// address layers (`chain_addrs`) count as coverage. An inline slot keeps
/// its source default. Every lane runs this before a burn so a name-only
/// slot can never ship a template placeholder.
///
/// Duplicate names (one name in several tables/leaves) are reported once.
pub fn unbound_addr_slot_names<'a>(
    slots: impl Iterator<Item = (&'a str, bool)>,
    chain_addrs: &[(String, field::Address)],
    chain_consts: &[(String, ConstOverride)],
) -> Vec<&'a str> {
    let mut out: Vec<&'a str> = Vec::new();
    for (name, no_default) in slots {
        if !no_default || out.contains(&name) {
            continue;
        }
        let covered = chain_addrs.iter().any(|(an, _)| an == name)
            || chain_consts
                .iter()
                .any(|(cn, v)| cn == name && matches!(v, ConstOverride::Address(_)));
        if !covered {
            out.push(name);
        }
    }
    out
}

/// The directed refusal shared by every lane (plan task 12's build law):
/// no placeholder instance ships.
pub fn unbound_addr_slot_error(spec: &str, unbound_slots: &[&str]) -> String {
    let names = unbound_slots.join(", ");
    format!(
        "burn '{spec}': unbound address slot(s) [{names}] — bind them \
         (--addr Name=addr, [addr] in fitsh.toml, or --state) or write the \
         address inline in the source"
    )
}

fn relocation_hash(rel: &BurnRelocation) -> String {
    sha256_hex(burn_relocation_json(rel).to_string().as_bytes())
}

/// The relocation table's canonical hash (the burn record's
/// `relocation_sha256` face) — public so a caller assembling its own record
/// (the burn command's zero-hit template face) hashes the SAME serialization.
pub fn relocation_sha256(rel: &BurnRelocation) -> String {
    relocation_hash(rel)
}

/// The lockscript plan's canonical hash — the lockscript lane's
/// `relocation_sha256` face, shared by [`burn_lockscript_bindings`] and the
/// burn command's zero-hit record.
pub fn lockscript_plan_sha256(plan: &burn::LockscriptBurnPlan) -> String {
    sha256_hex(lockscript_plan_json(plan).to_string().as_bytes())
}

// ---------------------------------------------------------------------------
// Contract lane
// ---------------------------------------------------------------------------

/// Split one unit's EXPLICIT bindings (deploy-map / account-instance braces)
/// against the template's slot tables (plan task 9: a brace name with no
/// slot in this unit is a hard error; the built-in deploy keys never reach
/// here — the parse layer consumed them). Value-slot bindings ride the burn
/// law; address-slot bindings return separately (the compile-time backfill
/// applies them — the address-slot burn is the task-11 batch).
///
/// `unit` labels diagnostics.
pub fn classify_explicit_bindings(
    rel: &BurnRelocation,
    explicit: &[(String, ConstOverride)],
    unit: &str,
) -> Result<(Vec<(String, ConstOverride)>, Vec<(String, field::Address)>), String> {
    let mut values = Vec::new();
    let mut addrs = Vec::new();
    for (name, over) in explicit {
        let value_slot = rel.slots.iter().any(|s| &s.name == name);
        let addr_slot = rel.template.addrs.iter().any(|a| &a.name == name);
        match (value_slot, addr_slot) {
            (true, _) => values.push((name.clone(), over.clone())),
            (false, true) => match over {
                // C9 wire-C (plan tasks 5/11): an address slot takes a
                // CONTRACT-type address — the type check front-loads here so
                // a non-contract address is a directed error, not a
                // fallback that would bake the same bad address anyway.
                ConstOverride::Address(a) if a.is_contract() => addrs.push((name.clone(), *a)),
                ConstOverride::Address(a) => {
                    return Err(format!(
                        "binding '{name}' targets the address slot of unit '{unit}' — \
                         {} is not a contract address (address slots take \
                         contract-type addresses only)",
                        a.to_readable()
                    ));
                }
                other => {
                    return Err(format!(
                        "binding '{name}' targets the address slot of unit '{unit}' — \
                         an address slot takes a contract address, got {}",
                        render_binding(other)
                    ));
                }
            },
            (false, false) => {
                let slots: Vec<&String> = rel
                    .slots
                    .iter()
                    .map(|s| &s.name)
                    .chain(rel.template.addrs.iter().map(|a| &a.name))
                    .collect();
                return Err(format!(
                    "deploy binding '{name}': unit '{unit}' has no slot named '{name}' \
                     (slots: {})",
                    if slots.is_empty() {
                        "none".to_string()
                    } else {
                        slots
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                ));
            }
        }
    }
    Ok((values, addrs))
}

/// THE one burn application for a CONTRACT unit (plan tasks 8/11/12). `rel`
/// is the TEMPLATE's relocation table, built by the caller from the same
/// pass as `template_sto`.
///
/// Layer law (plan task 9, one priority chain for value AND address slots):
/// `explicit` / `explicit_addrs` (deploy braces, split by
/// [`classify_explicit_bindings`]) > `chain_addrs` (the unit's unresolved
/// bare names resolved through the caller's address law — this-run deploys >
/// CLI `--addr` > state.json anchors > `[addr]`) > `chain` (the folded
/// fitsh.toml < state.json < CLI table; an `Address` value landing on an
/// address slot rides the address road here). A chain name with no slot in
/// THIS unit is skipped — it may hit another unit; the caller's build-wide
/// sweep warns for names that hit no unit at all (names that DID match this
/// unit land in `hits`). An explicit name with no slot never reaches here
/// ([`classify_explicit_bindings`] already errored).
///
/// All applied bindings must hit burnable slots and pass the compat gate —
/// ANY miss returns [`BurnOutcome::Recompile`] (the caller recompiles with
/// the real bindings and warns; explicit burn included, plan task 8). The
/// artifact is byte-identical to that full recompile either way (the C9
/// differential law).
pub fn burn_contract_bindings(
    unit: &str,
    template_sto: &vm::contract::ContractSto,
    rel: &BurnRelocation,
    explicit: &[(String, ConstOverride)],
    explicit_addrs: &[(String, field::Address)],
    chain: &[(String, ConstOverride)],
    chain_addrs: &[(String, field::Address)],
    hits: &mut BTreeSet<String>,
) -> BurnOutcome<vm::contract::ContractSto> {
    let template_sha = sha256_hex(&template_sto.encode());
    let reloc_sha = relocation_hash(rel);
    let base_record = |bindings: Vec<(String, String)>| BurnRecord {
        unit: unit.to_string(),
        template_sha256: template_sha.clone(),
        relocation_sha256: reloc_sha.clone(),
        source_sha256: String::new(),
        bindings,
        output_sha256: String::new(),
        recompiled: false,
        reason: None,
    };

    if explicit.is_empty()
        && chain.is_empty()
        && explicit_addrs.is_empty()
        && chain_addrs.is_empty()
    {
        return BurnOutcome::Burned {
            artifact: template_sto.clone(),
            record: None,
        };
    }

    // Merge the layers: explicit wins over the chain (the priority law).
    let mut merged: std::collections::BTreeMap<String, ConstOverride> =
        std::collections::BTreeMap::new();
    let mut merged_addrs: std::collections::BTreeMap<String, field::Address> =
        std::collections::BTreeMap::new();
    // D6 ruling (2026-12-07): the record's `bindings` are the REQUESTED
    // values that target THIS unit's slots — including a non-burnable slot,
    // whose binding the recompile fallback still bakes. Recording only the
    // burned subset would make `.burn.json` unable to reproduce the
    // fallback artifact (the U=… face).
    let mut requested: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    let mut non_burnable: Vec<String> = Vec::new();
    for (name, over) in chain {
        if let Some(slot) = rel.slots.iter().find(|s| &s.name == name) {
            hits.insert(name.clone());
            requested.insert(name.clone(), render_binding(over));
            if slot.burnable {
                merged.insert(name.clone(), over.clone());
            } else {
                non_burnable.push(format!(
                    "binding '{name}' hits a non-burnable value slot of '{unit}': {}",
                    slot.refusal
                        .clone()
                        .unwrap_or_else(|| "not burnable".to_string())
                ));
            }
        } else if rel.template.addrs.iter().any(|a| &a.name == name) {
            // C9 wire-C (plan task 11): the address road of the SAME chain —
            // an `Address` value landing on an address slot binds it (the
            // state.json anchor / `[addr]` face of the unified table). A
            // non-address value on an address slot is another unit's const
            // colliding by name — skipped, same as a value miss.
            hits.insert(name.clone());
            if let ConstOverride::Address(a) = over {
                requested.insert(name.clone(), a.to_readable());
                merged_addrs.insert(name.clone(), *a);
            }
        }
        // A chain name outside this unit's slots: another unit's business.
    }
    // The resolved bare-name layer (this-run deploys / CLI / state / [addr] /
    // deterministic fresh counters — the caller's address law) sits ABOVE the
    // chain value road, below the braces.
    for (name, addr) in chain_addrs {
        if rel.template.addrs.iter().any(|a| &a.name == name) {
            hits.insert(name.clone());
            requested.insert(name.clone(), addr.to_readable());
            merged_addrs.insert(name.clone(), *addr);
        }
    }
    for (name, over) in explicit {
        if let Some(slot) = rel.slots.iter().find(|s| &s.name == name) {
            requested.insert(name.clone(), render_binding(over));
            if slot.burnable {
                merged.insert(name.clone(), over.clone());
            } else {
                non_burnable.push(format!(
                    "binding '{name}' hits a non-burnable value slot of '{unit}': {}",
                    slot.refusal
                        .clone()
                        .unwrap_or_else(|| "not burnable".to_string())
                ));
            }
        }
        // Explicit addr-slot bindings were split off by the classifier.
    }
    for (name, addr) in explicit_addrs {
        requested.insert(name.clone(), addr.to_readable());
        merged_addrs.insert(name.clone(), *addr);
    }
    let bindings: Vec<(String, ConstOverride)> = merged.into_iter().collect();
    let addrs: Vec<(String, field::Address)> = merged_addrs.into_iter().collect();
    // The record renders the REQUESTED face (sorted by name).
    let rendered: Vec<(String, String)> = requested.into_iter().collect();

    if !non_burnable.is_empty() {
        // fsr/c9d review P3: the reason rides the PERSISTED record too — the
        // stderr warning is transient, the record is the audit face.
        let reason = non_burnable.join("; ");
        return BurnOutcome::Recompile {
            reason: reason.clone(),
            record: BurnRecord {
                recompiled: true,
                reason: Some(reason),
                output_sha256: String::new(),
                ..base_record(rendered)
            },
        };
    }
    if bindings.is_empty() && addrs.is_empty() {
        // Every binding missed this unit's slots — nothing to burn here.
        return BurnOutcome::Burned {
            artifact: template_sto.clone(),
            record: None,
        };
    }

    match burn::burn_contract(&rel.template, &bindings, &addrs) {
        Ok(report) => {
            let mut record = base_record(rendered);
            record.output_sha256 = sha256_hex(&report.sto.encode());
            BurnOutcome::Burned {
                artifact: report.sto,
                record: Some(record),
            }
        }
        Err(rej) => match rej.kind {
            // D3 ruling (2026-12-07): user-input class refusals are hard
            // errors. A fallback compile would either ignore the binding or
            // reinterpret it — never a legitimate outcome.
            BurnRejectionKind::Compat | BurnRejectionKind::UnknownSlot => BurnOutcome::Invalid {
                reason: rej.message,
            },
            // Emitter/table bug: also hard (never "serve something else").
            BurnRejectionKind::TableInvalid => BurnOutcome::Invalid {
                reason: format!(
                    "burn rejected (internal table error: {}) — please report",
                    rej.message
                ),
            },
            // Template-capability refusals: the plan-task-8 fallback.
            BurnRejectionKind::NotBurnableSlot
            | BurnRejectionKind::JumpRange
            | BurnRejectionKind::Verify => {
                let reason = format!("{} ({:?})", rej.message, rej.kind);
                BurnOutcome::Recompile {
                    reason: reason.clone(),
                    record: BurnRecord {
                        recompiled: true,
                        reason: Some(reason),
                        output_sha256: String::new(),
                        ..base_record(rendered)
                    },
                }
            }
        },
    }
}

// ---------------------------------------------------------------------------
// Lockscript lane
// ---------------------------------------------------------------------------

/// Split one lockscript instance's EXPLICIT bindings (the
/// `account P = script { .. }` braces) against the plan's slot tables (plan
/// task 9: a brace name with no slot in this script is a hard error — the
/// same law the contract lane applies; wire-B's fallback treatment of an
/// unknown brace name is retired). A value slot takes the value; a lib slot
/// (the leaf `libs` address slots) takes a CONTRACT address. `unit` labels
/// diagnostics.
pub fn classify_lockscript_explicit_bindings(
    plan: &burn::LockscriptBurnPlan,
    explicit: &[(String, ConstOverride)],
    unit: &str,
) -> Result<(Vec<(String, ConstOverride)>, Vec<(String, field::Address)>), String> {
    let mut values = Vec::new();
    let mut addrs = Vec::new();
    for (name, over) in explicit {
        let value_slot = plan.consts.iter().any(|c| &c.name == name);
        let lib_slot = plan.lib_slots.iter().any(|s| &s.name == name);
        match (value_slot, lib_slot) {
            (true, _) => values.push((name.clone(), over.clone())),
            (false, true) => match over {
                ConstOverride::Address(a) if a.is_contract() => {
                    addrs.push((name.clone(), *a));
                }
                ConstOverride::Address(a) => {
                    return Err(format!(
                        "binding '{name}' targets the lib slot of lockscript '{unit}' — \
                         {} is not a contract address (lib slots take contract-type \
                         addresses only)",
                        a.to_readable()
                    ));
                }
                other => {
                    return Err(format!(
                        "binding '{name}' targets the lib slot of lockscript '{unit}' — \
                         a lib slot takes a contract address, got {}",
                        render_binding(other)
                    ));
                }
            },
            (false, false) => {
                let mut slots: Vec<&str> = plan.consts.iter().map(|c| c.name.as_str()).collect();
                slots.extend(plan.lib_slots.iter().map(|s| s.name.as_str()));
                slots.sort_unstable();
                slots.dedup();
                return Err(format!(
                    "binding '{name}': lockscript '{unit}' has no slot named '{name}' (slots: {})",
                    if slots.is_empty() {
                        "none".to_string()
                    } else {
                        slots.join(", ")
                    }
                ));
            }
        }
    }
    Ok((values, addrs))
}

/// THE one burn application for a LOCKSCRIPT unit (plan tasks 4/8/11): the
/// template script + its relocation plan burn through
/// `burn::burn_lockscript` (lockbox patches + lib-slot rewrites +
/// `finish_lockscript` merkle rebuild), so the burned script address and
/// proofs equal a full recompile with the same bindings. Layer law mirrors
/// [`burn_contract_bindings`]: `explicit`/`explicit_addrs` (braces, split by
/// [`classify_lockscript_explicit_bindings`]) > `chain_addrs` (the run's
/// resolved addresses for the lib slots) > `chain` (folded value chain; an
/// `Address` value landing on a lib slot rides the address road).
pub fn burn_lockscript_bindings(
    unit: &str,
    template_script: &vm::fitshc::CompiledLockscript,
    plan: &burn::LockscriptBurnPlan,
    explicit: &[(String, ConstOverride)],
    explicit_addrs: &[(String, field::Address)],
    chain: &[(String, ConstOverride)],
    chain_addrs: &[(String, field::Address)],
    hits: &mut BTreeSet<String>,
) -> BurnOutcome<vm::fitshc::CompiledLockscript> {
    let script_bytes = vm::fitshc::lockscript::encode_lockscript_bytes(template_script);
    let template_sha = sha256_hex(&script_bytes);
    let reloc_sha = {
        // The plan's canonical JSON (shared with the build.json writer).
        let doc = lockscript_plan_json(plan);
        sha256_hex(doc.to_string().as_bytes())
    };
    let base_record = |bindings: Vec<(String, String)>| BurnRecord {
        unit: unit.to_string(),
        template_sha256: template_sha.clone(),
        relocation_sha256: reloc_sha.clone(),
        source_sha256: String::new(),
        bindings,
        output_sha256: String::new(),
        recompiled: false,
        reason: None,
    };

    if explicit.is_empty()
        && chain.is_empty()
        && explicit_addrs.is_empty()
        && chain_addrs.is_empty()
    {
        return BurnOutcome::Burned {
            artifact: template_script.clone(),
            record: None,
        };
    }

    let mut merged: std::collections::BTreeMap<String, ConstOverride> =
        std::collections::BTreeMap::new();
    let mut merged_addrs: std::collections::BTreeMap<String, field::Address> =
        std::collections::BTreeMap::new();
    // D6 ruling: the record's bindings are the REQUESTED values targeting
    // this script's slots (non-burnable included — the fallback bakes them).
    let mut requested: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    let mut problems: Vec<String> = Vec::new();
    let mut slot_names: Vec<&str> = plan.consts.iter().map(|c| c.name.as_str()).collect();
    slot_names.extend(plan.lib_slots.iter().map(|s| s.name.as_str()));
    slot_names.sort_unstable();
    for (name, over) in chain {
        if let Some(slot) = plan.consts.iter().find(|c| &c.name == name) {
            hits.insert(name.clone());
            requested.insert(name.clone(), render_binding(over));
            let burnable = burn::const_slot_burnability(slot).is_ok();
            if burnable {
                merged.insert(name.clone(), over.clone());
            } else {
                problems.push(format!(
                    "binding '{name}' hits a non-burnable value slot of lockscript '{unit}'"
                ));
            }
        } else if plan.lib_slots.iter().any(|s| &s.name == name) {
            // The chain's address road (an `Address` value on a lib slot —
            // the state.json anchor / `[addr]` face). A non-address value on
            // a lib slot is another unit's const colliding by name — skipped.
            hits.insert(name.clone());
            if let ConstOverride::Address(a) = over {
                requested.insert(name.clone(), a.to_readable());
                merged_addrs.insert(name.clone(), *a);
            }
        }
        // A chain name outside this script's slots: another unit's business.
    }
    // The resolved-address layer (this-run deployments for the lib names)
    // sits above the chain, below the braces.
    for (name, addr) in chain_addrs {
        if plan.lib_slots.iter().any(|s| &s.name == name) {
            hits.insert(name.clone());
            requested.insert(name.clone(), addr.to_readable());
            merged_addrs.insert(name.clone(), *addr);
        }
    }
    for (name, over) in explicit {
        if let Some(slot) = plan.consts.iter().find(|c| &c.name == name) {
            requested.insert(name.clone(), render_binding(over));
            let burnable = burn::const_slot_burnability(slot).is_ok();
            if burnable {
                merged.insert(name.clone(), over.clone());
            } else {
                problems.push(format!(
                    "binding '{name}' hits a non-burnable value slot of lockscript '{unit}'"
                ));
            }
        }
        // Explicit lib-slot bindings were split off by the classifier.
    }
    for (name, addr) in explicit_addrs {
        requested.insert(name.clone(), addr.to_readable());
        merged_addrs.insert(name.clone(), *addr);
    }
    let bindings: Vec<(String, ConstOverride)> = merged.into_iter().collect();
    let addrs: Vec<(String, field::Address)> = merged_addrs.into_iter().collect();
    let rendered: Vec<(String, String)> = requested.into_iter().collect();

    if !problems.is_empty() {
        // fsr/c9d review P3: the reason rides the PERSISTED record too.
        let reason = problems.join("; ");
        return BurnOutcome::Recompile {
            reason: reason.clone(),
            record: BurnRecord {
                recompiled: true,
                reason: Some(reason),
                output_sha256: String::new(),
                ..base_record(rendered)
            },
        };
    }
    if bindings.is_empty() && addrs.is_empty() {
        return BurnOutcome::Burned {
            artifact: template_script.clone(),
            record: None,
        };
    }

    // Address values in a value-binding table burn only when the slot's
    // type is address AND the family gate is open — the same gate the
    // contract lane applies (`const_slot_burnability` above). The values
    // feed `burn_lockscript` unchanged; the addrs rewrite the leaves' libs.
    match burn::burn_lockscript(template_script, plan, &bindings, &addrs) {
        Ok(script) => {
            let mut record = base_record(rendered);
            record.output_sha256 =
                sha256_hex(&vm::fitshc::lockscript::encode_lockscript_bytes(&script));
            BurnOutcome::Burned {
                artifact: script,
                record: Some(record),
            }
        }
        Err(rej) => match rej.kind {
            // D3 ruling: user-input class refusals are hard errors.
            BurnRejectionKind::Compat | BurnRejectionKind::UnknownSlot => BurnOutcome::Invalid {
                reason: rej.message,
            },
            BurnRejectionKind::TableInvalid => BurnOutcome::Invalid {
                reason: format!(
                    "burn rejected (internal table error: {}) — please report",
                    rej.message
                ),
            },
            BurnRejectionKind::NotBurnableSlot
            | BurnRejectionKind::JumpRange
            | BurnRejectionKind::Verify => {
                let reason = format!("{} ({:?})", rej.message, rej.kind);
                BurnOutcome::Recompile {
                    reason: reason.clone(),
                    record: BurnRecord {
                        recompiled: true,
                        reason: Some(reason),
                        output_sha256: String::new(),
                        ..base_record(rendered)
                    },
                }
            }
        },
    }
}

// ---------------------------------------------------------------------------
// JSON faces (build.json)
// ---------------------------------------------------------------------------

/// C9 wire-A's build.json `burn_relocation` section (moved here so the burn
/// record hash and the manifest render from ONE serialization).
pub fn burn_relocation_json(rel: &BurnRelocation) -> Value {
    let funcs: Vec<Value> = rel
        .template
        .funcs
        .iter()
        .map(|e| {
            let target = match &e.target {
                vm::fitshc::burn::FuncCodeTarget::UserFunc(sign) => {
                    json!({ "user": hex::encode(sign) })
                }
                vm::fitshc::burn::FuncCodeTarget::Abst(call) => {
                    json!({ "abst": call.uint() })
                }
            };
            json!({
                "target": target,
                "regions": e.regions.iter()
                    .map(|r| json!({ "name": r.name, "start": r.start, "end": r.end }))
                    .collect::<Vec<_>>(),
                "jumps": e.jumps.iter()
                    .map(|j| json!({ "disp_off": j.disp_off, "disp": j.disp, "coefs": j.coefs }))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    let consts: Vec<Value> = rel
        .slots
        .iter()
        .map(|s| {
            json!({
                "name": s.name,
                "declared_ty": s.declared_ty.map(|t| t.name().to_string()),
                "burnable": s.burnable,
                "refusal": s.refusal,
                "refs_in_burnable_fns": s.refs_in_burnable_fns,
                "has_definition_dependents": s.has_definition_dependents,
                "has_compile_time_face": s.has_compile_time_face,
            })
        })
        .collect();
    let addrs: Vec<Value> = rel
        .template
        .addrs
        .iter()
        .map(|a| {
            json!({
                "name": a.name,
                "table": match a.table {
                    vm::fitshc::burn::AddrTableKind::Library => "library",
                    vm::fitshc::burn::AddrTableKind::Inherit => "inherit",
                },
                "index": a.index,
                "default_addr": a.default_addr.as_ref().map(|x| x.to_readable()),
            })
        })
        .collect();
    let function_reports: Vec<Value> = rel
        .funcs
        .iter()
        .map(|f| {
            json!({
                "target": f.target,
                "patchable": f.patchable,
                "refusal": f.refusal,
            })
        })
        .collect();
    json!({
        "function_size": rel.template.function_size,
        "funcs": funcs,
        "consts": consts,
        "addrs": addrs,
        "function_reports": function_reports,
    })
}

/// C9 wire-B: the lockscript unit's relocation plan in build.json — the
/// wire-A `None` placeholder's face (`plan C9 tasks 2/4`: leaves with their
/// lockbox regions/jumps, the lib address slots, the value-slot verdicts).
pub fn lockscript_plan_json(plan: &burn::LockscriptBurnPlan) -> Value {
    let leaves: Vec<Value> = plan
        .leaves
        .iter()
        .map(|l| {
            json!({
                "leaf_index": l.leaf_index,
                "regions": l.entry.regions.iter()
                    .map(|r| json!({ "name": r.name, "start": r.start, "end": r.end }))
                    .collect::<Vec<_>>(),
                "jumps": l.entry.jumps.iter()
                    .map(|j| json!({ "disp_off": j.disp_off, "disp": j.disp, "coefs": j.coefs }))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    let lib_slots: Vec<Value> = plan
        .lib_slots
        .iter()
        .map(|s| {
            json!({
                "leaf_index": s.leaf_index,
                "lib_index": s.lib_index,
                "name": s.name,
                "default_addr": s.default_addr.as_ref().map(|x| x.to_readable()),
            })
        })
        .collect();
    let consts: Vec<Value> = plan
        .consts
        .iter()
        .map(|c| {
            json!({
                "name": c.name,
                "declared_ty": c.declared_ty.map(|t| t.name().to_string()),
                "referenced": c.referenced,
                "refs_in_burnable_fns": c.refs_in_burnable_fns,
                "has_ref_in_non_burnable_fn": c.has_ref_in_non_burnable_fn,
                "has_compile_time_face": c.has_compile_time_face,
            })
        })
        .collect();
    json!({
        "leaves": leaves,
        "lib_slots": lib_slots,
        "consts": consts,
    })
}

/// The build.json `burn` section (plan task 10) — present only when the
/// unit's bindings went through the burn law.
pub fn burn_record_json(record: &BurnRecord) -> Value {
    record.to_json()
}

// Re-export the table builder so every lane reaches it from one place.
pub use compiler::{build_burn_relocation, build_lockscript_burn_plan};
