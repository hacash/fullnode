//! C9-gates test support (plan C9 task 7.3 / 7.4): library seams that let a
//! corpus-level gate compile ONE unit into (artifact + relocation table) and
//! compile the same unit again under a binding set — through the production
//! chain `fitshc build` itself uses. Nothing here is on any production path;
//! the commands keep their own code.
//!
//! Three seams, all thin:
//! - [`compile_burn_unit`]: source → principal unit artifact + the plan C9
//!   task 2 relocation table (the exact `build_burn_relocation` call of
//!   `fitshc build`), plus the file-level const nodes.
//! - binding injection for the "full recompile" side is plain `BuildConfig`:
//!   the caller re-runs [`compile_burn_unit`] with `const_overrides` set —
//!   the same override chain (`fitsh.toml [const]` < CLI `--const`) the
//!   compiler already has.
//! - the burn side is the core itself (`vm::fitshc::burn::burn_contract`).

use std::path::Path;

use field::Encode;
use vm::contract::ContractSto;
use vm::fitshc::Principal;

use crate::BuildConfig;

/// One compiled unit, as `fitshc build <file>` would emit it (principal =
/// the last unit of the file, `select_unit(.., None)`).
#[derive(Debug, Clone)]
pub struct BurnUnit {
    /// The unit the build emits (`contract` / `lockscript` name).
    pub principal: Principal,
    /// Every unit of the file in source order (the table only describes the
    /// principal — `burn_records` are not bucketed per contract).
    pub units_order: Vec<Principal>,
    /// Artifact bytes of the principal: `.code` for a contract, the encoded
    /// lockscript for a lockscript unit.
    pub bytes: Vec<u8>,
    /// Lockscript address (lockscript units only).
    pub address: Option<String>,
    /// The contract's `ContractSto` (contract units only).
    pub sto: Option<ContractSto>,
    /// The plan C9 task 2 relocation table + per-slot verdicts. `None` for
    /// lockscript units (their leaf plan is a later wiring batch — `fitshc
    /// build` writes no `burn_relocation` section for them either).
    pub relocation: Option<vm::fitshc::compiler::BurnRelocation>,
    /// File-level const nodes, serialized: `(name, node bytes)`. Diffing two
    /// compiles of one source under different bindings exposes every const
    /// whose DEFINITION folded another const (a dependency source — plan C9
    /// task 6: burning A leaves `const B = A + 1` unchanged).
    pub consts: Vec<(String, Vec<u8>)>,
    /// Kernel names resolved by this compile (rust-source kernels rebuild on
    /// every compile unless pinned — see [`pin_kernels`]).
    pub kernels: Vec<(String, Vec<u8>)>,
    /// Name-only `library` / `inherit` entries the simulation path filled
    /// with placeholders.
    pub unresolved_addrs: Vec<(String, String)>,
    /// Constants with at least one reference consumed as an IR-call immediate
    /// operand (wire-A D-WA-5: such a constant is not burnable). Diagnostic
    /// split of the "reference in a non-burnable function" refusal.
    pub immediate_faces: Vec<String>,
    pub warnings: Vec<String>,
}

impl BurnUnit {
    /// Pin every kernel this compile resolved as a pre-packed container, so a
    /// later compile of the same source injects byte-identical kernel images
    /// (a rust-source kernel otherwise rebuilds per compile, and a
    /// non-reproducible build would fake a differential mismatch). Returns the
    /// paths written; feed them back as `BuildConfig::overrides` with the
    /// written directory as `kernel_dir`.
    pub fn pin_kernels(&self, kernel_dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(kernel_dir)
            .map_err(|e| format!("create {}: {e}", kernel_dir.display()))?;
        for (name, bytes) in &self.kernels {
            let p = kernel_dir.join(format!("{name}.hcf1"));
            std::fs::write(&p, bytes).map_err(|e| format!("write {}: {e}", p.display()))?;
        }
        Ok(())
    }
}

/// Compile one unit the way `fitshc build <file>` does and hand back the
/// artifact next to its relocation table (plan C9 task 2) — the two things a
/// burn needs, guaranteed to come from the same compile pass.
///
/// `sim == false` is the strict build (`allow_tests_only` off: a name-only
/// `library [X]` without an address is an error). `sim == true` opens the T6
/// simulation path the test runner uses — such names compile against
/// deterministic placeholders — so corpus units whose libraries only exist
/// at deploy time still get a table.
pub fn compile_burn_unit(
    source: &str,
    fitsh_path: &Path,
    cfg: &BuildConfig,
    sim: bool,
) -> Result<BurnUnit, String> {
    let (fc, artifacts, warnings, tests) = if sim {
        let (_out, fc, artifacts, warnings, _func_sources) =
            crate::compile_fitsh_calcs_inner(source, fitsh_path, cfg, Some(&[]))?;
        let fc = fc.expect("tests mode always carries the flavor compile");
        let tests = if cfg.debug_flavor {
            fc.tests_debug.clone()
        } else {
            fc.tests_release.clone()
        };
        (Some(fc), artifacts, warnings, tests)
    } else {
        let ((_out, artifacts, warnings, _func_sources, tests), fc) =
            crate::compile_fitsh_with_calcs_flavor(source, fitsh_path, cfg)?;
        (fc, artifacts, warnings, tests)
    };
    let principal = tests
        .units_order
        .last()
        .cloned()
        .ok_or_else(|| "no contract or lockscript to emit".to_string())?;
    let consts = tests
        .consts
        .iter()
        .map(|(n, node)| {
            node.serialize()
                .map(|b| (n.clone(), b))
                .map_err(|e| format!("serialize const '{n}': {e}"))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let kernels = artifacts
        .iter()
        .map(|a| (a.name.clone(), a.container_bytes.clone()))
        .collect();
    let unresolved_addrs = tests.unresolved_addrs.clone();
    let (bytes, address, sto, relocation) = if principal.is_lockscript() {
        let script = tests
            .lockscripts
            .iter()
            .find(|s| s.name == principal.name())
            .ok_or_else(|| format!("lockscript '{}' missing after compile", principal.name()))?;
        (
            vm::fitshc::lockscript::encode_lockscript_bytes(script),
            Some(script.address.to_readable()),
            None,
            None,
        )
    } else {
        let contract = tests
            .contracts
            .iter()
            .find(|(n, _)| n == principal.name())
            .map(|(_, c)| c.clone())
            .ok_or_else(|| format!("contract '{}' missing after compile", principal.name()))?;
        let sto = contract.into_sto();
        // The same call `fitshc build` makes, on the shipped flavor's pass.
        let fc = fc.as_ref().ok_or_else(|| "no flavor compile".to_string())?;
        let sources = if cfg.debug_flavor {
            &fc.burn_sources_debug
        } else {
            &fc.burn_sources_release
        };
        let relocation = vm::fitshc::compiler::build_burn_relocation(
            principal.name(),
            &sto,
            sources,
            &sources.unclaimed,
        )
        .map_err(|e| format!("burn relocation table: {e}"))?;
        (sto.encode(), None, Some(sto), Some(relocation))
    };
    let immediate_faces = fc
        .as_ref()
        .map(|fc| {
            let sources = if cfg.debug_flavor {
                &fc.burn_sources_debug
            } else {
                &fc.burn_sources_release
            };
            let mut names: Vec<String> = sources
                .burn_records
                .iter()
                .flat_map(|(_, _, r)| r.imm_retires.keys())
                .cloned()
                .collect();
            names.sort();
            names.dedup();
            names
        })
        .unwrap_or_default();
    Ok(BurnUnit {
        principal,
        units_order: tests.units_order.clone(),
        bytes,
        address,
        sto,
        relocation,
        consts,
        kernels,
        unresolved_addrs,
        immediate_faces,
        warnings,
    })
}
