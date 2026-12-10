//! Pipeline stage 3 of the test frontend: role wiring, unit composition,
//! the prepared artifacts (`prepare_file*`), the shared prelude execution
//! and the call/gas frontend (the driver interface and stage seam are
//! documented in the parent module).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use field::{Address, Amount};
use vm::fitshc::call_body::compile_call_body_unit_structs;
use vm::ir::push_addr;
use vm::lang::SpliceFn;
use vm::{IRNode, Value, calc_func_sign};

use crate::fitshcfg;
use crate::plan::{DEFAULT_BASE_TIMESTAMP, DEFAULT_FEE_TEXT};
use crate::teststate::parse_state_json;
use crate::txbuild::{self, CALLER_NAME, Names};

use super::parse::parse_section_body;
use super::resolve::{
    bare_calls, bare_maincall_calls, blind_use_hint, check_deploy_site_arity, check_hook_names,
    collect_assert_lines, collect_call_contracts, collect_main_points, collect_main_refs,
    collect_submit_refs, compile_maincall_template, maincall_libs, root_libs, selector_collisions,
};
use super::{
    DeployRt, FuncRt, LintReport, MaincallTemplate, Overlay, PreludeCtx, PreparedFile,
    PreparedRoot, PreparedSection, PreparedStep, RunOverrides, SectionRt, debug_toml,
    merge_const_overrides, release_toml, state_const_layer, test_cfg, with_prefix,
};

/// The shared prepare face (BTP T6): identity table (world base +
/// declaration layer), the §3.5 default `by`, dependency-first deploy
/// planning with the pass-2 bare-name backfill (DEF-TESTRT-1), lockscript
/// instances and the ordered prelude steps. ONE planner serves `test`
/// (one context per section) and `call`/`gas` (one context for every
/// section in file order).
#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_prelude(
    rt: &SectionRt,
    world_names: &[crate::teststate::WorldAddrEntry],
    debug_mode: bool,
    entry: &Path,
    entry_contracts: &[String],
    assert_lines: bool,
    require_as_assert: bool,
    // CHANGES C4 / C7: the run's guard level (deploys plan at it too).
    guard_level: vm::lang::syntax::GuardLevel,
    // PLAN §value levels 3+4: CLI --addr / merged const chain (see
    // prepare_file_in_flavor — the layers are folded by the caller).
    addr_cli: BTreeMap<String, Address>,
    consts: Vec<(String, vm::fitshc::ConstOverride)>,
) -> Result<PreludeCtx, String> {
    let mut ctx = PreludeCtx::new(
        entry,
        entry_contracts,
        world_names,
        debug_mode,
        assert_lines,
        require_as_assert,
        guard_level,
        Overlay::Debug,
        false,
        addr_cli,
        consts,
    )?;
    ctx.run_section(rt, &rt.file_label)?;
    Ok(ctx)
}

// P1 exception (clippy::too_many_arguments): fitshc tx-construction / test-front parameter table (toolchain)
#[allow(clippy::too_many_arguments)]
fn prepare_section(
    rt: SectionRt,
    file_consts: &[(String, Box<dyn IRNode>)],
    world_names: &[crate::teststate::WorldAddrEntry],
    debug_mode: bool,
    // F8.11: the entry file and its own contract names — a deploy whose
    // name matches one of these deploys the entry file itself.
    entry: &Path,
    entry_contracts: &[String],
    // WP5 (C-2): compile this section's deployed contracts with contract
    // assert/abort source-line receipts (`--assert-lines`).
    assert_lines: bool,
    require_as_assert: bool,
    // CHANGES C4 / C7: the run's guard level — rides the section so the
    // runtime `test.deploy` / `test.update` compiles match the run.
    guard_level: vm::lang::syntax::GuardLevel,
    // PLAN §value levels 3+4 (folded by the caller).
    addr_cli: BTreeMap<String, Address>,
    const_overrides: Vec<(String, vm::fitshc::ConstOverride)>,
) -> Result<PreparedSection, String> {
    let section = rt.name.clone();
    let file = rt.file_label.clone();

    // ---- prelude planning (BTP T6: the shared prepare_prelude face) ----
    let mut ctx = prepare_prelude(
        &rt,
        world_names,
        debug_mode,
        entry,
        entry_contracts,
        assert_lines,
        require_as_assert,
        guard_level,
        addr_cli,
        const_overrides.clone(),
    )?;
    let prelude_steps = std::mem::take(&mut ctx.steps);
    let post_prelude_counters = ctx.counters.clone();
    let lockscripts = std::mem::take(&mut ctx.lockscripts);
    let default_by = ctx.default_by.clone();
    let names = std::mem::take(&mut ctx.names);
    let contract_order = std::mem::take(&mut ctx.contract_order);
    let runtime_bound = std::mem::take(&mut ctx.runtime_bound);
    let addr_cli = std::mem::take(&mut ctx.addr_cli);
    let world_forms = std::mem::take(&mut ctx.world_forms);

    // ---- const table (uniform injection across all units) ----
    let consts = build_section_const_table(&rt, &names, &contract_order, file_consts, &file)?;

    // ---- roles (§3.2.7; REFACTOR §1.A: referenced through `main.<name>`) ----
    let (main_refs, roots) = resolve_section_roles(&rt, &file, &section)?;

    // ---- unit compositions (§3.2.6, WP-C interface) ----
    let maincall_unit: Vec<SpliceFn> = rt
        .functions
        .iter()
        .filter(|f| main_refs.contains(&f.name) || f.inline)
        .map(|f| f.to_splice_fn(&file))
        .collect::<Result<Vec<_>, String>>()?;
    let inline_unit: Vec<SpliceFn> = rt
        .functions
        .iter()
        .filter(|f| f.inline)
        .map(|f| f.to_splice_fn(&file))
        .collect::<Result<Vec<_>, String>>()?;

    // ---- main-call templates ×N ----
    let maincalls = compile_maincall_templates(
        &rt,
        &names,
        &consts,
        &maincall_unit,
        &main_refs,
        &file,
        world_names,
    )?;

    // ---- test-body units + main points (static checks) ----
    let prepared_roots = compile_test_roots(
        &rt,
        &names,
        RootUnitInputs {
            consts: &consts,
            inline_unit: &inline_unit,
        },
        &maincalls,
        &main_refs,
        &roots,
        &file,
        world_names,
    )?;

    // ---- driver lint (RULES-MAPPING §5.3, D-H1-4) ----
    let lints = driver_lints(&rt, &roots, &main_refs);

    // ---- state.json name table (old-backend law) over the merged table ----
    let state_names = build_state_names(&names);

    // ---- render table (§4.5 case B) ----
    let render_names = build_render_names(&names, world_names, &rt);

    Ok(PreparedSection {
        section,
        names,
        state_names,
        render_names,
        prelude_steps,
        deploy_nonces: post_prelude_counters,
        maincalls,
        roots: prepared_roots,
        default_by,
        lints,
        // G-13: the section's struct-schema advisories (test-track warning
        // parity with the build path — see SectionRt::struct_warnings).
        warnings: rt.struct_warnings(),
        entry_contracts: entry_contracts.to_vec(),
        assert_lines,
        require_as_assert,
        guard_level,
        lockscripts,
        kernel_ids: ctx.kernel_ids.into_iter().collect(),
        const_overrides,
        runtime_bound,
        addr_cli,
        world_forms,
    })
}

// ---------------------------------------------------------------------------
// prepare_section phase functions (const table → roles → unit compiles →
// lint → name tables; the caller keeps the phase ORDER — every error path
// fires in the original sequence)
// ---------------------------------------------------------------------------

/// The uniform unit-scope const table (WP-R4 value-slot projection
/// narrowing): only `caller` (system base) and DECLARED names inject —
/// un-imported world-layer names stay out of the unit scopes (the
/// precondition of entry 5.2's blind-use error; the two arrive together in
/// WP-R35). Iterating `names.accounts` (BTreeMap order) with a declared-name
/// filter keeps the pre-R4 injection order byte-identical when no world
/// names exist. Bare imports of passless world anchors (§5.1) ride
/// `names.passless` (the retired explicit-address library injected through
/// the contract table; the value-position projection follows the name).
/// Order mirrors the state.json names law (accounts + contracts + passless);
/// empty on the frozen track, so pre-R4 layouts stay byte-identical. The
/// entry file's top-level consts join last — a collision with a
/// section-declared name (const, account, contract or function) is a
/// directed error.
fn build_section_const_table(
    rt: &SectionRt,
    names: &Names,
    contract_order: &[String],
    file_consts: &[(String, Box<dyn IRNode>)],
    file: &str,
) -> Result<Vec<(String, Box<dyn IRNode>)>, String> {
    let mut injectable: BTreeSet<&str> = BTreeSet::new();
    injectable.insert(CALLER_NAME);
    for (name, _, _) in &rt.accounts {
        injectable.insert(name.as_str());
    }
    let mut const_values: HashMap<String, Value> = HashMap::new();
    let mut consts: Vec<(String, Box<dyn IRNode>)> = Vec::new();
    for (name, acc) in &names.accounts {
        if !injectable.contains(name.as_str()) {
            continue; // world-layer account: not imported/declared — no injection
        }
        consts.push((name.clone(), push_addr(Address::from(*acc.address()))));
    }
    for name in contract_order {
        let addr = names.addr_of(name).unwrap();
        consts.push((name.clone(), push_addr(addr)));
    }
    for (name, addr) in &names.passless {
        if !injectable.contains(name.as_str()) {
            continue; // world-layer anchor: not imported — no injection
        }
        consts.push((name.clone(), push_addr(*addr)));
    }
    for crt in &rt.consts {
        consts.push((crt.name.clone(), dyn_clone::clone_box(crt.node.as_ref())));
        const_values.insert(crt.name.clone(), crt.value.clone());
    }
    for (name, node) in file_consts {
        if const_values.contains_key(name) || names.addr_of(name).is_some() {
            return Err(format!(
                "{file}: file-level const '{name}' collides with a section-declared name"
            ));
        }
        if rt.functions.iter().any(|f| &f.name == name) {
            return Err(format!(
                "{file}: file-level const '{name}' collides with function '{name}'"
            ));
        }
        consts.push((name.clone(), dyn_clone::clone_box(node.as_ref())));
    }
    Ok(consts)
}

/// Role classification (§3.2.7; REFACTOR §1.A) in the pinned error order:
/// F8.3 hook-name validation first, then the maincall set (F8.10
/// `test.submit` spellings included), the missing/inline reference checks,
/// the §1.A.5 selector-collision check, and finally the zero-parameter root
/// selection (§3.2.7). Returns the maincall name set and the ordered roots.
fn resolve_section_roles<'a>(
    rt: &'a SectionRt,
    file: &str,
    section: &str,
) -> Result<(Vec<String>, Vec<&'a FuncRt>), String> {
    // F8.3: hook names are validated against the one hook table first; the
    // unknown-hook error is a compile error with a nearest-term hint.
    for f in &rt.functions {
        check_hook_names(&f.body_tokens, &f.body_spans, file)?;
    }
    let mut main_refs: Vec<String> = Vec::new();
    for f in &rt.functions {
        for name in collect_main_refs(&f.body_tokens) {
            if !main_refs.contains(&name) {
                main_refs.push(name);
            }
        }
        // F8.10: the inline `test.submit` primitive (the T5 map form) also
        // classifies the named function as a maincall; positional spellings
        // are retired to a directed error and call-less maps ride the
        // envelope-only track.
        for name in collect_submit_refs(&f.body_tokens, &f.body_spans, file)? {
            if !main_refs.contains(&name) {
                main_refs.push(name);
            }
        }
    }
    for name in &main_refs {
        let Some(f) = rt.functions.iter().find(|f| &f.name == name) else {
            // T9 D7: the F8.3 nearest-function suggestion suffix is retired;
            // the directed error names the missing maincall itself.
            return Err(format!(
                "{file}: section '{section}': main.{name} references no declared function"
            ));
        };
        if f.inline {
            return Err(format!(
                "{file}:{}: main.{name} references an inline function — inline helpers \
                 splice into callers and have no independent run identity",
                f.line
            ));
        }
    }
    // §1.A.5: the main slot routes by selector reverse-lookup — two maincall
    // names sharing one `calc_func_sign` would be ambiguous (compile error,
    // not a runtime surprise).
    if let Some((a, b, sign)) =
        selector_collisions(main_refs.iter().map(|n| (n.clone(), calc_func_sign(n))))
    {
        return Err(format!(
            "{file}: section '{section}': main-call selector collision — '{a}' and '{b}' \
             share selector 0x{}",
            hex::encode(sign)
        ));
    }
    let mut roots: Vec<&FuncRt> = Vec::new();
    for f in &rt.functions {
        if main_refs.contains(&f.name) || f.inline {
            continue;
        }
        if !f.params.is_empty() {
            return Err(format!(
                "{file}:{}: test root '{}' must take no parameters (roots are the \
                 zero-argument test carriers, §3.2.7)",
                f.line, f.name
            ));
        }
        roots.push(f);
    }
    if roots.is_empty() {
        return Err(format!(
            "{file}: section '{section}' declares no test root function"
        ));
    }
    Ok((main_refs, roots))
}

/// Main-call templates ×N. The lib table must cover the template's whole
/// splice closure: a bare call splices the callee's body in, and that body's
/// own contract calls (`Shell.begin(..)` inside a spliced `tx_open`) resolve
/// against THIS unit's lib table (the prototype's tx_open_pay_hac shape).
fn compile_maincall_templates(
    rt: &SectionRt,
    names: &Names,
    consts: &[(String, Box<dyn IRNode>)],
    maincall_unit: &[SpliceFn],
    main_refs: &[String],
    file: &str,
    world_names: &[crate::teststate::WorldAddrEntry],
) -> Result<BTreeMap<String, MaincallTemplate>, String> {
    let bare_graph: HashMap<String, Vec<String>> = rt
        .functions
        .iter()
        .map(|f| (f.name.clone(), bare_calls(&f.body_tokens)))
        .collect();
    let splice_closure = |root: &str| -> Vec<&FuncRt> {
        let mut stack = vec![root.to_string()];
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut out: Vec<&FuncRt> = Vec::new();
        while let Some(cur) = stack.pop() {
            if !seen.insert(cur.clone()) {
                continue;
            }
            if let Some(f) = rt.functions.iter().find(|f| f.name == cur) {
                out.push(f);
                if let Some(nexts) = bare_graph.get(&cur) {
                    for n in nexts {
                        if !seen.contains(n) {
                            stack.push(n.clone());
                        }
                    }
                }
            }
        }
        out
    };
    let mut maincalls: BTreeMap<String, MaincallTemplate> = BTreeMap::new();
    for f in &rt.functions {
        if !main_refs.contains(&f.name) {
            continue;
        }
        let mut used: Vec<String> = Vec::new();
        for g in splice_closure(&f.name) {
            for name in collect_call_contracts(&g.body_tokens) {
                if !used.contains(&name) {
                    used.push(name);
                }
            }
        }
        // First-appearance order starts from the template's own body.
        let mut own = collect_call_contracts(&f.body_tokens);
        for name in &used {
            if !own.contains(name) {
                own.push(name.clone());
            }
        }
        // plan §domain-table: the unit projects the segment's domain table —
        // signer slot 0 + the referenced callable contracts only. `main` /
        // `test` never project here: a `main.*`/`test.*` call inside a
        // main-call unit is the natural `no lib binding` compile error.
        let (libs, contracts) = maincall_libs(names, &own)
            .map_err(|e| blind_use_hint(with_prefix(file, e), world_names))?;
        // M2-core: the section's struct table rides this template's compile
        // state (schemas + this signature's L1 shapes).
        let structs = rt
            .struct_env_for(
                &f.param_structs,
                &f.ret_struct,
                &f.param_containers,
                &f.ret_container,
            )
            .map_err(|e| blind_use_hint(with_prefix(file, e), world_names))?;
        let codes = compile_maincall_template(
            f,
            &libs,
            consts,
            file,
            maincall_unit.to_vec(),
            // C7: no macro table — the segment's macros expanded at parse
            // (the role scan above saw the expanded bodies).
            &structs,
        )
        .map_err(|e| blind_use_hint(with_prefix(file, e), world_names))?;
        maincalls.insert(
            f.name.clone(),
            MaincallTemplate {
                codes,
                contracts,
                params: f.params.clone(),
                line: f.line,
            },
        );
    }
    Ok(maincalls)
}

/// Test-body units + main points (static checks). Each root compiles as the
/// root itself ∪ all inline helpers; the root unit projects ONLY the
/// injected main/test slot bindings; `main.<name>(…)` occurrences get the
/// static resolution + argument-count check (BTP T4: the compile-time
/// folding loop is gone — every parameterized submit goes through the
/// runtime burn at execution).
/// The per-section inputs every root unit compiles with: the value-slot
/// const table and the inline-helper splice set.
struct RootUnitInputs<'a> {
    consts: &'a [(String, Box<dyn IRNode>)],
    inline_unit: &'a [SpliceFn],
}

/// Test-body units + main points (static checks). Each root compiles as the
/// root itself ∪ all inline helpers; the root unit projects ONLY the
/// injected main/test slot bindings; `main.<name>(…)` occurrences get the
/// static resolution + argument-count check (BTP T4: the compile-time
/// folding loop is gone — every parameterized submit goes through the
/// runtime burn at execution).
fn compile_test_roots(
    rt: &SectionRt,
    names: &Names,
    units: RootUnitInputs<'_>,
    maincalls: &BTreeMap<String, MaincallTemplate>,
    main_refs: &[String],
    roots: &[&FuncRt],
    file: &str,
    world_names: &[crate::teststate::WorldAddrEntry],
) -> Result<Vec<PreparedRoot>, String> {
    let RootUnitInputs {
        consts,
        inline_unit,
    } = units;
    let mut prepared_roots = Vec::new();
    for f in roots.iter() {
        // REFACTOR §2 site pre-check: `test.deploy(name, construct?)` — a
        // third top-level argument is a directed compile error.
        check_deploy_site_arity(&f.body_tokens, &f.body_spans)?;
        let mut unit = inline_unit.to_vec();
        unit.insert(0, f.to_splice_fn(file)?);
        // T3: root projects every lib row (+ __main__@0); main/test stay on
        // the external seam, user slots carry resolved addresses when known.
        let libs = root_libs(rt, names);
        // M2-core: the section's struct table rides this root's compile
        // state (schemas + this signature's L1 shapes).
        let structs = rt
            .struct_env_for(
                &f.param_structs,
                &f.ret_struct,
                &f.param_containers,
                &f.ret_container,
            )
            .map_err(|e| {
                blind_use_hint(
                    format!("{file}:{}: test '{}': {e}", f.line, f.name),
                    world_names,
                )
            })?;
        let codes = compile_call_body_unit_structs(
            &f.body_tokens,
            &f.body_spans,
            &libs,
            consts,
            Some(file),
            unit,
            // C7: no macro table — the segment's macros expanded at parse,
            // before the role scan; the compile path stays table-free.
            &structs,
        )
        .map_err(|e| {
            blind_use_hint(
                format!("{file}:{}: test '{}': {e}", f.line, f.name),
                world_names,
            )
        })?;
        let assert_lines = collect_assert_lines(
            std::iter::once((&f.body_tokens[..], &f.body_spans[..])).chain(
                rt.functions
                    .iter()
                    .filter(|g| g.inline || main_refs.contains(&g.name))
                    .map(|g| (&g.body_tokens[..], &g.body_spans[..])),
            ),
            &rt.body_text,
            rt.body_line_off,
            &rt.files,
            &rt.file_lines,
        );
        // Main points: static resolution + argument-count check (BTP T4:
        // the compile-time folding loop is gone — every parameterized
        // submit goes through the runtime burn at execution). v1 scans the
        // root's own body — a main.<name> inside an inline helper still
        // resolves (the role scan saw it).
        for rp in collect_main_points(&f.body_tokens, &f.body_spans)? {
            let Some(tpl) = maincalls.get(&rp.name) else {
                // Unreachable: the role scan rejected unknown names above.
                return Err(format!(
                    "{file}:{}: main.{} references no declared function",
                    rp.line, rp.name
                ));
            };
            if rp.args.len() != tpl.params.len() {
                return Err(format!(
                    "{file}:{}: main.{}(..) passes {} argument(s) but the main-call \
                     declares {} parameter(s)",
                    rp.line,
                    rp.name,
                    rp.args.len(),
                    tpl.params.len()
                ));
            }
        }
        let lib_table = libs.iter().map(|l| (l.name.clone(), l.slot)).collect();
        prepared_roots.push(PreparedRoot {
            name: f.name.clone(),
            codes,
            libs: lib_table,
            assert_lines,
            file: file.to_string(),
            line: f.line,
        });
    }
    Ok(prepared_roots)
}

/// The cross-old-step splice lint (RULES-MAPPING §5.3, D-H1-4): a root that
/// submits two maincalls where one bare-name calls into the other gets one
/// report per unordered pair. Reports, never gates.
fn driver_lints(rt: &SectionRt, roots: &[&FuncRt], main_refs: &[String]) -> Vec<LintReport> {
    let maincall_names: BTreeSet<String> = rt
        .functions
        .iter()
        .filter(|f| main_refs.contains(&f.name))
        .map(|f| f.name.clone())
        .collect();
    let mut edges: HashMap<String, Vec<String>> = HashMap::new();
    for f in &rt.functions {
        if !main_refs.contains(&f.name) {
            continue;
        }
        edges.insert(
            f.name.clone(),
            bare_maincall_calls(&f.body_tokens, &maincall_names),
        );
    }
    let reachable = |from: &str, to: &str| -> bool {
        let mut stack = vec![from.to_string()];
        let mut seen = BTreeSet::new();
        while let Some(cur) = stack.pop() {
            if cur == to {
                return true;
            }
            if !seen.insert(cur.clone()) {
                continue;
            }
            if let Some(nexts) = edges.get(&cur) {
                stack.extend(nexts.iter().cloned());
            }
        }
        false
    };
    let mut lints = Vec::new();
    for f in roots {
        let main_names_of_root: BTreeSet<String> =
            collect_main_refs(&f.body_tokens).into_iter().collect();
        let mut reported: BTreeSet<(String, String)> = BTreeSet::new();
        for m in &main_names_of_root {
            for n in &main_names_of_root {
                if m == n || !reachable(m, n) {
                    continue;
                }
                let key = if m < n {
                    (m.clone(), n.clone())
                } else {
                    (n.clone(), m.clone())
                };
                if !reported.insert(key) {
                    continue;
                }
                lints.push(LintReport {
                    root: f.name.clone(),
                    caller: m.clone(),
                    callee: n.clone(),
                    message: format!(
                        "test root '{}' submits both 'main.{m}' and 'main.{n}', and '{m}' \
                         bare-name calls into '{n}' (splice) — two main points may have \
                         merged what the old track kept as separate call steps; \
                         cross-step shared logic must be a `function inline` helper \
                         (RULES-MAPPING §5.3)",
                        f.name
                    ),
                });
            }
        }
    }
    lints
}

/// The state.json key-resolution map (old-backend law) over the full merged
/// table: WP-R4 — accounts + contracts + passless (caller rides `accounts`)
/// — balances/issuer/storage keys resolve on the full merged table, so
/// world data under an overridden name lands on the overriding identity
/// automatically (§4.3, zero special-casing).
fn build_state_names(names: &Names) -> HashMap<String, Address> {
    let mut state_names = HashMap::new();
    for (name, acc) in &names.accounts {
        state_names.insert(name.clone(), Address::from(*acc.address()));
    }
    for (name, addr) in &names.contracts {
        state_names.insert(name.clone(), *addr);
    }
    for (name, addr) in &names.passless {
        state_names.insert(name.clone(), *addr);
    }
    state_names
}

/// The render projection's lookup table (§4.5 case B): merge order = caller
/// → world JSON order → declaration-layer new names in source order;
/// same-name overrides replace in place. The rendered name of an address is
/// the FIRST hit (testrt-side law; the frozen track's name_or_addr stays the
/// shared two-segment dict-order component).
fn build_render_names(
    names: &Names,
    world_names: &[crate::teststate::WorldAddrEntry],
    rt: &SectionRt,
) -> Vec<(String, Address)> {
    let mut render_names: Vec<(String, Address)> = Vec::new();
    let render_upsert = |table: &mut Vec<(String, Address)>, name: &str, addr: Address| {
        match table.iter_mut().find(|(n, _)| n == name) {
            Some(slot) => slot.1 = addr, // override replaces in place
            None => table.push((name.to_string(), addr)),
        }
    };
    if let Some(caller_addr) = names.addr_of(CALLER_NAME) {
        render_upsert(&mut render_names, CALLER_NAME, caller_addr);
    }
    for w in world_names {
        if let Some(addr) = names.addr_of(&w.name) {
            render_upsert(&mut render_names, &w.name, addr);
        }
    }
    for name in &rt.decl_order {
        if let Some(addr) = names.addr_of(name) {
            render_upsert(&mut render_names, name, addr);
        }
    }
    render_names
}

// ---------------------------------------------------------------------------
// File-level driver
// ---------------------------------------------------------------------------

/// One debug section paired with the file it came from (include merge).
struct SectionOrigin {
    origin: PathBuf,
    section: vm::fitshc::DebugSection,
}

/// Load one file's debug sections. There is no file-level recursion
/// (T9 D1: the dead include-recursion branch is retired): `include::load_source`
/// splices every `include "path"` statement — and its transitive targets —
/// into one compilation BEFORE the vm parser runs, so `tests.includes` is
/// always empty and the sections of included files already ride the entry
/// compile. Cycle / diamond semantics live there too: a true cycle is caught
/// by load_source's expansion stack, a cross-file duplicate section by the
/// vm's duplicate-name law (both pinned by the IA-TESTFR-06 file-level tests).
///
/// BUILD-TEST-PLAN T7 (§10.9): the section/include material is
/// flavor-neutral (the contract compile flags never touch the tests
/// track), so the run's `assert_lines` / `require_as_assert` ride along
/// and the ENTRY file's compile lands on the same memoization key as the
/// caller's own — the entry file compiles exactly once
/// (`compile_fitsh_tests_cached`). PLAN §value (B2): `const_overrides` rides
/// too — it is part of the memoization key, so the caller MUST pass the
/// same folded chain or the entry file would compile twice. CHANGES C4/C7:
/// `guard_level` rides the same way (it is part of the compile memoization
/// key).
fn collect_sections(
    path: &Path,
    seen_sections: &mut BTreeSet<String>,
    out: &mut Vec<SectionOrigin>,
    assert_lines: bool,
    require_as_assert: bool,
    guard_level: vm::lang::syntax::GuardLevel,
    const_overrides: Vec<(String, vm::fitshc::ConstOverride)>,
    overlay: Overlay,
) -> Result<(), String> {
    let file = path.display().to_string();
    let source = std::fs::read_to_string(path).map_err(|e| format!("reading {file}: {e}"))?;
    let cfg = test_cfg(
        &overlay.toml(path)?,
        false,
        assert_lines,
        require_as_assert,
        guard_level,
        const_overrides,
    )?;
    let tc = crate::testrt::compile_fitsh_tests_cached(&source, path, &cfg, &[])
        .map_err(|e| with_prefix(&file, e))?;
    let tests = &tc.tests_release;
    for sec in &tests.sections {
        if !seen_sections.insert(sec.name.clone()) {
            return Err(format!(
                "{file}: duplicate debug section '{}' across included files",
                sec.name
            ));
        }
        out.push(SectionOrigin {
            origin: path.to_path_buf(),
            section: sec.clone(),
        });
    }
    Ok(())
}

/// Prepare one `.test.fitsh` file: parse the productions, resolve roles,
/// compose the units, compile the templates and roots and derive the ordered
/// prelude steps (deploys / `.code` loads / balance / storage / advance in
/// source order — BTP T6). This is the whole frontend — the run backend
/// (H2) consumes the [`PreparedFile`].
///
/// The official (release) flavor: contract sources deploy their release
/// artifacts. `prepare_file_in_flavor` is the `--debug` variant (WP3 F3.5,
/// C-12): deployed contracts carry the debug artifact there.
pub fn prepare_file(entry: &Path, state_text: &str) -> Result<PreparedFile, String> {
    prepare_file_in_flavor(
        entry,
        state_text,
        false,
        false,
        false,
        // CHANGES C4 / C7: the legacy face keeps the compiler default L2
        // (`fitshc test` resolves the run's level at the CLI layer).
        vm::lang::syntax::GuardLevel::L2,
        &RunOverrides::default(),
    )
}

/// The flavor-aware prepare: `debug_mode = true` deploys the debug artifact
/// of every contract source (the prelude planner and the runtime
/// `test.deploy` hook both follow the run's mode). The
/// section text itself (roots / maincalls / hooks) is flavor-neutral — the
/// debug section is recorded-and-skipped by both passes, so the test units
/// compile identically in either mode.
///
/// WP5 (C-2): `assert_lines` compiles every deployed contract source with
/// the contract assert/abort source-line receipts switch. Contract artifacts
/// are byte-identical when it is false (the default).
///
/// CHANGES C4 / C7: `guard_level` is the run's guard level — every compile
/// the track does (entry file, deployed sources, runtime `test.deploy`)
/// compiles at it and the lock header pins the same value. `fitshc test`
/// resolves it (CLI `--guard-level` > fitsh.toml `[test] guard_level` >
/// compiler default L2); `prepare_file` (the legacy face) and `call`/`gas`
/// keep the default L2.
///
/// PLAN §value: `cli` is the level-4 override layer (`--addr` / `--const`);
/// the effective const chain folds low → high here:
/// layered fitsh.toml (2) < state.json `addr` contract entries + `const`
/// (3) < CLI (4).
#[allow(clippy::too_many_arguments)]
pub fn prepare_file_in_flavor(
    entry: &Path,
    state_text: &str,
    debug_mode: bool,
    assert_lines: bool,
    require_as_assert: bool,
    guard_level: vm::lang::syntax::GuardLevel,
    cli: &RunOverrides,
) -> Result<PreparedFile, String> {
    let file = entry.display().to_string();
    let state = parse_state_json(state_text)?;
    let toml = debug_toml(entry)?;
    // PLAN §value: the ONE const chain, folded low → high.
    let const_overrides = merge_const_overrides(&[
        fitshcfg::const_scalar_overrides(&toml)?,
        state_const_layer(&state),
        cli.consts.clone(),
    ]);
    let addr_cli = cli.addrs.clone();

    // Sections of the entry file plus includes; the entry file's top-level
    // consts join every section's injection (the PLAN.exp precedent).
    // BUILD-TEST-PLAN T7 (§10.9): the entry file compiles exactly once —
    // this memoized result is the one `collect_sections` reuses below.
    let entry_source =
        std::fs::read_to_string(entry).map_err(|e| format!("reading {file}: {e}"))?;
    let cfg = test_cfg(
        &toml,
        debug_mode,
        assert_lines,
        require_as_assert,
        guard_level,
        const_overrides.clone(),
    )?;
    let tc = crate::testrt::compile_fitsh_tests_cached(&entry_source, entry, &cfg, &[])
        .map_err(|e| with_prefix(&file, e))?;
    // G-13 (CHANGES: test-track warning parity with the build path): the
    // entry compile's advisory warnings (struct-schema advisories included
    // — the varlen fixed-head-over-envelope note rides ParseState::warnings
    // since C1) used to die here: TestsCompile carried them, nothing read
    // them. Present them as `Warning:` lines, the build path's exact line
    // shape. stderr keeps `--json` stdout report-only; advisory-only — no
    // lock format or bytecode change.
    for w in &tc.warnings {
        eprintln!("Warning: {w}");
    }
    // Lock-header `kernels` (GP-B1 T8 ②): the ENTRY file's compiled kernel
    // artifacts PLUS every deployed contract's kernel image ids — collected
    // per section in `compile_with_backfill` (prelude deploys included),
    // merged below sorted + deduped, so a kernel contract deployed from the
    // prelude turns the field non-empty and a kernel-byte change that keeps
    // every gas/log line identical still flips the lock header. (The old
    // entry-only fingerprint — IA-TESTFR-03's subset note — retired with
    // T8; the per-root line-level lock compare remains the primary
    // regression net.)
    let mut kernel_set: BTreeSet<String> =
        tc.artifacts.iter().map(|a| a.image_id.clone()).collect();
    // F8.11: the entry file's own contract blocks — a deploy statement
    // named after one of these deploys the entry file itself.
    let entry_contracts: Vec<String> = tc
        .tests_release
        .contracts
        .iter()
        .map(|(n, _)| n.clone())
        .collect();
    let file_consts: Vec<(String, Box<dyn IRNode>)> = tc
        .tests_release
        .consts
        .iter()
        .map(|(n, node)| (n.clone(), dyn_clone::clone_box(node.as_ref())))
        .collect();

    let mut section_origins = Vec::new();
    let mut seen_sections = BTreeSet::new();
    collect_sections(
        entry,
        &mut seen_sections,
        &mut section_origins,
        assert_lines,
        require_as_assert,
        guard_level,
        const_overrides.clone(),
        Overlay::Debug,
    )?;

    let mut sections = Vec::new();
    for so in section_origins {
        let label = so.origin.display().to_string();
        // F8.3: `with_prefix` is idempotent — a message that already names
        // the file (the compiler's `file:line:` shape, the DSL cursor's
        // nested context) is not prefixed a second time.
        let rt = parse_section_body(&so.section, &label, &const_overrides)
            .map_err(|e| with_prefix(&label, e))?;
        let prepared = prepare_section(
            rt,
            &file_consts,
            &state.addr,
            debug_mode,
            entry,
            &entry_contracts,
            assert_lines,
            require_as_assert,
            guard_level,
            addr_cli.clone(),
            const_overrides.clone(),
        )
        .map_err(|e| with_prefix(&label, e))?;
        for lint in &prepared.lints {
            eprintln!(
                "[testrt-lint] {}::{}: {}",
                prepared.section, lint.root, lint.message
            );
        }
        // G-13: this section's struct-schema advisories (`Warning:` lines,
        // the build path's shape — stderr for the same --json stdout purity).
        for w in &prepared.warnings {
            eprintln!("Warning: {w}");
        }
        kernel_set.extend(prepared.kernel_ids.iter().cloned());
        sections.push(prepared);
    }

    Ok(PreparedFile {
        file,
        sections,
        state,
        state_text: state_text.to_string(),
        fee: Amount::from(DEFAULT_FEE_TEXT).unwrap(),
        base_timestamp: DEFAULT_BASE_TIMESTAMP,
        kernel_ids: kernel_set.into_iter().collect(),
    })
}

// ---------------------------------------------------------------------------
// Shared prelude execution (BTP T6) — `test` and `call`/`gas` drive the SAME
// executor over the SAME ordered [`PreparedStep`] list.
// ---------------------------------------------------------------------------

/// Execute one prepared section's ordered prelude steps on the chain
/// (BTP T6, GP-B1 T2): deploy transactions and `.code` silent loads, in
/// source order. A failing step aborts the run with its source line. `test`
/// calls this once per section on the base exec; `call`/`gas` call it once
/// with every section's steps concatenated on one chain. Prelude setup
/// effects never enter per-test locks (§3.4.7 — absorbed in the first
/// segment's starting balances). The world writes (balance / storage /
/// advance) retired from the declaration area — the roots' `test.*` hooks
/// perform them now, inside the segment/lock surface.
pub fn execute_prelude(
    chain: &mut dyn crate::runner::ExecChain,
    steps: &[PreparedStep],
    names: &Names,
    fee: &Amount,
    debug_mode: bool,
) -> Result<(), String> {
    for dep in steps {
        // `.code` manifest entries are silent loads (the frozen
        // track's law): no transaction, no timestamp slot, no
        // receipt.
        if let Some(bytes) = &dep.code {
            chain
                .load_code(&dep.addr, bytes)
                .map_err(|e| format!("line {}: load of '{}': {e}", dep.line, dep.name))?;
            continue;
        }
        let sto = match dep.sto() {
            Some(s) => s.clone(),
            None => continue, // unreachable: no code bytes ⇒ contract payload
        };
        let protocol_cost = crate::plan::estimate_deploy_cost(&sto, fee, dep.nonce, &dep.construct);
        // W1: one counter — chain.alloc_timestamp() (no host/prelude twin).
        let t = chain.alloc_timestamp();
        let txobj = txbuild::build_deploy_tx(
            names,
            &dep.by,
            dep.gas_max,
            fee,
            protocol_cost,
            dep.nonce,
            dep.construct.clone(),
            sto,
            t,
        )
        .map_err(|e| format!("line {}: deploy of '{}': {e}", dep.line, dep.name))?;
        let receipt = chain.execute_tx(txobj);
        // The call/gas `--debug` face prints prelude deploy logs;
        // the test track keeps its prelude silent (setup law).
        if debug_mode {
            crate::runner::print_receipt_logs(&receipt, names);
        }
        if !receipt.ok {
            let mut msg = format!(
                "line {}: prelude deploy of '{}' failed: {}",
                dep.line,
                dep.name,
                receipt.error.unwrap_or_default()
            );
            if let Some(obs) = &receipt.exit_obs {
                let path =
                    crate::testrt::render_receipt_call_path(obs, None, steps, names, &|_| None);
                if !path.is_empty() {
                    msg.push('\n');
                    msg.push_str(&path);
                }
            }
            return Err(msg);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The call/gas frontend (BTP T6): ONE parser, ONE planner, ONE executor.
// ---------------------------------------------------------------------------

/// The call/gas prelude, prepared by the SAME frontend the test track uses
/// (BTP T6): release artifacts under the Release overlay, no assert-line
/// receipts, every debug section's ordered steps executed in file order on
/// one chain (union name table, continuous counters), `--deploy Name=path`
/// extras appended after all sections, and — when the source carries no
/// debug sections at all — the entry contract itself deployed through the
/// same planner (its bare-name dependencies auto-deploy, replacing the old
/// `inherit contract … does not exist` failure).
pub struct CallPrelude {
    /// The union name table (world base + every section's declarations +
    /// planned deploys).
    pub names: Names,
    /// Every section's ordered steps (plus extras / the entry deploy), in
    /// file order — feed to [`execute_prelude`].
    pub steps: Vec<PreparedStep>,
    /// The state.json key-resolution map over the union table.
    pub state_names: HashMap<String, Address>,
    /// The driver's `by`: the default `by` of the first section that
    /// declares accounts (§3.5 fallback within that section); with no
    /// account-carrying sections, the first section's fallback value.
    pub by: String,
    /// Every planned deploy's compiled contract, by name (`.code` loads
    /// absent).
    pub stos: BTreeMap<String, vm::contract::ContractSto>,
    /// Deploy names in submission order (target selection).
    pub deploy_order: Vec<String>,
    /// The entry file's own contract names (target selection).
    pub entry_contracts: Vec<String>,
}

/// Prepare the call/gas prelude: same parser, same planner, same executor
/// as `fitshc test` (BTP T6). `extras` is the `--deploy Name=path` list,
/// appended after every section's steps. `cli` carries level-4 CLI overrides
/// (`--addr` / `--const`) folded identically to `fitshc test`.
/// T7: compile/overlay policy for call/gas. Defaults preserve today's
/// Release overlay + L2 + no assert-lines behavior.
#[derive(Debug, Clone)]
pub struct CallRunPolicy {
    pub debug_overlay: bool,
    pub assert_lines: bool,
    pub require_as_assert: bool,
    pub guard_level: vm::lang::syntax::GuardLevel,
}

impl Default for CallRunPolicy {
    fn default() -> Self {
        Self {
            debug_overlay: false,
            assert_lines: false,
            require_as_assert: false,
            guard_level: vm::lang::syntax::GuardLevel::L2,
        }
    }
}

pub fn prepare_call_prelude(
    entry: &Path,
    state_text: &str,
    extras: &[(String, PathBuf)],
    cli: &RunOverrides,
) -> Result<CallPrelude, String> {
    prepare_call_prelude_ex(
        entry,
        state_text,
        extras,
        cli,
        None,
        false,
        CallRunPolicy::default(),
    )
}

/// Like [`prepare_call_prelude`], with optional entry `.code` artifact and
/// verbose source/artifact reporting (U2).
pub fn prepare_call_prelude_ex(
    entry: &Path,
    state_text: &str,
    extras: &[(String, PathBuf)],
    cli: &RunOverrides,
    entry_code: Option<PathBuf>,
    verbose: bool,
    policy: CallRunPolicy,
) -> Result<CallPrelude, String> {
    let file = entry.display().to_string();
    let state = parse_state_json(state_text)?;
    let toml = if policy.debug_overlay {
        debug_toml(entry)?
    } else {
        release_toml(entry)?
    };
    // PLAN §value: the same const chain as the test track (toml < state.json < CLI).
    let const_overrides = merge_const_overrides(&[
        fitshcfg::const_scalar_overrides(&toml)?,
        state_const_layer(&state),
        cli.consts.clone(),
    ]);
    // U2: with an entry `.code` artifact, skip compiling the entry source —
    // the unit name is the artifact stem (or the entry file stem).
    let entry_contracts: Vec<String> = if let Some(code) = &entry_code {
        let stem = code
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("--code {}: missing file stem", code.display()))?;
        // Strip `Unit@instance` → keep full stem as the deploy name.
        vec![stem.to_string()]
    } else {
        let source = std::fs::read_to_string(entry).map_err(|e| format!("reading {file}: {e}"))?;
        let cfg = test_cfg(
            &toml,
            policy.debug_overlay,
            policy.assert_lines,
            policy.require_as_assert,
            policy.guard_level,
            const_overrides.clone(),
        )?;
        let tc = crate::testrt::compile_fitsh_tests_cached(&source, entry, &cfg, &[])
            .map_err(|e| with_prefix(&file, e))?;
        let tests = if policy.debug_overlay {
            &tc.tests_debug
        } else {
            &tc.tests_release
        };
        tests.contracts.iter().map(|(n, _)| n.clone()).collect()
    };

    let overlay = if policy.debug_overlay {
        Overlay::Debug
    } else {
        Overlay::Release
    };
    let mut ctx = PreludeCtx::new(
        entry,
        &entry_contracts,
        &state.addr,
        policy.debug_overlay,
        policy.assert_lines,
        policy.require_as_assert,
        policy.guard_level,
        overlay,
        true, // cross-section duplicate deploys reuse the first plan
        cli.addrs.clone(),
        const_overrides.clone(),
    )?;

    // Sections in file order (the same include-merge law as the test track).
    let mut section_origins = Vec::new();
    let mut seen_sections = BTreeSet::new();
    collect_sections(
        entry,
        &mut seen_sections,
        &mut section_origins,
        policy.assert_lines,
        policy.require_as_assert,
        policy.guard_level,
        // IMP-3: a clone — the folded chain also threads into
        // `parse_section_body` for every section below (value-less segment
        // consts ride the same feed the test path uses).
        const_overrides.clone(),
        overlay,
    )?;
    // `--deploy Name=path` extras: planned FIRST (their addresses join the
    // name table so in-section compiles backfill against them) but their
    // deploy steps APPEND after every section's steps — the plan's
    // execution-order law.
    // Parse every section first: the driver's `by` (the first
    // account-carrying section's §3.5 default) must be known BEFORE the
    // --deploy extras plan — they deploy under the same account.
    let mut parsed = Vec::new();
    let mut has_accounts = false;
    let mut first_by: Option<String> = None;
    for so in &section_origins {
        let label = so.origin.display().to_string();
        let rt = parse_section_body(&so.section, &label, &const_overrides)
            .map_err(|e| with_prefix(&label, e))?;
        let dby = PreludeCtx::section_default_by(&rt.accounts, &ctx.world_forms, &ctx.world_order);
        if !rt.accounts.is_empty() && first_by.is_none() {
            first_by = Some(dby);
            has_accounts = true;
        }
        parsed.push((rt, label));
    }
    // The driver's `by`: the first account-carrying section's default (the
    // §3.5 fallback inside it); with none, the first section's fallback
    // value (world/caller).
    let by = if has_accounts {
        first_by.unwrap_or_else(|| txbuild::CALLER_NAME.to_string())
    } else {
        ctx.section_default_bys
            .first()
            .cloned()
            .unwrap_or_else(|| txbuild::CALLER_NAME.to_string())
    };

    // `--deploy Name=path` extras: planned FIRST under the driver's `by`
    // (their addresses join the name table so in-section compiles backfill
    // against them) but their deploy steps APPEND after every section's
    // steps — the plan's execution-order law (with no sections at all they
    // predate the entry deploy: the entry links against them).
    let mut extra_steps = Vec::new();
    if !extras.is_empty() {
        ctx.default_by = by.clone();
        for (name, path) in extras {
            let spec = DeployRt {
                name: name.clone(),
                lib_path: Some(path.display().to_string()),
                by: None,
                gas: None,
                construct: None,
                // Wire-B: the CLI --deploy extras carry no brace bindings
                // (mechanical field init — see c9.md wire-B cross-list note).
                bindings: Vec::new(),
                line: 0,
            };
            let base = ctx.plan_sink.len();
            ctx.plan_explicit(&spec)?;
            extra_steps.extend(ctx.plan_sink.drain(base..));
        }
        ctx.default_by = txbuild::CALLER_NAME.to_string();
    }
    for (rt, label) in &parsed {
        ctx.run_section(rt, label)?;
    }

    // No debug sections at all: deploy the ENTRY contract through the same
    // planner — bare-name dependencies auto-deploy ahead of it (the old
    // track failed such runs with `inherit contract … does not exist`).
    // The --deploy extras (planned above; their steps are held back in
    // `extra_steps`) predate the entry here — the entry's library/inherit
    // table links against them, so their transactions must land first (the
    // chain's link check).
    if section_origins.is_empty() {
        let name = entry_contracts.first().cloned().ok_or_else(|| {
            format!("{file}: no contract and no debug sections; nothing to deploy")
        })?;
        // U2: `--code` loads the artifact without compiling the entry unit.
        let lib_path = entry_code.as_ref().map(|p| p.display().to_string());
        if verbose {
            if let Some(p) = &lib_path {
                eprintln!("fitshc: call source=artifact {p}");
            } else {
                eprintln!("fitshc: call source=source {}", entry.display());
            }
        }
        let spec = DeployRt {
            name,
            lib_path,
            by: None,
            gas: None,
            construct: None,
            // Wire-B: the entry deploy plans with no brace bindings
            // (mechanical field init — see c9.md wire-B cross-list note).
            bindings: Vec::new(),
            line: 0,
        };
        ctx.plan_explicit(&spec)?;
        let mut sink = std::mem::take(&mut ctx.plan_sink);
        sink.splice(0..0, extra_steps.drain(..));
        ctx.steps.extend(sink);
    } else {
        if verbose && entry_code.is_some() {
            eprintln!(
                "fitshc: warning: --code ignored when the entry has debug sections \
                 (section deploys own the prelude)"
            );
        }
        ctx.steps.append(&mut extra_steps);
    }

    // Drain anything left in the planner's submission-order buffer (the
    // no-sections entry deploy already consumed its own).
    if !ctx.plan_sink.is_empty() && ctx.steps.is_empty() {
        ctx.steps.extend(std::mem::take(&mut ctx.plan_sink));
    }
    let deploy_order: Vec<String> = ctx.steps.iter().map(|d| d.name.clone()).collect();
    let mut state_names = HashMap::new();
    for (name, acc) in &ctx.names.accounts {
        state_names.insert(name.clone(), Address::from(*acc.address()));
    }
    for (name, addr) in &ctx.names.contracts {
        state_names.insert(name.clone(), *addr);
    }
    for (name, addr) in &ctx.names.passless {
        state_names.insert(name.clone(), *addr);
    }
    Ok(CallPrelude {
        names: ctx.names,
        steps: ctx.steps,
        state_names,
        by,
        stos: ctx.stos,
        deploy_order,
        entry_contracts,
    })
}
