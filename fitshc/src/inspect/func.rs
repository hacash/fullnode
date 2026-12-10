//! `fitshc fn`: single-function inspection through `compile_only_fn_at`
//! (the shared model and the CLI surface; the stage seam is documented in
//! the parent module).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use vm::fitshc::{
    ExternalBody, ExternalHeader, collect_bodyless_functions, collect_calc_requests,
    collect_func_decls, render_sig_tokens,
};

use crate::fitshcfg;

use super::{FnFail, FnInspect};

/// Compile exactly `target` of `source` in only_fn mode. `bodies` are the
/// externally supplied `.fi` texts (the caller decides which are mandatory),
/// `headers` the T3 header texts.
pub(super) fn inspect_fn(
    file: &str,
    source: &str,
    target: &str,
    bodies: &[ExternalBody],
    headers: &[ExternalHeader],
) -> Result<FnInspect, FnFail> {
    let decls = collect_func_decls(source).map_err(|e| FnFail::Error(e.to_string()))?;
    let decl = match decls.iter().find(|d| d.name == target) {
        Some(d) => d.clone(),
        None => {
            return Err(FnFail::NotFound(
                decls.iter().map(|d| d.name.clone()).collect(),
            ));
        }
    };
    if decl.is_rv64im {
        return Err(FnFail::Rv64im);
    }
    let (out, _warnings, lines) =
        vm::fitshc::compile_only_fn_at(file, source, target, &[], bodies, headers)
            .map_err(|e| FnFail::Error(e.to_string()))?;
    let selector = vm::calc_func_sign(target);
    let (contract, smaps, _) = out;
    let sto = contract.into_sto();
    let Some(func) = sto.userfuncs.iter().find(|f| f.sign.0 == selector) else {
        return Err(FnFail::Error(format!(
            "function '{target}' did not reach the contract (skipped by the parser?)"
        )));
    };
    let code_type = func
        .code_stuff
        .parse_conf()
        .map(|c| c.code_type())
        .map_err(|e| FnFail::Error(e.to_string()))?;
    let data = func.code_stuff.data.to_vec();
    let (encoding, ircodes, runtime): (&'static str, Option<Vec<u8>>, Vec<u8>) = match code_type {
        vm::CodeType::IRNode => {
            let rt = vm::fitshc::convert_ir_to_runtime_bytecode(&data)
                .map_err(|e| FnFail::Error(format!("IR conversion: {e}")))?;
            ("ircode", Some(data), rt)
        }
        vm::CodeType::Bytecode => ("bytecode", None, data),
        other => {
            return Err(FnFail::Error(format!(
                "unexpected code type {:?} for a fitsh function",
                other
            )));
        }
    };
    let stats = vm::fitshc::runtime_bytecode_stats(&runtime)
        .map_err(|e| FnFail::Error(format!("decode: {e}")))?;
    let smap = smaps
        .iter()
        .find(|(n, _)| n == target)
        .map(|(_, m)| m.clone());
    Ok(FnInspect {
        params: decl.param_count(),
        ir_bytes: ircodes.as_ref().map(|c| c.len()),
        code_bytes: runtime.len(),
        instructions: stats.instructions,
        slots: stats.slots,
        decl,
        selector,
        encoding,
        lines,
        ircodes,
        runtime,
        smap,
    })
}

/// Load the sibling `<Name>.fitsh` headers leniently: a header that fails to
/// scan warns (stderr) and is skipped — `fn`/`show` must keep working when
/// the error is elsewhere. This mirrors `resolve_header_files` but never
/// fails the inspection.
pub(super) fn load_headers_lenient(
    source: &str,
    fitsh_path: &Path,
    src_map: &BTreeMap<String, PathBuf>,
) -> Vec<ExternalHeader> {
    let mut out = Vec::new();
    let Ok((inherits, libs)) = vm::fitshc::collect_contract_refs(source) else {
        return out;
    };
    let dir = fitsh_path.parent().unwrap_or(Path::new("."));
    let mut seen = std::collections::BTreeSet::new();
    for name in inherits.iter().chain(libs.iter()) {
        if !seen.insert(name.clone()) {
            continue;
        }
        let cand = src_map
            .get(name)
            .cloned()
            .unwrap_or_else(|| dir.join(format!("{name}.fitsh")));
        if !cand.is_file() {
            continue;
        }
        match std::fs::read_to_string(&cand) {
            Ok(text) => {
                // Signature-scan here so a broken header degrades to a
                // warning instead of failing the whole inspection.
                match vm::fitshc::scan_header_signatures(&text, name, &cand.display().to_string()) {
                    Ok(_) => out.push(ExternalHeader {
                        name: name.clone(),
                        file: cand.display().to_string(),
                        text,
                    }),
                    Err(e) => eprintln!("Warning: header {} skipped: {e}", cand.display()),
                }
            }
            Err(e) => eprintln!("Warning: read {}: {e}", cand.display()),
        }
    }
    out
}

/// Resolve the `.fi` body files for inspection: a body file for the *target*
/// is mandatory (a precise error when missing); bodies of other bodyless
/// declarations are loaded when present and skipped silently otherwise (the
/// errors of an unfinished contract must not block inspecting one function).
pub(super) fn load_bodies_for_fn(
    source: &str,
    fitsh_path: &Path,
    overrides: &BTreeMap<String, PathBuf>,
    target: Option<&str>,
) -> Result<Vec<ExternalBody>, String> {
    let decls = collect_bodyless_functions(source).map_err(|e| e.to_string())?;
    let dir = fitsh_path.parent().unwrap_or(Path::new("."));
    let mut bodies = Vec::new();
    for decl in decls {
        let kind = if decl.is_abstract {
            "abstract"
        } else {
            "function"
        };
        let path = if let Some(p) = overrides.get(&decl.name) {
            if !p.is_file() {
                return Err(format!("--body override {} does not exist", p.display()));
            }
            p.clone()
        } else {
            let cand = dir.join(format!("{}.fi", decl.name));
            if !cand.is_file() {
                if target == Some(decl.name.as_str()) {
                    let decl_text = render_sig_tokens(&decl.sig_tokens);
                    return Err(format!(
                        "no body file found for {kind} '{}'\n  searched:\n    {}\n  \
                         write a file holding exactly one definition:\n    {decl_text} {{ ... }}\n  \
                         or pass --body {}=<path>",
                        decl.name,
                        cand.display(),
                        decl.name
                    ));
                }
                continue; // someone else's unfinished function: skip
            }
            cand
        };
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        bodies.push(ExternalBody {
            name: decl.name.clone(),
            file: path.display().to_string(),
            text,
        });
    }
    Ok(bodies)
}

/// A `.fi` file as an inspection entry: wrap it in a minimal contract shell
/// (line numbers shift by the shell height; callers subtract it again).
const FI_SHELL_LINES: u32 = 2;

pub(super) fn load_fi_entry(path: &Path) -> Result<(String, String, u32), String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "Fi".into());
    let shell = format!(
        "pragma fitsh 1.0.0\ncontract {stem} {{\n{}\n}}\n",
        text.trim_end()
    );
    Ok((shell, stem, FI_SHELL_LINES))
}

/// The `contract <Name>` of a source (cheap token scan; "?" when absent).
fn contract_name_of(source: &str) -> String {
    if let Ok((tokens, _)) = vm::lang::Tokenizer::new(source.as_bytes()).parse_with_spans() {
        for (i, t) in tokens.iter().enumerate() {
            if matches!(t, vm::Token::Keyword(vm::KwTy::Contract))
                && let Some(vm::Token::Identifier(n)) = tokens.get(i + 1)
            {
                return n.clone();
            }
        }
    }
    "?".to_string()
}

/// pc → disassembly-text-line map of a runtime bytecode stream: each decoded
/// instruction gets the 1-based line of its mnemonic row (`label` rows don't
/// count). (No compiler facility maps pcs to *source* lines — the IR
/// serialization carries no spans — so the map pins to the disassembly
/// view, and the source line range is reported separately.)
pub(super) fn pc_map(codes: &[u8]) -> Result<String, String> {
    let insts = vm::lang::asm::decode_bytecode(codes).map_err(|e| e.to_string())?;
    let asm = vm::lang::asm::disassemble_bytecode_asm(codes).map_err(|e| e.to_string())?;
    let mut pc_line = vec![0usize; insts.len()];
    let mut idx = 0usize;
    for (lineno, line) in asm.lines().enumerate() {
        if line.trim_start().starts_with('.') {
            continue; // `.L12:` label row
        }
        if idx < insts.len() {
            pc_line[idx] = lineno + 1;
            idx += 1;
        }
    }
    let mut out = String::from("  #   pc  size  asm-line\n");
    for (i, inst) in insts.iter().enumerate() {
        let end = insts.get(i + 1).map(|n| n.offset).unwrap_or(codes.len());
        out.push_str(&format!(
            "{:>3}  {:>4}  {:>4}  {}\n",
            i,
            inst.offset,
            end - inst.offset,
            pc_line[i]
        ));
    }
    Ok(out)
}

// =====================================================================
// fitshc fn
// =====================================================================

/// PLAN T8: the entry a no-file-argument form falls back to — the
/// `[project] main` of the first fitsh.toml above the cwd, exactly like
/// `build`. Consulted only when no path positional claimed the file slot.
pub(super) fn cwd_main_or_err(sub: &str, what: &str) -> Result<String, String> {
    match fitshcfg::main_from_cwd()? {
        Some(m) => Ok(m.display().to_string()),
        None => Err(format!(
            "missing <{what}> for `{sub}` and no [project] main in a fitsh.toml above \
             the cwd (try --help)"
        )),
    }
}

pub fn cmd_fn(args: &[String]) -> Result<(), String> {
    let mut rest: Vec<String> = Vec::new();
    let mut want_asm = false;
    let mut want_raw = false;
    let mut want_ir = false;
    let mut want_lang = false;
    let mut want_map = false;
    let mut want_stats = false;
    let mut json = false;
    let mut all = false;
    let mut tab = false;
    let mut body_overrides: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut header_check = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--asm" => want_asm = true,
            "--raw" => want_raw = true,
            "--ir" => want_ir = true,
            "--lang" => want_lang = true,
            "--map" => want_map = true,
            "--stats" => want_stats = true,
            "--json" => json = true,
            "--all" => all = true,
            "--tab" => tab = true,
            "--indent" => {}
            "--offsets" => {
                return Err(
                    "--offsets applies to `show --as hex`; the fn pc map already lists byte pcs"
                        .into(),
                );
            }
            "--header-check" => header_check = true,
            "--body" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or("missing value for --body (expected name=path)")?;
                let (name, path) = v
                    .split_once('=')
                    .ok_or("--body expects name=path (e.g. --body foo=./foo.fi)")?;
                body_overrides.insert(name.trim().to_string(), PathBuf::from(path.trim()));
            }
            // `--help` used to self-reference; generic message prefix pinned.
            "--help" | "-h" => {
                return Err("no per-command help for `fn`; see `fitshc --help`".into());
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown flag '{other}' for `fn` (try --help)"));
            }
            other => rest.push(other.to_string()),
        }
        i += 1;
    }
    // PLAN T8 entry resolution: the first positional is the source file —
    // unless it is a bare word (no path shape) and a `[project] main` lives
    // in a fitsh.toml above the cwd, in which case it is the function name
    // of that entry (`fitshc fn quote`). No positional at all targets the
    // entry, so `fn --all` and `fn <name>` work from the project root.
    let (file, name_shift): (String, Option<String>) = match rest.len() {
        0 => (cwd_main_or_err("fn", "file.fitsh|file.fi")?, None),
        1 => {
            let p = &rest[0];
            if fitshcfg::arg_claims_file(p) {
                (p.clone(), None)
            } else {
                match fitshcfg::main_from_cwd()? {
                    Some(m) => (m.display().to_string(), Some(p.clone())),
                    None => (p.clone(), None), // keeps the old extension error
                }
            }
        }
        _ => (rest[0].clone(), Some(rest[1].clone())),
    };
    let path = PathBuf::from(&file);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if ext != "fitsh" && ext != "fi" {
        return Err(format!(
            "fitshc fn expects a .fitsh or .fi source, got '{file}'"
        ));
    }

    let (source, shell_lines): (String, u32) = if ext == "fi" {
        let (shell, _name, lines) = load_fi_entry(&path)?;
        (shell, lines)
    } else {
        let raw = std::fs::read_to_string(&path).map_err(|e| format!("read {file}: {e}"))?;
        let (expanded, _) = crate::include::expand_includes(&path, &raw)?;
        (expanded, 0)
    };
    let src_map = fitshcfg::load_for_entry(&path)?.src;
    // Golden T7 C2: header loading (and the call-site name checks that ride
    // it) is opt-in — `--header-check`; default OFF like build/verify.
    let headers = if header_check {
        load_headers_lenient(&source, &path, &src_map)
    } else {
        Vec::new()
    };

    if all {
        if name_shift.is_some() {
            return Err("`fn --all` takes no <name> (it reports every function)".into());
        }
        if want_asm || want_raw || want_ir || want_lang || want_map || want_stats {
            return Err(
                "`fn --all` reports the size table; drop --asm/--raw/--ir/--lang/--map/--stats"
                    .into(),
            );
        }
        return fn_all(
            &file,
            &path,
            &source,
            shell_lines,
            &body_overrides,
            &headers,
            json,
        );
    }

    let name =
        name_shift.ok_or_else(|| "fitshc fn requires a <name> (or --all --json)".to_string())?;
    let bodies = load_bodies_for_fn(&source, &path, &body_overrides, Some(&name))?;
    let target_file = if ext == "fi" {
        // Line numbers inside the shell are shifted; keep reporting the .fi.
        file.to_string()
    } else {
        file.clone()
    };
    let insp = match inspect_fn(&target_file, &source, &name, &bodies, &headers) {
        Ok(v) => v,
        Err(FnFail::NotFound(others)) => {
            return Err(format!(
                "function '{name}' not found in {file}; declared functions: {}",
                if others.is_empty() {
                    "(none)".to_string()
                } else {
                    others.join(", ")
                }
            ));
        }
        Err(FnFail::Rv64im) => {
            // Container/ELF kernel: there is no fitsh body to inspect. Point
            // at the container views instead.
            let mut msg = format!(
                "function '{name}' is an rv64im kernel (bytecode-encoded as a calc \
                 container): only signatures apply — disassemble the container with \
                 `fitshc show <name>.hcf1 --as asm`"
            );
            if let Ok(reqs) = collect_calc_requests(&source)
                && let Some(r) = reqs.iter().find(|r| r.name == name)
                && r.body.is_some()
            {
                msg = format!(
                    "function '{name}' is a native rv64im kernel body: use \
                             `fitshc build` (it lowers through the rust backend) or \
                             `fitshc image {file}`"
                );
            }
            return Err(msg);
        }
        Err(FnFail::Error(e)) => return Err(e),
    };
    // Shift the line range back for .fi entries (the shell adds lines above).
    let lines = insp.lines.map(|(a, b)| {
        if shell_lines > 0 {
            (a - shell_lines, b - shell_lines)
        } else {
            (a, b)
        }
    });

    let any_select = want_asm || want_raw || want_ir || want_lang || want_map || want_stats;
    let show_stats = !any_select || want_stats;
    let show_ir = want_ir;
    let show_asm = !any_select || want_asm;
    let show_raw = want_raw;
    let show_lang = !any_select || want_lang;
    let show_map = want_map;

    if json {
        println!(
            "{}",
            render_fn_json(
                &insp, &file, &lines, show_stats, show_ir, show_asm, show_lang, show_map
            )?
        );
        return Ok(());
    }
    if show_stats {
        print_fn_stats(&insp, &file, &lines);
    }
    if show_ir {
        print_ir_section(&insp)?;
    }
    if show_asm {
        print_asm_section(&insp)?;
    }
    if show_raw {
        println!("raw disassembly ({}):", insp.encoding);
        let text =
            vm::lang::asm::disassemble_bytecode_raw(&insp.runtime).map_err(|e| e.to_string())?;
        println!("{text}");
        println!();
    }
    if show_lang {
        print_lang_section(&insp, tab)?;
    }
    if show_map {
        println!("pc map:");
        print!("{}", pc_map(&insp.runtime)?);
    }
    Ok(())
}

fn print_fn_stats(insp: &FnInspect, file: &str, lines: &Option<(u32, u32)>) {
    println!("{}", render_sig_tokens(&insp.decl.sig_tokens));
    println!("  file:         {file}");
    match lines {
        Some((a, b)) => println!("  lines:        {a}-{b}"),
        None => println!("  lines:        ?"),
    }
    println!("  selector:     0x{}", hex::encode(insp.selector));
    println!("  encoding:     {}", insp.encoding);
    match insp.ir_bytes {
        Some(n) => println!("  ir bytes:     {n}"),
        None => println!("  ir bytes:     - (bytecode-encoded body has no IR form)"),
    }
    println!("  code bytes:   {}", insp.code_bytes);
    println!("  params:       {}", insp.params);
    println!("  instructions: {}", insp.instructions);
    println!("  slots:        {}", insp.slots);
    println!();
}

fn print_ir_section(insp: &FnInspect) -> Result<(), String> {
    println!("ir:");
    match &insp.ircodes {
        Some(ir) => {
            let text = vm::lang::asm::disassemble_ircode_asm(ir).map_err(|e| e.to_string())?;
            println!("{text}");
        }
        None => println!("  (bytecode-encoded body: no IR form; use --asm)"),
    }
    println!();
    Ok(())
}

fn print_asm_section(insp: &FnInspect) -> Result<(), String> {
    println!("disassembly ({}):", insp.encoding);
    let text = vm::lang::asm::disassemble_bytecode_asm(&insp.runtime).map_err(|e| e.to_string())?;
    println!("{text}");
    println!();
    Ok(())
}

fn print_lang_section(insp: &FnInspect, tab: bool) -> Result<(), String> {
    println!("decompiled:");
    let render = |ir: &[u8]| -> Result<String, String> {
        if tab {
            vm::lang::format_ircode_to_lang_indent(ir, insp.smap.as_ref(), "\t")
        } else {
            vm::lang::format_ircode_to_lang(ir, insp.smap.as_ref())
        }
        .map_err(|e| e.to_string())
    };
    match &insp.ircodes {
        Some(ir) => {
            let text = render(ir)?;
            println!("{text}");
        }
        None => println!(
            "  (bytecode-encoded function: only disassembly is available; the \
             encoding type above marks it)"
        ),
    }
    println!();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn render_fn_json(
    insp: &FnInspect,
    file: &str,
    lines: &Option<(u32, u32)>,
    show_stats: bool,
    show_ir: bool,
    show_asm: bool,
    show_lang: bool,
    show_map: bool,
) -> Result<String, String> {
    let mut obj = serde_json::Map::new();
    obj.insert("name".into(), json!(insp.decl.name));
    obj.insert("selector".into(), json!(hex::encode(insp.selector)));
    obj.insert("encoding".into(), json!(insp.encoding));
    if show_stats {
        obj.insert("file".into(), json!(file));
        obj.insert(
            "lines".into(),
            match lines {
                Some((a, b)) => json!([a, b]),
                None => Value::Null,
            },
        );
        obj.insert(
            "ir_bytes".into(),
            match insp.ir_bytes {
                Some(n) => json!(n),
                None => Value::Null,
            },
        );
        obj.insert("code_bytes".into(), json!(insp.code_bytes));
        obj.insert("params".into(), json!(insp.params));
        obj.insert("instructions".into(), json!(insp.instructions));
        obj.insert("slots".into(), json!(insp.slots));
    }
    if show_ir {
        obj.insert(
            "ir".into(),
            match &insp.ircodes {
                Some(ir) => {
                    json!(vm::lang::asm::disassemble_ircode_asm(ir).map_err(|e| e.to_string())?)
                }
                None => Value::Null,
            },
        );
    }
    if show_asm {
        obj.insert(
            "asm".into(),
            json!(
                vm::lang::asm::disassemble_bytecode_asm(&insp.runtime).map_err(|e| e.to_string())?
            ),
        );
    }
    if show_lang {
        obj.insert(
            "lang".into(),
            match &insp.ircodes {
                Some(ir) => json!(
                    vm::lang::format_ircode_to_lang(ir, insp.smap.as_ref())
                        .map_err(|e| e.to_string())?
                ),
                None => Value::Null,
            },
        );
    }
    if show_map {
        obj.insert("pc_map".into(), json!(pc_map(&insp.runtime)?));
    }
    Ok(serde_json::to_string_pretty(&Value::Object(obj)).unwrap())
}

/// `fitshc fn <file> --all [--json]`: the size table of every function,
/// compiled one by one in only_fn mode (a function with errors reports
/// `status: error` and never blocks the others).
fn fn_all(
    file: &str,
    path: &Path,
    source: &str,
    shell_lines: u32,
    overrides: &BTreeMap<String, PathBuf>,
    headers: &[ExternalHeader],
    json: bool,
) -> Result<(), String> {
    let decls = collect_func_decls(source).map_err(|e| e.to_string())?;
    let bodies = load_bodies_for_fn(source, path, overrides, None)?;
    let mut rows: Vec<(Value, [String; 8])> = Vec::new();
    let contract_name = contract_name_of(source);
    let shift = |pair: (u32, u32)| -> (u32, u32) {
        if shell_lines > 0 {
            (pair.0 - shell_lines, pair.1 - shell_lines)
        } else {
            pair
        }
    };
    for decl in &decls {
        let selector = hex::encode(vm::calc_func_sign(&decl.name));
        let params = decl.param_count();
        let external = sig_is_external(&decl.sig_tokens);
        let decl_lines = (decl.line, decl.line);
        if decl.is_rv64im {
            let v = json!({
                "name": decl.name,
                "selector": selector,
                "external": external,
                "encoding": "rv64im",
                "lines": [decl_lines.0, decl_lines.1],
                "params": params,
                "ir_bytes": null,
                "code_bytes": null,
                "instructions": null,
                "slots": null,
                "status": "rv64im",
            });
            let text = [
                decl.name.clone(),
                "rv64im".to_string(),
                "-".to_string(),
                "-".to_string(),
                "-".to_string(),
                params.to_string(),
                format!("{}-{}", decl_lines.0, decl_lines.1),
                "rv64im kernel: container bytes come from the kernel build".to_string(),
            ];
            rows.push((v, text));
            continue;
        }
        match inspect_fn(file, source, &decl.name, &bodies, headers) {
            Ok(insp) => {
                let shifted = shift(insp.lines.unwrap_or(decl_lines));
                let v = json!({
                    "name": insp.decl.name,
                    "selector": hex::encode(insp.selector),
                    "external": sig_is_external(&insp.decl.sig_tokens),
                    "encoding": insp.encoding,
                    "lines": [shifted.0, shifted.1],
                    "params": insp.params,
                    "ir_bytes": insp.ir_bytes,
                    "code_bytes": insp.code_bytes,
                    "instructions": insp.instructions,
                    "slots": insp.slots,
                    "status": "ok",
                });
                let text = [
                    insp.decl.name.clone(),
                    insp.encoding.to_string(),
                    insp.ir_bytes
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "-".into()),
                    insp.code_bytes.to_string(),
                    insp.instructions.to_string(),
                    insp.slots.to_string(),
                    format!("{}-{}", shifted.0, shifted.1),
                    "ok".to_string(),
                ];
                rows.push((v, text));
            }
            Err(FnFail::Error(e)) => {
                let v = json!({
                    "name": decl.name,
                    "selector": selector,
                    "external": external,
                    "encoding": null,
                    "lines": [decl_lines.0, decl_lines.1],
                    "params": params,
                    "ir_bytes": null,
                    "code_bytes": null,
                    "instructions": null,
                    "slots": null,
                    "status": "error",
                    "error": e,
                });
                let text = [
                    decl.name.clone(),
                    "-".to_string(),
                    "-".to_string(),
                    "-".to_string(),
                    "-".to_string(),
                    params.to_string(),
                    format!("{}-{}", decl_lines.0, decl_lines.1),
                    format!("error: {e}"),
                ];
                rows.push((v, text));
            }
            Err(FnFail::Rv64im) => {
                let v = json!({
                    "name": decl.name,
                    "selector": selector,
                    "external": external,
                    "encoding": "rv64im",
                    "lines": [decl_lines.0, decl_lines.1],
                    "params": params,
                    "ir_bytes": null,
                    "code_bytes": null,
                    "instructions": null,
                    "slots": null,
                    "status": "rv64im",
                });
                rows.push((
                    v,
                    [
                        decl.name.clone(),
                        "rv64im".into(),
                        "-".into(),
                        "-".into(),
                        "-".into(),
                        params.to_string(),
                        format!("{}-{}", decl_lines.0, decl_lines.1),
                        "rv64im kernel".into(),
                    ],
                ));
            }
            Err(FnFail::NotFound(_)) => unreachable!("decl came from the inventory"),
        }
    }

    if json {
        let doc = json!({
            "file": file,
            "contract": contract_name,
            "functions": rows.iter().map(|(v, _)| v.clone()).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&doc).unwrap());
    } else {
        println!("contract {contract_name} — {file}");
        println!(
            "{:<16} {:<9} {:>7} {:>8} {:>5} {:>5} {:>9}  status",
            "function", "encoding", "ir", "code", "inst", "slot", "lines"
        );
        for (_, t) in &rows {
            println!(
                "{:<16} {:<9} {:>7} {:>8} {:>5} {:>5} {:>9}  {}",
                t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7]
            );
        }
    }
    Ok(())
}

fn sig_is_external(sig_tokens: &[vm::Token]) -> bool {
    sig_tokens
        .iter()
        .any(|t| matches!(t, vm::Token::Keyword(vm::KwTy::External)))
}
