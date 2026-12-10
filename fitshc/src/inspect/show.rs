//! `fitshc show`: view a file by type — token/IR/asm/lang renders of
//! sources, hex/raw/asm/map of blobs, container/ELF views and compiled-code
//! size/ABI/sourcemap tables (the stage seam is documented in the parent).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use vm::calc::SpaceCap;
use vm::fitshc::collect_func_decls;

use crate::fitshcfg;

use super::func::{
    cwd_main_or_err, inspect_fn, load_bodies_for_fn, load_fi_entry, load_headers_lenient, pc_map,
};
use super::{FnFail, FnInspect};

// =====================================================================
// fitshc show
// =====================================================================

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FileKind {
    Source,
    Container,
    Elf,
    Code,
    /// Content-sniffed or extension-typed raw blob: bytecode or IR.
    BlobIr,
    BlobBytecode,
}

fn detect_kind(path: &Path) -> Result<FileKind, String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    match ext.as_str() {
        "fitsh" | "fi" => return Ok(FileKind::Source),
        "hcf1" | "hcf" => return Ok(FileKind::Container),
        "elf" => return Ok(FileKind::Elf),
        "code" => return Ok(FileKind::Code),
        "ir" | "irc" | "ircode" | "irnode" => return Ok(FileKind::BlobIr),
        "bc" | "bytecode" | "bin" | "bytes" => return Ok(FileKind::BlobBytecode),
        _ => {}
    }
    // sniff content: ELF magic, HCF1 magic, IR node opcode, else bytecode
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if bytes.starts_with(b"\x7fELF") {
        return Ok(FileKind::Elf);
    }
    if bytes.starts_with(b"HCF1") {
        return Ok(FileKind::Container);
    }
    if !bytes.is_empty() && matches!(bytes[0], 0xf1..=0xf3) {
        // IRLIST / IRBLOCK / IRBLOCKR: a serialized IR tree or block payload
        return Ok(FileKind::BlobIr);
    }
    Ok(FileKind::BlobBytecode)
}

fn show_views_for(kind: FileKind) -> (&'static [&'static str], &'static str) {
    match kind {
        FileKind::Source => (&["tokens", "ir", "asm", "lang"], "lang"),
        FileKind::BlobIr | FileKind::BlobBytecode => (&["hex", "raw", "asm", "map"], "asm"),
        FileKind::Container | FileKind::Elf => {
            (&["header", "sections", "memory", "image", "hex"], "header")
        }
        FileKind::Code => (&["sizes", "abi", "sourcemap", "hex", "asm"], "sizes"),
    }
}

pub fn cmd_show(args: &[String]) -> Result<(), String> {
    let mut rest: Vec<String> = Vec::new();
    let mut view: Option<String> = None;
    let mut json = false;
    let mut raw = false;
    let mut asm = false;
    let mut offsets = false;
    let mut indent_tab = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--as" => {
                i += 1;
                view = Some(
                    args.get(i)
                        .cloned()
                        .ok_or("missing value for --as (a view name)")?,
                );
            }
            "--json" => json = true,
            "--raw" => raw = true,
            "--asm" => asm = true,
            "--offsets" => offsets = true,
            "--tab" => indent_tab = true,
            "--indent" => {}
            "--map" => return Err("--map is a flag of `fitshc fn`; `show` uses `--as map`".into()),
            // `--help` used to self-reference; generic message prefix pinned.
            "--help" | "-h" => {
                return Err("no per-command help for `show`; see `fitshc --help`".into());
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown flag '{other}' for `show` (try --help)"));
            }
            other => rest.push(other.to_string()),
        }
        i += 1;
    }
    // PLAN T8 entry resolution: the first positional is the file — unless
    // it is a bare word (no path shape) and a `[project] main` lives in a
    // fitsh.toml above the cwd, in which case it names a function of that
    // entry (`fitshc show quote --as lang`). No positional at all views the
    // entry with its default view.
    let (file, name_shift): (String, Option<String>) = match rest.len() {
        0 => (cwd_main_or_err("show", "file")?, None),
        1 => {
            let p = &rest[0];
            if fitshcfg::arg_claims_file(p) {
                (p.clone(), None)
            } else {
                match fitshcfg::main_from_cwd()? {
                    Some(m) => (m.display().to_string(), Some(p.clone())),
                    None => (p.clone(), None), // keeps the old "no such file" error
                }
            }
        }
        _ => (rest[0].clone(), Some(rest[1].clone())),
    };
    let path = PathBuf::from(&file);
    if !path.is_file() {
        return Err(format!("no such file: {file}"));
    }
    let name = name_shift;
    if rest.len() > 2 {
        return Err("`show` takes at most one <name>".into());
    }
    let kind = detect_kind(&path)?;
    let (views, default) = show_views_for(kind);
    // --raw / --asm are shorthand for `--as raw` / `--as asm`
    if view.is_none() && raw {
        view = Some("raw".into());
    }
    if view.is_none() && asm {
        view = Some("asm".into());
    }
    let view = view.unwrap_or_else(|| default.to_string());
    if !views.contains(&view.as_str()) {
        return Err(format!(
            "unknown view '{view}' for this file type; available views: {}",
            views.join(", ")
        ));
    }

    match kind {
        FileKind::Source => show_source(&path, &file, name.as_deref(), &view, json, indent_tab),
        FileKind::BlobIr | FileKind::BlobBytecode => {
            show_blob(&path, &file, kind, &view, json, offsets)
        }
        FileKind::Container => show_container(&path, &file, &view, json, offsets),
        FileKind::Elf => show_elf(&path, &file, &view, json, offsets),
        FileKind::Code => show_code(&path, &file, name.as_deref(), &view, json),
    }
}

// ---------- show: sources ----------

fn show_source(
    path: &Path,
    file: &str,
    name: Option<&str>,
    view: &str,
    json: bool,
    indent_tab: bool,
) -> Result<(), String> {
    let source = std::fs::read_to_string(path).map_err(|e| format!("read {file}: {e}"))?;
    match view {
        "tokens" => {
            if name.is_some() {
                return Err("the `tokens` view shows the whole file; drop the <name>".into());
            }
            show_tokens(&source, json)
        }
        "ir" | "asm" | "lang" => {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or_default();
            let (work_source, _shell): (String, u32) = if ext == "fi" {
                let (shell, _n, lines) = load_fi_entry(path)?;
                (shell, lines)
            } else {
                let (expanded, _) = crate::include::expand_includes(path, &source)?;
                (expanded, 0)
            };
            let src_map = fitshcfg::load_for_entry(path)?.src;
            let headers = load_headers_lenient(&work_source, path, &src_map);
            let bodies = load_bodies_for_fn(&work_source, path, &BTreeMap::new(), None)?;
            let decls = collect_func_decls(&work_source).map_err(|e| e.to_string())?;
            if let Some(n) = name
                && !decls.iter().any(|d| d.name == n)
            {
                return Err(format!(
                    "function '{n}' not found; declared: {}",
                    decls
                        .iter()
                        .map(|d| d.name.clone())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            let mut out = String::new();
            let mut ok = 0usize;
            let mut failed = 0usize;
            for decl in &decls {
                if let Some(n) = name
                    && decl.name != n
                {
                    continue;
                }
                if decl.is_rv64im {
                    out.push_str(&format!(
                        "== {} (rv64im kernel: container bytes, no fitsh body) ==\n\n",
                        decl.name
                    ));
                    failed += 1;
                    continue;
                }
                out.push_str(&format!("== {} ==\n", decl.name));
                match inspect_fn(file, &work_source, &decl.name, &bodies, &headers) {
                    Ok(insp) => {
                        let section = match view {
                            "ir" => ir_text(&insp)?,
                            "asm" => format!(
                                "({})\n{}\n",
                                insp.encoding,
                                vm::lang::asm::disassemble_bytecode_asm(&insp.runtime)
                                    .map_err(|e| e.to_string())?
                            ),
                            _ => lang_text(&insp, indent_tab)?,
                        };
                        out.push_str(&section);
                        out.push('\n');
                        ok += 1;
                    }
                    Err(FnFail::Error(e)) => {
                        out.push_str(&format!("error: {e}\n\n"));
                        failed += 1;
                    }
                    Err(_) => {
                        out.push_str("error: not inspectable\n\n");
                        failed += 1;
                    }
                }
            }
            if json {
                let doc = json!({
                    "file": file,
                    "view": view,
                    "functions": decls
                        .iter()
                        .filter(|d| name.map(|n| d.name == n).unwrap_or(true))
                        .map(|d| json!({"name": d.name, "is_rv64im": d.is_rv64im}))
                        .collect::<Vec<_>>(),
                    "rendered": out,
                });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap());
            } else {
                print!("{out}");
            }
            let _ = (ok, failed);
            Ok(())
        }
        other => Err(format!("view '{other}' does not apply to sources")),
    }
}

fn ir_text(insp: &FnInspect) -> Result<String, String> {
    Ok(match &insp.ircodes {
        Some(ir) => format!(
            "{}\n",
            vm::lang::asm::disassemble_ircode_asm(ir).map_err(|e| e.to_string())?
        ),
        None => "(bytecode-encoded body: no IR form)\n".to_string(),
    })
}

fn lang_text(insp: &FnInspect, indent_tab: bool) -> Result<String, String> {
    Ok(match &insp.ircodes {
        Some(ir) => {
            let text = if indent_tab {
                vm::lang::format_ircode_to_lang_indent(ir, insp.smap.as_ref(), "\t")
            } else {
                vm::lang::format_ircode_to_lang(ir, insp.smap.as_ref())
            }
            .map_err(|e| e.to_string())?;
            format!("{text}\n")
        }
        None => "(bytecode-encoded function: only disassembly is available)\n".to_string(),
    })
}

fn show_tokens(source: &str, json: bool) -> Result<(), String> {
    let (tokens, spans) = vm::lang::Tokenizer::new(source.as_bytes())
        .parse_with_spans()
        .map_err(|e| e.to_string())?;
    let mut lines = Vec::new();
    for (idx, (tok, span)) in tokens.iter().zip(spans.iter()).enumerate() {
        let kind = token_kind(tok);
        let text = vm::lang::token_text(tok);
        let row = format!("{idx:>5}  {}:{}  {kind:<8}  {text}", span.line, span.col);
        lines.push(row);
    }
    if json {
        let arr: Vec<Value> = tokens
            .iter()
            .zip(spans.iter())
            .enumerate()
            .map(|(idx, (t, s))| {
                json!({
                    "idx": idx,
                    "line": s.line,
                    "col": s.col,
                    "kind": token_kind(t),
                    "text": vm::lang::token_text(t),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&arr).unwrap());
    } else {
        println!("   #  line:col  kind      text");
        for l in lines {
            println!("{l}");
        }
    }
    Ok(())
}

fn token_kind(t: &vm::Token) -> &'static str {
    match t {
        vm::Token::Keyword(_) => "kw",
        vm::Token::Identifier(_) => "ident",
        // §7.3.1 raw identifier: its own kind; `text` carries the backticked
        // source spelling (token_text).
        vm::Token::RawIdentifier(_) => "rawident",
        vm::Token::Integer(_) => "int",
        vm::Token::IntegerWithSuffix(..) => "intsuf",
        vm::Token::Character(_) => "char",
        vm::Token::Bytes(_) => "bytes",
        vm::Token::Address(_) => "addr",
        vm::Token::Operator(_) => "op",
        vm::Token::Partition(_) => "punc",
    }
}

// ---------- show: bytecode / IR blobs ----------

fn show_blob(
    path: &Path,
    file: &str,
    kind: FileKind,
    view: &str,
    json: bool,
    offsets: bool,
) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {file}: {e}"))?;
    let (label, runtime, ircodes): (&str, Vec<u8>, Option<Vec<u8>>) = match kind {
        FileKind::BlobIr => {
            let rt = vm::fitshc::convert_ir_to_runtime_bytecode(&bytes)
                .map_err(|e| format!("IR conversion: {e}"))?;
            ("ir", rt, Some(bytes.clone()))
        }
        _ => ("bytecode", bytes.clone(), None),
    };
    let rendered = match view {
        "hex" => hex_text(&bytes, offsets),
        "raw" => vm::lang::asm::disassemble_bytecode_raw(&bytes)
            .map_err(|e| format!("raw disassembly: {e}"))?,
        "asm" => match &ircodes {
            Some(ir) => vm::lang::asm::disassemble_ircode_asm(ir).map_err(|e| e.to_string())?,
            None => vm::lang::asm::disassemble_bytecode_asm(&bytes).map_err(|e| e.to_string())?,
        },
        "map" => {
            let map_of = match kind {
                FileKind::BlobIr => &runtime,
                _ => &bytes,
            };
            format!(
                "pc map ({}):\n",
                if kind == FileKind::BlobIr {
                    "converted runtime bytecode"
                } else {
                    "bytecode"
                }
            ) + &pc_map(map_of)?
        }
        other => return Err(format!("view '{other}' does not apply to blobs")),
    };
    if json {
        let doc = json!({
            "file": file,
            "kind": label,
            "bytes": bytes.len(),
            "view": view,
            "rendered": rendered,
        });
        println!("{}", serde_json::to_string_pretty(&doc).unwrap());
    } else {
        println!("{file}: {label}, {} bytes", bytes.len());
        println!("{rendered}");
    }
    Ok(())
}

fn hex_text(bytes: &[u8], offsets: bool) -> String {
    if !offsets {
        return format!("0x{}", hex::encode(bytes));
    }
    let mut out = String::new();
    for (i, chunk) in bytes.chunks(16).enumerate() {
        let off = i * 16;
        let hexs: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let ascii: String = chunk
            .iter()
            .map(|&b| {
                if (0x20..0x7f).contains(&b) {
                    (b as char).to_string()
                } else {
                    '.'.to_string()
                }
            })
            .collect();
        out.push_str(&format!("{off:08x}  {:<47}  {ascii}\n", hexs.join(" ")));
    }
    out.trim_end().to_string()
}

// ---------- show: containers / ELF ----------

fn show_container(
    path: &Path,
    file: &str,
    view: &str,
    json: bool,
    offsets: bool,
) -> Result<(), String> {
    let cap = SpaceCap::new(0);
    let (c, bytes) = crate::resolve::load_container_file(path, &cap)?;
    let lay = c.layout();
    let rendered = match view {
        "header" => format!(
            "container {file}\n  profile: {:#04x}\n  mem: {} KiB\n  entry: {:#010x}\n  \
             input_max: {}\n  output_max: {}\n  image: {} B (code {} B, rodata {} B, init {} B)\n  \
             image id: 0x{}\n",
            c.profile,
            c.mem_kib,
            c.entry,
            c.input_max,
            c.output_max,
            bytes.len(),
            c.exec_filesz(),
            c.ro_filesz(),
            c.rw_filesz(),
            hex::encode(c.image_id()),
        ),
        "sections" => {
            let mut out = format!(
                "segments ({}):\n  {:>10}  {:>8}  {:>8}  {:>5}  perms\n",
                c.segs.len(),
                "vaddr",
                "filesz",
                "memsz",
                "idx"
            );
            for (i, s) in c.segs.iter().enumerate() {
                out.push_str(&format!(
                    "  {:>10}  {:>8}  {:>8}  {:>5}  {}{}{}\n",
                    format!("{:#x}", s.vaddr),
                    s.filesz(),
                    s.memsz,
                    i,
                    if s.flags & vm::calc::container::SEG_R != 0 {
                        "r"
                    } else {
                        "-"
                    },
                    if s.flags & vm::calc::container::SEG_W != 0 {
                        "w"
                    } else {
                        "-"
                    },
                    if s.flags & vm::calc::container::SEG_X != 0 {
                        "x"
                    } else {
                        "-"
                    },
                ));
            }
            out
        }
        "memory" => format!(
            "memory layout (mem {} KiB = {:#x} B):\n  guest image end: {:#x}\n  \
             guard: [{:#x}, {:#x})\n  stack: [{:#x}, {:#x})\n  input:  {:#x} + {}\n  \
             output: {:#x} + {}\n",
            c.mem_kib,
            lay.mem_len,
            lay.guest_end,
            lay.guest_end,
            lay.stack_bottom,
            lay.stack_bottom,
            lay.stack_top,
            lay.input_base,
            lay.input_max,
            lay.output_base,
            lay.output_max,
        ),
        "image" => format!(
            "image id: 0x{}\nimage ({} B):\n{}\n",
            hex::encode(c.image_id()),
            bytes.len(),
            hex_text(&bytes, true)
        ),
        "hex" => hex_text(&bytes, offsets),
        other => return Err(format!("view '{other}' does not apply to containers")),
    };
    if json {
        let doc = json!({
            "file": file,
            "view": view,
            "profile": c.profile,
            "mem_kib": c.mem_kib,
            "entry": c.entry,
            "input_max": c.input_max,
            "output_max": c.output_max,
            "image_id": hex::encode(c.image_id()),
            "segments": c.segs.iter().map(|s| json!({
                "vaddr": s.vaddr,
                "filesz": s.filesz(),
                "memsz": s.memsz,
                "flags": s.flags,
            })).collect::<Vec<_>>(),
            "rendered": rendered,
        });
        println!("{}", serde_json::to_string_pretty(&doc).unwrap());
    } else {
        println!("{rendered}");
    }
    Ok(())
}

struct ElfView {
    etype: u16,
    machine: u16,
    entry: u64,
    phoff: u64,
    shoff: u64,
    phentsize: u16,
    phnum: u16,
    shnum: u16,
    phs: Vec<[u64; 6]>, // type, flags, offset, vaddr, filesz, memsz
    shs: Vec<ElfSection>,
}

struct ElfSection {
    name_off: u32,
    stype: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
}

fn parse_elf64(bytes: &[u8]) -> Result<ElfView, String> {
    let rd16 = |off: usize| -> Result<u16, String> {
        bytes
            .get(off..off + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .ok_or_else(|| "truncated ELF".to_string())
    };
    let rd32 = |off: usize| -> Result<u32, String> {
        bytes
            .get(off..off + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .ok_or_else(|| "truncated ELF".to_string())
    };
    let rd64 = |off: usize| -> Result<u64, String> {
        bytes
            .get(off..off + 8)
            .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
            .ok_or_else(|| "truncated ELF".to_string())
    };
    if bytes.len() < 64 || !bytes.starts_with(b"\x7fELF") {
        return Err("not an ELF file".into());
    }
    let class = *bytes.get(4).ok_or("truncated ELF")?;
    let data = *bytes.get(5).ok_or("truncated ELF")?;
    if class != 2 || data != 1 {
        return Err("only ELF64 little-endian is handled".into());
    }
    let etype = rd16(16)?;
    let machine = rd16(18)?;
    let entry = rd64(24)?;
    let phoff = rd64(32)?;
    let shoff = rd64(40)?;
    let phentsize = rd16(54)?;
    let phnum = rd16(56)?;
    let shentsize = rd16(58)?;
    let shnum = rd16(60)?;
    let mut phs = Vec::new();
    for i in 0..phnum as usize {
        let base = phoff as usize + i * phentsize as usize;
        phs.push([
            rd32(base)? as u64,
            rd32(base + 4)? as u64,
            rd64(base + 8)?,
            rd64(base + 16)?,
            rd64(base + 32)?,
            rd64(base + 40)?,
        ]);
    }
    let mut shs = Vec::new();
    for i in 0..shnum as usize {
        let base = shoff as usize + i * shentsize as usize;
        shs.push(ElfSection {
            name_off: rd32(base)?,
            stype: rd32(base + 4)?,
            flags: rd64(base + 8)?,
            addr: rd64(base + 16)?,
            offset: rd64(base + 24)?,
            size: rd64(base + 32)?,
        });
    }
    Ok(ElfView {
        etype,
        machine,
        entry,
        phoff,
        shoff,
        phentsize,
        phnum,
        shnum,
        phs,
        shs,
    })
}

fn elf_section_name<'a>(bytes: &'a [u8], elf: &ElfView, idx: usize) -> &'a str {
    // e_shstrndx lives at ELF64 offset 62
    let ndx =
        u16::from_le_bytes([*bytes.get(62).unwrap_or(&0), *bytes.get(63).unwrap_or(&0)]) as usize;
    let Some(strtab) = elf.shs.get(ndx) else {
        return "";
    };
    let start = (strtab.offset as usize).saturating_add(elf.shs[idx].name_off as usize);
    // A malformed ELF may carry a strtab offset (or a section name offset)
    // that points past the end of the file; clamp to an empty name instead
    // of panicking on the slice, matching the `shs.get(ndx)` fallback above.
    if start >= bytes.len() {
        return "";
    }
    let end = bytes[start..]
        .iter()
        .position(|&b| b == 0)
        .map(|p| start + p)
        .unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[start..end]).unwrap_or("")
}

fn show_elf(path: &Path, file: &str, view: &str, json: bool, offsets: bool) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {file}: {e}"))?;
    let elf = parse_elf64(&bytes)?;
    let rendered = match view {
        "header" => format!(
            "ELF {file}\n  class: ELF64 (little endian)\n  type: {}\n  machine: {}\n  \
             entry: {:#x}\n  program headers: {} @ {:#x} ({} B each)\n  sections: {} @ {:#x}\n",
            elf.etype,
            elf.machine,
            elf.entry,
            elf.phnum,
            elf.phoff,
            elf.phentsize,
            elf.shnum,
            elf.shoff,
        ),
        "sections" => {
            let mut out = format!(
                "sections ({}):\n  {:<18} {:>8}  {:>10}  {:>8}  {:>8}  {:>8}\n",
                elf.shnum, "name", "type", "addr", "offset", "size", "flags"
            );
            for (i, s) in elf.shs.iter().enumerate() {
                out.push_str(&format!(
                    "  {:<18} {:>8}  {:>10}  {:>8}  {:>8}  {:>8}\n",
                    elf_section_name(&bytes, &elf, i),
                    s.stype,
                    format!("{:#x}", s.addr),
                    format!("{:#x}", s.offset),
                    s.size,
                    s.flags,
                ));
            }
            out
        }
        "memory" => {
            let mut out = format!("program headers ({}):\n", elf.phnum);
            let mut total = 0u64;
            for (i, ph) in elf.phs.iter().enumerate() {
                let [ty, flags, off, vaddr, filesz, memsz] = *ph;
                let is_load = ty == 1;
                if is_load {
                    total = total.max(vaddr + memsz);
                }
                out.push_str(&format!(
                    "  #{i} type {ty} flags {flags} offset {off:#x} vaddr {vaddr:#x} \
                     filesz {filesz:#x} memsz {memsz:#x}\n",
                ));
            }
            out.push_str(&format!("  highest load end: {total:#x}\n"));
            out
        }
        "image" => format!(
            "sha256: 0x{}\nhex:\n{}\n",
            hex::encode(vm::calc::sha256_bytes(&bytes)),
            hex_text(&bytes, true)
        ),
        "hex" => hex_text(&bytes, offsets),
        other => return Err(format!("view '{other}' does not apply to ELF files")),
    };
    if json {
        let doc = json!({
            "file": file,
            "view": view,
            "type": elf.etype,
            "machine": elf.machine,
            "entry": elf.entry,
            "phnum": elf.phnum,
            "shnum": elf.shnum,
            "sha256": hex::encode(vm::calc::sha256_bytes(&bytes)),
            "rendered": rendered,
        });
        println!("{}", serde_json::to_string_pretty(&doc).unwrap());
    } else {
        println!("{rendered}");
    }
    Ok(())
}

// ---------- show: .code (compiled contract) ----------

struct CodeEntry {
    selector: [u8; 4],
    name: Option<String>,
    encoding: &'static str,
    ir_bytes: Option<usize>,
    code_bytes: usize,
    instructions: Option<usize>,
    slots: Option<usize>,
    /// Stored payload (the IR encoding for ircode functions).
    data: Vec<u8>,
    /// Runtime bytecode (converted for ircode functions; same as `data` for
    /// bytecode bodies; empty for rv64im kernels).
    runtime: Vec<u8>,
}

fn load_code(path: &Path) -> Result<(vm::contract::ContractSto, Option<Value>), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let (sto, used) = <vm::contract::ContractSto as field::Decode>::decode(&bytes)
        .map_err(|e| format!("decode {}: {e}", path.display()))?;
    if used != bytes.len() {
        return Err(format!(
            "{} carries {} trailing bytes after the contract",
            path.display(),
            bytes.len() - used
        ));
    }
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let map_path = path
        .parent()
        .unwrap_or(Path::new("."))
        .join(format!("{stem}.contractmap.json"));
    let cmap = std::fs::read_to_string(&map_path)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok());
    Ok((sto, cmap))
}

fn code_entries(sto: &vm::contract::ContractSto, cmap: &Option<Value>) -> Vec<CodeEntry> {
    let mut name_of: BTreeMap<String, String> = BTreeMap::new(); // selector hex -> name
    if let Some(Value::Array(funcs)) = cmap.as_ref().and_then(|c| c.get("funcs")) {
        for f in funcs {
            if let Some(name) = f.get("name").and_then(|v| v.as_str()) {
                let sel: String = vm::calc_func_sign(name)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                name_of.insert(sel, name.to_string());
            }
        }
    }
    let mut out = Vec::new();
    for f in sto.userfuncs.as_list() {
        let code_type = f.code_stuff.parse_conf().map(|c| c.code_type()).ok();
        let (encoding, ir_len): (&'static str, Option<usize>) = match code_type {
            Some(vm::CodeType::IRNode) => ("ircode", Some(f.code_stuff.data.len())),
            Some(vm::CodeType::Bytecode) => ("bytecode", None),
            Some(vm::CodeType::RV64IM) => ("rv64im", None),
            _ => ("?", None),
        };
        let data = f.code_stuff.data.to_vec();
        let runtime = if encoding == "ircode" {
            vm::fitshc::convert_ir_to_runtime_bytecode(&data).unwrap_or_default()
        } else {
            data.clone()
        };
        let (instructions, slots) = if encoding == "rv64im" || runtime.is_empty() {
            (None, None)
        } else {
            vm::fitshc::runtime_bytecode_stats(&runtime)
                .map(|s| (Some(s.instructions), Some(s.slots)))
                .unwrap_or((None, None))
        };
        let selector = f.sign.0;
        let sel_hex: String = selector.iter().map(|b| format!("{b:02x}")).collect();
        out.push(CodeEntry {
            selector,
            name: name_of.get(&sel_hex).cloned(),
            encoding,
            ir_bytes: ir_len,
            code_bytes: if encoding == "rv64im" {
                data.len()
            } else {
                runtime.len()
            },
            instructions,
            slots,
            data,
            runtime,
        });
    }
    out
}

fn show_code(
    path: &Path,
    file: &str,
    name: Option<&str>,
    view: &str,
    json: bool,
) -> Result<(), String> {
    let (sto, cmap) = load_code(path)?;
    let entries = code_entries(&sto, &cmap);
    let pick: Vec<&CodeEntry> = match name {
        Some(n) => {
            let sel = vm::calc_func_sign(n);
            let found = entries.iter().find(|e| e.selector == sel).ok_or_else(|| {
                format!(
                    "function '{n}' (selector 0x{}) is not in this contract",
                    hex::encode(sel)
                )
            })?;
            vec![found]
        }
        None => entries.iter().collect(),
    };
    match view {
        "sizes" => {
            if json {
                let doc = json!({
                    "file": file,
                    "contract": cmap.as_ref().and_then(|c| c.get("contract")).cloned().unwrap_or(Value::Null),
                    "functions": pick.iter().map(|e| json!({
                        "name": e.name,
                        "selector": hex::encode(e.selector),
                        "encoding": e.encoding,
                        "ir_bytes": e.ir_bytes,
                        "code_bytes": e.code_bytes,
                        "instructions": e.instructions,
                        "slots": e.slots,
                    })).collect::<Vec<_>>(),
                });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap());
                return Ok(());
            }
            println!("{file}: {} functions", pick.len());
            println!(
                "{:<10} {:<18} {:<9} {:>7} {:>8} {:>5} {:>5}",
                "selector", "name", "encoding", "ir", "code", "inst", "slot"
            );
            for e in &pick {
                println!(
                    "{:<10} {:<18} {:<9} {:>7} {:>8} {:>5} {:>5}",
                    format!("0x{}", hex::encode(e.selector)),
                    e.name.clone().unwrap_or_else(|| "-".into()),
                    e.encoding,
                    e.ir_bytes
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "-".into()),
                    e.code_bytes,
                    e.instructions
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "-".into()),
                    e.slots.map(|n| n.to_string()).unwrap_or_else(|| "-".into()),
                );
            }
            Ok(())
        }
        "abi" => show_code_abi(&sto, &cmap, &pick, json),
        "sourcemap" => {
            let Some(cmap) = &cmap else {
                return Err(format!(
                    "no sibling contractmap.json next to {file}; the .code alone carries \
                     no source map"
                ));
            };
            let Some(funcs) = cmap.get("funcs").and_then(|v| v.as_array()) else {
                return Err("contractmap.json has no funcs array".into());
            };
            let mut rows = Vec::new();
            for f in funcs {
                let fname = f.get("name").and_then(|v| v.as_str()).unwrap_or("-");
                if let Some(n) = name
                    && fname != n
                {
                    continue;
                }
                rows.push(json!({
                    "name": fname,
                    "lines": f.get("lines"),
                    "source": f.get("source"),
                    "params": f.get("params"),
                    "param_types": f.get("param_types"),
                }));
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "file": file, "funcs": rows })).unwrap()
                );
            } else {
                println!("{file}: source map");
                for r in &rows {
                    let params = r["params"]
                        .as_array()
                        .map(|p| p.len().to_string())
                        .unwrap_or_else(|| "?".into());
                    println!(
                        "  {:<18} params {:<3} {}",
                        r["name"].as_str().unwrap_or("-"),
                        params,
                        r["source"].as_str().unwrap_or(""),
                    );
                }
            }
            Ok(())
        }
        "hex" => {
            for e in &pick {
                println!(
                    "# {} (0x{})",
                    e.name.clone().unwrap_or_default(),
                    hex::encode(e.selector)
                );
                println!("{}", hex_text(&e.data, false));
            }
            Ok(())
        }
        "asm" => {
            for e in &pick {
                println!(
                    "# {} (0x{})",
                    e.name.clone().unwrap_or_default(),
                    hex::encode(e.selector)
                );
                match e.encoding {
                    "rv64im" => println!("  rv64im kernel: container bytes, no disassembly"),
                    _ => {
                        let text = vm::lang::asm::disassemble_bytecode_asm(&e.runtime)
                            .map_err(|err| err.to_string())?;
                        println!("{text}");
                    }
                }
            }
            Ok(())
        }
        other => Err(format!("view '{other}' does not apply to .code files")),
    }
}

fn show_code_abi(
    sto: &vm::contract::ContractSto,
    cmap: &Option<Value>,
    pick: &[&CodeEntry],
    json: bool,
) -> Result<(), String> {
    let inherits: Vec<String> = sto
        .inherit
        .as_list()
        .iter()
        .map(|a| a.to_readable())
        .collect();
    let libs: Vec<String> = sto
        .library
        .as_list()
        .iter()
        .map(|a| a.to_readable())
        .collect();
    // consts only exist in the source; surface them from the contractmap's
    // per-function source maps when present.
    let mut consts: BTreeMap<String, String> = BTreeMap::new();
    if let Some(funcs) = cmap
        .as_ref()
        .and_then(|c| c.get("funcs"))
        .and_then(|v| v.as_array())
    {
        for f in funcs {
            if let Some(arr) = f.get("consts").and_then(|v| v.as_array()) {
                for item in arr {
                    if let (Some(n), Some(v)) = (
                        item.get("name").and_then(|x| x.as_str()),
                        item.get("value").and_then(|x| x.as_str()),
                    ) {
                        consts.insert(n.to_string(), v.to_string());
                    }
                }
            }
        }
    }
    let funcs: Vec<Value> = pick
        .iter()
        .map(|e| {
            json!({
                "name": e.name,
                "selector": hex::encode(e.selector),
                "encoding": e.encoding,
            })
        })
        .collect();
    if json {
        let doc = json!({
            "contract": cmap.as_ref().and_then(|c| c.get("contract")).cloned().unwrap_or(Value::Null),
            "inherit": inherits,
            "library": libs,
            "consts": consts.iter().map(|(k, v)| json!({"name": k, "value": v})).collect::<Vec<_>>(),
            "functions": funcs,
        });
        println!("{}", serde_json::to_string_pretty(&doc).unwrap());
        return Ok(());
    }
    let cname = cmap
        .as_ref()
        .and_then(|c| c.get("contract"))
        .and_then(|v| v.as_str())
        .unwrap_or("-");
    println!("contract {cname}");
    println!(
        "inherit: {}",
        if inherits.is_empty() {
            "(none)".into()
        } else {
            inherits.join(", ")
        }
    );
    println!(
        "library: {}",
        if libs.is_empty() {
            "(none)".into()
        } else {
            libs.join(", ")
        }
    );
    println!("consts:");
    if consts.is_empty() {
        println!("  (none recorded)");
    } else {
        for (k, v) in &consts {
            println!("  {k} = {v}");
        }
    }
    println!("functions:");
    for e in pick {
        println!(
            "  0x{}  {:<18} {}",
            hex::encode(e.selector),
            e.name.clone().unwrap_or_else(|| "-".into()),
            e.encoding
        );
    }
    Ok(())
}

#[cfg(test)]
mod elf_sections_tests {
    use super::*;

    /// Build a minimal ELF64: 64-byte header plus one raw 64-byte section
    /// header per entry of `shs`, with `shstrndx` stored as e_shstrndx.
    fn elf64(shstrndx: u16, shs: &[[u8; 64]]) -> Vec<u8> {
        let mut b = vec![0u8; 64 + 64 * shs.len()];
        b[0..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
        b[16..18].copy_from_slice(&2u16.to_le_bytes()); // e_type = EXEC
        b[18..20].copy_from_slice(&243u16.to_le_bytes()); // e_machine = RISC-V
        b[40..48].copy_from_slice(&64u64.to_le_bytes()); // e_shoff
        b[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        b[60..62].copy_from_slice(&(shs.len() as u16).to_le_bytes()); // e_shnum
        b[62..64].copy_from_slice(&shstrndx.to_le_bytes()); // e_shstrndx
        for (i, sh) in shs.iter().enumerate() {
            let at = 64 + i * 64;
            b[at..at + 64].copy_from_slice(sh);
        }
        b
    }

    fn shdr(name_off: u32, stype: u32, offset: u64, size: u64) -> [u8; 64] {
        let mut s = [0u8; 64];
        s[0..4].copy_from_slice(&name_off.to_le_bytes());
        s[4..8].copy_from_slice(&stype.to_le_bytes());
        s[24..32].copy_from_slice(&offset.to_le_bytes());
        s[32..40].copy_from_slice(&size.to_le_bytes());
        s
    }

    #[test]
    fn section_names_read_from_a_wellformed_strtab() {
        // header + 2 section headers, then the string table "\0name\0"
        let mut bytes = elf64(0, &[shdr(0, 3, 192, 6), shdr(1, 1, 0, 0)]);
        bytes.extend_from_slice(b"\0name\0");
        let elf = parse_elf64(&bytes).unwrap();
        assert_eq!(elf_section_name(&bytes, &elf, 0), ""); // offset 0 -> empty
        assert_eq!(elf_section_name(&bytes, &elf, 1), "name");
    }

    /// Regression: a malformed ELF whose shstrtab offset (or a section's
    /// name offset) points past the end of the file used to panic on the
    /// bare slice (`range start index ... out of range`) in the sections
    /// view. Out-of-range names now render as empty strings, matching the
    /// missing-shstrtab fallback in the same function.
    #[test]
    fn section_names_past_the_file_are_empty_not_a_panic() {
        // strtab offset 0x1000 lies beyond the 192-byte file (the D1 probe).
        let bytes = elf64(0, &[shdr(0, 3, 0x1000, 16), shdr(0, 1, 0, 0)]);
        let elf = parse_elf64(&bytes).unwrap();
        assert_eq!(elf_section_name(&bytes, &elf, 0), "");
        assert_eq!(elf_section_name(&bytes, &elf, 1), "");

        // Same failure via a huge name_off inside an in-range strtab.
        let bytes = elf64(0, &[shdr(0, 3, 0, 16), shdr(0xFFFFFFF0, 1, 0, 0)]);
        let elf = parse_elf64(&bytes).unwrap();
        assert_eq!(elf_section_name(&bytes, &elf, 1), "");
    }

    /// `fitshc show <file> --as sections` (the CLI surface of the probe)
    /// survives the malformed ELF instead of panicking with exit 101.
    #[test]
    fn show_elf_sections_survives_malformed_strtab() {
        let dir = std::env::temp_dir().join(format!("fitshc_badelf_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("badelf.elf");
        std::fs::write(&path, elf64(0, &[shdr(0, 3, 0x1000, 16), shdr(0, 1, 0, 0)])).unwrap();
        show_elf(&path, "badelf.elf", "sections", false, false)
            .expect("sections view must not panic");
        std::fs::remove_dir_all(&dir).ok();
    }
}
