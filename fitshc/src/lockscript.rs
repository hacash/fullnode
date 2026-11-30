//! Lockscript compile / instantiate helpers for `fitshc build` and the
//! test frontend (`testrt_front`)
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
    let mut addr_overrides: Vec<(String, Address)> = Vec::new();
    for (n, addr) in &names.contracts {
        addr_overrides.push((n.clone(), *addr));
    }
    // The brace wins over `[const]`: `find` keeps the first entry.
    let mut const_merged: Vec<(String, ConstOverride)> = Vec::new();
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
        const_merged.push((cname.clone(), over));
    }
    let toml = crate::fitshcfg::load_for_entry_flavor(&path, crate::fitshcfg::TomlFlavor::Debug)?;
    const_merged.extend(
        crate::fitshcfg::const_scalar_overrides(&toml)
            .map_err(|e| format!("line {line}: lockscript '{script}': {e}"))?,
    );
    let cfg = BuildConfig {
        emit_artifacts: false,
        require_as_assert,
        debug_flavor,
        assert_lines,
        src_map: toml.src.clone(),
        const_overrides: const_merged,
        ..Default::default()
    };
    let tc = compile_fitsh_tests_with_calcs(&source, &path, &cfg, &addr_overrides)
        .map_err(|e| format!("line {line}: lockscript '{script}': {e}"))?;
    let tests = if debug_flavor {
        tc.tests_debug
    } else {
        tc.tests_release
    };
    tests
        .lockscripts
        .into_iter()
        .find(|s| s.name == script)
        .ok_or_else(|| {
            format!(
                "line {line}: '{script}' is not a lockscript in {}",
                path.display()
            )
        })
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
