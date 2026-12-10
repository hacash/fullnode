//! T6: `state.json` — the simulation prelude (height, author, balances,
//! asset_metas, contract storage, the unified `addr` world layer and the
//! `const` overrides). Names inside stay strings here; the runner resolves
//! them against the name table (PLAN: one table for annotations, state.json
//! keys and debug sections; conflicts are errors).
//!
//! Unknown fields are errors. `--args`-style literal text (`"10"`,
//! `"0x01"`, readable address) is parsed into `ArgLiteral`; the `const`
//! entries and every other override source ride the ONE literal grammar in
//! `crate::fitshcfg::parse_const_scalar` (bool / decimal integer / readable
//! address / 0x-hex bytes).
//!
//! Parsing goes through `simcore::sim::posjson` so every diagnostic —
//! syntax, unknown field, bad value — carries the offending line:
//! `state.json: line N: ...`. `asset_metas` is the DEFITEST C1 capability:
//! per-serial asset metadata (issuer / cap / decimals / optional ticket +
//! name) registered like a production AssetCreate would, with the issuer
//! resolvable to a not-yet-deployed contract name (deploy addresses are
//! precomputed deterministically at plan time).

use simcore::sim::posjson::{self, Entry};

/// A `--args`-style literal: integer, `0x` bytes, or a readable address.
/// (BTP T6: migrated here from the retired `testdsl` — state.json storage
/// and the debug-section `storage` prelude statement share the literal
/// grammar.)
#[derive(Debug, Clone, PartialEq)]
pub enum ArgLiteral {
    Int(u128),
    Bytes(Vec<u8>),
    Address(field::Address),
}

impl ArgLiteral {
    pub fn from_token(token: &vm::Token) -> Option<ArgLiteral> {
        match token {
            vm::Token::Integer(n) => Some(ArgLiteral::Int(*n)),
            vm::Token::Bytes(b) => Some(ArgLiteral::Bytes(b.clone())),
            vm::Token::Address(a) => Some(ArgLiteral::Address(*a)),
            vm::Token::Identifier(s) => field::Address::from_readable(s)
                .ok()
                .map(ArgLiteral::Address),
            _ => None,
        }
    }

    pub fn to_text(&self) -> String {
        match self {
            ArgLiteral::Int(n) => n.to_string(),
            ArgLiteral::Bytes(b) => format!("0x{}", hex::encode(b)),
            ArgLiteral::Address(a) => a.to_readable(),
        }
    }

    /// The raw bytes a storage write carries (BTP T6: `set_storage` takes
    /// bytes). Integers use the chain's minimal big-endian uint-key form
    /// (`Value::extract_key_bytes` → `uint_key_bytes`: equal uints share one
    /// slot), bytes and addresses their raw form — the same key shapes a
    /// contract's `storage[..] = ..` derives on chain.
    pub fn to_storage_bytes(&self) -> Vec<u8> {
        match self {
            ArgLiteral::Int(n) => {
                // Minimal big-endian (0 → a single zero byte), the chain's
                // uint_key_bytes law.
                let be = n.to_be_bytes();
                let first = be.iter().position(|b| *b != 0).unwrap_or(be.len());
                if first == be.len() {
                    vec![0u8]
                } else {
                    be[first..].to_vec()
                }
            }
            ArgLiteral::Bytes(b) => b.clone(),
            ArgLiteral::Address(a) => a.as_bytes().to_vec(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct StateJson {
    pub height: u64,
    /// Raw text (PLAN §value): a NAME from the `addr` map (resolved chain-side
    /// through `resolve_state_key`) or a readable address. `None` = absent →
    /// all-zero address (the chain default author).
    pub author: Option<String>,
    pub balances: Vec<BalanceEntry>,
    pub asset_metas: Vec<AssetMetaEntry>,
    pub storage: Vec<StorageEntry>,
    /// World-layer name base, UNIFIED (PLAN §value): the one legal top-level
    /// field `addr` (the old `names` spelling is retired — unknown field),
    /// entries in JSON object order (= semantic order; posjson keeps order
    /// and lines). Three entry shapes:
    /// - `{"pass": "..."}` — a derivable signable account (default `by` pool,
    ///   rendering);
    /// - a non-contract readable address — a keyless anchor (balances /
    ///   author / account …);
    /// - a contract readable address — BOTH a world anchor (balances /
    ///   storage / asset_metas / author) AND an override of `fitsh.toml
    ///   [addr]` for `library` / `inherit`.
    pub addr: Vec<WorldAddrEntry>,
    /// Top-level `const` overrides (PLAN §value, priority level 3): name →
    /// literal-form value, JSON object order.
    pub consts: Vec<WorldConstEntry>,
}

/// One `addr` entry of the world layer (the former `names` entry).
#[derive(Debug, Clone)]
pub struct WorldAddrEntry {
    pub name: String,
    pub line: usize,
    pub form: WorldAddrForm,
}

#[derive(Debug, Clone)]
pub enum WorldAddrForm {
    /// `"name": "readable address"` — a fixed anchor; contract-version
    /// addresses additionally override `fitsh.toml [addr]` for
    /// `library`/`inherit`.
    Anchor(field::Address),
    /// `"name": {"pass": "passphrase"}` — an account derived from the passphrase.
    Pass(String),
}

/// One `const` entry of the world layer (PLAN §value, priority level 3).
#[derive(Debug, Clone)]
pub struct WorldConstEntry {
    pub name: String,
    pub line: usize,
    pub value: vm::fitshc::ConstOverride,
}

#[derive(Debug, Clone)]
pub struct BalanceEntry {
    /// Account name or readable address, unresolved.
    pub who: String,
    pub line: usize,
    pub hac: Option<String>,
    pub sat: Option<u64>,
    pub diamonds: Option<Vec<String>>,
    pub assets: Vec<(u64, String)>, // (serial, amount text)
}

/// One `asset_metas` entry; the issuer stays a name / readable address
/// here (resolution against the run's name table happens chain-side).
#[derive(Debug, Clone)]
pub struct AssetMetaEntry {
    pub serial: u64,
    pub line: usize,
    /// Account name, deployed contract name or readable address, unresolved.
    pub issuer: String,
    /// Total supply in atoms (production AssetCreate `supply`).
    pub cap: u64,
    pub decimals: u8,
    pub ticket: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct StorageEntry {
    /// Contract name or readable address, unresolved.
    pub contract: String,
    pub line: usize,
    pub key: ArgLiteral,
    pub value: ArgLiteral,
}

pub fn parse_state_json(text: &str) -> Result<StateJson, String> {
    let root = posjson::parse(text).map_err(|e| format!("state.json: {e}"))?;
    let obj = root.as_obj().ok_or_else(|| {
        format!(
            "state.json: line {}: top level must be an object",
            root.line
        )
    })?;
    let mut out = StateJson::default();
    for entry in obj {
        let value = &entry.val;
        let ferr = |msg: String| format!("state.json: line {}: {}", entry.key_line, msg);
        match entry.key.as_str() {
            "height" => {
                out.height = value
                    .as_u64()
                    .ok_or_else(|| ferr("height must be an integer".to_string()))?;
            }
            "author" => {
                // PLAN §value: a NAME from the `addr` map or a readable address —
                // kept raw here; the chain-side parser resolves it through
                // `resolve_state_key` (names first, address fallback).
                let s = value.as_str().ok_or_else(|| {
                    ferr("author must be a name from addr or a readable address string".to_string())
                })?;
                out.author = Some(s.to_string());
            }
            "balances" => {
                let map = value
                    .as_obj()
                    .ok_or_else(|| ferr("balances must be an object".to_string()))?;
                for who in map {
                    out.balances.push(parse_balance_entry(who)?);
                }
            }
            "asset_metas" => {
                let map = value
                    .as_obj()
                    .ok_or_else(|| ferr("asset_metas must be an object".to_string()))?;
                for meta in map {
                    out.asset_metas.push(parse_asset_meta_entry(meta)?);
                }
            }
            "storage" => {
                let map = value
                    .as_obj()
                    .ok_or_else(|| ferr("storage must be an object".to_string()))?;
                for contract in map {
                    let arr = contract.val.as_arr().ok_or_else(|| {
                        format!(
                            "state.json: line {}: storage.{} must be an array",
                            contract.val.line, contract.key
                        )
                    })?;
                    for item in arr {
                        let iobj = item.as_obj().ok_or_else(|| {
                            format!(
                                "state.json: line {}: storage.{} items must be objects",
                                item.line, contract.key
                            )
                        })?;
                        let key = arg_field(iobj, "key", &format!("storage.{}", contract.key))?;
                        let value = arg_field(iobj, "value", &format!("storage.{}", contract.key))?;
                        for extra in iobj {
                            if extra.key != "key" && extra.key != "value" {
                                return Err(format!(
                                    "state.json: line {}: unknown field '{}' in storage.{} item",
                                    extra.key_line, extra.key, contract.key
                                ));
                            }
                        }
                        out.storage.push(StorageEntry {
                            contract: contract.key.clone(),
                            line: item.line,
                            key,
                            value,
                        });
                    }
                }
            }
            "addr" => {
                let map = value
                    .as_obj()
                    .ok_or_else(|| ferr("addr must be an object".to_string()))?;
                for n in map {
                    out.addr.push(parse_world_addr_entry(n)?);
                }
            }
            "const" => {
                let map = value
                    .as_obj()
                    .ok_or_else(|| ferr("const must be an object".to_string()))?;
                for kv in map {
                    out.consts.push(parse_state_const_entry(kv)?);
                }
            }
            other => {
                if other == "names" {
                    return Err(format!(
                        "state.json: line {}: unknown field 'names' — the world layer \
                         was UNIFIED into 'addr' (PLAN §value); rename the field",
                        entry.key_line
                    ));
                }
                return Err(format!(
                    "state.json: line {}: unknown field '{other}' \
                     (supported: height / author / balances / asset_metas / storage / addr / const)",
                    entry.key_line
                ));
            }
        }
    }
    Ok(out)
}

/// One `addr` entry (PLAN §value, the former `names` entry):
/// `"<name>": "<readable address>"` (anchor; a contract-version address is
/// ALSO a `[addr]` override for `library`/`inherit`) or
/// `"<name>": { "pass": "<passphrase>" }` (derived account). Anything
/// else is an error, with the offending line.
fn parse_world_addr_entry(entry: &Entry) -> Result<WorldAddrEntry, String> {
    let ferr =
        |line: usize, msg: String| format!("state.json: line {line}: addr.{}: {msg}", entry.key);
    let form = match &entry.val.value {
        posjson::PValue::Str(s) => {
            WorldAddrForm::Anchor(field::Address::from_readable(s).map_err(|e| {
                ferr(
                    entry.val.line,
                    format!("'{s}' is not a readable address: {e}"),
                )
            })?)
        }
        posjson::PValue::Obj(_) => {
            let obj = entry.val.as_obj().expect("PValue::Obj checked above");
            let mut pass = None;
            for kv in obj {
                match kv.key.as_str() {
                    "pass" => {
                        pass = Some(
                            kv.val
                                .as_str()
                                .ok_or_else(|| {
                                    ferr(kv.val.line, "pass must be a string".to_string())
                                })?
                                .to_string(),
                        );
                    }
                    other => {
                        return Err(ferr(
                            kv.key_line,
                            format!("unknown field '{other}' (supported: pass)"),
                        ));
                    }
                }
            }
            WorldAddrForm::Pass(pass.ok_or_else(|| {
                ferr(
                    entry.val.line,
                    "entry must carry a 'pass' field".to_string(),
                )
            })?)
        }
        _ => {
            return Err(ferr(
                entry.val.line,
                "entry must be a readable address string or an object { \"pass\": .. }".to_string(),
            ));
        }
    };
    Ok(WorldAddrEntry {
        name: entry.key.clone(),
        line: entry.key_line,
        form,
    })
}

/// One `const` entry (PLAN §value, priority level 3): `"<name>":
/// "<literal>"` through the ONE override grammar
/// (`crate::fitshcfg::parse_const_scalar`); native JSON booleans/integers
/// ride the same law via their text form.
fn parse_state_const_entry(entry: &Entry) -> Result<WorldConstEntry, String> {
    let raw = match &entry.val.value {
        posjson::PValue::Str(s) => s.clone(),
        posjson::PValue::Bool(b) => b.to_string(),
        _ => {
            let n = entry.val.as_u64().ok_or_else(|| {
                format!(
                    "state.json: line {}: const.{} must be a literal string \
                     (bool / decimal integer / readable address / 0x hex), a boolean, \
                     or an integer",
                    entry.val.line, entry.key
                )
            })?;
            n.to_string()
        }
    };
    let value = crate::fitshcfg::parse_const_scalar(&entry.key, &raw)
        .map_err(|e| format!("state.json: line {}: {}", entry.key_line, e))?;
    Ok(WorldConstEntry {
        name: entry.key.clone(),
        line: entry.key_line,
        value,
    })
}

fn parse_balance_entry(who: &Entry) -> Result<BalanceEntry, String> {
    let obj = who.val.as_obj().ok_or_else(|| {
        format!(
            "state.json: line {}: balances.{} must be an object",
            who.val.line, who.key
        )
    })?;
    let mut entry = BalanceEntry {
        who: who.key.clone(),
        line: who.key_line,
        hac: None,
        sat: None,
        diamonds: None,
        assets: Vec::new(),
    };
    for field in obj {
        let v = &field.val;
        let ferr = |msg: String| format!("state.json: line {}: {}", field.key_line, msg);
        match field.key.as_str() {
            "hac" => {
                let s = v.as_str().ok_or_else(|| {
                    ferr(format!("balances.{}.hac must be an amount string", who.key))
                })?;
                crate::amount_lit::parse_amount_lit(s)
                    .map_err(|e| ferr(format!("balances.{}.hac '{s}' invalid: {e}", who.key)))?;
                entry.hac = Some(s.to_string());
            }
            "sat" => {
                entry.sat =
                    Some(v.as_u64().ok_or_else(|| {
                        ferr(format!("balances.{}.sat must be an integer", who.key))
                    })?);
            }
            "diamonds" => {
                let arr = v.as_arr().ok_or_else(|| {
                    ferr(format!(
                        "balances.{}.diamonds must be an array of names",
                        who.key
                    ))
                })?;
                let mut names = Vec::new();
                for d in arr {
                    names.push(
                        d.as_str()
                            .ok_or_else(|| {
                                ferr(format!(
                                    "balances.{}.diamonds entries must be strings",
                                    who.key
                                ))
                            })?
                            .to_string(),
                    );
                }
                entry.diamonds = Some(names);
            }
            "assets" => {
                let arr = v
                    .as_arr()
                    .ok_or_else(|| ferr(format!("balances.{}.assets must be an array", who.key)))?;
                for a in arr {
                    let aobj = a.as_obj().ok_or_else(|| {
                        format!(
                            "state.json: line {}: balances.{}.assets entries must be objects",
                            a.line, who.key
                        )
                    })?;
                    let serial = posjson::Entry::find(aobj, "serial")
                        .and_then(|e| e.val.as_u64())
                        .ok_or_else(|| {
                            format!(
                                "state.json: line {}: balances.{}.assets entry missing integer serial",
                                a.line, who.key
                            )
                        })?;
                    let amount_entry = posjson::Entry::find(aobj, "amount").ok_or_else(|| {
                        format!(
                            "state.json: line {}: balances.{}.assets entry missing amount",
                            a.line, who.key
                        )
                    })?;
                    let amount = match amount_entry.val.as_str() {
                        Some(s) => s.to_string(),
                        None => amount_entry
                            .val
                            .as_u64()
                            .map(|n| n.to_string())
                            .ok_or_else(|| {
                                format!(
                                    "state.json: line {}: balances.{}.assets amount must be an \
                                     integer or decimal string",
                                    amount_entry.val.line, who.key
                                )
                            })?,
                    };
                    crate::amount_lit::parse_amount_lit(amount.as_str()).map_err(|e| {
                        format!(
                            "state.json: line {}: balances.{}.assets amount '{amount}' invalid: {e}",
                            a.line, who.key
                        )
                    })?;
                    for extra in aobj {
                        if extra.key != "serial" && extra.key != "amount" {
                            return Err(format!(
                                "state.json: line {}: unknown field '{}' in balances.{}.assets",
                                extra.key_line, extra.key, who.key
                            ));
                        }
                    }
                    entry.assets.push((serial, amount));
                }
            }
            other => {
                return Err(format!(
                    "state.json: line {}: unknown field '{other}' in balances.{} \
                     (supported: hac / sat / diamonds / assets)",
                    field.key_line, who.key
                ));
            }
        }
    }
    Ok(entry)
}

/// One `asset_metas` entry: `"<serial>": { issuer, cap, decimals,
/// ticket?, name? }`. Shape validation only — issuer resolution and the
/// production-mirror invariants land chain-side (`simcore` parse).
fn parse_asset_meta_entry(meta: &Entry) -> Result<AssetMetaEntry, String> {
    let ferr = |line: usize, msg: String| {
        format!("state.json: line {line}: asset_metas.{}: {msg}", meta.key)
    };
    let serial = if !meta.key.is_empty()
        && meta.key.bytes().all(|b| b.is_ascii_digit())
        && (meta.key.len() == 1 || !meta.key.starts_with('0'))
    {
        meta.key
            .parse::<u64>()
            .map_err(|_| ferr(meta.key_line, "serial does not fit u64".to_string()))?
    } else {
        return Err(ferr(
            meta.key_line,
            format!("key '{}' is not a canonical decimal serial", meta.key),
        ));
    };
    let obj = meta
        .val
        .as_obj()
        .ok_or_else(|| ferr(meta.val.line, "entry must be an object".to_string()))?;
    let mut issuer = None;
    let mut cap = None;
    let mut decimals = None;
    let mut ticket = None;
    let mut name = None;
    for kv in obj {
        let kerr = |msg: String| ferr(kv.key_line, msg);
        match kv.key.as_str() {
            "issuer" => {
                issuer = Some(kv.val.as_str().ok_or_else(|| {
                    kerr(
                        "issuer must be a string (account or contract name, or readable address)"
                            .to_string(),
                    )
                })?);
            }
            "cap" => {
                let text = match &kv.val.value {
                    posjson::PValue::Str(s) => s.clone(),
                    _ => kv.val.as_u64().map(|n| n.to_string()).ok_or_else(|| {
                        kerr("cap must be an integer or decimal string".to_string())
                    })?,
                };
                cap = Some(
                    text.parse::<u64>()
                        .map_err(|_| kerr(format!("cap '{text}' is not a valid u64 integer")))?,
                );
            }
            "decimals" => {
                let d = kv
                    .val
                    .as_u64()
                    .ok_or_else(|| kerr("decimals must be an integer".to_string()))?;
                if d > 16 {
                    return Err(kerr("decimals cannot exceed 16".to_string()));
                }
                decimals = Some(d as u8);
            }
            "ticket" => {
                ticket = Some(
                    kv.val
                        .as_str()
                        .ok_or_else(|| kerr("ticket must be a string".to_string()))?
                        .to_string(),
                );
            }
            "name" => {
                name = Some(
                    kv.val
                        .as_str()
                        .ok_or_else(|| kerr("name must be a string".to_string()))?
                        .to_string(),
                );
            }
            other => {
                return Err(kerr(format!(
                    "unknown field '{other}' (supported: issuer / cap / decimals / ticket / name)"
                )));
            }
        }
    }
    let issuer = issuer.ok_or_else(|| ferr(meta.val.line, "missing 'issuer'".to_string()))?;
    let cap = cap.ok_or_else(|| ferr(meta.val.line, "missing 'cap'".to_string()))?;
    let decimals = decimals.ok_or_else(|| ferr(meta.val.line, "missing 'decimals'".to_string()))?;
    if serial == 0 {
        return Err(ferr(meta.key_line, "serial cannot be zero".to_string()));
    }
    if cap == 0 {
        return Err(ferr(
            meta.val.line,
            "supply must be greater than zero".to_string(),
        ));
    }
    if let Some(t) = &ticket
        && (t.is_empty() || t.len() > 10)
    {
        return Err(ferr(
            meta.val.line,
            "ticket length must be 1 ~ 10".to_string(),
        ));
    }
    if let Some(n) = &name
        && (n.is_empty() || n.len() > 32)
    {
        return Err(ferr(
            meta.val.line,
            "name length must be 1 ~ 32".to_string(),
        ));
    }
    Ok(AssetMetaEntry {
        serial,
        line: meta.key_line,
        issuer: issuer.to_string(),
        cap,
        decimals,
        ticket,
        name,
    })
}

fn arg_field(obj: &[Entry], key: &str, where_: &str) -> Result<ArgLiteral, String> {
    let entry = posjson::Entry::find(obj, key)
        .ok_or_else(|| format!("state.json: {where_} item missing '{key}' string"))?;
    let s = entry.val.as_str().ok_or_else(|| {
        format!(
            "state.json: line {}: {where_} {key} must be a string",
            entry.val.line
        )
    })?;
    parse_arg_text(s).ok_or_else(|| {
        format!(
            "state.json: line {}: {where_} {key} '{s}' is not an --args literal \
             (decimal integer, 0x hex, or readable address)",
            entry.val.line
        )
    })
}

/// Parse `--args`-style literal text: decimal integer, `0x` hex bytes (bare
/// `0x` = the empty byte string, PLAN §value), or a readable address.
pub fn parse_arg_text(s: &str) -> Option<ArgLiteral> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(hexpart) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hexpart.len() % 2 == 0
            && let Ok(b) = hex::decode(hexpart)
        {
            return Some(ArgLiteral::Bytes(b));
        }
        return None;
    }
    if let Ok(n) = s.parse::<u128>() {
        return Some(ArgLiteral::Int(n));
    }
    field::Address::from_readable(s)
        .ok()
        .map(ArgLiteral::Address)
}

#[cfg(test)]
mod teststate_tests {
    use super::*;

    #[test]
    fn parses_the_plan_example() {
        let text = r#"{
  "height": 100000,
  "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
  "balances": {
    "alice": { "hac": "100:248", "sat": 0, "diamonds": ["WTYUIA"],
               "assets": [{ "serial": 1, "amount": 1000 }] },
    "bob": { "hac": "10:248" },
    "caller": { "hac": "10:248" }
  },
  "storage": { "AmmBase": [{ "key": "0x01", "value": "10" }] }
}"#;
        let st = parse_state_json(text).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(st.height, 100000);
        assert!(st.author.is_some());
        assert_eq!(st.balances.len(), 3);
        let alice = &st.balances[0];
        assert_eq!(alice.who, "alice");
        assert_eq!(alice.hac.as_deref(), Some("100:248"));
        assert_eq!(alice.sat, Some(0));
        assert_eq!(alice.diamonds.as_deref(), Some(&["WTYUIA".to_string()][..]));
        assert_eq!(alice.assets, [(1, "1000".to_string())]);
        assert_eq!(st.storage.len(), 1);
        assert_eq!(st.storage[0].contract, "AmmBase");
        assert_eq!(st.storage[0].key, ArgLiteral::Bytes([0x01].to_vec()));
        assert_eq!(st.storage[0].value, ArgLiteral::Int(10));
    }

    #[test]
    fn parses_asset_metas_with_names_and_string_caps() {
        let text = r#"{
  "asset_metas": {
    "1028": { "issuer": "vault", "cap": 1677721600000000, "decimals": 8 },
    "1001": { "issuer": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
              "cap": "1000000000000000000", "decimals": 6,
              "ticket": "HUSD", "name": "Hacash Labs USD" }
  }
}"#;
        let st = parse_state_json(text).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(st.asset_metas.len(), 2);
        let m0 = &st.asset_metas[0];
        assert_eq!(
            (m0.serial, m0.cap, m0.decimals),
            (1028, 1677721600000000, 8)
        );
        assert_eq!(m0.issuer, "vault");
        assert_eq!(m0.ticket, None);
        let m1 = &st.asset_metas[1];
        assert_eq!(m1.cap, 1_000_000_000_000_000_000);
        assert_eq!(m1.decimals, 6);
        assert_eq!(m1.ticket.as_deref(), Some("HUSD"));
        assert_eq!(m1.name.as_deref(), Some("Hacash Labs USD"));
    }

    #[test]
    fn asset_meta_bad_values_carry_lines() {
        // non-canonical serial key
        let err = parse_state_json(r#"{ "asset_metas": { "0128": {} } }"#).unwrap_err();
        assert!(
            err.contains("line 1") && err.contains("canonical decimal serial"),
            "{err}"
        );
        // serial zero
        let err = parse_state_json(
            r#"{ "asset_metas": {
            "0": { "issuer": "v", "cap": 1, "decimals": 8 } } }"#,
        )
        .unwrap_err();
        assert!(
            err.contains("line 2") && err.contains("serial cannot be zero"),
            "{err}"
        );
        // missing issuer
        let err = parse_state_json(
            r#"{
  "asset_metas": {
    "11": { "cap": 100, "decimals": 8 }
  }
}"#,
        )
        .unwrap_err();
        assert!(
            err.contains("line 3") && err.contains("missing 'issuer'"),
            "{err}"
        );
        // bad cap
        let err = parse_state_json(
            r#"{
  "asset_metas": {
    "11": { "issuer": "p", "cap": 0, "decimals": 8 }
  }
}"#,
        )
        .unwrap_err();
        assert!(
            err.contains("line 3") && err.contains("greater than zero"),
            "{err}"
        );
        let err = parse_state_json(
            r#"{
  "asset_metas": {
    "11": { "issuer": "p", "cap": "abc", "decimals": 8 }
  }
}"#,
        )
        .unwrap_err();
        assert!(
            err.contains("line 3") && err.contains("not a valid u64"),
            "{err}"
        );
        // decimals bound
        let err = parse_state_json(
            r#"{
  "asset_metas": {
    "11": { "issuer": "p", "cap": 5, "decimals": 17 }
  }
}"#,
        )
        .unwrap_err();
        assert!(
            err.contains("line 3") && err.contains("cannot exceed 16"),
            "{err}"
        );
        // unknown field inside an entry
        let err = parse_state_json(
            r#"{
  "asset_metas": {
    "11": { "issuer": "p", "cap": 5, "decimals": 8, "nope": 1 }
  }
}"#,
        )
        .unwrap_err();
        assert!(
            err.contains("line 3") && err.contains("unknown field 'nope'"),
            "{err}"
        );
        // ticket too long
        let err = parse_state_json(
            r#"{
  "asset_metas": {
    "11": { "issuer": "p", "cap": 5, "decimals": 8, "ticket": "0123456789A" }
  }
}"#,
        )
        .unwrap_err();
        assert!(
            err.contains("line 3") && err.contains("ticket length"),
            "{err}"
        );
    }

    #[test]
    fn defaults_and_unknown_fields() {
        let st = parse_state_json("{}").unwrap();
        assert_eq!(st.height, 0);
        assert!(st.author.is_none());
        let err = parse_state_json(r#"{"nope": 1}"#).unwrap_err();
        assert!(err.contains("unknown field 'nope'"), "{err}");
        let err = parse_state_json(r#"{"balances": {"a": {"nope": 1}}}"#).unwrap_err();
        assert!(err.contains("unknown field 'nope'"), "{err}");
        let err =
            parse_state_json(r#"{"storage": {"C": [{"key": "0x01", "value": "1", "x": 0}]}}"#)
                .unwrap_err();
        assert!(err.contains("unknown field 'x'"), "{err}");
        // line numbers on unknown fields
        let err = parse_state_json("{\n  \"nope\": 1\n}").unwrap_err();
        assert!(err.starts_with("state.json: line 2:"), "{err}");
        // duplicate keys are rejected (stricter than serde_json)
        let err = parse_state_json("{\n  \"height\": 1,\n  \"height\": 2\n}").unwrap_err();
        assert!(
            err.contains("line 3") && err.contains("duplicate object key"),
            "{err}"
        );
    }

    #[test]
    fn parses_addr_in_json_order_with_both_forms() {
        let mut cbytes = [1u8; field::Address::SIZE]; // contract-version anchor
        cbytes[1] = 7;
        let canchor = field::Address::from(cbytes);
        let text = format!(
            r#"{{
  "addr": {{
    "vault": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
    "wacct": {{ "pass": "world-pass" }},
    "canchor": "{}"
  }}
}}"#,
            canchor.to_readable()
        );
        let st = parse_state_json(&text).unwrap_or_else(|e| panic!("{e}"));
        let names: Vec<&str> = st.addr.iter().map(|w| w.name.as_str()).collect();
        assert_eq!(
            names,
            ["vault", "wacct", "canchor"],
            "JSON order = semantic order"
        );
        assert!(matches!(&st.addr[0].form, WorldAddrForm::Anchor(a)
            if a.to_readable() == "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9"));
        assert!(matches!(&st.addr[1].form, WorldAddrForm::Pass(p) if p == "world-pass"));
        assert!(matches!(&st.addr[2].form, WorldAddrForm::Anchor(a) if *a == canchor));
        // lines carry (key lines: 3/4/5)
        assert_eq!(
            (st.addr[0].line, st.addr[1].line, st.addr[2].line),
            (3, 4, 5)
        );
    }

    #[test]
    fn names_field_is_retired_with_a_directed_error() {
        let err = parse_state_json(r#"{ "names": { "x": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9" } }"#)
            .unwrap_err();
        assert!(
            err.contains("unknown field 'names'") && err.contains("into 'addr'"),
            "{err}"
        );
    }

    #[test]
    fn addr_entry_bad_values_carry_lines() {
        // not an address
        let err = parse_state_json(r#"{ "addr": { "x": "not-an-addr" } }"#).unwrap_err();
        assert!(
            err.contains("line 1") && err.contains("not a readable address"),
            "{err}"
        );
        // unknown field inside a pass object
        let err =
            parse_state_json(r#"{ "addr": { "x": { "pass": "p", "nope": 1 } } }"#).unwrap_err();
        assert!(
            err.contains("line 1") && err.contains("unknown field 'nope'"),
            "{err}"
        );
        // missing pass
        let err = parse_state_json(r#"{ "addr": { "x": { } } }"#).unwrap_err();
        assert!(
            err.contains("line 1") && err.contains("must carry a 'pass'"),
            "{err}"
        );
        // wrong entry shape (integer)
        let err = parse_state_json(r#"{ "addr": { "x": 5 } }"#).unwrap_err();
        assert!(
            err.contains("line 1") && err.contains("readable address string"),
            "{err}"
        );
        // addr itself must be an object
        let err = parse_state_json(r#"{ "addr": [] }"#).unwrap_err();
        assert!(err.contains("addr must be an object"), "{err}");
    }

    #[test]
    fn addr_field_absent_by_default() {
        let st = parse_state_json("{}").unwrap();
        assert!(st.addr.is_empty());
        assert!(st.consts.is_empty());
    }

    #[test]
    fn const_entries_parse_through_the_unified_grammar() {
        let text = r#"{
  "const": {
    "FLAG": "true",
    "N": "42",
    "OWNER": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
    "RAW": "0x0a0b",
    "EMPTY": "0x",
    "NATURAL": 7,
    "NATURAL_BOOL": false
  }
}"#;
        let st = parse_state_json(text).unwrap_or_else(|e| panic!("{e}"));
        use vm::fitshc::ConstOverride;
        let get = |n: &str| {
            st.consts
                .iter()
                .find(|c| c.name == n)
                .map(|c| c.value.clone())
                .unwrap_or_else(|| panic!("missing const {n}"))
        };
        assert_eq!(get("FLAG"), ConstOverride::Bool(true));
        assert_eq!(get("N"), ConstOverride::Int(42));
        assert!(matches!(get("OWNER"), ConstOverride::Address(_)));
        assert_eq!(get("RAW"), ConstOverride::Bytes(vec![0x0a, 0x0b]));
        assert_eq!(get("EMPTY"), ConstOverride::Bytes(Vec::new()));
        assert_eq!(get("NATURAL"), ConstOverride::Int(7));
        assert_eq!(get("NATURAL_BOOL"), ConstOverride::Bool(false));
        // JSON object order preserved.
        let names: Vec<&str> = st.consts.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "FLAG",
                "N",
                "OWNER",
                "RAW",
                "EMPTY",
                "NATURAL",
                "NATURAL_BOOL"
            ]
        );
    }

    #[test]
    fn const_entry_bad_values_carry_lines() {
        let err = parse_state_json(r#"{ "const": { "X": "nope" } }"#).unwrap_err();
        assert!(
            err.contains("line 1") && err.contains("is not a bool"),
            "{err}"
        );
        let err = parse_state_json(r#"{ "const": { "X": 1.5 } }"#).unwrap_err();
        assert!(err.contains("must be a literal string"), "{err}");
        let err = parse_state_json(r#"{ "const": { "X": "0x1" } }"#).unwrap_err();
        assert!(err.contains("not valid 0x-prefixed hex"), "{err}");
        // const itself must be an object
        let err = parse_state_json(r#"{ "const": [] }"#).unwrap_err();
        assert!(err.contains("const must be an object"), "{err}");
    }

    #[test]
    fn author_stays_raw_text() {
        let st = parse_state_json(
            r#"{ "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9", "addr": { "vault": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9" } }"#,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            st.author.as_deref(),
            Some("1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9")
        );
        // A NAME from the addr map is accepted raw (resolved chain-side).
        let st = parse_state_json(
            r#"{ "author": "vault", "addr": { "vault": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9" } }"#,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(st.author.as_deref(), Some("vault"));
        let err = parse_state_json(r#"{ "author": 5 }"#).unwrap_err();
        assert!(err.contains("author must be a name from addr"), "{err}");
    }

    #[test]
    fn arg_text_forms() {
        assert_eq!(parse_arg_text("1000"), Some(ArgLiteral::Int(1000)));
        assert_eq!(
            parse_arg_text("0x01ff"),
            Some(ArgLiteral::Bytes([1, 255].to_vec()))
        );
        assert!(matches!(
            parse_arg_text("1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9"),
            Some(ArgLiteral::Address(_))
        ));
        assert_eq!(parse_arg_text("0x1"), None);
        // PLAN §value: bare `0x` = the empty byte string.
        assert_eq!(parse_arg_text("0x"), Some(ArgLiteral::Bytes(Vec::new())));
        assert_eq!(parse_arg_text(""), None);
        assert_eq!(parse_arg_text("1.5"), None);
    }
}
