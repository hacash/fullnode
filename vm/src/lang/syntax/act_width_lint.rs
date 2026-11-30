//! F9.4 (GAP-7): compile-time width diagnostics for ACTION integer arguments.
//!
//! ACTION call arguments are concatenated call data (`Concat` pack); a bare
//! integer literal is packed at its **narrowest fitting width**
//! ([`crate::ir::push_num`]: 0..=3 → 0-byte leaves, 4..=255 → 1 byte,
//! 256..=65535 → 2 bytes, then 4/8/16), while the action wire decode reads
//! each integer field at its protocol-defined **fixed** width (e.g. the
//! `transfer_sat_to` `satoshi` field is a big-endian `Satoshi` = `Uint8` =
//! 8 bytes). A literal that packs to a different width than the field decodes
//! makes the action call fail at runtime with a short-buffer decode error (or
//! shift the remaining fields) — the "passes/fails for the wrong reason" trap
//! the defi-test audit flagged: `transfer_sat_to(x, 50)` packs 1 byte against
//! an 8-byte field. Typed *function* parameters already converge widths at
//! their call boundary ([core-D4]); bare literals flowing straight into
//! ACTION call data are the residual surface this lint covers.
//!
//! Purely additive: this module only pushes strings into the parser's
//! warnings channel (`ParserEmitV2::warnings`, same as the T4 `()`-call
//! warning); the emitted IR/bytecode is untouched, so artifacts stay
//! byte-identical with the lint on or off.
//!
//! Field widths are mirrored from the protocol registration tables
//! (`protocol/src/codec/action/transfer.rs`, `mint-core/src/inscription.rs`)
//! the same way [`crate::rt::ACTION_DEFS`] mirrors action ids/names — the VM
//! cannot depend on `protocol`/`mint`, so keep the two in sync. Only
//! fixed-width integer fields are listed: `Amount` / `AddrOrPtr` /
//! `AssetAmt` / diamond-name fields are variable-shape and cannot be checked
//! against a bare literal's pack width meaningfully. Read-only ACTVIEW
//! integer parameters (e.g. `balance_asset`'s Fold64 serial) are the same
//! failure family and stay a reported extension point (FIX WP9a report).

use super::*;

/// One fixed-width integer field of an ACTION, by call-argument position.
struct ActIntField {
    /// 0-based position in the ACTION call's argument list.
    pos: usize,
    /// Protocol field name (for pointing at the wire shape).
    field: &'static str,
    /// Fixed wire width in bytes.
    wire_bytes: usize,
}

/// Fixed-width integer fields per ACTION, by display name (matching
/// [`crate::rt::ACTION_DEFS`]; the sat `Satoshi` fields and the
/// `hacd_insc_edit` `Uint1` fields are the actions whose wire shape carries
/// fixed-width integers — everything else is `Amount`/address/diamond-name
/// shaped and cannot be width-checked against a bare literal).
fn act_int_fields(action: &str) -> Option<&'static [ActIntField]> {
    const SAT: &[ActIntField] = &[ActIntField {
        pos: 1,
        field: "satoshi",
        wire_bytes: 8,
    }];
    match action {
        "transfer_sat_to" | "transfer_sat_from" => Some(SAT),
        "transfer_sat_from_to" => Some(&[ActIntField {
            pos: 2,
            field: "satoshi",
            wire_bytes: 8,
        }]),
        "hacd_insc_edit" => Some(&[
            ActIntField {
                pos: 1,
                field: "index",
                wire_bytes: 1,
            },
            ActIntField {
                pos: 3,
                field: "engraved_type",
                wire_bytes: 1,
            },
        ]),
        _ => None,
    }
}

/// Wire byte width of an integer literal recovered from its IR node: the
/// recovered [`Value`] type *is* the runtime wire width
/// (`extract_bytes_len_with_error_code`: U8/U16/U32/U64/U128 → 1/2/4/8/16).
/// P0..P3 leaves recover as `U8` — their runtime value is a 1-byte wire chunk
/// — so the mapping below is exact for every bare integer literal shape
/// [`push_num`] can emit.
fn literal_wire_bytes(v: &Value) -> Option<usize> {
    Some(match v.ty() {
        ValueTy::U8 => 1,
        ValueTy::U16 => 2,
        ValueTy::U32 => 4,
        ValueTy::U64 => 8,
        ValueTy::U128 => 16,
        _ => return None,
    })
}

/// Check one ACTION call's arguments against the known fixed-width integer
/// fields. A **bare integer literal** (the node must be a literal — explicit
/// `as` casts, variables and computed values already carry their own
/// convergence story) whose pack width differs from the field's wire width
/// pushes one warning with the `file:line:col` prefix and both widths.
/// Compilation proceeds either way; nothing but the warnings vector changes.
pub(super) fn warn_action_literal_width(
    action: &str,
    args: &[Box<dyn IRNode>],
    at: String,
    warnings: &mut Vec<String>,
) {
    let Some(fields) = act_int_fields(action) else {
        return;
    };
    for f in fields {
        let Some(node) = args.get(f.pos) else {
            continue;
        };
        let Ok(Some(v)) = crate::lang::ir_literal_value(node.as_ref()) else {
            continue;
        };
        if !v.ty().is_uint() {
            continue;
        }
        let Some(pack) = literal_wire_bytes(&v) else {
            continue;
        };
        if pack == f.wire_bytes {
            continue;
        }
        warnings.push(format!(
            "{at}action '{action}' argument {} ('{}') is a fixed {}-byte field on the \
             action wire, but the bare integer literal {} packs to {} byte(s); the \
             action decode needs the field at exactly {} byte(s) (write the value with \
             an explicit width cast, e.g. `as u64` for the 8-byte Satoshi fields)",
            f.pos + 1,
            f.field,
            f.wire_bytes,
            v.extract_u128().unwrap_or_default(),
            pack,
            f.wire_bytes,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::push_num;

    /// The lint is observationally pure: feeding it args and a warnings sink
    /// must not mutate the args (it cannot — it takes a shared slice), and
    /// every warning carries the position prefix.
    #[test]
    fn sat_literal_width_mismatch_warns_with_position_and_widths() {
        // 50 packs 1 byte against the 8-byte Satoshi field (the audit's case)
        let mut w = Vec::new();
        warn_action_literal_width(
            "transfer_sat_to",
            &[push_num(7), push_num(50)],
            "probe.fitsh:3:5: ".to_string(),
            &mut w,
        );
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].starts_with("probe.fitsh:3:5: "), "{:?}", w[0]);
        assert!(
            w[0].contains("action 'transfer_sat_to' argument 2 ('satoshi')"),
            "{:?}",
            w[0]
        );
        assert!(w[0].contains("fixed 8-byte field"), "{:?}", w[0]);
        assert!(w[0].contains("packs to 1 byte(s)"), "{:?}", w[0]);

        // 300 packs 2 bytes — the same mismatch family (F9.4 acceptance case)
        let mut w = Vec::new();
        warn_action_literal_width(
            "transfer_sat_to",
            &[push_num(7), push_num(300)],
            String::new(),
            &mut w,
        );
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("packs to 2 byte(s)"), "{:?}", w[0]);

        // any bare literal off the wire width warns; the wire width itself
        // and non-literal nodes stay silent
        let mut w = Vec::new();
        warn_action_literal_width(
            "transfer_sat_from_to",
            &[push_num(1), push_num(2), push_num(1 << 40)],
            String::new(),
            &mut w,
        );
        assert!(w.is_empty(), "{w:?}");
        let mut w = Vec::new();
        warn_action_literal_width(
            "transfer_sat_from",
            &[push_num(1), push_num(300)],
            String::new(),
            &mut w,
        );
        assert_eq!(w.len(), 1, "{w:?}");
    }

    #[test]
    fn exact_width_and_non_listed_actions_stay_silent() {
        // an 8-byte literal (`as`-cast-free value above u32 range) matches the
        // Satoshi wire width: no warning
        let mut w = Vec::new();
        warn_action_literal_width(
            "transfer_sat_to",
            &[push_num(7), push_num(1 << 40)],
            String::new(),
            &mut w,
        );
        assert!(w.is_empty(), "{w:?}");

        // hacd_insc_edit Uint1 fields: 300 (2 bytes) warns, 7 (1 byte) not
        let mut w = Vec::new();
        warn_action_literal_width(
            "hacd_insc_edit",
            &[
                push_bytes_stub(),
                push_num(300),
                push_bytes_stub(),
                push_num(7),
                push_bytes_stub(),
            ],
            String::new(),
            &mut w,
        );
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("argument 2 ('index')"), "{:?}", w[0]);

        // actions without fixed-width integer fields are not linted
        let mut w = Vec::new();
        warn_action_literal_width(
            "transfer_hac_to",
            &[push_num(7), push_num(50)],
            String::new(),
            &mut w,
        );
        assert!(w.is_empty(), "{w:?}");
        // unknown names (unit functions, typos) are not linted either
        let mut w = Vec::new();
        warn_action_literal_width("not_an_action", &[push_num(50)], String::new(), &mut w);
        assert!(w.is_empty(), "{w:?}");
    }

    /// A non-literal placeholder arg (empty bytes literal): skipped by the
    /// uint gate, proving the lint only reacts to bare integer literals.
    fn push_bytes_stub() -> Box<dyn IRNode> {
        crate::ir::push_bytes(&Vec::new()).unwrap()
    }
}
