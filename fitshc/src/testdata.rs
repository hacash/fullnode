//! Inline test material for the fitshc unit tests (`#[cfg(test)]`, not in
//! production builds).
//!
//! The fixture files originally under `tests/testrt_front_fixtures/` and
//! `tests/wp10_fixtures/` moved to the corpus repo (fullnodetest/fitshc-tests)
//! with the integration-test system; the compile-time/loading material the
//! unit tests still need is carried inline here as string constants. All
//! constants were generated **byte-for-byte** from the original files by the
//! migration script (raw string literals); behavioral equivalence was fully
//! accepted by `cargo test -p fitshc --lib`.

pub(crate) const COUNTER_TOP: &str = r#"pragma fitsh 1.0.0

// TESTRT WP-H H1 fixture: a tiny stateless contract. Deployed by the
// fixture .test.fitsh productions and called by main-call templates
// through the addrlist law (CALLEXT index alignment is under test).
contract Counter {
    function external doubler(n: u64) -> u64 {
        return n * 2 + 3
    }
}
"#;

pub(crate) const INCL_FRAG: &str = r#"// TESTRT WP-R4 include fragment — bare production + function text merged
// into the including section's namespace (§0.3 decision 3: text merge, no module
// semantics). This file is NOT a standalone test file.
account carol = "r4-carol-pass"

function inline dbl(n: u64) -> u64 {
    return n * 2
}
"#;

pub(crate) const INCLUDE_TEST: &str = r#"pragma fitsh 1.0.0

// TESTRT WP-R4 fixture — section-level include (REFACTOR-LIST §0.3 decision 3):
// the fragment's productions (account carol) and functions (inline dbl)
// merge into THIS section's namespace; the main-call body bare-name calls
// the fragment's helper across the file boundary.
debug incsec {
    lib main = 255
    lib test = 254

    include "incl_frag.fitsh"

    account dave = "r4-dave-pass"

    function inc(x: u64) {
        var v = dbl(x)
        assert v == 10
    }

    function root_include_positive() {
        test.by(carol)
        var r = main.inc(5)
        assert r["ok"]
    }
}
"#;

pub(crate) const MACRO_TEST: &str = r#"pragma fitsh 1.0.0

// TESTRT WP-R4 fixture — test-domain `define` macros (REFACTOR-LIST §0.3
// decision 2): declaration + body expansion positive. CHANGES C7: the
// expansion happens at the SEGMENT level (parse), before the role scan —
// so this fixture also carries the expansion inside an INLINE helper (a
// bare-call spliced body), the shape the old compile-time expansion never
// reached (spliced bodies kept raw tokens then). A main-call point hidden
// inside a macro body is a COMPILE error now (the role scan sees the
// expanded bodies) — see MACRO_HIDDEN_MAIN_TEST.
debug macrosec {
    lib main = 255
    lib test = 254

    account alice = "r4-alice-pass"

    // decision 2: a top-level macro declaration — same grammar as the contract
    // domain ($-prefixed params), one namespace with the section names.
    define bump($v) {
        var out = $v + 1
        assert out == 7
    }

    // Positive: the macro expands inside a main-call body. The function is
    // NAMED `macro` (§7.3 keyword) — spelled with the §7.3.1 escape; the
    // `main.macro()` selector below rides the bare-keyword selector
    // pass-through and stays byte-identical.
    function `macro`() {
        var base = 6
        macro bump(base)
    }

    // C7: the macro expands inside an INLINE helper too — the spliced body
    // arrives at the unit compile already expanded.
    function inline bump_helper(v: u64) {
        macro bump(v)
    }

    function root_macro_positive() {
        test.gas(99)
        var r = main.macro()
        assert r["ok"]
        bump_helper(6u64)
        var r2 = main.macro()
        assert r2["ok"]
    }
}
"#;

/// C7 negative: a main-call point hidden inside a macro body — the segment
/// expansion puts it in front of the role scan, so the unknown maincall is
/// the compile-time directed error ("references no declared function"),
/// not the old runtime selector-reverse-lookup miss.
pub(crate) const MACRO_HIDDEN_MAIN_TEST: &str = r#"pragma fitsh 1.0.0
debug macrosec {
    lib main = 255
    lib test = 254

    account alice = "r4-alice-pass"

    // A macro whose body hides a main point (ghost is not a maincall — no
    // source-level main point ever references it).
    define callhidden() {
        var r = main.ghost()
        assert r["ok"]
    }

    function root_macro_boundary() {
        macro callhidden()
    }
}
"#;

pub(crate) const NAMES_STATE: &str = r#"{
  "height": 100000,
  "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
  "addr": {
    "wacct": { "pass": "r4-wacct-pass" },
    "vault": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
    "beta": "31h1vYVSYuh2r9f8gPfqz4MbQuoU3Gqk1x",
    "alpha": "31h1vYVSYuh2r9f8gPfqz4MbQuoU3Gqk1x",
    "dup": { "pass": "r4-dup-world-pass" }
  },
  "balances": {
    "wacct": { "hac": "50:248" },
    "dup": { "hac": "10:248" },
    "caller": { "hac": "10:248" }
  }
}
"#;

pub(crate) const NAMES_TEST: &str = r#"pragma fitsh 1.0.0

// TESTRT WP-R4 fixture — world-layer names base consumption (REFACTOR-LIST
// §4.8): anchor resolution / same-name override / render name / same-address
// multi-name first-hit rendering. The state file is names-state.json (its
// `names` section is the world base; balances keys ride the merged table).
debug names {
    lib main = 255
    lib test = 254

    // Overrides the world-layer "dup" (a DIFFERENT pass-derived identity
    // there) with this declared identity: the balances key "dup" (10 hac)
    // must land on the DECLARED address (merge = world base, declaration
    // layer overrides in place).
    account dup = "r4-dup-pass"

    function touch() {
        var v = 1
    }

    // (a) anchor resolution: the world pass-account "wacct" (50 hac via the
    // balances key) submits and signs — key resolution + signing + render
    // in one (the fee line renders `wacct`).
    function root_anchor_resolution() {
        test.by(1PiEqWshHDFWH7B57LJu2byJr4NjrmLySX)
        var r = main.touch()
        assert r["ok"]
    }

    // (b) same-name override: the declared identity wins; the world data
    // rides onto it through the merged table.
    function root_override() {
        test.by(dup)
        var r = main.touch()
        assert r["ok"]
    }

    // (c) render name: the passless world anchor "vault" (the sim author
    // address) renders BY NAME in the setting line (`hac vault = ..`).
    function root_render_name() {
        test.set_hac(1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9, zhu_to_hac(1))
    }

    // (d) same-address multi-name: "beta" precedes "alpha" in the world
    // JSON order — the rendered name is the FIRST hit in merge order (not
    // the alphabetically-first): `hac beta = ..`.
    function root_multi_first() {
        test.set_hac(31h1vYVSYuh2r9f8gPfqz4MbQuoU3Gqk1x, zhu_to_hac(2))
    }
}
"#;

pub(crate) const DRAFT_R1: &str = r#"pragma fitsh 1.0.0

// ============================================================================
// TESTRT WP-R1 fixture — REFACTOR-LIST entries 1/2 behavior spot checks
// (envelope draft state machine + main-slot submission face + deploy
// two-arg form). One check per root; run by testrt.rs r1_* backend_tests (per-root asserts).
// ============================================================================

debug r1 {
    lib main = 255
    lib test = 254

    account alice = "r1-alice-pass"
    account bob   = "r1-bob-pass"

    deploy Counter = { src: "../Counter", by: alice, gas_max: 99 }

    // The submitted main-call face (zero-param, reachable from both slots).
    function tx_d() {
        var v = Counter.doubler(5)
        assert v == 13
    }

    // A main-call named like a hook: advance — via main. it MUST take the
    // main slot (selector lookup), never the test.advance hook first (slot routing).
    function advance() {
        var v = Counter.doubler(1)
        assert v == 5
    }

    // ---- entry 1 acceptance 4: same-section inheritance (set once, submit N) ----
    function draft_inherit_three() {
        test.by(bob)
        test.gas(99)
        var r1 = main.tx_d()
        assert r1["ok"]
        var r2 = main.tx_d()
        assert r2["ok"]
        var r3 = main.tx_d()
        assert r3["ok"]
    }

    // ---- after new_tx(), full defaults (by → first account alice; gas → 17) ----
    function new_tx_full_defaults() {
        test.by(bob)
        test.gas(99)
        var a = main.tx_d()
        assert a["ok"]
        test.new_tx()
        var b = main.tx_d()
        assert b["ok"]
    }

    // ---- advance with no by set on the draft = sim's fixed author (not the default-by table) ----
    function advance_by_unset_sim_author() {
        test.advance(1)
        var r = main.tx_d()
        assert r["ok"]
    }

    // ---- advance then a main submit: with by set on the draft, inherits the draft by (new semantics) ----
    function advance_then_main_inherits_by() {
        test.by(bob)
        test.advance(2)
        var r = main.tx_d()
        assert r["ok"]
    }

    // ---- multiple message/blob entries in one tx, verbatim (append semantics) ----
    function multi_message_blob_one_tx() {
        test.by(bob)
        test.gas(99)
        test.message(0x4842443100)
        test.message(0x4842443101)
        test.blob(0x0102030405060708090a)
        test.blob(0x0b0c0d0e0f)
        var r = main.tx_d()
        assert r["ok"]
    }

    // ---- slot routing: a main-call named advance submits correctly via main. ----
    function hook_named_maincall_submits() {
        test.gas(99)
        var r = main.advance()
        assert r["ok"]
        // If the test.advance hook caught it first, chain height would +1; a main-call submit pushes no block.
        assert test.height() == 100000
    }

    // ---- entry 2: deploy two-arg positive (the third-argument error is
    //      covered by the r1_dispatch and driver site pre-check cases) ----
    function deploy_two_arg_form_ok() {
        test.by(alice)
        test.gas(99)
        var r = test.deploy("Counter", 0x)
        assert r["ok"]
    }
}
"#;

pub(crate) const R1_COUNTER: &str = r#"pragma fitsh 1.0.0

// TESTRT WP-H H1 fixture: a tiny stateless contract. Deployed by the
// fixture .test.fitsh productions and called by main-call templates
// through the addrlist law (CALLEXT index alignment is under test).
contract Counter {
    function external doubler(n: u64) -> u64 {
        return n * 2 + 3
    }
}
"#;

pub(crate) const R35_BARE: &str = r#"pragma fitsh 1.0.0

// ============================================================================
// TESTRT WP-R35 fixture — entry 5.1 acceptance family (RUNTIME-level;
// consumed by backend_tests r35_bare_* cases through run_one with
// r35/state.json).
//
// The world layer carries: wacct (pass — key-carrying, signs and renders
// the fee line) and vault (passless anchor — value position and the render
// name; never a signer). The section imports both bare (§5.1): the pass
// import answers default-`by` level ①, the anchor import is skipped there
// and joins the value scope only.
//
//   sign   root_bare_signs      default by ① = wacct submits (fee renders wacct)
//   by     root_bare_by_name    test.by(wacct) — bare-name hook resolution
//   value  root_bare_value      the anchor's address const rides a local
//   render root_bare_render     set_hac renders the world name (`hac vault = ..`)
//
// (default-`by` level ② lives in baref.test.fitsh — run_one executes the
// first section, so the no-binding section needs its own file.)
// ============================================================================

debug bare {
    lib main = 255
    lib test = 254

    account wacct
    account vault

    function touch() {
        var v = 1
    }

    function root_bare_signs() {
        var r = main.touch()
        assert r["ok"]
    }

    function root_bare_by_name() {
        test.by(wacct)
        var r = main.touch()
        assert r["ok"]
    }

    function root_bare_value() {
        var x = vault
        test.set_hac(x, zhu_to_hac(2))
    }

    function root_bare_render() {
        test.set_hac(1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9, zhu_to_hac(1))
    }
}
"#;

pub(crate) const R35_BAREF: &str = r#"pragma fitsh 1.0.0

// ============================================================================
// TESTRT WP-R35 fixture — entry 3.5 default-`by` fallback level ② (RUNTIME;
// backend r35_default_by_runtime_fallback): NO in-section identity binding
// — the world layer's first `names` pass entry (wacct, JSON order) is the
// default by and pays the fee (rendered `hac wacct`).
// ============================================================================

debug baref {
    lib main = 255
    lib test = 254

    function touch2() {
        var v = 2
    }

    function root_world_default() {
        var r = main.touch2()
        assert r["ok"]
    }
}
"#;

pub(crate) const R35_COUNTER: &str = r#"pragma fitsh 1.0.0

// TESTRT WP-R35 fixture: the deploy target of the r35 fused-stem family —
// same stateless Counter as the H1 sibling (doubler = n*2 + 3).
contract Counter {
    function external doubler(n: u64) -> u64 {
        return n * 2 + 3
    }
}
"#;

pub(crate) const R35_FUSED: &str = r#"pragma fitsh 1.0.0

// ============================================================================
// TESTRT WP-R35 fixture — entries 3.2/3.3 acceptance family (PREPARE-level;
// consumed by backend_tests r35_fused_* cases; never executed — the raw
// .code payload is a marker, not runnable bytecode).
//
//   fused stem  → `{stem}.fitsh` fallback   ("Counter" → Counter.fitsh)
//   fused stem  → `{stem}.code` fallback    ("Prebuilt" → Prebuilt.code)
//   const hoist → gas slot (GAS) and construct slot (CT, `++`-derived)
//
// The retired two-line pairing's equivalence is proven by the no-source
// sibling fallback landing the same deterministic address (driver
// fused_source_deploy_and_const_hoisting case c; backend r35_fused_*)
// ============================================================================

debug fused {
    lib main = 255
    lib test = 254

    account alice = "r35-alice-pass"

    const GAS = 99
    const CT = 0x0000000000000001 ++ 0x02

    deploy Counter = { src: "Counter", by: alice, gas_max: GAS }
    deploy Prebuilt = { src: "Prebuilt", by: alice, gas_max: 60 }
    deploy Hoisted = { src: "Counter", by: alice, gas_max: GAS, construct: CT }

    function doubler(n: u64) {
        var v = Counter.doubler(n)
        assert v == 13
    }

    function root_fused_prepares() {
        test.gas(GAS)
        var r = main.doubler(5)
        assert r["ok"]
    }
}
"#;

pub(crate) const R35_STATE: &str = r#"{
  "height": 100000,
  "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9",
  "addr": {
    "wacct": { "pass": "r35-wacct-pass" },
    "vault": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9"
  },
  "balances": {
    "wacct": { "hac": "50:248" },
    "caller": { "hac": "10:248" }
  }
}
"#;

pub(crate) const WP10_UPD_COUNTER: &str = r#"pragma fitsh 1.0.0

// ============================================================================
// FIX WP10 F10.1 fixture — UpdCounter v1 (the update-chain base contract).
//
// The update chain under test:
//   ContractUpdate (kind 41) carries a ContractEdit delta, and the executor
//   picks the on-chain authorization hook from the delta's classification:
//     structural change (a replaced abstcall/userfunc/library slot) -> Change
//     purely additive edit (new userfuncs / extra library links)  -> Append
//
// Both hooks record their invocation in storage (0x06 / 0x07) and gate on the
// owner pinned at Construct time, so "who may update" is a real state check:
//   require <err>, tx_main_addr() == storage_load(0x05)
// The error value is a fixed literal so the negative test can assert the
// receipt text exactly.
// ============================================================================

contract UpdCounter {

    const RENT = 100

    function load_u64(key: bytes) -> u64 {
        var v = storage_load(key)
        if v is nil { return 0 }
        return v
    }

    function external add(n: u64) -> u64 {
        var old = self:load_u64(0x01)
        storage_edit(0x01, old + n)
        return old + n
    }

    function value() -> u64 {
        return self:load_u64(0x01)
    }

    function version() -> u64 {
        return 1
    }

    function change_hits() -> u64 {
        return self:load_u64(0x06)
    }

    function append_hits() -> u64 {
        return self:load_u64(0x07)
    }

    abstract Change() {
        require 71, tx_main_addr() == storage_load(0x05)
        storage_edit(0x06, self:load_u64(0x06) + 1)
    }

    abstract Append() {
        require 72, tx_main_addr() == storage_load(0x05)
        storage_edit(0x07, self:load_u64(0x07) + 1)
    }

    abstract Construct(data: bytes) {
        storage_new(0x05, tx_main_addr(), RENT)
        storage_new(0x01, 0, RENT)
        storage_new(0x06, 0, RENT)
        storage_new(0x07, 0, RENT)
    }
}
"#;

pub(crate) const WP10_UPD_V2_APPEND: &str = r#"pragma fitsh 1.0.0

// ============================================================================
// FIX WP10 F10.1 fixture — UpdCounter **purely additive** (v2-append).
//
// Byte-identical to UpdCounter.fitsh except ONE user function appended at the
// end (`triple`): the derived ContractEdit is a single userfunc append, which
// the executor classifies as NOT structural -> the on-chain `Append` hook
// runs (not `Change`).
// ============================================================================

contract UpdCounter {

    const RENT = 100

    function load_u64(key: bytes) -> u64 {
        var v = storage_load(key)
        if v is nil { return 0 }
        return v
    }

    function external add(n: u64) -> u64 {
        var old = self:load_u64(0x01)
        storage_edit(0x01, old + n)
        return old + n
    }

    function value() -> u64 {
        return self:load_u64(0x01)
    }

    function version() -> u64 {
        return 1
    }

    function change_hits() -> u64 {
        return self:load_u64(0x06)
    }

    function append_hits() -> u64 {
        return self:load_u64(0x07)
    }

    abstract Change() {
        require 71, tx_main_addr() == storage_load(0x05)
        storage_edit(0x06, self:load_u64(0x06) + 1)
    }

    abstract Append() {
        require 72, tx_main_addr() == storage_load(0x05)
        storage_edit(0x07, self:load_u64(0x07) + 1)
    }

    abstract Construct(data: bytes) {
        storage_new(0x05, tx_main_addr(), RENT)
        storage_new(0x01, 0, RENT)
        storage_new(0x06, 0, RENT)
        storage_new(0x07, 0, RENT)
    }

    function triple(n: u64) -> u64 {
        return n * 3
    }
}
"#;

pub(crate) const WP10_UPD_V2_CHANGE: &str = r#"pragma fitsh 1.0.0

// ============================================================================
// FIX WP10 F10.1 fixture — UpdCounter **structural change** (v2).
//
// Same contract, two REPLACED user functions (add now doubles its argument,
// version returns 2) and nothing else: the derived ContractEdit contains two
// userfunc replacements -> `did_structural_change == true` -> the on-chain
// `Change` hook runs (not `Append`).
//
// Line layout is deliberately identical to UpdCounter.fitsh so unchanged
// functions compile to byte-identical entries (the delta stays minimal).
// ============================================================================

contract UpdCounter {

    const RENT = 100

    function load_u64(key: bytes) -> u64 {
        var v = storage_load(key)
        if v is nil { return 0 }
        return v
    }

    function external add(n: u64) -> u64 {
        var old = self:load_u64(0x01)
        storage_edit(0x01, old + n * 2)
        return old + n * 2
    }

    function value() -> u64 {
        return self:load_u64(0x01)
    }

    function version() -> u64 {
        return 2
    }

    function change_hits() -> u64 {
        return self:load_u64(0x06)
    }

    function append_hits() -> u64 {
        return self:load_u64(0x07)
    }

    abstract Change() {
        require 71, tx_main_addr() == storage_load(0x05)
        storage_edit(0x06, self:load_u64(0x06) + 1)
    }

    abstract Append() {
        require 72, tx_main_addr() == storage_load(0x05)
        storage_edit(0x07, self:load_u64(0x07) + 1)
    }

    abstract Construct(data: bytes) {
        storage_new(0x05, tx_main_addr(), RENT)
        storage_new(0x01, 0, RENT)
        storage_new(0x06, 0, RENT)
        storage_new(0x07, 0, RENT)
    }
}
"#;
