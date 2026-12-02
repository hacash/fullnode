//! Reusable simulation primitives.
//!
//! The `sim` module hosts the fitshc test-domain world model: `simchain`
//! (metered single-tx-per-block chain over an in-memory disk), `memchain`
//! (full block lifecycle), `context` (`TestContext` harness), `tx`, `logs`,
//! `state`, `posjson`, `dualchain`, `integration`, `vm`. Semantics follow
//! the production path (`exec_tx_on_draft` runs the real
//! `services.create_context` + `tx.execute` pipeline), except where a
//! decision below explicitly pins a divergence.
//!
//! # Pinned simulation decisions (user rulings C-1 / C-10 / C-11; FIX-PLAN WP7)
//!
//! ## Diamond minting at any height is intentional (C-1)
//!
//! `env.block.hash` is deliberately left at `Hash::default()` by
//! `SimChain::tx_env`. In `mint-core/src/exec/diamond.rs` the
//! height-divisible-by-5 gate is
//! `pending_hash != Hash::default() && pending_height % 5 != 0`, so with the
//! default hash the gate never fires and diamonds can be minted at ANY
//! height in the simulation. This is intended behavior, not a bug: do NOT
//! set `env.block.hash` on the sim chain to "activate" the %5 check, and do
//! NOT "fix" the default-hash bypass in `diamond.rs` — mainnet semantics
//! stay untouched (the bypass only exists because a zero block hash can
//! never occur on a real chain).
//!
//! Consequence for test authors: `born_hash` (== `env.block.hash`) and
//! `life_gene` (mixed with the default block hash for high diamond numbers)
//! of a sim-minted diamond are derived from the DEFAULT hash. They carry NO
//! on-chain authenticity: assertions over diamond genes (visual gene,
//! life gene, born hash) in simulation results must not be read as proofs
//! of on-chain equivalence. Real diamonds on mainnet additionally require
//! the full name/difficulty PoW work, which the sim does not wave through
//! (see below — only the height gate is bypassed).
//!
//! ## A failed transaction still consumes one block height (C-10)
//!
//! `SimChain::execute_tx` increments `self.height` before execution and does
//! not restore it on error: a failing step occupies its block exactly like
//! a succeeding one, and the next transaction executes at `height + 1`.
//! Intended behavior (a block with a failing tx is still a block); pinned
//! by the `failed_transaction_still_consumes_height` test in
//! `testkit/tests/sim_failure_height.rs`. Do not add a rollback of the
//! height on failure.
//!
//! ## The simulation intentionally does NOT mirror mainnet caps and limits (C-11)
//!
//! The sim world is a test harness, not a consensus re-implementation; it
//! does not need — and must not gain — mainnet's admission checks. Current
//! divergences (list kept deliberately concrete so future changes can audit
//! against it):
//!   * **Storage injection ignores SNEW caps.** `SimChain::write_contract_kv_raw`
//!     (behind `set_contract_kv` / `set_contract_kv_with_periods` — the
//!     `storage <name>|<addr> <key> = <value>` setting — and the state.json
//!     `storage` section) writes contract KV slots directly, checking only
//!     arithmetic overflow — it never validates the profile's `SpaceCap`
//!     value-size / SNEW ceilings that a real SNEW statement enforces at
//!     runtime. The READ side is not a divergence: it delegates to the vm's
//!     public read-only verdict (`VMStateRead::contract_kv_verdict`, the
//!     exact `sload` decision).
//!   * **No transaction size limit.** Production block admission rejects
//!     oversized transactions (`base::tx_exceeds_max_size` against
//!     `params.max_tx_size` in `chain/src/verify.rs`); `SimChain::execute_tx`
//!     performs no such check — any tx the test can build executes.
//!   * **Deploys are priced at the 10-period floor.** `estimate_deploy_cost`
//!     (fitshc `plan.rs`) charges the minimum lawful deposit
//!     (`period_floor` = 10 storage periods, plus the estimator's 3%
//!     headroom), NOT the 10000-period full-price deposit a mainnet deploy
//!     would pay. Tests that care about rent semantics use `advance` and
//!     the recover branch instead.
//!
//! Adding a mainnet-style cap to these paths is out of scope by decision
//! C-11; a genuinely needed new divergence belongs in this list first.

#[cfg(test)]
mod characterization_ast_select_tests;
pub mod context;
pub mod disk;
pub mod dualchain;
pub mod integration;
pub mod logs;
pub mod memchain;
pub mod posjson;
pub mod simchain;
pub mod state;
pub mod tx;
pub mod vm;
