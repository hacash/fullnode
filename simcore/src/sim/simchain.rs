//! `SimChain` — the T6 execution substrate for `fitshc test / call / gas`.
//!
//! Every transaction runs exactly like a node block does: one transaction per
//! block, executed through the production `ContextInst` (real gas escrow /
//! refund, real signature verification, TEX ledger, deferred phase) on a
//! `MemDiskDB`-backed block draft (`StateChunkRef::block_draft_on_disk` /
//! `block_draft_on`), with `init_block_contract_storage_budget` installed
//! before the transaction and the budget settled after it (the
//! `chain::apply::execute_block` lifecycle).  Receipts carry the block logs
//! and the settled write set (`take_draft_delta`) so the CLI runner can lock
//! results without re-deriving them.
//!
//! Determinism: transaction timestamps start from a fixed origin and increase
//! with execution order, so replaying the same scenario reproduces identical
//! transaction hashes and state.  Same-hash replays never collide because the
//! counter strictly increases per executed transaction.

use std::any::Any;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base::{
    self, Block, BlockRef, ChainId, Context, CoreState, CoreStateRead, DiskDB, Env,
    ExecutionServices, LogEntry, MemDB, StateChunkRef, StateLayer, StateRead, Transaction,
    TransactionSign, TxInfo, TxRef, VmDiagLevel, VmExecutionParams, VmGasUsage, hac_add_state,
    init_block_contract_storage_budget, settle_block_contract_storage_budget,
};
use field::{Address, Amount, Encode, Hash, Timestamp};
use protocol::tx_std::StdTransaction;
use sys::{Account, Rerr, Ret};
use vm::calc::SpaceCap;
use vm::contract::ContractSto;
use vm::{ContractAddress, VMState, VMStateRead, Value};

use super::disk::MemDiskDB;

/// Fixed origin for the transaction timestamp counter (2023-11-14T22:13:20Z).
/// Locked tests must not depend on wall-clock time.
pub const SIM_TIMESTAMP_ORIGIN: u64 = 1_700_000_000;

/// Name / passphrase of the built-in `caller` account (PLAN T6).
pub const SIM_CALLER_NAME: &str = "caller";
pub const SIM_CALLER_PASSPHRASE: &str = "fitshc-caller";

/// `GasExtra::storege_value_base_size`: part of the per-block storage "unit"
/// that `ValueSto` credits are denominated in (`GasExtra` itself stays
/// crate-private in `vm::rt`).  Fed to both the raw-slot writer below and
/// the public `VMStateRead::contract_kv_verdict` read; the write-side
/// encoding is cross-checked byte-for-byte against a real SNEW in
/// `simchain_core::direct_storage_write_matches_real_snew`.
const STOREGE_VALUE_BASE_SIZE: u64 = 20;

/// `vm/src/state/state.rs KEY_CONTRACT_KV` numeric namespace byte (0xcd).
const KEY_CONTRACT_KV: u8 = 0xcd;

// ============================================================================
// Gas metering pass-through
// ============================================================================

type SharedGasMeter = Arc<Mutex<VmGasUsage>>;

// Metered assembly: `app::standard_registry_with_params` mirrored with a
// wrapping VM assigner, so every VM the production `ContextInst` assigns
// reports its per-call `GasBuckets` into the executing SimChain's meter.
//
// `VmAssignFn` is a plain fn pointer, so the real VM source and the meter
// travel through thread-locals installed at the start of every block
// execution (`SimChain::execute_tx` / `advance`).  Parallel SimChains on
// different threads (cargo test default) each see their own pair.
thread_local! {
    static VM_SOURCE: std::cell::RefCell<Option<Arc<dyn ExecutionServices>>> =
        const { std::cell::RefCell::new(None) };
    static VM_METER: std::cell::RefCell<Option<SharedGasMeter>> =
        const { std::cell::RefCell::new(None) };
    // O3 (plan §4.2/§6, orchestration contract §1.3, D14): diagnostic level for
    // every VM the metered assigner creates — Full by default (tools may turn
    // it Off via `SimChain::set_diag_level`). The level is a
    // per-VM-instance property; this thread-local is only the delivery
    // channel (same re-install law as the pair above: `reset_meter` arms it
    // at the start of every block). Block execution never routes through
    // this assigner — its registry keeps `vm::register_exec`'s plain
    // assigner, whose VMs stay Off (I7).
    static VM_DIAG_LEVEL: std::cell::Cell<VmDiagLevel> =
        const { std::cell::Cell::new(VmDiagLevel::Full) };
}

fn install_thread_vm_pair(source: Arc<dyn ExecutionServices>, meter: SharedGasMeter) {
    VM_SOURCE.with(|slot| *slot.borrow_mut() = Some(source));
    VM_METER.with(|slot| *slot.borrow_mut() = Some(meter));
}

fn metered_vm_assign(_svc: &dyn ExecutionServices, height: u64) -> Box<dyn base::Vm> {
    // WP2 F2.13: no silent fallbacks. A missing thread-local source means
    // the metered assigner ran outside a SimChain execution (an assembly
    // bug): an EmptyVm would execute nothing while reporting success, and a
    // throwaway meter would report zero gas — both are silent wrong
    // answers, so both are hard failures now.
    let mut vm = VM_SOURCE
        .with(|slot| slot.borrow().clone())
        .and_then(|source| source.assign_vm(height))
        .expect(
            "metered vm assigner ran with no thread-local VM source installed \
             (execute_tx/advance install it; the old EmptyVm fallback would \
             execute nothing and report success)",
        );
    let meter = VM_METER
        .with(|slot| slot.borrow().clone())
        .expect("metered vm assigner ran with no thread-local gas meter installed");
    // O3-A1 (plan §4.2): set the level after creation, before the first
    // entry — the tool-installed VMs are the only non-Off ones. The wrapper
    // below must forward `set_diag_level` / `take_exit_observation`; losing
    // either one silences every receipt observation (plan §9, pinned by
    // `exit_obs_tests::top_level_require_carries_exit_observation`).
    vm.set_diag_level(VM_DIAG_LEVEL.with(|c| c.get()));
    Box::new(GasMeteredVm { vm, meter })
}

fn metered_registry(params: &'static hacash_params::HacashParams) -> Ret<app::Registry> {
    use base::ExecRegistry;
    let mut reg = app::Registry::new(mint::block_hasher);
    protocol::register_wire(&mut reg)?;
    mint_core::register_wire(&mut reg)?;
    vm::register_wire(&mut reg)?;
    protocol::register_exec(&mut reg, params)?;
    mint_core::register_exec(&mut reg)?;
    mint::register_wire(&mut reg)?;
    // Replaces `vm::register_exec` (which only sets the assigner): the assigner
    // takes the real VM from the thread-local source and wraps it with the
    // bucket meter.
    reg.set_vm_assigner(metered_vm_assign)?;
    Ok(reg)
}

/// VM pass-through that accumulates the `GasBuckets` of every `Vm::call`.
struct GasMeteredVm {
    vm: Box<dyn base::Vm>,
    meter: SharedGasMeter,
}

impl base::Vm for GasMeteredVm {
    fn call(
        &mut self,
        ctx: &mut dyn Context,
        entry: base::VmEntry,
    ) -> Ret<(base::GasBuckets, Box<dyn Any>)> {
        let (buckets, out) = self.vm.call(ctx, entry)?;
        let mut meter = self.meter.lock().unwrap_or_else(|e| e.into_inner());
        meter.compute = meter.compute.saturating_add(buckets.compute);
        meter.resource = meter.resource.saturating_add(buckets.resource);
        meter.storage = meter.storage.saturating_add(buckets.storage);
        Ok((buckets, out))
    }
    fn set_deadline(&mut self, deadline: Option<std::time::Instant>) {
        self.vm.set_deadline(deadline)
    }
    fn snapshot_volatile(&mut self) -> Box<dyn Any> {
        self.vm.snapshot_volatile()
    }
    fn restore_volatile(&mut self, snap: Box<dyn Any>) {
        self.vm.restore_volatile(snap)
    }
    fn rollback_volatile_preserve_warm_and_gas(&mut self) {
        self.vm.rollback_volatile_preserve_warm_and_gas()
    }
    fn invalidate_contract_cache(&mut self, addr: &Address) {
        self.vm.invalidate_contract_cache(addr)
    }
    fn runtime_config(&mut self) -> Option<Box<dyn Any>> {
        self.vm.runtime_config()
    }
    // O3-A4: forward the diag pair exactly like the eight existing
    // pass-throughs — a missing forward compiles fine and only shows up as
    // receipts whose `exit_obs` is silently None (plan §9 trap).
    fn set_diag_level(&mut self, level: VmDiagLevel) {
        self.vm.set_diag_level(level)
    }
    fn take_exit_observation(&mut self) -> Option<Box<dyn Any>> {
        self.vm.take_exit_observation()
    }
    fn drain_deferred(&mut self, ctx: &mut dyn Context) -> Rerr {
        self.vm.drain_deferred(ctx)
    }
}

// ============================================================================
// Receipts
// ============================================================================

/// One settled state write from the block delta (`None` = deleted key).
/// `before` is the value the write REPLACES, read off the settled disk
/// before the delta lands (BUILD-TEST-PLAN T7, §10.9: `None` = the key did
/// not exist) — the runner turns receipts into lock-file change records
/// from this write set instead of diffing full-disk snapshots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimWrite {
    pub key: Vec<u8>,
    pub before: Option<Vec<u8>>,
    pub value: Option<Vec<u8>>,
}

/// Receipt of one executed SimChain block (one transaction, or one advanced
/// empty block whose only transaction is the coinbase prelude).
#[derive(Clone, Debug)]
pub struct SimReceipt {
    pub tx_hash: Hash,
    pub height: u64,
    /// Transaction timestamp as stamped by SimChain (0 for the prelude).
    pub timestamp: u64,
    pub success: bool,
    /// Full error text when the transaction failed (precheck or revert).
    pub error: Option<String>,
    /// Block logs of this transaction (`ChunkDelta::logs`).
    pub logs: Vec<LogEntry>,
    /// Settled write set (`ChunkDelta::state`), sorted by key.
    pub writes: Vec<SimWrite>,
    /// Sum of `GasBuckets` over every VM call in this transaction.
    pub gas_buckets: VmGasUsage,
    /// O3 (plan §4.7, orchestration contract §1.3): structured exit
    /// observation of the failed entry, consumed from the transaction's own
    /// VM after `tx.execute` returned Err (context still alive). Present
    /// only when the transaction FAILED and its VM ran at a non-Off level;
    /// successes never carry one (even when a swallowed revert left a
    /// record in the slot), and failures that never entered the VM
    /// (signature/stamp, init storage budget, precheck, settle/disk) are
    /// None. Not part of any lock/receipt tuple encoding.
    pub exit_obs: Option<vm::diag::ExitObservation>,
}

impl SimReceipt {
    fn new(tx_hash: Hash, height: u64, timestamp: u64) -> Self {
        Self {
            tx_hash,
            height,
            timestamp,
            success: false,
            error: None,
            logs: Vec::new(),
            writes: Vec::new(),
            gas_buckets: VmGasUsage::default(),
            exit_obs: None,
        }
    }

    pub fn expect_success(&self) -> &Self {
        assert!(
            self.success,
            "transaction {:?} at height {} failed: {:?}",
            self.tx_hash, self.height, self.error
        );
        self
    }

    pub fn expect_error_contains(&self, needle: &str) -> &Self {
        match &self.error {
            Some(message) if message.contains(needle) => self,
            Some(message) => panic!("transaction error {message:?} does not contain {needle:?}"),
            None => panic!(
                "transaction {:?} succeeded; expected error containing {needle:?}",
                self.tx_hash
            ),
        }
    }
}

// ============================================================================
// Head marker for read-only disk roots
// ============================================================================

#[derive(Debug)]
struct SimHeadMarker {
    height: u64,
    hash: Hash,
}

impl field::Encode for SimHeadMarker {
    fn size(&self) -> usize {
        0
    }
    fn encode_to(&self, _out: &mut Vec<u8>) {}
}

impl Block for SimHeadMarker {
    fn version(&self) -> u8 {
        1
    }
    fn height(&self) -> u64 {
        self.height
    }
    fn hash(&self) -> Hash {
        self.hash
    }
    fn prev_hash(&self) -> Hash {
        Hash::default()
    }
    fn mrklroot(&self) -> Hash {
        Hash::default()
    }
    fn timestamp(&self) -> u64 {
        0
    }
    fn transactions(&self) -> &[TxRef] {
        &[]
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

// ============================================================================
// SimChain
// ============================================================================

/// Node-faithful single-transaction-per-block execution harness.
///
/// State lives in an in-memory `MemDiskDB`; every block is a detached draft on
/// that disk, executed through the production context, settled (storage budget
/// + fee payment to the block author), flushed back to disk and reported as a
///
/// receipt with logs and the write set.  Failed transactions discard their
/// whole draft, exactly like a failed candidate in a real block.
pub struct SimChain {
    /// Metered execution services (gas-bucket recording VM assigner).
    services: Arc<app::Registry>,
    /// Registry the metered assigner constructs the real VM from; kept alive
    /// here and re-used by forks.  Must carry the same profile as `services`.
    vm_source: Arc<dyn ExecutionServices>,
    meter: SharedGasMeter,
    vm_params: VmExecutionParams,
    disk: Arc<MemDiskDB>,
    /// Current chain height (last executed block).
    height: u64,
    /// The state.json `height` the chain is anchored to (PLAN T2: records the
    /// semantic run height; forks no longer restart here — they continue from
    /// the current height).
    origin_height: u64,
    /// `env.block.author`: state.json author, or the `advance by` override.
    author: Address,
    /// Next transaction timestamp (strictly increasing per execution).
    timestamp: u64,
    /// Per-deployer nonce counters for `ContractAddress::calculate`.
    deploy_nonces: HashMap<Address, u32>,
    /// Account name table (always contains the built-in `caller`).
    accounts: HashMap<String, Account>,
    /// T7: `--debug` runs relax the host log scalar check so `print` (the
    /// `log('fitshc.debug', ..)` shorthand) can carry Tuple / Compo values.
    /// The contexts created for execution read this flag. Default off.
    debug_logs: bool,
    /// O3 (plan §4.2/§6, D14): diagnostic level the chain's transaction VMs are
    /// created with — Full by default (Off/Full two-tier model; defaults to full, can switch to Off for tests),
    /// handed to each VM by the metered assigner at creation time. Never
    /// touched by block execution (I7); changing it never changes behavior,
    /// only what failing receipts carry (I6).
    diag_level: VmDiagLevel,
}

impl SimChain {
    /// Fresh chain at height 0, zero author, mainnet services, no balances.
    pub fn new() -> Ret<Self> {
        Self::with_params(&hacash_params::MAINNET_PARAMS)
    }

    /// Metered assembly over an explicit parameter profile.  The VM source
    /// registry is built from the same profile, so bucket ceilings and the
    /// executing VM always agree.
    pub fn with_params(params: &'static hacash_params::HacashParams) -> Ret<Self> {
        let vm_source: Arc<dyn ExecutionServices> =
            Arc::new(app::standard_registry_with_params(params)?);
        Self::with_vm_source(vm_source, params)
    }

    /// Metered assembly over a caller-supplied VM source (e.g. the unbounded
    /// profiler profile from `sim::integration`).
    pub fn with_vm_source(
        vm_source: Arc<dyn ExecutionServices>,
        params: &'static hacash_params::HacashParams,
    ) -> Ret<Self> {
        let meter: SharedGasMeter = Arc::new(Mutex::new(VmGasUsage::default()));
        let services = Arc::new(metered_registry(params)?);
        let vm_params = *services.vm_params()?;
        let mut accounts = HashMap::new();
        accounts.insert(
            SIM_CALLER_NAME.to_string(),
            Account::create_by(SIM_CALLER_PASSPHRASE)?,
        );
        Ok(Self {
            services,
            vm_source,
            meter,
            vm_params,
            disk: Arc::new(MemDiskDB::new()),
            height: 0,
            origin_height: 0,
            author: Address::default(),
            timestamp: SIM_TIMESTAMP_ORIGIN,
            deploy_nonces: HashMap::new(),
            accounts,
            debug_logs: false,
            diag_level: VmDiagLevel::Full,
        })
    }

    /// Build a chain and apply a state.json preamble (PLAN T6 "state.json"):
    /// height / author / balances / storage are written once at the state
    /// height; afterwards state only changes through transactions.
    pub fn with_state_json(json: &str, names: &HashMap<String, Address>) -> Ret<Self> {
        let setup = parse_state_json(json, names)?;
        let mut chain = Self::new()?;
        chain.apply_state_setup(&setup)?;
        Ok(chain)
    }

    /// PLAN T2 (BUILD-TEST-PLAN §10.4): like [`Self::with_state_json`], but
    /// the world state — the `SpaceCap::new(height)` storage credit sizing
    /// and the KV height stamps — is written at `base_height` while
    /// `origin_height` keeps the state.json's own height.  `fitshc test` uses
    /// this to lay its prelude deploy transactions between the base and the
    /// state height (base+1 .. base+k), so the first test block executes AT
    /// the state.json height with the height history staying monotonic (the
    /// fork rewind is gone).
    pub fn with_state_json_at(
        json: &str,
        names: &HashMap<String, Address>,
        base_height: u64,
    ) -> Ret<Self> {
        let setup = parse_state_json(json, names)?;
        let mut chain = Self::new()?;
        chain.apply_state_setup_at(&setup, base_height)?;
        Ok(chain)
    }

    /// Apply a parsed state setup at the setup height (env write block,
    /// no gas, no receipt, no block increment).
    pub fn apply_state_setup(&mut self, setup: &SimStateSetup) -> Rerr {
        self.apply_state_setup_at(setup, setup.height)
    }

    /// Apply a parsed state setup with the world written at `at` (env write
    /// block, no gas, no receipt, no block increment).  `origin_height` keeps
    /// the setup's own height (the state.json height the run is anchored to);
    /// the chain height becomes `at`.  `at == setup.height` is the plain
    /// [`Self::apply_state_setup`] behavior.
    pub fn apply_state_setup_at(&mut self, setup: &SimStateSetup, at: u64) -> Rerr {
        self.height = at;
        self.origin_height = setup.height;
        self.author = setup.author;
        let balances = setup.balances.clone();
        let asset_metas = setup.asset_metas.clone();
        let storage = setup.storage.clone();
        self.env_write_block(move |draft| {
            // Asset registrations first, mirroring the production
            // AssetCreate order (metadata before any issuer balance).
            for meta in &asset_metas {
                write_setup_asset_meta(draft, meta)?;
            }
            for (addr, balance) in &balances {
                write_setup_balance(draft, addr, balance)?;
            }
            for (addr, entries) in &storage {
                let periods = SpaceCap::new(at).storage_live_max_periods;
                for (key, value) in entries {
                    write_contract_kv_slot(draft, addr, key, value, at, periods, 0)?;
                }
            }
            Ok(())
        })
    }

    /// Register one asset's metadata exactly like a production
    /// `AssetCreate` state transition would (same disk key and wire
    /// encoding through `CoreState::asset_set`), minus fee / block /
    /// mint-total bookkeeping — a genesis-style env write. Duplicate
    /// registrations of one serial are errors, like on-chain creation.
    pub fn set_asset_meta(&mut self, smelt: &field::AssetSmelt) -> Rerr {
        self.env_write_block(|draft| write_setup_asset_meta(draft, smelt))
    }

    // ------------------------------------------------------------ accessors

    pub fn services(&self) -> Arc<dyn ExecutionServices> {
        self.services.clone()
    }
    /// TESTRT WP-H (§3.4.4): assign a real execution VM straight from the
    /// un-metered source registry — the orchestration harness runs compiled
    /// test-root programs against a harness-side Context (its own gas
    /// budget), so its VM must not depend on the metered thread-local pair
    /// that block execution installs (`execute_tx` / `advance`).
    pub fn assign_vm(&self, height: u64) -> Option<Box<dyn base::Vm>> {
        self.assign_vm_with_diag(height, self.diag_level)
    }

    /// V7: assign a harness VM with an explicit diagnostic level (no
    /// post-create `set_diag_level` patch-up).
    pub fn assign_vm_with_diag(&self, height: u64, diag: VmDiagLevel) -> Option<Box<dyn base::Vm>> {
        let mut vm = self.vm_source.assign_vm(height)?;
        vm.set_diag_level(diag);
        Some(vm)
    }

    /// Allocate the next transaction timestamp (strictly increasing).
    pub fn alloc_timestamp(&mut self) -> u64 {
        self.take_timestamp()
    }

    /// Seed the next timestamp (W1 / fitshc test track).
    pub fn set_next_timestamp(&mut self, ts: u64) {
        self.timestamp = ts;
    }
    fn reset_meter(&self) {
        *self.meter.lock().unwrap_or_else(|e| e.into_inner()) = VmGasUsage::default();
        install_thread_vm_pair(self.vm_source.clone(), self.meter.clone());
        // O3-A3: re-arm the diag level with the meter pair (execute_tx /
        // advance call this at every block start, before any VM exists), so
        // two SimChains executing back-to-back on one thread can never leak
        // a level across their transactions.
        VM_DIAG_LEVEL.with(|c| c.set(self.diag_level));
    }
    fn take_meter(&self) -> VmGasUsage {
        *self.meter.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn height(&self) -> u64 {
        self.height
    }
    pub fn origin_height(&self) -> u64 {
        self.origin_height
    }
    pub fn author(&self) -> Address {
        self.author
    }
    /// Next timestamp a stamped transaction will receive.
    pub fn next_timestamp(&self) -> u64 {
        self.timestamp
    }

    /// T7: turn the relaxed contract-log check on (`fitshc test --debug`):
    /// `print` output may then carry Tuple / Compo values in the log data
    /// slot. Forks inherit the flag; production semantics stay untouched
    /// (the default remains off).
    pub fn set_debug_logs(&mut self, on: bool) {
        self.debug_logs = on;
    }

    pub fn debug_logs(&self) -> bool {
        self.debug_logs
    }

    /// O3 (plan §6, D14): pick the diagnostic level for this chain's transaction
    /// VMs — `Full` (default) captures structured exit observation + entry
    /// failure chains + call frames (with `sign`), `Off` restores the bare
    /// pre-O3 face (no capture at all). Takes effect from the next
    /// `execute_tx` / `advance` (the assigner installs it per VM creation).
    pub fn set_diag_level(&mut self, level: VmDiagLevel) {
        self.diag_level = level;
    }

    pub fn diag_level(&self) -> VmDiagLevel {
        self.diag_level
    }

    /// Frozen read-only root over the settled disk (for queries and asserts).
    pub fn read_view(&self) -> StateChunkRef {
        let marker: BlockRef = Arc::new(SimHeadMarker {
            height: self.height,
            hash: Hash::from(sys::calculate_hash(self.height.to_be_bytes())),
        });
        StateChunkRef::new_root(self.disk.clone(), marker)
    }

    pub fn state_get(&self, key: &[u8]) -> Ret<Option<Vec<u8>>> {
        StateRead::get(&self.read_view(), key)
    }

    pub fn balance(&self, addr: &Address) -> Ret<Option<field::Balance>> {
        CoreStateRead::wrap(&self.read_view()).balance(addr)
    }

    /// Sorted durable entries (deterministic; lock-file / determinism checks).
    pub fn disk_entries(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.disk.entries()
    }

    /// Observation-only state root: hash over the sorted durable entries.
    /// Not a consensus value; used by tests and lock files to detect any
    /// state divergence.  Pinned in PROGRESS/T6a.md.
    pub fn state_root(&self) -> Hash {
        let mut stuff = Vec::new();
        for (key, value) in self.disk.entries() {
            stuff.extend_from_slice(&(key.len() as u32).to_be_bytes());
            stuff.extend_from_slice(&key);
            stuff.extend_from_slice(&(value.len() as u32).to_be_bytes());
            stuff.extend_from_slice(&value);
        }
        Hash::from(sys::calculate_hash(stuff))
    }

    // ------------------------------------------------------------ accounts

    /// `account <name> = "<passphrase>"`: derive address and private key, register the name.
    pub fn register_account(&mut self, name: &str, passphrase: &str) -> Ret<Address> {
        let account = Account::create_by(passphrase)?;
        let address = Address::from(*account.address());
        self.accounts.insert(name.to_string(), account);
        Ok(address)
    }

    pub fn account(&self, name: &str) -> Option<&Account> {
        self.accounts.get(name)
    }

    /// Resolve an account name to its address.
    pub fn account_address(&self, name: &str) -> Ret<Address> {
        self.accounts
            .get(name)
            .map(|acc| Address::from(*acc.address()))
            .ok_or_else(|| sys::Error::fault(format!("sim account '{}' not registered", name)))
    }

    pub fn caller(&self) -> &Account {
        self.accounts
            .get(SIM_CALLER_NAME)
            .expect("built-in caller account")
    }

    // ------------------------------------------------------------ deploy addresses

    /// `ContractAddress::calculate(deployer, nonce)` — the PLAN T6 address rule.
    pub fn contract_address(deployer: &Address, nonce: u32) -> ContractAddress {
        ContractAddress::calculate(deployer, &field::Uint4::from(nonce))
    }

    /// Address the deployer's next deploy will get, without consuming the
    /// nonce (the compiler pre-fills references with this).
    pub fn peek_deploy_address(&self, deployer: &Address) -> ContractAddress {
        let nonce = self.deploy_nonces.get(deployer).copied().unwrap_or(0) + 1;
        Self::contract_address(deployer, nonce)
    }

    /// Consume the deployer's next nonce (first call returns 1, then 2, ...).
    /// PLAN T6: "each deployer's nonce starts at 1 and increments".
    pub fn take_deploy_nonce(&mut self, deployer: &Address) -> u32 {
        let nonce = self.deploy_nonces.get(deployer).copied().unwrap_or(0) + 1;
        self.deploy_nonces.insert(*deployer, nonce);
        nonce
    }

    // ------------------------------------------------------------ forking

    /// Fork a writable copy of the current state.  The node analogue: a side
    /// branch executes on a copy of the settled parent state and is discarded
    /// on drop.  PLAN T2 (BUILD-TEST-PLAN §10.4): the fork CONTINUES the
    /// parent chain — the first transaction after the fork executes at
    /// `self.height + 1` (`execute_tx`'s +1), so the height history stays
    /// monotonic across parent and fork (the old rewind re-ran the state
    /// height and hid already-executed blocks).  The timestamp counter and
    /// deploy nonces continue from the fork point (execution order is
    /// global).  Pinned in PROGRESS/T6a.md; the height continuation is
    /// pinned by `simchain_core::fork_isolation_and_state_continuation`.
    pub fn fork(&self) -> SimChain {
        Self {
            services: self.services.clone(),
            vm_source: self.vm_source.clone(),
            meter: Arc::new(Mutex::new(VmGasUsage::default())),
            vm_params: self.vm_params,
            disk: Arc::new(self.disk.deep_copy()),
            // T2: no rewind — the fork picks up exactly where the parent
            // stands; `execute_tx`'s +1 lands on the next block.
            height: self.height,
            origin_height: self.origin_height,
            author: self.author,
            timestamp: self.timestamp,
            deploy_nonces: self.deploy_nonces.clone(),
            accounts: self.accounts.clone(),
            debug_logs: self.debug_logs,
            diag_level: self.diag_level,
        }
    }

    // ------------------------------------------------------------ execution

    /// Stamp the next timestamp and sign `tx` with `by` (main signer) followed
    /// by the declared extra `signers` (PLAN: "the by account signs via fill_sign_account").
    /// The timestamp is assigned in execution order, so identical
    /// scenarios reproduce identical hashes, and the strictly increasing
    /// counter means a same-hash replay can never occur.
    pub fn stamp_and_sign(
        &mut self,
        tx: &mut StdTransaction,
        by: &Account,
        signers: &[&Account],
    ) -> Rerr {
        let stamp = self.take_timestamp();
        tx.timestamp = Timestamp::from(stamp);
        tx.fill_sign_account(by)?;
        for signer in signers {
            tx.fill_sign_account(signer)?;
        }
        Ok(())
    }

    fn take_timestamp(&mut self) -> u64 {
        let stamp = self.timestamp;
        self.timestamp = stamp
            .checked_add(1)
            .expect("sim timestamp counter overflow");
        stamp
    }

    /// Stamp, sign and execute one transaction in its own block (convenience
    /// wrapper over `stamp_and_sign` + `execute_tx`).
    pub fn execute_signed(
        &mut self,
        mut tx: StdTransaction,
        by: &Account,
        signers: &[&Account],
    ) -> SimReceipt {
        if let Err(error) = self.stamp_and_sign(&mut tx, by, signers) {
            // WP2 F2.13: no block was produced, so the receipt carries the
            // REAL chain height (the old `self.height + 1` reported a block
            // the chain never reached).
            let mut receipt = SimReceipt::new(tx.hash(), self.height, tx.timestamp.value());
            receipt.error = Some(error.to_string());
            return receipt;
        }
        self.execute_tx(Arc::new(tx))
    }

    /// Execute one transaction as the next block (state continues; a failed
    /// transaction discards its whole draft).  The tx must already be signed
    /// and timestamped (see `stamp_and_sign` / `execute_signed`).
    ///
    /// A failed transaction still consumes the block height: `self.height`
    /// is incremented before execution and is not restored on error — the
    /// failed block stays occupied and the next transaction executes at
    /// `height + 1`. This mirrors a chain where a block containing a
    /// failing transaction is still a block, and it is intentional in the
    /// simulation (decision C-10): failing steps must advance height exactly
    /// like successful ones. Pinned by
    /// `failed_transaction_still_consumes_height`.
    pub fn execute_tx(&mut self, tx: TxRef) -> SimReceipt {
        let stamped = tx.as_ref().timestamp().value();
        self.height += 1;
        let height = self.height;
        let mut receipt = SimReceipt::new(tx.hash(), height, stamped);
        self.reset_meter();

        let mut draft = StateChunkRef::block_draft_on_disk(self.disk.clone(), height);
        if let Err(error) = init_block_contract_storage_budget(&mut draft, &self.vm_params, height)
        {
            receipt.error = Some(error.to_string());
            receipt.gas_buckets = self.take_meter();
            return receipt;
        }
        let services: Arc<dyn ExecutionServices> = self.services.clone();
        let env = self.tx_env(height, self.author, tx.as_ref());
        let mut revert_logs: Vec<LogEntry> = Vec::new();
        // O3-A8: filled by exec_tx_on_draft ONLY when tx.execute failed
        // inside this block. The other failure paths around this call (init
        // storage budget above, settle/disk below) never enter the VM, so
        // they stay None (plan §4.3 "not observable on precheck/settlement failure").
        let mut exit_obs: Option<vm::diag::ExitObservation> = None;
        match exec_tx_on_draft(
            &services,
            env,
            &mut draft,
            &tx,
            &mut revert_logs,
            self.debug_logs,
            &mut exit_obs,
        ) {
            Ok(()) => {
                // Success: the observation slot is dropped unread — a
                // swallowed revert must never ride a green receipt
                // (plan §4.7 "not carried on tx success").
                drop(exit_obs);
                let settle =
                    settle_block_contract_storage_budget(&mut draft, &self.vm_params, height)
                        .and_then(|_| {
                            // Node block semantics: the block author receives
                            // Σ fee_got of the block's transactions.
                            let fee = tx.fee_got();
                            if fee.is_positive() {
                                hac_add_state(&mut draft, &self.author, &fee)?;
                            }
                            Ok(())
                        });
                match settle.and_then(|_| draft.take_draft_delta()) {
                    Ok(delta) => {
                        // BUILD-TEST-PLAN T7 (§10.9): the write set (with its
                        // `before` values) is read off the disk BEFORE the
                        // delta settles.
                        let writes = collect_writes(&delta.state, &self.disk);
                        if let Err(error) = self.disk.try_write(&delta.state) {
                            receipt.error = Some(error.to_string());
                        } else {
                            receipt.success = true;
                            receipt.logs = delta.logs;
                            receipt.writes = writes;
                        }
                    }
                    Err(error) => receipt.error = Some(error.to_string()),
                }
            }
            Err(error) => {
                // Reverting transactions still expose their logs (writes
                // stay discarded); the T6 assert-replay depends on it.
                receipt.logs = std::mem::take(&mut revert_logs);
                // O3-A8: this is a failed tx — adopting the observation here
                // is exactly the plan §4.6 "adopted only on tx failure" site.
                receipt.exit_obs = exit_obs;
                receipt.error = Some(error.to_string());
            }
        }
        receipt.gas_buckets = self.take_meter();
        receipt
    }

    /// Advance `blocks` empty blocks: height increases, the coinbase prelude
    /// pays the mainnet block reward to `by` (default: state.json author),
    /// the storage-budget lifecycle runs like any real block, rent decay
    /// stays lazy (settled on the next storage access at the new height) and
    /// deferred follows node semantics (a block without VM transactions
    /// drains nothing).  Pinned in PROGRESS/T6a.md.
    pub fn advance(&mut self, blocks: u64, by: Option<Address>) -> Ret<Vec<SimReceipt>> {
        let mut receipts = Vec::with_capacity(blocks as usize);
        for _ in 0..blocks {
            let author = by.unwrap_or(self.author);
            self.height += 1;
            let height = self.height;
            let reward = Amount::mei(hacash_params::block_reward_number(height) as u64);
            let prelude: TxRef = Arc::new(mint::tx_coinbase::CoinbaseTx {
                address: author,
                reward,
                ..Default::default()
            });
            self.reset_meter();
            let mut receipt = SimReceipt::new(prelude.hash(), height, 0);
            let mut draft = StateChunkRef::block_draft_on_disk(self.disk.clone(), height);
            let services: Arc<dyn ExecutionServices> = self.services.clone();
            let env = self.tx_env(height, author, prelude.as_ref());
            // O3-A9: the coinbase prelude is a non-type-3 tx with no VM
            // entry, and an `advance` failure returns Err without producing
            // a receipt at all — the observation slot is plumbed through but
            // never adopted.
            let mut exit_obs: Option<vm::diag::ExitObservation> = None;
            let outcome = init_block_contract_storage_budget(&mut draft, &self.vm_params, height)
                .and_then(|_| {
                    exec_tx_on_draft(
                        &services,
                        env,
                        &mut draft,
                        &prelude,
                        &mut Vec::new(),
                        self.debug_logs,
                        &mut exit_obs,
                    )
                })
                .and_then(|_| {
                    settle_block_contract_storage_budget(&mut draft, &self.vm_params, height)
                })
                .and_then(|_| draft.take_draft_delta());
            match outcome {
                Ok(delta) => {
                    // BUILD-TEST-PLAN T7 (§10.9): `before` values read before
                    // the delta settles (same law as `execute_tx`).
                    let writes = collect_writes(&delta.state, &self.disk);
                    self.disk.try_write(&delta.state)?;
                    receipt.success = true;
                    receipt.writes = writes;
                }
                Err(error) => return Err(error),
            }
            receipt.gas_buckets = self.take_meter();
            receipts.push(receipt);
        }
        Ok(receipts)
    }

    /// `env.block.height` / `env.block.author` from the chain, `chain.id`
    /// mainnet, consensus flags 0 (mainnet default profile).  Pinned.
    fn tx_env(&self, height: u64, author: Address, tx: &dyn Transaction) -> Env {
        let mut env = Env::default();
        env.chain.id = ChainId::MAINNET;
        // Mainnet consensus flags (diamond form on). A mainnet-id chain whose
        // diamond transfers never maintain the 0x10 owned lists contradicts
        // the profile it declares: `hacd_name_list` would read stale
        // ownership and diamond moves would leave no readable trace. Same
        // value `DirectedCtx` pins for wire-real type-3 txs.
        env.chain.consensus_flags = hacash_params::MAINNET_PARAMS.protocol.diamond_form_flag;
        env.block.height = height;
        env.block.author = author;
        env.tx = TxInfo {
            ty: tx.ty(),
            main: tx.main(),
            addrs: tx.addrs(),
            fee: tx.fee().clone(),
        };
        env
    }

    // ------------------------------------------------------------ env writes

    /// Run a genesis-style write block at the current height: no gas, no
    /// receipt, no block (the node analogue is `init_genesis_state`, which
    /// also skips the storage-budget lifecycle).  Pinned in PROGRESS/T6a.md.
    fn env_write_block(&mut self, write: impl FnOnce(&mut StateChunkRef) -> Rerr) -> Rerr {
        let root = self.read_view();
        let mut draft = StateChunkRef::block_draft_on(&root, self.height);
        write(&mut draft)?;
        let delta = draft.take_draft_delta()?;
        self.disk.try_write(&delta.state)
    }

    /// The `test.set_hac(who, amount)` primitive: overwrite the HAC subfield,
    /// keep sat/diamonds/assets.
    pub fn set_balance_hac(&mut self, addr: &Address, hac: Amount) -> Rerr {
        self.mutate_balance(addr, |balance| {
            balance.hacash = hac;
            Ok(())
        })
    }

    /// The `test.set_sat(who, value)` primitive: overwrite the satoshi
    /// subfield, keep the rest.
    pub fn set_balance_sat(&mut self, addr: &Address, sat: u64) -> Rerr {
        self.mutate_balance(addr, |balance| {
            balance.satoshi = field::SatoshiAuto::from_satoshi(&field::Satoshi::from(sat))?;
            Ok(())
        })
    }

    /// `test.set_asset(who, serial, amount)`: upsert the given serials into
    /// the address's asset list — per-serial merge, every other serial stays
    /// (WP2 F2.1).  The write goes through the production law
    /// (`Balance::asset_set`, the same primitive `asset_add`/`asset_sub`
    /// use): a zero amount removes the entry.
    pub fn set_balance_assets(&mut self, addr: &Address, assets: &[(u64, u64)]) -> Rerr {
        self.mutate_balance(addr, |balance| {
            for (serial, amount) in assets {
                balance.asset_set(field::AssetAmt {
                    serial: field::Fold64::from(*serial)?,
                    amount: field::Fold64::from(*amount)?,
                })?;
            }
            Ok(())
        })
    }

    /// `test.set_diamonds(who, [names])`: set the diamond holding to exactly
    /// `names` (WP2 F2.3, replacement semantics — shared with the state.json
    /// path through [`write_diamond_holdings`]).  Keeps the rest of the
    /// balance (hac / sat / assets).
    pub fn set_balance_diamonds(&mut self, addr: &Address, names: &[&str]) -> Rerr {
        let owned: Vec<field::DiamondName> = names
            .iter()
            .map(|name| field::DiamondName::from_readable(name.as_bytes()))
            .collect::<Ret<_>>()?;
        self.env_write_block(|draft| {
            let mut state = CoreState::wrap(draft);
            let balance = state.balance(addr)?.unwrap_or_default();
            let balance = write_diamond_holdings(&mut state, addr, &owned, balance)?;
            state.balance_set(addr, &balance.checked()?);
            Ok(())
        })
    }

    fn mutate_balance(
        &mut self,
        addr: &Address,
        change: impl FnOnce(&mut field::Balance) -> Rerr,
    ) -> Rerr {
        self.env_write_block(|draft| {
            let mut state = CoreState::wrap(draft);
            let mut balance = state.balance(addr)?.unwrap_or_default();
            change(&mut balance)?;
            state.balance_set(addr, &balance.checked()?);
            Ok(())
        })
    }

    /// `storage <name>|<address> <key> = <value>` and state.json `storage` entries: write one
    /// contract KV entry with full live credit (`unit × storage_live_max_blocks`,
    /// charge = current height).  Raw-state write, no gas, no receipt.
    pub fn set_contract_kv(&mut self, contract: &Address, key: Value, value: Value) -> Rerr {
        let height = self.height;
        let cap = SpaceCap::new(height);
        let periods = cap.storage_live_max_periods;
        self.set_contract_kv_with_periods(contract, key, value, periods)
    }

    /// Variant with an explicit rent period count (1 period = `SpaceCap::
    /// storage_period` blocks of live credit).  `set_contract_kv` is this with
    /// the maximal periods ("credit filled to the max", PLAN T6).
    pub fn set_contract_kv_with_periods(
        &mut self,
        contract: &Address,
        key: Value,
        value: Value,
        periods: u64,
    ) -> Rerr {
        self.write_contract_kv_raw(contract, key, value, periods, 0)
    }

    /// Hand-written raw-slot injection with an explicit credit split (T13
    /// nail): `live_periods` blocks of live credit plus `recover_periods`
    /// blocks of recover credit (1 period = `SpaceCap::storage_period`
    /// blocks).  `set_contract_kv[_with_periods]` are the live-only
    /// conveniences; `(0, recover_periods)` injects the recoverable state a
    /// real chain can only reach through an SEDIT whose live credit burnt
    /// out — a contract read (and the verdict read below) faults
    /// `StorageNotActive` on it.  Raw-state write: no gas, no receipt.
    pub fn write_contract_kv_raw(
        &mut self,
        contract: &Address,
        key: Value,
        value: Value,
        live_periods: u64,
        recover_periods: u64,
    ) -> Rerr {
        let height = self.height;
        self.env_write_block(|draft| {
            write_contract_kv_slot(
                draft,
                contract,
                &key,
                &value,
                height,
                live_periods,
                recover_periods,
            )
        })
    }

    /// The persistent-KV READ symmetric to [`Self::set_contract_kv`] (T12
    /// `test.storage`): decoded from the settled disk view at the current
    /// height through the vm's public read-only verdict
    /// ([`VMStateRead::contract_kv_verdict`] — the same slot-key derivation
    /// and settle-then-classify decision as the contract-side
    /// `VMState::sload`).  Pure read: no draft, no write, the raw slot bytes
    /// stay untouched (the rent decay stays lazy, exactly like the chain's
    /// own reads).  A missing slot and a slot whose rent settled to zero
    /// read the same ([`ContractKvRead::Absent`]), a live slot carries the
    /// value, and a recoverable slot (live credit burnt, recover credit
    /// left) is reported as [`ContractKvRead::Recoverable`] — what a
    /// contract read faults `StorageNotActive` on.
    pub fn get_contract_kv(&self, contract: &Address, key: &Value) -> Ret<ContractKvRead> {
        let view = self.read_view();
        let cap = SpaceCap::new(self.height);
        let verdict = VMStateRead::wrap(&view)
            .contract_kv_verdict(STOREGE_VALUE_BASE_SIZE, &cap, self.height, contract, key)
            .map_err(|e| sys::Error::fault(format!("contract kv read failed: {}", e)))?;
        Ok(match verdict {
            vm::ContractKvVerdict::Nil => ContractKvRead::Absent,
            vm::ContractKvVerdict::Active(v) => ContractKvRead::Active(v),
            vm::ContractKvVerdict::Recoverable(v) => ContractKvRead::Recoverable(v),
        })
    }

    /// Load a `.code` file: the bytes are a `ContractSto` encoding, written
    /// through `contract_set_sync_edition` (edition from `calc_edition()`),
    /// without a deploy transaction and without running Construct.
    pub fn load_contract_code(&mut self, address: &ContractAddress, code: &[u8]) -> Rerr {
        let (sto, used) = field::Decode::decode(code)
            .map_err(|e| sys::Error::fault(format!("contract .code decode failed: {}", e)))?;
        if used != code.len() {
            return sys::errf!("contract .code has {} trailing bytes", code.len() - used);
        }
        self.load_contract_sto(address, &sto)
    }

    pub fn load_contract_sto(&mut self, address: &ContractAddress, sto: &ContractSto) -> Rerr {
        self.env_write_block(|draft| {
            VMState::wrap(draft).contract_set_sync_edition(address, sto);
            Ok(())
        })
    }

    /// Read back a stored contract (deployed or `.code`-loaded).
    pub fn contract_sto(&self, address: &ContractAddress) -> Ret<Option<ContractSto>> {
        VMStateRead::wrap(&self.read_view())
            .contract(address)
            .map_err(|e| sys::Error::fault(format!("contract read failed: {}", e)))
    }
}

impl Default for SimChain {
    fn default() -> Self {
        Self::new().expect("standard sim services")
    }
}

// ============================================================================
// Block execution internals
// ============================================================================

/// One transaction on a writable block draft, mirroring
/// `StateExecSession::execute_tx` / `chain::apply::execute_block`: spawn the
/// tx child, execute through the production context, commit on success or
/// discard on failure.
/// Execute one tx on a draft. On failure the child is discarded (writes go
/// with it, node semantics) but its logs are handed back: the T6 runner
/// replays failing steps with instrumented asserts and must see the logs a
/// reverting transaction produced (`assert failure ... all logs of the failing step are printed`).
fn exec_tx_on_draft(
    services: &Arc<dyn ExecutionServices>,
    env: Env,
    draft: &mut StateChunkRef,
    tx: &TxRef,
    revert_logs: &mut Vec<LogEntry>,
    debug_logs: bool,
    exit_obs: &mut Option<vm::diag::ExitObservation>,
) -> Rerr {
    let child = draft.spawn_tx_child(tx.hash())?;
    let mut ctx = services.clone().create_context(env, child, tx.clone())?;
    // T7: `--debug` relaxation of the log value check (context method,
    // default off — every other caller keeps the production behavior).
    if debug_logs {
        ctx.as_mut().set_vm_log_relaxed(true);
    }
    let result = tx.execute(ctx.as_mut());
    // O3-A7 (plan §4.6/§9): the VM lives inside the Context — after the tx
    // returned (every vm_call / deferred phase put it back into the slot)
    // and BEFORE `release_chunk` destroys both. `vm_peek` returns None while
    // a call is still active and lazily creates a fresh VM when the failure
    // never reached one (precheck): that VM ran no entry, so `take` yields
    // None and it is dropped with the Context — harmless. The read is
    // consuming (once); a downcast miss degrades to "no observation" (I8),
    // never a panic. Only failures are read: successes must drop whatever a
    // swallowed revert left behind (plan §4.7).
    if result.is_err() {
        if let Some(vm) = ctx.vm_peek()
            && let Some(any) = vm.take_exit_observation()
            && let Ok(obs) = any.downcast::<vm::diag::ExitObservation>()
        {
            *exit_obs = Some(*obs);
        }
    }
    let child = ctx.release_chunk()?;
    match result {
        Ok(()) => child.commit_to_parent().map(|_| ()),
        Err(error) => {
            *revert_logs = child.block_logs();
            let _ = child.discard();
            Err(error)
        }
    }
}

fn collect_writes(mem: &base::MemKV, disk: &MemDiskDB) -> Vec<SimWrite> {
    let mut writes = Vec::new();
    mem.for_each(&mut |key: &[u8], value: Option<&[u8]>| {
        // BUILD-TEST-PLAN T7 (§10.9): the replaced value comes from the
        // settled disk BEFORE this delta lands (None = absent key). The
        // read is an exact-key lookup — no full-disk traversal.
        let before = disk.read(key).unwrap_or(None);
        writes.push(SimWrite {
            key: key.to_vec(),
            before,
            value: value.map(|v| v.to_vec()),
        });
    });
    writes.sort_by(|a, b| a.key.cmp(&b.key));
    writes
}

// ============================================================================
// Raw contract-KV layout (private in `vm`; reproduced + cross-checked)
// ============================================================================

/// `vm/src/state/state.rs encode_ctrt_kv_slot`: plain `tag 0x00 + addr + key`
/// while `addr||key <= 32` bytes, hashed `tag 0x01 + sha3(addr||key)` beyond.
fn encode_ctrt_kv_slot(cadr: &[u8], key: &[u8]) -> Vec<u8> {
    if cadr.len() + key.len() > field::Hash::SIZE {
        let mut stuff = Vec::with_capacity(cadr.len() + key.len());
        stuff.extend_from_slice(cadr);
        stuff.extend_from_slice(key);
        let mut out = Vec::with_capacity(1 + field::Hash::SIZE);
        out.push(0x01);
        out.extend_from_slice(&sys::calculate_hash(stuff));
        out
    } else {
        let mut out = Vec::with_capacity(1 + cadr.len() + key.len());
        out.push(0x00);
        out.extend_from_slice(cadr);
        out.extend_from_slice(key);
        out
    }
}

/// Write one contract KV slot exactly as `VMState::snew` would: live credit
/// `unit × live_periods × storage_period` blocks, recover credit
/// `unit × recover_periods × storage_period` blocks, charge at `height`.
/// The byte layout is cross-checked against a real SNEW execution in
/// `simchain_core::direct_storage_write_matches_real_snew`; the recoverable
/// shape (`live_periods = 0`) is exercised against the vm's public verdict
/// read in `simchain_core::recoverable_slot_tests`.
fn write_contract_kv_slot(
    layer: &mut dyn StateLayer,
    contract: &Address,
    key: &Value,
    value: &Value,
    height: u64,
    live_periods: u64,
    recover_periods: u64,
) -> Rerr {
    let key_bytes = key
        .extract_key_bytes()
        .map_err(|e| sys::Error::fault(format!("storage key invalid: {}", e)))?;
    let slot = encode_ctrt_kv_slot(contract.as_ref(), &key_bytes);
    // `numeric_state_key(KEY_CONTRACT_KV, ValueKey)` == prefix + raw slot bytes.
    let mut disk_key = Vec::with_capacity(1 + slot.len());
    disk_key.push(KEY_CONTRACT_KV);
    disk_key.extend_from_slice(&slot);

    let unit = value
        .can_get_size()
        .map_err(|e| sys::Error::fault(format!("storage value invalid: {}", e)))?
        as u64
        + STOREGE_VALUE_BASE_SIZE;
    let cap = SpaceCap::new(height);
    let credit = |periods: u64, what: &'static str| -> Ret<u64> {
        let blocks = periods
            .checked_mul(cap.storage_period)
            .ok_or_else(|| sys::Error::fault("storage rent blocks overflow"))?;
        unit.checked_mul(blocks)
            .filter(|credit| *credit <= u32::MAX as u64)
            .ok_or_else(|| sys::Error::fault(what))
    };
    let live_credit = credit(live_periods, "storage live credit overflow")?;
    let recover_credit = credit(recover_periods, "storage recover credit overflow")?;

    let mut out = Vec::with_capacity(5 + 4 + 4 + value.size());
    field::BlockHeight::from(height).encode_to(&mut out);
    field::Uint4::from(live_credit as u32).encode_to(&mut out);
    field::Uint4::from(recover_credit as u32).encode_to(&mut out);
    value.encode_to(&mut out);
    layer.set(&disk_key, out);
    Ok(())
}

/// One read of a persistent contract KV slot (T12 `test.storage`), classified
/// the way the contract-side read (`VMState::sload`) sees it.
#[derive(Debug, Clone, PartialEq)]
pub enum ContractKvRead {
    /// No slot on disk, or the rent settled to zero (fully expired) — the
    /// contract-side read returns Nil for both.
    Absent,
    /// Live credit remains: the value every contract `storage.get` sees.
    Active(Value),
    /// Live credit burnt, recover credit remains: a contract read faults
    /// `StorageNotActive` here; the bytes are still on disk.
    Recoverable(Value),
}

// ============================================================================
// state.json
// ============================================================================

/// Parsed state.json preamble.
#[derive(Clone, Debug, Default)]
pub struct SimStateSetup {
    pub height: u64,
    pub author: Address,
    pub balances: Vec<(Address, SimBalanceSetup)>,
    /// `asset_metas` registrations, applied before balances (production
    /// AssetCreate order: metadata precedes the issuer balance grant).
    pub asset_metas: Vec<field::AssetSmelt>,
    pub storage: Vec<(Address, Vec<(Value, Value)>)>,
}

/// One balances entry; omitted subfields mean zero (PLAN T6).
#[derive(Clone, Debug, Default)]
pub struct SimBalanceSetup {
    pub hac: Option<Amount>,
    pub sat: Option<u64>,
    pub diamonds: Vec<String>,
    pub assets: Vec<(u64, u64)>,
}

/// Resolve a state.json key: registered name first, then readable address.
/// Pinned: names win over addresses. The name table the CLI builds carries
/// both accounts and this run's deployed contract names (deploy addresses
/// are precomputed deterministically at plan time), so `balances` keys and
/// `asset_metas` issuers can name not-yet-deployed contracts.
fn resolve_state_key(key: &str, names: &HashMap<String, Address>, what: &str) -> Ret<Address> {
    if let Some(addr) = names.get(key) {
        return Ok(*addr);
    }
    Address::from_readable(key).map_err(|_| {
        sys::Error::fault(format!(
            "state.json {} '{}' is neither a registered name nor a readable address",
            what, key
        ))
    })
}

/// Parse a state.json document (strict: unknown fields are errors; every
/// error carries the offending line, `line N: ...`).
pub fn parse_state_json(json: &str, names: &HashMap<String, Address>) -> Ret<SimStateSetup> {
    let root =
        super::posjson::parse(json).map_err(|e| sys::Error::fault(format!("parse failed: {e}")))?;
    let root_obj = root
        .as_obj()
        .ok_or_else(|| sys::Error::fault(format!("line {}: root must be an object", root.line)))?;

    let mut setup = SimStateSetup {
        height: 0,
        author: Address::default(),
        balances: Vec::new(),
        asset_metas: Vec::new(),
        storage: Vec::new(),
    };
    for entry in root_obj {
        let field = entry.key.as_str();
        let value = &entry.val;
        let ferr = |msg: String| sys::Error::fault(format!("line {}: {}", entry.key_line, msg));
        match field {
            "height" => {
                setup.height = value
                    .as_u64()
                    .ok_or_else(|| ferr("height must be a non-negative integer".to_string()))?;
            }
            "author" => {
                // PLAN §value: a NAME from the `addr` map or a readable address —
                // resolved through the run's name table (names first, address
                // fallback), the same law as every other state.json key.
                let text = value.as_str().ok_or_else(|| {
                    ferr("author must be a name from addr or a readable address string".to_string())
                })?;
                setup.author =
                    resolve_state_key(text, names, "author").map_err(|e| ferr(format!("{e}")))?;
            }
            "balances" => {
                let obj = value
                    .as_obj()
                    .ok_or_else(|| ferr("balances must be an object".to_string()))?;
                for who in obj {
                    let addr = resolve_state_key(&who.key, names, "balances key")
                        .map_err(|e| sys::Error::fault(format!("line {}: {e}", who.key_line)))?;
                    setup.balances.push((addr, parse_balance_entry(who)?));
                }
            }
            "asset_metas" => {
                let obj = value
                    .as_obj()
                    .ok_or_else(|| ferr("asset_metas must be an object".to_string()))?;
                for meta in obj {
                    setup.asset_metas.push(parse_asset_meta_entry(meta, names)?);
                }
            }
            "storage" => {
                let obj = value
                    .as_obj()
                    .ok_or_else(|| ferr("storage must be an object".to_string()))?;
                for contract in obj {
                    let addr =
                        resolve_state_key(&contract.key, names, "storage key").map_err(|e| {
                            sys::Error::fault(format!("line {}: {e}", contract.key_line))
                        })?;
                    let list = contract.val.as_arr().ok_or_else(|| {
                        sys::Error::fault(format!(
                            "line {}: storage.{} entries must be an array",
                            contract.val.line, contract.key
                        ))
                    })?;
                    let mut parsed = Vec::with_capacity(list.len());
                    for item in list {
                        let item_obj = item.as_obj().ok_or_else(|| {
                            sys::Error::fault(format!(
                                "line {}: storage.{} entry must be an object",
                                item.line, contract.key
                            ))
                        })?;
                        let mut key_value = None;
                        let mut value_value = None;
                        for kv in item_obj {
                            match kv.key.as_str() {
                                "key" => {
                                    key_value = Some(parse_fitsh_literal(
                                        kv.val.as_str().ok_or_else(|| {
                                            sys::Error::fault(format!(
                                                "line {}: storage key must be a string",
                                                kv.val.line
                                            ))
                                        })?,
                                    )?)
                                }
                                "value" => {
                                    value_value = Some(parse_fitsh_literal(
                                        kv.val.as_str().ok_or_else(|| {
                                            sys::Error::fault(format!(
                                                "line {}: storage value must be a string",
                                                kv.val.line
                                            ))
                                        })?,
                                    )?)
                                }
                                other => {
                                    return sys::errf!(
                                        "line {}: storage entry unknown field '{}'",
                                        kv.key_line,
                                        other
                                    );
                                }
                            }
                        }
                        let key_value = key_value.ok_or_else(|| {
                            sys::Error::fault(format!(
                                "line {}: storage entry missing 'key'",
                                item.line
                            ))
                        })?;
                        let value_value = value_value.ok_or_else(|| {
                            sys::Error::fault(format!(
                                "line {}: storage entry missing 'value'",
                                item.line
                            ))
                        })?;
                        parsed.push((key_value, value_value));
                    }
                    setup.storage.push((addr, parsed));
                }
            }
            // TESTRT WP-R4 (REFACTOR-LIST §4.6, PLAN §value unified field): the
            // world-layer `addr` base is consumed through the RESOLVED name
            // map (the CLI builds it before the chain), never through this
            // text — the chain builder skips it unread, so both tracks accept
            // addr-bearing state.json byte-for-byte identically. (The old
            // `names` spelling is retired; unknown here too.)
            "addr" => {}
            // PLAN §value (B2): the CLI-side const override layer — the chain
            // applies values through the compile, so it skips this unread
            // (both parsers accept the same documents).
            "const" => {}
            other => {
                if other == "names" {
                    return sys::errf!(
                        "line {}: unknown top-level field 'names' — the world layer was \
                         UNIFIED into 'addr' (PLAN §value); rename the field",
                        entry.key_line
                    );
                }
                return sys::errf!(
                    "line {}: unknown top-level field '{}' \
                     (supported: height / author / balances / asset_metas / storage / addr / const)",
                    entry.key_line,
                    other
                );
            }
        }
    }
    Ok(setup)
}

fn parse_balance_entry(who: &super::posjson::Entry) -> Ret<SimBalanceSetup> {
    let obj = who.val.as_obj().ok_or_else(|| {
        sys::Error::fault(format!(
            "line {}: balances.'{}' must be an object",
            who.val.line, who.key
        ))
    })?;
    let mut setup = SimBalanceSetup::default();
    for field in obj {
        let value = &field.val;
        let ferr = |msg: String| sys::Error::fault(format!("line {}: {}", field.key_line, msg));
        match field.key.as_str() {
            "hac" => {
                let text = value.as_str().ok_or_else(|| {
                    ferr(format!(
                        "balances.'{}'.hac must be an amount string",
                        who.key
                    ))
                })?;
                setup.hac = Some(
                    Amount::from(text).map_err(|e| ferr(format!("hac '{text}' invalid: {e}")))?,
                );
            }
            "sat" => {
                setup.sat = Some(value.as_u64().ok_or_else(|| {
                    ferr(format!(
                        "balances.'{}'.sat must be a non-negative integer",
                        who.key
                    ))
                })?);
            }
            "diamonds" => {
                let list = value.as_arr().ok_or_else(|| {
                    ferr(format!("balances.'{}'.diamonds must be an array", who.key))
                })?;
                for name in list {
                    setup.diamonds.push(
                        name.as_str()
                            .ok_or_else(|| {
                                sys::Error::fault(format!(
                                    "line {}: diamond names must be strings",
                                    name.line
                                ))
                            })?
                            .to_string(),
                    );
                }
            }
            "assets" => {
                let list = value.as_arr().ok_or_else(|| {
                    ferr(format!("balances.'{}'.assets must be an array", who.key))
                })?;
                for asset in list {
                    let asset_obj = asset.as_obj().ok_or_else(|| {
                        sys::Error::fault(format!(
                            "line {}: balances.'{}'.assets entries must be objects",
                            asset.line, who.key
                        ))
                    })?;
                    let mut serial = None;
                    let mut amount = None;
                    for kv in asset_obj {
                        match kv.key.as_str() {
                            "serial" => {
                                serial = Some(kv.val.as_u64().ok_or_else(|| {
                                    sys::Error::fault(format!(
                                        "line {}: asset serial must be a non-negative integer",
                                        kv.val.line
                                    ))
                                })?)
                            }
                            "amount" => {
                                amount = Some(kv.val.as_u64().ok_or_else(|| {
                                    sys::Error::fault(format!(
                                        "line {}: asset amount must be a non-negative integer",
                                        kv.val.line
                                    ))
                                })?)
                            }
                            other => {
                                return sys::errf!(
                                    "line {}: unknown field '{}' in balances.'{}'.assets",
                                    kv.key_line,
                                    other,
                                    who.key
                                );
                            }
                        }
                    }
                    let serial = serial.ok_or_else(|| {
                        sys::Error::fault(format!(
                            "line {}: balances.'{}'.assets entry missing integer serial",
                            asset.line, who.key
                        ))
                    })?;
                    let amount = amount.ok_or_else(|| {
                        sys::Error::fault(format!(
                            "line {}: balances.'{}'.assets entry missing amount",
                            asset.line, who.key
                        ))
                    })?;
                    setup.assets.push((serial, amount));
                }
            }
            other => {
                return sys::errf!(
                    "line {}: unknown field '{}' in balances.'{}' \
                     (supported: hac / sat / diamonds / assets)",
                    field.key_line,
                    other,
                    who.key
                );
            }
        }
    }
    Ok(setup)
}

/// Parse one `asset_metas` entry (`"<serial>": { issuer, cap, decimals,
/// ticket?, name? }`). Validation mirrors the production AssetCreate
/// invariants that are height- and policy-independent; the mainnet
/// min-serial / issuance pacing and the protocol fee are deliberately NOT
/// enforced (test genesis registers arbitrary serials, e.g. LP tokens).
fn parse_asset_meta_entry(
    meta: &super::posjson::Entry,
    names: &HashMap<String, Address>,
) -> Ret<field::AssetSmelt> {
    let serial_text = &meta.key;
    let err = |line: usize, msg: String| {
        sys::Error::fault(format!("line {line}: asset_metas.{serial_text}: {msg}"))
    };
    // Canonical decimal serial key (no leading zeros unless "0").
    let serial = if !serial_text.is_empty()
        && serial_text.bytes().all(|b| b.is_ascii_digit())
        && (serial_text.len() == 1 || !serial_text.starts_with('0'))
    {
        serial_text
            .parse::<u64>()
            .map_err(|_| err(meta.key_line, "serial does not fit u64".to_string()))?
    } else {
        return Err(err(
            meta.key_line,
            format!("key '{serial_text}' is not a canonical decimal serial"),
        ));
    };
    let obj = meta.val.as_obj().ok_or_else(|| {
        err(
            meta.val.line,
            format!("entry for serial {serial} must be an object"),
        )
    })?;
    let mut issuer_text: Option<&str> = None;
    let mut cap: Option<u64> = None;
    let mut decimals: Option<u8> = None;
    let mut ticket: Option<String> = None;
    let mut name: Option<String> = None;
    for kv in obj {
        let kerr = |msg: String| err(kv.key_line, msg);
        match kv.key.as_str() {
            "issuer" => {
                issuer_text = Some(kv.val.as_str().ok_or_else(|| {
                    kerr(
                        "issuer must be a string (account or contract name, or readable address)"
                            .to_string(),
                    )
                })?);
            }
            "cap" => {
                let text = match &kv.val.value {
                    super::posjson::PValue::Str(s) => s.clone(),
                    _ => kv.val.as_u64().map(|n| n.to_string()).ok_or_else(|| {
                        kerr("cap must be a non-negative integer or decimal string".to_string())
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
                    .ok_or_else(|| kerr("decimals must be a non-negative integer".to_string()))?;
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
    let issuer_text =
        issuer_text.ok_or_else(|| err(meta.val.line, "missing 'issuer'".to_string()))?;
    let issuer = resolve_state_key(issuer_text, names, "asset_metas issuer")
        .map_err(|e| err(kv_line_of(obj, "issuer"), format!("{e}")))?;
    let cap = cap.ok_or_else(|| err(meta.val.line, "missing 'cap'".to_string()))?;
    let decimals = decimals.ok_or_else(|| err(meta.val.line, "missing 'decimals'".to_string()))?;
    // Production AssetCreate invariants.
    if serial == 0 {
        return Err(err(meta.key_line, "serial cannot be zero".to_string()));
    }
    if cap == 0 {
        return Err(err(
            kv_line_of(obj, "cap"),
            "supply must be greater than zero".to_string(),
        ));
    }
    if !issuer.is_supported() {
        return Err(err(
            kv_line_of(obj, "issuer"),
            format!(
                "issuer address version {} is not supported",
                issuer.version()
            ),
        ));
    }
    if issuer.is_privkey_unknown() {
        return Err(err(
            kv_line_of(obj, "issuer"),
            format!(
                "issuer cannot be a system address with unknown private key ({})",
                issuer.to_readable()
            ),
        ));
    }
    let ticket = ticket.unwrap_or_else(|| "TEST".to_string());
    if ticket.is_empty() || ticket.len() > 10 {
        return Err(err(
            kv_line_of(obj, "ticket"),
            "ticket length must be 1 ~ 10".to_string(),
        ));
    }
    if !sys::check_readable_string(ticket.as_bytes()) {
        return Err(err(
            kv_line_of(obj, "ticket"),
            "ticket must be ascii2 readable string".to_string(),
        ));
    }
    let name = name.unwrap_or_else(|| format!("asset {serial}"));
    if name.is_empty() || name.len() > 32 {
        return Err(err(
            kv_line_of(obj, "name"),
            "name length must be 1 ~ 32".to_string(),
        ));
    }
    if !sys::check_readable_string(name.as_bytes()) {
        return Err(err(
            kv_line_of(obj, "name"),
            "name must be ascii2 readable string".to_string(),
        ));
    }
    Ok(field::AssetSmelt {
        serial: field::Fold64::from(serial)?,
        supply: field::Fold64::from(cap)?,
        decimal: field::Uint1::from(decimals),
        issuer,
        ticket: field::BytesW1::from(ticket.into_bytes())?,
        name: field::BytesW1::from(name.into_bytes())?,
    })
}

/// Line of the entry with this key (value line), for pinpointing which
/// sub-field a production-mirror violation came from.
fn kv_line_of(obj: &[super::posjson::Entry], key: &str) -> usize {
    super::posjson::Entry::find(obj, key)
        .map(|e| e.val.line)
        .unwrap_or(0)
}

/// Write one state.json asset_metas entry: the production AssetCreate
/// metadata transition (`CoreState::asset_set`) — same disk key
/// (`0x11 || fold64(serial)`) and wire encoding, no fee, no mint totals.
fn write_setup_asset_meta(layer: &mut dyn StateLayer, smelt: &field::AssetSmelt) -> Rerr {
    let mut state = CoreState::wrap(layer);
    if state.asset(&smelt.serial)?.is_some() {
        return sys::errf!("Asset serial {} already exists", smelt.serial.uint());
    }
    state.asset_set(&smelt.serial, smelt);
    Ok(())
}

/// Write one state.json balance entry: the whole Balance is built from the
/// given subfields (omitted ones are zero — PLAN T6), plus diamond records
/// and the owned list when `diamonds` is present.
fn write_setup_balance(
    layer: &mut dyn StateLayer,
    addr: &Address,
    setup: &SimBalanceSetup,
) -> Rerr {
    let mut state = CoreState::wrap(layer);
    let mut balance = field::Balance {
        hacash: setup.hac.clone().unwrap_or_default(),
        ..Default::default()
    };
    if let Some(sat) = setup.sat {
        balance.satoshi = field::SatoshiAuto::from_satoshi(&field::Satoshi::from(sat))?;
    }
    if !setup.assets.is_empty() {
        let mut list = field::AssetAmtW1::default();
        for (serial, amount) in &setup.assets {
            list.push(field::AssetAmt {
                serial: field::Fold64::from(*serial)?,
                amount: field::Fold64::from(*amount)?,
            })?;
        }
        balance.assets = list;
    }
    if !setup.diamonds.is_empty() {
        let names = setup
            .diamonds
            .iter()
            .map(|name| field::DiamondName::from_readable(name.as_bytes()))
            .collect::<Ret<Vec<_>>>()?;
        balance = write_diamond_holdings(&mut state, addr, &names, balance)?;
    }
    state.balance_set(addr, &balance.checked()?);
    Ok(())
}

/// Diamond-holdings write shared by the state.json setup and
/// `test.set_diamonds` (WP2 F2.3).  Replacement semantics:
///
/// - the owned form is rebuilt fresh (never appended to — the old append law
///   left stale entries and a count diverging from the form);
/// - previously held names dropped by this write are recycled: their
///   per-name record moves to the blackhole address (the on-chain recycle
///   target), so ownership checks against the old holder fail while the
///   record itself survives;
/// - every assigned name keeps its existing record fields beyond
///   status/address (engraving history — the law `hacd_move_one_diamond`
///   applies on-chain); the smelt record (`KEY_DIAMOND_SMELT`) is never
///   touched;
/// - `balance.diamond` is rewritten to the form length (count == form).
///
/// The caller owns the rest of the balance and the final `balance_set`.
fn write_diamond_holdings(
    state: &mut CoreState<'_>,
    addr: &Address,
    names: &[field::DiamondName],
    mut balance: field::Balance,
) -> Ret<field::Balance> {
    // Release every previously held name this write drops.
    if let Some(prior) = state.diamond_owned(addr)? {
        for prior_name in prior.names.as_ref().chunks_exact(field::DiamondName::SIZE) {
            let name = field::DiamondName::from(
                prior_name.try_into().expect("diamond name has fixed width"),
            );
            if names.contains(&name) {
                continue;
            }
            if let Some(mut sto) = state.diamond(&name)? {
                sto.address = base::BLACKHOLE_ADDR;
                state.diamond_set(&name, &sto);
            }
        }
    }
    // Fresh owned form; assignment preserves existing record history.
    let mut form = field::DiamondOwnedForm::default();
    for name in names {
        let sto = match state.diamond(name)? {
            Some(existing) => field::DiamondSto {
                status: base::DIAMOND_STATUS_NORMAL,
                address: *addr,
                ..existing
            },
            None => field::DiamondSto {
                status: base::DIAMOND_STATUS_NORMAL,
                address: *addr,
                ..Default::default()
            },
        };
        state.diamond_set(name, &sto);
        form.push_one(name)?;
    }
    if names.is_empty() {
        state.diamond_owned_del(addr);
    } else {
        state.diamond_owned_set(addr, &form);
    }
    balance.diamond =
        field::DiamondNumberAuto::from_diamond(&field::DiamondNumber::from(names.len() as u32));
    Ok(balance)
}

// ============================================================================
// fitsh literals (--args / storage key-value)
// ============================================================================

/// Parse one `--args`-style fitsh literal: decimal integer (`u64`, then
/// `u128`), `0x` hex bytes, or a readable address.  Pinned in PROGRESS/T6a.md.
pub fn parse_fitsh_literal(text: &str) -> Ret<Value> {
    let text = text.trim();
    if let Some(hexpart) = text.strip_prefix("0x") {
        let bytes = hex::decode(hexpart)
            .map_err(|_| sys::Error::fault(format!("literal '{}' has invalid hex", text)))?;
        return Ok(Value::Bytes(bytes));
    }
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(v) = text.parse::<u64>() {
            return Ok(Value::U64(v));
        }
        if let Ok(v) = text.parse::<u128>() {
            return Ok(Value::U128(v));
        }
        return sys::errf!("literal '{}' is too large for u128", text);
    }
    if let Ok(addr) = Address::from_readable(text) {
        return Ok(Value::Address(addr));
    }
    sys::errf!(
        "literal '{}' is not an integer, 0x-bytes or readable address",
        text
    )
}

// ============================================================================
// PLAN §value (B2) — the unified state.json surface chain-side
// ============================================================================

#[cfg(test)]
mod b2_state_unification_tests {
    use super::*;

    /// `author` may be a NAME from the `addr` map — resolved through
    /// `resolve_state_key` (names first, readable address fallback).
    #[test]
    fn author_resolves_through_the_addr_map() {
        let names: HashMap<String, Address> = [(
            "vault".to_string(),
            Address::from_readable("1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9").unwrap(),
        )]
        .into_iter()
        .collect();
        let json = r#"{
  "author": "vault",
  "addr": { "vault": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9" }
}"#;
        let setup = parse_state_json(json, &names).expect("author by name resolves");
        assert_eq!(
            setup.author.to_readable(),
            "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9"
        );
        // The readable-address form still works (the fallback rung).
        let setup = parse_state_json(
            r#"{ "author": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9" }"#,
            &HashMap::new(),
        )
        .expect("author as address resolves");
        assert_eq!(
            setup.author.to_readable(),
            "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9"
        );
    }

    /// Both parsers stay in agreement: `addr` / `const` are accepted
    /// (skipped unread chain-side) and the retired `names` spelling is a
    /// directed unknown-field error here too.
    #[test]
    fn addr_and_const_skipped_names_retired() {
        let names: HashMap<String, Address> = HashMap::new();
        let json = r#"{
  "addr": { "x": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9" },
  "const": { "K": "0x01" }
}"#;
        parse_state_json(json, &names).expect("addr/const documents accepted");
        let err = parse_state_json(
            r#"{ "names": { "x": "1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9" } }"#,
            &names,
        )
        .unwrap_err();
        assert!(err.to_string().contains("'names'"), "{err}");
        assert!(err.to_string().contains("addr"), "{err}");
    }
}

// ============================================================================
// WP2 F2.1 / F2.3 — prelude setter semantics
// ============================================================================

#[cfg(test)]
mod setter_semantics_tests {
    //! FIX-PLAN WP2 laws for the balance setters:
    //!
    //! F2.1 — `set_balance_assets` upserts per serial (other serials stay),
    //! following the production `asset_add`/`asset_sub` law through
    //! `Balance::asset_set` (zero removes the entry).
    //!
    //! F2.3 — `set_balance_diamonds` REPLACES the holding: fresh owned form,
    //! removed names released to the blackhole (the on-chain recycle target),
    //! `balance.diamond` == form length, per-name record history and the
    //! smelt record preserved, and the same helper backs the state.json path.

    use super::*;
    use base::{BLACKHOLE_ADDR, DIAMOND_STATUS_NORMAL};
    use field::{
        BlockHeight, DiamondName, DiamondNumber, DiamondSmelt, DiamondSto, Fold64, Inscripts,
    };

    fn holder(seed: u8) -> Address {
        // Privakey-version addresses (decode-validate otherwise the state
        // reader refuses to decode records containing them).
        let mut bytes = [0u8; Address::SIZE];
        bytes[0] = Address::VERSION_PRIVAKEY;
        bytes[1] = seed;
        Address::from(bytes)
    }

    fn dia(text: &str) -> DiamondName {
        DiamondName::from_readable(text.as_bytes()).unwrap()
    }

    fn readable(n: &DiamondName) -> String {
        String::from_utf8_lossy(n.as_ref()).into_owned()
    }

    fn balance_of(chain: &SimChain, addr: &Address) -> field::Balance {
        chain.balance(addr).unwrap().unwrap_or_default()
    }

    fn owned_names(chain: &SimChain, addr: &Address) -> Vec<String> {
        let view = chain.read_view();
        CoreStateRead::wrap(&view)
            .diamond_owned(addr)
            .unwrap()
            .map(|form| {
                form.names
                    .as_ref()
                    .chunks_exact(DiamondName::SIZE)
                    .map(|chunk| readable(&DiamondName::from(chunk.try_into().unwrap())))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn sto_of(chain: &SimChain, text: &str) -> Option<DiamondSto> {
        let view = chain.read_view();
        CoreStateRead::wrap(&view).diamond(&dia(text)).unwrap()
    }

    fn smelt_of(chain: &SimChain, text: &str) -> Option<DiamondSmelt> {
        let view = chain.read_view();
        CoreStateRead::wrap(&view)
            .diamond_smelt(&dia(text))
            .unwrap()
    }

    /// Seed one diamond with non-default record history (engraved height)
    /// plus a smelt record, as a real mint/inscription would.
    fn seed_diamond_history(chain: &mut SimChain, owner: &Address, text: &str) {
        chain
            .env_write_block(|draft| {
                let mut state = CoreState::wrap(draft);
                state.diamond_set(
                    &dia(text),
                    &DiamondSto {
                        status: DIAMOND_STATUS_NORMAL,
                        address: *owner,
                        prev_engraved_height: BlockHeight::from(7u64),
                        inscripts: Inscripts::default(),
                    },
                );
                state.diamond_smelt_set(
                    &dia(text),
                    &DiamondSmelt {
                        diamond: dia(text),
                        number: DiamondNumber::from(777u32),
                        born_height: BlockHeight::from(7u64),
                        born_hash: Hash::from([9u8; 32]),
                        prev_hash: Hash::default(),
                        miner_address: *owner,
                        bid_fee: Amount::mei(1),
                        nonce: field::Fixed8::from([1u8; 8]),
                        average_bid_burn: field::Uint2::from(10u16),
                        life_gene: Hash::from([8u8; 32]),
                    },
                );
                Ok(())
            })
            .unwrap();
    }

    // ---------------------------------------------------------------- F2.1

    /// Setting a second serial must keep the first.  Regression: the setter
    /// used to replace the whole list, so the cpmm double-reserve prelude
    /// (serial 11 then serial 12) silently lost serial 11.
    #[test]
    fn set_assets_upserts_per_serial() {
        let mut chain = SimChain::new().unwrap();
        let a = holder(0x11);
        chain.set_balance_assets(&a, &[(11, 10)]).unwrap();
        chain.set_balance_assets(&a, &[(12, 20)]).unwrap();
        let bal = balance_of(&chain, &a);
        assert_eq!(
            bal.asset(Fold64::from(11).unwrap()).unwrap().amount,
            Fold64::from(10).unwrap(),
            "serial 11 must survive the serial-12 write"
        );
        assert_eq!(
            bal.asset(Fold64::from(12).unwrap()).unwrap().amount,
            Fold64::from(20).unwrap()
        );
    }

    /// Zero removes the entry (production `Balance::asset_set` law) and the
    /// removal keeps every other serial; hac/sat are never touched.
    #[test]
    fn set_assets_zero_removes_and_keeps_others() {
        let mut chain = SimChain::new().unwrap();
        let a = holder(0x12);
        chain.set_balance_hac(&a, Amount::mei(5)).unwrap();
        chain.set_balance_assets(&a, &[(11, 10), (12, 20)]).unwrap();
        chain.set_balance_assets(&a, &[(11, 0)]).unwrap();
        let bal = balance_of(&chain, &a);
        assert!(
            bal.asset(Fold64::from(11).unwrap()).is_none(),
            "zero write must remove the serial"
        );
        assert_eq!(
            bal.asset(Fold64::from(12).unwrap()).unwrap().amount,
            Fold64::from(20).unwrap()
        );
        assert_eq!(bal.hacash, Amount::mei(5), "asset writes keep hac");
    }

    /// Upsert on one address must not leak into another address.
    #[test]
    fn set_assets_are_per_address() {
        let mut chain = SimChain::new().unwrap();
        let a = holder(0x13);
        let b = holder(0x14);
        chain.set_balance_assets(&a, &[(11, 10)]).unwrap();
        chain.set_balance_assets(&b, &[(11, 99)]).unwrap();
        assert_eq!(
            balance_of(&chain, &a)
                .asset(Fold64::from(11).unwrap())
                .unwrap()
                .amount,
            Fold64::from(10).unwrap()
        );
        assert_eq!(
            balance_of(&chain, &b)
                .asset(Fold64::from(11).unwrap())
                .unwrap()
                .amount,
            Fold64::from(99).unwrap()
        );
    }

    /// The state.json path (`write_setup_balance`) and the setter share the
    /// same asset-writing law: a setup list is the address's full asset
    /// list, byte-equal to what an equivalent setter sequence produces.
    #[test]
    fn state_json_assets_and_setter_agree() {
        let setup = SimStateSetup {
            balances: vec![(
                holder(0x15),
                SimBalanceSetup {
                    diamonds: Vec::new(),
                    assets: vec![(11, 10), (12, 20)],
                    hac: Some(Amount::mei(1)),
                    sat: None,
                },
            )],
            ..Default::default()
        };
        let mut via_setup = SimChain::new().unwrap();
        via_setup.apply_state_setup(&setup).unwrap();

        let mut via_setter = SimChain::new().unwrap();
        let a = holder(0x15);
        via_setter.set_balance_hac(&a, Amount::mei(1)).unwrap();
        via_setter
            .set_balance_assets(&a, &[(11, 10), (12, 20)])
            .unwrap();

        let key = base::numeric_state_key(0x0b, &a);
        assert_eq!(
            via_setup.state_get(&key).unwrap(),
            via_setter.state_get(&key).unwrap(),
            "state.json balance bytes must equal the setter-produced balance"
        );
    }

    // ---------------------------------------------------------------- F2.3

    /// The plan's mandated case: two diamonds then one diamond.  The owned
    /// list must be exactly the last write (the old append law left three
    /// entries against a count of one).
    #[test]
    fn set_diamonds_replaces_prior_holdings() {
        let mut chain = SimChain::new().unwrap();
        let a = holder(0x21);
        chain
            .set_balance_diamonds(&a, &["WTYUIA", "MEKBSZ"])
            .unwrap();
        chain.set_balance_diamonds(&a, &["HAVXSN"]).unwrap();
        assert_eq!(owned_names(&chain, &a), vec!["HAVXSN".to_string()]);
        let bal = balance_of(&chain, &a);
        let count = bal.diamond.uint();
        assert_eq!(
            count as usize,
            owned_names(&chain, &a).len(),
            "balance.diamond must equal the owned form length"
        );
    }

    /// A diamond dropped by a later write is released: its record no longer
    /// points at the holder (it is recycled to the blackhole, the on-chain
    /// recycle target), so an ownership check for the old holder fails.
    #[test]
    fn set_diamonds_releases_removed_names() {
        let mut chain = SimChain::new().unwrap();
        let a = holder(0x22);
        chain
            .set_balance_diamonds(&a, &["WTYUIA", "MEKBSZ"])
            .unwrap();
        chain.set_balance_diamonds(&a, &["HAVXSN"]).unwrap();
        let wtyuia = sto_of(&chain, "WTYUIA").expect("released diamond keeps its record");
        assert_ne!(
            wtyuia.address, a,
            "the removed diamond must not still point at the old holder"
        );
        assert_eq!(wtyuia.address, BLACKHOLE_ADDR);
        // The kept diamond keeps pointing at the holder.
        assert_eq!(sto_of(&chain, "HAVXSN").unwrap().address, a);
    }

    /// Re-assigning or dropping a diamond must not wipe its record history
    /// (engraving) or its smelt record.
    #[test]
    fn set_diamonds_preserve_history_and_smelt() {
        let mut chain = SimChain::new().unwrap();
        let a = holder(0x23);
        let b = holder(0x24);
        seed_diamond_history(&mut chain, &b, "WTYUIA");
        let smelt_before = smelt_of(&chain, "WTYUIA").unwrap();

        // Assign the pre-existing diamond to a fresh holder.
        chain.set_balance_diamonds(&a, &["WTYUIA"]).unwrap();
        let sto = sto_of(&chain, "WTYUIA").unwrap();
        assert_eq!(sto.address, a, "assignment must move ownership");
        assert_eq!(
            sto.prev_engraved_height,
            BlockHeight::from(7u64),
            "engraving history must survive the assignment"
        );
        assert_eq!(
            smelt_of(&chain, "WTYUIA"),
            Some(smelt_before.clone()),
            "the smelt record must be untouched"
        );

        // Dropping it again must also keep the history (recycle, not wipe).
        chain.set_balance_diamonds(&a, &["MEKBSZ"]).unwrap();
        let sto = sto_of(&chain, "WTYUIA").unwrap();
        assert_eq!(sto.address, BLACKHOLE_ADDR);
        assert_eq!(sto.prev_engraved_height, BlockHeight::from(7u64));
        assert_eq!(smelt_of(&chain, "WTYUIA"), Some(smelt_before));
    }

    /// Diamond writes leave the rest of the balance (hac/sat/assets) and
    /// re-set the diamond count to the form length even when shrinking.
    #[test]
    fn set_diamonds_keeps_rest_of_balance_and_count() {
        let mut chain = SimChain::new().unwrap();
        let a = holder(0x25);
        chain.set_balance_hac(&a, Amount::mei(3)).unwrap();
        chain.set_balance_sat(&a, 77).unwrap();
        chain.set_balance_assets(&a, &[(11, 10)]).unwrap();
        chain
            .set_balance_diamonds(&a, &["WTYUIA", "MEKBSZ"])
            .unwrap();
        chain.set_balance_diamonds(&a, &["HAVXSN"]).unwrap();
        let bal = balance_of(&chain, &a);
        assert_eq!(bal.hacash, Amount::mei(3));
        assert_eq!(bal.satoshi.to_satoshi().uint(), 77);
        assert_eq!(
            bal.asset(Fold64::from(11).unwrap()).unwrap().amount,
            Fold64::from(10).unwrap()
        );
        let count = bal.diamond.uint();
        assert_eq!(count, 1, "count must follow the replacement form");
        assert_eq!(owned_names(&chain, &a).len(), 1);
    }

    /// An empty replacement releases everything: no owned record, count 0.
    #[test]
    fn set_diamonds_empty_releases_all() {
        let mut chain = SimChain::new().unwrap();
        let a = holder(0x26);
        chain.set_balance_diamonds(&a, &["WTYUIA"]).unwrap();
        chain.set_balance_diamonds(&a, &[]).unwrap();
        assert!(
            owned_names(&chain, &a).is_empty(),
            "owned record must be gone"
        );
        let view = chain.read_view();
        assert!(
            CoreStateRead::wrap(&view)
                .diamond_owned(&a)
                .unwrap()
                .is_none(),
            "the owned form record itself must be deleted"
        );
        assert_eq!(balance_of(&chain, &a).diamond.uint(), 0);
        assert_eq!(sto_of(&chain, "WTYUIA").unwrap().address, BLACKHOLE_ADDR);
    }

    /// The state.json path shares the diamond implementation: a two-diamond
    /// setup followed by a one-diamond setter write leaves exactly the same
    /// state as setter-only writes (byte-equal balance + owned form).
    #[test]
    fn state_json_diamonds_and_setter_agree() {
        let a = holder(0x27);
        let setup = SimStateSetup {
            balances: vec![(
                a,
                SimBalanceSetup {
                    diamonds: vec!["WTYUIA".to_string(), "MEKBSZ".to_string()],
                    assets: Vec::new(),
                    hac: Some(Amount::mei(2)),
                    sat: None,
                },
            )],
            ..Default::default()
        };
        let mut chain = SimChain::new().unwrap();
        chain.apply_state_setup(&setup).unwrap();
        // Replacement through the setter (the shared law).
        chain.set_balance_diamonds(&a, &["HAVXSN"]).unwrap();

        // The same world via setter-only writes.
        let mut ref_chain = SimChain::new().unwrap();
        ref_chain.set_balance_hac(&a, Amount::mei(2)).unwrap();
        ref_chain
            .set_balance_diamonds(&a, &["WTYUIA", "MEKBSZ"])
            .unwrap();
        ref_chain.set_balance_diamonds(&a, &["HAVXSN"]).unwrap();

        let bal_key = base::numeric_state_key(0x0b, &a);
        let owned_key = base::numeric_state_key(0x10, &a);
        assert_eq!(
            chain.state_get(&bal_key).unwrap(),
            ref_chain.state_get(&bal_key).unwrap(),
            "balance bytes must agree across the two paths"
        );
        assert_eq!(
            chain.state_get(&owned_key).unwrap(),
            ref_chain.state_get(&owned_key).unwrap(),
            "owned-form bytes must agree across the two paths"
        );
    }
}

#[cfg(test)]
mod metered_vm_tests {
    //! WP2 F2.13: the metered assigner must not silently fall back.

    use super::*;

    /// F2.13 (part 1): with no thread-local VM source / meter installed
    /// (a dedicated thread has none — the pair is thread-local), the
    /// metered assigner panics with the diagnosis instead of returning an
    /// `EmptyVm` wrapped in a throwaway meter (the old fallback executed
    /// nothing and reported success with zero gas).
    #[test]
    fn metered_vm_assign_without_thread_local_panics() {
        let joined = std::thread::spawn(|| {
            let reg = metered_registry(&hacash_params::MAINNET_PARAMS).expect("metered registry");
            let _ignored: Box<dyn base::Vm> = metered_vm_assign(&reg, 0);
        });
        let res = joined.join();
        let err = res.expect_err("the assigner must panic without an installed pair");
        let msg = err
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| err.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default();
        assert!(
            msg.contains("no thread-local VM source installed"),
            "panic must carry the diagnosis: {msg}"
        );
    }
}

// ============================================================================
// O3 exit-observation tests (plan §6 O3, WIRING-SPEC §1.7)
// ============================================================================

#[cfg(test)]
mod exit_obs_tests {
    //! O3 acceptance (plan §6 O3, WIRING-SPEC §1.7): the receipt of a failed
    //! transaction carries the structured exit observation — through BOTH
    //! wrapper layers (the level is installed by the metered assigner on the
    //! inner VM, the read goes through `GasMeteredVm`'s forwarded
    //! `take_exit_observation`: the plan §9 "missing forward" tripwire) — successes
    //! never carry one, the level boundary holds (Off = nothing at all,
    //! Full = observation + entry chain + frames), and the block-execution VM
    //! assigner stays Off (I7).

    use super::*;
    use protocol::action_std::AstSelect;
    use vm::action::{
        ContractDeploy, ContractMainCall, contract_deploy_charge_bytes, contract_protocol_cost_min,
    };
    use vm::diag::{ExitKind, TrapKind};

    /// One contract carrying every trap shape the five classes need plus the
    /// success pair for the swallowed-revert test (the fitshc t7 template —
    /// simcore cannot depend on fitshc, WIRING-SPEC §1.7).
    fn obs_contract() -> String {
        r#"
pragma fitsh 1.0.0
contract ObsTarget {
    function external ok() -> u64 {
        return 0
    }
    function external reject() -> u64 {
        return 9
    }
    function external require404() {
        require 404u16, false
    }
    function external do_throw() {
        throw 77u8
    }
}
"#
        .to_string()
    }

    /// The caller contract for the nested-require shape: `library [Inner]`
    /// binds to the inner contract's address at compile time
    /// (`compile_with_names`, the fitsh.toml `[addr]` shape) and the call
    /// `Inner::require404()` rides a nested Abst entry, coming back as the
    /// `ActCallError(95)` carrier.
    fn nested_caller_contract() -> String {
        r#"
pragma fitsh 1.0.0
contract Outer {
    library [Inner]
    function external call_inner() {
        Inner::require404()
    }
}
"#
        .to_string()
    }

    fn compile_sto(src: &str) -> vm::contract::ContractSto {
        let (contract, ..) = vm::fitshc::compiler::compile(src).expect("test contract compiles");
        contract.into_sto()
    }

    /// Deploy `sto` with `by` as the deployer (the t7 fixture shape:
    /// protocol cost computed over an isolated `TestContext`, then a real
    /// type-3 deploy transaction through the chain).
    fn deploy(
        chain: &mut SimChain,
        by: &sys::Account,
        sto: vm::contract::ContractSto,
    ) -> Ret<ContractAddress> {
        let services = chain.services();
        let params = services.vm_params().expect("vm params").clone();
        let main = Address::from(*by.address());
        let nonce = chain.take_deploy_nonce(&main);
        let caddr = SimChain::contract_address(&main, nonce);
        let mut ctx = crate::sim::context::TestContext::new(
            services.clone(),
            Arc::new(crate::sim::tx::DummyTx),
        );
        base::init_block_contract_storage_budget(&mut ctx.layer, &params, 1)
            .expect("storage budget init");
        let mut act = ContractDeploy::new();
        act.nonce = field::Uint4::from(nonce);
        act.protocol_cost =
            contract_protocol_cost_min(&ctx, contract_deploy_charge_bytes(&sto), 10_000)
                .expect("protocol cost");
        act.contract = sto;
        let mut tx = StdTransaction::new_by(
            hacash_params::TX_TYPE_3,
            main,
            Amount::from("1:244").expect("fee"),
            0,
        );
        tx.gas_max = field::Uint1::from(255u8);
        tx.push_action_in(Arc::new(act));
        chain.execute_signed(tx, by, &[]).expect_success();
        Ok(caddr)
    }

    /// Deploy the nested pair: the caller binds the inner contract's address
    /// (peeked BEFORE the deploy consumes the nonce), then both deploy.
    /// Returns (inner, outer).
    fn deploy_nested(
        chain: &mut SimChain,
        by: &sys::Account,
    ) -> Ret<(ContractAddress, ContractAddress)> {
        let main = Address::from(*by.address());
        let inner_addr = chain.peek_deploy_address(&main);
        let caller_sto = {
            let (contract, ..) = vm::fitshc::compiler::compile_with_names(
                &nested_caller_contract(),
                &[("Inner".to_string(), inner_addr.to_addr())],
            )
            .expect("caller contract compiles");
            contract.into_sto()
        };
        let inner = deploy(chain, by, compile_sto(&obs_contract()))?;
        assert_eq!(inner, inner_addr, "the peek must match the real address");
        let outer = deploy(chain, by, caller_sto)?;
        Ok((inner, outer))
    }

    /// Main-call tx for one of the fixture's functions. `keep_entry_ret =
    /// false` swaps the entry RET for `PNIL; RET` (the t7 / simchain_core
    /// shape: the ENTRY returns Nil no matter what the function returned);
    /// `true` keeps `build_call_codes`'s own RET so the entry returns the
    /// function's value — the shape the zero-return rejection needs.
    fn call_tx(
        by: &sys::Account,
        caddr: ContractAddress,
        fname: &str,
        keep_entry_ret: bool,
    ) -> StdTransaction {
        let mut codes = vm::build_call_codes(fname, &[]).expect("call codes");
        if !keep_entry_ret {
            codes.pop(); // drop the trailing RET (same shape as simchain_core)
            codes.push(vm::Bytecode::PNIL as u8);
            codes.push(vm::Bytecode::RET as u8);
        }
        let act = ContractMainCall::from_bytecode(codes).expect("main call action");
        let main = Address::from(*by.address());
        let mut tx = StdTransaction::new_by(
            hacash_params::TX_TYPE_3,
            main,
            Amount::from("1:244").expect("fee"),
            0,
        );
        tx.gas_max = field::Uint1::from(255u8);
        tx.addrlist = field::AddrOrList::from_list(vec![main, caddr.to_addr()]).expect("addrlist");
        tx.push_action_in(Arc::new(act));
        tx
    }

    /// Fresh chain, one funded deployer.
    fn funded_chain() -> (SimChain, sys::Account, Address) {
        let mut chain = SimChain::new().expect("sim chain");
        chain
            .register_account("alice", "o3-alice-pass")
            .expect("account");
        let alice = chain.account("alice").expect("alice").clone();
        let alice_addr = Address::from(*alice.address());
        chain
            .set_balance_hac(&alice_addr, Amount::mei(1_000_000))
            .expect("fund alice");
        (chain, alice, alice_addr)
    }

    // ----------------------------- five failure classes ------------------

    /// Class 1 + the plan §9 tripwire: this observation rode through TWO
    /// wrapper layers — the Full level was installed by the metered assigner
    /// (`set_diag_level` forward) and the read left through the
    /// `take_exit_observation` forward. Either forward missing and this
    /// receipt silently loses its observation — that is exactly what this
    /// test pins.
    #[test]
    fn top_level_require_carries_exit_observation() {
        let (mut chain, alice, _) = funded_chain();
        let target = deploy(&mut chain, &alice, compile_sto(&obs_contract())).expect("deploy");
        let receipt =
            chain.execute_signed(call_tx(&alice, target, "require404", false), &alice, &[]);
        assert!(!receipt.success);
        assert!(
            receipt
                .error
                .as_deref()
                .expect("a failed tx carries the error text")
                .contains("UserAbort(150): require failed: 404u16"),
            "frozen trap text: {:?}",
            receipt.error
        );
        let obs = receipt
            .exit_obs
            .expect("a failed tx at the Full level must carry the exit observation");
        assert_eq!(obs.kind, ExitKind::Fault);
        assert_eq!(obs.code, 150, "the outermost entry's own numeric code");
        let trap = obs.trap.expect("require trap present");
        assert_eq!(trap.kind, TrapKind::Require);
        assert_eq!(trap.code, 150);
        assert_eq!(trap.value, Some(Value::U16(404)));
        assert_eq!(trap.depth, 0, "the trap was born in the outermost entry");
        assert!(
            trap.contract.is_some(),
            "the trapping frame is contract code"
        );
        assert!(obs.gas.is_some(), "settlement survived the trap");
        assert!(
            !obs.chain.is_empty(),
            "Full level records the failure chain"
        );
    }

    /// Class 2 — a require born in ANOTHER contract's frame. The engine runs
    /// a cross-contract call (`library [Inner]` + `Inner::fn()`) as a FRAME
    /// of the SAME VM entry (`plan_user_call` switches `code_contract`, no
    /// second entry — so no carrier re-encode happens; see PROGRESS-O3-sim.md
    /// "contract deviation" for the WIRING-SPEC §1.7 nested-row adjustment). The
    /// structured observation still pierces the contract boundary: the trap
    /// carries the INNER contract's address and code identity with the inner
    /// value — the simcore-level proof that the wiring preserves root-cause
    /// facts across contracts.
    #[test]
    fn cross_contract_require_pierces_with_inner_identity() {
        let (mut chain, alice, _) = funded_chain();
        let (inner, outer) = deploy_nested(&mut chain, &alice).expect("nested deploy");
        let receipt =
            chain.execute_signed(call_tx(&alice, outer, "call_inner", false), &alice, &[]);
        assert!(!receipt.success);
        assert!(
            receipt
                .error
                .as_deref()
                .expect("a failed tx carries the error text")
                .contains("UserAbort(150): require failed: 404u16"),
            "the inner trap text surfaces unchanged: {:?}",
            receipt.error
        );
        let obs = receipt
            .exit_obs
            .expect("a cross-contract failure carries the observation");
        assert_eq!(obs.kind, ExitKind::Fault);
        assert_eq!(
            obs.code, 150,
            "the outermost (only) entry's own code is the trap's code"
        );
        let trap = obs.trap.expect("the inner trap must pierce");
        assert_eq!(trap.kind, TrapKind::Require);
        assert_eq!(trap.code, 150);
        assert_eq!(trap.value, Some(Value::U16(404)));
        assert_eq!(
            trap.contract,
            Some(inner.to_addr()),
            "the trap names the INNER contract's address"
        );
        assert_eq!(trap.depth, 0, "a frame call stays inside the one entry");
        // The code identity hashes the inner function's own compiled bytes
        // (plan §4.5: the actually executing bytecode).
        let inner_sto = chain
            .contract_sto(&inner)
            .expect("inner contract read")
            .expect("inner deployed");
        let inner_fn = inner_sto
            .userfuncs
            .iter()
            .find(|f| f.sign.0 == vm::calc_func_sign("require404"))
            .expect("inner function present");
        assert_eq!(
            trap.code_id,
            sys::calculate_hash(inner_fn.code_stuff.data.as_slice()),
            "code id = SHA3 of the inner function's executing bytes"
        );
        // Full level: the single hop describes the outermost entry.
        assert_eq!(obs.chain.len(), 1);
        assert_eq!(obs.chain[0].code, 150);
    }

    /// Class 3.
    #[test]
    fn throw_carries_thrown_value() {
        let (mut chain, alice, _) = funded_chain();
        let target = deploy(&mut chain, &alice, compile_sto(&obs_contract())).expect("deploy");
        let receipt = chain.execute_signed(call_tx(&alice, target, "do_throw", false), &alice, &[]);
        assert!(!receipt.success);
        assert!(
            receipt
                .error
                .as_deref()
                .expect("a failed tx carries the error text")
                .contains("ThrowAbort(151): VM return failed: 77u8"),
            "frozen trap text: {:?}",
            receipt.error
        );
        let obs = receipt
            .exit_obs
            .expect("a failed tx carries the observation");
        assert_eq!(obs.kind, ExitKind::Fault);
        assert_eq!(obs.code, 151, "the outermost entry's own numeric code");
        let trap = obs.trap.expect("throw trap present");
        assert_eq!(trap.kind, TrapKind::Throw);
        assert_eq!(trap.code, 151);
        assert_eq!(trap.value, Some(Value::U8(77)));
        assert_eq!(trap.depth, 0);
    }

    /// Class 4: the entry returns a non-zero value — the zero-value rule
    /// rejects with a Revert (frozen text); the observation records the
    /// ORIGINAL return value and no trap.
    #[test]
    fn nonzero_return_rejection_records_returned() {
        let (mut chain, alice, _) = funded_chain();
        let target = deploy(&mut chain, &alice, compile_sto(&obs_contract())).expect("deploy");
        // `keep_entry_ret = true`: the ENTRY returns the function's value.
        let receipt = chain.execute_signed(call_tx(&alice, target, "reject", true), &alice, &[]);
        assert!(!receipt.success);
        assert!(
            receipt
                .error
                .as_deref()
                .expect("a failed tx carries the error text")
                .contains("[revert] main call return error code 9"),
            "frozen rejection text: {:?}",
            receipt.error
        );
        let obs = receipt
            .exit_obs
            .expect("a failed tx carries the observation");
        assert_eq!(obs.kind, ExitKind::Revert);
        assert!(obs.trap.is_none(), "a rejected return is not a trap");
        let returned = obs
            .returned
            .expect("the original value rides the observation");
        assert!(
            matches!(
                returned,
                Value::U8(9) | Value::U16(9) | Value::U32(9) | Value::U64(9) | Value::U128(9)
            ),
            "the rejected original value, any width: {returned:?}"
        );
        assert!(obs.gas.is_some(), "settlement survived the rejection");
    }

    /// Class 5 (plan §4.3 "not observable on precheck failure"): the tx fails inside
    /// `precheck_tx` before any VM entry — `vm_peek` lazily builds a fresh
    /// VM (spec §1.4: harmless — it runs no entry, `take` is None) and the
    /// receipt stays observation-free with the frozen text.
    #[test]
    fn precheck_failure_has_no_exit_observation() {
        let (mut chain, alice, _) = funded_chain();
        // Type 3 with NO actions: `precheck_tx` rejects before anything else.
        let tx = StdTransaction::new_by(
            hacash_params::TX_TYPE_3,
            Address::from(*alice.address()),
            Amount::from("1:244").expect("fee"),
            0,
        );
        let receipt = chain.execute_signed(tx, &alice, &[]);
        assert!(!receipt.success);
        assert!(
            receipt
                .error
                .as_deref()
                .expect("a failed tx carries the error text")
                .contains("actions cannot be empty"),
            "frozen precheck text: {:?}",
            receipt.error
        );
        assert!(
            receipt.exit_obs.is_none(),
            "a failure that never entered the VM carries no observation"
        );
    }

    // ----------------------------- successes -----------------------------

    /// Plan §6 O3 acceptance: a SUCCESSFUL transaction whose path contained
    /// a swallowed revert (AstSelect skips a reverted child) carries NO
    /// observation — the second child's entry begin already cleared the
    /// slot (§4.6), and `execute_tx`'s Ok arm drops it unread anyway (§4.7
    /// "not carried on tx success even if the slot still holds a swallowed revert record").
    #[test]
    fn success_with_swallowed_revert_drops_the_observation() {
        let (mut chain, alice, _) = funded_chain();
        let target = deploy(&mut chain, &alice, compile_sto(&obs_contract())).expect("deploy");
        // select(min=1, max=2): child 1 REVERTS (a non-zero entry return is
        // the only class AstSelect swallows), child 2 succeeds — the select
        // is green, so the whole tx succeeds.
        let boom = ContractMainCall::from_bytecode(
            vm::build_call_codes("reject", &[]).expect("call codes"),
        )
        .expect("main call action");
        let fine =
            ContractMainCall::from_bytecode(vm::build_call_codes("ok", &[]).expect("call codes"))
                .expect("main call action");
        let select =
            AstSelect::create_by(1, 2, vec![Arc::new(boom), Arc::new(fine)]).expect("ast select");
        let main = Address::from(*alice.address());
        let mut tx = StdTransaction::new_by(
            hacash_params::TX_TYPE_3,
            main,
            Amount::from("1:244").expect("fee"),
            0,
        );
        tx.gas_max = field::Uint1::from(255u8);
        tx.addrlist = field::AddrOrList::from_list(vec![main, target.to_addr()]).expect("addrlist");
        tx.push_action_in(Arc::new(select));
        let receipt = chain.execute_signed(tx, &alice, &[]);
        assert!(
            receipt.success,
            "select(1,2) over [reverted, ok] must succeed: {:?}",
            receipt.error
        );
        assert!(
            receipt.exit_obs.is_none(),
            "a green receipt never carries an observation (§4.7)"
        );
    }

    // --------------------- level boundary + I6/I3 (sim) ------------------

    /// Level boundary (D14 two-level convergence) riding the sim-side I6/I3
    /// differential: the same failure scenario at Off / Full — error text, gas
    /// and state root are IDENTICAL across levels (the level never changes
    /// behavior), Off captures nothing, Full captures the full observation
    /// (trap + entry chain + call frames).
    #[test]
    fn level_boundary_and_two_level_differential() {
        fn scenario(level: VmDiagLevel) -> (SimReceipt, Hash) {
            let (mut chain, alice, _) = funded_chain();
            chain.set_diag_level(level);
            let target = deploy(&mut chain, &alice, compile_sto(&obs_contract())).expect("deploy");
            let receipt =
                chain.execute_signed(call_tx(&alice, target, "require404", false), &alice, &[]);
            assert!(!receipt.success);
            (receipt, chain.state_root())
        }
        let off = scenario(VmDiagLevel::Off);
        let full = scenario(VmDiagLevel::Full);
        // I6/I3: the level never changes the execution face.
        assert_eq!(off.0.error, full.0.error, "same text at Off/Full");
        assert_eq!(
            off.0.gas_buckets, full.0.gas_buckets,
            "same gas at Off/Full"
        );
        assert_eq!(off.1, full.1, "same state root at Off/Full");
        // I3: Off is the pre-O3 face — nothing is captured.
        assert!(off.0.exit_obs.is_none(), "Off must not capture");
        // Full: observation + trap + entry chain + frames with fnsign.
        let full_obs = full.0.exit_obs.expect("Full carries the observation");
        assert!(full_obs.trap.is_some(), "Full sees the trap");
        assert!(!full_obs.chain.is_empty(), "Full records the entry chain");
        assert!(
            !full_obs.chain[0].frames.is_empty(),
            "Full records the call frames"
        );
        assert_eq!(
            full_obs.chain[0].frames[0].sign,
            Some(vm::calc_func_sign("require404")),
            "Full frame carries the user function selector"
        );
    }

    // ----------------------------- I7 ------------------------------------

    /// I7 (plan §1.1 result 4 / §6 O3): block execution creates its VMs via
    /// `vm::register_exec`'s plain assigner (`vm/src/setup.rs`) — nobody may
    /// arm a diag level there. Proven by driving `exec_tx_on_draft` twice
    /// over the same failing tx on the same settled disk: the metered
    /// services capture (wiring sanity), the production block-exec registry
    /// — the exact shape `chain::apply::execute_block` runs — does not, and
    /// the failure text is byte-identical (I3 rider).
    #[test]
    fn block_exec_production_vm_stays_off() {
        let (mut chain, alice, _) = funded_chain();
        let target = deploy(&mut chain, &alice, compile_sto(&obs_contract())).expect("deploy");
        // Direct `exec_tx_on_draft` drives bypass `execute_signed`, so the tx
        // must be stamped and signed here or precheck rejects the signature
        // BEFORE any VM entry (which would make run 1 vacuously pass).
        let mut unsigned = call_tx(&alice, target, "require404", false);
        chain
            .stamp_and_sign(&mut unsigned, &alice, &[])
            .expect("stamp and sign");
        let tx: TxRef = Arc::new(unsigned);
        let height = chain.height() + 1;

        // Run 1 (positive control): the metered pair at the default Full.
        chain.reset_meter(); // same file: arms VM_SOURCE/VM_METER/VM_DIAG_LEVEL
        let metered = chain.services();
        let env = chain.tx_env(height, chain.author, tx.as_ref());
        let mut draft = StateChunkRef::block_draft_on_disk(chain.disk.clone(), height);
        let mut obs1 = None;
        let mut logs1 = Vec::new();
        let err1 = exec_tx_on_draft(&metered, env, &mut draft, &tx, &mut logs1, false, &mut obs1)
            .expect_err("the require must fail");
        assert!(
            obs1.is_some(),
            "wiring sanity: the metered VM (Full) must capture"
        );

        // Run 2 (negative control): the PRODUCTION registry — its assigner is
        // `vm::register_exec`, the block-execution shape. A failed tx
        // discards its draft, so the settled disk is unchanged and run 2
        // rebuilds a fresh draft over the same state.
        let prod: Arc<dyn ExecutionServices> = Arc::new(
            app::standard_registry_with_params(&hacash_params::MAINNET_PARAMS)
                .expect("production registry"),
        );
        let env2 = chain.tx_env(height, chain.author, tx.as_ref());
        let mut draft2 = StateChunkRef::block_draft_on_disk(chain.disk.clone(), height);
        let mut obs2 = None;
        let mut logs2 = Vec::new();
        let err2 = exec_tx_on_draft(&prod, env2, &mut draft2, &tx, &mut logs2, false, &mut obs2)
            .expect_err("the require must fail identically");
        assert!(
            obs2.is_none(),
            "I7: the block-exec assigner must never arm a diag level"
        );
        assert_eq!(
            err1.to_string(),
            err2.to_string(),
            "I3 rider: capture must not change the failure face"
        );
    }
}
