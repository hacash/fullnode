# fitshc — Beginner’s guide

A short tour of how to **develop, build, test, and package** Hacash FitSH
contracts and lockscripts with `fitshc`. This is a usage guide, not a language
spec. For flags and edge cases, see [`README.md`](README.md).

**Product boundary:** `fitshc` stops at **unsigned** transaction packages and
**local** simulation. Signing and broadcast are done outside this tool.

```bash
cargo build --release -p fitshc    # binary: target/release/fitshc
```

Run the binary by that path, or put it on PATH once (`cargo install --path
fitshc`, or a shell alias) — the snippets below use the bare `fitshc`.

One-time toolchain (for Rust `rv64im` kernels):

```bash
rustup target add riscv64imac-unknown-none-elf
rustup component add rust-src
```

---

## 1. What fitshc is for

| You want to… | Use |
|---|---|
| Scaffold a tiny project | `fitshc init` |
| Compile a contract / lockscript (+ kernels) | `fitshc build` |
| Run FitSH test sections locally | `fitshc test` |
| Call one function in a local sim | `fitshc call` / `fitshc gas` |
| Emit an unsigned deploy / upgrade / spend | `fitshc deploy` / `update` / `unlock` |
| Preflight size / fee notes | `fitshc check` |
| Build or run a single calc kernel | `fitshc image` / `run` |
| Reproducibility / inspect / format | `fitshc verify` / `fn` / `show` / `fmt` |

Typical loop:

```bash
fitshc init demo && cd demo
fitshc build
fitshc test                 # default: debug flavor
fitshc test --release       # before you trust deploy bytes
                            # (first --release run needs --bless to create
                            #  App.test.fitsh.release.lock; see §4)
fitshc check --unit App
fitshc deploy --unit App --by <addr>   # writes .tx (UNSIGNED)
```

---

## 2. Projects and artifacts

- Entry sources: `*.fitsh` (`contract` or `lockscript`), optional `*.fi` bodies,
  optional Rust kernels `*.rs` / `calc/*.rs`.
- Config: `fitsh.toml` (plus optional `fitsh.debug.toml` / `fitsh.release.toml`).
- Artifacts: `<fitsh.toml-dir>/target/<flavor>/<unit>.*`
  - **release** — `build`, `verify`, `deploy` (default)
  - **debug** — `test` (default)

Contract build emits `.code`, `.contractmap.json`, `.build.json`, and any
`.hcf1` kernels. Lockscripts emit `.lockscript` plus JSON manifests (by unit
and by address).

`fitshc deploy` / `update` / `unlock` add unsigned `.tx` (+ json sidecars).
They do **not** sign or submit.

---

## 3. `fitshc build` — compile for real

`build` is the path from FitSH (+ kernels) to **bytes you can deploy or
unlock**. It is a compiler/packer, not a simulator: it does not run your
contract logic on a chain.

```bash
fitshc build App.fitsh
fitshc build --all              # every [project] entries
fitshc build --unit App         # pick unit when a file has several
fitshc burn App.fitsh --unit App@prod --const … --addr …
fitshc verify App.fitsh         # recompile and byte-compare
```

### Pipeline (what actually runs)

1. **Parse & lower** the entry `.fitsh` (and spliced `include` / `.fi` bodies).
2. **Resolve each `function rv64im`** (see §5): FitSH body, Rust source, or
   prebuilt `.hcf1`/`.elf` → verified **HCF1** container → inject into the
   unit.
3. **Optional burn pass**: if you pass `--addr` / `--const` (or use `burn`),
   try baking bindings into a template; if a slot cannot burn, fall back to a
   full recompile (unless `--require-burn`).
4. **Atomic publish** under `target/<flavor>/`: `.code` or `.lockscript`,
   maps/manifests, `.build.json` (sources + toolchain record). Default flavor
   is **release**.

Rust kernels use a real riscv cross build (`-Zbuild-std` where needed). A
**shared kernel cache** is on by default (`$FITSHC_CACHE` or `~/.cache/fitshc`);
identical inputs skip cargo. That is separate from `--prefer-artifacts`
(which only reorders “use existing `.hcf1`/`.elf` before sources”).

### What you get

| Unit kind | Main outputs |
|---|---|
| Contract | `<unit>.code`, `.contractmap.json`, `.build.json`, per-kernel `.hcf1` |
| Lockscript | `<unit>.lockscript`, `<unit>.lockscript.json`, `<address>.lockscript.json` |

`burn --unit App@prod` writes instance names (`App@prod.code`, …) that
`deploy` / `unlock` accept as first-class `--unit` values.

### Things to watch

1. **No chain capacity check at compile time.** Local success ≠ node accept.
   Use `fitshc check` (`[node.space_cap]` or node API) before a specific net.
2. **Library / parent addresses.** Name-only `library` / `inherit` need
   `[addr]` or `--addr` for a release build. Tests may deploy placeholders;
   **shipping builds need real contract addresses.**
3. **`--header-check` defaults off.** Wrong cross-contract names can compile
   and fail only at runtime (`CallNotExternal`).
4. **Cache knobs:** `--no-cache` / `FITSHC_NO_CACHE=1` force a private build;
   `--prefer-artifacts` ≠ build cache.
5. **Multi-unit files:** default unit is the **last** principal — pass
   `--unit` when unsure.
6. **Debug vs release bytes differ** (assert-line rewrite, debug-only
   functions). Deploy reads **release**; do not assume `build --debug`
   matches what you will ship.

---

## 4. `fitshc test` — a full local chain, scripted in FitSH

`fitshc test` is not a unit-test runner that stubs the VM. It stands up a
**private simulated chain**, compiles your contracts/lockscripts into that
world, and drives them with the **same execution machinery** the node uses —
orchestrated by FitSH you write in `*.test.fitsh`.

```bash
fitshc test contract.test.fitsh
fitshc test . --locked              # CI: must match locks
fitshc test contract.test.fitsh --bless
fitshc test release.test.fitsh --release --locked
```

### What a test file looks like

```text
debug Contract {
    lib main = 255          // orchestration → “submit a chain tx”
    lib test = 254          // hooks: set balances, view, unlock, …

    account alice = "…"
    deploy LibMath = { by: alice, gas_max: 99 }
    deploy App = { by: alice, gas_max: 99 }

    function tx_ping(n: u64) { assert App.ping(n) == 12 }

    function ping_ok() {
        test.by(alice)
        test.gas(99)
        var r = main.tx_ping(5)   // builds + executes a real maincall tx
        assert r["ok"]
    }
}
```

- **`deploy` / accounts / consts** in the section are the **prelude**: they
  run once per section (before roots) and leave a funded, deployed world.
- **Roots** (`ping_ok` above) are the named cases. Each root runs on its own
  fork of that world unless you intentionally share state via hooks.
- **`main.*`** packages a transaction (caller, gas, signers, attachments) and
  submits it to the simulated chain.
- **`test.*`** are host hooks (balances, height, view, unlock, expect_log, …)
  that only exist in this harness — not on-chain opcodes.

### Dual-VM orchestration (why it feels “real”)

Under the hood, one test root uses **two cooperating VMs** plus an optional
view path:

```text
  ┌─────────────────────────────────────────────────────────┐
  │  Orchestration VM  (sandbox / “script” VM)              │
  │  Runs your root FitSH: test.by / main.tx_* / asserts    │
  │  Slot 254 → test.* hooks     Slot 255 → submit maincall │
  └─────────────┬───────────────────────────┬───────────────┘
                │ submit tx                 │ test.view(…)
                ▼                           ▼
  ┌─────────────────────────┐   ┌──────────────────────────┐
  │  Chain VM               │   │  View path               │
  │  SimChain + execute_tx  │   │  Read frozen disk +      │
  │  burn_prologue +        │   │  write overlay (no        │
  │  contract/lockscript    │   │  lasting chain write)    │
  │  bytecode on a fork     │   └──────────────────────────┘
  └─────────────────────────┘
```

1. **Orchestration VM** — Executes the test root like a program. It must
   **not** silently read chain storage as if it were the contract; state
   changes go through hooks or submitted txs. Calling `main.<root_tx>(…)`
   does not “fake” a return value: it **builds a transaction**, signs it with
   test accounts, and hands it to the chain simulator.
2. **Chain VM** — Applies that transaction on a **fork** of `SimChain`
   (height, balances, contract storage, lockscripts). Deploy, upgrade,
   maincall, and unlock paths go through the same execute pipeline you care
   about for production behavior.
3. **View** — `test.view(target, name_or_4byte_selector, …)` runs a
   read-only call (no durable writes). Useful for “what would this return
   without spending.”

You write **one FitSH dialect**; the harness splits “script the scenario”
from “run the chain.” That is the core power of `fitshc test`: end-to-end
**protocol-shaped** checks without standing up a node.

### Automatic chain lifecycle (what the harness does for you)

For each test file roughly:

1. Load `state.json` / toml / CLI overlays (accounts, balances, height).
2. Compile every `deploy` (and lockscript instances) for the chosen
   **flavor** (debug by default).
3. Run the **prelude** as a sequence of automatic txs (deploys, …) so
   nonces, addresses, and timestamps stay deterministic.
4. For each selected root: fork the world → run orchestration → collect
   receipts, balance/storage diffs, gas buckets, logs.
5. Compare against a **lockfile** (or `--bless` to write one).

You do not manually open a chain, fund faucets, or mine blocks for the common
case — `test.set_hac`, `test.advance`, `test.unlock`, `test.submit`, and
friends are the control surface.

### What makes it strong (vs a thin mock)

| Capability | Why it matters |
|---|---|
| Real deploy → call → update graphs | Catch ABI / inherit / library mistakes early |
| Lockscript instance + unlock + transfers | Same spend path as `unlock`, with asserts on `r["code"]` |
| rv64 kernels inside deployed contracts | `kernel.test.fitsh` builds Rust kernels then calls them on-chain-in-sim |
| Receipt maps + gas + logs + state diffs | Locks pin behavior for CI (`--locked`) |
| Multi-section packs + selectors | Run one root or a whole directory from `fitsh.toml` |
| Debug vs release flavors | Assert-line DX day-to-day; release locks before ship |

### Default flavor is **debug**

| | Default `fitshc test` | `fitshc test --release` |
|---|---|---|
| Artifact flavor | debug | release (aligns with `build` / `deploy`) |
| Lock file | `<file>.lock` | `<file>.release.lock` |
| Assert lines | often rewritten to require-with-line | release-shaped bytes |

**A green default run does not prove deployable release bytes.** Before you
ship, run `--release` and keep `.release.lock` in CI if that gate matters.

### Things to watch

1. **Two lock tracks.** Bless/compare the flavor you run. Pack `[test] files`
   are usually debug; release-only entries often stay out of that list (see
   golden `release.test.fitsh`).
2. **Receipts are maps:** `r["ok"]`, `r["code"]`, `r["error"]`, … — not
   `r[0]`.
3. **`test.submit()`** — zero args or one map; positional seven-arg form is
   retired. Prefer `test.view(…)` over retired `view_raw`.
4. **Amounts:** FitSH source uses `100hac` / `1h248`. `state.json` / CLI also
   accept legacy `100:248`; lock **output** stays fin `N:U` (stable compares).
5. **`--locked` / `--bless`.** Missing or drifted locks fail CI; bless merges
   by default; a failing root does not write a new lock entry (unless
   `--prune`).
6. **`fitshc call` is thinner.** One-shot local call (default release
   recompile). Prefer `test` for multi-tx stories; use `call --code …` when
   you only need “hit this built artifact once.”

---

## 5. rv64im calc kernels

Declare a kernel on the contract, implement it in Rust (or a FitSH body), and
`build` injects a verified container.

```text
contract Calc {
    function rv64im double(data: bytes) -> bytes
    function external twice(x: bytes) -> bytes { return self::double(x) }
}
```

```rust
// calc/double.rs — same directory layout the golden pack uses
// fitshc: profile = rv64im
// fitshc: input_max = 1024
// fitshc: output_max = 64

pub fn double(input: &[u8], out: &mut [u8]) -> usize { /* … */ }
```

**Resolution order** (no `= 0x…` on the declaration): `--calc` override →
FitSH body → `<name>.rs` → `calc/<name>.rs` → `<name>.hcf1` → `<name>.elf`.

Helpers:

```bash
fitshc run calc/double.rs --input 0xabcd     # kernel only, fastest loop
fitshc image calc/double.rs -o double.hcf1 --hex
```

`run` / `image` are **not** a full contract call. For contract-level calls use
`test` or `call`.

---

## 6. Other commands (short)

| Command | Role |
|---|---|
| `init [dir] [--kind contract\|lockscript]` | Minimal toml + source + smoke test |
| `call` / `gas` | One local call; default **release** recompile. Prefer `--code target/release/U.code` to execute the built artifact; `--prefer-artifact` (singular) does that automatically when the artifact is newer than the source — a different mechanism from build/verify's `--prefer-artifacts` |
| `deploy` / `update --old <old.code>` / `unlock` | Unsigned tx packages; `unlock --simulate` for a local lockscript spend |
| `check` | Space-cap / fee / nonce **notes** (no pretend chain account lookup). Advisory: it always exits 0 — a "protocol cost source: missing" line means `deploy` would still fail until `[deploy] protocol_cost` or `[node] api` is set |

---

## 7. Golden examples (the “gold standard”)

The pack at

**[hacash/fullnodetest — `fitshc-tests/tests/golden`](https://github.com/hacash/fullnodetest/tree/main/fitshc-tests/tests/golden)**

is the fastest way to see what fitshc can do in one place: real sources,
`fitsh.toml` overlays, committed locks, and CI entry points.

### What is in the directory

| Piece | Shows |
|---|---|
| `App.fitsh` + `libs/` + `inc/` + `plus_one.fi` | Inherit/library, include, `.fi` body, debug/release `tag` variants |
| `Calc.fitsh` + `calc/*.rs` | **rv64im** Rust kernels wired through `external` wrappers |
| `MultiAddrCtrl.fitsh` + `p2sh.test.fitsh` | Lockscript instance + unlock / transfer / negative `r["code"]` |
| `Units.fitsh` + `design.test.fitsh` | Same-file multi-unit / design deploy |
| `contract.test.fitsh` | Deploy graph, maincall, view, update, logs |
| `harness.test.fitsh` | Fee, message, blob, signers, `new_tx`, ledger hooks |
| `sections.test.fitsh` | Macros, `src:` stem deploy, height/world hooks |
| `kernel.test.fitsh` | End-to-end Rust kernel on a simulated chain |
| `release.test.fitsh` + `.release.lock` | Explicit **`--release`** track (not in default `[test] files`) |
| `fitsh.toml` / flavor overlays / `state.json` | Pack config: `[addr]`, `[src]`, `[deploy]`, test file list |
| `target/` (committed in that repo) | Artifact pinning for `golden_artifacts` |

### How to explore it

From a checkout of [fullnodetest](https://github.com/hacash/fullnodetest) (with
this `fitshc` built):

```bash
# whole pack (see golden/README.md for the exact cargo -p fitshc-tests invocations)
fitshc build --all path/to/fitshc-tests/tests/golden
fitshc test path/to/fitshc-tests/tests/golden --locked

fitshc test path/to/.../golden/kernel.test.fitsh --locked
fitshc test path/to/.../golden/release.test.fitsh --release --locked
```

Read `contract.test.fitsh` for the contract story, `p2sh.test.fitsh` for
lockscripts, `kernel.test.fitsh` for rv64, and `release.test.fitsh` for why
debug-green ≠ release-green.

That pack is the **gold standard** impression of fitshc: one directory, many
surfaces, locks you can re-run with `--locked`.

---

## 8. Mental model checklist

1. **Build** → compiler/packer to release bytes (kernels inlined); not a chain.  
2. **Test** → dual-VM harness: orchestration FitSH + real SimChain txs (+ view).  
3. **Test (default)** → debug artifacts + `.lock`; great DX, not the ship gate.  
4. **Test `--release`** → same flavor as deploy; keep `.release.lock` for CI ship gates.  
5. **Kernels** → Rust/FitSH body → `HCF1` in `.code`; `run`/`image` = kernel-only loops.  
6. **Deploy/unlock** → unsigned files; wallet/node elsewhere.  
7. **When unsure** → [golden pack](https://github.com/hacash/fullnodetest/tree/main/fitshc-tests/tests/golden).
