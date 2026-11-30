# fitshc — FitSH compiler CLI with rv64im calc kernels

`fitshc` compiles `.fitsh` contracts and, for `function rv64im` declarations,
builds their rust kernels through the real rust cross-toolchain, packs them
into `HCF1` calc containers, verifies the container format, and injects
them into the contract. The compiler applies no chain capacity checks —
whether the bytes fit a given chain is that chain's own deploy-time
validation.

```bash
cargo build --release -p fitshc        # binary: target/release/fitshc
```

Toolchain prerequisites (one time):

```bash
rustup target add riscv64imac-unknown-none-elf   # rv64imc / rv64imcb recipes
rustup component add rust-src                    # rv64im / rv64imb (+ --strict) recipes
```

The `rv64im`/`rv64imb` recipes rebuild `core`/`compiler_builtins`
(`-Zbuild-std`), which needs `RUSTC_BOOTSTRAP=1`; the CLI sets it for the
cargo invocation, so plain **stable** works (a nightly toolchain also works).

## One-line contract kernels

`contract.fitsh`:

```
pragma fitsh 1.0.0
contract Demo {
    function rv64im hash(data: bytes) -> bytes
    function external fingerprint(x: bytes) -> bytes { return self::hash(x) }
}
```

`hash.rs` (same directory):

```rust
// fitshc: profile = rv64im
// fitshc: input_max = 1024
// fitshc: output_max = 64

pub fn hash(input: &[u8], out: &mut [u8]) -> usize {
    // pure computation; write into `out`, return the output length
    let n = input.len().min(out.len());
    out[..n].copy_from_slice(&input[..n]);
    n
}
```

```bash
fitshc build contract.fitsh
# Calc kernel 'hash': built from hash.rs (profile 0x00, mem 6 KiB, in 1024, out 64, image 560 B)
# Generated: target/release/contract.code
```

Artifacts land under `<target>/<flavor>/<unit>.*` (default target root:
`<fitsh.toml dir>/target`; flavor: `release` for `build`/`verify`,
`debug` for `test`): `<unit>.code`, `<unit>.contractmap.json` (function →
source map, a debugging aid), `<unit>.build.json` (source manifest with
SHA-256s, toolchain and flag record), and for lockscript units
`<unit>.lockscript` + `<unit>.lockscript.json` + `<address>.lockscript.json`.
`fitshc deploy` adds `<unit>.tx` + `<unit>.submit.json` next to them.

The rust file must define a function named after the fitsh declaration.
With call data (`hash(data: bytes)`):

```rust
pub fn hash(input: &[u8], out: &mut [u8]) -> usize
```

Zero-arg form (`tick()`):

```rust
pub fn tick(out: &mut [u8]) -> usize
```

The file is a plain **module**, not a crate root: no `#![no_std]`, no
`#[panic_handler]`, no linker scripts — the generated wrapper owns the whole
ABI (`a0..a3` slices, `return len` via the HALT trampoline, traps, panic handler). Wrong signatures are
ordinary rustc errors pointing at your file.

## `// fitshc:` metadata

Only the leading comment block is parsed (blank lines may interleave);
unknown / duplicate / malformed keys are errors with file and line. The
legacy `// calc:` marker (the pre-rename name) is rejected outright with a
directed error pointing at `// fitshc:` — there is no compatibility window.

| key             | default   | values                            | notes                          |
|-----------------|-----------|-----------------------------------|--------------------------------|
| `profile`       | `rv64im`  | `rv64im` / `rv64imb` / `rv64imc` / `rv64imcb` | container profile bits 0..=3 |
| `input_max`     | `1024`    | `0..=65535`                       | input region size         |
| `output_max`    | `1024`    | `1..=65535`                       | output region size            |
| `mem_kib`       | `auto`    | `auto` or `4..=calc_mem_kib_max`  | `auto` = minimum fitting fit |
| `hash`          | `false`   | `false`                           | `true` is rejected; v1 does not admit HASH |

Metadata steers the build only; the container header is the runtime truth.
The compiler validates these values against the container format's own
ceilings only (`vm::fitshc::kernel::format_space_cap`) — it never applies a
chain's `SpaceCap`, so a kernel that builds locally can still be rejected
at deploy time if it exceeds the target chain's capacity.
The fitsh keyword stays `rv64im` (the engine family) — the profile is a
property of the compiled kernel, and the same contract source can be
recompiled to a different profile without touching the fitsh file.

v1 containers carry version byte 1. Profiles 0..=3 are admitted;
`hash` must stay false. Profile 0 (`rv64im`, eth-act `riscv64im_zicclsm`)
is the zk-standardized subset.

## Native fitsh kernel bodies

`function rv64im` declarations can carry the kernel **in fitsh itself** — no
rust toolchain, no `<name>.rs`:

```rust
contract Fold {
    function rv64im fold(data: bytes) -> bytes {
        // fitshc: input_max = 4800
        // fitshc: output_max = 8
        var s = 0u64
        var i = 0u64
        var n = size(data)
        while i < n {
            s = (s * 31 + byte(data, i)) % 1000000007
            i += 1
        }
        return s as bytes
    }
    function external run(x: bytes) -> bytes { return self::fold(x) }
}
```

The body lowers through the fitsh→RV64IM backend into a well-formed `HCF1`
container (format-verified before injection) and injects it into the
contract like a rust kernel. The leading `// fitshc:` comment block supports
the same schema as `.rs` kernels (`profile` restricted to
`rv64im`/`rv64imc` — bitmanip needs the rust toolchain). Absent keys
default to the smallest-code lowering (`rv64imc`, profile 2),
format-cap IO defaults (input = call-data size, output = value size, both
65535 bytes) and a 64 KiB window with a maximum-size bump arena
(byte concatenation traps on exhaustion — a bound, not a leak).

The body must stay inside the backend's pinned kernel subset (`var`,
`while`/`if`/`break`/`continue`, checked u64 arithmetic, bytes
slicing/`byte`/`size`/`++`, `require`/`return`/`throw`); anything else —
calls, u128, storage, natives — is a compile-time error naming the
offending construct.

`fitshc run contract.fitsh --input 0x...` and
`fitshc image contract.fitsh -o fold.hcf1` work directly on the body
declaration (exactly one body kernel per run/image invocation; `build`
handles any number).

## Kernel resolution order

For `function rv64im <name>` without `= 0x...` (relative to the `.fitsh`
directory). Default order — an explicit `--calc` override always wins, then
sources win over prebuilt artifacts:

1. `--calc <name>=<path>` — explicit `.rs` / `.hcf1` / `.elf`
   override (other extensions, e.g. a legacy `.hcf`, are rejected with a
   directed error)
2. a fitsh body on the declaration — `function rv64im f(...) { ... }` —
   lowers natively
3. `<name>.rs` — rust kernel, auto-compiled (source of truth)
4. `calc/<name>.rs` — directory-grouped variant
5. `<name>.hcf1` — pre-packed container (decoded + format-verified)
6. `<name>.elf` — pre-compiled ELF (packed with `--in/--out/--profile/--mem`)

With `--use-cache` (`build`/`verify`) the prebuilt artifacts come first —
`--calc` → `<name>.hcf1` → `<name>.elf` → fitsh body → `<name>.rs` →
`calc/<name>.rs` — for CI / rustc-less environments where the containers
are the deliverable (a unit with only sources still compiles them). When
nothing matches, the error lists every candidate path searched, in order.

## Function bodies in `.fi` files (multi-file contracts)

Ordinary `function` and `abstract` declarations may carry no body in the
entry file; the body lives in a sibling `<name>.fi` file and is spliced in
at compile time (rv64im functions are not eligible — they take `= 0x…` or a
fitsh kernel body):

```text
contract.fitsh (entry)              ping.fi (same directory)
function external ping(a: u64) -> u64    function external ping(a: u64) -> u64 {
                                              return a + 1
                                          }
```

Rules:

- the entry keeps the modifiers (`external` / `ircode` / `bytecode`); the
  `.fi` file repeats the **exact same signature** (`function … { … }` for
  functions, `abstract … { … }` for abstracts) followed by the body — the
  signatures are compared token by token and a mismatch reports the
  position on both sides
- one `.fi` file holds exactly one function definition and cannot reference
  further files; `const` / `define` / `library` keep flowing in from the
  entry (declare before use)
- errors inside a body carry the `.fi` file's own line numbers
- a declaration that already has `{ ... }` inline never looks at `.fi`
  files — the inline body wins even when one exists
- the compiled output is byte-identical to the same contract written
  all-inline in the release flavor (the deploy artifact). Assert-line
  receipts are off there; under `--assert-as-require-line` or `--debug`
  the receipt embeds the `.fi` file and line, so the two spellings of the
  same contract compile to different bytes

Lookup order for the body of `function foo(...)`: a `--body foo=<path>`
override first, then the sibling `foo.fi`; if neither exists the build
fails listing the searched paths and the declaration the file should
carry. The contractmap records where each function's body came from
(`"source"` per `funcs` entry).

## Cross-contract call checks (`<Name>.fitsh` headers)

Every name the entry references through `inherit [P]` / `library [L]`
may have a sibling header file `P.fitsh` / `L.fitsh` — a regular contract
source of which only the **function signatures** are read (bodies, consts,
macros and top-level `debug { … }` test sections are skipped; nothing from a
header is compiled). The signatures then feed compile-time call checks:

- `self.f` — this contract's own functions (rv64im kernels included);
  `super.f` — the direct parents; `this.f` / `upper.f` — own plus parents;
  `Lib.f` / `Lib:f` / `Lib::f` — that library's header
- an unknown function name is a build error; `super.f` without any parent
  contract is an error outright
- argument counts are checked against the declaration when it has two or
  more parameters, or a single typed parameter; a single untyped parameter
  accepts any call data; calling a `()` function with arguments builds but
  warns (the call data is discarded)
- the same function name in more than one direct parent warns once per name
- a header's `contract` name must match the referenced name, headers must
  not declare `inherit` themselves, and headers referencing each other in a
  cycle are rejected

A reference without a sibling `<Name>.fitsh` is simply skipped — that
parent/library contributes no signatures and its call sites are not
name-checked, so builds without headers behave exactly as before (the
compiled bytes never depend on headers). Golden T7 C2: the whole feature is
OPT-IN — `--header-check` enables it (default off); a wrong-name call builds
and fails at runtime with the deterministic `CallNotExternal` error.

Addresses do not belong in FitSH source. Bind inherit/library names in
`fitsh.toml` `[addr]` or with `--addr Name=addr`. `fitshc build` fails if a
name has no address. Tests still compile with placeholders and backfill from
deploys; `[addr]` is only a fallback for names nobody deployed.

`include "path"` is a compile-time splice (depth 0, or inside a
`contract`/`lockscript` block). Included files drop a leading `pragma fitsh`.
Cycles report `A -> B -> A`. Includes inside a `debug { }` section stay for
the test runner.

A same-file `contract` that appears earlier is used as a header signature
table for later blocks (no on-chain address).

`[src] Name = path` redirects header/deploy lookup when the file stem is not
the name. `[const]` overlays source consts (address or integer).

### `fitsh.toml` flavor overlays

`fitsh.toml` always loads first. Then, in the same directory:

- `fitsh.debug.toml` — `fitshc test` (default) and `build --debug`
- `fitsh.release.toml` — `fitshc build` / `verify` (default)

Overlay scalars and map entries replace the base; list values (`entries`,
`[test] files`) append unique items. CLI flags still win over both files.

## Amount literals (`num:unit`)

`100:248` writes 100 HAC as an amount literal. The colon must hug on both
sides (`100 : 248` is NOT an amount literal — see the collision rules
below). The form is legal everywhere an expression or an amount slot
appears: function bodies (hook calls included — `test.set_hac(bob,
100:248)`) and `const` values. (GP-B1 T2 retired the test-section
`balance … hac` / `balance … asset` declaration lines.)

In the test runtime the amount slots (`test.set_hac` / `test.set_asset` /
`test.fee` / `test.attach_transfer*`) take the desugared zhu integer
directly — an integer in an amount slot counts zhu, the exact constructor
`zhu_to_hac` wraps, so the literal spelling and the native call are
value-identical (same setting-line text, same receipts). The read hooks
keep returning lossless Amount bytes, so equality assertions wrap the
read with `hac_to_zhu`: `assert hac_to_zhu(test.balance_hac(bob)) ==
100:248`. Sat counters (`test.set_sat` / `test.balance_sat` /
`test.attach_transfer_sat*`) are a plain sat-integer counter — a
different scale than an amount slot — and stay bare integers.

There is no new runtime shape: the literal is compile-time desugared
through the `field::Amount` authority into an exact zhu integer and lands
as a plain `u64`/`u128` literal (`100:248` → `10000000000u64`,
`18446744073709551616:240` → `…u128`). Two spellings of the same amount
compile to byte-identical code. The unit is the fin exponent
(`value:unit` = `value × 10^(unit−248)` HAC; 1 HAC = `1:248`, 1 zhu =
`1:240`), and the zhu conversion must be exact:

- illegal unit (`100:300`) — directed compile error naming the literal and
  the reason;
- sub-zhu precision (`1:239` = 0.1 zhu) — directed error, never a silent
  truncation to 0;
- a zhu value above `u128::MAX` — directed overflow error.

Colon collision rules (tight colon after a plain decimal number is claimed
by the amount literal; every other colon keeps its old job):

- `100 : 248` (spaced) — plain `100`, then a path/annotation colon; in a
  function body this is the historical `unsupported token ':'` error, in
  declaration slots it stays the legacy spaced amount spelling.
- `A::b` / `Lib:f()` / `n: u64` — identifier-led colons are unaffected.
- ternary `x > 1 ? 100 : 248` — the separator is spaced (or half-spaced:
  `? 100 :248` still parses as ternary); an intentional amount inside a
  branch works (`? 1:240 : 5`).
- `map { 1 : 2 }` — integer map keys must keep the colon spaced; the tight
  `map { 1:2 }` is now the amount literal.

## Subcommands

```bash
# compile contract (+ auto kernels) into <target>/release/<unit>.*
fitshc build contract.fitsh
# compile every [project] entry of the pack
fitshc build --all
# unsigned deploy tx for the built .code ([deploy] protocol_cost, else [node] api quote)
fitshc deploy --unit App --by 1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9
fitshc unlock --unit MultiAddrCtrl --leaf single_a --by 1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9
#   ... [--address addr] [--sign addr] [--witness <fitsh values>]
#   ... [--hac to=addr,amount=1:248] [--sat to=addr,amount=N]
#   ... [--asset to=addr,serial=N,amount=N] [--diamond to=addr,names=AAAAAA+BBBBBB]
# lockscript files emit <unit>.lockscript.json (last principal / --unit)

# run the debug-section test suites (default flavor debug; a pack dir runs [test] files)
fitshc test contract.test.fitsh [--state s.json] [--bless] [--locked] [--json]
#   (--state prelude format: fitshc/schema/state.schema.json)

# one function call in local simulation; `gas` is the same with gas buckets
fitshc call contract.fitsh transfer --args 'bob, 100:248'
fitshc gas contract.fitsh transfer --args 'bob, 100:248'
#   ... [--state s.json] [--deploy Name=file] [--gas-max 0..=99] [--unbounded]
#   ... [--message 0x..] [--blob 0x..]

# read-only gas-bucket aggregation over test lock files (never runs a test)
fitshc gas-report locks/ --segments

# pack an already-linked ELF into a verified container
fitshc pack kernel.elf --profile rv64im --in 1024 --out 1024 --mem auto -o kernel.hcf1

# compile a .rs kernel to the bytes stored by `function rv64im = 0x…`
fitshc image hash.rs -o hash.hcf1 --hex

# build (if .rs) and execute a kernel locally — the fastest feedback loop
fitshc run hash.rs --input 0x686163617368

# inspect one function (only that body is compiled; errors elsewhere don't block)
fitshc fn contract.fitsh swap [--asm|--ir|--lang] [--map] [--stats]
fitshc fn contract.fitsh --all --json      # size table of every function

# view a file by type: sources, bytecode/IR blobs, containers, contracts
fitshc show contract.fitsh --as lang
fitshc show contract.code --as abi

# format a source (stable, comment-preserving; --check exits 1 when dirty)
fitshc fmt contract.fitsh --check
```

Flags:

| flag | meaning |
|---|---|
| `--release` / `--debug` | flavor override (`build`/`verify` default release; `test` default debug; mutually exclusive) |
| `--unit Name` | emit/select this contract or lockscript (`build`/`verify` emit; `deploy`/`unlock` select; default: last principal in the file) |
| `--all` | `build --all`: compile every `[project]` entry of the pack |
| `--addr Name=addr` | inherit/library CONTRACT address (repeatable; else `fitsh.toml` `[addr]`) |
| `--header-path <dir>` | extra directory for sibling `<Name>.fitsh` header lookup (repeatable; `build`/`verify`; searched after the `fitsh.toml` `[header]` paths) |
| `--calc name=path` | explicit kernel override (repeatable; `build`/`verify`) |
| `--body name=path` | explicit function-body file override (repeatable; `build`/`verify`) |
| `--header-check` | enable the whole header/call-check feature (`build`/`verify`, default off): the cross-contract header checks and the own-function / parent / library name & shape checks; a wrong-name call otherwise fails at runtime with `CallNotExternal` |
| `--use-cache` | prefer prebuilt `.hcf1`/`.elf` over the sources and the fitsh body (`build`/`verify`) |
| `--strict` | rebuild core/compiler_builtins (drops the prebuilt `+A` caveat) |
| `--in N` / `--out N` | IO sizes for bare `.elf` packing (default 1024/1024) |
| `--profile P` | `rv64im` (default), `rv64imb`, `rv64imc`, or `rv64imcb` |
| `--mem auto\|N` | memory admission for bare `.elf` packing (`build`, `verify`, `pack`, `run`; rejected for `image`, which reads `// fitshc: mem_kib`) |
| `--hash` | rejected outright — hash ecalls are not admitted in v1 |
| `--assert-as-require-line` / `--no-assert-as-require-line` | rewrite failing `assert` expressions into failing `require` lines (receipt carries the source line); implied by `--debug` unless overridden |
| `--require-as-assert` / `--no-require-as-assert` | the inverse rewrite; mutually exclusive with `--assert-as-require-line` |
| cache | kernel builds use a private temp directory and delete it; there is no shared cache |
| `--target <dir>` | artifact root for `build`/`deploy`/`unlock`/`verify`/`image`/`pack`. Default `<fitsh.toml dir>/target` (or `[build] target`); artifacts at `<target>/<flavor>/<unit>.*` |
| `--no-input` | `image` / `run`: the `.rs` kernel takes only `out` (zero-arg form; also auto-inferred from the signature) |
| `--hex` | `image`: also print the container as `0x…` on stdout (the `= 0x` literal) |
| `--code <file>` | `verify`: bytes to compare. Defaults to `<target>/<flavor>/<unit>.code` (`.lockscript` for lockscript units); explicit `--code` wins |
| `-o <path>` | output path (`image`/`pack`: container file; default `<target>/release/<name>.hcf1`) |
| `--verbose` | print resolved kernel details |

Build environment is hermetic: ambient `RUSTFLAGS`,
`CARGO_ENCODED_RUSTFLAGS`, `RUSTC`, `RUSTC_WRAPPER` and
`RUSTC_WORKSPACE_WRAPPER` are scrubbed from the cargo child (flags travel
via `CARGO_ENCODED_RUSTFLAGS`, so paths with spaces work), and the build
key includes the tool-selection envs (`FITSHC_CARGO`, `FITSHC_RUSTC`) plus
the ambient wrapper envs, so `cargo +nightly` never shares a directory with
a stable-built one and a changed `RUSTC_WRAPPER` cannot be mistaken for a
reuse. `FITSHC_CARGO` may carry arguments (`FITSHC_CARGO='cargo +nightly'`);
`FITSHC_RUSTC` names a single rustc executable — a path with spaces works,
arguments are rejected with an explicit error because cargo runs the value
as one program path. (`.cargo/config` `[build]`/`[target]` settings of the
host are not scrubbed.)

## Inspection: `fn` / `show` / `fmt`

`fitshc fn <file.fitsh|file.fi> <name>` compiles exactly the named function
— every other declaration only registers its signature — so a contract with
errors elsewhere can still be inspected function by function. It writes
nothing and invokes no rust toolchain. The default report carries the
signature, source line range, selector, encoding type, IR and bytecode
sizes, parameter count, instruction and slot counts, the disassembly and
the decompilation; `--stats` / `--ir` / `--asm` / `--lang` / `--map` pick
sections, `--map` being the pc-to-disassembly-line table (the compiler
carries no pc-to-source-line facility, so the source line range is reported
separately instead of being invented per instruction). `fn --all --json`
compiles each function in turn and emits a size table where broken
functions appear with `"status": "error"` and rv64im kernels with
`"status": "rv64im"` (container bytes come from the kernel build).

`fitshc show <file> [name] --as <view>` picks a default view by file type:
`.fitsh`/`.fi` → `tokens`/`ir`/`asm`/`lang`; bytecode/IR blobs
(`.bc`,`.bin` / `.ir`, content-sniffed) → `hex`/`raw`/`asm`/`map`;
`.hcf1`/`.elf` → `header`/`sections`/`memory`/`image`/`hex`; `.code`
(combined with the sibling contractmap.json) → `sizes`/`abi`/`sourcemap`/
`hex`/`asm`. `--raw`/`--asm` are shorthands for `--as raw`/`--as asm`,
`--offsets` switches `hex` to a hexdump and `--json` renders the same view
machine-readably.

`fitshc fmt <file.fitsh|file.fi>` rebuilds the source from a
comment-preserving token scan: spacing follows the signature renderer —
`,` `)` `]` `:` `.` `::` attach left; `.` `::` also glue right (`a.b`,
`Lib::f`) and `:` glues right only between plain decimal numbers
(`100:248` amount:asset — annotation colons like `n: u64` keep their
space); `(` `[` hug word-ish tokens and nest after an opening bracket
(`signers([a])`, `((x))`), except that `[` keeps its space after the
`inherit` / `library` keywords (`inherit [A, B]`); the unary prefix `!`
glues right (`!r[0]`); other operators keep one space on each side.
Indentation is four spaces per brace level (`--tab` for tabs), line breaks
and blank lines are preserved (normalized to at most one blank row) and
comments/literals stay verbatim — idempotent by construction. `--check`
never writes and exits 1 when the file needs formatting, 0 when clean.

## Caching & reproducibility

There is no shared cache. Every kernel build runs in its own private temp
directory — named after a key covering the kernel source, `// fitshc:`
metadata, recipe, wrapper template, flags, rustc/cargo versions and the
packing `SpaceCap` fields — and the directory is deleted before returning.
Nothing is reused across builds and concurrent builds never share state.
(The previous shared-cache machinery — a content-addressed cache root,
atomic publish, hit validation — is retained in `rustbuild.rs` but is not
wired up.) Transitive dependencies (`mod helpers;`, `include!`, …) cannot
feed the key without building first; each build records them in
`out/deps.json` (rustc dep-info: path + SHA-256 per file) as a diagnostic
inside the private directory. The `sources` list of `<unit>.build.json`
covers the entry, `.fi` bodies, includes, the `fitsh.toml`s and the kernel
`.rs` files plus their textually scanned `mod` / `include!` / `#[path]`
dependencies — a dependency assembled only by a macro (e.g.
`include!(concat!("a", ".rs"))`) is invisible to that scan and is not
listed; the dep-info in the private directory still sees it, but both the
file and the diagnostic vanish with the build.

Builds are reproducible: output paths are remapped
(`--remap-path-prefix …=/calc/src`), `debuginfo=0`, `opt-level=z`, `lto`,
`codegen-units=1`, `panic=abort`; the same source, toolchain and flags
yield identical container bytes and image IDs. Each build also writes
`out/manifest.json` (toolchain versions, source/ELF hashes, effective
`mem_kib`, region sizes, image ID) and `out/cache.key` inside its private
directory; both vanish with it — the CLI writes nothing next to the
contract beyond the `<unit>.*` artifacts listed above, so the build is
fully described by `<unit>.build.json`.

The generated linker script discards `.eh_frame`/`.eh_frame_hdr`: any
panic or bounds-check path links `core::panicking`, and the *prebuilt*
riscv64imac core (stable recipes) carries unwind tables that would
otherwise land as an orphan section before `.text` and break the container
layout.

## Layering

- `vm::fitshc` (library) — tokenizer/parser, `collect_calc_requests`,
  `compile_with_rv64im`: pure, no file system, no processes, usable from the
  wasm/SDK builds.
- this crate — everything that touches the file system or spawns cargo/rustc.
- nodes/consensus — never compile kernels; they only decode/verify the
  already-deployed container bytes.

Design notes and the resolution-order rationale: `vm/doc/fitshc-calc.loc.md`.
