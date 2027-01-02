# Hacash Fullnode

A Rust implementation of the Hacash full node. The `fullnode` executable runs the mainnet chain, syncs blocks over P2P, and manages the transaction pool. It can also serve the HTTP API, collect receipts, and coordinate block and diamond mining.

## Build and Run

### Prerequisites

Use current stable Rust and a native build toolchain. On Debian or Ubuntu:

```sh
rustup update stable
sudo apt install build-essential pkg-config
```

Check out `base`, `protocol`, `kit`, `hvm`, `mainnet`, and `fullnode` under the same parent directory. Cargo resolves these repositories by relative path. Run the following commands from `fullnode`.

### Build the full node

```sh
cargo build --release --locked --bin fullnode
```

The default build includes `tokio-host`, `redb`, `http-api`, and `mining`. HTTP and mining stay disabled until enabled in the configuration.

For native LevelDB, install CMake and build with the following features:

```sh
cargo build --release --locked --bin fullnode \
  --no-default-features --features tokio-host,leveldb,http-api,mining
```

To include both backends, add `--features leveldb` to the default build. Under `[database]`, `backend = auto` (or omitting the key) reuses the existing archive. For a new directory, dual-backend builds default to LevelDB on Windows and redb on macOS. Use `backend = leveldb` or `backend = redb` to select explicitly. Changing the setting does not convert data. Use separate directories for different backends.

Official Linux builds use LevelDB. The musl archive also includes a separate redb-only `fullnode_redb`. Run `--version` to see the executable's default and available backends.

### Configure and start

Copy the [minimal mainnet configuration](doc/hacash.config.ini), check the settings, then start the node:

```sh
cp doc/hacash.config.ini ./hacash.config.ini
./target/release/fullnode --config "$PWD/hacash.config.ini" --check-config
./target/release/fullnode --config "$PWD/hacash.config.ini"
```

The release includes both the runnable INI and the [annotated reference](doc/hacash.config.ini.example) for each program. Every omitted boolean is false. The runnable node template explicitly enables HTTP. Workers need their corresponding mining service and your own payout settings.

When upgrading, start from the new templates. Old names are rejected. Replace disabled P2P options with `offline`, `disable_discovery`, `outbound_only` and `ignore_stable_nodes` as appropriate. Use `[display] quiet=true` to suppress routine output on stdout, including sync progress, P2P summaries and automatic bids. Warnings and errors still go to stderr. Under `[chain]`, enable `recent_blocks` for /block/recent and `average_fee_purity` for sampled fee quotes. Both may change on restart. Set `diamond_form=true` at initialization for address-based HACD name lists. Databases created with the previous always-on index require this setting on every restart. To change the choice, initialize a separate data directory. The index has no contract interface. Remove `[mint]`, the receipt master switch and the core group. Explicitly select any previously implicit categories. Automatic bidding now requires `[diamond_miner] auto_bid=true` even when mining is enabled.

Use `--print-config` to inspect effective settings with secrets omitted. Use `--check-config` for static validation and read-only checks of an existing offline database. If the state is busy or cannot be inspected, the command warns that startup still needs to verify it. Neither command starts services.

Use lowercase `true` and `false` for booleans, including database environment overrides. Repeated sections or keys, unknown names and empty boolean values are errors. Ports must be in the range 1–65535.

- **Paths.** The node looks for `hacash.config.ini` beside the executable and resolves relative config paths there. All relative paths in INI files, command arguments and environment overrides resolve beside the executable. Use absolute paths to retain data stored elsewhere.
- **Storage.** The example stores data in `./hacash_mainnet_data`. The lookup order is `--data-dir`, `HACASH_DATA_DIR`, then `[database].data_dir`. Use `--memory` for a temporary node.
- **Networking.** The example listens on `0.0.0.0:3337`. In `[p2p]`, set `outbound_only = true` for outbound connections only or `offline = true` to run offline.
- **Sync.** Keep `fast_sync = false` under `[chain]` for full historical validation. A positive `height_max` below the stored tip prevents startup. To discard newer canonical blocks, stop the node and run `fullnode --config PATH --rewind-to HEIGHT` once. This exits without starting services. Set the sync limit separately if the node should stay at that height.
- **HTTP.** The bundled configuration enables `[server]` on `127.0.0.1:8081`. Check `/status` for node status and `/capabilities` or `/openapi.json` for available routes.
- **Receipts.** Select each category explicitly under `[receipt.collect]` or its subsections. The first selection enables storage. Changes only affect future execution.

### Check HAC supply

Set `supply_audit = true` in `[chain]` to check the restored canonical head once at startup, before networking starts. The default is off. The scan includes blocks above the stable checkpoint and may delay startup. It reads balances, open channel deposits, and the exact `_hac.reconcile` record. Rebuild any state created before this record was introduced.

The node prints the height, block hash, holdings, expected supply including the genesis allocation, and the exact difference in HAC. A mismatch or read error prints a warning and startup continues. The check runs independently of receipt collection and `[display].quiet`. Quiet mode hides successful audit reports and retains warnings.

For a separate inspection of the stable checkpoint, the same executable also supports the following commands. Stop the node before using `--data-dir`. On Unix, `--snapshot` can read a running node's published snapshot.

```sh
./target/release/fullnode supply-audit --data-dir ./hacash_mainnet_data --top 10
./target/release/fullnode supply-audit --snapshot ./hacash_mainnet_data/state_v2 --dump balances.tsv
```

The subcommand exits with code 0 for a match, 2 for a mismatch, or 1 for an error. The dump path must be new.

### Mining workers

The node serves mining work over HTTP. Separate workers perform the hashing.

```sh
cargo build --release --locked -p worker --bins
```

Worker configuration uses `[worker]` with `connect`, `threads`, `notice_wait_secs`, `pending_dir` and `nonce_chunk`. Run either worker with `--check-config` to validate the file without opening the pending queue or contacting the node.

Enable the HTTP server and configure `[miner]` for [poworker](doc/poworker.config.ini.example) or `[diamond_miner]` for [diaworker](doc/diaworker.config.ini.example). Set the reward address and, for diamond mining, the bid password. For GPU mining, install the OpenCL development libraries, add `--features opencl` to the worker build, and set `enable = true` under `[gpu]` in the worker configuration.

## Architecture

| Component | Responsibility |
| --- | --- |
| [fullnode](src/lib.rs) | CLI, configuration, storage selection, service startup and shutdown |
| [runtime-tokio](runtime-tokio/src/lib.rs) and [http-axum](http-axum/src/lib.rs) | Host runtime and HTTP adapters |
| [mainnet](mainnet/src/lib.rs) | Action types, consensus, execution, fork choice, and admission policy |
| [api](api/src/lib.rs) and [hvm-api](hvm-api/src/lib.rs) | Node, ledger, mining, and contract endpoints |
| [miner](miner/src/lib.rs) | Block templates, submissions, and diamond bidding |
| `../base`, `../protocol`, `../mainnet` | Shared types, transaction execution, ledger operations, and mainnet parameters |
| `../kit` | Chain engine, storage, transaction pool, and node |
| `../kit/transport`, `../hvm` | Network transport and contract execution, respectively |

The [CLI](src/cli/mod.rs) loads and validates settings. [Assembly](src/assembly/prepare.rs) restores the chain and builds the pool and node. [Startup](src/services/startup.rs) starts the configured services. Press Ctrl-C for a coordinated shutdown.

The node validates and executes incoming blocks, then applies fork choice. As blocks become stable, the node persists them and makes them available to indexers.

To run the node test suite, check out `fullnodetest` alongside the other repositories and run `bash ../fullnodetest/scripts/test-fullnode.sh`.

## Customization

### Runtime selection

The CLI requires `tokio-host`. It uses [process](src/tokio_host.rs) to install the runtime and process signals before opening the node. Embedded nodes can choose `tokio_host::app` and manage shutdown themselves. Pass the resulting `App` to `config.open(app)`.

For another host, disable default features and supply `App::new(runtime)`. Add `with_http(server)` if the node enables the API. The `http-api` feature provides the routes independently of the server. Run `cargo check --locked --lib --no-default-features --features redb,http-api,mining` to check this combination.

### Independent chains

[DerivedEngine](mainnet/src/execution/derived.rs) reuses Hacash execution rules and HVM with a distinct chain ID, genesis block, initial state, and host calls. Pass the engine, a separate storage plan, and your own boot nodes to [DerivedConfig::new](src/derived.rs). Keep the network isolated from mainnet and supply a chain-specific block producer if needed.

### Indexers and explorers

Implement `chain::Indexer<mainnet::MainnetChain>` and register its factory with [FullnodeConfig::with_indexer](src/config.rs) before opening the node. The host calls `scan` on startup and as the stable chain advances. Resume from your own checkpoint and honor the stop callback. A standalone explorer can use the HTTP API.

### Other extensions

- Add HTTP routes with [Fullnode::with_routes](src/fullnode.rs) or attach a background service with `Fullnode::with_service` before startup.
- Tune pool capacities and minimum fee purity in `[txpool]`. Use `FullnodeConfig::with_pool_policy` to replace the admission policy.

## Run GitHub Actions

Only **Release candidate** listens for pushes to `main`. Ordinary pushes show
as skipped. The build requires the tip commit's full message to match
`Release candidate vX.Y.Z` with the current workspace version. Pull requests
do not trigger workflows. In [Actions](https://github.com/hacash/fullnode/actions),
select **CI** to check a branch or **Linux build images** to publish the build
images, then click **Run workflow**. Run the image workflow on `main` after
changing the Dockerfile, install.sh or musl.sh in `release/docker/`.

## Prepare a GitHub release

Start on a clean, published `main` in fullnode. Commit and push the intended
revisions of all ten sibling repositories listed in `release/dependencies.toml`.
Use Python 3.11+, Cargo and Git with push access to main. The release command
does not require GitHub CLI. For private siblings, configure the Actions secret
`HACASH_REPOS_TOKEN` with read access to their contents.

```sh
./release.sh release 1.5.1
```

On Windows use `release.bat release 1.5.1`. Keep the terminal open until the
push finishes. Each sibling must have a clean working tree, including staged
and untracked files, and its HEAD must be reachable from a branch on GitHub
under `hacash/<repo>`. The command rechecks these conditions before committing.

The command prepares the version and dependency locks in temporary checkouts.
By default it verifies release inputs and runs `cargo check` on all targets
in the fullnode workspace. GitHub handles release builds and packaging.
On Linux, `release.sh release` automatically loads `../../p2-env/env.sh`
relative to the script when available, unless `PKG_CONFIG_SYSROOT_DIR` is set.

For a full local build and test before pushing, use

```sh
./release.sh release 1.5.1 --build
```

This mode builds the optimized SDK, reports WASM sizes, tests the SDK and
Explorer bridge, runs the release tooling and fullnode workspace tests, and
packages native tools, workers and Desktop for the host. Linux x64 also builds
the musl package. Install the [SDK build tools](https://github.com/hacash/sdk#readme),
Node.js, npm and the host's Desktop build dependencies first. On Linux x64
install the Rust `x86_64-unknown-linux-musl` target as well.

If a check fails, the command stops before committing or pushing. After all
checks pass, it copies the version and lock files back and pushes the
`Release candidate v1.5.1` commit to main. A failed push can be retried with
the same command, which repeats the checks before pushing the existing commit.

[Actions](https://github.com/hacash/fullnode/actions) runs CI, builds and tests
ten packages, then creates a draft with the packages, manifest and checksums.
Once the upload finishes, edit the draft in
[Releases](https://github.com/hacash/fullnode/releases) and click **Publish release**
to create the tag and publish.

Manually starting **Release candidate** or running `./release.sh preview`
only builds and tests the packages. To create a draft from a manual preview,
run **Promote release candidate** on `main` with `draft` and the successful
run ID and attempt, or use `./release.sh draft RUN_ID.ATTEMPT`.

If Actions failed, rerun the failed
jobs there. For a failed draft upload, rerun **Promote release candidate** to
resume without rebuilding. An existing draft for a different commit requires
review.
