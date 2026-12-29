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

Copy the [mainnet example](doc/hacash.config.ini.example), check the settings, then start the node:

```sh
cp doc/hacash.config.ini.example ./hacash.config.ini
./target/release/fullnode --config "$PWD/hacash.config.ini" --check-config
./target/release/fullnode --config "$PWD/hacash.config.ini"
```

Use `--print-config` to inspect effective settings. Both inspection commands return before opening storage or starting services.

- **Paths.** The node looks for `hacash.config.ini` beside the executable and resolves relative config paths there. Relative data paths resolve from the working directory.
- **Storage.** The example stores data in `./hacash_mainnet_data`. The lookup order is `--data-dir`, `HACASH_DATA_DIR`, then `[database].data_dir`. Use `--memory` for a temporary node.
- **Networking.** The example listens on `0.0.0.0:3337`. In `[p2p]`, set `listen_port = 0` for outbound connections only or `enable = false` to run offline.
- **Sync.** Keep `fast_sync = false` under `[chain]` for full historical validation. Lowering `height_max` to a positive value below the local tip truncates canonical history on startup.
- **HTTP.** The bundled configuration enables `[server]` on `127.0.0.1:8081`. Check `/status` for node status and `/capabilities` or `/openapi.json` for available routes.
- **Receipts.** Set `enable = true` under `[receipt]` and select the fields to store under `[receipt.collect]` and its subsections.

### Check HAC supply

Set `supply_audit = true` in `[chain]` to check the restored canonical head once at startup, before networking starts. The default is off. The scan includes blocks above the stable checkpoint and may delay startup. It reads balances, open channel deposits, and the exact `_hac.reconcile` record. Rebuild any state created before this record was introduced.

The node prints the height, block hash, holdings, expected supply including the genesis allocation, and the exact difference in HAC. A mismatch or read error prints a warning and startup continues. The check is independent of receipt collection and `[display].enable`.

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

Enable the HTTP server and configure `[miner]` for [poworker](doc/poworker.config.ini.example) or `[diamond_miner]` for [diaworker](doc/diaworker.config.ini.example). Set the reward address and, for diamond mining, the bid password. For GPU mining, install the OpenCL development libraries, add `--features opencl` to the worker build, and set `use_opencl = true` under `[gpu]` in the worker configuration.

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
