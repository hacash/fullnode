//! CLI dispatch. Configuration inspection never opens a writable store.

#[cfg(feature = "mining")]
mod mining;
mod print;
mod settings;
#[cfg(any(feature = "leveldb", feature = "redb"))]
mod supply_audit;

use print::print_config;
use settings::parse_settings;

use std::path::Path;
use std::process::ExitCode;

use app::cli::{Args, Mode};
use app::config::{Config, ConfigNames, StorageConfig};
use db::Backend;
use engine::receipts::ReceiptConfig;
use sys::ini::Ini;
use sys::Ret;

use crate::{Fullnode, FullnodeConfig, StoragePlan};

fn version(name: &str, backend: &str) -> String {
    let available = [Backend::LevelDb, Backend::Redb]
        .into_iter()
        .filter(|backend| backend.is_available())
        .map(Backend::as_str)
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{name} v{} build={} state_db=v{} backend={backend} available={available}",
        env!("CARGO_PKG_VERSION"),
        env!("HACASH_BUILD_TIME"),
        mainnet::STATE_DB_VERSION
    )
}

fn usage(name: &str) -> String {
    format!("Usage: {name} [--config PATH | PATH] [--data-dir PATH] [--memory]\n\
       {name} [--config PATH | PATH] [--data-dir PATH] --rewind-to HEIGHT (offline, discards newer blocks)\n\
       {name} [--config PATH | PATH] [--data-dir PATH] --check-config\n\
       {name} [--config PATH | PATH] [--data-dir PATH] --print-config\n\n\
  -h, --help       Show help\n\
  -V, --version    Show version\n\n\
Configuration checks cover storage, chain, transaction pool, P2P, API and mining settings. Run restores the mainnet Chain and starts the Node, P2P service and configured mining services.")
}

struct IniPresentation {
    #[cfg(feature = "mining")]
    message: String,
    receipt_enable: bool,
    receipt_config: ReceiptConfig,
}

fn storage_plan(
    memory: bool,
    config: &StorageConfig,
    default_backend: Backend,
    receipts: Option<ReceiptConfig>,
) -> Ret<StoragePlan> {
    let requested: Option<Backend> = match config.backend.as_deref() {
        None | Some("auto") => None,
        Some(value) => Some(value.parse()?),
    };
    if memory {
        if let Some(backend) = requested {
            backend.require_available()?;
        }
        return Ok(StoragePlan::Memory { receipts });
    }
    #[cfg(all(feature = "redb", feature = "leveldb"))]
    let requested = match requested {
        None => db::Database::existing_backend(&config.data_dir)?,
        explicit => explicit,
    };
    Ok(StoragePlan::Persistent {
        data_dir: config.data_dir.clone(),
        backend: requested.unwrap_or(default_backend),
        small_machine: config.small_machine,
        sync: config.sync,
        receipts,
    })
}

fn configure<T>(
    args: &Args,
    default_file: &str,
    default_backend: Backend,
    parse: impl FnOnce(&mut Ini<'_>, bool, &engine::receipts::Features) -> Ret<T>,
) -> Ret<(FullnodeConfig, Config, T, IniPresentation)> {
    let names = ConfigNames {
        file: Path::new(default_file),
        data_dir_env: "HACASH_DATA_DIR",
        small_machine_env: "HACASH_DB_SMALL_MACHINE",
        sync_env: "HACASH_DB_SYNC",
    };
    let (source, ((mut settings, presentation), extra)) =
        Config::load_with(args, names, |ini, warnings| {
            let (settings, presentation) = parse_settings(ini, warnings)?;
            let extra = parse(ini, args.memory, &presentation.receipt_config.features)?;
            Ok(((settings, presentation), extra))
        })?;
    settings.runtime = source.runtime;
    settings.storage = storage_plan(
        args.memory,
        &source.storage,
        default_backend,
        presentation
            .receipt_enable
            .then(|| presentation.receipt_config.clone()),
    )?;
    let host = FullnodeConfig::new(settings).map_err(|mut error| {
        if error.is("database_data_dir_required") {
            error.msg.push_str(
                ". Set --data-dir PATH, HACASH_DATA_DIR, or [database].data_dir, or use --memory.",
            );
        }
        error.msg = format!("{}: {}", source.source().display(), error.msg);
        error
    })?;
    Ok((host, source, extra, presentation))
}

#[cfg(any(feature = "leveldb", feature = "redb"))]
fn check_existing_state(host: &FullnodeConfig) -> sys::Rerr {
    use base::state::StateRead;
    let StoragePlan::Persistent {
        data_dir, backend, ..
    } = &host.storage
    else {
        return Ok(());
    };
    let Some(existing) = db::Database::existing_backend(data_dir)? else {
        return Ok(());
    };
    if existing != *backend {
        return Err(sys::errf!(
            "archive backend {} conflicts with {}",
            existing.as_str(),
            backend.as_str()
        ));
    }
    let mainnet = mainnet::Mainnet {
        diamond_form: host.chain.diamond_form,
    };
    let check = db::with_existing_state(
        data_dir,
        mainnet::STATE_DB_VERSION,
        mainnet::params::address_policy().context(),
        |state| {
            let validation = || -> sys::Rerr {
                state.verify_identity(
                    mainnet::params::MAINNET_CHAIN_ID,
                    mainnet::params::GENESIS_HASH.into(),
                )?;
                mainnet.validate_diamond_form(
                    state.get(base::corestate::DIAMOND_FORM_KEY)?.as_deref(),
                )?;
                if host
                    .chain
                    .options
                    .height_max
                    .is_some_and(|max| max < state.checkpoint().height())
                {
                    return Err(sys::errf!("[chain].height_max is below the stored checkpoint. Use --rewind-to HEIGHT offline to discard newer blocks."));
                }
                Ok(())
            };
            Ok(validation())
        },
    );
    match check {
        Ok(validation) => validation,
        Err(e) => {
            eprintln!("warning: existing state not verified: {e}");
            Ok(())
        }
    }
}

/// Parse command-line arguments, load settings and assemble the host for run mode.
pub fn launch<T>(
    name: &'static str,
    default_file: &'static str,
    default_backend: Backend,
    parse: impl FnOnce(&mut sys::ini::Ini<'_>, bool, &engine::receipts::Features) -> Ret<T>,
    print: impl FnOnce(&T),
    assemble: impl FnOnce(FullnodeConfig, T) -> Ret<Fullnode>,
) -> ExitCode {
    launch_with_policy(
        name,
        default_file,
        default_backend,
        parse,
        |_, _| Ok(()),
        print,
        assemble,
    )
}

/// Apply an embedding application's resource policy after validation and
/// environment overrides. Printing and running use the same effective limits.
pub fn launch_with_policy<T>(
    name: &'static str,
    default_file: &'static str,
    default_backend: Backend,
    parse: impl FnOnce(&mut sys::ini::Ini<'_>, bool, &engine::receipts::Features) -> Ret<T>,
    policy: impl FnOnce(&mut FullnodeConfig, &mut T) -> sys::Rerr,
    print: impl FnOnce(&T),
    assemble: impl FnOnce(FullnodeConfig, T) -> Ret<Fullnode>,
) -> ExitCode {
    #[cfg(any(feature = "leveldb", feature = "redb"))]
    if name == "fullnode"
        && std::env::args_os()
            .nth(1)
            .is_some_and(|arg| arg == "supply-audit")
    {
        return supply_audit::run(std::env::args_os().skip(2)).unwrap_or_else(|error| {
            eprintln!("{name} supply-audit: {error}");
            ExitCode::FAILURE
        });
    }
    let mut rewind = None;
    let args = match Args::parse_with(std::env::args_os().skip(1), |arg, values| {
        if arg != "--rewind-to" {
            return Ok(false);
        }
        if rewind.is_some() {
            return Err(app::cli::ParseError::new("repeated --rewind-to"));
        }
        rewind = Some(
            values
                .next()
                .and_then(|v| v.to_str()?.parse::<u64>().ok())
                .ok_or_else(|| app::cli::ParseError::new("--rewind-to requires a height"))?,
        );
        Ok(true)
    }) {
        Ok(args) => args,
        Err(error) => {
            eprintln!("{name}: {error} (see --help)");
            return ExitCode::from(2);
        }
    };
    if rewind.is_some() && (args.mode != Mode::Run || args.memory) {
        eprintln!("--rewind-to requires a separate command and persistent storage");
        return ExitCode::from(2);
    }
    match args.mode {
        Mode::Help => {
            println!("{}", usage(name));
            #[cfg(any(feature = "leveldb", feature = "redb"))]
            if name == "fullnode" {
                println!("Use fullnode supply-audit --help for snapshot inspection and export.");
            }
            return ExitCode::SUCCESS;
        }
        Mode::Version => {
            println!("{}", version(name, default_backend.as_str()));
            return ExitCode::SUCCESS;
        }
        _ => {}
    }
    let result = (|| -> sys::Rerr {
        let (mut host, source, mut extra, presentation) =
            configure(&args, default_file, default_backend, parse)?;
        policy(&mut host, &mut extra)?;
        #[cfg(all(target_os = "linux", feature = "leveldb"))]
        if host.small_machine() {
            db::configure_node_process();
        }
        for warning in source.warnings() {
            eprintln!("warning: {warning}");
        }
        if let Some(target) = rewind {
            #[cfg(any(feature = "leveldb", feature = "redb"))]
            {
                let root = host
                    .storage
                    .data_dir()
                    .ok_or_else(|| sys::errf!("persistent storage required"))?;
                if db::Database::existing_backend(root)?.is_none() {
                    return Err(sys::errf!(
                        "no existing block archive in {}",
                        root.display()
                    ));
                }
                let store = host.storage.open()?;
                let mut options = host.chain.options;
                options.height_max = None;
                options.rewind_to = Some(target);
                crate::display::with_recovery(true, |notify| {
                    mainnet::boot_chain_with_options(
                        store.as_ref(),
                        host.chain.unstable_block,
                        || false,
                        options,
                        host.chain.diamond_form,
                        notify,
                    )
                })?;
                println!("Local chain rewound to {target}. External indexes may need rebuilding.");
                return Ok(());
            }
            #[cfg(not(any(feature = "leveldb", feature = "redb")))]
            return Err(sys::errf!(
                "cannot rewind to {target} without persistent storage"
            ));
        }
        match args.mode {
            Mode::Check => {
                #[cfg(any(feature = "leveldb", feature = "redb"))]
                check_existing_state(&host)?;
                println!("Configuration valid. Storage: {}", host.storage.name());
                Ok(())
            }
            Mode::Print => {
                print_config(&host, &source, &presentation);
                print(&extra);
                Ok(())
            }
            Mode::Run => {
                if host.display.enable {
                    sys::display::line(&version(name, host.storage.name()));
                }
                if host.display.enable && presentation.receipt_enable {
                    let receipt = &presentation.receipt_config;
                    let mut names = vec![];
                    for &(section, flags) in settings::COLLECTIONS {
                        for &(key, group) in flags {
                            if receipt.features.any(group) {
                                let prefix = section.strip_prefix("receipt.collect.").unwrap_or("");
                                names.push(if prefix.is_empty() {
                                    key.to_owned()
                                } else {
                                    format!("{prefix}.{key}")
                                });
                            }
                        }
                    }
                    sys::display::line(&format!("Receipts [{}] open_height={} keep_blocks={} (collection changes do not backfill history)", names.join(", "), receipt.open_height, receipt.keep_blocks));
                }
                drop(source);
                drop(presentation);
                match assemble(host, extra) {
                    Ok(opened) => opened.run(),
                    Err(error) if error.is("host_start_cancelled") => Ok(()),
                    Err(error) => Err(error),
                }
            }
            _ => unreachable!(),
        }
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            sys::notice!("{name}: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(feature = "test-support")]
pub mod test_support {
    use super::*;

    pub fn parse_receipt(ini: &mut Ini<'_>) -> Ret<(bool, ReceiptConfig)> {
        settings::parse_receipt(ini)
    }

    pub fn parse_settings(
        ini: &mut Ini<'_>,
        warnings: &mut Vec<String>,
    ) -> Ret<crate::FullnodeSettings> {
        super::parse_settings(ini, warnings).map(|(settings, _)| settings)
    }
}
