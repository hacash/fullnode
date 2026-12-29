//! CLI dispatch. Configuration checks and printing stop before opening storage.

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
       {name} [--config PATH | PATH] [--data-dir PATH] --check-config\n\
       {name} [--config PATH | PATH] [--data-dir PATH] --print-config\n\n\
  -h, --help       Show help\n\
  -V, --version    Show version\n\n\
Configuration checks cover storage, chain, transaction pool, P2P, API and mining settings. Run restores the mainnet Chain and starts the Node, P2P service and configured mining services.")
}

/// Defaults applied before explicit INI settings and collection overrides.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReceiptDefaults {
    /// Collection disabled, with the standard feature subset preselected.
    Standard,
    /// Collection enabled with every registered feature selected.
    All,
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
    receipt_defaults: ReceiptDefaults,
    parse: impl FnOnce(&mut Ini<'_>, bool) -> Ret<T>,
) -> Ret<(FullnodeConfig, Config, T, IniPresentation)> {
    let names = ConfigNames {
        file: Path::new(default_file),
        data_dir_env: "HACASH_DATA_DIR",
        small_machine_env: "HACASH_DB_SMALL_MACHINE",
        sync_env: "HACASH_DB_SYNC",
    };
    let (source, ((mut settings, presentation), extra)) =
        Config::load_with(args, names, |ini, warnings| {
            let settings = parse_settings(ini, warnings, receipt_defaults)?;
            let extra = parse(ini, args.memory)?;
            Ok((settings, extra))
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
    let host = FullnodeConfig::validate(settings, args.mode == Mode::Run).map_err(|mut error| {
        if error.is("database_data_dir_required") {
            error.msg.push_str(". Set --data-dir PATH, HACASH_DATA_DIR, or [database].data_dir, or use --memory.");
        }
        error
    })?;
    Ok((host, source, extra, presentation))
}

/// Parse command-line arguments, load settings and assemble the host for run mode.
pub fn launch<T>(
    name: &'static str,
    default_file: &'static str,
    default_backend: Backend,
    parse: impl FnOnce(&mut sys::ini::Ini<'_>, bool) -> Ret<T>,
    print: impl FnOnce(&T),
    assemble: impl FnOnce(FullnodeConfig, T) -> Ret<Fullnode>,
) -> ExitCode {
    launch_with_receipt_defaults(
        name,
        default_file,
        default_backend,
        ReceiptDefaults::Standard,
        parse,
        print,
        assemble,
    )
}

/// Launch a host with its own defaults for omitted receipt settings.
pub fn launch_with_receipt_defaults<T>(
    name: &'static str,
    default_file: &'static str,
    default_backend: Backend,
    receipt_defaults: ReceiptDefaults,
    parse: impl FnOnce(&mut sys::ini::Ini<'_>, bool) -> Ret<T>,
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
    let args = match Args::parse(std::env::args_os().skip(1)) {
        Ok(args) => args,
        Err(error) => {
            eprintln!("{name}: {error} (see --help)");
            return ExitCode::from(2);
        }
    };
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
        let (host, source, extra, presentation) = configure(
            &args,
            default_file,
            default_backend,
            receipt_defaults,
            parse,
        )?;
        for warning in source.warnings() {
            eprintln!("warning: {warning}");
        }
        match args.mode {
            Mode::Check => {
                println!("Configuration valid for supported settings. Other values are unchecked. Storage: {}", host.storage.name());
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
            eprintln!("{name}: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(feature = "test-support")]
pub mod test_support {
    use super::*;

    pub fn parse_receipt(ini: &mut Ini<'_>) -> Ret<(bool, ReceiptConfig)> {
        settings::parse_receipt(ini, ReceiptDefaults::Standard)
    }

    pub fn parse_settings(
        ini: &mut Ini<'_>,
        warnings: &mut Vec<String>,
    ) -> Ret<crate::FullnodeSettings> {
        super::parse_settings(ini, warnings, ReceiptDefaults::Standard)
            .map(|(settings, _)| settings)
    }
}
