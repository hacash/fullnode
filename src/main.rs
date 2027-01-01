use std::process::ExitCode;

fn main() -> ExitCode {
    let default_backend = if cfg!(feature = "leveldb") && (cfg!(windows) || !cfg!(feature = "redb"))
    {
        fullnode::Backend::LevelDb
    } else {
        fullnode::Backend::Redb
    };
    fullnode::launch(
        "fullnode",
        "hacash.config.ini",
        default_backend,
        |_, _, _| Ok(()),
        |_| {},
        |host, ()| {
            let app = fullnode::tokio_host::process(host.runtime_config())?;
            host.open(app)
        },
    )
}
