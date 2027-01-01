#![deny(unsafe_code)]

mod config;
#[cfg(feature = "opencl")]
mod gpu;
mod round;
mod scan;
mod submit;
mod work;

use anyhow::{bail, Result};
use reqwest::Client;
use std::{
    sync::{atomic::Ordering::Relaxed, Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    task::JoinSet,
    time::{self, sleep},
};
use work::{Solution, Work};

const HTTP_TIMEOUT_MARGIN_SECS: u64 = 10;

#[derive(Clone, Copy)]
pub enum Miner {
    Block,
    Diamond,
}

enum Device {
    Cpu(usize),
    #[cfg(feature = "opencl")]
    Gpu(Box<worker_opencl::Device>),
}

struct Worker {
    client: Client,
    url: String,
    miner: Miner,
    wait: u64,
    limit: u128,
    outbox: submit::Outbox,
    #[cfg(feature = "testsleep")]
    block_interval: Option<Duration>,
}

#[tokio::main(flavor = "current_thread")]
pub async fn run(miner: Miner) -> Result<()> {
    let file = match miner {
        Miner::Block => "poworker.config.ini",
        Miner::Diamond => "diaworker.config.ini",
    };
    let name = match miner {
        Miner::Block => "poworker",
        Miner::Diamond => "diaworker",
    };
    let version = format!(
        "{name} v{} build={} opencl={}",
        env!("CARGO_PKG_VERSION"),
        env!("HACASH_BUILD_TIME"),
        cfg!(feature = "opencl")
    );
    #[cfg(feature = "testsleep")]
    let version = format!("{version} testsleep=true");
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mut args = args.iter();
    let mut check = false;
    let mut path = None;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--version" | "-V" => {
                println!("{version}");
                return Ok(());
            }
            "--help" | "-h" => {
                println!("[--config {file}] [--check-config]   [worker] connect, threads, nonce_chunk, notice_wait_secs, pending_dir   [gpu] enable, platform_id, device_ids, work_groups, local_size, unit_size");
                return Ok(());
            }
            "--check-config" if !check => check = true,
            "--config" | "-c" if path.is_none() => {
                path = Some(
                    args.next()
                        .ok_or_else(|| anyhow::anyhow!("missing config path"))?
                        .as_str(),
                )
            }
            _ => bail!("unexpected option {flag}"),
        }
    }
    let source = sys::ini::executable_path(path.unwrap_or(file))?;
    let text = if path.is_none() && !check && !source.try_exists()? {
        String::new()
    } else {
        std::fs::read_to_string(&source)
            .map_err(|e| anyhow::anyhow!("{}: {e}", source.display()))?
    };
    let settings = config::Settings::parse(miner, &text)
        .map_err(|e| anyhow::anyhow!("{}: {e}", source.display()))?;
    if check {
        println!("Configuration valid for {name}");
        return Ok(());
    }
    sys::display::line(&version);
    let (worker, devices) = Worker::open(miner, settings).await?;
    let run = async {
        loop {
            if let Err(e) = worker.cycle(&devices).await {
                sys::notice!("{e:#}");
                sleep(Duration::from_secs(2)).await;
            }
        }
    };
    #[cfg(unix)]
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let terminate = async {
        #[cfg(unix)]
        term.recv().await;
        #[cfg(not(unix))]
        std::future::pending::<()>().await;
    };
    tokio::select! {
        _ = run => {},
        _ = terminate => {},
        r = tokio::signal::ctrl_c() => r?,
    }
    Ok(())
}

#[cfg(feature = "test-support")]
pub mod test_support {
    pub use super::{
        submit::{confirmed, valid_reply},
        work::Solution,
    };
    use super::{Device, Duration, Miner, Worker};

    /// Configured pacing and CPU chunk size per device (None for GPU).
    pub async fn open(
        miner: Miner,
        text: &str,
    ) -> anyhow::Result<(Option<Duration>, Vec<Option<usize>>)> {
        let (_worker, devices) =
            Worker::open(miner, super::config::Settings::parse(miner, text)?).await?;
        #[cfg(feature = "testsleep")]
        let interval = _worker.block_interval;
        #[cfg(not(feature = "testsleep"))]
        let interval = None;
        let chunks = devices
            .iter()
            .map(|d| match &*d.lock().unwrap() {
                Device::Cpu(n) => Some(*n),
                #[cfg(feature = "opencl")]
                Device::Gpu(_) => None,
            })
            .collect();
        Ok((interval, chunks))
    }
}
