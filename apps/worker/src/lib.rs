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
    let text = match args.as_slice() {
        [] => {
            let path = std::env::current_exe()?.with_file_name(file);
            if path.try_exists()? {
                std::fs::read_to_string(path)?
            } else {
                String::new()
            }
        }
        [flag, path] if flag == "--config" || flag == "-c" => std::fs::read_to_string(path)?,
        [flag] if flag == "--version" || flag == "-V" => {
            println!("{version}");
            return Ok(());
        }
        [flag] if flag == "--help" => {
            println!("--config {file}   [default] connect, supervene, nonce_chunk, nonce_max, notice_wait, pending_dir   [gpu] use_opencl, platform_id, device_ids, work_groups, local_size, unit_size");
            return Ok(());
        }
        _ => bail!("expected --config {file}"),
    };
    sys::display::line(&version);
    let (worker, devices) = Worker::open(miner, &text).await?;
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
        let (_worker, devices) = Worker::open(miner, text).await?;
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
