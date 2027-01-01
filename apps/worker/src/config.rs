//! Open the HTTP client, outbox and CPU or OpenCL devices specified in the worker
//! settings.

#[cfg(feature = "opencl")]
use super::gpu;
use super::{submit, Arc, Device, Duration, Miner, Mutex, Worker};
use anyhow::{ensure, Result};
use reqwest::Client;
use sys::ini::Ini;

pub(super) struct Settings {
    url: String,
    wait: u64,
    limit: u128,
    pending: std::path::PathBuf,
    threads: usize,
    chunk: usize,
    #[cfg(feature = "testsleep")]
    block_interval: Option<Duration>,
    #[cfg(feature = "opencl")]
    gpu: Option<(usize, usize, u32, usize, Vec<usize>)>,
}

impl Settings {
    pub(super) fn parse(miner: Miner, text: &str) -> Result<Self> {
        let mut ini = Ini::parse(text)?;
        let mut conf = ini.take("worker");
        let addr = conf
            .take("connect")
            .unwrap_or("127.0.0.1:8081")
            .trim_end_matches('/');
        let addr = addr.strip_prefix("http://").unwrap_or(addr);
        ensure!(
            !addr.is_empty() && !addr.contains("://"),
            "expected HTTP host:port"
        );
        let url = format!("http://{addr}");
        reqwest::Url::parse(&url)?;
        let wait = conf.value("notice_wait_secs", 45u64)?;
        ensure!((1..=300).contains(&wait), "notice_wait_secs must be 1..300");
        let limit = match miner {
            Miner::Block => conf.value("nonce_max", 1u128 << 32)?,
            Miner::Diamond => 1u128 << 64,
        };
        ensure!(
            limit > 0 && (!matches!(miner, Miner::Block) || limit <= 1u128 << 32),
            "nonce_max must be 1..4294967296"
        );
        let pending =
            sys::ini::executable_path(conf.take("pending_dir").unwrap_or("worker-pending"))?;
        ensure!(!pending.as_os_str().is_empty(), "empty pending_dir");
        let threads = conf.value("threads", 2usize)?;
        let chunk = conf.value("nonce_chunk", 4096usize)?;
        ensure!((1..=512).contains(&threads), "threads must be 1..512");
        ensure!((1..=4096).contains(&chunk), "nonce_chunk must be 1..4096");
        #[cfg(feature = "testsleep")]
        let block_interval = if matches!(miner, Miner::Block) {
            let ms = conf.value("block_interval_ms", 5000u64)?;
            ensure!((1..=600_000).contains(&ms), "invalid block_interval_ms");
            Some(Duration::from_millis(ms))
        } else {
            None
        };
        conf.finish()?;
        let mut gpu = ini.take("gpu");
        let enabled = gpu.flag("enable")?;
        let groups = gpu.value("work_groups", 32usize)?;
        let local = gpu.value("local_size", 64usize)?;
        let units = gpu.value("unit_size", 1u32)?;
        let platform = gpu.value("platform_id", 0usize)?;
        let ids = gpu
            .list("device_ids")
            .map(str::parse::<usize>)
            .collect::<Result<Vec<_>, _>>()?;
        ensure!(
            groups
                .checked_mul(local)
                .and_then(|n| n.checked_mul(units as usize))
                .is_some_and(|n| (1..=u32::MAX as usize).contains(&n)),
            "invalid [gpu] batch size"
        );
        gpu.finish()?;
        ini.finish()?;
        let paced = cfg!(feature = "testsleep") && matches!(miner, Miner::Block);
        ensure!(
            !enabled || paced || cfg!(feature = "opencl"),
            "build with --features opencl to use GPU"
        );
        #[cfg(not(feature = "opencl"))]
        let _ = (platform, ids);
        Ok(Self {
            url,
            wait,
            limit,
            pending,
            threads: if paced { 1 } else { threads },
            chunk,
            #[cfg(feature = "testsleep")]
            block_interval,
            #[cfg(feature = "opencl")]
            gpu: (enabled && !paced).then_some((groups, local, units, platform, ids)),
        })
    }
}

impl Worker {
    pub(super) async fn open(
        miner: Miner,
        settings: Settings,
    ) -> Result<(Arc<Self>, Vec<Arc<Mutex<Device>>>)> {
        let cpu = || {
            (0..settings.threads)
                .map(|_| Device::Cpu(settings.chunk))
                .collect::<Vec<_>>()
        };
        #[cfg(feature = "opencl")]
        let devices = match settings.gpu {
            Some((groups, local, units, platform, ids)) => {
                gpu::open(groups, local, units, platform, ids).await?
            }
            None => cpu(),
        };
        #[cfg(not(feature = "opencl"))]
        let devices = cpu();
        let url = settings.url;
        let worker = Arc::new(Self {
            #[cfg(feature = "testsleep")]
            block_interval: settings.block_interval,
            client: Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(5))
                .build()?,
            outbox: submit::Outbox::open(
                &settings.pending,
                &url,
                match miner {
                    Miner::Block => "pow",
                    Miner::Diamond => "diamond",
                },
            )?,
            url,
            miner,
            wait: settings.wait,
            limit: settings.limit,
        });
        worker.recover()?;
        Ok((
            worker,
            devices
                .into_iter()
                .map(|d| Arc::new(Mutex::new(d)))
                .collect(),
        ))
    }
}
