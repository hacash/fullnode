//! Open the HTTP client, outbox and CPU or OpenCL devices specified in the worker
//! settings.

#[cfg(feature = "opencl")]
use super::gpu;
use super::{submit, Arc, Device, Duration, Miner, Mutex, Worker};
#[cfg(not(feature = "opencl"))]
use anyhow::bail;
use anyhow::{ensure, Result};
use reqwest::Client;
use sys::ini::Ini;

impl Worker {
    pub(super) async fn open(
        miner: Miner,
        text: &str,
    ) -> Result<(Arc<Self>, Vec<Arc<Mutex<Device>>>)> {
        let mut ini = Ini::parse(text)?;
        let mut conf = ini.take("default");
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
        let wait = conf.value("notice_wait", 45u64)?.clamp(1, 300);
        let limit = match miner {
            Miner::Block => conf.value("nonce_max", 1u128 << 32)?.min(1u128 << 32),
            Miner::Diamond => 1u128 << 64,
        };
        ensure!(limit > 0, "nonce_max must be positive");
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .build()?;
        #[cfg(feature = "testsleep")]
        let block_interval = if matches!(miner, Miner::Block) {
            let ms = conf.value("block_interval_ms", 5000u64)?;
            ensure!((1..=600_000).contains(&ms), "invalid block_interval_ms");
            sys::display::line(&format!("testsleep: one CPU thread, interval {ms}ms"));
            Some(Duration::from_millis(ms))
        } else {
            None
        };
        let worker = Arc::new(Self {
            #[cfg(feature = "testsleep")]
            block_interval,
            client,
            outbox: submit::Outbox::open(
                conf.take("pending_dir").unwrap_or("worker-pending"),
                &url,
                match miner {
                    Miner::Block => "pow",
                    Miner::Diamond => "diamond",
                },
            )?,
            url,
            miner,
            wait,
            limit,
        });
        worker.recover()?;
        #[cfg(feature = "testsleep")]
        if block_interval.is_some() {
            let chunk = conf.value("nonce_chunk", 4096usize)?.clamp(1, 4096);
            return Ok((worker, vec![Arc::new(Mutex::new(Device::Cpu(chunk)))]));
        }
        let mut gpu = ini.take("gpu");
        let devices: Vec<Device> = if gpu.flag("use_opencl", false)? {
            #[cfg(not(feature = "opencl"))]
            bail!("build with --features opencl to use GPU");
            #[cfg(feature = "opencl")]
            gpu::open(gpu).await?
        } else {
            let count = conf.value("supervene", 2usize)?;
            let chunk = conf.value("nonce_chunk", 4096usize)?;
            ensure!(
                (1..=512).contains(&count) && chunk > 0,
                "invalid supervene or nonce_chunk"
            );
            (0..count).map(|_| Device::Cpu(chunk.min(4096))).collect()
        };
        Ok((
            worker,
            devices
                .into_iter()
                .map(|d| Arc::new(Mutex::new(d)))
                .collect(),
        ))
    }
}
