use crate::Device;
use anyhow::{ensure, Context, Result};
pub async fn open(
    groups: usize,
    local: usize,
    units: u32,
    platform: usize,
    mut ids: Vec<usize>,
) -> Result<Vec<Device>> {
    tokio::task::spawn_blocking(move || {
        let all = worker_opencl::devices(platform)?;
        if ids.is_empty() {
            ids.extend(0..all.len())
        }
        ids.sort_unstable();
        ids.dedup();
        let mut devices = vec![];
        for id in ids {
            let dev = *all.get(id).context("invalid device id")?;
            match worker_opencl::Device::open(dev, groups, local, units) {
                Ok(d) => devices.push(Device::Gpu(Box::new(d))),
                Err(e) => sys::notice!("OpenCL {id} disabled: {e:#}"),
            }
        }
        ensure!(!devices.is_empty(), "no verified OpenCL device");
        Ok(devices)
    })
    .await?
}
