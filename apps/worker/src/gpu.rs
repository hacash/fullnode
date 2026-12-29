use crate::Device;
use anyhow::{ensure, Context, Result};
use sys::ini::Section;
pub async fn open(mut conf: Section<'_>) -> Result<Vec<Device>> {
    let groups = conf.value("work_groups", 32usize)?;
    let local = conf.value("local_size", 64usize)?;
    let units = conf.value("unit_size", 1u32)?;
    let platform = conf.value("platform_id", 0usize)?;
    let mut ids = conf
        .list("device_ids")
        .map(str::parse::<usize>)
        .collect::<Result<Vec<_>, _>>()?;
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
