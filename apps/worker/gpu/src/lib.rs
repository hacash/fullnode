#![cfg(feature = "runtime")]

mod device_check;

use anyhow::{ensure, Context, Result};
use ocl::enums::{
    DeviceInfo as D, DeviceInfoResult as V, KernelWorkGroupInfo as K,
    KernelWorkGroupInfoResult as R,
};
use ocl::{Buffer, Kernel, Platform, ProQue};

const SLOTS: usize = 32;
const HEADER: usize = 10;
const CHECK_BATCH: usize = 521;

#[derive(Clone, Copy)]
pub enum Filter {
    Block([u8; 32]),
    Diamond(u32),
}

pub struct Batch {
    pub best: [u8; 32],
    pub hits: Vec<u32>,
}

pub struct Device {
    pub name: String,
    kernel: Kernel,
    seed: Buffer<u8>,
    finish: Kernel,
    lanes: Buffer<u32>,
    result: Buffer<u32>,
    capacity: usize,
    global: usize,
    local: usize,
}

pub fn devices(platform: usize) -> Result<Vec<ocl::Device>> {
    let platforms = Platform::list_from_core(ocl::core::get_platform_ids()?);
    let platform = *platforms.get(platform).context("invalid OpenCL platform")?;
    Ok(ocl::Device::list_all(platform)?)
}

impl Device {
    pub fn open(dev: ocl::Device, groups: usize, local: usize, units: u32) -> Result<Self> {
        Self::build(
            dev,
            groups,
            local,
            units,
            include_str!(concat!(env!("OUT_DIR"), "/worker.cl")),
        )
    }

    #[cfg(feature = "test-support")]
    pub fn open_filter_test(
        dev: ocl::Device,
        groups: usize,
        local: usize,
        units: u32,
    ) -> Result<Self> {
        Self::build(
            dev,
            groups,
            local,
            units,
            concat!(
                "#define FILTER_TEST 1\n",
                include_str!(concat!(env!("OUT_DIR"), "/worker.cl"))
            ),
        )
    }

    #[cfg(feature = "test-support")]
    pub fn verify_all(&mut self) -> Result<()> {
        self.verify(true)
    }

    #[cfg(feature = "test-support")]
    pub fn filter_sample(
        &mut self,
        data: &[u8; 128],
        number: u32,
        first: u64,
        count: usize,
    ) -> Result<Batch> {
        self.prepare(&[0; 93], 1, Filter::Diamond(number), 2)?;
        self.seed.write(&data[..]).enq()?;
        self.collect(first, count)
    }

    fn build(
        dev: ocl::Device,
        groups: usize,
        local: usize,
        units: u32,
        source: &str,
    ) -> Result<Self> {
        let global = groups.checked_mul(local).context("work size overflow")?;
        let size = global
            .checked_mul(units as usize)
            .context("batch overflow")?;
        ensure!(
            size > 0 && size <= u32::MAX as usize,
            "invalid OpenCL batch"
        );
        let words = global
            .checked_mul(10)
            .context("lane size overflow")?
            .max(CHECK_BATCH * 8);
        let bytes = words.checked_mul(4).context("buffer size overflow")?;
        ensure!(
            matches!(dev.info(D::EndianLittle)?, V::EndianLittle(true)),
            "little-endian GPU required"
        );
        ensure!(
            matches!(dev.info(D::MaxWorkItemSizes)?,V::MaxWorkItemSizes(v) if local<=v[0]),
            "local_size exceeds device limit"
        );
        ensure!(
            matches!(dev.info(D::MaxMemAllocSize)?,V::MaxMemAllocSize(max) if bytes as u64<=max),
            "reduce GPU batch size"
        );
        let platform = match dev.info(D::Platform)? {
            V::Platform(id) => Platform::new(id),
            _ => anyhow::bail!("device platform unavailable"),
        };
        let queue = ProQue::builder()
            .platform(platform)
            .device(dev)
            .src(source)
            .dims(global)
            .build()?;
        let seed = Buffer::<u8>::builder()
            .queue(queue.queue().clone())
            .len(128usize)
            .build()?;
        let lanes = Buffer::<u32>::builder()
            .queue(queue.queue().clone())
            .len(words)
            .build()?;
        let result = Buffer::<u32>::builder()
            .queue(queue.queue().clone())
            .len(HEADER + SLOTS)
            .build()?;
        let kernel = queue
            .kernel_builder("search")
            .local_work_size(local)
            .arg(&seed)
            .arg(0u64)
            .arg(0u32)
            .arg(0u32)
            .arg(0u32)
            .arg(0u32)
            .arg(&lanes)
            .arg(&result)
            .arg(SLOTS as u32)
            .build()?;
        ensure!(
            matches!(kernel.wg_info(dev,K::WorkGroupSize)?,R::WorkGroupSize(max) if local<=max),
            "local_size exceeds kernel limit"
        );
        ensure!(
            matches!((kernel.wg_info(dev,K::LocalMemSize)?,dev.info(D::LocalMemSize)?),(R::LocalMemSize(need),V::LocalMemSize(have)) if need<=have),
            "insufficient local memory"
        );
        let finish = queue
            .kernel_builder("finish_batch")
            .global_work_size(64usize)
            .local_work_size(64usize)
            .arg(&seed)
            .arg(&lanes)
            .arg(&result)
            .arg(0u32)
            .arg(0u32)
            .build()?;
        ensure!(
            matches!(finish.wg_info(dev,K::WorkGroupSize)?,R::WorkGroupSize(max) if max>=64),
            "reduction needs 64 lanes"
        );
        let mut d = Self {
            name: dev.name()?,
            kernel,
            seed,
            lanes,
            result,
            finish,
            capacity: size,
            global,
            local,
        };
        d.verify(false)?;
        Ok(d)
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    fn prepare(&mut self, input: &[u8], rounds: u32, filter: Filter, mode: u32) -> Result<()> {
        let mut padded = [0u8; 128];
        let number = match filter {
            Filter::Block(target) => {
                ensure!(input.len() == 89, "invalid block intro");
                padded[96..].copy_from_slice(&target);
                0
            }
            Filter::Diamond(n) => {
                ensure!(
                    matches!(input.len(), 61 | 93) && n > 0,
                    "invalid diamond input"
                );
                n
            }
        };
        padded[..input.len()].copy_from_slice(input);
        padded[input.len()] = 6;
        self.seed.write(&padded[..]).enq()?;
        self.kernel.set_arg(2, rounds)?;
        self.kernel.set_arg(4, number)?;
        self.kernel.set_arg(5, mode)?;
        self.finish.set_arg(4, number)?;
        Ok(())
    }

    fn launch(&mut self, first: u64, count: usize) -> Result<()> {
        ensure!(count > 0 && count <= self.capacity, "invalid OpenCL batch");
        self.kernel.set_arg(1, first)?;
        self.kernel.set_arg(3, count as u32)?;
        let active = self.global.min(count.div_ceil(self.local) * self.local);
        // SAFETY: one writer per lane, fixed argument types, retained buffers.
        // Diagnostic runs are separately bounded by CHECK_BATCH.
        unsafe {
            self.kernel.cmd().global_work_size(active).enq()?;
        }
        Ok(())
    }

    pub fn search(
        &mut self,
        input: &[u8],
        first: u64,
        rounds: u32,
        count: usize,
        filter: Filter,
    ) -> Result<Batch> {
        self.prepare(input, rounds, filter, 0)?;
        self.collect(first, count)
    }

    fn collect(&mut self, first: u64, count: usize) -> Result<Batch> {
        let mut hits = Vec::new();
        let best = self.range(first, 0, count, &mut hits)?;
        hits.sort_unstable();
        ensure!(hits.windows(2).all(|w| w[0] != w[1]), "duplicate GPU hit");
        Ok(Batch { best, hits })
    }

    fn range(
        &mut self,
        first: u64,
        base: usize,
        count: usize,
        hits: &mut Vec<u32>,
    ) -> Result<[u8; 32]> {
        self.result.write(&[0u32][..]).enq()?;
        self.launch(first.wrapping_add(base as u64), count)?;
        self.finish.set_arg(3, self.global.min(count) as u32)?;
        // SAFETY: same in-order queue, exactly one 64-lane reduction group.
        unsafe {
            self.finish.enq()?;
        }
        let mut header = [0u32; HEADER];
        self.result.read(&mut header[..]).enq()?;
        let n = header[0] as usize;
        ensure!(
            n <= count && (header[1] as usize) < count,
            "invalid GPU result header"
        );
        if n > SLOTS {
            // Ignore the truncated prefix. Commit no hits until every subrange succeeds.
            let before = hits.len();
            let mid = count / 2;
            self.range(first, base, mid, hits)?;
            self.range(first, base + mid, count - mid, hits)?;
            ensure!(hits.len() - before == n, "inconsistent GPU overflow replay");
        } else if n > 0 {
            let mut offsets = [0u32; SLOTS];
            self.result.read(&mut offsets[..n]).offset(HEADER).enq()?;
            for &index in &offsets[..n] {
                ensure!((index as usize) < count, "invalid GPU hit index");
                hits.push((base + index as usize) as u32);
            }
        }
        Ok(digest(&header[2..]))
    }
}

fn digest(words: &[u32]) -> [u8; 32] {
    let mut bytes = [0; 32];
    for (dst, word) in bytes.chunks_exact_mut(4).zip(words) {
        dst.copy_from_slice(&word.to_le_bytes())
    }
    bytes
}
