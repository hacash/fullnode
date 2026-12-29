#![cfg(feature = "runtime")]

mod device_check;

use anyhow::{ensure, Context, Result};
use opencl3::{
    command_queue::CommandQueue,
    context::Context as ClContext,
    device::{Device as ClDevice, CL_DEVICE_TYPE_ALL},
    kernel::Kernel,
    memory::{Buffer, ClMem, CL_MEM_READ_WRITE},
    platform::get_platforms,
    program::Program,
    types::CL_BLOCKING,
};
use std::ptr;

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
    queue: CommandQueue,
    kernel: Kernel,
    seed: Buffer<u8>,
    finish: Kernel,
    lanes: Buffer<u32>,
    result: Buffer<u32>,
    capacity: usize,
    global: usize,
    local: usize,
}

#[derive(Clone, Copy)]
pub struct Adapter(ClDevice);

pub fn devices(platform: usize) -> Result<Vec<Adapter>> {
    let platforms = get_platforms().context(
        "OpenCL unavailable: install the OpenCL loader and GPU driver or disable use_opencl",
    )?;
    let platform = platforms.get(platform).context("invalid OpenCL platform")?;
    Ok(platform
        .get_devices(CL_DEVICE_TYPE_ALL)?
        .into_iter()
        .map(|id| Adapter(ClDevice::new(id)))
        .collect())
}

impl Device {
    pub fn open(dev: Adapter, groups: usize, local: usize, units: u32) -> Result<Self> {
        Self::build(
            dev,
            groups,
            local,
            units,
            include_str!(concat!(env!("OUT_DIR"), "/worker.cl")),
        )
    }

    #[cfg(feature = "test-support")]
    pub fn open_filter_test(dev: Adapter, groups: usize, local: usize, units: u32) -> Result<Self> {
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
        self.write_seed(data)?;
        self.collect(first, count)
    }

    fn build(dev: Adapter, groups: usize, local: usize, units: u32, source: &str) -> Result<Self> {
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
        let dev = dev.0;
        ensure!(dev.endian_little()?, "little-endian GPU required");
        ensure!(
            local <= dev.max_work_item_sizes()?[0],
            "local_size exceeds device limit"
        );
        ensure!(
            bytes as u64 <= dev.max_mem_alloc_size()?,
            "reduce GPU batch size"
        );
        let context = ClContext::from_device(&dev)?;
        let queue = CommandQueue::create_default(&context, 0)?;
        let program = Program::create_and_build_from_source(&context, source, "")
            .map_err(|log| anyhow::anyhow!("OpenCL build: {log}"))?;
        let kernel = Kernel::create(&program, "search")?;
        let finish = Kernel::create(&program, "finish_batch")?;
        ensure!(
            local <= kernel.get_work_group_size(dev.id())?,
            "local_size exceeds kernel limit"
        );
        ensure!(
            kernel.get_local_mem_size(dev.id())? <= dev.local_mem_size()?,
            "insufficient local memory"
        );
        ensure!(
            finish.get_work_group_size(dev.id())? >= 64,
            "reduction needs 64 lanes"
        );
        // SAFETY: no host pointer, sizes checked above. Both kernels retain
        // access to these buffers for the lifetime of this device.
        let (seed, lanes, result) = unsafe {
            let seed = Buffer::<u8>::create(&context, CL_MEM_READ_WRITE, 128, ptr::null_mut())?;
            let lanes = Buffer::<u32>::create(&context, CL_MEM_READ_WRITE, words, ptr::null_mut())?;
            let result = Buffer::<u32>::create(
                &context,
                CL_MEM_READ_WRITE,
                HEADER + SLOTS,
                ptr::null_mut(),
            )?;
            kernel.set_arg(0, &seed.get())?;
            kernel.set_arg(6, &lanes.get())?;
            kernel.set_arg(7, &result.get())?;
            kernel.set_arg(8, &(SLOTS as u32))?;
            finish.set_arg(0, &seed.get())?;
            finish.set_arg(1, &lanes.get())?;
            finish.set_arg(2, &result.get())?;
            (seed, lanes, result)
        };
        let mut d = Self {
            name: dev.name()?,
            queue,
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
        self.write_seed(&padded)?;
        // SAFETY: scalar arguments match the two embedded kernel signatures.
        unsafe {
            self.kernel.set_arg(2, &rounds)?;
            self.kernel.set_arg(4, &number)?;
            self.kernel.set_arg(5, &mode)?;
            self.finish.set_arg(4, &number)?;
        }
        Ok(())
    }

    fn write_seed(&mut self, data: &[u8; 128]) -> Result<()> {
        // SAFETY: exact seed size, blocking transfer completes before return.
        unsafe {
            self.queue
                .enqueue_write_buffer(&mut self.seed, CL_BLOCKING, 0, data, &[])?;
        }
        Ok(())
    }

    fn launch(&mut self, first: u64, count: usize) -> Result<()> {
        ensure!(count > 0 && count <= self.capacity, "invalid OpenCL batch");
        let active = self.global.min(count.div_ceil(self.local) * self.local);
        // SAFETY: one writer per lane, fixed argument types, retained buffers.
        // Diagnostic runs are separately bounded by CHECK_BATCH.
        unsafe {
            self.kernel.set_arg(1, &first)?;
            self.kernel.set_arg(3, &(count as u32))?;
            self.queue.enqueue_nd_range_kernel(
                self.kernel.get(),
                1,
                ptr::null(),
                &active,
                &self.local,
                &[],
            )?;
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
        // SAFETY: reset the hit counter before search on the same in-order queue.
        unsafe {
            self.queue
                .enqueue_write_buffer(&mut self.result, CL_BLOCKING, 0, &[0], &[])?;
        }
        self.launch(first.wrapping_add(base as u64), count)?;
        // SAFETY: same in-order queue, exactly one 64-lane reduction group.
        unsafe {
            self.finish.set_arg(3, &(self.global.min(count) as u32))?;
            self.queue
                .enqueue_nd_range_kernel(self.finish.get(), 1, ptr::null(), &64, &64, &[])?;
        }
        let mut header = [0u32; HEADER];
        // SAFETY: blocking read of the fixed header.
        unsafe {
            self.queue
                .enqueue_read_buffer(&self.result, CL_BLOCKING, 0, &mut header, &[])?;
        }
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
            // SAFETY: n <= SLOTS, OpenCL offsets are measured in bytes.
            unsafe {
                self.queue.enqueue_read_buffer(
                    &self.result,
                    CL_BLOCKING,
                    HEADER * size_of::<u32>(),
                    &mut offsets[..n],
                    &[],
                )?;
            }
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
