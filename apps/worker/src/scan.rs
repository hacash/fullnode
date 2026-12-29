use crate::{work::Progress, Device, Work, Worker};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

pub struct Job {
    pub stop: AtomicBool,
    solved: AtomicBool,
    work: Work,
    next: Mutex<u128>,
    progress: Vec<Mutex<Progress>>,
}
impl Job {
    pub fn new(work: Work, count: usize) -> Self {
        Self {
            work,
            stop: false.into(),
            solved: false.into(),
            next: Mutex::new(0),
            progress: (0..count).map(|_| Mutex::default()).collect(),
        }
    }
    fn claim(&self, limit: u128, batch: usize) -> Option<(u64, usize)> {
        let mut cursor = self.next.lock().unwrap();
        if self.stop.load(Relaxed) || *cursor >= limit {
            return None;
        }
        let first = *cursor;
        *cursor = limit.min(first + batch as u128);
        Some((first as u64, (*cursor - first) as usize))
    }
    pub fn report(&self, elapsed: Duration, limit: u128) {
        use sys::display::{flush, write, Message};
        let mut message = Message::default();
        let mut all = Progress::default();
        for (id, p) in self.progress.iter().enumerate() {
            let p = p.lock().unwrap();
            if self.progress.len() > 1 {
                write!(
                    message,
                    "device {id} {} hashes {:.1} H/s\n",
                    p.count,
                    p.count as f64 / elapsed.as_secs_f64()
                );
            }
            all.add(&p)
        }
        all.report(&mut message, &self.work, elapsed.as_secs_f64(), limit);
        flush!(message);
    }
    pub fn scan(
        &self,
        worker: Arc<Worker>,
        id: usize,
        device: &mut Device,
    ) -> Option<oneshot::Receiver<()>> {
        let capacity = match &*device {
            Device::Cpu(n) => *n,
            #[cfg(feature = "opencl")]
            Device::Gpu(d) => {
                sys::display::line(&format!("device {id} {}", d.name));
                d.capacity()
            }
        };
        let mut batch = capacity.min(2048);
        let mut ack = None;
        while let Some((first, len)) = self.claim(worker.limit, batch) {
            let start = Instant::now();
            let mut stats = Progress::default();
            let mut submit = |proof| {
                if matches!(self.work, Work::Block { .. }) {
                    // Equal-parent solutions of one template compete for the same slot.
                    if self.solved.swap(true, Relaxed) {
                        return;
                    }
                    self.stop.store(true, Relaxed);
                    ack = Some(worker.enqueue(proof));
                } else {
                    drop(worker.enqueue(proof))
                }
            };
            #[cfg(feature = "opencl")]
            if let Device::Gpu(d) = &mut *device {
                let (input, nonce, rounds, filter) = self.work.input(first);
                let result = d
                    .search(&input, nonce, rounds, len, filter)
                    .and_then(|batch| {
                        // Verify the entire list before publishing any proof. A failed
                        // verification can then replay the original interval exactly once.
                        let proofs = batch
                            .hits
                            .into_iter()
                            .map(|index| {
                                self.work.check(first + u64::from(index)).ok_or_else(|| {
                                    anyhow::anyhow!("invalid GPU proof at index {index}")
                                })
                            })
                            .collect::<anyhow::Result<Vec<_>>>()?;
                        stats.record_batch(&self.work, batch.best, len);
                        for proof in proofs {
                            submit(proof)
                        }
                        Ok(())
                    });
                if let Err(e) = result {
                    sys::notice!("device {id} failed at {first}: {e:#}; replaying {len} on CPU");
                    *device = Device::Cpu(4096);
                }
            }
            if matches!(*device, Device::Cpu(_)) {
                for i in 0..len {
                    let offset = first + i as u64;
                    if self.work.candidate(self.work.hash(offset), &mut stats) {
                        if let Some(proof) = self.work.check(offset) {
                            submit(proof)
                        }
                    }
                    if self.solved.load(Relaxed) {
                        break;
                    }
                }
            }
            self.progress[id].lock().unwrap().add(&stats);
            #[cfg(feature = "testsleep")]
            if let Some(interval) = worker.block_interval {
                if self.stop.load(Relaxed) {
                    break;
                }
                // Fixed miss cap, interruptible rest even on a hard target.
                let until = Instant::now() + interval / 2;
                while !self.stop.load(Relaxed) && Instant::now() < until {
                    std::thread::sleep(
                        until
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(50)),
                    );
                }
                continue;
            }
            let max = match &*device {
                Device::Cpu(n) => *n,
                #[cfg(feature = "opencl")]
                Device::Gpu(d) => d.capacity(),
            };
            batch = ((len as f64 * 0.3 / start.elapsed().as_secs_f64()) as usize)
                .clamp(1, max.min(batch.saturating_mul(2)));
        }
        ack
    }
}
