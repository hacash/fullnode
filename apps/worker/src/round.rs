//! Fetch one work item, race local devices against a change notification and cancel the
//! expired job.

use super::scan::Job;
use super::work::Work;
use super::{
    time, Arc, Device, Duration, Instant, JoinSet, Miner, Mutex, Relaxed, Worker,
    HTTP_TIMEOUT_MARGIN_SECS,
};
use anyhow::{ensure, Result};
use serde_json::Value;

impl Worker {
    async fn get(&self, path: &str, wait: u64) -> Result<Value> {
        let v: Value = self
            .client
            .get(format!("{}{path}", self.url))
            .timeout(Duration::from_secs(wait + HTTP_TIMEOUT_MARGIN_SECS))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        ensure!(v["ret"] == 0, "{v}");
        Ok(v)
    }

    async fn changed(&self, path: &str) {
        let grace = Duration::from_secs(self.wait + HTTP_TIMEOUT_MARGIN_SECS);
        let mut deadline = time::Instant::now() + grace;
        while let Ok(result) = time::timeout_at(deadline, self.get(path, self.wait)).await {
            match result {
                Ok(v) if v["changed"] == true => return,
                Ok(v) if v["changed"] == false => {
                    deadline = time::Instant::now() + grace;
                    continue;
                }
                Ok(v) => sys::notice!("invalid notice {v}"),
                Err(e) => sys::notice!("notice: {e:#}"),
            }
            let next_attempt = time::Instant::now() + Duration::from_secs(1);
            time::sleep_until(next_attempt.min(deadline)).await;
            if time::Instant::now() >= deadline {
                return;
            }
        }
    }

    pub(super) async fn cycle(self: &Arc<Self>, devices: &[Arc<Mutex<Device>>]) -> Result<()> {
        // Test builds pace work on both sides of fetching the template, so
        // transactions arriving between blocks can enter the next candidate.
        #[cfg(feature = "testsleep")]
        let due = if let Some(interval) = self.block_interval {
            let due = time::Instant::now() + interval;
            time::sleep(interval / 2).await;
            Some(due)
        } else {
            None
        };
        let path = match self.miner {
            Miner::Block => "/miner/pending",
            Miner::Diamond => "/diamondminer/init",
        };
        let work = Work::parse(self.miner, &self.get(path, 0).await?)?;
        sys::display::line(&format!("mining {}", work.label()));
        let path = work.notice(self.wait);
        let job = Arc::new(Job::new(work, devices.len()));
        struct Cancel(Arc<Job>);
        impl Drop for Cancel {
            fn drop(&mut self) {
                self.0.stop.store(true, Relaxed)
            }
        }
        let _guard = Cancel(job.clone());
        #[cfg(feature = "testsleep")]
        if let Some(due) = due {
            tokio::select! {
                _ = time::sleep_until(due) => {},
                _ = self.changed(&path) => return Ok(()),
            }
        }
        let mut tasks = JoinSet::new();
        for (id, device) in devices.iter().enumerate() {
            let device = Arc::clone(device);
            let (j, w) = (job.clone(), self.clone());
            tasks.spawn_blocking(move || j.scan(w, id, &mut device.lock().unwrap()));
        }
        let notice = self.changed(&path);
        tokio::pin!(notice);
        let begin = Instant::now();
        let mut report = tokio::time::interval(Duration::from_secs(10));
        report.tick().await;
        let mut changed = false;
        let mut ack = None;
        while !tasks.is_empty() {
            tokio::select! {
                result=tasks.join_next()=>if let Some(rx)=result.unwrap()?{ack=Some(rx)},
                _=&mut notice,if !changed=>{changed=true;job.stop.store(true,Relaxed);},
                _=report.tick()=>job.report(begin.elapsed(),self.limit)
            }
        }
        job.report(begin.elapsed(), self.limit);
        if !changed {
            if let Some(rx) = ack {
                tokio::select! {_=&mut notice=>{},_ = rx=>{}}
            }
        }
        Ok(())
    }
}
