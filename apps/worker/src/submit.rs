use crate::{Solution, Worker};
use anyhow::{Context, Result};
use serde_json::Value;
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use sys::ToHex;
use tokio::{sync::oneshot, time::sleep};

pub struct Outbox {
    dir: PathBuf,
    runtime: tokio::runtime::Handle,
    slots: tokio::sync::Semaphore,
    _lock: File,
}

impl Outbox {
    pub fn open(root: &str, url: &str, kind: &str) -> Result<Self> {
        let dir = Path::new(root)
            .join(sys::calculate_hash(url.as_bytes()).to_hex())
            .join(kind);
        fs::create_dir_all(&dir)?;
        let lock = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("lock"))?;
        lock.try_lock()
            .context("another worker uses this outbox; choose a separate pending_dir")?;
        Ok(Self {
            dir,
            runtime: tokio::runtime::Handle::current(),
            slots: tokio::sync::Semaphore::new(4),
            _lock: lock,
        })
    }

    fn save(&self, path: &Path, data: &[u8]) -> Result<()> {
        let tmp = path.with_extension("writing");
        let mut file = File::create(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        fs::rename(tmp, path)?;
        #[cfg(unix)]
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }
}

impl Worker {
    pub fn recover(self: &Arc<Self>) -> Result<()> {
        // Snapshot the names before promoting complete .writing files.
        let files = fs::read_dir(&self.outbox.dir)?.collect::<std::io::Result<Vec<_>>>()?;
        for item in files {
            let path = item.path();
            if !matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("pending" | "writing")
            ) {
                continue;
            }
            let data = fs::read(&path)?;
            if path.file_stem() != Some(sys::calculate_hash(&data).to_hex().as_ref()) {
                sys::notice!("damaged proof retained at {}", path.display());
                continue;
            }
            let proof = match serde_json::from_slice(&data) {
                Ok(proof) => proof,
                Err(e) => {
                    sys::notice!("cannot decode proof {}: {e}", path.display());
                    continue;
                }
            };
            let dest = path.with_extension("pending");
            if path != dest {
                if dest.exists() {
                    continue;
                }
                fs::rename(path, &dest)?;
            }
            sys::notice!("recover {}", dest.display());
            self.outbox
                .runtime
                .spawn(self.clone().deliver(dest, proof, true));
        }
        Ok(())
    }

    // Called by a blocking device thread, before observing cancellation again.
    pub fn enqueue(self: &Arc<Self>, proof: Solution) -> oneshot::Receiver<()> {
        let data = serde_json::to_vec(&proof).expect("proof has only numeric fields");
        let path = self
            .outbox
            .dir
            .join(format!("{}.pending", sys::calculate_hash(&data).to_hex()));
        let (tx, rx) = oneshot::channel();
        let worker = self.clone();
        let saved = self.outbox.save(&path, &data);
        if let Err(e) = &saved {
            sys::notice!(
                "cannot persist proof: {e:#}; recover manually: {}",
                String::from_utf8_lossy(&data)
            )
        }
        self.outbox.runtime.spawn(async move {
            worker.deliver(path, proof, false).await;
            let _ = tx.send(());
        });
        rx
    }

    async fn deliver(self: Arc<Self>, path: PathBuf, proof: Solution, mut uncertain: bool) {
        let mut backoff = 1;
        loop {
            let mut delay = backoff;
            let response = {
                let _permit = self
                    .outbox
                    .slots
                    .acquire()
                    .await
                    .expect("outbox is never closed");
                self.post(&proof, uncertain).await
            };
            match response {
                Ok(v) => {
                    let status = v["status"].as_str().unwrap_or("");
                    sys::display::line(&format!("submit {v}"));
                    if confirmed(&proof, &v) {
                        if let Err(e) = fs::remove_file(&path) {
                            sys::notice!("remove {}: {e}", path.display())
                        }
                        return;
                    }
                    if v["ret"] == 1
                        && !matches!(
                            status,
                            "capacity"
                                | "underpriced_replacement"
                                | "already_known"
                                | "side_branch"
                                | "unknown"
                                | "deferred"
                        )
                        && v["retry"] != true
                    {
                        let rejected = path.with_extension(if status == "stale" {
                            "stale"
                        } else {
                            "rejected"
                        });
                        match fs::rename(&path, &rejected) {
                            Ok(()) => {
                                sys::notice!("rejected proof retained at {}", rejected.display())
                            }
                            Err(e) => sys::notice!("retain {}: {e}", path.display()),
                        }
                        return;
                    }
                    uncertain = matches!(status, "unknown" | "already_known" | "side_branch")
                        || v["ret"] == 0;
                    if let Some(at) = v["retry_at"].as_u64() {
                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        delay = at.saturating_sub(now).clamp(1, 30)
                    }
                }
                Err(e) => {
                    uncertain = true;
                    sys::notice!("pending {}: {e:#}", path.display())
                }
            }
            sleep(Duration::from_secs(delay)).await;
            backoff = (backoff * 2).min(if matches!(proof, Solution::Block { .. }) {
                2
            } else {
                5
            });
        }
    }

    async fn post(&self, proof: &Solution, uncertain: bool) -> Result<Value> {
        let (path, body) = match proof {
            Solution::Block {
                height,
                coin,
                nonce,
                hash,
            } => {
                if uncertain {
                    let hash = hash.to_hex();
                    let response = self
                        .client
                        .get(format!("{}/block?hash={hash}", self.url))
                        .timeout(Duration::from_secs(5))
                        .send()
                        .await?;
                    let check = node_reply(response).await?;
                    if check["ret"] != 0
                        && check["code"] != "not_found"
                        && check["err"] != "block not found"
                    {
                        anyhow::bail!("cannot verify submitted work: {check}");
                    }
                    if check["ret"] == 0 && check["hash"] == hash {
                        return Ok(serde_json::json!({"status":"already_known","hash":hash}));
                    }
                }
                (format!("/submit/miner/success?height={height}&coinbase_nonce={}&block_nonce={nonce}",coin.to_hex()),Vec::new())
            }
            // Bidder::place serializes exact mint lookup and signing under one lock.
            Solution::Diamond(body) => ("/submit/diamondminer/success".to_owned(), body.clone()),
        };
        let response = self
            .client
            .post(format!("{}{path}", self.url))
            .timeout(Duration::from_secs(35))
            .body(body)
            .send()
            .await?;
        node_reply(response).await
    }
}

// A versioned endpoint reports some terminal work outcomes with HTTP 409.
// Only treat a response as a node decision if its envelope agrees with HTTP.
async fn node_reply(response: reqwest::Response) -> Result<Value> {
    let status = response.status().as_u16();
    let v = response.json::<Value>().await?;
    anyhow::ensure!(
        valid_reply(status, &v),
        "unexpected worker response (HTTP {status})"
    );
    Ok(v)
}

pub fn valid_reply(status: u16, v: &Value) -> bool {
    matches!(
        (status, v["ret"].as_u64()),
        (200, Some(0..=2)) | (202 | 503, Some(2)) | (400 | 409, Some(1))
    ) || (status == 404 && v["ret"] == 1 && v["code"] == "not_found")
}

pub fn confirmed(proof: &Solution, v: &Value) -> bool {
    let status = v["status"].as_str().unwrap_or("");
    match proof {
        Solution::Block { hash, .. } => {
            matches!(status, "canonical" | "already_known" | "side_branch")
                && v["hash"] == hash.to_hex()
                && (v["ret"] == 0
                    || (status != "canonical" && v["ret"] == 1)
                    || (status == "already_known" && v.get("ret").is_none()))
        }
        Solution::Diamond(_) => {
            v["ret"] == 0
                && matches!(status, "stored" | "replaced" | "duplicate")
                && v["pool_accepted"] != false
                && v["tx_id"]
                    .as_str()
                    .is_some_and(|id| id.len() == 64 && id.bytes().all(|c| c.is_ascii_hexdigit()))
        }
    }
}
