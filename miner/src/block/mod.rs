//! Serve work from the current block template and submit matching solutions.

mod cache;
mod template;
pub use template::BlockTemplate;
mod submit;
use cache::PREFIX_SIZE;

use std::collections::VecDeque;
use std::num::NonZeroU64;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use base::types::BlockHeader;
use chain::HeadPosition;
use field::{Address, Fixed16, Hash};
use mainnet::{CoinbaseTx, MainnetChain, MainnetNode};
use node::network::BlockAnnouncements;
use node::{HeadSubscription, HeadWait, LocalChain};
use sys::{errc, Ret};

use crate::{unix_now, WorkChange};

const TEMPLATE_LIMIT: usize = 3;

#[derive(Clone, Copy, Debug)]
pub struct BlockMinerConfig {
    reward: Address,
    pub message: Fixed16,
    /// Refresh the active template after this many seconds. None refreshes only on a head change.
    pub refresh_after: Option<NonZeroU64>,
}

impl BlockMinerConfig {
    pub fn new(reward: Address, message: Fixed16) -> Ret<Self> {
        mainnet::production::verify_coinbase_privakey(Some(reward))?;
        Ok(Self {
            reward,
            message,
            refresh_after: None,
        })
    }

    pub fn reward(&self) -> Address {
        self.reward
    }
}

pub struct BlockWork {
    pub header: BlockHeader,
    pub coinbase: CoinbaseTx,
    pub target: Hash,
    pub merkle_branch: Arc<[Hash]>,
    /// Non-coinbase transactions from the exact template that issued this nonce.
    pub transactions: Arc<[mainnet::TxRef]>,
}

#[derive(Clone, Copy, Debug)]
pub struct BlockSolution {
    pub height: u64,
    pub coinbase_nonce: Hash,
    pub block_nonce: u32,
}

pub struct BlockMiner {
    node: Arc<MainnetNode>,
    config: BlockMinerConfig,
    announcements: Option<BlockAnnouncements<LocalChain<MainnetChain>>>,
    heads: HeadSubscription,
    cache: Mutex<Cache>,
    available: Condvar,
}

#[derive(Default)]
struct Cache {
    head: Option<HeadPosition>,
    templates: VecDeque<Entry>,
    building: bool,
    stopped: bool,
}

struct Entry {
    template: Arc<BlockTemplate>,
    prefix: [u8; PREFIX_SIZE],
    issued: u64,
    created: Instant,
}

impl BlockMiner {
    pub fn new(
        node: Arc<MainnetNode>,
        config: BlockMinerConfig,
        announcements: Option<BlockAnnouncements<LocalChain<MainnetChain>>>,
    ) -> Ret<Self> {
        let heads = node.node.head_changes()?.subscribe();
        Ok(Self {
            node,
            config,
            announcements,
            heads,
            cache: Mutex::new(Cache::default()),
            available: Condvar::new(),
        })
    }

    /// Allocate work, or return None when production is temporarily unavailable.
    /// A stopped miner returns an error.
    pub fn work(&self) -> Ret<Option<BlockWork>> {
        let Some((template, nonce)) = self.allocate()? else {
            return Ok(None);
        };
        let (header, coinbase) = template.candidate(nonce, 0);
        let work = BlockWork {
            header,
            coinbase,
            target: template.target(),
            merkle_branch: Arc::clone(&template.merkle_branch),
            transactions: Arc::clone(&template.transactions),
        };
        let current = self.production_parent();
        let now = unix_now();
        let cache = self.running_cache()?;
        if current? != Some(template.parent())
            || work.header.timestamp.value() > now?
            || !cache.templates.front().is_some_and(|entry| {
                Arc::ptr_eq(&entry.template, &template) && entry.is_fresh(self.config.refresh_after)
            })
        {
            return Ok(None);
        }
        Ok(Some(work))
    }

    /// Wait for the work identified by coinbase.miner_nonce to become stale,
    /// reach its refresh time, or stop.
    pub fn wait_change(&self, coinbase_nonce: Hash, timeout: Duration) -> Ret<WorkChange> {
        let (epoch, wait) = {
            let cache = self.lock_cache()?;
            if cache.stopped {
                return Ok(WorkChange::Stopped);
            }
            let Some(entry) = cache.templates.front().filter(|entry| {
                cache.head == Some(entry.template.parent()) && entry.contains(&coinbase_nonce)
            }) else {
                return Ok(WorkChange::Changed);
            };
            let remaining = entry.refresh_remaining(self.config.refresh_after);
            if remaining.is_some_and(|left| left.is_zero()) {
                return Ok(WorkChange::Changed);
            }
            (
                entry.template.parent().head_epoch,
                remaining.map_or(timeout, |left| timeout.min(left)),
            )
        };
        let result = self.heads.wait_after(epoch, wait);
        let cache = self.lock_cache()?;
        if cache.stopped || result == HeadWait::Closed {
            return Ok(WorkChange::Stopped);
        }
        if matches!(result, HeadWait::Changed(_))
            || !cache.templates.front().is_some_and(|entry| {
                cache.head == Some(entry.template.parent())
                    && entry.contains(&coinbase_nonce)
                    && entry.is_fresh(self.config.refresh_after)
            })
        {
            Ok(WorkChange::Changed)
        } else {
            Ok(WorkChange::Timeout)
        }
    }

    /// Stop accepting work requests and submissions and wake waiting callers.
    /// Submissions past the final service check may finish.
    pub fn stop(&self) {
        {
            let mut cache = self.cache.lock().unwrap_or_else(|error| error.into_inner());
            cache.stopped = true;
            cache.templates.clear();
            self.available.notify_all();
        }
        self.heads.close();
    }

    fn running_cache(&self) -> Ret<MutexGuard<'_, Cache>> {
        let cache = self.lock_cache()?;
        if cache.stopped {
            return Err(stopped_error());
        }
        Ok(cache)
    }

    fn lock_cache(&self) -> Ret<MutexGuard<'_, Cache>> {
        self.cache.lock().map_err(|_| cache_error())
    }

    fn production_parent(&self) -> Ret<Option<HeadPosition>> {
        match self.node.node.production_parent() {
            Err(error) if chain::codes::is_read_race(&error) => Ok(None),
            result => result,
        }
    }
}

fn cache_error() -> sys::Error {
    errc("miner_cache", "mining cache lock poisoned")
}

fn stale_work() -> sys::Error {
    errc(
        "miner_stale_work",
        "mining work is unknown, evicted, or no longer current",
    )
}

fn stopped_error() -> sys::Error {
    errc("miner_stopped", "mining service is stopping")
}
