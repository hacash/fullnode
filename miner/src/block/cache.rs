//! Template allocation, nonce ownership and refresh. Only one caller builds
//! at a time. Dropping the build slot wakes all waiting miners.

use super::{
    cache_error, stopped_error, unix_now, BlockMiner, BlockTemplate, Cache, Entry, TEMPLATE_LIMIT,
};
use chain::HeadPosition;
use field::Hash;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::{Duration, Instant};
use sys::{errc, Ret};

pub(super) const PREFIX_SIZE: usize = 24;

impl Entry {
    fn new(template: BlockTemplate) -> Ret<Self> {
        let mut prefix = [0; PREFIX_SIZE];
        getrandom::getrandom(&mut prefix)
            .map_err(|error| errc("miner_nonce_random", error.to_string()))?;
        Ok(Self {
            template: Arc::new(template),
            prefix,
            issued: 0,
            created: Instant::now(),
        })
    }

    pub(super) fn issue(&mut self) -> Ret<(Arc<BlockTemplate>, Hash)> {
        self.issued = self.issued.checked_add(1).ok_or_else(|| {
            errc(
                "miner_nonce_exhausted",
                "coinbase nonce allocation space exhausted",
            )
        })?;
        let mut nonce = [0; Hash::SIZE];
        nonce[..PREFIX_SIZE].copy_from_slice(&self.prefix);
        nonce[PREFIX_SIZE..].copy_from_slice(&self.issued.to_be_bytes());
        Ok((Arc::clone(&self.template), Hash::from(nonce)))
    }

    pub(super) fn contains(&self, nonce: &Hash) -> bool {
        let bytes = nonce.as_ref();
        if bytes[..PREFIX_SIZE] != self.prefix {
            return false;
        }
        let issued =
            u64::from_be_bytes(bytes[PREFIX_SIZE..].try_into().expect("eight-byte counter"));
        issued > 0 && issued <= self.issued
    }

    pub(super) fn refresh_remaining(&self, after: Option<NonZeroU64>) -> Option<Duration> {
        after.map(|after| Duration::from_secs(after.get()).saturating_sub(self.created.elapsed()))
    }

    pub(super) fn is_fresh(&self, after: Option<NonZeroU64>) -> bool {
        self.refresh_remaining(after)
            .is_none_or(|left| !left.is_zero())
    }
}

impl Cache {
    /// A delayed request cannot replace a newer observed head.
    pub(super) fn select_head(&mut self, head: HeadPosition) -> bool {
        if self.head == Some(head) {
            return true;
        }
        if self
            .head
            .is_some_and(|old| old.head_epoch >= head.head_epoch)
        {
            return false;
        }
        self.head = Some(head);
        // Issued work stays in the bounded queue for late submissions.
        // Only a template matching the selected head may issue new work.
        true
    }
}

struct BuildSlot<'a>(&'a BlockMiner);

impl Drop for BuildSlot<'_> {
    fn drop(&mut self) {
        let mut cache = self
            .0
            .cache
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        cache.building = false;
        self.0.available.notify_all();
    }
}

impl BlockMiner {
    pub(super) fn allocate(&self) -> Ret<Option<(Arc<BlockTemplate>, Hash)>> {
        let mut waited = false;
        loop {
            let parent = self.production_parent();
            let now = unix_now();
            let mut cache = self.running_cache()?;
            let now = now?;
            let Some(expected) = parent? else {
                return Ok(None);
            };
            if !cache.select_head(expected) {
                return Ok(None);
            }
            if let Some(entry) = cache.templates.front_mut() {
                if entry.template.parent() == expected && entry.is_fresh(self.config.refresh_after)
                {
                    if entry.template.header.timestamp.value() > now {
                        return Ok(None);
                    }
                    return entry.issue().map(Some);
                }
            }
            if cache.building {
                let guard = self
                    .available
                    .wait_while(cache, |cache| cache.building && !cache.stopped)
                    .map_err(|_| cache_error())?;
                if guard.stopped {
                    return Err(stopped_error());
                }
                drop(guard);
                waited = true;
                continue;
            }
            if waited {
                return Ok(None);
            }
            cache.building = true;
            drop(cache);

            let _slot = BuildSlot(self);
            let entry = match BlockTemplate::build(
                &self.node,
                self.config.reward,
                self.config.message,
                now,
            ) {
                Ok(Some(template)) if template.parent() == expected => {
                    Entry::new(template).map(Some)
                }
                Ok(_) => Ok(None),
                Err(error) if error.is("mainnet_mining_time") => Ok(None),
                Err(error) => Err(error),
            };
            let current = if matches!(&entry, Ok(Some(_))) {
                self.production_parent()
            } else {
                Ok(None)
            };
            let mut cache = self.running_cache()?;
            let Some(mut entry) = entry? else {
                return Ok(None);
            };
            if current? != Some(expected) || cache.head != Some(expected) {
                return Ok(None);
            }
            if cache
                .templates
                .iter()
                .any(|known| known.prefix == entry.prefix)
            {
                return Err(errc(
                    "miner_nonce_random",
                    "duplicate template nonce prefix",
                ));
            }
            let allocation = entry.issue()?;
            cache.templates.push_front(entry);
            cache.templates.truncate(TEMPLATE_LIMIT);
            return Ok(Some(allocation));
        }
    }
}
