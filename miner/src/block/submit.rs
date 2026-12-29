//! Check a solution against its issued template before submitting the block.

use super::{stale_work, BlockMiner, BlockSolution};
use crate::unix_now;
use node::production::ProductionOutcome;
use std::sync::Arc;
use sys::{errc, Ret};

impl BlockMiner {
    /// Submit an issued solution through strict Node validation.
    /// Only ProductionOutcome::Canonical reports a successful mined block.
    pub fn submit(&self, solution: BlockSolution) -> Ret<ProductionOutcome> {
        let template = {
            let cache = self.running_cache()?;
            let entry = cache
                .templates
                .iter()
                .find(|entry| entry.contains(&solution.coinbase_nonce))
                .ok_or_else(stale_work)?;
            if entry.template.parent().parent.height.checked_add(1) != Some(solution.height) {
                return Err(stale_work());
            }
            Arc::clone(&entry.template)
        };
        // The writer checks parent availability under the same lock as submission.
        if self.production_parent()?.is_none() {
            return Ok(ProductionOutcome::Busy);
        }

        let (header, _) = template.candidate(solution.coinbase_nonce, solution.block_nonce);
        let hash = mainnet::block_hash(header.height, &header.encode_intro());
        if hash.as_ref() > template.target().as_ref() {
            return Err(errc(
                "miner_invalid_pow",
                "block hash exceeds the work target",
            ));
        }
        let block = template.seal(solution.coinbase_nonce, solution.block_nonce)?;

        let now = unix_now()?;
        if header.timestamp.value() > now {
            return Ok(ProductionOutcome::Busy);
        }
        {
            let cache = self.running_cache()?;
            if !cache.templates.iter().any(|entry| {
                Arc::ptr_eq(&entry.template, &template) && entry.contains(&solution.coinbase_nonce)
            }) {
                return Err(stale_work());
            }
        }
        let outcome = self.node.node.submit_produced_block(
            template.parent(),
            block,
            now,
            self.announcements.as_ref(),
        )?;
        if let ProductionOutcome::Canonical { head, .. } = outcome {
            let mut cache = self.cache.lock().unwrap_or_else(|error| error.into_inner());
            cache.select_head(head);
        }
        Ok(outcome)
    }
}
