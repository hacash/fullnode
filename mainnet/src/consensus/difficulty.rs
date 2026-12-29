//! Read the authenticated activation anchor from the candidate branch.
use base::consensus::BlockHistory;
pub use mainnet_headers::difficulty::*;
use sys::Ret;

pub(crate) trait HistoryTarget {
    fn target_asert(
        &self,
        prevdiff: u32,
        hei: u64,
        blkt: u64,
        history: &dyn BlockHistory,
    ) -> Ret<DifficultyTarget>;
}

impl HistoryTarget for DifficultyGnr {
    fn target_asert(
        &self,
        prevdiff: u32,
        hei: u64,
        blkt: u64,
        history: &dyn BlockHistory,
    ) -> Ret<DifficultyTarget> {
        self.asert_with_anchor(prevdiff, hei, blkt, || {
            Ok(history
                .block_at_height(ASERT_UPGRADE_HEIGHT)?
                .map(|block| block.header().timestamp.value()))
        })
    }
}
