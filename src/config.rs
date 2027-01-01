//! Validate settings before the node acquires any resources.

use crate::{FullnodeConfig, FullnodeSettings};
use sys::Ret;

impl FullnodeConfig {
    /// Validate explicit settings before opening any storage or network resources.
    pub fn new(settings: FullnodeSettings) -> Ret<Self> {
        Self::validate(settings, true)
    }

    pub(super) fn validate(settings: FullnodeSettings, require_path: bool) -> Ret<Self> {
        Self::validate_for(settings, require_path, mainnet::params::mint_params())
    }

    pub(super) fn validate_for(
        settings: FullnodeSettings,
        require_path: bool,
        mint: base::consensus::MintParams,
    ) -> Ret<Self> {
        let FullnodeSettings {
            runtime,
            storage,
            chain,
            pool,
            minimum_fee_purity,
            p2p,
            #[cfg(feature = "mining")]
            mining,
            #[cfg(feature = "http-api")]
            server,
            display,
            #[cfg(feature = "http-api")]
            log_delete_auth_hash,
        } = settings;
        storage.validate(require_path)?;
        #[cfg(feature = "http-api")]
        if server.max_size == 0 {
            return Err(sys::errf!("[server].max_size must be positive"));
        }
        if p2p.fast_sync && chain.unstable_block == 0 {
            return Err(sys::errf!("[chain].fast_sync requires unstable_block >= 1"));
        }
        let required = mint
            .max_block_size
            .checked_add(100)
            .ok_or_else(|| sys::errf!("block limit overflows network frame size"))?;
        for (name, bytes) in [
            ("sync_max_bytes", p2p.sync_max_bytes),
            ("serve_max_bytes", p2p.serve_max_bytes),
        ] {
            if (bytes as usize) < required {
                return Err(sys::errf!(
                    "[p2p].{} must be at least {} for a legal mainnet block",
                    name,
                    required
                ));
            }
        }
        let p2p = p2p
            .validate(storage.data_dir())?
            .with_quiet(!display.enable);
        #[cfg(feature = "mining")]
        if let Some(bid) = &mining.bid {
            if !bid.diamond && !bid.auto_bid {
                return Err(sys::errf!(
                    "diamond bid configuration requires mining or auto bidding"
                ));
            }
        }
        #[cfg(feature = "mining")]
        let pool_groups = pool
            .resolve(mining.block.is_some())
            .groups_for(mint.max_tx_size)?;
        #[cfg(feature = "http-api")]
        let log_delete_auth_hash = log_delete_auth_hash.filter(|auth| {
            if !server.listen_ip.is_loopback() {
                sys::notice!("warning: [vm].log_delete_auth_hash is ignored because [server].listen_ip is not a loopback address");
                return false;
            }
            !auth.is_empty()
        });
        #[cfg(not(feature = "mining"))]
        let pool_groups = pool.resolve(false).groups_for(mint.max_tx_size)?;
        Ok(Self {
            runtime,
            storage,
            chain,
            pool_groups,
            minimum_fee_purity,
            p2p,
            #[cfg(feature = "mining")]
            mining,
            #[cfg(feature = "http-api")]
            server,
            #[cfg(feature = "http-api")]
            log_delete_auth_hash,
            display,
            indexer: None,
            pool_policy: None,
        })
    }

    /// Replace the default local transaction policy. The factory is called
    /// exactly once with the live chain. A failure cancels startup.
    pub fn with_pool_policy(
        mut self,
        policy: impl FnOnce(
                &mainnet::Chain,
                mainnet::PoolPolicyConfig,
            )
                -> Ret<std::sync::Arc<dyn node::transactions::PoolPolicy<mainnet::MainnetChain>>>
            + 'static,
    ) -> Self {
        self.pool_policy = Some(Box::new(policy));
        self
    }

    pub fn with_indexer<I: chain::Indexer<mainnet::MainnetChain> + Send + 'static>(
        mut self,
        factory: impl FnOnce() -> Ret<I> + 'static,
    ) -> Self {
        self.indexer = Some(Box::new(move || Ok(Box::new(factory()?))));
        self
    }
}
