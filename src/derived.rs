//! Inherit the Hacash preset while explicitly selecting an independent
//! engine, peer list and store. A caller can then override individual fields.

use super::{assembly, display, FullnodeConfig, FullnodeSettings, StoragePlan};
use app::App;
use mainnet::{HacashChain, HacashEngine, HacashNode, PoolPolicyConfig};
use std::sync::Arc;
use sys::{errc, Ret};

pub struct DerivedConfig<E: HacashEngine> {
    engine: E,
    pub settings: FullnodeSettings,
    policy: Option<assembly::PolicyFactory<E>>,
    indexer: Option<app::host::IndexFactory<HacashChain<E>>>,
    #[cfg(feature = "http-api")]
    routes: Vec<super::ApiExtension>,
}

impl<E: HacashEngine + Clone> DerivedConfig<E> {
    pub fn new(engine: E, storage: StoragePlan, boot_nodes: Vec<String>) -> Self {
        let mut settings = FullnodeSettings::new(storage);
        settings.p2p.boot_nodes = boot_nodes;
        Self {
            engine,
            settings,
            policy: None,
            indexer: None,
            #[cfg(feature = "http-api")]
            routes: Vec::new(),
        }
    }

    pub fn with_pool_policy(
        mut self,
        factory: impl FnOnce(
                &chain::Chain<HacashChain<E>>,
                PoolPolicyConfig,
            ) -> Ret<Arc<dyn node::transactions::PoolPolicy<HacashChain<E>>>>
            + 'static,
    ) -> Self {
        self.policy = Some(Box::new(factory));
        self
    }

    pub fn with_indexer<I: chain::Indexer<HacashChain<E>> + Send + 'static>(
        mut self,
        factory: impl FnOnce() -> Ret<I> + 'static,
    ) -> Self {
        self.indexer = Some(Box::new(move || Ok(Box::new(factory()?))));
        self
    }

    #[cfg(feature = "http-api")]
    pub fn with_routes(mut self, extend: impl FnOnce(&mut super::Routes) + Send + 'static) -> Self {
        self.routes.push(Box::new(extend));
        self
    }

    /// Validate identity and capabilities before opening the data directory.
    pub fn open(self, app: App) -> Ret<(assembly::Host<E>, Arc<HacashNode<E>>)>
    where
        E::Action: base::ActionDescribe,
    {
        HacashChain::validate_derived(&self.engine)?;
        if self
            .settings
            .p2p
            .boot_nodes
            .iter()
            .any(|peer| super::settings::MAINNET_BOOT_NODES.contains(&peer.as_str()))
        {
            return Err(errc(
                "derived_boot_nodes",
                "independent networks cannot use a mainnet boot peer",
            ));
        }
        #[cfg(feature = "mining")]
        if self.settings.mining.block.is_some() || self.settings.mining.bid.is_some() {
            return Err(errc("derived_miner", "mainnet mining services require mainnet; attach a chain-specific producer using BlockTemplate"));
        }
        #[cfg(feature = "http-api")]
        if self.settings.log_delete_auth_hash.is_some() || self.settings.server.debug_routes {
            return Err(errc(
                "derived_api",
                "privileged routes require a chain-specific service",
            ));
        }
        let config = FullnodeConfig::validate_for(self.settings, true, self.engine.mint_params())?;
        let policy = PoolPolicyConfig {
            minimum_fee_purity: config.minimum_fee_purity,
            miner_reward: None,
        };
        let display = config.display;
        let (mut host, node) = assembly::open_node(
            app,
            app::host::Plan {
                storage: &config.storage,
                network: config.p2p,
                service_bits: mainnet::DIAMOND_RELAY_SERVICE_BIT,
                indexer: self.indexer,
            },
            |store, stop| {
                display::with_recovery(display.enable, |notify| {
                    HacashChain::boot_derived(
                        self.engine,
                        store,
                        config.chain.unstable_block,
                        || stop.is_stopping(),
                        config.chain.options,
                        notify,
                    )
                })
            },
            config.pool_groups,
            policy,
            self.policy,
        )?;
        if display.enable {
            let node = node.clone();
            host.add_service(move |stop| {
                let display = display::DisplayService::start(&node, &display)?;
                Ok(async move {
                    stop.cancelled().await;
                    display.join()
                })
            });
        }
        #[cfg(feature = "http-api")]
        if config.server.enable && config.server.listen_port != 0 {
            let peers = host.network().map(|network| network.peer_count());
            let mut routes = fullnode_api::derived_routes(
                node.clone(),
                config.server.max_size,
                move || peers.as_ref().map_or(0, |count| count()),
                host.network().map(|network| network.block_announcements()),
                host.network().map(|network| network.tx_relay()),
            );
            for extend in self.routes {
                extend(&mut routes);
            }
            let max = node.node.codec().mint_params().max_block_size;
            let http = host.http()?;
            host.add_service(move |stop| {
                http.serve(routes, config.server, 2 * (max + 100), stop.into())
            });
        }
        Ok((host, node))
    }
}
