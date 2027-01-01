//! Decode chain, pool, network, HTTP, VM and receipt options from INI sections.

use super::IniPresentation;
#[cfg(feature = "mining")]
use crate::MiningConfig;
use crate::{ChainSettings, DisplayConfig, FullnodeSettings};
use engine::receipts::{self, ReceiptConfig};
use sys::{ini::Ini, Ret};

pub(super) fn reward_address(
    section: &sys::ini::Section<'_>,
    key: &str,
    value: &str,
) -> Ret<field::Address> {
    field::Address::from_readable(value.trim(), mainnet::params::address_policy().context())
        .map_err(|_| section.invalid(key))
}

pub(super) fn parse_settings(
    ini: &mut Ini<'_>,
    warnings: &mut Vec<String>,
) -> Ret<(FullnodeSettings, IniPresentation)> {
    let mut settings = FullnodeSettings::memory();
    let mut chain = ini.take("chain");
    let supply_audit = chain.flag("supply_audit")?;
    let unstable_block = chain.value("unstable_block", settings.chain.unstable_block)?;
    let fast_sync = chain.flag("fast_sync")?;
    let side_tree_capacity = chain.value(
        "side_tree_capacity",
        settings.chain.options.side_tree_capacity,
    )?;
    if fast_sync {
        warnings.push("[chain].fast_sync trusts the peer-supplied historical block hash sequence; historical consensus validation may be skipped".into());
    }
    let height_max = chain.value("height_max", 0u64)?;
    let recent_blocks = chain.flag("recent_blocks")?;
    let average_fee_purity = chain.flag("average_fee_purity")?;
    let diamond_form = chain.flag("diamond_form")?;
    chain.finish()?;

    let mut display = ini.take("display");
    let enable_display = !display.flag("quiet")?;
    let show_miner_name = display.flag("show_miner_name")?;
    display.finish()?;

    let mut vm = ini.take("vm");
    let auth = vm.take("log_delete_auth_hash");
    #[cfg(feature = "http-api")]
    {
        settings.log_delete_auth_hash = auth.map(str::to_owned);
    }
    #[cfg(not(feature = "http-api"))]
    if auth.is_some_and(|s| !s.is_empty()) {
        return Err(sys::errf!("log deletion requires the http-api feature"));
    }
    vm.finish()?;
    let (receipt_enable, receipt_config) = parse_receipt(ini)?;
    if !receipt_enable && (receipt_config.open_height != 0 || receipt_config.keep_blocks != 0) {
        warnings
            .push("[receipt] limits have no effect without selected collection categories".into());
    }
    #[cfg(feature = "mining")]
    let message = {
        let (mining, message) = MiningConfig::parse(ini)?;
        settings.mining = mining;
        message
    };
    #[cfg(not(feature = "mining"))]
    {
        let mut miner = ini.take("miner");
        let mut diamond = ini.take("diamond_miner");
        if miner.flag("enable")? || diamond.flag("enable")? || diamond.flag("auto_bid")? {
            return Err(sys::errf!(
                "mining and auto bidding require the mining feature"
            ));
        }
        if let Some(value) = miner.take("reward") {
            reward_address(&miner, "reward", value)?;
        }
        miner.take("message");
        miner.value("refresh_after_secs", 0u64)?;
        if let Some(value) = diamond.take("reward") {
            reward_address(&diamond, "reward", value)?;
        }
        if let Some(values) = diamond.take("bid_rewards") {
            for value in values.split(',') {
                reward_address(&diamond, "bid_rewards", value)?;
            }
        }
        for key in ["bid_min", "bid_max", "bid_step"] {
            if let Some(value) = diamond.take(key) {
                field::Amount::from(value).map_err(|_| diamond.invalid(key))?;
            }
        }
        diamond.take("bid_password");
        miner.finish()?;
        diamond.finish()?;
    }
    let mut section = ini.take("txpool");
    for (index, value) in section.list("maxs").enumerate() {
        let capacity = value
            .parse::<usize>()
            .map_err(|_| section.invalid("maxs"))?;
        match index {
            0 => settings.pool.normal = Some(capacity),
            1 => settings.pool.diamond = Some(capacity),
            2 => warnings
                .push("[txpool].maxs entries after the two mainnet groups are ignored".into()),
            _ => {}
        }
    }
    settings.minimum_fee_purity = section.value("min_fee_purity", settings.minimum_fee_purity)?;
    if settings.minimum_fee_purity < 1_000_000 {
        warnings
            .push("[txpool].min_fee_purity uses u232 per byte. Verify legacy u238 values".into());
    }
    section.finish()?;

    let mut section = ini.take("server");
    #[cfg(not(feature = "http-api"))]
    {
        if section.flag("enable")? {
            return Err(sys::errf!("HTTP server requires the http-api feature"));
        }
        section.value("listen_ip", std::net::IpAddr::from([127, 0, 0, 1]))?;
        if section.value("listen_port", 8081u16)? == 0 {
            return Err(section.invalid("listen_port"));
        }
        if section.value("max_size", 1usize)? == 0 {
            return Err(section.invalid("max_size"));
        }
        section.flag("debug_routes")?;
        section.finish()?;
    }
    #[cfg(feature = "http-api")]
    {
        let server = &mut settings.server;
        server.enable = section.flag("enable")?;
        server.listen_ip = section.value("listen_ip", server.listen_ip)?;
        server.listen_port = section.value("listen_port", server.listen_port)?;
        if server.listen_port == 0 {
            return Err(section.invalid("listen_port"));
        }
        server.max_size = section.value("max_size", server.max_size)?;
        server.debug_routes = section.flag("debug_routes")?;
        section.finish()?;
    }

    let mut section = ini.take("p2p");
    let mut p2p = settings.p2p;
    p2p.fast_sync = fast_sync;
    p2p.enable = !section.flag("offline")?;
    p2p.listen_ip = section.value("listen_ip", p2p.listen_ip)?;
    p2p.listen_port = section.value("listen_port", p2p.listen_port)?;
    if p2p.listen_port == 0 {
        return Err(section.invalid("listen_port"));
    }
    p2p.block_queue_cap = section.value("block_queue_cap", p2p.block_queue_cap)?;
    let boot_nodes = section.take("boot_nodes");
    p2p.sync_window = section.value("sync_window", p2p.sync_window)?;
    p2p.sync_max_blocks = section.value("sync_max_blocks", p2p.sync_max_blocks)?;
    p2p.sync_max_bytes = section.value("sync_max_bytes", p2p.sync_max_bytes)?;
    p2p.serve_max_blocks = section.value("serve_max_blocks", p2p.serve_max_blocks)?;
    p2p.serve_max_bytes = section.value("serve_max_bytes", p2p.serve_max_bytes)?;
    p2p.node_name = section.take("node_name").unwrap_or_default().into();
    p2p.find_nodes = !section.flag("disable_discovery")?;
    if let Some(boot_nodes) = boot_nodes {
        p2p.boot_nodes = boot_nodes
            .split(',')
            .map(str::trim)
            .filter(|node| !node.is_empty())
            .map(str::to_owned)
            .collect();
    } else if !p2p.find_nodes {
        p2p.boot_nodes.clear();
    }
    p2p.accept_nodes = !section.flag("outbound_only")?;
    p2p.use_stable_nodes = !section.flag("ignore_stable_nodes")?;
    p2p.backbone_peers = section.value("backbone_peers", p2p.backbone_peers)?;
    p2p.offshoot_peers = section.value("offshoot_peers", p2p.offshoot_peers)?;
    section.finish()?;
    #[cfg(all(feature = "http-api", feature = "mining"))]
    {
        if !settings.server.enable
            && (settings.mining.block.is_some()
                || settings.mining.bid.as_ref().is_some_and(|bid| bid.diamond))
        {
            warnings.push("worker endpoints require [server].enable=true".into());
        }
    }
    settings.chain = ChainSettings {
        supply_audit,
        diamond_form,
        unstable_block,
        options: chain::ChainOptions {
            rewind_to: None,
            height_max: (height_max != 0).then_some(height_max),
            side_tree_capacity,
            recent_blocks,
            average_fee_purity,
        },
    };
    settings.p2p = p2p;
    settings.display = DisplayConfig {
        enable: enable_display,
        show_miner_name,
    };
    Ok((
        settings,
        IniPresentation {
            #[cfg(feature = "mining")]
            message,
            receipt_enable,
            receipt_config,
        },
    ))
}

type CollectionFlag = (&'static str, &'static [receipts::Selector]);

/// Single source of truth for parsing and printing canonical collection groups.
pub(super) const COLLECTIONS: &[(&str, &[CollectionFlag])] = &[
    (
        "receipt.collect",
        &[
            ("gas", receipts::GAS),
            ("fee", receipts::FEE),
            ("gas_fee", receipts::GAS_FEE),
            ("reward", receipts::REWARD),
            ("burn", receipts::BURN),
            ("ast", receipts::AST),
            ("transfer", receipts::TRANSFER),
            ("tex", receipts::TEX),
            ("channel", mainnet::receipt::CHANNEL),
            ("asset_create", mainnet::receipt::ASSET_CREATE),
            ("log", receipts::LOG),
        ],
    ),
    (
        "receipt.collect.hvm",
        &[
            ("log", mainnet::receipt::CONTRACT_LOG),
            ("maincall_return", mainnet::receipt::MAINCALL_RETURN),
        ],
    ),
    (
        "receipt.collect.hacd",
        &[
            ("mint", mainnet::receipt::DIAMOND_MINT),
            ("inscription", mainnet::receipt::INSCRIPTION),
        ],
    ),
];

pub(super) fn parse_receipt(ini: &mut Ini<'_>) -> Ret<(bool, ReceiptConfig)> {
    let mut section = ini.take("receipt");
    let open_height = section.value("open_height", 0)?;
    let keep_blocks = section.value("keep_blocks", 0)?;
    section.finish()?;
    let mut selected = Vec::new();
    let mut declared = std::collections::HashSet::new();
    for &(name, flags) in COLLECTIONS {
        let mut section = ini.take(name);
        for &(key, group) in flags {
            if group.iter().any(|selector| !declared.insert(*selector)) {
                return Err(sys::errf!(
                    "duplicate receipt event selector in [{name}].{key}"
                ));
            }
            if section.flag(key)? {
                selected.extend_from_slice(group);
            }
        }
        section.finish()?;
    }
    Ok((
        !selected.is_empty(),
        ReceiptConfig {
            open_height,
            keep_blocks,
            features: receipts::Features::new(selected),
        },
    ))
}
