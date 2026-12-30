//! Describe the routes actually mounted by this host, including conditional routes.
use serde_json::{json, Value};
use server::http::{Endpoint, Routes};

fn condition(path: &str) -> &'static str {
    match path {
        "/create/account" => "loopback",
        "/contract/logs/delete" => "loopback_with_log_admin",
        "/contract/storage" | "/p2sh/scriptmh" => "debug",
        _ => "always",
    }
}

fn category(path: &str) -> &'static str {
    match path.split('/').nth(1).unwrap_or("") {
        "transaction" | "transfer" | "events" | "receipt" => "history",
        "miner" | "diamondminer" => "mining",
        "submit" => "submission",
        "contract" | "p2sh" => "contracts",
        "balance" | "asset" | "channel" | "diamond" => "assets",
        "create" | "fee" => "operations",
        "supply" | "hashrate" => "statistics",
        _ => "chain",
    }
}

fn query(path: &str) -> &'static str {
    match path {
        "/txpool"=>"group include cursor limit size unit",
        "/block"=>"hash height include unit proof_index",
        "/block/list"=>"order confirm end_height cursor limit size unit include resume",
        "/block/data"=>"encoding confirm end_height cursor limit size",
        "/asset"=>"serial",
        "/balance"=>"address include confirm coinkind asset unit size",
        "/channel"=>"id unit",
        "/transfer"=>"id height tx_index confirm include cursor end_height limit size unit resume from to coinkind",
        "/transaction"|"/receipt"=>"id height tx_index confirm include cursor end_height limit size unit resume",
        "/events"=>"id height tx_index confirm include cursor end_height limit size unit resume type kind namespace code version address from to asset topic0 topic1 topic2 topic3",
        "/contract/logs"=>"height index type kind namespace code version address from to asset topic0 topic1 topic2 topic3 include limit size resume",
        "/contract"=>"address summary size",
        "/contract/storage"=>"address kind key",
        "/contract/storage_fee"=>"operation charge_bytes",
        "/p2sh/scriptmh"=>"lockbox libs codeconf",
        "/contract/call"=>"address function caller params gas_max",
        "/fee"=>"consumption unit tx_type gas_charged extra9",
        "/diamond"=>"name number unit",
        "/diamond/list"=>"name order cursor limit unit",
        "/diamond/bidding"=>"number limit include unit size",
        "/diamond/inscription/cost"=>"action name from to unit",
        "/diamond/inscription"=>"height tx_index confirm cursor limit size end_height include resume",
        "/hashrate"=>"days scale include precision",
        "/supply"=>"unit include",
        "/create/account"=>"quantity",
        "/submit/transaction"=>"encoding only_insert_txpool",
        "/submit/block"=> "encoding",
        "/submit/miner/success"=>"height block_nonce coinbase_nonce encoding",
        "/submit/diamondminer/success"=>"encoding unit",
        "/miner/pending"=>"encoding include unit",
        "/miner/notice"=>"height coinbase_nonce encoding wait",
        "/diamondminer/notice"=>"number prev_hash reward_address wait",
        "/create/transaction"|"/create/transfer"|"/transaction/sign"=>"encoding include sign_address unit",
        "/transaction/parse"=>"encoding include sign_address set_fee unit",
        "/fee/raise"=>"encoding include sign_address only_insert_txpool unit",
        "/transaction/preflight"|"/transaction/simulate"=>"encoding include unit",
        "/contract/simulate"=>"encoding gas_max",
        _=>"",
    }
}

fn schema(path: &str) -> Value {
    let mut s = json!({"type":"object","required":["ret"],"properties":{"ret":{"const":0}}});
    let props = &mut s["properties"];
    // All construction, parsing and signing routes share the same projection.
    let built: &[(&str, &str)] = match path {
        "/create/transaction"
        | "/create/transfer"
        | "/transaction/parse"
        | "/transaction/sign"
        | "/fee/raise" => &[
            ("array", "actions addresses descriptions signatures"),
            (
                "integer",
                "action_count billing_size gas_max gas_budget size timestamp type",
            ),
            (
                "string",
                "body contract_address description fee fee_got fee_purity id hash \
                main_address sign_hash",
            ),
        ],
        _ => &[],
    };
    let fields: &[(&str, &str)] = match path {
        "/asset" => &[("integer", "height"), ("object", "asset")],
        "/balance" => &[
            ("array", "list"),
            ("boolean", "stable"),
            ("integer", "height"),
            ("string", "hash"),
        ],
        "/block" => &[
            ("array", "tx_ids"),
            (
                "integer",
                "difficulty height nonce size timestamp tx_count version",
            ),
            ("string", "hash merkle_root prev_hash header"),
            ("object", "tx_proof"),
            ("string|null", "message miner reward"),
        ],
        "/block/list" => &[("array", "list"), ("integer", "latest_height")],
        "/block/pools" => &[("array", "periods"), ("integer", "latest_height")],
        "/block/recent" => &[("array", "list")],
        "/channel" => &[
            (
                "object",
                "left right challenging distribution final_arrival",
            ),
            ("string", "id"),
            (
                "integer",
                "status open_height close_height reuse_version arbitration_lock \
                interest_attribution",
            ),
        ],
        "/contract" => &[
            ("array", "abstcalls calcfuncs userfuncs library inherit"),
            ("boolean", "exists"),
            (
                "integer",
                "head_height height userfunc_count calcfunc_count abstcall_count",
            ),
            ("integer|null", "raw_size revision"),
            ("string", "address"),
            ("string|null", "edition_hash"),
            ("object", "metas"),
        ],
        "/contract/call" => &[
            ("integer", "execution_height head_height gas_max gas_used"),
            ("object", "gas_use return_value"),
            ("string", "status head_hash caller"),
        ],
        "/contract/logs" => &[
            ("array", "list value_types path"),
            ("boolean", "available end ignore unstable"),
            ("integer", "height index event_index namespace code version"),
            ("object", "scan"),
            (
                "string",
                "type topic address topic0 topic1 topic2 topic3 data",
            ),
            ("integer|null", "tx_index"),
        ],
        "/contract/logs/delete" => &[("integer", "deleted height")],
        "/contract/simulate" => &[
            ("integer", "execution_height head_height gas_max gas_used"),
            ("object", "gas_use return_value"),
            ("string", "status head_hash caller id"),
        ],
        "/contract/storage" => &[
            ("boolean", "active exists recoverable"),
            (
                "integer",
                "execution_height head_height height live_rest recover_rest",
            ),
            ("object", "value"),
            ("string", "address kind"),
        ],
        "/contract/storage_fee" => &[
            ("array", "schedule"),
            ("boolean", "enabled"),
            (
                "integer",
                "capacity charge_bytes deploy_free_bytes fee_purity_unit head_height k_max \
                next_block_quota next_periods_hi next_periods_lo next_remaining_hi \
                next_remaining_lo p_max p_min pending_height periods rate raw_charge_bytes \
                remaining rule_version target_capacity_blocks update_free_bytes",
            ),
            ("integer|null", "activation_height"),
            ("string|null", "fee_discount_u232"),
            ("string", "fee_full_u232 fee_purity_floor"),
        ],
        "/create/account" => &[("array", "list")],
        "/diamond" => &[
            (
                "integer",
                "number status prev_engraved_height average_bid_burn",
            ),
            (
                "string",
                "bid_fee life_gene name owner miner prev_hash nonce visual_gene",
            ),
            ("object", "born"),
            ("array", "inscriptions"),
        ],
        "/diamond/bidding" => &[
            ("array", "list"),
            ("integer", "number since"),
            ("string", "minimum_bid prev_hash"),
        ],
        "/diamond/inscription" => &[
            ("array", "list"),
            ("integer", "latest_height"),
            ("boolean", "unstable"),
        ],
        "/diamond/inscription/cost" => &[("string", "action cost")],
        "/diamond/list" => &[("array", "list"), ("integer", "latest_number")],
        "/diamondminer/init" => &[
            ("boolean", "custom_message_required"),
            ("integer", "number"),
            ("string", "bid_address prev_hash reward_address"),
        ],
        "/diamondminer/notice" => &[
            ("boolean", "changed custom_message_required"),
            ("integer", "number"),
            ("string", "bid_address prev_hash reward_address"),
        ],
        "/events" => &[
            ("array", "features list selectors"),
            ("boolean", "available unstable"),
            (
                "integer",
                "latest_height stable_height start_height target_height",
            ),
            ("object", "scan"),
            ("string", "coverage"),
        ],
        "/fee" => &[
            ("integer", "execution_height head_height purity_unit"),
            (
                "string",
                "feasible gas_fee gas_purity_floor head_hash minimum purity quote_purity",
            ),
        ],
        "/fee/raise" => &[
            ("boolean", "pool_accepted relay_queued"),
            ("string", "status check_by"),
            ("object", "sign_data"),
        ],
        "/hashrate" => &[
            ("array", "all all_heights recent recent_heights"),
            ("integer", "height"),
            ("object", "interval_seconds realtime target"),
        ],
        "/latest" => &[
            ("integer", "diamond_number height stable_height"),
            ("string", "block_hash"),
        ],
        "/miner/notice" => &[
            ("boolean", "changed"),
            ("integer", "height"),
            ("string", "hash"),
        ],
        "/miner/pending" => &[
            ("array", "merkle_branch transaction_body_list"),
            ("integer", "difficulty height timestamp tx_count version"),
            (
                "string",
                "block_intro coinbase_body coinbase_nonce prev_hash reward reward_address \
                target_hash",
            ),
        ],
        "/miner/pending_replay" => &[("integer", "block_waiters diamond_waiters pending_replay")],
        "/p2sh/scriptmh" => &[("string", "address root")],
        "/peers" => &[("array", "list"), ("integer", "count")],
        "/receipt" => &[
            ("array", "block_events events features list selectors transactions"),
            ("boolean", "available pending stable unstable"),
            (
                "integer",
                "confirmations gas_charged gas_used height latest_height timestamp",
            ),
            ("object", "block scan"),
            ("string", "block_hash status tx_id"),
        ],
        "/status" => &[
            ("array", "api_versions"),
            ("boolean", "production_allowed vm_contract_storage_enabled"),
            (
                "integer",
                "block_target_seconds chain_id height max_size peers stable_height sync_target uptime \
                vm_contract_storage_periods vm_contract_store_perm_periods vm_fee_purity_unit",
            ),
            ("object", "receipt"),
            ("string", "sync vm vm_fee_purity_floor"),
        ],
        "/submit/block" => &[
            ("boolean", "relay_queued"),
            ("integer", "height"),
            ("string", "hash status"),
        ],
        "/submit/diamondminer/success" => &[
            ("boolean", "pool_accepted relay_queued"),
            ("integer", "number"),
            ("string", "fee name status tx_id check_by"),
        ],
        "/submit/miner/success" => &[
            ("boolean", "relay_queued"),
            ("integer", "height"),
            ("string", "hash status"),
        ],
        "/submit/transaction" => &[
            ("boolean", "pool_accepted relay_queued"),
            ("string", "check_by id hash status"),
        ],
        "/supply" => &[
            (
                "integer",
                "blackhole_asset_burn_count blackhole_hacd_burn_count channel_close_total \
                channel_open_total channel_opening contract_deploy_count contract_update_count \
                created_asset diamond_engraved diamond_inscription_clean \
                diamond_inscription_created diamond_inscription_destroyed \
                diamond_inscription_edit diamond_inscription_live \
                diamond_inscription_live_diamond diamond_inscription_move latest_height \
                minted_diamond transferred_bitcoin trsbtc_subsidy",
            ),
            ("object", "groups exact_fees"),
            (
                "string",
                "blackhole_sat_burn block_reward burned_asset_issue burned_ast_vm_gas \
                burned_blackhole_hac burned_contract_protocol_cost burned_diamond_bid \
                burned_diamond_insc burned_fee burned_miner_precision burned_legacy_tx_extra9_fee \
                channel_closed_hac_volume channel_deposit channel_deposit_sat channel_interest \
                contract_charge_bytes_total current_circulation tx_fee_got_total \
                tx_fee_pay_total unit",
            ),
        ],
        "/transaction" => &[
            ("array", "actions addresses descriptions list signatures"),
            ("boolean", "pending stable unstable"),
            (
                "integer",
                "action_count billing_size confirmations gas_max gas_budget size latest_height timestamp type",
            ),
            ("object", "block receipt scan"),
            (
                "string",
                "body description fee fee_got id hash main_address message reward \
                contract_address",
            ),
        ],
        "/transaction/preflight" => &[
            ("integer", "head_height execution_height gas_used"),
            ("string", "id head_hash status"),
            ("array", "logs"),
        ],
        "/transaction/sign" => &[("object", "sign_data")],
        "/transaction/simulate" => &[
            (
                "integer",
                "head_height execution_height gas_used gas_charged",
            ),
            ("string", "id head_hash status"),
            ("array", "events"),
        ],
        "/transfer" => &[
            ("array", "list transfers"),
            ("boolean", "pending stable unstable"),
            ("integer", "confirmations latest_height timestamp"),
            ("object", "block scan context"),
            ("string", "id main_address"),
        ],
        "/txpool" => &[("array", "groups list"), ("string", "min_fee_purity")],
        _ => &[],
    };
    for &(kind, names) in built.iter().chain(fields) {
        let ty = if kind.contains('|') {
            json!(kind.split('|').collect::<Vec<_>>())
        } else {
            json!(kind)
        };
        for name in names.split_whitespace() {
            props[name] = json!({"type":ty});
        }
    }
    if query(path).contains("cursor") || path == "/contract/logs" {
        let kind = match path {
            "/transaction" | "/transfer" | "/receipt" | "/events" | "/diamond/inscription" => {
                "string"
            }
            _ => "integer",
        };
        props["next_cursor"] = json!({"type":[kind,"null"]});
    }
    if matches!(
        path,
        "/transaction"
            | "/receipt"
            | "/events"
            | "/transfer"
            | "/contract/logs"
            | "/diamond/inscription"
    ) {
        props["context"] = json!({"type":"object"});
    }
    if query(path).contains("resume") {
        props["scan"] = json!({"type":"object"});
    }
    let variants: &[&str] = match path {
        "/receipt" => &["transactions_or_block", "tx_id", "list", "unstable"],
        "/transaction" | "/transfer" => &["pending", "list", "unstable"],
        "/events" | "/diamond/inscription" => &["list", "unstable"],
        "/txpool" => &["groups", "list"],
        _ => &[],
    };
    if !variants.is_empty() {
        s["oneOf"] = Value::Array(
            variants
                .iter()
                .map(|&key| match key {
                    "transactions_or_block" => json!({"required":["block_hash","available"]}),
                    "pending" => json!({"required":["pending"],"not":{"required":["unstable"]}}),
                    _ => json!({"required":[key]}),
                })
                .collect(),
        );
    }
    s
}

fn operation(e: &Endpoint) -> Value {
    let path = e.path;
    let mut answer = match path {
        "/" => json!({"content":{"text/html":{"schema":{"type":"string"}}}}),
        "/block/data" => {
            json!({"content":{"application/octet-stream":{"schema":{"type":"string","format":"binary"}},
            "text/plain":{"schema":{"type":"string"}}},"headers":{"x-next-height":{"schema":{"type":"integer"}}}})
        }
        _ => json!({"content":{"application/json":{"schema":schema(path)}}}),
    };
    answer["description"] = json!("Success");
    let mut op = json!({"tags":[category(path)],"x-execution":e.mode,"x-condition":condition(path),
        "parameters":query(path).split_whitespace().map(|key|json!({"name":key,"in":"query","schema":{"type":"string"}})).collect::<Vec<_>>(),
        "responses":{"200":answer,"default":{"$ref":"#/components/responses/Error"}}});
    if e.method == "POST" && path != "/submit/miner/success" && path != "/create/account" {
        let mut content = json!({});
        if path != "/contract/logs/delete" {
            content["text/plain"] =
                json!({"schema":{"type":"string","description":"Hexadecimal bytes"}});
        }
        if matches!(
            path,
            "/contract/logs/delete"
                | "/create/transfer"
                | "/create/transaction"
                | "/transaction/sign"
                | "/fee/raise"
        ) {
            content["application/json"] = json!({"schema":{"type":"object"}});
        } else {
            content["application/octet-stream"] =
                json!({"schema":{"type":"string","format":"binary"}});
            if matches!(path, "/transaction/simulate" | "/contract/simulate") {
                content["application/json"] = json!({"schema":{"type":"object","required":["hex"],"properties":{"hex":{"type":"string"}}}});
            }
        }
        op["requestBody"] = json!({"content":content});
    }
    op
}

pub(super) fn publish(routes: &mut Routes, mut capabilities: Value) {
    let mut paths = json!({});
    let mut entries = Vec::new();
    for e in routes.endpoints() {
        paths[e.path][e.method.to_ascii_lowercase()] = operation(e);
        entries.push(
            json!({"path":e.path,"method":e.method,"mode":e.mode,"condition":condition(e.path)}),
        );
    }
    let selectors: &[&str] = &["id", "height", "cursor", "tx_index", "resume"];
    let mut aliases = json!({});
    for (prefix, suffix, key, target) in [
        ("/transactions/", "", "id", "/transaction"),
        ("/blocks/", "/receipts", "height", "/receipt"),
    ] {
        let path = format!("{prefix}{{{key}}}{suffix}");
        let mut value = paths[target].clone();
        let mut params =
            vec![json!({"in":"path","name":key,"required":true,"schema":{"type":"string"}})];
        params.extend(
            query(target)
                .split_whitespace()
                .filter(|p| !selectors.contains(p))
                .map(|p| json!({"in":"query","name":p,"schema":{"type":"string"}})),
        );
        value["get"]["parameters"] = Value::Array(params);
        aliases[&path] = json!(target);
        paths[path] = value;
        routes.read_alias(prefix, suffix, key, target, selectors);
    }
    capabilities["v2_aliases"] = aliases;
    capabilities["ret"] = json!(0);
    capabilities["routes"] = Value::Array(entries);
    capabilities["api_versions"] = json!([1, 2]);
    let doc = json!({"openapi":"3.1.0","info":{"title":"Hacash fullnode","version":"2.0.0"},
        "servers":[{"url":"/v2"}],"paths":paths,
        "components":{"responses":{"Error":{"description":"Inspect ret, code, status and retry before acting",
            "content":{"application/json":{"schema":{"type":"object","required":["ret","err"],
                "properties":{"ret":{"enum":[1,2]},"err":{"type":"string"},"code":{"type":["string","null"]},
                "retry":{"type":"boolean"},"status":{"type":"string"},"category":{"type":"string"},
                "retry_at":{"type":"integer"},"refresh":{"type":"boolean"},"check_by":{"type":"string"},
                "id":{"type":"string"},"hash":{"type":"string"},"pool_accepted":{"type":"boolean"},
                "tx_id":{"type":"string"},"height":{"type":"integer"},"tx_index":{"type":"integer"},
                "block_hash":{"type":"string"},"heights":{"type":"array","items":{"type":"integer"}},
                "tx_indexes":{"type":"array","items":{"type":"integer"}},
                "relay_queued":{"type":"boolean"}}}}}}}}});
    routes.enable_v2();
    routes.document("/capabilities", capabilities);
    routes.document("/openapi.json", doc);
}
