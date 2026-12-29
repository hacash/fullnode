use api::action_json;
use api_service::{read_history, ChainQuery, History, Page, Query, ScanRange};
use base::types::TxProtocol;
use chain::ChainReader;
use field::{Amount, DiamondName, DiamondNameListMax200};
use mainnet::{MainnetAction, MainnetChain};
use protocol::mainnet::{
    inscription::clean_protocol_cost, params::InscriptionRules, state::MintStateRead,
};
use serde_json::{json, Value};
use server::http::{Output, Routes};
use sys::{errf, Ret, ToHex};

pub(super) fn inscription(value: &field::DiamondInscript) -> Value {
    json!({"engraved_type":value.engraved_type.uint(),"content":value.to_readable_or_hex(),"hex":value.content.as_ref().to_hex()})
}

fn quote(q: &Query, state: MintStateRead<'_>, rules: &InscriptionRules) -> Ret<Output> {
    let unit = q.unit()?;
    let op = q.get("action").unwrap_or("append");
    let one = |name: &DiamondName| -> Ret<Amount> {
        let missing = || errf!("diamond {} not found", name.to_readable());
        let d = state.diamond(name)?.ok_or_else(missing)?;
        let avg = state
            .diamond_smelt(name)?
            .ok_or_else(missing)?
            .average_bid_burn
            .uint();
        let len = d.inscripts.length();
        match op {
            "edit" => Ok(rules.edit_cost(avg)),
            "drop" => Ok(rules.drop_cost(avg)),
            "clean" if len == 0 => Err(errf!("diamond {} has no inscriptions", name.to_readable())),
            "clean" => Ok(clean_protocol_cost(avg)),
            "move" | "append" if len >= rules.max_per_diamond => {
                Err(errf!("diamond {} inscriptions full", name.to_readable()))
            }
            "move" | "append" => Ok(rules.append_cost(len, avg)),
            _ => Err(errf!("invalid inscription action")),
        }
    };
    let total = match op {
        "append" | "clean" => {
            let names = DiamondNameListMax200::from_readable(q.required("name")?)?;
            let mut sum = Amount::zero();
            for name in names.as_list() {
                sum = sum.add_mode_u64(&one(name)?)?;
            }
            sum
        }
        "move" => {
            let to = DiamondName::from_readable(q.required("to")?)?;
            if let Some(from) = q.get("from") {
                if DiamondName::from_readable(from)? == to {
                    return Err(errf!("source and target HACD cannot be the same"));
                }
            }
            one(&to)?
        }
        "edit" | "drop" => one(&DiamondName::from_readable(q.required("name")?)?)?,
        _ => return Err(errf!("action must be append, clean, move, edit or drop")),
    };
    Ok(Output::Json(
        json!({"action":op,"cost":total.to_unit_string(unit)}),
    ))
}

// Scan top-level declarations even on nodes which do not persist receipts.
// The cursor ordinal counts matching declarations within the selected block.
fn scan(q: &Query, head: &History<'_, MainnetChain>, max_size: usize) -> Ret<Output> {
    let height = q.parse::<u64>("height")?;
    let index = q.parse::<usize>("tx_index")?;
    if index.is_some() && height.is_none() {
        return Err(errf!("tx_index requires height"));
    }
    let Some(ScanRange {
        start,
        offset: mut skip,
        stop,
        end,
    }) = head.scan_range(q, height)?
    else {
        return head.single(q, "/diamond/inscription", json!({"unstable":true}));
    };
    let limit = q.limit(usize::MAX)?;
    head.paged(
        q,
        "/diamond/inscription",
        end,
        api::ReceiptCursor::None,
        q.size(max_size)?,
        |end, size| {
            let stop = stop.min(end);
            let mut page = Page::new(head.latest, size);
            for h in start..=stop {
                let b = head.block(h)?;
                let txs = &b.block().txs;
                if index.is_some_and(|i| i == 0 || i >= txs.len()) {
                    return Err(errf!("tx_index out of range"));
                }
                let mut ordinal = 0;
                for (i, t) in txs.iter().enumerate().skip(1) {
                    if index.is_some_and(|pos| pos != i) {
                        continue;
                    }
                    for (j, a) in t.tx().actions().iter().enumerate() {
                        let op = match a {
                            MainnetAction::HacdInscPush(_) => "append",
                            MainnetAction::HacdInscClean(_) => "clean",
                            MainnetAction::HacdInscEdit(_) => "edit",
                            MainnetAction::HacdInscMove(_) => "move",
                            MainnetAction::HacdInscDrop(_) => "drop",
                            _ => continue,
                        };
                        ordinal += 1;
                        if ordinal <= skip {
                            continue;
                        }
                        let item = json!({
                            "height": h, "tx_index": i, "tx_id": t.id().as_ref().to_hex(),
                            "action_index": j, "operation": op, "action": action_json(a)?
                        });
                        if !page.push(item, json!(format!("{h}:{ordinal}")))? {
                            return page.finish();
                        }
                        if page.len() == limit {
                            return page.finish();
                        }
                    }
                }
                if skip > ordinal {
                    return Err(errf!("cursor ordinal out of range"));
                }
                skip = 0;
            }
            let next = if stop < end {
                json!(format!("{}:0", stop + 1))
            } else {
                Value::Null
            };
            page.finish_at(next)
        },
    )
}

pub(super) fn register(routes: &mut Routes, reader: ChainReader<MainnetChain>, max_size: usize) {
    let r = reader.clone();
    routes.register("/diamond/inscription/cost", false, move |params, _| {
        r.read_canonical(|head, state| {
            let rules = head.params().get_shared::<InscriptionRules>()?;
            quote(&Query(params), MintStateRead::wrap(state), &rules)
        })
    });
    routes.register("/diamond/inscription", false, move |params, _| {
        let q = Query(params);
        read_history(&reader, q.flag("confirm")?, |head, _| {
            scan(&q, head, max_size)
        })
    });
}
