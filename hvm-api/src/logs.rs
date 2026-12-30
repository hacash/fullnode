use chain::{ChainConfig, ChainReader};
use engine::receipts::BlockReceipts;
use serde_json::{json, Value};
use server::http::{Output, Routes};
use sys::{errf, Ret};
use vmwire::receipt::LOG;

use api_service::events::{entries, Filter};
use api_service::{read_history_checked, Query};

pub fn log_at(
    record: Option<&BlockReceipts>,
    height: u64,
    index: usize,
    filter: &Filter<'_>,
    batch: Option<(usize, api_service::PageBudget)>,
    policy: &chain_policy::ChainPolicy,
) -> Ret<Output> {
    let available = record.is_some_and(|r| r.features.contains(LOG.selector()));
    let mut logs = record
        .into_iter()
        .filter(|_| available)
        .flat_map(entries)
        .filter(|(_, _, event)| event.kind == LOG)
        .enumerate()
        .skip(index)
        .peekable();
    let mut paging = batch.map(|(limit, size)| {
        (
            limit,
            api_service::Page::with_response(
                json!({"ret":0,"height":height,"available":available,"list":[],"next_cursor":null}),
                size,
            ),
        )
    });
    while let Some((n, (tx, i, e))) = logs.next() {
        if !filter.candidate(e) {
            if paging.is_none() {
                return Ok(Output::Json(json!({"ignore":true})));
            }
            continue;
        }
        let mut v = super::log_payload(&e.data, policy)?;
        v["type"] = json!("contract_log");
        v["namespace"] = json!(e.kind.namespace);
        v["code"] = json!(e.kind.code);
        v["version"] = json!(e.kind.version);
        if !filter.matches(&v) {
            if paging.is_none() {
                return Ok(Output::Json(json!({"ignore":true})));
            }
            continue;
        }
        v["height"] = json!(height);
        v["index"] = json!(n);
        v["tx_index"] = json!(tx);
        v["event_index"] = json!(i);
        v["path"] = json!(e.path.as_slice());
        let Some((limit, mut page)) = paging.take() else {
            return Ok(Output::Json(v));
        };
        let next = json!(logs.peek().map(|(i, _)| *i));
        if !page.push(v, next)? || page.len() == limit {
            return page.finish();
        }
        paging = Some((limit, page));
    }
    if let Some((_, page)) = paging {
        return page.finish_at(Value::Null);
    }
    Ok(Output::Json(
        json!({"height":height,"available":available,"end":true}),
    ))
}

pub(super) fn register<C: ChainConfig + 'static>(routes: &mut Routes, logs: ChainReader<C>) {
    let policy = logs.codec().address_policy();
    let max = routes.response_limit();
    routes.register("/contract/logs", false, move |params, _| {
        let q = Query(params);
        if q.get("resume").is_some() && (!q.include("list") || q.get("index").is_none()) {
            return Err(sys::errc(
                "cursor_invalidated",
                "log continuation requires include=list and index",
            ));
        }
        let height = q.parse("height")?.unwrap_or(0);
        let index = q.parse("index")?.unwrap_or(0);
        let filter = Filter::parse(&q, &[], policy.context())?;
        read_history_checked(&logs, true, Some(super::check_receipt_event), |head, _| {
            if height > head.stable {
                return head.single(&q, "/contract/logs", json!({"unstable":true}));
            }
            let record = head.receipts(height)?;
            if q.include("list") {
                let limit = q.limit(100)?;
                return head.paged(
                    &q,
                    "/contract/logs",
                    height,
                    api_service::ReceiptCursor::Index,
                    q.size(max)?,
                    |_, size| {
                        log_at(
                            record.as_deref(),
                            height,
                            index,
                            &filter,
                            Some((limit, size)),
                            &policy,
                        )
                    },
                );
            }
            match log_at(record.as_deref(), height, index, &filter, None, &policy)? {
                Output::Json(value) => head.single(&q, "/contract/logs", value),
                output => Ok(output),
            }
        })
    });
}

pub fn register_delete(
    routes: &mut Routes,
    auth: String,
    delete: impl Fn(u64) -> Ret<usize> + Send + Sync + 'static,
) {
    if auth.is_empty() {
        return;
    }
    routes.submit("/contract/logs/delete", true, move |params, body| {
        if !params.is_empty() {
            return Err(errf!("expected height and auth in the JSON body"));
        }
        let input: Value =
            serde_json::from_slice(&body).map_err(|_| errf!("invalid log deletion JSON"))?;
        if input.get("auth").and_then(Value::as_str) != Some(auth.as_str()) {
            return Err(errf!("auth failed"));
        }
        let height = input
            .get("height")
            .and_then(Value::as_u64)
            .filter(|&height| height > 0)
            .ok_or_else(|| errf!("expected a positive integer height"))?;
        let deleted = delete(height)?;
        Ok(Output::Json(json!({"height": height, "deleted": deleted})))
    });
}
