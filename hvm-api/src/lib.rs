#![forbid(unsafe_code)]

//! Chain-mounted HVM routes and receipt decoders.

mod fees;
pub use fees::status;

use api_service::TxInput;
mod logs;
pub use logs::register_delete;
mod query;
mod values;

use std::sync::Arc;
use std::time::Instant;

use base::types::{TxBuilder, TxProtocol, TxSign};
use base::ActionOf;
use chain::{ChainConfig, ChainReader, ChainTx};
use field::{AddrOrList, Address, Amount};
pub use hvm::contract_vm::ContractMainCallLeg;
use serde_json::{json, Value};
use server::http::{Output, Routes};
use sys::{errf, Ret, ToHex};
use vmwire::rt::ContractAddress;

use api_service::{now, Query};

pub struct CallConfig<C: ChainConfig + 'static> {
    pub debug_routes: bool,
    pub call_fee: Amount,
    pub call_credit: Amount,
    pub main_call: fn(&ChainTx<C>) -> Option<ContractMainCallLeg>,
}

fn address(s: &str, policy: &chain_policy::ChainPolicy) -> Ret<ContractAddress> {
    ContractAddress::from_addr(Address::from_readable(s, policy.context())?, policy)
}

fn response(deadline: Instant, run: impl FnOnce() -> Ret<Value>) -> Ret<Output> {
    hvm::machine::with_sandbox_deadline(deadline, run).map(Output::Json)
}

fn sandbox<C: ChainConfig<Engine: engine::ExecutionConfig<TxExt = hvm::HvmTx>> + 'static>(
    reader: &ChainReader<C>,
    author: Option<Address>,
    requested: Option<u8>,
    call: ContractMainCallLeg,
    credit: Option<Amount>,
    transaction: impl FnOnce(u64, u8) -> Ret<ChainTx<C>>,
) -> Ret<Value> {
    reader.read_canonical(|head, _| {
        let tip = head.tip();
        let trial = head.sandbox(author, now()?)?;
        let height = trial.height();
        let gas_max = requested.unwrap_or(trial.gas_cap()).min(trial.gas_cap());
        let tx = transaction(height, gas_max)?;
        let out = trial.with_draft(&tx, gas_max, credit, |ledger, gas, ext| {
            hvm::simulate_main(call, ledger, gas, ext)
        })?;
        let gas = out
            .compute
            .saturating_add(out.resource)
            .saturating_add(out.storage);
        Ok(json!({
            "status":"executed",
            "head_height": tip.height,
            "head_hash": tip.block_hash.as_ref().to_hex(),
            "execution_height": height,
            "caller": tx.tx().main().to_readable(),
            "gas_max": gas_max,
            "gas_used": gas,
            "gas_use": {"compute": out.compute, "resource": out.resource, "storage": out.storage},
            "return_value": values::typed(&out.value)?
        }))
    })
}

pub fn register<
    C: ChainConfig<
            Engine: engine::ExecutionConfig<Shared = Arc<hvm::HvmConfig>, TxExt = hvm::HvmTx>,
        > + 'static,
>(
    routes: &mut Routes,
    reader: ChainReader<C>,
    author: Option<Address>,
    profile: CallConfig<C>,
    input: Arc<TxInput<C>>,
) {
    logs::register(routes, reader.clone());
    fees::register(routes, reader.clone());
    query::register(routes, reader.clone(), profile.debug_routes);
    let policy = reader.codec().address_policy();
    let r = reader.clone();
    let call_policy = policy.clone();
    routes.sandbox_get("/contract/call", move |params, _, deadline| {
        response(deadline, || {
            let p = Query(params);
            let contract = address(p.required("address")?, &call_policy)?;
            let caller = p
                .get("caller")
                .map(|s| Address::from_readable(s, call_policy.context()))
                .transpose()?
                .or(author)
                .unwrap_or_default();
            let code = values::call_code(
                p.required("function")?,
                p.get("params").unwrap_or(""),
                &call_policy,
            )?;
            sandbox(
                &r,
                author,
                p.parse("gas_max")?,
                code,
                Some(profile.call_credit.clone()),
                |height, gas_max| {
                    let mut b =
                        TxBuilder::<ActionOf<C::Engine>, base::PreludeOf<C::Engine>>::standard_by(
                            3,
                            caller,
                            profile.call_fee.clone(),
                            height,
                        )?;
                    b.set_addrlist(AddrOrList::from_list(vec![caller, contract.to_addr()])?)?;
                    b.set_gas_max(gas_max)?;
                    b.finalize(call_policy.context())
                },
            )
        })
    });
    routes.sandbox_post(SIMULATE, move |params, body, deadline| {
        response(deadline, || {
            let p = Query(params);
            let tx = input.simulation_tx(&p, &body)?;
            if tx.tx().ty() != 3 {
                return Err(errf!("simulation requires a type 3 transaction"));
            }
            tx.tx().verify_signature(&policy)?;
            let call = (profile.main_call)(&tx)
                .ok_or_else(|| errf!("missing top-level ContractMainCall"))?;
            let requested = p.parse("gas_max")?.or(tx.tx().gas_max_byte());
            let id = tx.id();
            let mut result = sandbox(&reader, author, requested, call, None, |_, _| Ok(tx))?;
            result["id"] = json!(id.as_ref().to_hex());
            Ok(result)
        })
    });
}

use base::tx_view::LogEntry;
use vmwire::rt::value::Value as Scalar;
fn raw(v: &Scalar) -> Ret<String> {
    v.scalar_bytes()
        .map(|b| b.to_hex())
        .ok_or_else(|| errf!("expected scalar VM value"))
}

pub fn log_json(log: &LogEntry, policy: &chain_policy::ChainPolicy) -> Ret<Value> {
    if log.topic != vmwire::receipt::LOG_TOPIC {
        return Ok(json!({"topic":log.topic,"data":log.data.to_hex()}));
    }
    log_payload(&log.data, policy)
}

pub fn log_payload(data: &[u8], policy: &chain_policy::ChainPolicy) -> Ret<Value> {
    let log =
        vmwire::receipt::VmLog::from_bytes(data, policy.context()).map_err(sys::Error::from)?;
    let mut out = json!({"topic":vmwire::receipt::LOG_TOPIC,"address":log.addr.to_readable()});
    let mut types = Vec::new();
    for (key, value) in [
        ("topic0", log.topic0),
        ("topic1", log.topic1),
        ("topic2", log.topic2),
        ("topic3", log.topic3),
        ("data", log.data),
    ] {
        types.push(value.ty().name());
        out[key] = json!(raw(&value)?);
    }
    out["value_types"] = json!(types);
    Ok(out)
}

/// Validate known wire versions before filtering, even when a different
/// transaction or log was requested. Future versions stay opaque.
pub fn check_receipt_event(
    event: &engine::receipts::Event,
    ctx: chain_policy::DecodeContext<'_>,
) -> Ret<bool> {
    match event.kind {
        vmwire::receipt::LOG => {
            vmwire::receipt::VmLog::from_bytes(&event.data, ctx).map_err(sys::Error::from)?;
        }
        vmwire::receipt::MAIN_CALL_RETURN => {
            vmwire::receipt::decode_return(&event.data, ctx)?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// The HVM adapter owns JSON semantics as well as version dispatch.
pub fn receipt_event(
    kind: base::receipt::EventKind,
    data: &[u8],
    policy: &chain_policy::ChainPolicy,
) -> Ret<Option<Value>> {
    Ok(match kind {
        vmwire::receipt::LOG => {
            let mut log = log_payload(data, policy)?;
            log["type"] = json!("contract_log");
            Some(log)
        }
        vmwire::receipt::MAIN_CALL_RETURN => Some(
            json!({"type":"maincall_return","return_value":returned(data,policy)?,"encoded":data.to_hex()}),
        ),
        _ => None,
    })
}

pub fn returned(value: &[u8], policy: &chain_policy::ChainPolicy) -> Ret<Value> {
    let result = vmwire::receipt::decode_return(value, policy.context())?;
    values::typed(&result)
}

const SIMULATE: &str = "/contract/simulate";

pub fn sandbox_trial(deadline: Instant, run: &dyn Fn(Option<&str>) -> Ret<Output>) -> Ret<Output> {
    hvm::machine::with_sandbox_deadline(deadline, || run(Some(SIMULATE)))
}

#[cfg(feature = "test-support")]
pub mod test_support {
    pub use super::{fees::Pricing, logs::log_at, values::hex};
}
