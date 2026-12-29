use base::state::StateRead;
use chain::{ChainConfig, ChainReader};
use hvm::state::VMStateRead;
use hvm::{ContractStateKind, ContractStateQuery, ContractStateValue};
use serde_json::{json, Value};
use server::http::{Output, Routes};
use sys::{errf, Ret, ToHex};
use vmwire::rt::{
    calc_scriptmh_from_lockbox, fn_conf_is_external, AbstCall, CodeConf, CodeStuff, CodeType,
    ContractAddrListW1, ContractAddress, MerkelStuffs, Value as VmValue,
};

use super::{address, values};
use api_service::Query;

fn code(c: &CodeStuff) -> Value {
    let ty = match c.parse_conf().map(|conf| conf.code_type()) {
        Ok(CodeType::Bytecode) => "bytecode",
        Ok(CodeType::IRNode) => "irnode",
        Ok(CodeType::RV64IM) => "rv64im",
        Err(_) => "unknown",
    };
    json!({"type":ty,"codeconf":c.conf.uint(),"size":c.data.length(),"data":c.data.as_ref().to_hex()})
}

fn addresses(list: &ContractAddrListW1) -> Vec<String> {
    list.as_list()
        .iter()
        .map(ContractAddress::to_readable)
        .collect()
}

fn contract(
    state: &dyn StateRead,
    addr: &ContractAddress,
    height: u64,
    summary: bool,
) -> Ret<Output> {
    let vm = VMStateRead::wrap(state);
    let address = addr.to_readable();
    let Some(sto) = vm.contract(addr)? else {
        return Ok(Output::Json(
            json!({"address":address,"height":height,"head_height":height,"exists":false}),
        ));
    };
    let ed = vm.contract_edition(addr)?;
    if summary {
        return Ok(Output::Json(
            json!({"address":address,"height":height,"head_height":height,"exists":true,
            "revision":ed.map(|e|e.revision.uint()),"raw_size":ed.map(|e|e.raw_size.uint()),
            "edition_hash":ed.map(|e|e.hash.as_ref().to_hex()),
            "userfunc_count":sto.userfuncs.as_list().len(),"calcfunc_count":sto.calcfuncs.as_list().len(),
            "abstcall_count":sto.abstcalls.as_list().len()}),
        ));
    }
    let meta = sto.metas;
    let mut hooks = Vec::new();
    for f in sto.abstcalls.as_list() {
        let name = AbstCall::try_from_u8(f.sign[0])
            .ok()
            .map(|a| format!("{a:?}"));
        hooks.push(json!({"sign":f.sign.as_ref().to_hex(),"name":name,
            "external":fn_conf_is_external(f.fncnf[0]),"code":code(&f.code_stuff)}));
    }
    let mut functions = Vec::new();
    for f in sto.userfuncs.as_list() {
        let params = f
            .pmdf
            .param_types()?
            .iter()
            .map(|t| t.name())
            .collect::<Vec<_>>();
        let output = f.pmdf.output_type()?.map(|t| t.name());
        functions.push(
            json!({"sign":f.sign.as_ref().to_hex(),"params":params,"output":output,
            "external":fn_conf_is_external(f.fncnf[0]),"code":code(&f.code_stuff)}),
        );
    }
    let mut calc = Vec::new();
    for f in sto.calcfuncs.as_list() {
        calc.push(json!({"sign":f.sign.as_ref().to_hex(),
            "external":fn_conf_is_external(f.fncnf[0]),"code":code(&f.code_stuff)}));
    }
    Ok(Output::Json(json!({
        "address":address,"height":height,"head_height":height,"exists":true,
        "revision":ed.map(|e|e.revision.uint()),"raw_size":ed.map(|e|e.raw_size.uint()),
        "edition_hash":ed.map(|e|e.hash.as_ref().to_hex()),
        "metas":{"vrsn":meta.vrsn[0],"revision":meta.revision.uint(),
            "mark":meta.mark.as_ref().to_hex(),"mext":meta.mext.as_ref().to_hex()},
        "library":addresses(&sto.library),"inherit":addresses(&sto.inherit),
        "abstcalls":hooks,"userfuncs":functions,"calcfuncs":calc
    })))
}

fn storage<
    C: ChainConfig<Engine: engine::ExecutionConfig<Shared = std::sync::Arc<hvm::HvmConfig>>> + 'static,
>(
    reader: &ChainReader<C>,
    addr: &ContractAddress,
    kind: &str,
    key: &VmValue,
) -> Ret<Output> {
    let request_kind = match kind {
        "status" => ContractStateKind::Status,
        "storage" => ContractStateKind::Storage,
        _ => return Err(errf!("kind must be storage or status")),
    };
    let (height, slot) = reader.read_canonical(|head, state| {
        let height = head.tip().height + 1;
        let slot = hvm::query(
            reader.shared(),
            state,
            height,
            ContractStateQuery {
                addr,
                kind: request_kind,
                key,
            },
        )?;
        Ok((height, slot))
    })?;
    let mut v = json!({"address":addr.to_readable(),"height":height,"head_height":height-1,"execution_height":height,"kind":kind});
    let value = match slot {
        ContractStateValue::Status(value) => value,
        ContractStateValue::Storage {
            value,
            active,
            recoverable,
            live_rest,
            recover_rest,
        } => {
            v["active"] = json!(active);
            v["recoverable"] = json!(recoverable);
            v["live_rest"] = json!(live_rest);
            v["recover_rest"] = json!(recover_rest);
            value
        }
    };
    v["exists"] = json!(!matches!(value, VmValue::Nil));
    v["value"] = values::typed(&value)?;
    Ok(Output::Json(v))
}

fn scriptmh(p: Query, policy: &chain_policy::ChainPolicy) -> Ret<Output> {
    let lockbox = field::BytesW2::from(values::hex(p.required("lockbox")?)?)?;
    if lockbox.length() == 0 {
        return Err(errf!("empty lockbox"));
    }
    let libs = p
        .get("libs")
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| address(s, policy))
        .collect::<Ret<Vec<_>>>()?;
    let conf = CodeConf::parse(p.parse("codeconf")?.unwrap_or(0))?;
    let result = calc_scriptmh_from_lockbox(
        &ContractAddrListW1::from(libs)?,
        conf,
        lockbox.as_ref(),
        &MerkelStuffs::default(),
        policy,
    )?;
    Ok(Output::Json(
        json!({"address":result.address.to_readable(),"root":result.sha3_path[0].as_ref().to_hex()}),
    ))
}

pub(super) fn register<
    C: ChainConfig<Engine: engine::ExecutionConfig<Shared = std::sync::Arc<hvm::HvmConfig>>> + 'static,
>(
    routes: &mut Routes,
    reader: ChainReader<C>,
    debug: bool,
) {
    let policy = reader.codec().address_policy();
    let r = reader.clone();
    let max = routes.response_limit();
    let contract_policy = policy.clone();
    routes.register("/contract", false, move |params, _| {
        let q = Query(params);
        let addr = address(q.required("address")?, &contract_policy)?;
        let summary = q.flag("summary")?;
        r.read_canonical(|head, state| {
            q.bounded(contract(state, &addr, head.tip().height, summary)?, max)
        })
    });
    if debug {
        let storage_policy = policy.clone();
        routes.sandbox_get("/contract/storage", move |params, _, _| {
            let p = Query(params);
            let addr = address(p.required("address")?, &storage_policy)?;
            let key = values::scalar(p.required("key")?, &storage_policy)?;
            storage(&reader, &addr, p.get("kind").unwrap_or("storage"), &key)
        });
        routes.register("/p2sh/scriptmh", false, move |params, _| {
            scriptmh(Query(params), &policy)
        });
    }
}
