//! Operation dispatcher — JSON boundary (§5): `sdk_invoke_json(operation_id, payload)` takes a
//! JSON request object → envelope `{"ok":1,"body":...}` / `{"ok":0,...}`.
//! Request parsing is driven by the SDK-local `profile::OPERATIONS` registry.

use std::sync::OnceLock;

use crate::error::{SdkError, SdkErrorCode};
use crate::json::{SdkJsonFrom, SdkJsonTo};
use crate::jsonparse;
use crate::profile::{
    CodecProfile, OP_ACCOUNT_ADDRESS_FROM_PUBLIC_KEY, OP_ACCOUNT_VERIFY_ADDRESS,
    OP_ACCOUNT_VERIFY_SIGNATURE, OP_ACTION_DESCRIBE, OP_AMOUNT_FORMAT, OP_AMOUNT_PARSE,
    OP_DIAMOND_LOOKUP, OP_MESSAGE_PREPARE_SIGNATURE, OP_MESSAGE_VERIFY, OP_POLICY_EVALUATE,
    OP_SYSTEM_PARAMS, OP_SYSTEM_SDK_VERSION, OP_TEX_ATTACH_SIGNATURE, OP_TEX_BUILD, OP_TEX_INSPECT,
    OP_TEX_PREPARE_SIGNATURE, OP_TEX_REPEAT, OP_TEX_VERIFY, OP_TX_ATTACH_SIGNATURE,
    OP_TX_ATTACH_SIGNATURE_UNBOUND, OP_TX_BUILD, OP_TX_DECODE, OP_TX_ENCODE, OP_TX_ESTIMATE_FEE,
    OP_TX_INSPECT, OP_TX_INSPECT_REPORT, OP_TX_PREPARE_SIGNATURE, OP_TX_SIGNATURE_REPORT,
    OP_TX_VERIFY, OP_VM_CODE, OP_VM_DECODE_CALL, OPERATIONS, RequestField,
};

pub(crate) fn profile() -> &'static CodecProfile {
    static PROFILE: OnceLock<CodecProfile> = OnceLock::new();
    PROFILE.get_or_init(CodecProfile::standard)
}

/// Transport version of the JSON WASM surface (§5). Bumping this means the
/// envelope/payload semantics changed.
pub const TRANSPORT_VERSION: u32 = 11;
// v11: tx.inspect adds decoded gas budget, a max-charge estimate, billing size,
//      and the fee-purity floor used for that estimate.
// v10: fee pricing moved to the u232 unit: review/fee-estimate/params expose an
//      explicit `fee_purity_unit` (schemas review@5, fee-estimate@2, params@2)
//      and all purity/floor figures are u232-valued (they already travel as
//      decimal strings per the boundary convention).
// v9: dropped system.capabilities / system.codec_profile; renamed
//     amount.parse_protocol -> amount.parse and amount.format_protocol ->
//     amount.format (operation ids shifted).
// v8: JS facade forwards JSON as-is (no Number/BigInt or ActionSpec adapters).
// v7: every operation (incl. tx.build) uses a JSON request object. History:
// v6 moved the boundary to JSON; v5 was bjson field streams; v4 added guard facts; v3 added W2 detail.

/// Error code → u16 (`SdkErrorCode::ERROR_CODES` order, stable ABI; 0 =
/// unknown).
pub fn error_code_id(code: &str) -> u16 {
    crate::error::ERROR_CODES
        .iter()
        .position(|c| *c == code)
        .map(|i| i as u16 + 1)
        .unwrap_or(0)
}

// ================================ JSON result envelope ================================

fn encode_result_ok(body: &str) -> String {
    format!("{{\"ok\":1,\"body\":{body}}}")
}

fn encode_result_err(error: &SdkError) -> String {
    let code = error_code_id(&error.code);
    let detail = error.detail.as_deref().unwrap_or("");
    format!(
        "{{\"ok\":0,\"code\":{code},\"msg\":{},\"detail\":{}}}",
        field::json_escape(&error.message),
        field::json_escape(detail)
    )
}

/// JSON envelope result (the ok branch's body is the per-operation JSON
/// value produced by the boundary serializers).
pub fn invoke_json(operation_id: u16, payload: &[u8]) -> String {
    match route(operation_id, payload) {
        Ok(body) => encode_result_ok(&body),
        Err(error) => encode_result_err(&error),
    }
}

// ================================ JSON request parsing ================================

/// One parsed request value (shape per the `RequestField` that produced it).
enum ReqValue {
    Str(String),
    /// Raw JSON value slice of a complex object (the route decodes it with
    /// the typed boundary parser).
    Json(String),
    OptStr(Option<String>),
    OptJson(Option<String>),
    OptU64(Option<u64>),
    U8(u8),
    U16(u16),
    OptInspectContext(Option<crate::inspect::InspectContext>),
}

impl ReqValue {
    fn str(&self) -> Result<&str, SdkError> {
        match self {
            ReqValue::Str(s) => Ok(s),
            _ => Err(SdkError::new(
                SdkErrorCode::ParseFailed,
                "request field is not a string",
            )),
        }
    }

    fn opt_str(&self) -> Result<Option<&str>, SdkError> {
        match self {
            ReqValue::OptStr(value) => Ok(value.as_deref()),
            _ => Err(SdkError::new(
                SdkErrorCode::ParseFailed,
                "request field is not an optional string",
            )),
        }
    }

    fn json(&self) -> Result<&str, SdkError> {
        match self {
            ReqValue::Json(raw) => Ok(raw),
            _ => Err(SdkError::new(
                SdkErrorCode::ParseFailed,
                "request field is not a JSON value",
            )),
        }
    }

    fn opt_json(&self) -> Result<Option<&str>, SdkError> {
        match self {
            ReqValue::OptJson(value) => Ok(value.as_deref()),
            _ => Err(SdkError::new(
                SdkErrorCode::ParseFailed,
                "request field is not an optional JSON object",
            )),
        }
    }

    fn opt_u64(&self) -> Result<Option<u64>, SdkError> {
        match self {
            ReqValue::OptU64(value) => Ok(*value),
            _ => Err(SdkError::new(
                SdkErrorCode::ParseFailed,
                "request field is not an optional u64",
            )),
        }
    }

    fn u8(&self) -> Result<u8, SdkError> {
        match self {
            ReqValue::U8(value) => Ok(*value),
            _ => Err(SdkError::new(
                SdkErrorCode::ParseFailed,
                "request field is not a u8",
            )),
        }
    }

    fn u16(&self) -> Result<u16, SdkError> {
        match self {
            ReqValue::U16(value) => Ok(*value),
            _ => Err(SdkError::new(
                SdkErrorCode::ParseFailed,
                "request field is not a u16",
            )),
        }
    }

    fn inspect_context(&self) -> Result<Option<crate::inspect::InspectContext>, SdkError> {
        match self {
            ReqValue::OptInspectContext(value) => Ok(value.clone()),
            _ => Err(SdkError::new(
                SdkErrorCode::ParseFailed,
                "request field is not an inspect context",
            )),
        }
    }
}

/// Parse one operation's JSON request strictly from its `OPERATIONS` layout;
/// unknown fields and duplicated keys are rejected, recursively for nested objects.
fn parse_request_json(
    operation_id: u16,
    payload: &str,
) -> Result<Vec<(&'static str, ReqValue)>, SdkError> {
    let index = operation_id
        .checked_sub(1)
        .map(usize::from)
        .ok_or_else(|| {
            SdkError::new(
                SdkErrorCode::UnknownOperation,
                format!("unknown operation id {}", operation_id),
            )
        })?;
    let operation = OPERATIONS.get(index).ok_or_else(|| {
        SdkError::new(
            SdkErrorCode::UnknownOperation,
            format!("unknown operation id {}", operation_id),
        )
    })?;
    if operation.request.is_empty() {
        // Raw callers normally send an empty object; an empty payload is also
        // accepted for direct wasm-bindgen use.
        let trimmed = payload.trim();
        if !trimmed.is_empty() && trimmed != "{}" {
            return Err(SdkError::new(
                SdkErrorCode::UnknownField,
                "operation takes no payload",
            ));
        }
        return Ok(Vec::new());
    }
    // Field-level errors carry the operation name so raw callers can locate
    // the registry entry (`operation tx.build field spec missing`).
    let context = format!("operation {}", operation.name);
    let pairs = jsonparse::object_pairs(payload, &context)?;
    let allowed: Vec<&str> = operation.request.iter().map(|f| f.arg_name()).collect();
    jsonparse::reject_unknown(&pairs, &allowed, &context)?;
    let mut values = Vec::with_capacity(operation.request.len());
    for field in operation.request {
        let name = field.arg_name();
        let value = match field {
            RequestField::String(_) => {
                ReqValue::Str(jsonparse::required_string(&pairs, name, &context)?)
            }
            RequestField::OptionalString(_) => {
                ReqValue::OptStr(jsonparse::optional_string(&pairs, name, &context)?)
            }
            RequestField::Json(_) | RequestField::TransactionSpec(_) => {
                ReqValue::Json(jsonparse::required(&pairs, name, &context)?.to_owned())
            }
            RequestField::OptionalJson(_) => {
                ReqValue::OptJson(jsonparse::find(&pairs, name).map(str::to_owned))
            }
            RequestField::OptionalU64(_) => {
                ReqValue::OptU64(jsonparse::optional_number(&pairs, name, &context)?)
            }
            RequestField::U8(_) => {
                ReqValue::U8(jsonparse::required_number(&pairs, name, &context)?)
            }
            RequestField::U16(_) => {
                ReqValue::U16(jsonparse::required_number(&pairs, name, &context)?)
            }
            RequestField::OptionalInspectContext(_) => {
                let value = match jsonparse::find(&pairs, name) {
                    Some(raw) => Some(crate::inspect::InspectContext::from_json_str(raw).map_err(
                        |e| {
                            jsonparse::parse_failed(format!(
                                "{context} field {name} is not an inspect context: {e}"
                            ))
                        },
                    )?),
                    None => None,
                };
                ReqValue::OptInspectContext(value)
            }
        };
        values.push((name, value));
    }
    Ok(values)
}

fn req_field<'a>(
    values: &'a [(&'static str, ReqValue)],
    name: &str,
) -> Result<&'a ReqValue, SdkError> {
    values
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, value)| value)
        .ok_or_else(|| {
            SdkError::new(
                SdkErrorCode::ParseFailed,
                format!("request field {name} missing"),
            )
        })
}

/// Parse the optional `describe` facet-control object (`{description, json,
/// code}` booleans); absent → all on.
fn describe_options(
    values: &[(&'static str, ReqValue)],
) -> Result<crate::audit::DescribeOptions, SdkError> {
    match req_field(values, "describe")?.opt_json()? {
        Some(raw) => {
            let pairs = crate::jsonparse::object_pairs(raw, "request field describe")?;
            crate::audit::DescribeOptions::from_json_pairs(&pairs)
        }
        None => Ok(crate::audit::DescribeOptions::default()),
    }
}

fn route(operation_id: u16, payload: &[u8]) -> Result<String, SdkError> {
    let text = std::str::from_utf8(payload)
        .map_err(|_| jsonparse::parse_failed("request payload is not UTF-8 JSON"))?;
    route_json(operation_id, text)
}

fn route_json(operation_id: u16, payload: &str) -> Result<String, SdkError> {
    let profile = profile();
    match operation_id {
        OP_SYSTEM_SDK_VERSION => {
            parse_request_json(operation_id, payload)?;
            Ok(crate::json::SdkVersion {
                schema: crate::schema::SCHEMA_SDK_VERSION.to_owned(),
                package_version: crate::profile::SDK_VERSION.to_owned(),
                abi: crate::profile::AbiVersion {
                    major: crate::profile::ABI_MAJOR,
                    minor: crate::profile::ABI_MINOR,
                },
            }
            .to_json_string())
        }
        OP_TX_BUILD => {
            let v = parse_request_json(operation_id, payload)?;
            let spec =
                crate::spec_codec::decode_transaction_spec_json(req_field(&v, "spec")?.json()?)?;
            Ok(crate::build::build_transaction(&spec)?.to_json_string())
        }
        OP_TX_INSPECT_REPORT => {
            let v = parse_request_json(operation_id, payload)?;
            Ok(crate::inspect::inspect_report(
                req_field(&v, "body")?.str()?,
                req_field(&v, "signer_address")?.opt_str()?,
                profile,
                &describe_options(&v)?,
            )?
            .to_json_string())
        }
        OP_TX_INSPECT => {
            let v = parse_request_json(operation_id, payload)?;
            let context = req_field(&v, "context")?
                .inspect_context()?
                .ok_or_else(|| {
                    SdkError::new(
                        SdkErrorCode::MissingInspectContext,
                        "strict inspect requires context.current_height and context.expected_chain_id",
                    )
                })?;
            Ok(crate::inspect::inspect(
                req_field(&v, "body")?.str()?,
                req_field(&v, "signer_address")?.opt_str()?,
                &context,
                profile,
                &describe_options(&v)?,
            )?
            .to_json_string())
        }
        OP_TX_PREPARE_SIGNATURE => {
            let v = parse_request_json(operation_id, payload)?;
            let review = match req_field(&v, "options.review")?.opt_json()? {
                Some(raw) => Some(crate::inspect::Review::from_json_str(raw)?),
                None => None,
            };
            let policy = match req_field(&v, "options.policy")?.opt_json()? {
                Some(raw) => Some(crate::policy::Policy::from_json_str(raw)?),
                None => None,
            };
            Ok(crate::attach::prepare_signature(
                req_field(&v, "body")?.str()?,
                req_field(&v, "signer_address")?.str()?,
                review.as_ref(),
                policy.as_ref(),
                req_field(&v, "options.origin")?.opt_str()?,
                req_field(&v, "options.expires_at")?.opt_u64()?,
                profile,
            )?
            .to_json_string())
        }
        OP_TX_ATTACH_SIGNATURE => {
            let v = parse_request_json(operation_id, payload)?;
            let proof =
                crate::attach::SignatureProof::from_json_str(req_field(&v, "proof")?.json()?)?;
            let review = crate::inspect::Review::from_json_str(req_field(&v, "review")?.json()?)?;
            let request =
                crate::attach::SigningRequest::from_json_str(req_field(&v, "request")?.json()?)?;
            Ok(crate::attach::attach_signature(
                req_field(&v, "body")?.str()?,
                &proof,
                &review,
                &request,
                profile,
            )?
            .to_json_string())
        }
        OP_TX_ATTACH_SIGNATURE_UNBOUND => {
            let v = parse_request_json(operation_id, payload)?;
            let proof =
                crate::attach::SignatureProof::from_json_str(req_field(&v, "proof")?.json()?)?;
            Ok(crate::attach::attach_signature_unbound(
                req_field(&v, "body")?.str()?,
                &proof,
                profile,
            )?
            .to_json_string())
        }
        OP_TX_VERIFY => {
            let v = parse_request_json(operation_id, payload)?;
            Ok(crate::attach::verify_signatures(req_field(&v, "body")?.str()?)?.to_json_string())
        }
        OP_TX_SIGNATURE_REPORT => {
            let v = parse_request_json(operation_id, payload)?;
            Ok(crate::attach::signature_report(req_field(&v, "body")?.str()?)?.to_json_string())
        }
        OP_TX_DECODE => {
            let v = parse_request_json(operation_id, payload)?;
            Ok(crate::inspect::decode_transaction_json(
                req_field(&v, "body")?.str()?,
                &describe_options(&v)?,
            )?
            .to_json_string())
        }
        OP_TX_ENCODE => {
            let v = parse_request_json(operation_id, payload)?;
            let transaction = crate::inspect::TransactionJson::from_json_str(
                req_field(&v, "transaction")?.json()?,
            )?;
            let review = match req_field(&v, "review")?.opt_json()? {
                Some(raw) => Some(crate::inspect::Review::from_json_str(raw)?),
                None => None,
            };
            Ok(
                crate::inspect::encode_transaction_json(&transaction, review.as_ref(), profile)?
                    .to_json_string(),
            )
        }
        OP_ACCOUNT_VERIFY_ADDRESS => {
            let v = parse_request_json(operation_id, payload)?;
            Ok(crate::account::verify_address(req_field(&v, "address")?.str()?).to_json_string())
        }
        OP_ACCOUNT_ADDRESS_FROM_PUBLIC_KEY => {
            let v = parse_request_json(operation_id, payload)?;
            Ok(
                crate::account::address_from_public_key(req_field(&v, "public_key")?.str()?)?
                    .to_json_string(),
            )
        }
        OP_AMOUNT_PARSE => {
            let v = parse_request_json(operation_id, payload)?;
            Ok(crate::amount::parse(req_field(&v, "value")?.str()?)?.to_json_string())
        }
        OP_AMOUNT_FORMAT => {
            let v = parse_request_json(operation_id, payload)?;
            Ok(crate::json::AmountFormatResult {
                value: crate::amount::format(
                    req_field(&v, "value")?.str()?,
                    req_field(&v, "unit")?.u8()?,
                )?,
            }
            .to_json_string())
        }
        OP_MESSAGE_PREPARE_SIGNATURE => {
            let v = parse_request_json(operation_id, payload)?;
            let params = crate::message::MessagePrepareParams::from_json_str(
                req_field(&v, "params")?.json()?,
            )?;
            Ok(crate::message::prepare_message_signature(&params)?.to_json_string())
        }
        OP_MESSAGE_VERIFY => {
            let v = parse_request_json(operation_id, payload)?;
            let request =
                crate::attach::SigningRequest::from_json_str(req_field(&v, "request")?.json()?)?;
            let proof =
                crate::attach::SignatureProof::from_json_str(req_field(&v, "proof")?.json()?)?;
            Ok(crate::message::verify_message_signature(&request, &proof)?.to_json_string())
        }
        OP_POLICY_EVALUATE => {
            let v = parse_request_json(operation_id, payload)?;
            let review = crate::inspect::Review::from_json_str(req_field(&v, "review")?.json()?)?;
            let policy = match req_field(&v, "policy")?.opt_json()? {
                Some(raw) => crate::policy::Policy::from_json_str(raw)?,
                None => crate::policy::Policy::default(),
            };
            Ok(crate::policy::evaluate_policy(&review, &policy)?.to_json_string())
        }
        OP_SYSTEM_PARAMS => {
            parse_request_json(operation_id, payload)?;
            Ok(crate::profile::params(profile).to_json_string())
        }
        OP_TX_ESTIMATE_FEE => {
            let v = parse_request_json(operation_id, payload)?;
            Ok(crate::fee::estimate_fee(
                req_field(&v, "body")?.str()?,
                req_field(&v, "height")?.opt_u64()?,
            )?
            .to_json_string())
        }
        OP_ACCOUNT_VERIFY_SIGNATURE => {
            let v = parse_request_json(operation_id, payload)?;
            Ok(crate::account::verify_signature(
                req_field(&v, "public_key")?.str()?,
                req_field(&v, "digest")?.str()?,
                req_field(&v, "signature")?.str()?,
            )?
            .to_json_string())
        }
        OP_DIAMOND_LOOKUP => {
            let v = parse_request_json(operation_id, payload)?;
            Ok(crate::diamond::lookup(
                req_field(&v, "name")?.opt_str()?,
                req_field(&v, "serial")?.opt_str()?,
            )?
            .to_json_string())
        }
        OP_VM_DECODE_CALL => {
            let v = parse_request_json(operation_id, payload)?;
            Ok(crate::vm::decode_call(req_field(&v, "action")?.str()?)?.to_json_string())
        }
        OP_ACTION_DESCRIBE => {
            let v = parse_request_json(operation_id, payload)?;
            Ok(crate::audit::describe_single(
                req_field(&v, "action")?.str()?,
                &describe_options(&v)?,
            )?
            .to_json_string())
        }
        OP_VM_CODE => {
            let v = parse_request_json(operation_id, payload)?;
            Ok(crate::vm::code(
                req_field(&v, "codes")?.str()?,
                req_field(&v, "code_type")?.str()?,
                req_field(&v, "format")?.opt_str()?,
                req_field(&v, "sourcemap")?.opt_json()?,
                req_field(&v, "limit")?.opt_u64()?,
                req_field(&v, "offset")?.opt_u64()?,
            )?
            .to_json_string())
        }
        OP_TEX_BUILD => {
            let v = parse_request_json(operation_id, payload)?;
            let auth =
                crate::tex::decode_authorization_json(req_field(&v, "authorization")?.json()?)?;
            crate::tex::build(&auth)
        }
        OP_TEX_INSPECT => {
            let v = parse_request_json(operation_id, payload)?;
            let auth =
                crate::tex::decode_authorization_json(req_field(&v, "authorization")?.json()?)?;
            Ok(crate::tex::inspect(&auth)?.to_json_string())
        }
        OP_TEX_PREPARE_SIGNATURE => {
            let v = parse_request_json(operation_id, payload)?;
            let auth =
                crate::tex::decode_authorization_json(req_field(&v, "authorization")?.json()?)?;
            crate::tex::prepare_signature(
                &auth,
                req_field(&v, "signer_address")?.str()?,
                req_field(&v, "origin")?.opt_str()?,
                req_field(&v, "expires_at")?.opt_u64()?,
            )
        }
        OP_TEX_ATTACH_SIGNATURE => {
            let v = parse_request_json(operation_id, payload)?;
            let auth =
                crate::tex::decode_authorization_json(req_field(&v, "authorization")?.json()?)?;
            let proof =
                crate::attach::SignatureProof::from_json_str(req_field(&v, "proof")?.json()?)?;
            let request =
                crate::attach::SigningRequest::from_json_str(req_field(&v, "request")?.json()?)?;
            crate::tex::attach_signature(&auth, &proof, &request)
        }
        OP_TEX_VERIFY => {
            let v = parse_request_json(operation_id, payload)?;
            crate::tex::verify_action(req_field(&v, "action")?.str()?)
        }
        OP_TEX_REPEAT => {
            let v = parse_request_json(operation_id, payload)?;
            crate::tex::repeat(
                req_field(&v, "action")?.str()?,
                req_field(&v, "times")?.u16()?,
            )
        }
        _ => Err(SdkError::new(
            SdkErrorCode::UnknownOperation,
            format!("unknown operation id {}", operation_id),
        )),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use field::{Encode, ToJSON};

    fn invoke_ok(op: u16, payload: &str) -> String {
        invoke_ok_bytes(op, payload.as_bytes())
    }

    fn invoke_ok_bytes(op: u16, payload: &[u8]) -> String {
        let response = invoke_json(op, payload);
        let envelope: Vec<(&str, &str)> =
            field::json_split_object(&response).expect("envelope parses");
        let ok = envelope.iter().find(|(k, _)| *k == "ok").expect("ok field");
        if ok.1 != "1" {
            let code = envelope
                .iter()
                .find(|(k, _)| *k == "code")
                .map(|(_, v)| v.to_owned())
                .unwrap_or_default();
            let msg = envelope
                .iter()
                .find(|(k, _)| *k == "msg")
                .map(|(_, v)| field::json_expect_quoted_decoded(v).unwrap_or_default())
                .unwrap_or_default();
            panic!("unexpected error envelope: code={code} msg={msg:?}");
        }
        envelope
            .iter()
            .find(|(k, _)| *k == "body")
            .map(|(_, v)| v.to_owned())
            .unwrap_or_default()
            .to_owned()
    }

    fn field_names(json: &str) -> Vec<String> {
        field::json_split_object(json)
            .expect("body parses as JSON object")
            .into_iter()
            .map(|(name, _)| name.to_owned())
            .collect()
    }

    #[test]
    fn system_operations() {
        let version = field_names(&invoke_ok(OP_SYSTEM_SDK_VERSION, ""));
        assert!(version.iter().any(|n| n == "package_version"));
        assert!(version.iter().any(|n| n == "abi"));
    }

    #[test]
    fn error_envelope_shape() {
        let response = invoke_json(9999, b"");
        let envelope: Vec<(&str, &str)> =
            field::json_split_object(&response).expect("envelope parses");
        let ok = envelope.iter().find(|(k, _)| *k == "ok").unwrap().1;
        assert_eq!(ok, "0");
        let code = envelope
            .iter()
            .find(|(k, _)| *k == "code")
            .unwrap()
            .1
            .trim_matches('"');
        assert_eq!(code, "1"); // UnknownOperation
    }

    #[test]
    fn zero_operation_id_is_an_error_not_an_index_underflow() {
        let error = match parse_request_json(0, "{}") {
            Ok(_) => panic!("operation id zero must be rejected"),
            Err(error) => error,
        };
        assert_eq!(error.code, SdkErrorCode::UnknownOperation.as_str());
    }

    /// Every operation id must reach a real dispatch arm: routed operations
    /// never answer with `unknown_operation`, even on an empty payload.
    #[test]
    fn every_operation_id_routes() {
        for id in 1..=crate::profile::OPERATIONS.len() as u16 {
            let response = invoke_json(id, b"{}");
            let envelope: Vec<(&str, &str)> =
                field::json_split_object(&response).expect("envelope parses");
            let ok = envelope.iter().find(|(k, _)| *k == "ok").unwrap().1;
            if ok == "0" {
                let code = envelope
                    .iter()
                    .find(|(k, _)| *k == "code")
                    .map(|(_, v)| v.trim_matches('"'))
                    .unwrap();
                assert_ne!(
                    code, "1",
                    "operation id {id} is not routed (fell into the unknown_operation catch-all)"
                );
            }
        }
    }

    #[test]
    fn tex_operations_are_appended_and_return_structured_review() {
        assert_eq!(crate::profile::OP_TEX_BUILD, 26);
        assert_eq!(crate::profile::OP_TEX_INSPECT, 27);
        assert_eq!(crate::profile::OP_TEX_PREPARE_SIGNATURE, 28);
        assert_eq!(crate::profile::OP_TEX_ATTACH_SIGNATURE, 29);
        assert_eq!(crate::profile::OP_TEX_VERIFY, 30);
        assert_eq!(crate::profile::OP_TEX_REPEAT, 31);
        let address = field::Address::default().to_readable();
        let auth = format!(
            r#"{{"schema":"hacash.tex/authorization@1","address":"{address}","cells":[{{"cellid":1,"haczhu":123}},{{"cellid":25,"chainid":0}},{{"cellid":23,"height":"1099511627775"}}]}}"#
        );
        let inspect_request = format!("{{\"authorization\":{auth}}}");
        let result = invoke_json(crate::profile::OP_TEX_INSPECT, inspect_request.as_bytes());
        assert!(
            result.contains("\"operator\":\"eq\",\"value\":\"0\""),
            "{result}"
        );
        assert!(
            result.contains("\"operator\":\"at_most\",\"value\":\"1099511627775\""),
            "{result}"
        );
        assert!(result.contains("\"payments\":[{"), "{result}");
        let prepare_request =
            format!("{{\"authorization\":{auth},\"signer_address\":\"{address}\"}}");
        let prepared = invoke_json(
            crate::profile::OP_TEX_PREPARE_SIGNATURE,
            prepare_request.as_bytes(),
        );
        assert!(
            prepared.contains("\"purpose\":\"tex_authorization\""),
            "{prepared}"
        );
        let missing_guard = auth.replace(",{\"cellid\":25,\"chainid\":0}", "");
        assert_ne!(missing_guard, auth);
        let missing_inspect = invoke_json(
            crate::profile::OP_TEX_INSPECT,
            format!("{{\"authorization\":{missing_guard}}}").as_bytes(),
        );
        assert!(
            missing_inspect.contains("\"chain_id_condition\":[]"),
            "{missing_inspect}"
        );
        let prepare_request =
            format!("{{\"authorization\":{missing_guard},\"signer_address\":\"{address}\"}}");
        let accepted = invoke_json(
            crate::profile::OP_TEX_PREPARE_SIGNATURE,
            prepare_request.as_bytes(),
        );
        assert!(
            accepted.contains("\"purpose\":\"tex_authorization\""),
            "{accepted}"
        );
        let account = sys::Account::create_by_password("sdk tex service fixture").unwrap();
        let address = field::Address::from(*account.address());
        let cells = vec![
            protocol::action_std::TexCell::ZhuPay {
                haczhu: field::Fold64::from(7).unwrap(),
            },
            protocol::action_std::TexCell::CondChainIdEq {
                chainid: field::Uint4::from(0),
            },
        ];
        let canonical_cells = cells
            .iter()
            .map(field::ToJSON::to_json)
            .collect::<Vec<_>>()
            .join(",");
        let authorization = format!(
            r#"{{"schema":"hacash.tex/authorization@1","address":{},"cells":[{}]}}"#,
            address.to_json(),
            canonical_cells
        );
        let built = invoke_ok(
            OP_TEX_BUILD,
            &format!("{{\"authorization\":{authorization}}}"),
        );
        assert!(
            built.contains("\"schema\":\"hacash.tex/bundle@1\""),
            "{built}"
        );
        let action =
            protocol::action_std::TexCellExecute::create_signed(address, cells, &account).unwrap();
        let verify = invoke_ok(
            OP_TEX_VERIFY,
            &format!("{{\"action\":\"0x{}\"}}", hex::encode(action.encode())),
        );
        assert!(verify.contains("\"ok\":true"), "{verify}");

        // tex.repeat wraps the signed bundle without re-signing; the wrapped
        // hex re-verifies, and below-2 times is refused at the boundary.
        let bundle_hex = hex::encode(action.encode());
        let repeat = invoke_ok(
            OP_TEX_REPEAT,
            &format!("{{\"action\":\"{bundle_hex}\",\"times\":50}}"),
        );
        assert!(
            repeat.contains("\"schema\":\"hacash.tex/repeat@1\""),
            "{repeat}"
        );
        assert!(repeat.contains("\"times\":50"), "{repeat}");
        let wrapped = repeat
            .split("\"action\":\"0x")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .expect("repeat envelope carries the action hex");
        use field::Decode;
        let rep = protocol::action_std::TexCellRepeat::decode(&hex::decode(wrapped).unwrap())
            .unwrap()
            .0;
        assert_eq!(rep.times(), 50);
        assert_eq!(rep.sign_hash(), action.sign_hash());
        let verify = invoke_ok(OP_TEX_VERIFY, &format!("{{\"action\":\"0x{wrapped}\"}}"));
        assert!(verify.contains("\"ok\":true"), "{verify}");
        let rejected = invoke_json(
            OP_TEX_REPEAT,
            format!("{{\"action\":\"{bundle_hex}\",\"times\":1}}").as_bytes(),
        );
        assert!(rejected.contains("\"ok\":0"), "{rejected}");
    }

    /// Operation names are the public interface: unique, non-empty, and
    /// `domain.name` shaped; ids are the sequential registry position (1-based).
    #[test]
    fn operation_names_are_unique_and_well_formed() {
        let mut seen = std::collections::HashSet::new();
        for (index, operation) in crate::profile::OPERATIONS.iter().enumerate() {
            assert!(
                seen.insert(operation.name),
                "duplicate operation name {}",
                operation.name
            );
            let mut parts = operation.name.split('.');
            let domain = parts.next().expect("operation name has a domain");
            let name = parts.next().expect("operation name has a name");
            assert!(
                !domain.is_empty() && !name.is_empty() && parts.next().is_none(),
                "operation name {} is not `domain.name` shaped",
                operation.name
            );
            // Pin the 1-based sequential numbering the dispatcher relies on.
            assert_eq!(
                u16::try_from(index + 1).unwrap(),
                id_from_name(operation.name)
            );
        }
    }

    fn id_from_name(name: &str) -> u16 {
        crate::profile::OPERATIONS
            .iter()
            .position(|operation| operation.name == name)
            .map(|index| index as u16 + 1)
            .unwrap_or(0)
    }

    #[test]
    fn build_with_json_spec_roundtrip() {
        let main = "1LRi6Wn38JtUppbFv2uWyAwtctcDLtFDFr";
        let payload = format!(
            r#"{{"spec":{{"schema":"{}","tx_type":"2","main":"{main}","fee":"0.001","timestamp":"1700000000","actions":[{{"kind":1,"to":"{main}","hacash":"1.5"}}]}}}}"#,
            crate::schema::SCHEMA_TRANSACTION_SPEC
        );
        let body = invoke_ok(OP_TX_BUILD, &payload);
        let pairs = field::json_split_object(&body).expect("build body parses");
        assert!(
            pairs.iter().any(|(n, _)| *n == "body"),
            "body field missing from tx.build response"
        );
        let tx_type = pairs
            .iter()
            .find(|(k, _)| *k == "tx_type")
            .map(|(_, v)| v.trim_matches('"'))
            .unwrap();
        assert_eq!(tx_type, "2");
    }

    /// Review / fee-estimate / params payloads must declare the u232 pricing
    /// unit explicitly (transport v10); numeric figures travel as decimal
    /// strings per the SDK boundary convention.
    #[test]
    fn pricing_unit_is_declared_in_every_fee_payload() {
        let main = "1LRi6Wn38JtUppbFv2uWyAwtctcDLtFDFr";
        let payload = format!(
            r#"{{"spec":{{"schema":"{}","tx_type":"3","main":"{main}","fee":"0.001","timestamp":"1700000000","gas_max":"10","actions":[{{"kind":1,"to":"{main}","hacash":"1.5"}}]}}}}"#,
            crate::schema::SCHEMA_TRANSACTION_SPEC
        );
        let built = invoke_ok(OP_TX_BUILD, &payload);
        let hex_body = field::json_split_object(&built)
            .expect("build body parses")
            .into_iter()
            .find(|(k, _)| *k == "body")
            .map(|(_, v)| v.trim_matches('"').to_owned())
            .expect("build returns body");

        let est = invoke_ok(OP_TX_ESTIMATE_FEE, &format!(r#"{{"body":"{hex_body}"}}"#));
        assert!(
            est.contains(r#""schema":"hacash.sdk/fee-estimate@2""#),
            "fee-estimate schema: {est}"
        );
        assert!(
            est.contains(r#""fee_purity_unit":"232""#),
            "estimate unit: {est}"
        );
        assert!(
            est.contains(r#""fee_purity_floor":"50000000000""#),
            "estimate floor (u232): {est}"
        );
        assert!(
            est.contains(r#""fee_purity":""#),
            "estimate purity must be a quoted decimal string: {est}"
        );

        let rev = invoke_ok(OP_TX_INSPECT_REPORT, &format!(r#"{{"body":"{hex_body}"}}"#));
        assert!(
            rev.contains(r#""schema":"hacash.sdk/review@7""#),
            "review schema: {rev}"
        );
        assert!(
            rev.contains(r#""fee_purity_unit":"232""#),
            "review unit: {rev}"
        );
        assert!(
            rev.contains(r#""fee_purity":""#),
            "review purity must be a quoted decimal string: {rev}"
        );
        assert!(
            !rev.contains(r#""gas_budget":null""#) && rev.contains(r#""gas_max_charge":""#),
            "review includes decoded gas budget and HAC charge estimate: {rev}"
        );
        assert!(rev.contains(r#""fee_purity_floor":""#));
        assert!(rev.contains(r#""billing_size":""#));
        assert!(rev.contains(r#""gas_estimate_height":"0""#));
        // Round-trip: the boundary parser accepts the quoted-decimal form.
        let review = crate::inspect::Review::from_json_str(&rev).expect("review re-parses");
        assert_eq!(review.fee_purity_unit, 232);
        assert!(review.fee_purity.is_some());
        assert!(review.gas_budget.unwrap_or(0) > 0);
        assert!(review.gas_max_charge.is_some());
        assert!(review.fee_purity_floor.is_some());
        assert!(review.billing_size.unwrap_or(0) > 0);

        let params = invoke_ok(id_from_name("system.params"), "");
        assert!(
            params.contains(r#""fee_purity_unit":"232""#),
            "params unit: {params}"
        );
        assert!(
            params.contains(r#""fee_purity_floor":"50000000000""#),
            "params floor (u232): {params}"
        );
        assert!(
            params.contains(r#""schema":"hacash.sdk/params@2""#),
            "params schema: {params}"
        );
    }

    #[test]
    fn json_request_rejects_trailing_and_unknown_fields() {
        // Unknown request field is rejected at the JSON boundary.
        let response = invoke_json(
            OP_ACCOUNT_VERIFY_ADDRESS,
            br#"{"address":"1LRi6Wn38JtUppbFv2uWyAwtctcDLtFDFr","bogus":"x"}"#,
        );
        assert!(response.contains("\"ok\":0"));
        // Non-object payload is rejected.
        let response = invoke_json(OP_ACCOUNT_VERIFY_ADDRESS, br#""just a string""#);
        assert!(response.contains("\"ok\":0"));
    }
}
