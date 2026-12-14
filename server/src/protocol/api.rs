use super::{CORE, MAIL, MAX_BODY, MAX_CALLS, problem, references, success};
use crate::mailindex::{Error, Object};
use http::{Response, StatusCode};
use serde_json::{Map, Value, json};

fn bad(kind: &str, code: u32, msg: &str, detail: &str) -> Response<Value> {
    problem(
        StatusCode::BAD_REQUEST,
        &format!("urn:ietf:params:jmap:error:{kind}"),
        code,
        msg,
        detail,
    )
}
fn malformed(detail: &str) -> Response<Value> {
    bad("notRequest", 40021, "not_request", detail)
}
fn limit(which: &str) -> Response<Value> {
    let mut res = bad(
        "limit",
        40023,
        "limit_exceeded",
        "The request exceeds a server limit.",
    );
    res.body_mut()["limit"] = json!(which);
    res
}

fn parse_call(raw: Value) -> Result<(String, Map<String, Value>, String), &'static str> {
    let bad = "an invocation is [name, arguments, callId]";
    let Value::Array(parts) = raw else {
        return Err(bad);
    };
    let [method, args, id]: [Value; 3] = parts.try_into().map_err(|_| bad)?;
    let text = |s: Value| match s {
        Value::Null => Some(String::new()),
        Value::String(s) => Some(s),
        _ => None,
    };
    let name = text(method).ok_or("the method name must be a string")?;
    let Value::Object(args) = args else {
        return Err("the arguments must be an object");
    };
    Ok((name, args, text(id).ok_or("the call id must be a string")?))
}

pub(super) fn dispatch<'a>(
    body: &[u8],
    gateway_info_enabled: bool,
    plain: Option<&super::PlainSections>,
    mut observe: impl FnMut(&str, &str),
    mounts: super::owned_dispatch::Routing<'_>,
    can_write: impl Fn(&dyn super::keyword_mount::DetachedMutationMount)->bool,
    submission: Option<&rusqlite::Connection>,
    load: impl FnOnce() -> Result<(super::session::View, super::catalog::Scope<'a>), ()>,
) -> Response<Value> {
    if body.len() > MAX_BODY {
        return limit("maxSizeRequest");
    }
    let Ok(mut req) = serde_json::from_slice::<Value>(body) else {
        return bad(
            "notJSON",
            40020,
            "not_json",
            "The request body is not valid JSON.",
        );
    };
    let mismatch = "The request does not match the Request object.";
    let missing = "using and methodCalls are required.";
    if req.is_null() {
        return malformed(missing);
    }
    let Some(req) = req.as_object_mut() else {
        return malformed(mismatch);
    };
    let using = req.remove("using").unwrap_or_default();
    let calls = req.remove("methodCalls").unwrap_or_default();
    let mut created = req.remove("createdIds").unwrap_or_default();
    let normalize = |v: &mut Value| {
        if v.is_null() {
            *v = json!("")
        }
        v.is_string()
    };
    if let Value::Object(ids) = &mut created {
        if !ids.values_mut().all(normalize) {
            return malformed(mismatch);
        }
    } else if !created.is_null() {
        return malformed(mismatch);
    }
    if (!using.is_array() && !using.is_null()) || (!calls.is_array() && !calls.is_null()) {
        return malformed(mismatch);
    }
    let Value::Array(mut using) = using else {
        return malformed(missing);
    };
    if !using.iter_mut().all(normalize) {
        return malformed(mismatch);
    }
    let Value::Array(calls) = calls else {
        return malformed(missing);
    };
    if calls.len() > MAX_CALLS {
        return limit("maxCallsInRequest");
    }
    let mut parsed = Vec::new();
    for (i, raw) in calls.into_iter().enumerate() {
        match parse_call(raw) {
            Ok(call) => parsed.push(call),
            Err(msg) => return malformed(&format!("methodCalls[{i}]: {msg}")),
        }
    }
    for cap in &using {
        if cap != CORE
            && cap != MAIL
            && !(gateway_info_enabled && cap == super::application::GATEWAY_CAPABILITY)
            && !(submission.is_some() && cap == super::submission_reads::CAPABILITY)
        {
            return bad(
                "unknownCapability",
                40022,
                "unknown_capability",
                &format!(
                    "Unsupported capability: {}",
                    cap.as_str().unwrap_or_default()
                ),
            );
        }
    }
    // Match Go: parse the envelope and check capabilities before loading the session.
    let Ok((view, mut scope)) = load() else {
        return super::catalog::internal();
    };
    let single_detached_request = body.len() <= 16 * 1024
        && parsed.len() == 1;
    let bundle_request=body.len()<=16*1024 && parsed.len()<=16;
    let return_created=created.is_object();
    if !return_created {created=json!({});}
    let state = &view.state;
    let mut done = Vec::new();
    for (method, args, id) in parsed {
        let mut implicit=Vec::new();
        let result = (|| {
            if matches!(method.as_str(), "Email/set" | "Mailbox/set" | "EmailSubmission/set" | "Identity/set" | "Email/import") {
                let capability = if matches!(method.as_str(),"EmailSubmission/set" | "Identity/set") {
                    super::submission_reads::CAPABILITY
                } else { MAIL };
                if !using.iter().any(|v| v == capability) {
                    return Err(json!({"type":"unknownMethod"}));
                }
                use super::owned_dispatch::Routing;
                let (mount,args)=match mounts{
                    Routing::Single(mount) if single_detached_request&&mount.accepts(&method)&&can_write(mount)=>{
                        if args.keys().any(|name|name.starts_with('#')){return Err(json!({"type":"unknownMethod"}));}
                        let args=Value::Object(args);
                        if args["accountId"].as_str()!=Some(mount.account()){
                            return Err(json!({"type":"accountNotFound"}));
                        }
                        (mount,args)
                    }
                    Routing::Bundle(bundle) if bundle_request=>{
                        let args=references::resolve(args,&done)?;
                        let account=args["accountId"].as_str().ok_or_else(||
                            json!({"type":"accountNotFound"}))?;
                        // Resolve an account only against the independently
                        // authenticated catalogue, never from an alias alone.
                        scope.lookup(&args["accountId"])?;
                        let mount=bundle.find(&method,account).filter(|m|can_write(*m))
                            .ok_or_else(||json!({"type":"unknownMethod"}))?;
                        if bundle.blocked(account){
                            return Err(json!({"type":"serverFail",
                                "description":"An account write requires reconciliation; do not retry automatically."}));
                        }
                        (mount,args)
                    }
                    _=>return Err(json!({"type":"unknownMethod"})),
                };
                scope.lookup(&args["accountId"])?;
                observe(&method, &id);
                return mount.invoke_with_followup(&args,&mut created,&mut implicit);
            }
            if using.iter().any(|v| v == super::submission_reads::CAPABILITY) {
                if let Some(db) = submission {
                    use super::submission_reads as stored;
                    let handler = match method.as_str() {
                        "Identity/get" | "EmailSubmission/get" => Some((0, method == "Identity/get")),
                        "Identity/changes" | "EmailSubmission/changes" => Some((1, method == "Identity/changes")),
                        "EmailSubmission/query" => Some((2, false)),
                        _ => None,
                    };
                    if let Some((operation, identity)) = handler {
                        let args = references::resolve(args, &done)?;
                        observe(&method, &id);
                        return match operation {
                            0 => stored::get(db, &scope, args, identity),
                            1 => stored::changes(db, &scope, args, identity),
                            _ => stored::query(db, &scope, args),
                        };
                    }
                }
            }
            let implementation = Implementation::find(&method, &using)?;
            let args = references::resolve(args, &done)?;
            observe(&method, &id);
            invoke(implementation, args, &created, &mut scope, plain)
        })();
        let response = match result {
            Ok(payload) => json!([method, payload, id]),
            Err(err) => json!(["error", err, id]),
        };
        let successful=response[0]!="error";
        done.push(response);
        if successful{for (name,value) in implicit {done.push(json!([name,value,id]));}}
    }
    let mut out = json!({"methodResponses":done,"sessionState":state});
    if return_created && created.as_object().is_some_and(|m| !m.is_empty()) {
        out["createdIds"] = created;
    }
    success(out)
}

enum Implementation {
    Echo,
    MailboxGet,
    MailboxQuery,
    QueryChanges,
    EmailQuery,
    EmailGet,
    ThreadGet,
    Changes(Object),
}
impl Implementation {
    fn find(method: &str, using: &[Value]) -> Result<Self, Value> {
        let core = using.iter().any(|v| v == CORE);
        let mail = using.iter().any(|v| v == MAIL);
        Ok(match method {
            "Core/echo" if core => Self::Echo,
            "Mailbox/get" if mail => Self::MailboxGet,
            "Mailbox/query" if mail => Self::MailboxQuery,
            "Mailbox/queryChanges" if mail => Self::QueryChanges,
            "Email/get" if mail => Self::EmailGet,
            "Email/query" if mail => Self::EmailQuery,
            "Email/queryChanges" if mail => Self::QueryChanges,
            "Thread/get" if mail => Self::ThreadGet,
            "Mailbox/changes" if mail => Self::Changes(Object::Mailbox),
            "Email/changes" if mail => Self::Changes(Object::Email),
            "Thread/changes" if mail => Self::Changes(Object::Thread),
            _ => return Err(json!({"type":"unknownMethod"})),
        })
    }
}
fn invoke(
    implementation: Implementation,
    args: Value,
    created: &Value,
    scope: &mut super::catalog::Scope<'_>,
    plain: Option<&super::PlainSections>,
) -> Result<Value, Value> {
    let object = match implementation {
        Implementation::Echo => return Ok(args),
        Implementation::MailboxGet => return super::mailbox::get(scope, args, created),
        Implementation::MailboxQuery => return super::mailbox_query::query(scope, args),
        Implementation::QueryChanges => return super::mailbox_query::changes(scope, args),
        Implementation::EmailGet => return super::metadata::get(scope, args, created, plain),
        Implementation::EmailQuery => return super::email_query::query(scope, args, created),
        Implementation::ThreadGet => return super::thread::get(scope, args),
        Implementation::Changes(object) => object,
    };
    let invalid = |field: &str, target: &str| {
        let kind = match &args[field] {
            Value::Array(_) => "array",
            Value::Object(_) => "object",
            Value::Number(_) => "number",
            Value::Bool(_) => "bool",
            Value::String(_) => "string",
            Value::Null => "null",
        };
        let val = if kind == "number" && target == "int" {
            format!("number {}", args[field])
        } else {
            kind.to_owned()
        };
        json!({"type":"invalidArguments","description":format!("json: cannot unmarshal {val} into Go struct field changesArgs.{field} of type {target}")})
    };
    for field in ["accountId", "maxChanges", "sinceState"] {
        if field == "maxChanges" {
            if !args[field].is_null() && !args[field].is_i64() {
                return Err(invalid(field, "int"));
            }
        } else if !args[field].is_null() && !args[field].is_string() {
            return Err(invalid(field, "string"));
        }
    }
    let max = args["maxChanges"].as_i64();
    if max.is_some_and(|n| n <= 0) {
        return Err(Error::InvalidLimit.method_error());
    }
    let index = scope.lookup(&args["accountId"])?;
    index
        .changes(object, args["sinceState"].as_str().unwrap_or(""), max)
        .map_err(|e| e.method_error())
}
