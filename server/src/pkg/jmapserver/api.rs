use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::Response;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use serde::ser::SerializeTuple;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::value::RawValue;
use serde_json::{Map, Value};
use tracing::Instrument;

use super::method::{Call, CallError, MethodError};
use super::problem::{
    Problem, problem_internal, problem_limit, problem_not_json, problem_not_request,
    problem_unknown_capability,
};
use super::resultref::resolve_references;
use super::session::{LoadedSession, json_response};
use super::{MAX_CALLS_IN_REQUEST, MAX_SIZE_REQUEST, Server};

/// One entry of methodResponses: [name, arguments, callId].
#[derive(Debug, Clone)]
pub(crate) struct Invocation {
    pub(crate) name: String,
    pub(crate) args: Value,
    pub(crate) call_id: String,
}

impl Serialize for Invocation {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut t = s.serialize_tuple(3)?;
        t.serialize_element(&self.name)?;
        t.serialize_element(&self.args)?;
        t.serialize_element(&self.call_id)?;
        t.end()
    }
}

pub(crate) struct ApiRequest {
    using: Vec<String>,
    calls: Vec<RawCall>,
    created_ids: Option<BTreeMap<String, String>>,
}

struct RawCall {
    name: String,
    args: Map<String, Value>,
    call_id: String,
}

#[derive(Serialize)]
struct ApiResponse {
    #[serde(rename = "methodResponses")]
    method_responses: Vec<Invocation>,
    #[serde(rename = "createdIds", skip_serializing_if = "Option::is_none")]
    created_ids: Option<BTreeMap<String, String>>,
    #[serde(rename = "sessionState")]
    session_state: String,
}

/// Who sent a request.
pub(crate) struct Caller {
    pub(crate) user_id: String,
    pub(crate) credential_id: String,
}

/// Serves POST /jmap/api. The request runs as its own task and this waits for
/// it: hyper drops the handler when the client hangs up, and an Email/set cut
/// between the upstream write and the index write would leave them apart. A
/// client going away only loses the response, as in Go.
pub(crate) async fn api(State(s): State<Arc<Server>>, req: Request) -> Response {
    let task = s
        .requests
        .spawn(serve_api(Arc::clone(&s), req).instrument(tracing::Span::current()));
    match task.await {
        Ok(resp) => resp,
        // Re-raised so the router's panic layer answers and logs as for any handler.
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        // Cancelled only when the runtime shuts down; nobody reads the answer.
        Err(_) => Response::new(Body::empty()),
    }
}

async fn serve_api(s: Arc<Server>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let who = match s.authenticate_credential(&parts).await {
        Ok(who) => who,
        Err(resp) => return resp,
    };
    let Some(_slot) = s.reqs.acquire(&who.user_id) else {
        return s.problem(&parts, problem_limit("maxConcurrentRequests"));
    };

    let body = match Limited::new(body, MAX_SIZE_REQUEST).collect().await {
        Ok(b) => b.to_bytes(),
        Err(e) => {
            if e.downcast_ref::<LengthLimitError>().is_some() {
                return s.problem(&parts, problem_limit("maxSizeRequest"));
            }
            // The client went away; nobody reads the answer.
            return Response::new(Body::empty());
        }
    };
    let req = match parse_request(&body) {
        Ok(r) => r,
        Err(p) => return s.problem(&parts, *p),
    };
    if let Some(p) = s.check_using(&req.using) {
        return s.problem(&parts, p);
    }
    let sess = match s.load_session(&who.user_id).await {
        Ok(sess) => sess,
        Err(e) => {
            tracing::error!(trace_id = %s.trace_id(&parts.extensions), user = %who.user_id, err = %e, "load session");
            return s.problem(&parts, problem_internal());
        }
    };

    let resp = s.run(&parts.extensions, &who, Arc::new(sess), req).await;
    let mut r = json_response(http::StatusCode::OK, &resp);
    r.headers_mut().insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-cache, no-store, must-revalidate"),
    );
    r
}

#[derive(Deserialize)]
struct RawRequest {
    using: Option<Vec<String>>,
    #[serde(rename = "methodCalls")]
    method_calls: Option<Vec<Box<RawValue>>>,
    #[serde(rename = "createdIds")]
    created_ids: Option<BTreeMap<String, String>>,
}

pub(crate) fn parse_request(body: &[u8]) -> Result<ApiRequest, Box<Problem>> {
    if serde_json::from_slice::<serde::de::IgnoredAny>(body).is_err() {
        return Err(Box::new(problem_not_json()));
    }
    let raw: RawRequest = serde_json::from_slice(body).map_err(|_| {
        Box::new(problem_not_request(
            "The request does not match the Request object.",
        ))
    })?;
    let (Some(using), Some(method_calls)) = (raw.using, raw.method_calls) else {
        return Err(Box::new(problem_not_request(
            "using and methodCalls are required.",
        )));
    };
    if method_calls.len() > MAX_CALLS_IN_REQUEST {
        return Err(Box::new(problem_limit("maxCallsInRequest")));
    }
    let mut calls = Vec::with_capacity(method_calls.len());
    for (i, c) in method_calls.iter().enumerate() {
        let call = parse_call(c)
            .map_err(|e| Box::new(problem_not_request(&format!("methodCalls[{i}]: {e}"))))?;
        calls.push(call);
    }
    Ok(ApiRequest {
        using,
        calls,
        created_ids: raw.created_ids,
    })
}

fn parse_call(data: &RawValue) -> Result<RawCall, &'static str> {
    let parts: Vec<&RawValue> = match serde_json::from_str(data.get()) {
        Ok(p) => p,
        Err(_) => return Err("an invocation is [name, arguments, callId]"),
    };
    let [name, args, call_id] = parts.as_slice() else {
        return Err("an invocation is [name, arguments, callId]");
    };
    let name: String =
        serde_json::from_str(name.get()).map_err(|_| "the method name must be a string")?;
    let args: Map<String, Value> =
        serde_json::from_str(args.get()).map_err(|_| "the arguments must be an object")?;
    let call_id: String =
        serde_json::from_str(call_id.get()).map_err(|_| "the call id must be a string")?;
    Ok(RawCall {
        name,
        args,
        call_id,
    })
}

impl Server {
    fn check_using(&self, using: &[String]) -> Option<Problem> {
        let caps = self.caps.read().unwrap_or_else(|e| e.into_inner());
        using
            .iter()
            .find(|uri| !caps.contains_key(uri.as_str()))
            .map(|uri| problem_unknown_capability(uri))
    }

    /// Processes the calls in order (RFC 8620 §3.3).
    async fn run(
        &self,
        ext: &http::Extensions,
        who: &Caller,
        sess: Arc<LoadedSession>,
        req: ApiRequest,
    ) -> ApiResponse {
        let using: Arc<HashSet<String>> = Arc::new(req.using.into_iter().collect());
        let had_created = req.created_ids.is_some();
        let created = Arc::new(Mutex::new(req.created_ids.unwrap_or_default()));
        let mut out: Vec<Invocation> = Vec::new();
        for rc in req.calls {
            let mut invs = self
                .invoke(ext, who, &sess, &using, &created, rc, &out)
                .await;
            out.append(&mut invs);
        }
        let created_ids = if had_created {
            let m = created.lock().unwrap_or_else(|e| e.into_inner()).clone();
            // Go's omitempty drops an empty map.
            (!m.is_empty()).then_some(m)
        } else {
            None
        };
        ApiResponse {
            method_responses: out,
            created_ids,
            session_state: sess.state.clone(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn invoke(
        &self,
        ext: &http::Extensions,
        who: &Caller,
        sess: &Arc<LoadedSession>,
        using: &Arc<HashSet<String>>,
        created: &Arc<Mutex<BTreeMap<String, String>>>,
        rc: RawCall,
        done: &[Invocation],
    ) -> Vec<Invocation> {
        let fail = |err: MethodError, call_id: &str| {
            vec![Invocation {
                name: "error".to_string(),
                args: serde_json::to_value(&err).unwrap_or(Value::Null),
                call_id: call_id.to_string(),
            }]
        };
        let method = {
            let methods = self.methods.read().unwrap_or_else(|e| e.into_inner());
            methods
                .get(&rc.name)
                .filter(|m| using.contains(&m.capability))
                .map(|m| (m.capability.clone(), Arc::clone(&m.f)))
        };
        let Some((capability, f)) = method else {
            return fail(MethodError::unknown_method(), &rc.call_id);
        };
        let args = match resolve_references(&rc.args, done) {
            Ok(a) => a,
            Err(e) => return fail(e, &rc.call_id),
        };
        let extra = Arc::new(Mutex::new(Vec::new()));
        let call = Call {
            user_id: who.user_id.clone(),
            credential_id: who.credential_id.clone(),
            name: rc.name.clone(),
            call_id: rc.call_id.clone(),
            args: Value::Object(args),
            created_ids: Arc::clone(created),
            capability,
            session: Arc::clone(sess),
            using: Arc::clone(using),
            extra: Arc::clone(&extra),
        };
        match f(call).await {
            Ok(result) => {
                let mut out = vec![Invocation {
                    name: rc.name,
                    args: result,
                    call_id: rc.call_id,
                }];
                out.append(&mut extra.lock().unwrap_or_else(|e| e.into_inner()));
                out
            }
            Err(CallError::Method(me)) => fail(me, &rc.call_id),
            Err(CallError::Internal(err)) => {
                tracing::error!(trace_id = %self.trace_id(ext), method = %rc.name, user = %who.user_id, err = %err, "method failed");
                fail(MethodError::server_fail(), &rc.call_id)
            }
        }
    }
}

/// Reports whether an argument name is a result reference ("#ids").
pub(crate) fn is_reference_key(k: &str) -> bool {
    k.starts_with('#') && k.len() > 1
}
