//! PushSubscription/get and /set (RFC 8620 §7.2.1, §7.2.2) with the emailpush
//! extension properties. Subscriptions belong to the user, not to an account,
//! so neither method takes an accountId or returns a state.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, URL_SAFE_NO_PAD};
use chrono::{DateTime, SubsecRound, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::push_crypto::parse_p256;
use super::push_deliver::Pusher;
use super::push_filter::parse_email_filter_value;
use super::push_netguard::check_push_url;
use super::{
    Call, CallError, EMAIL_PUSH_CAPABILITY, EMAIL_PUSH_PROPERTIES, EmailPushConfig,
    MAX_OBJECTS_IN_GET, MAX_OBJECTS_IN_SET, MAX_PUSH_SUBSCRIPTIONS, MAX_PUSH_TTL, MethodError,
    PushSubscription, new_sortable_id,
};

/// An RFC 8620 §5.3 SetError.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SetError {
    #[serde(rename = "type")]
    pub type_: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<String>,
}

fn invalid_props(description: impl Into<String>, props: &[&str]) -> SetError {
    SetError {
        type_: "invalidProperties".to_string(),
        description: description.into(),
        properties: props.iter().map(|p| p.to_string()).collect(),
    }
}

fn set_error(type_: &str) -> SetError {
    SetError {
        type_: type_.to_string(),
        description: String::new(),
        properties: Vec::new(),
    }
}

/// The properties PushSubscription/get can return; url and keys are
/// write-only, so another client of the same user cannot read them.
const PUSH_PROPERTIES: &[&str] = &[
    "id",
    "deviceClientId",
    "verificationCode",
    "expires",
    "types",
    "emailPush",
    "emailCount",
];

/// Go's base64.RawURLEncoding: no padding, lenient about trailing bits.
const RAW_URL: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

#[derive(Deserialize)]
struct GetArgs {
    #[serde(default)]
    ids: Option<Vec<String>>,
    #[serde(default)]
    properties: Option<Vec<String>>,
}

type ObjectMap = Map<String, Value>;

#[derive(Deserialize)]
struct SetArgs {
    #[serde(default)]
    create: Option<BTreeMap<String, Option<ObjectMap>>>,
    #[serde(default)]
    update: Option<BTreeMap<String, Option<ObjectMap>>>,
    #[serde(default)]
    destroy: Option<Vec<String>>,
}

#[derive(Serialize, Default)]
struct SetResponse {
    created: Option<BTreeMap<String, Value>>,
    updated: Option<BTreeMap<String, Value>>,
    destroyed: Option<Vec<String>>,
    #[serde(rename = "notCreated")]
    not_created: Option<BTreeMap<String, SetError>>,
    #[serde(rename = "notUpdated")]
    not_updated: Option<BTreeMap<String, SetError>>,
    #[serde(rename = "notDestroyed")]
    not_destroyed: Option<BTreeMap<String, SetError>>,
}

fn set_err(m: &mut Option<BTreeMap<String, SetError>>, id: &str, e: SetError) {
    m.get_or_insert_with(BTreeMap::new)
        .insert(id.to_string(), e);
}

fn utc_date(t: &DateTime<Utc>) -> String {
    t.trunc_subsecs(0).format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn ttl_limit(now: DateTime<Utc>) -> DateTime<Utc> {
    now + chrono::Duration::from_std(MAX_PUSH_TTL).unwrap_or_else(|_| chrono::Duration::days(7))
}

/// A JSON string as Go decodes it into a string: null leaves it empty.
fn go_string(v: &Value) -> Option<String> {
    match v {
        Value::Null => Some(String::new()),
        Value::String(s) => Some(s.clone()),
        _ => None,
    }
}

fn to_value(v: &impl Serialize) -> Result<Value, CallError> {
    serde_json::to_value(v).map_err(CallError::internal)
}

impl Pusher {
    pub(crate) async fn get(&self, call: Call) -> Result<Value, CallError> {
        let args: GetArgs = call.decode()?;
        if args
            .ids
            .as_ref()
            .is_some_and(|ids| ids.len() > MAX_OBJECTS_IN_GET)
        {
            return Err(MethodError::request_too_large().into());
        }
        let props: Vec<String> = match &args.properties {
            None => PUSH_PROPERTIES.iter().map(|p| p.to_string()).collect(),
            Some(asked) => {
                if let Some(name) = asked.iter().find(|n| {
                    !PUSH_PROPERTIES.contains(&n.as_str())
                        && n.as_str() != "url"
                        && n.as_str() != "keys"
                }) {
                    return Err(
                        MethodError::invalid_arguments(format!("unknown property {name}")).into(),
                    );
                }
                std::iter::once("id".to_string())
                    .chain(asked.iter().cloned())
                    .collect()
            }
        };
        let subs = self.live(&call.user_id).await?;

        let mut list = Vec::new();
        let mut not_found = Vec::new();
        match &args.ids {
            None => {
                for sub in &subs {
                    list.push(render(&call, sub, &props));
                }
            }
            Some(ids) => {
                for id in ids {
                    match subs.iter().find(|s| &s.id == id) {
                        Some(sub) => list.push(render(&call, sub, &props)),
                        None => not_found.push(id.clone()),
                    }
                }
            }
        }
        Ok(json!({"list": list, "notFound": not_found}))
    }

    /// The user's unexpired subscriptions; expired ones count as gone.
    async fn live(&self, user_id: &str) -> Result<Vec<PushSubscription>, CallError> {
        let mut subs = self
            .store
            .list_push(user_id)
            .await
            .map_err(CallError::Internal)?;
        let now = (self.now)();
        subs.retain(|s| s.expires > now);
        Ok(subs)
    }

    pub(crate) async fn set(&self, call: Call) -> Result<Value, CallError> {
        let args: SetArgs = call.decode()?;
        let create = args.create.unwrap_or_default();
        let update = args.update.unwrap_or_default();
        let destroy = args.destroy.unwrap_or_default();
        if create.len() + update.len() + destroy.len() > MAX_OBJECTS_IN_SET {
            return Err(MethodError::request_too_large().into());
        }
        let mut subs = self.live(&call.user_id).await?;
        let mut resp = SetResponse::default();

        for (cid, obj) in &create {
            if subs.len() >= MAX_PUSH_SUBSCRIPTIONS {
                set_err(
                    &mut resp.not_created,
                    cid,
                    SetError {
                        description: format!(
                            "at most {MAX_PUSH_SUBSCRIPTIONS} push subscriptions per user"
                        ),
                        ..set_error("overQuota")
                    },
                );
                continue;
            }
            let empty = ObjectMap::new();
            let sub = match self.new_subscription(&call, obj.as_ref().unwrap_or(&empty)) {
                Ok(sub) => sub,
                Err(e) => {
                    set_err(&mut resp.not_created, cid, e);
                    continue;
                }
            };
            if let Err(e) = self.store.create_push(&sub).await {
                tracing::error!(user = %call.user_id, err = %e, "push: create subscription");
                set_err(&mut resp.not_created, cid, set_error("serverFail"));
                continue;
            }
            self.add_user(&call.user_id);
            call.set_created_id(cid, &sub.id);
            resp.created.get_or_insert_with(BTreeMap::new).insert(
                cid.clone(),
                json!({"id": sub.id, "expires": utc_date(&sub.expires)}),
            );
            self.verify(&sub);
            subs.push(sub);
        }

        for (id, obj) in &update {
            let Some(i) = subs.iter().position(|s| &s.id == id) else {
                set_err(&mut resp.not_updated, id, set_error("notFound"));
                continue;
            };
            let empty = ObjectMap::new();
            let (next, changed) = match self.patch(&call, &subs[i], obj.as_ref().unwrap_or(&empty))
            {
                Ok(r) => r,
                Err(e) => {
                    set_err(&mut resp.not_updated, id, e);
                    continue;
                }
            };
            if let Err(e) = self.store.update_push(&next).await {
                tracing::error!(user = %call.user_id, err = %e, "push: update subscription");
                set_err(&mut resp.not_updated, id, set_error("serverFail"));
                continue;
            }
            subs[i] = next;
            resp.updated
                .get_or_insert_with(BTreeMap::new)
                .insert(id.clone(), changed.unwrap_or(Value::Null));
        }

        for id in &destroy {
            if !subs.iter().any(|s| &s.id == id) {
                set_err(&mut resp.not_destroyed, id, set_error("notFound"));
                continue;
            }
            let ids = [id.clone()];
            if let Err(e) = self.store.delete_push(&call.user_id, &ids).await {
                tracing::error!(user = %call.user_id, err = %e, "push: destroy subscription");
                set_err(&mut resp.not_destroyed, id, set_error("serverFail"));
                continue;
            }
            self.forget(&ids);
            subs.retain(|s| &s.id != id);
            resp.destroyed.get_or_insert_with(Vec::new).push(id.clone());
        }
        to_value(&resp)
    }

    /// Validates a create object.
    fn new_subscription(&self, call: &Call, obj: &ObjectMap) -> Result<PushSubscription, SetError> {
        let now = (self.now)();
        let mut sub = PushSubscription {
            user_id: call.user_id.clone(),
            credential_id: call.credential_id.clone(),
            created_at: now,
            ..PushSubscription::default()
        };
        let mut expires = None;
        let mut keys_given = false;
        for (name, raw) in obj {
            match name.as_str() {
                "deviceClientId" => match go_string(raw) {
                    Some(s) if !s.is_empty() && s.len() <= 255 => sub.device_client_id = s,
                    _ => {
                        return Err(invalid_props(
                            "deviceClientId must be a string of 1 to 255 characters",
                            &[name],
                        ));
                    }
                },
                "url" => {
                    let Some(u) = go_string(raw) else {
                        return Err(invalid_props("url must be a string", &[name]));
                    };
                    if let Err(e) = check_push_url(&u, (self.allow_private)()) {
                        return Err(invalid_props(e, &[name]));
                    }
                    sub.url = u;
                }
                "keys" => {
                    let (p, a) = parse_push_keys(raw)?;
                    keys_given = p.is_some();
                    sub.p256dh = p;
                    sub.auth = a;
                }
                "verificationCode" => {
                    if !raw.is_null() {
                        return Err(invalid_props(
                            "verificationCode must be null on create",
                            &[name],
                        ));
                    }
                }
                "expires" => expires = Some(parse_expires(raw, now)?),
                "types" => sub.types = parse_types_prop(raw)?,
                // Checked below, once keys are known.
                "emailPush" | "emailCount" => {}
                _ => return Err(invalid_props("unknown or server-set property", &[name])),
            }
        }
        if sub.device_client_id.is_empty() || sub.url.is_empty() {
            return Err(invalid_props(
                "deviceClientId and url are required",
                &["deviceClientId", "url"],
            ));
        }
        sub.expires = expires.unwrap_or_else(|| ttl_limit(now));
        if obj.get("emailCount").is_some_and(|v| !v.is_null()) {
            return Err(invalid_props(
                "EmailCount pushes are not supported",
                &["emailCount"],
            ));
        }
        if let Some(raw) = obj.get("emailPush") {
            sub.email_push = parse_email_push(call, raw, keys_given)?;
        }

        sub.id =
            new_sortable_id('P', now.timestamp_millis()).map_err(|_| set_error("serverFail"))?;
        let mut code = [0u8; 16];
        getrandom::fill(&mut code).map_err(|_| set_error("serverFail"))?;
        sub.verification_code = URL_SAFE_NO_PAD.encode(code);
        Ok(sub)
    }

    /// Applies an update and returns the new value and the server-changed
    /// properties for the response (None when the update was taken as given).
    fn patch(
        &self,
        call: &Call,
        cur: &PushSubscription,
        obj: &ObjectMap,
    ) -> Result<(PushSubscription, Option<Value>), SetError> {
        let mut next = cur.clone();
        let now = (self.now)();
        let mut changed = None;
        let has_keys = cur.p256dh.is_some();
        for (name, raw) in obj {
            match name.as_str() {
                "verificationCode" => {
                    if go_string(raw).as_deref() != Some(cur.verification_code.as_str()) {
                        return Err(invalid_props("verificationCode does not match", &[name]));
                    }
                    next.verified = true;
                }
                "expires" => {
                    next.expires = if raw.is_null() {
                        ttl_limit(now)
                    } else {
                        parse_expires(raw, now)?
                    };
                    if raw.as_str() != Some(utc_date(&next.expires).as_str()) {
                        changed = Some(json!({"expires": utc_date(&next.expires)}));
                    }
                }
                "types" => next.types = parse_types_prop(raw)?,
                "emailPush" => next.email_push = parse_email_push(call, raw, has_keys)?,
                "emailCount" => {
                    if !raw.is_null() {
                        return Err(invalid_props(
                            "EmailCount pushes are not supported",
                            &[name],
                        ));
                    }
                }
                "deviceClientId" | "url" | "keys" | "id" => {
                    return Err(invalid_props(format!("{name} cannot be changed"), &[name]));
                }
                _ => {
                    let Some(account_id) = name.strip_prefix("emailPush/") else {
                        return Err(invalid_props("unknown property", &[name]));
                    };
                    if raw.is_null() {
                        if let Some(m) = &mut next.email_push {
                            m.remove(account_id);
                            if m.is_empty() {
                                next.email_push = None;
                            }
                        }
                        continue;
                    }
                    let mut one = Map::new();
                    one.insert(account_id.to_string(), raw.clone());
                    let parsed = parse_email_push(call, &Value::Object(one), has_keys)?;
                    if let Some(cfg) = parsed.and_then(|mut m| m.remove(account_id)) {
                        next.email_push
                            .get_or_insert_with(BTreeMap::new)
                            .insert(account_id.to_string(), cfg);
                    }
                }
            }
        }
        Ok((next, changed))
    }
}

fn render(call: &Call, sub: &PushSubscription, props: &[String]) -> Value {
    let mut obj = Map::new();
    for name in props {
        let v = match name.as_str() {
            "id" => json!(sub.id),
            "deviceClientId" => json!(sub.device_client_id),
            "verificationCode" => {
                if sub.verified {
                    json!(sub.verification_code)
                } else {
                    Value::Null
                }
            }
            "expires" => json!(utc_date(&sub.expires)),
            "types" => json!(sub.types),
            "keys" => Value::Null,
            "emailPush" if call.using(EMAIL_PUSH_CAPABILITY) => {
                serde_json::to_value(&sub.email_push).unwrap_or(Value::Null)
            }
            "emailCount" if call.using(EMAIL_PUSH_CAPABILITY) => Value::Null,
            _ => continue,
        };
        obj.insert(name.clone(), v);
    }
    Value::Object(obj)
}

/// Reads a UTCDate and caps it at MAX_PUSH_TTL from now.
fn parse_expires(raw: &Value, now: DateTime<Utc>) -> Result<DateTime<Utc>, SetError> {
    if raw.is_null() {
        return Ok(ttl_limit(now));
    }
    let bad = || invalid_props("expires must be a UTCDate", &["expires"]);
    let s = raw.as_str().ok_or_else(bad)?;
    let t = DateTime::parse_from_rfc3339(s)
        .map_err(|_| bad())?
        .with_timezone(&Utc);
    if t <= now {
        return Err(invalid_props("expires is in the past", &["expires"]));
    }
    Ok(t.min(ttl_limit(now)))
}

fn parse_types_prop(raw: &Value) -> Result<Option<Vec<String>>, SetError> {
    let bad = || invalid_props("types must be null or an array of type names", &["types"]);
    match raw {
        Value::Null => Ok(None),
        Value::Array(items) => {
            let types = items
                .iter()
                .map(|t| t.as_str().filter(|s| !s.is_empty()).map(str::to_string))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(bad)?;
            Ok(Some(types))
        }
        _ => Err(bad()),
    }
}

type PushKeys = (Option<Vec<u8>>, Option<Vec<u8>>);

/// Reads keys: null or {p256dh, auth}, both base64url.
fn parse_push_keys(raw: &Value) -> Result<PushKeys, SetError> {
    if raw.is_null() {
        return Ok((None, None));
    }
    let bad = || {
        invalid_props(
            "keys must have a P-256 p256dh and a 16-byte auth, base64url encoded",
            &["keys"],
        )
    };
    let Value::Object(k) = raw else {
        return Err(bad());
    };
    let field = |name: &str| match k.get(name) {
        None => Some(String::new()),
        Some(v) => go_string(v),
    };
    let (Some(p256dh), Some(auth)) = (field("p256dh"), field("auth")) else {
        return Err(bad());
    };
    let pub_key = RAW_URL
        .decode(p256dh.trim_end_matches('='))
        .map_err(|_| bad())?;
    let auth = RAW_URL
        .decode(auth.trim_end_matches('='))
        .map_err(|_| bad())?;
    if auth.len() != 16 || parse_p256(&pub_key).is_none() {
        return Err(bad());
    }
    Ok((Some(pub_key), Some(auth)))
}

/// Validates an emailPush value (draft-ietf-jmap-emailpush §3).
fn parse_email_push(
    call: &Call,
    raw: &Value,
    has_keys: bool,
) -> Result<Option<BTreeMap<String, EmailPushConfig>>, SetError> {
    if raw.is_null() {
        return Ok(None);
    }
    if !call.using(EMAIL_PUSH_CAPABILITY) {
        return Err(invalid_props(
            format!("emailPush needs {EMAIL_PUSH_CAPABILITY} in using"),
            &["emailPush"],
        ));
    }
    if !has_keys {
        return Err(invalid_props(
            "emailPush needs encryption keys",
            &["emailPush", "keys"],
        ));
    }
    let Value::Object(by_account) = raw else {
        return Err(invalid_props(
            "emailPush must be an object keyed by accountId",
            &["emailPush"],
        ));
    };
    let mut out = BTreeMap::new();
    for (account_id, raw_cfg) in by_account {
        let path = format!("emailPush/{account_id}");
        let ok = call
            .session()
            .accounts
            .get(account_id)
            .is_some_and(|a| a.has_capability(EMAIL_PUSH_CAPABILITY));
        if !ok {
            return Err(invalid_props(
                "unknown account or account without emailpush",
                &["emailPush", &path],
            ));
        }
        let Value::Object(fields) = raw_cfg else {
            return Err(invalid_props(
                "an EmailPushConfig must be an object",
                &["emailPush", &path],
            ));
        };
        let mut cfg = EmailPushConfig {
            filter: None,
            properties: Vec::new(),
            urgency: "normal".to_string(),
        };
        for (name, v) in fields {
            match name.as_str() {
                "filter" => {
                    if let Err(e) = parse_email_filter_value(v) {
                        return Err(invalid_props(e, &["emailPush", &format!("{path}/filter")]));
                    }
                    if !v.is_null() {
                        cfg.filter = serde_json::value::to_raw_value(v).ok();
                    }
                }
                "properties" => {
                    let props = match v {
                        Value::Array(items) => items
                            .iter()
                            .map(|p| {
                                p.as_str()
                                    .filter(|s| EMAIL_PUSH_PROPERTIES.contains(s))
                                    .map(str::to_string)
                            })
                            .collect::<Option<Vec<_>>>(),
                        _ => None,
                    };
                    let Some(props) = props else {
                        return Err(invalid_props(
                            "properties must list supported Email properties",
                            &["emailPush", &format!("{path}/properties")],
                        ));
                    };
                    cfg.properties = props;
                }
                "urgency" => match go_string(v) {
                    Some(u) if matches!(u.as_str(), "very-low" | "low" | "normal" | "high") => {
                        cfg.urgency = u;
                    }
                    _ => {
                        return Err(invalid_props(
                            "urgency must be very-low, low, normal or high",
                            &["emailPush", &format!("{path}/urgency")],
                        ));
                    }
                },
                _ => {
                    return Err(invalid_props(
                        "unknown EmailPushConfig property",
                        &["emailPush", &format!("{path}/{name}")],
                    ));
                }
            }
        }
        out.insert(account_id.clone(), cfg);
    }
    Ok(Some(out))
}
