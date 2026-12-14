use super::{ACCOUNT, CORE, MAIL, MAX_BODY, MAX_CALLS, ORIGIN};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

// Go hashes JSON in declaration order for structs and lexical order for maps.
// The synthetic capability set is deliberately limited to the Go test server.
#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub(super) struct View {
    capabilities: BTreeMap<String,Capability>,
    pub(super) accounts: BTreeMap<String, Account>,
    primary_accounts: Value,
    username: String,
    api_url: String,
    download_url: String,
    upload_url: String,
    event_source_url: String,
    pub state: String,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub(super) struct Account {
    pub(super) name: String,
    pub(super) is_personal: bool,
    pub(super) is_read_only: bool,
    pub(super) account_capabilities: BTreeMap<String, Capability>,
}

// Go's UpstreamInfo is a struct, not a map: preserve its field order in the hash.
#[derive(Serialize, Clone)]
#[serde(untagged)]
pub(super) enum Capability {
    Json(Value),
    Gateway(super::application::GatewayInfo),
    #[serde(rename_all = "camelCase")]
    Upstream {
        kind: String,
        status: String,
        status_since: String,
        code: Option<i64>,
        #[serde(rename = "reauthUrl")]
        reauth_url: Option<String>,
        initial_sync: Option<Value>,
    },
}
impl View {
    pub fn new(connected: bool) -> Self {
        let mut accounts = BTreeMap::new();
        if connected {
            accounts.insert(
                ACCOUNT.into(),
                Account {
                    name: "example".into(),
                    is_personal: false,
                    is_read_only: false,
                    account_capabilities: BTreeMap::from([(
                        MAIL.into(),
                        Capability::Json(json!({})),
                    )]),
                },
            );
        }
        Self::build(ORIGIN, "demo".into(), accounts, json!({}),None,false)
    }

    pub(super) fn build(
        origin: &str,
        username: String,
        accounts: BTreeMap<String, Account>,
        primary_accounts: Value,
        info:Option<&super::application::GatewayInfo>,
        submission_reads: bool,
    ) -> Self {
        let raw = json!({
                (CORE):{
                    "maxSizeUpload":50_000_000,"maxConcurrentUpload":4,
                    "maxSizeRequest":MAX_BODY,"maxConcurrentRequests":4,
                    "maxCallsInRequest":MAX_CALLS,"maxObjectsInGet":500,"maxObjectsInSet":500,
                    "collationAlgorithms":["i;ascii-numeric","i;ascii-casemap","i;unicode-casemap"]
                },
                (MAIL):{}
            });
        let mut capabilities:BTreeMap<String,Capability> = raw.as_object().expect("constant capability map").iter().map(|(k,v)|(k.clone(), Capability::Json(v.clone()))).collect();
        if let Some(info)=info {capabilities.insert(super::application::GATEWAY_CAPABILITY.into(), Capability::Gateway(info.clone()));}
        if submission_reads {
            capabilities.insert(super::submission_reads::CAPABILITY.into(), Capability::Json(json!({})));
        }
        let mut view=Self {
            capabilities,accounts,
            primary_accounts,
            username,
            api_url: format!("{origin}/jmap/api"),
            download_url: format!(
                "{origin}/jmap/download/{{accountId}}/{{blobId}}/{{name}}?type={{type}}"
            ),
            upload_url: format!("{origin}/jmap/upload/{{accountId}}/"),
            event_source_url: format!(
                "{origin}/jmap/eventsource?types={{types}}&closeafter={{closeafter}}&ping={{ping}}"
            ),
            state: String::new(),
        };
        let body = serde_json::to_string(&view)
            .expect("fixture has only JSON fields")
            .replace('&', "\\u0026")
            .replace('<', "\\u003c")
            .replace('>', "\\u003e")
            .replace('\u{2028}', "\\u2028")
            .replace('\u{2029}', "\\u2029");
        let digest = Sha256::new()
            .chain_update(body.as_bytes())
            .chain_update([0u8])
            .finalize();
        view.state = digest[..12].iter().map(|b| format!("{b:02x}")).collect();
        view
    }
}
