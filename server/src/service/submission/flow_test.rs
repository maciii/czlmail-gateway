#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use serde_json::{Value, json};

use super::harness_test::{
    FakeUpstream, Harness, HarnessOptions, MAIL_URI, args, new_harness, unique_address,
};
use crate::pkg::jmapserver::{Call, CallError};

/// The part of the mail service's Email/set the czlmail flow uses: creating a
/// draft from from / to / subject / a text body, stored in Drafts.
pub(super) fn register_email_set(h: &Harness) {
    let fake = Arc::clone(&h.fake);
    h.srv.register("Email/set", MAIL_URI, move |call: Call| {
        let fake = Arc::clone(&fake);
        async move {
            let mut created = serde_json::Map::new();
            for (cid, e) in call.args["create"].as_object().cloned().unwrap_or_default() {
                let raw = format!(
                    "From: {} <{}>\r\nTo: <{}>\r\nSubject: {}\r\nMIME-Version: 1.0\r\n\
                     Content-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n",
                    e["from"][0]["name"].as_str().unwrap_or_default(),
                    e["from"][0]["email"].as_str().unwrap_or_default(),
                    e["to"][0]["email"].as_str().unwrap_or_default(),
                    e["subject"].as_str().unwrap_or_default(),
                    e["bodyValues"]["t"]["value"].as_str().unwrap_or_default(),
                );
                let id = fake
                    .store("drafts", raw.as_bytes(), &["$draft", "$seen"])
                    .await;
                call.set_created_id(&cid, &id);
                created.insert(cid, json!({"id": id}));
            }
            Ok::<Value, CallError>(json!({"accountId": call.args["accountId"], "created": created}))
        }
    });
}

// The czlmail send flow (desktop/internal/syncer/compose.go) in one request:
// Email/set creates the draft, EmailSubmission/set sends it by back-reference
// and onSuccessUpdateEmail moves it to Sent under the same id.
#[tokio::test]
async fn czlmail_send_flow() {
    let h = new_harness(HarnessOptions {
        sent_copy: Some("gateway"),
        ..Default::default()
    })
    .await;
    register_email_set(&h);
    let resp = send_flow(&h, "czlmail flow").await;
    let draft_id = resp[0][1]["created"]["draft"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let sub = args(&resp[1], "EmailSubmission/set");
    assert!(
        sub["created"]["sub"].is_object(),
        "EmailSubmission/set: {sub:?}"
    );
    assert!(resp.len() >= 3, "no implicit Email/set: {resp:?}");
    let up = args(&resp[2], "Email/set");
    assert!(
        up["updated"].get(&draft_id).is_some(),
        "implicit Email/set did not update {draft_id}: {up:?}"
    );
    assert_eq!(resp[2][2], resp[1][2], "implicit response call id");
    assert_eq!(h.fake.sent.lock().unwrap().len(), 1);
    after_sending(&h.fake, &draft_id).await;
}

/// Sends a new draft as czlmail does and returns the responses.
pub(super) async fn send_flow(h: &Harness, subject: &str) -> Vec<Value> {
    let drafts = h.fake.mailbox_id("drafts").await;
    let sent = h.fake.mailbox_id("sent").await;
    let to = unique_address("flow");
    h.api(json!([
        ["Email/set", {"accountId": h.acct, "create": {"draft": {
            "mailboxIds": {&drafts: true}, "keywords": {"$draft": true, "$seen": true},
            "from": [{"name": "Sender", "email": h.email}], "to": [{"email": to}],
            "subject": subject, "bodyValues": {"t": {"value": "hello from the czlmail flow"}},
            "textBody": [{"partId": "t", "type": "text/plain"}],
        }}}, "0"],
        ["EmailSubmission/set", {"accountId": h.acct,
            "create": {"sub": {"identityId": h.identity_id().await, "emailId": "#draft"}},
            "onSuccessUpdateEmail": {"#sub": {
                "keywords/$draft": null, format!("mailboxIds/{drafts}"): null,
                format!("mailboxIds/{sent}"): true,
            }},
        }, "1"],
    ]))
    .await
}

/// The draft is in Sent only, under its id, without $draft.
pub(super) async fn after_sending(fake: &FakeUpstream, draft_id: &str) {
    assert_eq!(fake.uids("sent").await, [draft_id], "Sent");
    assert!(fake.uids("drafts").await.is_empty(), "Drafts");
    assert!(!fake.keywords(draft_id).await.contains_key("$draft"));
}
