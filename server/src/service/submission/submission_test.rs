#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::{Map, Value, json};

use super::harness_test::{
    Harness, HarnessOptions, args, new_harness, unique_address, unique_id, wait_for,
};
use super::{IdentityInput, SentCopyError};

fn header_of(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    s.split("\r\n\r\n").next().unwrap_or_default().to_owned()
}

// The gateway strategy: the SMTP server gets the message without Bcc and with
// the right envelope; the draft moves to Sent under its id; nothing is left in
// Drafts.
#[tokio::test]
async fn send_gateway_copy() {
    let h = new_harness(HarnessOptions {
        sent_copy: Some("gateway"),
        ..Default::default()
    })
    .await;
    let (to, cc, bcc) = (
        unique_address("to"),
        unique_address("cc"),
        unique_address("bcc"),
    );
    let msg_id = unique_id("gw");
    let draft = h.append_draft(&h.draft(&msg_id, &to, &cc, &bcc)).await;

    let (created, not_created, email_set) = h.submit(&draft, None).await;
    assert!(
        not_created.is_empty() && created.contains_key("sub"),
        "not created: {not_created:?}"
    );
    let sub = &created["sub"];
    assert!(
        sub["undoStatus"] == "final" && sub["id"] != "",
        "created {sub}"
    );
    let email_set = email_set.unwrap();
    assert!(
        email_set["updated"].get(&draft).is_some(),
        "implicit Email/set: {email_set}"
    );

    let msgs = h.fake.sent.lock().unwrap().clone();
    assert_eq!(msgs.len(), 1);
    let raw = &msgs[0].raw;
    let head = header_of(raw).to_lowercase();
    assert!(
        !head.contains("hidden") && !head.contains("\nbcc:") && !head.contains(&bcc),
        "Bcc reached the recipients:\n{}",
        String::from_utf8_lossy(raw)
    );
    assert_eq!(msgs[0].rcpt_to, [to.clone(), cc.clone(), bcc.clone()]);
    assert_eq!(msgs[0].mail_from, h.email);
    assert_eq!(msgs[0].message_id, msg_id);

    let sent = h.fake.emails_by_message_id(&msg_id).await;
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[&draft], ["sent"], "Sent copy is not the draft's id");
    let kw = h.fake.keywords(&draft).await;
    assert!(!kw.contains_key("$draft") && kw["$seen"], "keywords {kw:?}");
    assert!(h.fake.uids("drafts").await.is_empty(), "left in Drafts");
    assert_eq!(h.fake.uids("sent").await.len(), 1);

    // EmailSubmission/get, /query and /changes see it.
    let sub_id = sub["id"].as_str().unwrap();
    let r = h
        .api(json!([
            ["EmailSubmission/query", {"accountId": h.acct, "filter": {"emailIds": [draft]}}, "q"],
            ["EmailSubmission/get", {"accountId": h.acct,
                "#ids": {"resultOf": "q", "name": "EmailSubmission/query", "path": "/ids"}}, "g"],
            ["EmailSubmission/changes", {"accountId": h.acct, "sinceState": "0"}, "c"],
        ]))
        .await;
    let ids = args(&r[0], "EmailSubmission/query")["ids"]
        .as_array()
        .unwrap();
    assert!(ids.len() == 1 && ids[0] == sub_id, "query ids {ids:?}");
    let got = &args(&r[1], "EmailSubmission/get")["list"][0];
    let env = &got["envelope"];
    let rcpts: Vec<&str> = env["rcptTo"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["email"].as_str().unwrap())
        .collect();
    assert!(
        env["mailFrom"]["email"] == h.email.as_str() && rcpts == [&to, &cc, &bcc],
        "envelope {env}"
    );
    assert_eq!(env["mailFrom"]["parameters"], Value::Null);
    assert_eq!(got["deliveryStatus"][&bcc]["delivered"], "queued");
    let c = args(&r[2], "EmailSubmission/changes")["created"]
        .as_array()
        .unwrap();
    assert!(c.len() == 1 && c[0] == sub_id, "changes {c:?}");
}

// The server strategy: the server's own Sent copy (simulated by storing it)
// takes over the draft's id; the draft is deleted; Sent holds one message.
#[tokio::test]
async fn send_server_copy() {
    let h = new_harness(HarnessOptions {
        sent_copy: Some("server"),
        wait: Some(Duration::from_secs(10)),
    })
    .await;
    let msg_id = unique_id("srv");
    let raw = h.draft(&msg_id, &unique_address("to"), "", "");
    let draft = h.append_draft(&raw).await;

    let fake = Arc::clone(&h.fake);
    let copy = [b"X-Server-Copy: yes\r\n".as_slice(), &raw].concat();
    let server = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        fake.store("sent", &copy, &["$seen"]).await;
    });
    let (created, not_created, _) = h.submit(&draft, None).await;
    server.await.unwrap();
    assert!(created.contains_key("sub"), "not created: {not_created:?}");
    let got = h.fake.emails_by_message_id(&msg_id).await;
    assert!(
        got.len() == 1 && got[&draft] == ["sent"],
        "Sent copy is not {draft}: {got:?}"
    );
    assert!(h.fake.uids("drafts").await.is_empty(), "left in Drafts");
    assert_eq!(h.fake.uids("sent").await.len(), 1);
    assert!(
        String::from_utf8_lossy(&h.fake.raw(&draft)).starts_with("X-Server-Copy: yes"),
        "the draft's id is not the server's copy"
    );
    assert!(!h.fake.keywords(&draft).await.contains_key("$draft"));
    // The announcement made before sending was taken over by the filing.
    assert!(h.fake.prepared.lock().unwrap().is_empty());
}

// Auto strategy, no server copy within the wait: the gateway files the draft
// and learns "gateway"; a server copy turning up later replaces the gateway's
// and switches the upstream to "server".
#[tokio::test]
async fn send_late_server_copy() {
    let h = new_harness(HarnessOptions {
        wait: Some(Duration::from_millis(300)),
        ..Default::default()
    })
    .await;
    let msg_id = unique_id("late");
    let raw = h.draft(&msg_id, &unique_address("to"), "", "");
    let draft = h.append_draft(&raw).await;
    let (created, not_created, _) = h.submit(&draft, None).await;
    assert!(created.contains_key("sub"), "not created: {not_created:?}");
    assert_eq!(h.fake.emails_by_message_id(&msg_id).await[&draft], ["sent"]);
    wait_for(async || h.upstream_sent_copy().await == "gateway").await;

    let copy = [b"X-Server-Copy: late\r\n".as_slice(), &raw].concat();
    h.fake.store("sent", &copy, &["$seen"]).await;
    h.fake.late_copy().await;
    wait_for(async || h.upstream_sent_copy().await == "server").await;
    let got = h.fake.emails_by_message_id(&msg_id).await;
    assert!(got.len() == 1 && got.contains_key(&draft), "emails {got:?}");
    assert_eq!(h.fake.uids("sent").await.len(), 1);
    h.svc.close().await;
}

// The same draft content submitted twice within the window is sent once.
#[tokio::test]
async fn duplicate_submit() {
    let h = new_harness(HarnessOptions {
        sent_copy: Some("gateway"),
        ..Default::default()
    })
    .await;
    let to = unique_address("dup");
    let msg_id = unique_id("dup");
    let draft = h.append_draft(&h.draft(&msg_id, &to, "", "")).await;
    let ident = h.identity_id().await;
    let send = async || {
        let r = h
            .api(json!([["EmailSubmission/set", {"accountId": h.acct,
                "create": {"k": {"identityId": ident, "emailId": draft}}}, "0"]]))
            .await;
        let a = args(&r[0], "EmailSubmission/set");
        let c = &a["created"]["k"];
        assert!(c.is_object(), "not created: {:?}", a["notCreated"]);
        c["id"].as_str().unwrap().to_owned()
    };
    let (first, second) = (send().await, send().await);
    assert_eq!(first, second, "duplicate submit created two");
    assert_eq!(h.fake.sent.lock().unwrap().len(), 1, "deliveries");
}

fn type_of(not_created: &Map<String, Value>) -> &str {
    not_created
        .get("sub")
        .and_then(|e| e["type"].as_str())
        .unwrap_or_default()
}

// From and envelope sender must be identities; "*@domain" aliases cover a domain.
#[tokio::test]
async fn sender_checks() {
    let h = new_harness(HarnessOptions {
        sent_copy: Some("gateway"),
        ..Default::default()
    })
    .await;
    let foreign = unique_id("foreign");
    let raw = String::from_utf8(h.draft(&foreign, "rcpt@example.net", "", ""))
        .unwrap()
        .replacen(&h.email, "boss@example.org", 1);
    let draft = h.append_draft(raw.as_bytes()).await;
    let (_, nc, _) = h.submit(&draft, None).await;
    assert_eq!(type_of(&nc), "forbiddenFrom", "foreign From: {nc:?}");

    let own = unique_id("own");
    let draft2 = h
        .append_draft(&h.draft(&own, "rcpt@example.net", "", ""))
        .await;
    let env = json!({"mailFrom": {"email": "bounce@example.org"},
        "rcptTo": [{"email": "rcpt@example.net"}]});
    let (_, nc, _) = h.submit(&draft2, Some(env.clone())).await;
    assert_eq!(
        type_of(&nc),
        "forbiddenMailFrom",
        "foreign envelope sender: {nc:?}"
    );
    assert!(h.fake.sent.lock().unwrap().is_empty());

    // Register *@example.org in the admin: both now pass.
    h.svc
        .identities
        .create(
            &h.acct,
            &IdentityInput {
                email: Some("*@example.org".into()),
                name: Some("Org".into()),
                ..IdentityInput::default()
            },
            true,
        )
        .await
        .unwrap();
    let (c, nc, _) = h.submit(&draft, None).await;
    assert!(c.contains_key("sub"), "aliased From: {nc:?}");
    let (c, nc, _) = h.submit(&draft2, Some(env)).await;
    assert!(c.contains_key("sub"), "aliased envelope sender: {nc:?}");
    let msgs = h.fake.sent.lock().unwrap().clone();
    assert!(
        msgs.len() == 2 && msgs[1].mail_from == "bounce@example.org",
        "sent {msgs:?}"
    );
}

// SMTP replies map to JMAP errors without the server's words.
#[tokio::test]
async fn smtp_error_mapping() {
    let h = new_harness(HarnessOptions {
        sent_copy: Some("gateway"),
        ..Default::default()
    })
    .await;
    let mode = Arc::new(std::sync::Mutex::new(String::new()));
    let m = Arc::clone(&mode);
    *h.fake.reply.lock().unwrap() = Some(Box::new(move |verb, arg| {
        let m = m.lock().unwrap().clone();
        match (verb, m.as_str()) {
            ("MAIL", "421") => Some("421 4.7.0 upstream-secret try later".into()),
            ("RCPT", "rcpt") if arg.starts_with("nobody") => {
                Some("550 5.1.1 upstream-secret no such user".into())
            }
            ("DATA", "552") => Some("552 5.3.4 upstream-secret too big".into()),
            ("AUTH", "535") => Some("535 5.7.8 upstream-secret bad credentials".into()),
            ("MAIL", "mail550") => Some("550 5.7.1 upstream-secret sender denied".into()),
            ("DATA", "554") => Some("554 5.7.1 upstream-secret spam".into()),
            _ => None,
        }
    }));

    let check = async |m: &str, want: &str| -> Map<String, Value> {
        *mode.lock().unwrap() = m.to_owned();
        let id = unique_id(&format!("err{m}"));
        let draft = h
            .append_draft(&h.draft(&id, "ok@example.net", "nobody@example.net", ""))
            .await;
        let (_, nc, _) = h.submit(&draft, None).await;
        let e = nc["sub"].as_object().cloned().unwrap_or_default();
        assert_eq!(e["type"], want, "{m}: {nc:?}");
        let d = e
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or_default();
        assert!(
            !d.contains("upstream-secret"),
            "{m}: description leaks the server reply: {d:?}"
        );
        e
    };
    let e = check("rcpt", "invalidRecipients").await;
    assert_eq!(e["invalidRecipients"], json!(["nobody@example.net"]));
    check("552", "tooLarge").await;
    check("mail550", "forbiddenMailFrom").await;
    check("554", "forbiddenToSend").await;
    h.fake.mails.store(0, Ordering::SeqCst);
    check("421", "rateLimit").await;
    assert_eq!(h.fake.mails.load(Ordering::SeqCst), 3, "421 attempts");
    assert!(h.fake.sent.lock().unwrap().is_empty(), "messages accepted");
    let e = check("535", "serverUnavailable").await;
    let up = &e["czlUpstream"];
    assert!(
        up["status"] == "authRequired" && up["code"] == 40110,
        "czlUpstream {up}"
    );
    let status = h.mgr.status.lock().unwrap().clone().unwrap();
    assert_eq!(status.status, "authRequired");
}

// The admin test send finds no server copy and stores "gateway".
#[tokio::test]
async fn admin_send_test() {
    let h = new_harness(HarnessOptions {
        wait: Some(Duration::from_secs(1)),
        ..Default::default()
    })
    .await;
    let res = h.svc.test_sent_copy(&h.acct).await.unwrap();
    assert!(
        res.ok && !res.server_saves && res.sent_copy == "gateway",
        "send test {res:?}"
    );
    assert_eq!(h.upstream_sent_copy().await, "gateway");
    let v = serde_json::to_value(&res).unwrap();
    assert!(
        v.get("code").is_none() && v.get("waitedMs").is_some(),
        "{v}"
    );
    h.svc.set_sent_copy(&h.acct, "server").await.unwrap();
    assert_eq!(h.upstream_sent_copy().await, "server");
    assert!(matches!(
        h.svc.set_sent_copy(&h.acct, "other").await,
        Err(SentCopyError::Invalid)
    ));
}

// A draft without Message-ID: the gateway adds one when sending, and the Sent
// copy it files is the delivered message (same Message-ID, Bcc kept) under
// the draft's id.
#[tokio::test]
async fn send_draft_without_message_id() {
    let h = new_harness(HarnessOptions {
        sent_copy: Some("gateway"),
        ..Default::default()
    })
    .await;
    let (to, bcc) = (unique_address("noid"), unique_address("noidbcc"));
    let tag = unique_id("noid");
    let raw = String::from_utf8(h.draft(&tag, &to, "", &bcc))
        .unwrap()
        .replacen(&format!("Message-ID: <{tag}>\r\n"), "", 1);
    let draft = h.append_draft(raw.as_bytes()).await;
    let (c, nc, _) = h.submit(&draft, None).await;
    assert!(c.contains_key("sub"), "not created: {nc:?}");
    let msgs = h.fake.sent.lock().unwrap().clone();
    let sent_id = msgs[0].message_id.clone();
    assert!(!sent_id.is_empty(), "delivered without Message-ID");
    assert!(
        header_of(&msgs[0].raw).starts_with(&format!("Message-ID: <{sent_id}>\r\n")),
        "Message-ID not added"
    );
    let filed = String::from_utf8(h.fake.raw(&draft)).unwrap();
    assert!(
        filed.starts_with(&format!("Message-ID: <{sent_id}>\r\n")) && filed.contains(&bcc),
        "Sent copy is not the delivered message with Bcc:\n{filed}"
    );
    assert_eq!(h.fake.uids("sent").await, [draft]);
    assert!(h.fake.uids("drafts").await.is_empty());
}

// Retention: submissions older than a week are destroyed and reported as such.
#[tokio::test]
async fn prune_submissions() {
    let h = new_harness(HarnessOptions {
        sent_copy: Some("gateway"),
        ..Default::default()
    })
    .await;
    let draft = h
        .append_draft(&h.draft(&unique_id("old"), "rcpt@example.net", "", ""))
        .await;
    let (c, _, _) = h.submit(&draft, None).await;
    let sub_id = c["sub"]["id"].as_str().unwrap().to_owned();
    let state = submission_state(&h).await;
    assert_eq!(h.svc.prune().await.unwrap(), 0);
    sqlx::query("UPDATE email_submissions SET created_at = '2020-01-01 00:00:00+00:00'")
        .execute(&h.db)
        .await
        .unwrap();
    assert_eq!(h.svc.prune().await.unwrap(), 1);
    let r = h
        .api(json!([["EmailSubmission/changes", {"accountId": h.acct, "sinceState": state}, "0"]]))
        .await;
    assert_eq!(
        args(&r[0], "EmailSubmission/changes")["destroyed"],
        json!([sub_id])
    );
    let calls = AtomicUsize::new(0);
    for (_, st) in h.mgr.published.lock().unwrap().iter() {
        if st.contains_key("EmailSubmission") {
            calls.fetch_add(1, Ordering::SeqCst);
        }
    }
    assert!(calls.load(Ordering::SeqCst) >= 2, "prune pushed nothing");
}

async fn submission_state(h: &Harness) -> String {
    let r = h
        .api(json!([["EmailSubmission/get", {"accountId": h.acct, "ids": []}, "0"]]))
        .await;
    args(&r[0], "EmailSubmission/get")["state"]
        .as_str()
        .unwrap()
        .to_owned()
}
