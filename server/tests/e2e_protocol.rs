//! Port of pkg/gatewaytest/protocol_test.go: the harness, the Session and the
//! no-upstream problem. Dovecot tests need docker-compose.test.yml.

use std::sync::Arc;

use czlmail_gateway::pkg::gatewaytest::{self, Client, Credentials, Gateway, PROBLEM_NO_UPSTREAM};
use czlmail_gateway::pkg::{gmailtest, imaptest, oauthtest};
use serde_json::json;

const MAIL_URI: &str = "urn:ietf:params:jmap:mail";

// Runs today: the harness starts a gateway and reaches it over HTTP.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_starts() {
    let gw = gatewaytest::start().await;
    let res = reqwest::get(format!("{}/healthz", gw.url)).await.unwrap();
    let status = res.status();
    let body = res.text().await.unwrap();
    assert!(
        status == 200 && body.contains(r#""status":"ok""#),
        "healthz: {status} {body}"
    );
    gw.close().await;
}

// Dovecot smoke: one IMAP upstream shows up as a mail account with standard roles.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn protocol_dovecot_session() {
    let Some(srv) = imaptest::dovecot() else {
        return;
    };
    let mbox = srv.new_user();
    let gw = gatewaytest::start().await;
    let cred = gw.new_user().await;
    require_no_upstream(&gw, &cred).await;
    let acct = gw.add_imap_upstream(&cred, &mbox).await;
    let c = gw.client(&cred).await;
    require_mail_account(&c, &acct, &["inbox", "drafts", "sent", "trash"]).await;
    gw.close().await;
}

// Gmail smoke: labels are mailboxes, All Mail is hidden and mail without a label
// is in the virtual Archive. No Docker needed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn protocol_gmail_session() {
    let provider = Arc::new(oauthtest::Server::start().await);
    let gmail = gmailtest::Server::new(gmailtest::Options {
        account: "me@gmail.test".into(),
        tokens: Some(Arc::clone(&provider) as _),
        ..Default::default()
    })
    .await;
    let api = gmailtest::Api::new(Some(Arc::clone(&provider) as _), Some(&gmail)).await;
    let gw = gatewaytest::start().await;
    let cred = gw.new_user().await;
    require_no_upstream(&gw, &cred).await;
    let acct = gw.add_gmail_upstream(&cred, &gmail, &api, &provider).await;
    let c = gw.client(&cred).await;
    require_mail_account(&c, &acct, &["inbox", "drafts", "sent", "trash", "archive"]).await;
    gw.close().await;
}

async fn require_mail_account(c: &Client, acct: &str, roles: &[&str]) {
    let a = c.account(acct);
    assert!(!a.is_null(), "account {acct} not in Session");
    assert!(
        a["accountCapabilities"].get(MAIL_URI).is_some(),
        "account {acct} lacks {MAIL_URI}"
    );
    let r = c.call("Mailbox/get", json!({"accountId": acct})).await;
    assert!(
        r.name == "Mailbox/get",
        "Mailbox/get: {} {}",
        r.name,
        r.args
    );
    let have: Vec<&str> = r.args["list"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["role"].as_str())
        .collect();
    let missing: Vec<&&str> = roles.iter().filter(|r| !have.contains(r)).collect();
    assert!(missing.is_empty(), "no mailbox with roles {missing:?}");
}

// A valid app password without upstreams gets 403 no-upstream for the Session,
// not 401: the client must not ask for a new password.
async fn require_no_upstream(gw: &Gateway, cred: &Credentials) {
    let (st, p) = gw.session_problem(cred).await;
    assert!(
        st == 403 && p.typ == PROBLEM_NO_UPSTREAM && p.code == 40301,
        "session without upstreams: HTTP {st} {p:?}, want 403 {PROBLEM_NO_UPSTREAM}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_user_gets_working_app_password() {
    let gw = gatewaytest::start().await;
    let (a, b) = (gw.new_user().await, gw.new_user().await);
    assert!(
        a.email != b.email && !a.app_password.is_empty(),
        "users {a:?} {b:?}"
    );
    require_no_upstream(&gw, &a).await;
    require_no_upstream(&gw, &b).await;

    // The admin password is not a JMAP credential.
    let wrong = Credentials {
        email: a.email.clone(),
        app_password: a.password.clone(),
        ..Default::default()
    };
    let (st, _) = gw.session_problem(&wrong).await;
    assert!(st == 401, "admin password for JMAP: HTTP {st}, want 401");
    gw.close().await;
}
