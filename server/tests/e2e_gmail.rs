//! Port of pkg/gatewaytest/gmail_test.go: Gmail upstreams against the fake
//! Gmail IMAP server, the fake Gmail API and the fake OAuth provider. No Docker
//! needed.

use std::collections::HashMap;
use std::future::Future as _;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use czlmail_gateway::pkg::gatewaytest::{
    self, Client, Credentials, Gateway, TEST_CLIENT_ID, USING_SUBMISSION, split_addr,
};
use czlmail_gateway::pkg::{gmailtest, imaptest, oauthtest};
use czlmail_gateway::service::upstream::{
    ErrorKind, SearchFilter, SendOptions, SyncRequest, Upstream,
};
use serde_json::{Value, json};
use sqlx::Row;
use tokio::io::AsyncWrite;
use tokio::sync::oneshot;

const GMAIL_ACCOUNT: &str = "me@gmail.test";

struct GmailEnv {
    gw: Gateway,
    cred: Credentials,
    provider: Arc<oauthtest::Server>,
    mail: gmailtest::Server,
    api: gmailtest::Api,
}

async fn new_gmail_env() -> GmailEnv {
    new_gmail_env_with(gmailtest::Options {
        hide_draft_flag: true,
        ..Default::default()
    })
    .await
}

/// [`new_gmail_env`] with other fake-server options (account and tokens are
/// filled in).
async fn new_gmail_env_with(mut opts: gmailtest::Options) -> GmailEnv {
    let provider = Arc::new(oauthtest::Server::start().await);
    opts.account = GMAIL_ACCOUNT.into();
    opts.tokens = Some(Arc::clone(&provider) as _);
    let mail = gmailtest::Server::new(opts).await;
    let api = gmailtest::Api::new(Some(Arc::clone(&provider) as _), Some(&mail)).await;
    let gw = gatewaytest::start().await;
    let cred = gw.new_user().await;
    GmailEnv {
        gw,
        cred,
        provider,
        mail,
        api,
    }
}

/// An index mailbox row (the columns the tests read).
#[derive(Clone, Debug, Default)]
struct Mailbox {
    id: String,
    name: String,
    role: String,
    hidden: bool,
    virtual_: bool,
}

/// An index email row (the columns the tests read).
#[derive(Clone, Debug, Default)]
struct Email {
    id: String,
    thread_id: String,
    upstream_id: String,
    upstream_thread_id: String,
    message_id: String,
    flagged: bool,
    draft: bool,
}

fn email_of(r: &sqlx::sqlite::SqliteRow) -> Email {
    let s = |c: &str| {
        r.try_get::<Option<String>, _>(c)
            .unwrap()
            .unwrap_or_default()
    };
    Email {
        id: s("id"),
        thread_id: s("thread_id"),
        upstream_id: s("upstream_id"),
        upstream_thread_id: s("upstream_thread_id"),
        message_id: s("message_id"),
        flagged: r.try_get("flagged").unwrap(),
        draft: r.try_get("draft").unwrap(),
    }
}

impl GmailEnv {
    async fn close(self) {
        self.gw.close().await;
    }

    /// The running upstream of acct.
    fn up(&self, acct: &str) -> Arc<dyn Upstream> {
        let (h, err) = self.gw.app.manager.lookup(acct);
        match h {
            Some(h) => h.upstream,
            None => panic!("lookup {acct}: {err:?}"),
        }
    }

    async fn sync(&self, acct: &str) {
        let (_, r) = self
            .up(acct)
            .sync(SyncRequest {
                full: true,
                ..Default::default()
            })
            .await;
        if let Err(e) = r {
            panic!("sync: {e}");
        }
    }

    /// The index's mailboxes of acct by display key: the label for label
    /// mailboxes, the role otherwise.
    async fn mailboxes(&self, acct: &str) -> HashMap<String, Mailbox> {
        let up = self.up(acct);
        let rows = sqlx::query("SELECT id, name, role, hidden, virtual, label FROM mailboxes")
            .fetch_all(up.index().db())
            .await
            .unwrap();
        let mut out = HashMap::new();
        for r in rows {
            let s = |c: &str| {
                r.try_get::<Option<String>, _>(c)
                    .unwrap()
                    .unwrap_or_default()
            };
            let label = s("label");
            let m = Mailbox {
                id: s("id"),
                name: s("name"),
                role: s("role"),
                hidden: r.try_get("hidden").unwrap(),
                virtual_: r.try_get("virtual").unwrap(),
            };
            let k = if label.is_empty() {
                m.role.clone()
            } else {
                label
            };
            out.insert(k, m);
        }
        out
    }

    /// Finds an indexed email.
    async fn email_by_subject(&self, acct: &str, subject: &str) -> Email {
        let up = self.up(acct);
        let r =
            sqlx::query("SELECT * FROM emails WHERE subject = ? AND orphaned_from = '' LIMIT 1")
                .bind(subject)
                .fetch_optional(up.index().db())
                .await
                .unwrap();
        match r {
            Some(r) => email_of(&r),
            None => panic!("email {subject:?} not indexed"),
        }
    }

    /// The display keys of the visible mailboxes an email is in, sorted.
    async fn places_of(&self, acct: &str, email_id: &str) -> Vec<String> {
        let mbs = self.mailboxes(acct).await;
        let by_id: HashMap<String, String> = mbs
            .iter()
            .filter(|(_, m)| !m.hidden)
            .map(|(k, m)| (m.id.clone(), k.clone()))
            .collect();
        let ids: Vec<String> =
            sqlx::query_scalar("SELECT mailbox_id FROM memberships WHERE email_id = ?")
                .bind(email_id)
                .fetch_all(self.up(acct).index().db())
                .await
                .unwrap();
        let mut out: Vec<String> = ids.iter().filter_map(|id| by_id.get(id).cloned()).collect();
        out.sort();
        out
    }

    async fn place(&self, acct: &str, subject: &str) -> Vec<String> {
        let em = self.email_by_subject(acct, subject).await;
        self.places_of(acct, &em.id).await
    }

    async fn count_subject(&self, acct: &str, subject: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM emails WHERE subject = ?")
            .bind(subject)
            .fetch_one(self.up(acct).index().db())
            .await
            .unwrap()
    }

    async fn client(&self) -> Client {
        self.gw.client(&self.cred).await
    }

    /// Posts one method call (core + mail) and returns the response arguments.
    async fn jmap_call(&self, method: &str, args: Value) -> (String, Value) {
        let r = self
            .client()
            .await
            .request(
                &["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
                vec![(method, args, "c0")],
            )
            .await;
        assert!(!r.is_empty(), "{method}: no response");
        (r[0].name.clone(), r[0].args.clone())
    }

    /// Posts method calls with mail + submission and returns the responses.
    async fn jmap_calls(&self, calls: Vec<(&str, Value, &str)>) -> Vec<(String, Value)> {
        self.client()
            .await
            .request(USING_SUBMISSION, calls)
            .await
            .into_iter()
            .map(|i| (i.name, i.args))
            .collect()
    }

    /// Uploads (body Some) or downloads a blob and returns the status and body.
    async fn blob_http(&self, acct: &str, blob_id: &str, body: Option<&[u8]>) -> (u16, Vec<u8>) {
        let hc = reqwest::Client::new();
        let req = match body {
            Some(b) => hc
                .post(format!("{}/jmap/upload/{acct}/", self.gw.url))
                .header("Content-Type", "application/pdf")
                .body(b.to_vec()),
            None => hc.get(format!(
                "{}/jmap/download/{acct}/{blob_id}/report.pdf",
                self.gw.url
            )),
        };
        let res = req
            .basic_auth(&self.cred.email, Some(&self.cred.app_password))
            .send()
            .await
            .unwrap();
        let st = res.status().as_u16();
        (st, res.bytes().await.unwrap().to_vec())
    }
}

fn want_places(got: &[String], want: &[&str]) {
    let mut want: Vec<String> = want.iter().map(|s| (*s).to_owned()).collect();
    want.sort();
    assert!(got == want, "mailboxes {got:?}, want {want:?}");
}

fn count_grants(p: &oauthtest::Server, grant: &str) -> usize {
    p.requests()
        .iter()
        .filter(|f| f.get("grant_type") == grant)
        .count()
}

fn gm_id(key: &str) -> u64 {
    let s = key.strip_prefix("gm:").unwrap_or(key);
    assert!(
        !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()),
        "bad key {key:?}"
    );
    s.parse().unwrap()
}

fn gm_hex_of(key: &str) -> String {
    format!("{:x}", gm_id(key))
}

fn first_line<'a>(s: &'a str, prefix: &str) -> &'a str {
    s.split('\n').find(|l| l.starts_with(prefix)).unwrap_or("")
}

fn none_proxy() -> Value {
    json!({"proxy": {"mode": "none"}})
}

fn query(u: &str) -> HashMap<String, String> {
    gatewaytest::query_of(&url::Url::parse(u).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gmail_oauth_lifecycle() {
    let e = new_gmail_env().await;
    e.mail
        .must_add(gmailtest::INBOX, &imaptest::sample("hello"), &[]);
    e.gw.use_fake_google(&e.mail, &e.api, &e.provider).await;

    // start: the authorisation URL carries PKCE, offline access, consent and the hint.
    let admin = e.gw.user_admin(&e.cred).await;
    let start = admin
        .must(
            "POST",
            "/api/admin/upstreams/oauth/google/start",
            json!({"email": GMAIL_ACCOUNT, "proxy": {"mode": "none"}}),
        )
        .await;
    let start_url = start["url"].as_str().unwrap().to_owned();
    let q = query(&start_url);
    let redirect = format!("{}/oauth/google/callback", e.gw.url);
    for (k, v) in [
        ("access_type", "offline"),
        ("prompt", "consent"),
        ("login_hint", GMAIL_ACCOUNT),
        ("code_challenge_method", "S256"),
        ("scope", "https://mail.google.com/"),
        ("client_id", TEST_CLIENT_ID),
        ("redirect_uri", redirect.as_str()),
        ("response_type", "code"),
    ] {
        let got = q.get(k).map_or("", String::as_str);
        assert!(got == v, "auth URL {k} = {got:?}, want {v:?}");
    }
    assert!(
        q.get("state").is_some_and(|s| !s.is_empty())
            && q.get("code_challenge").is_some_and(|s| !s.is_empty()),
        "auth URL without state or PKCE: {start_url}"
    );

    // Another session cannot finish this flow, and does not burn the state.
    let other = e.gw.login(&e.cred.email, &e.cred.password).await;
    let r = other.browse(&start_url).await;
    assert!(
        r.get("oauthError").map(String::as_str) == Some("invalid_oauth_state"),
        "callback from another session: {r:?}"
    );
    let r = admin.browse(&start_url).await;
    let acct = r.get("added").cloned().unwrap_or_default();
    assert!(!acct.is_empty(), "callback: {r:?}");
    // The state is single-use.
    let r = admin.browse(&start_url).await;
    assert!(
        r.get("oauthError").map(String::as_str) == Some("invalid_oauth_state"),
        "second use of a state: {r:?}"
    );
    e.gw.wait_upstream(&e.cred, &acct, "ok", Duration::from_secs(30))
        .await;

    let exchanged =
        e.provider.requests().iter().any(|f| {
            f.get("grant_type") == "authorization_code" && !f.get("code_verifier").is_empty()
        });
    assert!(
        exchanged,
        "no authorization_code grant with a PKCE verifier"
    );

    // Session: a Gmail account takes any number of mailboxes per email.
    let s = e.gw.session(&e.cred).await;
    let mc = &s["accounts"][&acct]["accountCapabilities"]["urn:ietf:params:jmap:mail"];
    let v = mc.get("maxMailboxesPerEmail");
    assert!(
        v == Some(&Value::Null),
        "maxMailboxesPerEmail = {v:?}, want null"
    );

    // Adding the same address again and re-authorising keep the accountId.
    let r = e.gw.authorize_oauth(&e.cred, "google", none_proxy()).await;
    assert!(
        r.get("reauthorized") == Some(&acct),
        "same address again: {r:?}, want reauthorized={acct}"
    );
    let r = e.gw.reauthorize_oauth(&e.cred, &acct).await;
    assert!(r.get("reauthorized") == Some(&acct), "reauth: {r:?}");
    e.gw.wait_upstream(&e.cred, &acct, "ok", Duration::from_secs(30))
        .await;

    // A plain IMAP upstream of the same user (the fake with a password).
    let imap_mail = gmailtest::Server::new(gmailtest::Options {
        account: "other@imap.test".into(),
        password: "pw".into(),
        ..Default::default()
    })
    .await;
    imap_mail.must_add(gmailtest::INBOX, &imaptest::sample("imap side"), &[]);
    let (host, port) = split_addr(imap_mail.addr());
    let imap_id = e
        .gw
        .create_upstream(
            &e.cred,
            json!({
                "name": "other", "email": "other@imap.test",
                "imap": {"host": host, "port": port, "tls": "plain", "username": "other@imap.test", "password": "pw"},
                "proxy": {"mode": "none"},
            }),
        )
        .await;
    e.gw.wait_upstream(&e.cred, &imap_id, "ok", Duration::from_secs(30))
        .await;

    // Refresh: an expired access token is refreshed on the next connection.
    let before = count_grants(&e.provider, "refresh_token");
    e.provider.expire_access_tokens();
    e.mail.drop_connections();
    e.sync(&acct).await;
    assert!(
        count_grants(&e.provider, "refresh_token") != before,
        "expired token was not refreshed"
    );

    // The grant is revoked: invalid_grant → authRequired (40110); IMAP carries on.
    e.provider.fail_all("invalid_grant");
    e.provider.expire_access_tokens();
    e.mail.drop_connections();
    let got =
        e.gw.wait_upstream(&e.cred, &acct, "authRequired", Duration::from_secs(30))
            .await;
    assert!(
        got.status.code == Some(40110),
        "authRequired code {:?}",
        got.status.code
    );
    imap_mail.must_add(gmailtest::INBOX, &imaptest::sample("still syncing"), &[]);
    e.sync(&imap_id).await;
    let st = e.gw.get_upstream(&e.cred, &imap_id).await.status.state;
    assert!(
        st == "ok",
        "IMAP upstream is {st} while Gmail needs re-auth"
    );
    e.email_by_subject(&imap_id, "still syncing").await;

    // Re-authorising fixes it, same accountId.
    e.provider.fail_all("");
    let r = e.gw.reauthorize_oauth(&e.cred, &acct).await;
    assert!(
        r.get("reauthorized") == Some(&acct),
        "reauth after invalid_grant: {r:?}"
    );
    e.gw.wait_upstream(&e.cred, &acct, "ok", Duration::from_secs(30))
        .await;

    // Delete revokes the grant.
    admin
        .must(
            "DELETE",
            &format!("/api/admin/upstreams/{acct}"),
            Value::Null,
        )
        .await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while e.provider.revoked().is_empty() {
        assert!(
            Instant::now() < deadline,
            "deleting the upstream did not revoke its token"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let revoked = e.provider.revoked();
    assert!(
        revoked[0].starts_with("rt-"),
        "revoked {revoked:?}, want the refresh token"
    );
    e.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gmail_oauth_errors() {
    let e = new_gmail_env().await;
    let admin = e.gw.user_admin(&e.cred).await;
    // No app yet.
    let (code, _) = admin
        .call("POST", "/api/admin/upstreams/oauth/google/start", json!({}))
        .await;
    assert!(code == 40934, "start without an app: {code}");
    let (code, _) = admin
        .call("POST", "/api/admin/upstreams/oauth/nope/start", json!({}))
        .await;
    assert!(code == 40432, "unknown provider: {code}");
    // Only site admins see the app settings.
    let (code, _) = admin
        .call("GET", "/api/admin/oauth-apps", Value::Null)
        .await;
    assert!(code == 40301, "oauth-apps as a user: {code}");
    e.gw.use_fake_google(&e.mail, &e.api, &e.provider).await;
    let apps =
        e.gw.owner()
            .await
            .must("GET", "/api/admin/oauth-apps", Value::Null)
            .await;
    let google = apps
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["provider"] == "google");
    assert!(
        google.is_some_and(|a| a["configured"] == true
            && a["hasSecret"] == true
            && a["redirectUri"] == format!("{}/oauth/google/callback", e.gw.url)),
        "oauth-apps: {apps}"
    );
    // The user refuses on Google's page.
    let start = admin
        .must(
            "POST",
            "/api/admin/upstreams/oauth/google/start",
            none_proxy(),
        )
        .await;
    let state = query(start["url"].as_str().unwrap())
        .get("state")
        .cloned()
        .unwrap_or_default();
    let r = admin
        .browse(&format!(
            "{}/oauth/google/callback?error=access_denied&state={state}",
            e.gw.url
        ))
        .await;
    assert!(
        r.get("oauthError").map(String::as_str) == Some("oauth_denied"),
        "denied: {r:?}"
    );
    // The code exchange fails.
    e.provider.fail_next("invalid_grant");
    let r = e.gw.authorize_oauth(&e.cred, "google", none_proxy()).await;
    assert!(
        r.get("oauthError").map(String::as_str) == Some("oauth_exchange_failed")
            && r.get("code").map(String::as_str) == Some("50230"),
        "failed exchange: {r:?}"
    );
    e.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gmail_labels_and_writes() {
    let e = new_gmail_env().await;
    let m = &e.mail;
    m.create_label("Work Projects");
    m.must_add(gmailtest::INBOX, &imaptest::sample("in inbox"), &[]);
    m.must_add("Work Projects", &imaptest::sample("labelled"), &[]);
    let (archived, _) = m.must_add(gmailtest::ALL_MAIL, &imaptest::sample("archived"), &[]);
    m.must_add(gmailtest::TRASH, &imaptest::sample("trashed"), &[]);
    m.must_add(gmailtest::SPAM, &imaptest::sample("spam"), &[]);
    m.must_add(
        gmailtest::DRAFTS,
        &imaptest::sample("a draft"),
        &[r"\Draft"],
    );
    let (starred, _) = m.must_add(
        gmailtest::INBOX,
        &imaptest::sample("starred"),
        &[r"\Flagged"],
    );
    m.set_labels(&starred, &[gmailtest::LABEL_IMPORTANT], &[]);
    let acct =
        e.gw.add_gmail_upstream(&e.cred, m, &e.api, &e.provider)
            .await;

    let mbs = e.mailboxes(&acct).await;
    let all = mbs.get("all").cloned().unwrap_or_default();
    assert!(all.hidden && !all.virtual_, "All Mail row: {all:?}");
    for k in [r"\Inbox", r"\Sent", r"\Draft", "Work Projects", "archive"] {
        assert!(
            mbs.get(k).is_some_and(|m| m.virtual_),
            "mailbox {k:?} missing or not virtual: {:?}",
            mbs.get(k)
        );
    }
    for k in [r"\Important", r"\Starred", "flagged", "important"] {
        assert!(!mbs.contains_key(k), "hidden label {k:?} has a mailbox");
    }
    // The admin's mailbox card counts the labels, not the hidden All Mail.
    let visible = mbs.values().filter(|mb| !mb.hidden).count();
    let views =
        e.gw.user_admin(&e.cred)
            .await
            .must("GET", "/api/admin/upstreams", Value::Null)
            .await;
    let vs = views.as_array().unwrap();
    assert!(
        vs.len() == 1
            && vs[0]["id"] == acct.as_str()
            && vs[0]["mailboxes"].as_u64() == Some(visible as u64),
        "upstream mailboxes = {views}, want {visible}"
    );
    let drafts_role = mbs
        .get(r"\Draft")
        .map(|m| m.role.clone())
        .unwrap_or_default();
    assert!(
        mbs["archive"].name == "[Gmail]/Archive"
            && !(mbs.get("drafts").is_some_and(|m| !m.id.is_empty()) && drafts_role != "drafts"),
        "archive {:?}, drafts role {drafts_role:?}",
        mbs["archive"].name
    );
    want_places(&e.place(&acct, "in inbox").await, &[r"\Inbox"]);
    want_places(&e.place(&acct, "labelled").await, &["Work Projects"]);
    want_places(&e.place(&acct, "archived").await, &["archive"]);
    want_places(&e.place(&acct, "trashed").await, &["trash"]);
    want_places(&e.place(&acct, "spam").await, &["junk"]);
    want_places(&e.place(&acct, "a draft").await, &[r"\Draft"]);
    want_places(&e.place(&acct, "starred").await, &[r"\Inbox"]);
    let em = e.email_by_subject(&acct, "starred").await;
    assert!(
        em.flagged && em.upstream_id.starts_with("gm:") && em.upstream_thread_id.starts_with("gm:"),
        "starred email: flagged {}, ids {:?} {:?}",
        em.flagged,
        em.upstream_id,
        em.upstream_thread_id
    );

    let g = e.up(&acct);
    let ms = g.as_mailbox_setter().expect("Gmail is a MailboxSetter");
    let inbox = e.email_by_subject(&acct, "in inbox").await;
    let ids = std::slice::from_ref(&inbox.id);
    let id_of = |k: &str| vec![mbs[k].id.clone()];

    // Add a label with a space: one label "Work Projects", not two (trap 2).
    ms.set_mailboxes(ids, &id_of("Work Projects"), &[])
        .await
        .unwrap();
    let gm = m.by_gm_msg_id(gm_id(&inbox.upstream_id)).unwrap();
    let l = m.labels_of(&gm);
    assert!(
        l.iter().any(|x| x == "Work Projects") && !l.iter().any(|x| x == "Work"),
        "labels after add: {l:?}"
    );
    want_places(
        &e.place(&acct, "in inbox").await,
        &[r"\Inbox", "Work Projects"],
    );

    // Archive = only \Inbox goes.
    ms.set_mailboxes(ids, &id_of("archive"), &id_of(r"\Inbox"))
        .await
        .unwrap();
    let l = m.labels_of(&gm);
    assert!(
        !l.iter().any(|x| x == gmailtest::LABEL_INBOX) && l.iter().any(|x| x == "Work Projects"),
        "labels after archive: {l:?}"
    );
    want_places(&e.place(&acct, "in inbox").await, &["Work Projects"]);

    // Move to Trash and back: the labels come back, the id stays.
    g.move_emails(ids, &mbs["trash"].id).await.unwrap();
    let l = m.labels_of(&gm);
    assert!(
        l.iter().any(|x| x == gmailtest::LABEL_TRASH),
        "not trashed: {l:?}"
    );
    want_places(&e.place(&acct, "in inbox").await, &["trash"]);
    ms.set_mailboxes(ids, &[], &id_of("trash")).await.unwrap();
    let l = m.labels_of(&gm);
    assert!(
        !l.iter().any(|x| x == gmailtest::LABEL_TRASH) && l.iter().any(|x| x == "Work Projects"),
        "labels after untrash: {l:?}"
    );
    let got = e.email_by_subject(&acct, "in inbox").await;
    assert!(
        got.id == inbox.id,
        "untrash changed the id: {} → {}",
        inbox.id,
        got.id
    );
    want_places(&e.place(&acct, "in inbox").await, &["Work Projects"]);

    // Move = exactly one mailbox.
    g.move_emails(ids, &mbs[r"\Inbox"].id).await.unwrap();
    want_places(&e.place(&acct, "in inbox").await, &[r"\Inbox"]);

    // Spam → "not spam" lands in the inbox.
    let sp = e.email_by_subject(&acct, "spam").await;
    ms.set_mailboxes(std::slice::from_ref(&sp.id), &[], &id_of("junk"))
        .await
        .unwrap();
    want_places(&e.place(&acct, "spam").await, &[r"\Inbox"]);

    // Labels changed in Gmail's web UI arrive with the next sync, with new labels.
    m.set_labels(&archived, &["Later"], &[]);
    e.sync(&acct).await;
    want_places(&e.place(&acct, "archived").await, &["Later"]);
    m.set_labels(&archived, &[], &["Later"]);
    e.sync(&acct).await;
    want_places(&e.place(&acct, "archived").await, &["archive"]);

    // Destroy: into Trash, then expunged; gone from Gmail.
    let tr = e.email_by_subject(&acct, "archived").await;
    g.destroy(std::slice::from_ref(&tr.id)).await.unwrap();
    assert!(
        m.by_gm_msg_id(gm_id(&tr.upstream_id)).is_none(),
        "destroyed message still in Gmail"
    );
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM emails WHERE id = ?")
        .bind(&tr.id)
        .fetch_one(g.index().db())
        .await
        .unwrap();
    assert!(n == 0, "destroyed email still indexed");

    // Label mailboxes: create, rename, delete (its mail goes to Archive).
    let (id, _) = g.create_mailbox("", "Receipts").await.unwrap();
    ms.set_mailboxes(ids, std::slice::from_ref(&id), &id_of(r"\Inbox"))
        .await
        .unwrap();
    g.rename_mailbox(&id, "", "Bills").await.unwrap();
    let l = m.labels_of(&gm);
    assert!(l.iter().any(|x| x == "Bills"), "labels after rename: {l:?}");
    want_places(&e.place(&acct, "in inbox").await, &["Bills"]);
    g.delete_mailbox(&id).await.unwrap();
    want_places(&e.place(&acct, "in inbox").await, &["archive"]);
    match g.delete_mailbox(&mbs[r"\Inbox"].id).await {
        Err(err) if err.is_kind(ErrorKind::Rejected) => {}
        r => panic!("deleting INBOX: {r:?}"),
    }
    e.close().await;
}

// Trap 1 and 3: APPEND to Drafts answers with a Drafts UID; the message must be
// found in All Mail by X-GM-MSGID, and \Draft (label) is the \Drafts folder.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gmail_append_draft() {
    let e = new_gmail_env().await;
    e.mail
        .must_add(gmailtest::INBOX, &imaptest::sample("first in inbox"), &[]);
    let acct =
        e.gw.add_gmail_upstream(&e.cred, &e.mail, &e.api, &e.provider)
            .await;
    let g = e.up(&acct);
    let mbs = e.mailboxes(&acct).await;

    let raw = imaptest::sample("my draft");
    let id = match g
        .append(
            &mbs[r"\Draft"].id,
            &raw,
            &["$draft".into(), "$seen".into()],
            None,
        )
        .await
    {
        Ok((id, _)) if !id.is_empty() => id,
        r => panic!("append: {r:?}"),
    };
    let em = e.email_by_subject(&acct, "my draft").await;
    assert!(
        em.id == id && em.draft,
        "appended email {em:?}, want id {id} with $draft"
    );
    want_places(&e.places_of(&acct, &id).await, &[r"\Draft"]);
    let mut buf: Vec<u8> = Vec::new();
    let r = g.fetch_raw(&id, &mut buf).await;
    let s = String::from_utf8_lossy(&buf);
    assert!(
        r.is_ok() && s.contains("Subject: my draft"),
        "FetchRaw of the draft: {r:?} {:?}",
        first_line(&s, "Subject:")
    );
    // A sync finds nothing new: the draft was indexed once, at its All Mail UID.
    e.sync(&acct).await;
    let n = e.count_subject(&acct, "my draft").await;
    assert!(n == 1, "draft indexed {n} times");
    e.close().await;
}

/// Holds the connection streaming into it until released.
struct BlockingWriter {
    started: Option<oneshot::Sender<()>>,
    release: oneshot::Receiver<()>,
    released: bool,
}

impl AsyncWrite for BlockingWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(s) = self.started.take() {
            let _ = s.send(());
        }
        if !self.released {
            match Pin::new(&mut self.release).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(_) => self.released = true,
            }
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A read of email_id held by a stalled writer; [`Held::release`] lets it finish.
struct Held {
    release: oneshot::Sender<()>,
    done: tokio::task::JoinHandle<Result<(), String>>,
}

impl Held {
    async fn start(g: &Arc<dyn Upstream>, email_id: &str) -> Held {
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let (g, id) = (Arc::clone(g), email_id.to_owned());
        let done = tokio::spawn(async move {
            let mut bw = BlockingWriter {
                started: Some(started_tx),
                release: release_rx,
                released: false,
            };
            g.fetch_raw(&id, &mut bw).await.map_err(|e| e.to_string())
        });
        let _ = started_rx.await;
        Held {
            release: release_tx,
            done,
        }
    }

    async fn release(self) {
        let _ = self.release.send(());
        self.done.await.unwrap().unwrap();
    }
}

// A draft is read right after it was appended, on a pooled connection that had
// All Mail selected from before the APPEND (made on the other connection): the
// session has not seen the new UID, and Gmail answers the UID FETCH with nothing
// until a NOOP. This was "message gone from the server" when sending right
// after saving.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gmail_fetch_draft_on_stale_connection() {
    let e = new_gmail_env_with(gmailtest::Options {
        hide_draft_flag: true,
        lazy_exists: true,
        ..Default::default()
    })
    .await;
    e.mail
        .must_add(gmailtest::INBOX, &imaptest::sample("first"), &[]);
    e.mail
        .must_add(gmailtest::INBOX, &imaptest::sample("second"), &[]);
    let acct =
        e.gw.add_gmail_upstream(&e.cred, &e.mail, &e.api, &e.provider)
            .await;
    let g = e.up(&acct);
    let first = e.email_by_subject(&acct, "first").await.id;
    let second = e.email_by_subject(&acct, "second").await.id;

    // Both work connections end up idle with All Mail selected: A is held by a
    // stalled read while B serves another one.
    let held = Held::start(&g, &first).await;
    g.fetch_raw(&second, &mut tokio::io::sink()).await.unwrap();
    held.release().await;
    // One connection appends; while it is held, the read gets the other one,
    // whose last command was before the APPEND.
    let drafts = e.mailboxes(&acct).await[r"\Draft"].id.clone();
    let (id, _) = g
        .append(
            &drafts,
            &imaptest::sample("fresh draft"),
            &["$draft".into(), "$seen".into()],
            None,
        )
        .await
        .unwrap();
    let held = Held::start(&g, &first).await;

    let mut buf: Vec<u8> = Vec::new();
    let r = g.fetch_raw(&id, &mut buf).await;
    let s = String::from_utf8_lossy(&buf);
    assert!(
        r.is_ok() && s.contains("Subject: fresh draft"),
        "FetchRaw of the fresh draft: {r:?} {:?}",
        first_line(&s, "Subject:")
    );
    held.release().await;
    e.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gmail_search_send_and_identities() {
    let e = new_gmail_env().await;
    e.mail.must_add(
        gmailtest::INBOX,
        &imaptest::sample_from("ann@example.test", GMAIL_ACCOUNT, "quarterly report"),
        &[],
    );
    e.mail.must_add(
        gmailtest::INBOX,
        &imaptest::sample_from("bob@example.test", GMAIL_ACCOUNT, "lunch"),
        &[],
    );
    let acct =
        e.gw.add_gmail_upstream(&e.cred, &e.mail, &e.api, &e.provider)
            .await;
    let g = e.up(&acct);
    let ts = g.as_text_searcher().expect("Gmail is a TextSearcher");

    // X-GM-RAW search.
    let ids = ts
        .search_text(&SearchFilter {
            from: "ann@example.test".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let report = e.email_by_subject(&acct, "quarterly report").await;
    assert!(
        ids == vec![report.id.clone()],
        "search from:ann = {ids:?}, want [{}]",
        report.id
    );
    let ids = ts
        .search_text(&SearchFilter {
            subject: "lunch".into(),
            ..Default::default()
        })
        .await
        .unwrap_or_default();
    assert!(ids.len() == 1, "search subject:lunch = {ids:?}");

    // Send a draft that answers the report: the sent message takes the draft's id.
    let mbs = e.mailboxes(&acct).await;
    let raw = format!(
        "From: {GMAIL_ACCOUNT}\r\nTo: ann@example.test\r\nSubject: Re: quarterly report\r\n\
         In-Reply-To: <{}>\r\nMessage-ID: <reply-1@gmail.test>\r\n\r\nThanks!\r\n",
        report.message_id
    )
    .into_bytes();
    let (draft_id, _) = g
        .append(&mbs[r"\Draft"].id, &raw, &["$draft".into()], None)
        .await
        .unwrap();
    let sender = g.as_message_sender().expect("Gmail is a MessageSender");
    let res = sender
        .send_message(
            &raw,
            &SendOptions {
                draft_email_id: draft_id.clone(),
                in_reply_to_email_id: report.id.clone(),
            },
        )
        .await
        .unwrap();
    assert!(
        res.email_id == draft_id,
        "sent email id {}, want the draft's {draft_id}",
        res.email_id
    );
    let sent = e.api.sent_messages();
    let want_thread = gm_hex_of(&report.upstream_thread_id);
    assert!(
        sent.len() == 1 && sent[0].thread_id == want_thread,
        "sent {sent:?}, want threadId of the report {want_thread}"
    );
    want_places(&e.places_of(&acct, &draft_id).await, &[r"\Sent"]);
    let r = sqlx::query("SELECT * FROM emails WHERE id = ?")
        .bind(&draft_id)
        .fetch_one(g.index().db())
        .await
        .unwrap();
    let em = email_of(&r);
    assert!(
        !em.draft && em.upstream_id.starts_with("gm:") && em.thread_id == res.thread_id,
        "sent email row: draft {}, key {:?}, thread {}/{}",
        em.draft,
        em.upstream_id,
        em.thread_id,
        res.thread_id
    );
    assert!(
        e.mail.by_gm_msg_id(gm_id(&em.upstream_id)).is_some(),
        "the email does not point at the sent message"
    );
    e.sync(&acct).await;
    let n = e.count_subject(&acct, "Re: quarterly report").await;
    assert!(
        n == 1,
        "after sync, {n} emails for the sent message (draft deleted, sent indexed once)"
    );

    // A failed send is a classified error.
    e.api.fail_next_send(429, "rateLimitExceeded");
    match sender.send_message(&raw, &SendOptions::default()).await {
        Err(err) if err.is_kind(ErrorKind::Throttled) => {}
        r => panic!("rate-limited send: {r:?}"),
    }

    // Identities from sendAs: verified ones only, never deletable.
    e.api.set_send_as(vec![
        gmailtest::SendAs {
            send_as_email: GMAIL_ACCOUNT.into(),
            display_name: "Me".into(),
            is_primary: true,
            is_default: true,
            ..Default::default()
        },
        gmailtest::SendAs {
            send_as_email: "Alias@Example.test".into(),
            display_name: "Alias".into(),
            reply_to_address: "r@example.test".into(),
            signature: "<b>sig</b>".into(),
            verification_status: "accepted".into(),
            ..Default::default()
        },
        gmailtest::SendAs {
            send_as_email: "pending@example.test".into(),
            verification_status: "pending".into(),
            ..Default::default()
        },
    ]);
    let is = g.as_identity_source().expect("Gmail is an IdentitySource");
    let list = is.identities().await.unwrap();
    assert!(
        list.len() == 2
            && list[1].email == "alias@example.test"
            && list[1].reply_to == "r@example.test"
            && list[1].html_signature == "<b>sig</b>"
            && !list[0].may_delete
            && !list[1].may_delete,
        "identities: {list:?}"
    );
    assert!(
        list[0].id != list[1].id && list[0].id.starts_with('i'),
        "identity ids: {} {}",
        list[0].id,
        list[1].id
    );
    // Cached: a change within six hours is not seen.
    e.api.set_send_as(vec![gmailtest::SendAs {
        send_as_email: GMAIL_ACCOUNT.into(),
        is_primary: true,
        ..Default::default()
    }]);
    let again = is.identities().await.unwrap_or_default();
    assert!(again.len() == 2, "identities not cached: {again:?}");
    e.close().await;
}

// Through JMAP: All Mail is not a mailbox, labels are, an email can be in
// several, and text search runs once on Gmail.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gmail_jmap() {
    let e = new_gmail_env().await;
    e.mail.create_label("Work Projects");
    e.mail
        .must_add(gmailtest::INBOX, &imaptest::sample("quarterly report"), &[]);
    e.mail
        .must_add(gmailtest::ALL_MAIL, &imaptest::sample("filed away"), &[]);
    let acct =
        e.gw.add_gmail_upstream(&e.cred, &e.mail, &e.api, &e.provider)
            .await;

    let (_, res) = e.jmap_call("Mailbox/get", json!({"accountId": acct})).await;
    let mut by_name: HashMap<String, Value> = HashMap::new();
    for m in res["list"].as_array().unwrap() {
        assert!(m["role"] != "all", "All Mail is listed: {m}");
        by_name.insert(m["name"].as_str().unwrap().to_owned(), m.clone());
    }
    let (inbox, work, archive) = (
        by_name.get("INBOX"),
        by_name.get("Work Projects"),
        by_name.get("Archive"),
    );
    assert!(
        inbox.is_some()
            && work.is_some()
            && archive.is_some_and(|a| a["role"] == "archive" && a["totalEmails"] == 1),
        "mailboxes {by_name:?}"
    );
    let (inbox, work, archive) = (inbox.unwrap(), work.unwrap(), archive.unwrap());
    let r = &archive["myRights"];
    assert!(
        r["mayRename"] == false && r["mayDelete"] == false,
        "Archive rights {r}"
    );
    let inbox_id = inbox["id"].as_str().unwrap();
    let work_id = work["id"].as_str().unwrap();

    let (_, res) = e
        .jmap_call(
            "Email/query",
            json!({"accountId": acct, "filter": {"text": "quarterly"}}),
        )
        .await;
    let ids = res["ids"].as_array().cloned().unwrap_or_default();
    assert!(ids.len() == 1, "text search: {res}");
    let id = ids[0].as_str().unwrap().to_owned();

    let (_, res) = e
        .jmap_call(
            "Email/set",
            json!({"accountId": acct, "update": {&id: {format!("mailboxIds/{work_id}"): true}}}),
        )
        .await;
    assert!(res["updated"].get(&id).is_some(), "add label: {res}");
    let mailbox_ids = || async {
        let (_, r) = e
            .jmap_call(
                "Email/get",
                json!({"accountId": acct, "ids": [&id], "properties": ["mailboxIds"]}),
            )
            .await;
        r["list"][0]["mailboxIds"].as_object().cloned().unwrap()
    };
    let got = mailbox_ids().await;
    assert!(
        got.len() == 2
            && got.get(inbox_id) == Some(&json!(true))
            && got.get(work_id) == Some(&json!(true)),
        "mailboxIds {got:?}, want Inbox + Work Projects"
    );
    let (_, res) = e
        .jmap_call(
            "Email/set",
            json!({"accountId": acct, "update": {&id: {format!("mailboxIds/{inbox_id}"): null}}}),
        )
        .await;
    let got = mailbox_ids().await;
    assert!(
        got.len() == 1 && got.get(work_id) == Some(&json!(true)),
        "after leaving Inbox: {got:?} ({res})"
    );
    let em = e.email_by_subject(&acct, "quarterly report").await;
    let gm = e.mail.by_gm_msg_id(gm_id(&em.upstream_id)).unwrap();
    let l = e.mail.labels_of(&gm);
    assert!(
        !l.iter().any(|x| x == gmailtest::LABEL_INBOX) && l.iter().any(|x| x == "Work Projects"),
        "Gmail labels {l:?}"
    );
    e.close().await;
}

// czlmail's send flow on Gmail: a draft created over JMAP is submitted with
// onSuccessUpdateEmail (Drafts → Sent); the Gmail API sends it, the draft's id
// stays, and the identities come from sendAs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gmail_jmap_send() {
    let e = new_gmail_env().await;
    let acct =
        e.gw.add_gmail_upstream(&e.cred, &e.mail, &e.api, &e.provider)
            .await;
    e.api.set_send_as(vec![
        gmailtest::SendAs {
            send_as_email: GMAIL_ACCOUNT.into(),
            display_name: "Me".into(),
            is_primary: true,
            is_default: true,
            ..Default::default()
        },
        gmailtest::SendAs {
            send_as_email: "alias@example.test".into(),
            display_name: "Alias".into(),
            verification_status: "accepted".into(),
            ..Default::default()
        },
    ]);
    let mbs = e.mailboxes(&acct).await;
    let (drafts, sent) = (mbs[r"\Draft"].id.clone(), mbs[r"\Sent"].id.clone());

    let r = e
        .jmap_calls(vec![("Identity/get", json!({"accountId": acct}), "0")])
        .await;
    let mut identity_id = String::new();
    let mut emails: Vec<String> = Vec::new();
    for m in r[0].1["list"].as_array().cloned().unwrap_or_default() {
        emails.push(m["email"].as_str().unwrap().to_owned());
        if m["email"] == GMAIL_ACCOUNT {
            identity_id = m["id"].as_str().unwrap().to_owned();
            assert!(m["mayDelete"] == false, "Gmail identity deletable: {m}");
        }
    }
    emails.sort();
    assert!(
        !identity_id.is_empty() && emails == ["alias@example.test", GMAIL_ACCOUNT],
        "identities {:?}",
        r[0]
    );

    let r = e
        .jmap_calls(vec![(
            "Email/set",
            json!({"accountId": acct, "create": {"d": {
                "mailboxIds": {&drafts: true}, "keywords": {"$draft": true, "$seen": true},
                "from": [{"email": GMAIL_ACCOUNT}], "to": [{"email": "ann@example.test"}],
                "subject": "hello from jmap", "textBody": [{"partId": "1", "type": "text/plain"}],
                "bodyValues": {"1": {"value": "Hi Ann"}},
            }}}),
            "0",
        )])
        .await;
    let created = &r[0].1["created"]["d"];
    assert!(!created.is_null(), "draft not created: {:?}", r[0]);
    let draft_id = created["id"].as_str().unwrap().to_owned();

    let r = e
        .jmap_calls(vec![(
            "EmailSubmission/set",
            json!({
                "accountId": acct,
                "create": {"s": {"identityId": identity_id, "emailId": draft_id}},
                "onSuccessUpdateEmail": {"#s": {
                    "keywords/$draft": null, format!("mailboxIds/{drafts}"): null, format!("mailboxIds/{sent}"): true,
                }},
            }),
            "0",
        )])
        .await;
    assert!(!r[0].1["created"]["s"].is_null(), "submission: {r:?}");
    let got = e.api.sent_messages();
    assert!(
        got.len() == 1 && String::from_utf8_lossy(&got[0].raw).contains("hello from jmap"),
        "Gmail API got {} messages",
        got.len()
    );
    let r = e
        .jmap_calls(vec![(
            "Email/get",
            json!({"accountId": acct, "ids": [&draft_id], "properties": ["mailboxIds", "keywords"]}),
            "0",
        )])
        .await;
    let list = r[0].1["list"].as_array().cloned().unwrap_or_default();
    assert!(
        list.len() == 1,
        "sent email under the draft's id: {:?}",
        r[0]
    );
    let mb = list[0]["mailboxIds"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    assert!(
        mb.len() == 1 && mb.get(&sent) == Some(&json!(true)),
        "mailboxIds {mb:?}, want Sent only"
    );
    let kw = &list[0]["keywords"];
    assert!(kw.get("$draft").is_none_or(Value::is_null), "keywords {kw}");
    e.sync(&acct).await;
    let n = e.count_subject(&acct, "hello from jmap").await;
    assert!(n == 1, "{n} emails for the sent message");
    e.close().await;
}

// Identities of a provider are per account: two gateway users connecting the
// same Gmail address both get them (ids are unique in the database), and an
// address listed twice by sendAs (differing in case) is one identity.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gmail_identities_per_account() {
    let e = new_gmail_env().await;
    e.api.set_send_as(vec![
        gmailtest::SendAs {
            send_as_email: GMAIL_ACCOUNT.into(),
            display_name: "Me".into(),
            is_primary: true,
            is_default: true,
            ..Default::default()
        },
        gmailtest::SendAs {
            send_as_email: "Alias@Example.test".into(),
            verification_status: "accepted".into(),
            ..Default::default()
        },
        gmailtest::SendAs {
            send_as_email: "alias@example.test".into(),
            verification_status: "accepted".into(),
            ..Default::default()
        },
    ]);
    let acct1 =
        e.gw.add_gmail_upstream(&e.cred, &e.mail, &e.api, &e.provider)
            .await;
    let other = e.gw.new_user().await;
    let acct2 =
        e.gw.add_gmail_upstream(&other, &e.mail, &e.api, &e.provider)
            .await;

    let ids = |cred: Credentials, acct: String| {
        let gw = &e.gw;
        async move {
            let r = gw
                .client(&cred)
                .await
                .request(
                    USING_SUBMISSION,
                    vec![("Identity/get", json!({"accountId": acct}), "0")],
                )
                .await;
            assert!(
                r[0].name == "Identity/get",
                "Identity/get for {acct}: {:?}",
                r[0]
            );
            let mut out: Vec<String> = r[0].args["list"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| {
                    format!(
                        "{} {}",
                        m["email"].as_str().unwrap(),
                        m["id"].as_str().unwrap()
                    )
                })
                .collect();
            out.sort();
            out
        }
    };
    let a = ids(e.cred.clone(), acct1.clone()).await;
    let b = ids(other.clone(), acct2.clone()).await;
    assert!(
        a.len() == 2 && b.len() == 2,
        "identities {a:?} / {b:?}, want the primary and one alias each"
    );
    for (x, y) in a.iter().zip(&b) {
        assert!(x != y, "two accounts share identity {x}");
    }
    // Stable across reads.
    let again = ids(e.cred.clone(), acct1.clone()).await;
    assert!(again == a, "identity ids changed: {a:?} → {again:?}");
    e.close().await;
}

// gateway#2: Gmail leaves the primary sendAs displayName empty unless the user
// set one; the name comes from the account's own From headers instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gmail_identity_name_from_sent_mail() {
    let e = new_gmail_env().await;
    e.mail.must_add(
        gmailtest::SENT_MAIL,
        &imaptest::sample_from(
            &format!("Test User <{GMAIL_ACCOUNT}>"),
            "ann@example.test",
            "hello ann",
        ),
        &[],
    );
    e.mail.must_add(
        gmailtest::INBOX,
        &imaptest::sample_from("ann@example.test", GMAIL_ACCOUNT, "hi back"),
        &[],
    );
    let acct =
        e.gw.add_gmail_upstream(&e.cred, &e.mail, &e.api, &e.provider)
            .await;
    let list = e
        .up(&acct)
        .as_identity_source()
        .expect("Gmail is an IdentitySource")
        .identities()
        .await
        .unwrap();
    assert!(
        list.len() == 1 && list[0].name == "Test User",
        "identities {list:?}, want the name from Sent"
    );
    e.close().await;
}

fn pdf_bytes() -> Vec<u8> {
    format!(
        "%PDF-1.4\n% fake report for the gateway test\n{}\n%%EOF\n",
        "0123456789".repeat(40)
    )
    .into_bytes()
}

/// Text + html alternatives and a PDF attachment.
fn multipart_sample(subject: &str) -> Vec<u8> {
    let now = chrono::Utc::now();
    let mut b = format!(
        "From: Alice <alice@example.test>\r\nTo: bob@example.test\r\nSubject: {subject}\r\n\
         Date: {}\r\nMessage-ID: <{}.mp@imaptest.invalid>\r\nList-Unsubscribe: <https://example.test/unsub>\r\n",
        now.format("%a, %d %b %Y %H:%M:%S %z"),
        now.timestamp_nanos_opt().unwrap_or_default()
    );
    b.push_str("MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n");
    b.push_str("--outer\r\nContent-Type: multipart/alternative; boundary=\"inner\"\r\n\r\n");
    b.push_str("--inner\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n");
    b.push_str("Hello Bob, the quarterly numbers are attached. Caf=C3=A9 tomorrow?\r\n");
    b.push_str("--inner\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Hello Bob, the <b>quarterly</b> numbers are attached.</p>\r\n");
    b.push_str("--inner--\r\n");
    b.push_str("--outer\r\nContent-Type: application/pdf; name=\"report.pdf\"\r\nContent-Disposition: attachment; filename=\"report.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n");
    let enc = STANDARD.encode(pdf_bytes());
    let mut rest = enc.as_str();
    while rest.len() > 76 {
        b.push_str(&rest[..76]);
        b.push_str("\r\n");
        rest = &rest[76..];
    }
    b.push_str(rest);
    b.push_str("\r\n--outer--\r\n");
    b.into_bytes()
}

// A client saving a draft as create-new + destroy-old may keep referencing the
// first draft's attachment blob (p<emailId>.<part>) after that draft is gone:
// within the grace period it still resolves from the cache.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gmail_deleted_draft_part_blob() {
    let e = new_gmail_env().await;
    e.mail
        .must_add(gmailtest::INBOX, &multipart_sample("received report"), &[]);
    let acct =
        e.gw.add_gmail_upstream(&e.cred, &e.mail, &e.api, &e.provider)
            .await;
    let inbox_id = e.email_by_subject(&acct, "received report").await.id;
    let drafts = e.mailboxes(&acct).await[r"\Draft"].id.clone();
    let pdf = pdf_bytes();

    let (st, b) = e.blob_http(&acct, "", Some(&pdf)).await;
    let up: Value = serde_json::from_slice(&b).unwrap_or_default();
    let blob_id = up["blobId"].as_str().unwrap_or_default().to_owned();
    assert!(
        st == 200 && !blob_id.is_empty(),
        "upload {st} {}",
        String::from_utf8_lossy(&b)
    );
    let draft = |blob_id: &str| {
        json!({
            "mailboxIds": {&drafts: true}, "keywords": {"$draft": true, "$seen": true},
            "from": [{"email": GMAIL_ACCOUNT}], "subject": "report draft",
            "textBody": [{"partId": "1", "type": "text/plain"}],
            "bodyValues": {"1": {"value": "see attached"}},
            "attachments": [{"blobId": blob_id, "type": "application/pdf", "name": "report.pdf"}],
        })
    };
    let save = |blob_id: String, destroy: Option<String>| {
        let mut args = json!({"accountId": acct, "create": {"d": draft(&blob_id)}});
        if let Some(d) = destroy {
            args["destroy"] = json!([d]);
        }
        let e = &e;
        async move {
            let (_, res) = e.jmap_call("Email/set", args).await;
            let id = res["created"]["d"]["id"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            (id, res)
        }
    };

    let (first, res) = save(blob_id, None).await;
    assert!(!first.is_empty(), "first draft: {res}");
    let (_, res) = e
        .jmap_call(
            "Email/get",
            json!({"accountId": acct, "ids": [&first], "properties": ["attachments"]}),
        )
        .await;
    let part = res["list"][0]["attachments"][0]["blobId"]
        .as_str()
        .unwrap()
        .to_owned();

    // Second save: built from the first draft's part, which is destroyed.
    let (second, res) = save(part.clone(), Some(first)).await;
    assert!(
        !second.is_empty() && res["destroyed"].as_array().map(Vec::len) == Some(1),
        "second draft: {res}"
    );
    // Third save still names the first draft's part.
    let (third, res) = save(part.clone(), Some(second)).await;
    assert!(
        !third.is_empty(),
        "third draft from the deleted draft's part: {res}"
    );
    let (st, b) = e.blob_http(&acct, &part, None).await;
    assert!(
        st == 200 && b == pdf,
        "download of the deleted draft's part: {st} {:?}",
        String::from_utf8_lossy(&b)
    );
    // Only drafts are kept: a received email's part goes with it, cached or not.
    let (_, res) = e
        .jmap_call(
            "Email/get",
            json!({"accountId": acct, "ids": [&inbox_id], "properties": ["attachments"]}),
        )
        .await;
    let inbox_part = res["list"][0]["attachments"][0]["blobId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, _) = e.blob_http(&acct, &inbox_part, None).await;
    assert!(st == 200, "download of the received part: {st}");
    let (_, res) = e
        .jmap_call(
            "Email/set",
            json!({"accountId": acct, "destroy": [&inbox_id]}),
        )
        .await;
    assert!(
        res["destroyed"].as_array().map(Vec::len) == Some(1),
        "destroy: {res}"
    );
    let (st, _) = e.blob_http(&acct, &inbox_part, None).await;
    assert!(
        st == 404,
        "part of a destroyed received email: {st}, want 404"
    );
    e.close().await;
}
