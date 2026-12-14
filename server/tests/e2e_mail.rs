//! Port of pkg/gatewaytest/mail_test.go: czlmail's reads and writes against a
//! Dovecot upstream, external changes, mailboxes, import and push. Needs
//! docker-compose.test.yml.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{Local, SecondsFormat, TimeDelta};
use czlmail_gateway::pkg::gatewaytest::{self, Client, Credentials, Events, Gateway};
use czlmail_gateway::pkg::imaptest::{self, Mailbox, User};
use serde_json::{Value, json};

// The properties czlmail's syncer asks for (desktop/internal/syncer/mail.go, body.go).
const CZLMAIL_META_PROPERTIES: &[&str] = &[
    "id",
    "blobId",
    "threadId",
    "mailboxIds",
    "keywords",
    "size",
    "receivedAt",
    "sentAt",
    "from",
    "to",
    "cc",
    "bcc",
    "replyTo",
    "subject",
    "preview",
    "hasAttachment",
    "messageId",
    "inReplyTo",
    "bodyStructure",
];
const CZLMAIL_BODY_PROPERTIES: &[&str] = &["type", "disposition", "name"];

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
    let mut b = String::new();
    b += &format!(
        "From: Alice <alice@example.test>\r\nTo: bob@example.test\r\nSubject: {subject}\r\n"
    );
    b += &format!(
        "Date: {}\r\nMessage-ID: <{}.mp@imaptest.invalid>\r\nList-Unsubscribe: <https://example.test/unsub>\r\n",
        now.to_rfc2822(),
        now.timestamp_nanos_opt().unwrap_or_default()
    );
    b += "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n";
    b += "--outer\r\nContent-Type: multipart/alternative; boundary=\"inner\"\r\n\r\n";
    b += "--inner\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n";
    b += "Hello Bob, the quarterly numbers are attached. Caf=C3=A9 tomorrow?\r\n";
    b += "--inner\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Hello Bob, the <b>quarterly</b> numbers are attached.</p>\r\n";
    b += "--inner--\r\n";
    b += "--outer\r\nContent-Type: application/pdf; name=\"report.pdf\"\r\nContent-Disposition: attachment; filename=\"report.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n";
    let mut enc = STANDARD.encode(pdf_bytes());
    while enc.len() > 76 {
        let rest = enc.split_off(76);
        b += &enc;
        b += "\r\n";
        enc = rest;
    }
    b += &enc;
    b += "\r\n--outer--\r\n";
    b.into_bytes()
}

/// A time as go-jmap sends it (RFC 3339 with fractional seconds, local offset).
fn go_time(t: chrono::DateTime<Local>) -> String {
    t.to_rfc3339_opts(SecondsFormat::AutoSi, false)
}

/// One gateway user with a Dovecot upstream.
struct MailEnv {
    gw: Gateway,
    cred: Credentials,
    mbox: User,
    box_: Mailbox,
    acct: String,
    c: Client,
    ids: HashMap<String, String>,
    by_name: HashMap<String, String>,
}

impl MailEnv {
    /// None (skipped) without Dovecot.
    async fn new(seed: Vec<(&str, Vec<u8>)>) -> Option<(MailEnv, Vec<u32>)> {
        let mbox = imaptest::dovecot()?.new_user();
        let mut box_ = mbox.dial().await;
        let mut uids = Vec::new();
        for (folder, raw) in seed {
            uids.push(box_.append(folder, &raw, &[]).await);
        }
        let gw = gatewaytest::start().await;
        let cred = gw.new_user().await;
        let acct = gw.add_imap_upstream(&cred, &mbox).await;
        let c = gw.client(&cred).await;
        let mut e = MailEnv {
            gw,
            cred,
            mbox,
            box_,
            acct,
            c,
            ids: HashMap::new(),
            by_name: HashMap::new(),
        };
        e.load_mailboxes().await;
        Some((e, uids))
    }

    fn role(&self, r: &str) -> String {
        self.ids.get(r).cloned().unwrap_or_default()
    }

    async fn load_mailboxes(&mut self) -> Vec<Value> {
        let got = self
            .c
            .must("Mailbox/get", json!({"accountId": self.acct}))
            .await;
        self.ids.clear();
        self.by_name.clear();
        let list = got["list"].as_array().cloned().unwrap_or_default();
        for m in &list {
            let id = m["id"].as_str().unwrap().to_owned();
            if let Some(r) = m["role"].as_str() {
                self.ids.insert(r.to_owned(), id.clone());
            }
            self.by_name
                .insert(m["name"].as_str().unwrap().to_owned(), id);
        }
        list
    }

    async fn query(&self, filter: Value) -> Vec<String> {
        let r = self
            .c
            .must(
                "Email/query",
                json!({"accountId": self.acct, "filter": filter,
                    "sort": [{"property": "receivedAt", "isAscending": false}], "limit": 100}),
            )
            .await;
        ids(&r["ids"])
    }

    async fn get(&self, ids: &[String], props: &[&str]) -> HashMap<String, Value> {
        let r = self
            .c
            .must(
                "Email/get",
                json!({"accountId": self.acct, "ids": ids, "properties": props,
                    "bodyProperties": CZLMAIL_BODY_PROPERTIES}),
            )
            .await;
        r["list"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| (m["id"].as_str().unwrap().to_owned(), m.clone()))
            .collect()
    }

    async fn state(&self) -> String {
        let r = self
            .c
            .must(
                "Email/get",
                json!({"accountId": self.acct, "ids": [], "properties": ["id"]}),
            )
            .await;
        r["state"].as_str().unwrap().to_owned()
    }

    async fn changes(&self, since: &str) -> Value {
        self.c
            .must(
                "Email/changes",
                json!({"accountId": self.acct, "sinceState": since}),
            )
            .await
    }

    /// Polls Email/changes since state until ok accepts the result.
    async fn wait_changes(&self, since: &str, ok: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let ch = self.changes(since).await;
            if ok(&ch) {
                return ch;
            }
            assert!(Instant::now() < deadline, "changes since {since}: {ch}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    async fn set(&self, mut args: Value) -> Value {
        args["accountId"] = json!(self.acct);
        self.c.must("Email/set", args).await
    }

    /// Posts one method call and returns the [name, args] response.
    async fn raw_call(&self, method: &str, args: Value) -> (String, Value) {
        let r = self.c.call(method, args).await;
        (r.name, r.args)
    }
}

fn ids(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn len(v: &Value) -> usize {
    match v {
        Value::Array(a) => a.len(),
        Value::Object(o) => o.len(),
        _ => 0,
    }
}

fn has_flag(flags: &[String], f: &str) -> bool {
    flags.iter().any(|x| x.eq_ignore_ascii_case(f))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mail_dovecot() {
    let Some((mut e, uids)) = MailEnv::new(vec![
        ("INBOX", imaptest::sample("Plain hello")),
        ("INBOX", multipart_sample("Quarterly report")),
    ])
    .await
    else {
        return;
    };
    let (plain_uid, rich_uid) = (uids[0], uids[1]);
    let (inbox, trash) = (e.role("inbox"), e.role("trash"));
    assert!(
        !inbox.is_empty()
            && !trash.is_empty()
            && !e.role("sent").is_empty()
            && !e.role("drafts").is_empty(),
        "roles {:?}",
        e.ids
    );
    for m in e.load_mailboxes().await {
        if m["id"] == inbox.as_str() {
            assert!(
                m["totalEmails"] == 2
                    && m["unreadEmails"] == 2
                    && m["totalThreads"] == 2
                    && m["myRights"]["mayReadItems"] == true,
                "inbox {m}"
            );
        }
    }

    // czlmail's bootstrap: Email/query by receivedAt, then the list properties.
    let q = e.query(json!({"inMailbox": inbox})).await;
    assert!(q.len() == 2, "query inbox: {q:?}");
    let got = e.get(&q, CZLMAIL_META_PROPERTIES).await;
    let find = |s: &str| got.values().find(|m| m["subject"] == s).cloned();
    let (Some(plain), Some(rich)) = (find("Plain hello"), find("Quarterly report")) else {
        panic!("emails {got:?}");
    };
    let plain_id = plain["id"].as_str().unwrap().to_owned();
    let rich_id = rich["id"].as_str().unwrap().to_owned();
    assert!(
        rich["hasAttachment"] == true
            && rich["from"][0]["email"] == "alice@example.test"
            && rich["from"][0]["name"] == "Alice"
            && rich["mailboxIds"][&inbox] == true,
        "rich {rich}"
    );
    let bs = &rich["bodyStructure"];
    assert!(
        bs["type"] == "multipart/mixed"
            && len(&bs["subParts"]) == 2
            && bs["subParts"][1]["name"] == "report.pdf"
            && bs["subParts"][1]["partId"]
                .as_str()
                .unwrap_or_default()
                .is_empty(),
        "bodyStructure {bs}"
    );

    // czlmail's body fetch.
    let r = e
        .c
        .must(
            "Email/get",
            json!({"accountId": e.acct, "ids": [rich_id, plain_id],
                "properties": ["id", "bodyStructure", "textBody", "htmlBody", "bodyValues", "attachments", "headers"],
                "fetchTextBodyValues": true, "fetchHTMLBodyValues": true, "maxBodyValueBytes": 1 << 20}),
        )
        .await;
    let bodies: HashMap<String, Value> = r["list"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| (m["id"].as_str().unwrap().to_owned(), m.clone()))
        .collect();
    let rb = &bodies[&rich_id];
    assert!(
        len(&rb["textBody"]) == 1
            && rb["textBody"][0]["type"] == "text/plain"
            && len(&rb["htmlBody"]) == 1
            && rb["htmlBody"][0]["type"] == "text/html",
        "text {} html {}",
        rb["textBody"],
        rb["htmlBody"]
    );
    let part = |m: &Value, kind: &str| {
        let id = m[kind][0]["partId"].as_str().unwrap_or_default().to_owned();
        m["bodyValues"][&id]["value"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    };
    let v = part(rb, "textBody");
    assert!(v.contains("Café tomorrow"), "text value {v:?}");
    let v = part(rb, "htmlBody");
    assert!(v.contains("<b>quarterly</b>"), "html value {v:?}");
    assert!(
        len(&rb["attachments"]) == 1
            && rb["attachments"][0]["name"] == "report.pdf"
            && rb["attachments"][0]["type"] == "application/pdf",
        "attachments {}",
        rb["attachments"]
    );
    let headers = rb["headers"].as_array().cloned().unwrap_or_default();
    assert!(
        headers.iter().any(|h| h["name"] == "List-Unsubscribe"
            && h["value"].as_str().unwrap_or_default().contains("unsub")),
        "headers {headers:?}"
    );
    let pb = &bodies[&plain_id];
    assert!(
        len(&pb["textBody"]) == 1 && part(pb, "textBody").contains("Body of Plain hello"),
        "plain body {pb}"
    );
    // Blob downloads: the attachment decoded, the whole message as stored.
    let b =
        e.c.download(&e.acct, rb["attachments"][0]["blobId"].as_str().unwrap())
            .await;
    assert!(
        b == pdf_bytes(),
        "attachment {} bytes, want {}",
        b.len(),
        pdf_bytes().len()
    );
    let b =
        e.c.download(&e.acct, rich["blobId"].as_str().unwrap())
            .await;
    assert!(
        String::from_utf8_lossy(&b).contains("Subject: Quarterly report"),
        "raw message {:?}",
        String::from_utf8_lossy(&b)
    );

    // Server-side search for what the index cannot answer.
    let q = e.query(json!({"body": "quarterly"})).await;
    assert!(q == [rich_id.clone()], "body search {q:?}");
    let q = e
        .query(json!({"inMailbox": inbox, "text": "Body of Plain"}))
        .await;
    assert!(q == [plain_id.clone()], "text search {q:?}");
    let q = e.query(json!({"from": "alice"})).await;
    assert!(q == [rich_id.clone()], "from filter {q:?}");
    let hour_ago = go_time(Local::now() - TimeDelta::hours(1));
    let in_an_hour = go_time(Local::now() + TimeDelta::hours(1));
    let q = e
        .query(json!({"inMailbox": inbox, "after": hour_ago, "before": in_an_hour}))
        .await;
    assert!(q.len() == 2, "date window {q:?}");
    let q = e.query(json!({"before": hour_ago})).await;
    assert!(q.is_empty(), "before filter {q:?}");
    let q = e
        .query(json!({"notKeyword": "$seen", "hasAttachment": true}))
        .await;
    assert!(q == [rich_id.clone()], "keyword + attachment filter {q:?}");
    let r = e
        .c
        .must(
            "Email/query",
            json!({"accountId": e.acct, "filter": {"inMailbox": inbox}, "collapseThreads": true,
                "calculateTotal": true, "sort": [{"property": "from", "isAscending": true}], "position": 1}),
        )
        .await;
    assert!(
        r["total"] == 2
            && r["position"] == 1
            && len(&r["ids"]) == 1
            && r["canCalculateChanges"] != true,
        "collapsed page {r}"
    );

    // Another client changes flags, moves, delivers and deletes.
    let s0 = e.state().await;
    e.box_.add_flags("INBOX", plain_uid, &[r"\Seen"]).await;
    e.box_.move_to("INBOX", rich_uid, "Trash").await;
    e.box_.append_sample("INBOX", "Fresh one", &[]).await;
    let ch = e
        .wait_changes(&s0, |c| len(&c["created"]) == 1 && len(&c["updated"]) == 2)
        .await;
    assert!(
        len(&ch["destroyed"]) == 0,
        "external move destroyed {}",
        ch["destroyed"]
    );
    let fresh = ids(&ch["created"])[0].clone();
    let after = e
        .get(
            &[plain_id.clone(), rich_id.clone()],
            &["id", "keywords", "mailboxIds"],
        )
        .await;
    assert!(
        after[&plain_id]["keywords"]["$seen"] == true
            && after[&rich_id]["mailboxIds"][&trash] == true,
        "after external changes {} {}",
        after[&plain_id],
        after[&rich_id]
    );

    // czlmail's writes: mark read, move to trash, destroy.
    let s1 = e.state().await;
    let res = e
        .set(json!({"update": {
            fresh.clone(): {"keywords/$seen": true, "keywords/$flagged": true},
            plain_id.clone(): {"mailboxIds": {trash.clone(): true}},
        }}))
        .await;
    assert!(
        len(&res["updated"]) == 2 && len(&res["notUpdated"]) == 0 && res["newState"] != s1.as_str(),
        "set update {res}"
    );
    let mut check = e.mbox.dial().await; // a fresh session: the old one may still see its stale view
    let u = check.uids("INBOX").await;
    assert!(
        u.len() == 1 && has_flag(&check.flags("INBOX", u[0]).await, r"\Seen"),
        "inbox on the server: {u:?}"
    );
    let res = e
        .set(json!({"destroy": [rich_id.clone(), "eunknown"]}))
        .await;
    assert!(
        ids(&res["destroyed"]) == [rich_id.clone()]
            && res["notDestroyed"]["eunknown"]["type"] == "notFound",
        "destroy {} {}",
        res["destroyed"],
        res["notDestroyed"]
    );
    let n = e.mbox.dial().await.uids("Trash").await.len();
    assert!(n == 1, "trash on the server has {n}");
    let ch = e.changes(&s1).await;
    let (destroyed, updated) = (ids(&ch["destroyed"]), ids(&ch["updated"]));
    assert!(
        destroyed.contains(&rich_id) && updated.contains(&plain_id) && updated.contains(&fresh),
        "changes after writes {ch}"
    );
    // Bad patches are per-email errors.
    let res = e
        .set(json!({"update": {
            fresh.clone(): {"subject": "no"},
            plain_id.clone(): {"mailboxIds": {inbox.clone(): true, trash.clone(): true}},
        }}))
        .await;
    assert!(
        res["notUpdated"][&fresh]["type"] == "invalidProperties"
            && res["notUpdated"][&plain_id]["type"] == "tooManyMailboxes",
        "bad patches {}",
        res["notUpdated"]
    );
    // ifInState.
    let r =
        e.c.call(
            "Email/set",
            json!({"accountId": e.acct, "ifInState": "1-0", "destroy": [fresh]}),
        )
        .await;
    assert!(
        r.name == "error" && r.args["type"] == "stateMismatch",
        "ifInState: {} {}",
        r.name,
        r.args
    );

    // A folder rebuilt with a new UIDVALIDITY: changes stay calculable.
    e.box_.create("Projects").await;
    e.box_.append_sample("Projects", "Project plan", &[]).await;
    let s2 = e.state().await;
    e.wait_changes(&s2, |c| len(&c["created"]) == 1).await; // wait for the import
    e.load_mailboxes().await;
    let projects = e.by_name.get("Projects").cloned().unwrap_or_default();
    let plan_ids = e.query(json!({"inMailbox": projects})).await;
    assert!(
        !projects.is_empty() && plan_ids.len() == 1,
        "projects {projects:?} {plan_ids:?}"
    );
    let s3 = e.state().await;
    e.box_.recreate("Projects").await;
    let ch = e
        .wait_changes(&s3, |c| ids(&c["destroyed"]).contains(&plan_ids[0]))
        .await;
    assert!(
        ch["newState"] != s3.as_str(),
        "no new state after the rebuild"
    );

    // Wrong password upstream: reads come from the index, writes fail with 40110.
    let mut bad = gatewaytest::imap_upstream_body(&e.mbox);
    bad["imap"]["password"] = json!("wrong");
    e.gw.user_admin(&e.cred)
        .await
        .must(
            "PATCH",
            &format!("/api/admin/upstreams/{}", e.acct),
            json!({"imap": bad["imap"]}),
        )
        .await;
    e.gw.wait_upstream(&e.cred, &e.acct, "authRequired", Duration::from_secs(30))
        .await;
    let q = e.query(json!({"inMailbox": inbox})).await;
    assert!(q == [fresh.clone()], "index read while auth failed: {q:?}");
    let m = e
        .get(std::slice::from_ref(&fresh), CZLMAIL_META_PROPERTIES)
        .await;
    assert!(
        m.get(&fresh).is_some_and(|m| m["subject"] == "Fresh one"),
        "get while auth failed: {m:?}"
    );
    let (name, args) = e
        .raw_call(
            "Email/set",
            json!({"accountId": e.acct, "update": {fresh.clone(): {"keywords/$seen": null}}}),
        )
        .await;
    let up = &args["czlUpstream"];
    assert!(
        name == "error"
            && args["type"] == "serverUnavailable"
            && up["code"] == 40110
            && up["status"] == "authRequired",
        "write while auth failed: {name} {args}"
    );
    let (name, args) = e
        .raw_call(
            "Email/get",
            json!({"accountId": e.acct, "ids": [fresh], "properties": ["bodyValues"], "fetchTextBodyValues": true}),
        )
        .await;
    assert!(
        name == "error" && args["type"] == "serverUnavailable",
        "body while auth failed: {name} {args}"
    );
    e.gw.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mail_dovecot_mailboxes_and_import() {
    let Some((mut e, _)) = MailEnv::new(vec![]).await else {
        return;
    };
    let inbox = e.role("inbox");

    // Create a parent and a child in one call, then rename, move and destroy.
    let res =
        e.c.must(
            "Mailbox/set",
            json!({"accountId": e.acct, "create": {
                "p": {"name": "Clients"},
                "c": {"name": "Acme", "parentId": "#p"},
            }}),
        )
        .await;
    assert!(
        len(&res["created"]) == 2 && len(&res["notCreated"]) == 0,
        "create {} {}",
        res["created"],
        res["notCreated"]
    );
    let parent = res["created"]["p"]["id"].as_str().unwrap().to_owned();
    let child = res["created"]["c"]["id"].as_str().unwrap().to_owned();
    let r = e
        .c
        .must(
            "Mailbox/set",
            json!({"accountId": e.acct, "update": {child.clone(): {"name": "Acme Corp", "parentId": null}}}),
        )
        .await;
    assert!(len(&r["updated"]) == 1, "rename {}", r["notUpdated"]);
    e.load_mailboxes().await;
    assert!(
        e.by_name.get("Acme Corp") == Some(&child),
        "renamed mailbox lost its id: {:?}",
        e.by_name
    );

    // Import a message into the child, then destroying it needs onDestroyRemoveEmails.
    let up = e.c.upload(&e.acct, imaptest::sample("Imported note")).await;
    let imp = e
        .c
        .must(
            "Email/import",
            json!({"accountId": e.acct, "emails": {"n": {
                "blobId": up["blobId"], "mailboxIds": {child.clone(): true}, "keywords": {"$seen": true},
            }}}),
        )
        .await;
    let created = &imp["created"]["n"];
    let created_id = created["id"].as_str().unwrap_or_default().to_owned();
    assert!(
        !created_id.is_empty() && !created["threadId"].as_str().unwrap_or_default().is_empty(),
        "import {} {}",
        imp["created"],
        imp["notCreated"]
    );
    let u = e.box_.uids("Acme Corp").await;
    assert!(
        u.len() == 1 && has_flag(&e.box_.flags("Acme Corp", u[0]).await, r"\Seen"),
        "imported on the server: {u:?}"
    );
    let m = e
        .get(
            std::slice::from_ref(&created_id),
            &["id", "subject", "mailboxIds"],
        )
        .await;
    assert!(
        m.get(&created_id)
            .is_some_and(|m| m["subject"] == "Imported note"),
        "imported email {m:?}"
    );

    let r =
        e.c.must(
            "Mailbox/set",
            json!({"accountId": e.acct, "destroy": [child, inbox]}),
        )
        .await;
    assert!(
        r["notDestroyed"][&child]["type"] == "mailboxHasEmail"
            && !r["notDestroyed"][&inbox].is_null(),
        "destroy refusals {}",
        r["notDestroyed"]
    );
    let (name, args) = e
        .raw_call(
            "Mailbox/set",
            json!({"accountId": e.acct, "destroy": [child, parent], "onDestroyRemoveEmails": true}),
        )
        .await;
    assert!(
        name == "Mailbox/set" && len(&args["destroyed"]) == 2,
        "destroy {name} {args}"
    );

    // Email/set create builds the message from its properties.
    let (name, args) = e
        .raw_call(
            "Email/set",
            json!({"accountId": e.acct, "create": {"d": {
                "mailboxIds": {e.role("drafts"): true},
                "keywords": {"$draft": true},
                "from": [{"name": "Me", "email": "me@example.test"}],
                "to": [{"email": "you@example.test"}],
                "subject": "Draft über",
                "textBody": [{"partId": "t", "type": "text/plain"}],
                "bodyValues": {"t": {"value": "Draft text\n"}},
            }}}),
        )
        .await;
    let created_d = &args["created"]["d"];
    assert!(
        name == "Email/set" && created_d.is_object(),
        "create {name} {args}"
    );
    let id = created_d["id"].as_str().unwrap();
    let r = e
        .c
        .must(
            "Email/get",
            json!({"accountId": e.acct, "ids": [id], "properties": ["subject", "textBody", "bodyValues"], "fetchTextBodyValues": true}),
        )
        .await;
    let m = &r["list"][0];
    let part = m["textBody"][0]["partId"].as_str().unwrap_or_default();
    assert!(
        m["subject"] == "Draft über"
            && m["bodyValues"][part]["value"]
                .as_str()
                .unwrap_or_default()
                .contains("Draft text"),
        "created draft {m}"
    );
    // queryChanges is never calculable.
    let (name, args) = e
        .raw_call(
            "Email/queryChanges",
            json!({"accountId": e.acct, "sinceQueryState": "x"}),
        )
        .await;
    assert!(
        name == "error" && args["type"] == "cannotCalculateChanges",
        "queryChanges {name} {args}"
    );
    e.gw.close().await;
}

async fn mailbox_state(e: &MailEnv, c: &Client) -> String {
    let r = c
        .must("Mailbox/get", json!({"accountId": e.acct, "ids": []}))
        .await;
    r["state"].as_str().unwrap().to_owned()
}

/// Waits for a StateChange carrying the Email state after the write, then checks
/// that B's Email/changes from before shows what `check` wants.
async fn expect(
    e: &MailEnv,
    events: &mut Events,
    b: &Client,
    what: &str,
    (before, mbox_before): (&str, &str),
    res: &Value,
    check: impl Fn(&Value) -> bool,
) {
    let new_state = res["newState"].as_str().unwrap_or_default();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let Some(ev) = events.recv_within(left).await else {
            panic!("{what}: no StateChange with Email state {new_state} within 2s");
        };
        let Some(ch) = ev else {
            panic!("{what}: event stream closed");
        };
        let Some(st) = ch.get(&e.acct) else { continue };
        if st.get("Email").map(String::as_str) != Some(new_state) {
            continue;
        }
        let mb = st.get("Mailbox").map(String::as_str).unwrap_or_default();
        assert!(
            !mb.is_empty() && mb != mbox_before,
            "{what}: no Mailbox state in {st:?}"
        );
        let got = b
            .must(
                "Email/changes",
                json!({"accountId": e.acct, "sinceState": before}),
            )
            .await;
        assert!(
            got["newState"] == new_state && check(&got),
            "{what}: B's changes {got}"
        );
        return;
    }
}

// Writes from one client reach another client's EventSource at once, without
// waiting for a sync round.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mail_writes_push_to_other_clients() {
    let Some((e, _)) = MailEnv::new(vec![
        ("INBOX", imaptest::sample("First")),
        ("INBOX", imaptest::sample("Second")),
    ])
    .await
    else {
        return;
    };
    let (inbox, trash) = (e.role("inbox"), e.role("trash"));
    let q = e.query(json!({"inMailbox": inbox})).await;
    assert!(q.len() == 2, "inbox {q:?}");
    let b = e.gw.client(&e.cred).await; // the user's second device
    let mut events = e.gw.event_source(&e.cred).await;

    let (before, mb) = (e.state().await, mailbox_state(&e, &b).await);
    let res = e
        .set(json!({"update": {q[0].clone(): {"keywords/$seen": true}}}))
        .await;
    expect(
        &e,
        &mut events,
        &b,
        "mark read",
        (&before, &mb),
        &res,
        |c| ids(&c["updated"]) == [q[0].clone()],
    )
    .await;

    let (before, mb) = (e.state().await, mailbox_state(&e, &b).await);
    let res = e
        .set(json!({"update": {q[1].clone(): {"mailboxIds": {trash.clone(): true}}}}))
        .await;
    expect(&e, &mut events, &b, "move", (&before, &mb), &res, |c| {
        ids(&c["updated"]) == [q[1].clone()]
    })
    .await;

    let (before, mb) = (e.state().await, mailbox_state(&e, &b).await);
    let res = e.set(json!({"destroy": [q[0].clone()]})).await;
    expect(&e, &mut events, &b, "destroy", (&before, &mb), &res, |c| {
        ids(&c["destroyed"]) == [q[0].clone()]
    })
    .await;

    // Mailbox/set too.
    let mb = mailbox_state(&e, &b).await;
    let created =
        e.c.must(
            "Mailbox/set",
            json!({"accountId": e.acct, "create": {"n": {"name": "Pushed"}}}),
        )
        .await;
    let new_state = created["newState"].as_str().unwrap_or_default().to_owned();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let Some(Some(ch)) = events.recv_within(left).await else {
            panic!("no Mailbox StateChange for Mailbox/set within 2s");
        };
        let got = ch
            .get(&e.acct)
            .and_then(|s| s.get("Mailbox"))
            .is_some_and(|s| *s == new_state)
            && new_state != mb;
        if got {
            break;
        }
    }
    drop(events);
    e.gw.close().await;
}
