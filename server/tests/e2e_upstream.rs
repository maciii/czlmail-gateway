//! Port of pkg/gatewaytest/upstream_test.go: upstream lifecycle through the admin
//! API, the Session's upstream capability, push, and a proxy outage. Needs
//! docker-compose.test.yml.

use std::time::{Duration, Instant};

use czlmail_gateway::pkg::gatewaytest::{self, Events, imap_upstream_body};
use czlmail_gateway::pkg::netx::netxtest;
use czlmail_gateway::pkg::{imaptest, smtptest};
use serde_json::{Value, json};

const UPSTREAM_CAP: &str = "https://czl.net/jmap/upstream";

fn upstream_of<'a>(s: &'a Value, acct: &str) -> &'a Value {
    let a = &s["accounts"][acct];
    assert!(!a.is_null(), "account {acct} not in Session");
    let u = &a["accountCapabilities"][UPSTREAM_CAP];
    assert!(u.is_object(), "upstream capability: {a}");
    u
}

async fn wait_event(events: &mut Events, acct: &str, typ: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match events.recv_within(left).await {
            None => panic!("no {typ} change for {acct} within {timeout:?}"),
            Some(None) => panic!("event stream closed"),
            Some(Some(ev)) => {
                if ev
                    .get(acct)
                    .and_then(|t| t.get(typ))
                    .is_some_and(|s| !s.is_empty())
                {
                    return;
                }
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_lifecycle() {
    let Some(srv) = imaptest::dovecot() else {
        return;
    };
    if smtptest::mailpit().is_none() {
        return;
    }
    let mbox = srv.new_user();
    let mut box_ = mbox.dial().await;
    box_.append_sample("INBOX", "before the gateway", &[]).await;
    let gw = gatewaytest::start().await;
    let cred = gw.new_user().await;
    let user = gw.user_admin(&cred).await;

    // Loopback servers are refused until private networks are allowed.
    let (code, raw) = user
        .call("POST", "/api/admin/upstreams", imap_upstream_body(&mbox))
        .await;
    assert!(code == 40035, "private network: {code} {raw}");
    gw.allow_private_networks().await;

    // Connection test: IMAP capabilities and SMTP AUTH, nothing saved.
    let rep = user
        .must(
            "POST",
            "/api/admin/upstreams/test",
            imap_upstream_body(&mbox),
        )
        .await;
    assert!(
        rep["imap"]["ok"] == true
            && rep["imap"]["capabilities"]["qresync"] == true
            && rep["imap"]["capabilities"]["xguid"] == true
            && rep["smtp"]["ok"] == true,
        "test report {rep}"
    );
    let mut bad = imap_upstream_body(&mbox);
    bad["imap"]["password"] = json!("wrong");
    let bad_rep = user.must("POST", "/api/admin/upstreams/test", bad).await;
    assert!(
        bad_rep["imap"]["ok"] != true && bad_rep["imap"]["code"] == 40110,
        "wrong password test {bad_rep}"
    );

    let acct = gw.add_imap_upstream(&cred, &mbox).await;
    let s = gw.session(&cred).await;
    let u = upstream_of(&s, &acct);
    assert!(
        u["kind"] == "imap"
            && u["status"] == "ok"
            && u["code"].is_null()
            && u["initialSync"].is_null(),
        "upstream {u}"
    );
    assert!(
        s["primaryAccounts"]["urn:ietf:params:jmap:mail"] == acct.as_str()
            && s["primaryAccounts"]["urn:ietf:params:jmap:submission"] == acct.as_str(),
        "primary {}",
        s["primaryAccounts"]
    );
    let mail_cap = &s["accounts"][&acct]["accountCapabilities"]["urn:ietf:params:jmap:mail"];
    assert!(
        mail_cap["maxMailboxesPerEmail"] == 1 && s["accounts"][&acct]["isPersonal"] == true,
        "mail capability {mail_cap}"
    );

    // Push: a message delivered elsewhere reaches the client as a StateChange.
    let mut events = gw.event_source(&cred).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let start = Instant::now();
    box_.append_sample("INBOX", "pushed", &[]).await;
    wait_event(&mut events, &acct, "Email", Duration::from_secs(5)).await;
    println!("delivery to StateChange: {:?}", start.elapsed());

    // A second mailbox with a wrong password: only it needs re-authorisation.
    let other = srv.new_user();
    other.dial().await;
    let mut body = imap_upstream_body(&other);
    body["imap"]["password"] = json!("wrong");
    let bad_id = gw.create_upstream(&cred, body).await;
    gw.wait_upstream(&cred, &bad_id, "authRequired", Duration::from_secs(20))
        .await;
    let s = gw.session(&cred).await;
    let u = upstream_of(&s, &bad_id);
    assert!(
        u["status"] == "authRequired"
            && u["code"] == 40110
            && u["reauthUrl"]
                .as_str()
                .is_some_and(|r| r.ends_with(&format!("/admin/upstreams/{bad_id}"))),
        "bad upstream {u}"
    );
    let u = upstream_of(&s, &acct);
    assert!(u["status"] == "ok", "good upstream affected: {u}");
    // The Session changed, so the stream was closed: reconnect, as clients do.
    while events.recv().await.is_some() {}
    let mut events = gw.event_source(&cred).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    box_.append_sample("INBOX", "still syncing", &[]).await;
    wait_event(&mut events, &acct, "Email", Duration::from_secs(5)).await;
    // Fixing the password recovers it.
    user.must(
        "PATCH",
        &format!("/api/admin/upstreams/{bad_id}"),
        json!({"imap": imap_upstream_body(&other)["imap"]}),
    )
    .await;
    gw.wait_upstream(&cred, &bad_id, "ok", Duration::from_secs(20))
        .await;
    // Pointing it at another server needs the password again (it is never sent to
    // a new host on its own), and changes nothing.
    let moved = json!({"host": "imap.elsewhere.invalid", "port": 993, "tls": "tls", "username": other.name});
    let (code, raw) = user
        .call(
            "PATCH",
            &format!("/api/admin/upstreams/{bad_id}"),
            json!({"imap": moved}),
        )
        .await;
    assert!(code == 40034, "host change without password: {code} {raw}");
    let (code, raw) = user
        .call(
            "POST",
            &format!("/api/admin/upstreams/{bad_id}/test"),
            json!({"imap": moved}),
        )
        .await;
    assert!(
        code == 40034,
        "test with stored password on another host: {code} {raw}"
    );

    // Pause and resume; the Session state follows.
    let before = gw.session(&cred).await["state"].clone();
    user.must(
        "POST",
        &format!("/api/admin/upstreams/{acct}/pause"),
        Value::Null,
    )
    .await;
    let s = gw.session(&cred).await;
    let u = upstream_of(&s, &acct);
    assert!(
        u["status"] == "paused" && u["code"] == 42310 && s["state"] != before,
        "paused {u} state {}",
        s["state"]
    );
    user.must(
        "POST",
        &format!("/api/admin/upstreams/{acct}/resume"),
        Value::Null,
    )
    .await;
    gw.wait_upstream(&cred, &acct, "ok", Duration::from_secs(20))
        .await;

    // Default switch.
    user.must(
        "POST",
        &format!("/api/admin/upstreams/{bad_id}/default"),
        Value::Null,
    )
    .await;
    let p = gw.session(&cred).await["primaryAccounts"]["urn:ietf:params:jmap:mail"].clone();
    assert!(p == bad_id.as_str(), "primary after switch {p}");

    // Delete: the account leaves the Session, its index file is gone.
    user.must(
        "DELETE",
        &format!("/api/admin/upstreams/{acct}"),
        Value::Null,
    )
    .await;
    assert!(
        gw.session(&cred).await["accounts"].get(&acct).is_none(),
        "deleted account still in Session"
    );
    let file = gw.data_dir.join("upstreams").join(format!("{acct}.sqlite"));
    assert!(!file.exists(), "index file left: {}", file.display());
    let p = gw.session(&cred).await["primaryAccounts"]["urn:ietf:params:jmap:mail"].clone();
    assert!(p == bad_id.as_str(), "primary after delete {p}");
    drop(events);
    gw.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_proxy_outage() {
    let Some(srv) = imaptest::dovecot() else {
        return;
    };
    let (direct, proxied) = (srv.new_user(), srv.new_user());
    direct.dial().await;
    proxied.dial().await;
    let gw = gatewaytest::start().await;
    let cred = gw.new_user().await;
    let direct_id = gw.add_imap_upstream(&cred, &direct).await;

    let mut px = netxtest::start("", "").await.unwrap();
    let mut body = imap_upstream_body(&proxied);
    body["proxy"] = json!({"mode": "custom", "url": format!("socks5://{}", px.addr())});
    let id = gw.create_upstream(&cred, body).await;
    gw.wait_upstream(&cred, &id, "ok", Duration::from_secs(20))
        .await;
    assert!(px.connects() > 0, "proxy not used");

    px.stop().await; // drops the watcher's connection too
    let u = gw
        .wait_upstream(&cred, &id, "unreachable", Duration::from_secs(20))
        .await;
    assert!(u.status.code == Some(50210), "unreachable {:?}", u.status);
    let s = gw.session(&cred).await;
    let st = &upstream_of(&s, &id)["status"];
    assert!(st == "unreachable", "session status {st}");
    let st = &upstream_of(&s, &direct_id)["status"];
    assert!(st == "ok", "direct upstream affected: {st}");
    gw.close().await;
}
