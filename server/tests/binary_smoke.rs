//! Starts the `gateway` binary as production does (environment only, a fresh data
//! directory, the built admin web) and drives it end to end over HTTP: first-run
//! setup from the logged link, an IMAP + SMTP upstream on the shared Dovecot and
//! Mailpit, JMAP reads, writes, push, sending, blobs; then a clean shutdown and a
//! restart on the same data directory.
//!
//! Needs the docker-compose.test.yml servers (`GATEWAY_TEST_IMAP_ADDR`,
//! `GATEWAY_TEST_SMTP_ADDR`, `GATEWAY_TEST_MAILPIT_URL`); skipped without them.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use czlmail_gateway::pkg::imaptest::{self, sample_from};
use czlmail_gateway::pkg::smtptest::{self, unique_address};
use serde_json::{Value, json};
use tokio::time::Instant;

const USING: [&str; 3] = [
    "urn:ietf:params:jmap:core",
    "urn:ietf:params:jmap:mail",
    "urn:ietf:params:jmap:submission",
];

/// The running binary and everything it printed.
struct Gateway {
    child: Child,
    lines: Arc<Mutex<Vec<String>>>,
}

impl Gateway {
    fn start(data_dir: &Path, port: u16, key: &str) -> Self {
        let web = Path::new(env!("CARGO_MANIFEST_DIR")).join("../web/out");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_gateway"));
        cmd.env_clear()
            .envs(std::env::vars().filter(|(k, _)| !k.starts_with("GATEWAY_")))
            .env("GATEWAY_MASTER_KEY", key)
            .env("GATEWAY_BASE_URL", format!("http://127.0.0.1:{port}"))
            .env("GATEWAY_LISTEN", format!("127.0.0.1:{port}"))
            .env("GATEWAY_DATA_DIR", data_dir)
            .env("GATEWAY_WEB_DIR", web)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // Its own console, so Ctrl-Break can be sent to it alone (see `interrupt`).
            const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
            cmd.creation_flags(CREATE_NEW_CONSOLE);
        }
        let mut child = cmd.spawn().expect("start gateway");
        let out = child.stdout.take().unwrap();
        let lines = Arc::new(Mutex::new(Vec::new()));
        let l = Arc::clone(&lines);
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines() {
                let Ok(line) = line else { break };
                println!("gateway: {line}");
                l.lock().unwrap().push(line);
            }
        });
        Self { child, lines }
    }

    /// The first log line whose msg starts with `prefix`, waiting for it.
    async fn wait_log(&self, prefix: &str) -> Value {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let found = self.lines.lock().unwrap().iter().find_map(|l| {
                let v: Value = serde_json::from_str(l).ok()?;
                v["msg"].as_str()?.starts_with(prefix).then_some(v)
            });
            if let Some(v) = found {
                return v;
            }
            assert!(Instant::now() < deadline, "no log line {prefix:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn logged(&self, prefix: &str) -> bool {
        self.lines.lock().unwrap().iter().any(|l| {
            serde_json::from_str::<Value>(l)
                .ok()
                .and_then(|v| v["msg"].as_str().map(|m| m.starts_with(prefix)))
                .unwrap_or(false)
        })
    }

    /// Asks the gateway to stop as `docker stop` does and waits for it to exit.
    async fn stop(&mut self) -> std::process::ExitStatus {
        interrupt(self.child.id());
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(st) = self.child.try_wait().unwrap() {
                return st;
            }
            if Instant::now() > deadline {
                let _ = self.child.kill();
                panic!("gateway did not exit within 30 s of the signal");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

#[cfg(unix)]
fn interrupt(pid: u32) {
    let st = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .unwrap();
    assert!(st.success());
}

/// Sends Ctrl-Break to the gateway's own console (the Windows counterpart of SIGTERM;
/// Ctrl-C may be disabled for processes started from a test runner).
#[cfg(windows)]
fn interrupt(pid: u32) {
    let script = format!(
        r#"$s = '[DllImport("kernel32.dll")] public static extern bool FreeConsole();
[DllImport("kernel32.dll")] public static extern bool AttachConsole(uint p);
[DllImport("kernel32.dll")] public static extern bool SetConsoleCtrlHandler(IntPtr h, bool a);
[DllImport("kernel32.dll")] public static extern bool GenerateConsoleCtrlEvent(uint e, uint g);'
Add-Type -MemberDefinition $s -Name K -Namespace W | Out-Null
[W.K]::FreeConsole() | Out-Null
if (-not [W.K]::AttachConsole({pid})) {{ exit 2 }}
[W.K]::SetConsoleCtrlHandler([IntPtr]::Zero, $true) | Out-Null
if (-not [W.K]::GenerateConsoleCtrlEvent(1, 0)) {{ exit 3 }}
exit 0"#
    );
    let st = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .status()
        .unwrap();
    // Ctrl-Break also ends the helper, which shares the console by then
    // (STATUS_CONTROL_C_EXIT).
    const CONTROL_C_EXIT: i32 = 0xC000_013A_u32 as i32;
    assert!(
        st.success() || st.code() == Some(CONTROL_C_EXIT),
        "send Ctrl-Break: {st}"
    );
}

/// HTTP against the gateway: the admin API with cookies and CSRF, JMAP with Basic.
struct Client {
    base: String,
    http: reqwest::Client,
    jar: BTreeMap<String, String>,
    basic: Option<(String, String)>,
}

impl Client {
    fn new(port: u16) -> Self {
        czlmail_gateway::initapp::install_crypto_provider();
        Self {
            base: format!("http://127.0.0.1:{port}"),
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(60))
                .build()
                .unwrap(),
            jar: BTreeMap::new(),
            basic: None,
        }
    }

    async fn admin(&mut self, method: &str, path: &str, body: Option<Value>) -> Value {
        let mut req = self.http.request(
            reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
            format!("{}{path}", self.base),
        );
        if let Some(b) = body {
            req = req
                .header("Content-Type", "application/json")
                .body(b.to_string());
        }
        if let Some(c) = self.jar.get("csrf_token") {
            req = req.header("X-CSRF-Token", c);
        }
        if !self.jar.is_empty() {
            let c: Vec<String> = self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
            req = req.header("Cookie", c.join("; "));
        }
        let res = req.send().await.unwrap();
        for sc in res.headers().get_all("set-cookie") {
            let sc = sc.to_str().unwrap();
            let pair = sc.split(';').next().unwrap();
            let (k, v) = pair.split_once('=').unwrap();
            self.jar.insert(k.to_owned(), v.to_owned());
        }
        let status = res.status();
        let v: Value = serde_json::from_str(&res.text().await.unwrap()).unwrap();
        assert!(
            status == 200 && v["code"] == 200,
            "{method} {path}: {status} {v}"
        );
        v["data"].clone()
    }

    fn jmap_req(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let (u, p) = self.basic.clone().unwrap();
        self.http
            .request(method, format!("{}{path}", self.base))
            .basic_auth(u, Some(p))
    }

    /// Runs method calls; returns the responses as (name, arguments, call id).
    async fn jmap(&self, calls: Value) -> Vec<(String, Value, String)> {
        let body = json!({"using": USING, "methodCalls": calls});
        let res = self
            .jmap_req(reqwest::Method::POST, "/jmap/api")
            .header("Content-Type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        let status = res.status();
        let raw = res.text().await.unwrap();
        assert_eq!(status, 200, "{raw}");
        let v: Value = serde_json::from_str(&raw).unwrap();
        v["methodResponses"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r[0].as_str().unwrap().to_owned(),
                    r[1].clone(),
                    r[2].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    }

    /// One call that must succeed; its arguments.
    async fn call(&self, method: &str, args: Value) -> Value {
        let mut r = self.jmap(json!([[method, args, "c"]])).await;
        assert_eq!(r.len(), 1, "{r:?}");
        let (name, args, _) = r.remove(0);
        assert_eq!(name, method, "{args}");
        args
    }

    async fn wait_upstream(&mut self, id: &str, state: &str) -> Value {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let u = self
                .admin("GET", &format!("/api/admin/upstreams/{id}"), None)
                .await;
            if u["status"]["state"] == state {
                return u;
            }
            assert!(Instant::now() < deadline, "upstream: {u}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn query_param(url: &str, key: &str) -> String {
    let u = url::Url::parse(url).unwrap();
    u.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
        .unwrap()
}

async fn eventually<F, Fut>(what: &str, mut f: F) -> Value
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<Value>>,
{
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(v) = f().await {
            return v;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

#[tokio::test]
async fn binary_end_to_end() {
    let (Some(dovecot), Some(mailpit)) = (imaptest::dovecot(), smtptest::mailpit()) else {
        return;
    };
    let mbox = dovecot.new_user();
    let mbox_email = format!("{}@imaptest.invalid", mbox.name);
    let dir = tempfile::tempdir().unwrap();
    let data_dir: PathBuf = dir.path().join("data");
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).unwrap();
    let key = STANDARD.encode(key);
    let port = free_port();

    let mut gw = Gateway::start(&data_dir, port, &key);
    let setup = gw.wait_log("no user yet: open the setup link").await;
    assert_eq!(setup["level"], "WARN");
    assert_eq!(setup["expires_in"], "30m0s");
    let setup_url = setup["setup_url"].as_str().unwrap();
    assert!(
        setup_url.starts_with(&format!("http://127.0.0.1:{port}/admin/setup/?token=")),
        "{setup_url}"
    );
    let token = query_param(setup_url, "token");
    let mut c = Client::new(port);

    // The admin web and health.
    let res = c
        .http
        .get(format!("{}/admin/", c.base))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    assert!(res.text().await.unwrap().contains("<html"));
    let res = c.http.get(format!("{}/", c.base)).send().await.unwrap();
    assert_eq!(res.status(), 302);
    assert_eq!(res.headers()["location"], "/admin/");
    let h = c
        .http
        .get(format!("{}/healthz", c.base))
        .send()
        .await
        .unwrap();
    assert_eq!(h.status(), 200);

    // Setup signs the owner in; an app password for czlmail.
    c.admin(
        "POST",
        "/api/admin/setup",
        Some(json!({"token": token, "email": "owner@example.com", "password": "correct horse battery"})),
    )
    .await;
    let pw = c
        .admin(
            "POST",
            "/api/admin/app-passwords",
            Some(json!({"name": "Smoke"})),
        )
        .await;
    c.basic = Some((
        "owner@example.com".to_owned(),
        pw["password"].as_str().unwrap().to_owned(),
    ));

    // An IMAP upstream on Dovecot with SMTP at Mailpit (loopback: private networks on).
    c.admin(
        "PATCH",
        "/api/admin/settings",
        Some(json!({"security.allow_private_networks": true})),
    )
    .await;
    let (ih, ip) = dovecot.addr.rsplit_once(':').unwrap();
    let (sh, sp) = mailpit.smtp_host_port();
    let up = c
        .admin(
            "POST",
            "/api/admin/upstreams",
            Some(json!({
                "name": mbox.name, "email": mbox_email,
                "imap": {"host": ih, "port": ip.parse::<u16>().unwrap(), "tls": "plain", "username": mbox.name, "password": mbox.password},
                "smtp": {"host": sh, "port": sp, "tls": "plain", "username": mbox.name, "password": "any"},
                "proxy": {"mode": "none"},
            })),
        )
        .await;
    let acct = up["id"].as_str().unwrap().to_owned();
    assert_eq!(up["isDefault"], true);
    let up = c.wait_upstream(&acct, "ok").await;
    assert_eq!(up["capabilities"]["idle"], true, "{up}");

    // Session.
    let res = c
        .jmap_req(reqwest::Method::GET, "/jmap/session")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let session: Value = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(
        session["primaryAccounts"]["urn:ietf:params:jmap:mail"],
        acct.as_str()
    );
    assert_eq!(
        session["capabilities"]["https://czl.net/jmap/gateway"]["adminUrl"],
        format!("{}/admin/", c.base)
    );
    assert_eq!(
        session["accounts"][&acct]["accountCapabilities"]["https://czl.net/jmap/upstream"]["status"],
        "ok"
    );

    // Mailboxes.
    let mb = c.call("Mailbox/get", json!({"accountId": acct})).await;
    let role = |r: &str| -> String {
        mb["list"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["role"] == r)
            .unwrap_or_else(|| panic!("no {r} mailbox: {mb}"))["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let (inbox, drafts, sent) = (role("inbox"), role("drafts"), role("sent"));

    // A message appended in Dovecot shows up, with its body.
    let mut imap = mbox.dial().await;
    let subject = format!("smoke {}", mbox.name);
    imap.append(
        "INBOX",
        &sample_from("sender@example.test", &mbox_email, &subject),
        &[],
    )
    .await;
    let email_id = eventually("the appended message", || async {
        let q = c
            .call(
                "Email/query",
                json!({"accountId": acct, "filter": {"inMailbox": inbox, "subject": subject}}),
            )
            .await;
        q["ids"].as_array().and_then(|ids| ids.first().cloned())
    })
    .await;
    let email_id = email_id.as_str().unwrap().to_owned();
    let got = c
        .call(
            "Email/get",
            json!({"accountId": acct, "ids": [email_id], "properties": ["subject", "blobId", "keywords", "textBody", "bodyValues"], "fetchTextBodyValues": true}),
        )
        .await;
    let e = &got["list"][0];
    assert_eq!(e["subject"], subject.as_str(), "{got}");
    let part = e["textBody"][0]["partId"].as_str().unwrap();
    assert_eq!(
        e["bodyValues"][part]["value"].as_str().unwrap().trim(),
        format!("Body of {subject}.")
    );
    let message_blob = e["blobId"].as_str().unwrap().to_owned();
    let old_state = got["state"].as_str().unwrap().to_owned();

    // A keyword change reaches an open EventSource stream.
    let mut stream = c
        .jmap_req(
            reqwest::Method::GET,
            "/jmap/eventsource?types=*&closeafter=no&ping=0",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(stream.status(), 200);
    let set = c
        .call(
            "Email/set",
            json!({"accountId": acct, "update": {email_id.clone(): {"keywords/$flagged": true}}}),
        )
        .await;
    assert!(set["updated"].get(&email_id).is_some(), "{set}");
    let mut buf = String::new();
    let pushed = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let chunk = stream.chunk().await.unwrap().expect("stream ended");
            buf.push_str(std::str::from_utf8(&chunk).unwrap());
            for line in buf.lines() {
                let Some(data) = line.strip_prefix("data: ") else {
                    continue;
                };
                let Ok(v) = serde_json::from_str::<Value>(data) else {
                    continue;
                };
                if let Some(s) = v["changed"][&acct]["Email"].as_str()
                    && s != old_state
                {
                    return v;
                }
            }
        }
    })
    .await
    .expect("no StateChange for the keyword change");
    assert_eq!(pushed["@type"], "StateChange");
    drop(stream);
    let uid = imap.uids("INBOX").await[0];
    assert!(
        imap.flags("INBOX", uid)
            .await
            .iter()
            .any(|f| f == "\\Flagged")
    );

    // Upload and download a blob; download the message.
    let blob: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let res = c
        .jmap_req(reqwest::Method::POST, &format!("/jmap/upload/{acct}/"))
        .header("Content-Type", "application/octet-stream")
        .body(blob.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let uploaded: Value = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert_eq!(uploaded["size"], 300_000);
    let blob_id = uploaded["blobId"].as_str().unwrap();
    let res = c
        .jmap_req(
            reqwest::Method::GET,
            &format!("/jmap/download/{acct}/{blob_id}/x.bin?type=application/octet-stream"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.bytes().await.unwrap().to_vec(), blob);
    let res = c
        .jmap_req(
            reqwest::Method::GET,
            &format!("/jmap/download/{acct}/{message_blob}/m.eml?type=message/rfc822"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let raw = res.text().await.unwrap();
    assert!(raw.contains(&format!("Subject: {subject}")), "{raw}");

    // Send through EmailSubmission: delivered to Mailpit, filed in Sent with the same id.
    let ident = c.call("Identity/get", json!({"accountId": acct})).await;
    let identity_id = ident["list"][0]["id"].as_str().unwrap().to_owned();
    let rcpt = unique_address("smoke");
    let sent_subject = format!("sent {}", mbox.name);
    let r = c
        .jmap(json!([
            ["Email/set", {"accountId": acct, "create": {"d": {
                "mailboxIds": {drafts.clone(): true},
                "keywords": {"$draft": true, "$seen": true},
                "from": [{"email": mbox_email}],
                "to": [{"email": rcpt}],
                "subject": sent_subject,
                "textBody": [{"partId": "1", "type": "text/plain"}],
                "bodyValues": {"1": {"value": "Hello from the smoke test."}},
            }}}, "0"],
            ["EmailSubmission/set", {"accountId": acct, "create": {"s": {
                "emailId": "#d", "identityId": identity_id,
            }}, "onSuccessUpdateEmail": {"#s": {
                format!("mailboxIds/{drafts}"): null,
                format!("mailboxIds/{sent}"): true,
                "keywords/$draft": null,
            }}}, "1"],
        ]))
        .await;
    let names: Vec<&str> = r.iter().map(|(n, _, _)| n.as_str()).collect();
    assert_eq!(
        names,
        ["Email/set", "EmailSubmission/set", "Email/set"],
        "{r:?}"
    );
    let draft_id = r[0].1["created"]["d"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("draft: {r:?}"))
        .to_owned();
    assert!(!r[1].1["created"]["s"].is_null(), "{r:?}");
    assert!(r[2].1["updated"].get(&draft_id).is_some(), "{r:?}");
    let msgs = mailpit
        .wait_for(&format!("to:{rcpt}"), 1, Duration::from_secs(30))
        .await;
    assert_eq!(msgs[0].subject, sent_subject);
    eventually("the sent copy in Sent", || async {
        let g = c
            .call(
                "Email/get",
                json!({"accountId": acct, "ids": [draft_id], "properties": ["mailboxIds", "keywords"]}),
            )
            .await;
        let e = &g["list"][0];
        (e["mailboxIds"].get(&sent).is_some()
            && e["mailboxIds"].get(&drafts).is_none()
            && e["keywords"].get("$draft").is_none())
        .then(|| e.clone())
    })
    .await;

    // Clean shutdown.
    let st = gw.stop().await;
    assert!(st.success(), "exit status {st}");
    assert!(gw.logged("shutting down"));
    assert!(
        !gw.logged("gateway stopped"),
        "logged an error on the way out"
    );

    // A restart on the same data directory: no setup link, the upstream comes back.
    let gw = Gateway::start(&data_dir, port, &key);
    gw.wait_log("gateway started").await;
    assert!(!gw.logged("no user yet"));
    c.wait_upstream(&acct, "ok").await;
    let q = c
        .call(
            "Email/query",
            json!({"accountId": acct, "filter": {"inMailbox": sent}}),
        )
        .await;
    assert_eq!(q["ids"], json!([draft_id]), "{q}");
    drop(gw);
}
