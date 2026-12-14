//! A small JMAP client over HTTP: the Session, method calls with result
//! references as plain JSON, blob upload and download, and EventSource.

use std::collections::HashMap;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::http_client;

pub const CORE: &str = "urn:ietf:params:jmap:core";
pub const MAIL: &str = "urn:ietf:params:jmap:mail";
pub const SUBMISSION: &str = "urn:ietf:params:jmap:submission";

/// What a request uses for mail methods.
pub const USING_MAIL: &[&str] = &[CORE, MAIL];
/// What a request uses for Identity and EmailSubmission methods.
pub const USING_SUBMISSION: &[&str] = &[CORE, MAIL, SUBMISSION];

/// One method response: `[name, arguments, callId]`.
#[derive(Clone, Debug)]
pub struct Invocation {
    pub name: String,
    pub args: Value,
    pub id: String,
}

/// A signed-in JMAP client with its Session.
pub struct Client {
    /// The Session document as fetched.
    pub session: Value,
    user: String,
    password: String,
    http: reqwest::Client,
}

impl Client {
    /// Fetches the Session from `session_url` (following redirects) with Basic
    /// credentials.
    pub async fn authenticate(
        session_url: &str,
        user: &str,
        password: &str,
    ) -> Result<Client, String> {
        let http = http_client(Some(Duration::from_secs(60)), true);
        let res = http
            .get(session_url)
            .basic_auth(user, Some(password))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = res.status();
        let raw = res.text().await.map_err(|e| e.to_string())?;
        if status != 200 {
            return Err(format!("HTTP {status}: {raw}"));
        }
        let session: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        Ok(Client {
            session,
            user: user.to_owned(),
            password: password.to_owned(),
            http,
        })
    }

    /// The account object of the Session, Null when it is not there.
    pub fn account(&self, id: &str) -> &Value {
        &self.session["accounts"][id]
    }

    fn url(&self, key: &str) -> String {
        self.session[key].as_str().unwrap_or_default().to_owned()
    }

    /// Posts `{using, methodCalls}` and returns the method responses; fails the
    /// test on transport or request-level errors.
    pub async fn request(
        &self,
        using: &[&str],
        calls: Vec<(&str, Value, &str)>,
    ) -> Vec<Invocation> {
        let calls: Vec<Value> = calls
            .into_iter()
            .map(|(m, args, id)| json!([m, args, id]))
            .collect();
        let body = json!({"using": using, "methodCalls": calls});
        let res = self
            .http
            .post(self.url("apiUrl"))
            .basic_auth(&self.user, Some(&self.password))
            .header("Content-Type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap_or_else(|e| panic!("gatewaytest: JMAP request: {e}"));
        let status = res.status();
        let raw = res.text().await.unwrap_or_default();
        assert!(
            status == 200,
            "gatewaytest: JMAP request: HTTP {status} {raw}"
        );
        let v: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("gatewaytest: JMAP response {raw}: {e}"));
        v["methodResponses"]
            .as_array()
            .unwrap_or_else(|| panic!("gatewaytest: JMAP response {raw}"))
            .iter()
            .map(|r| Invocation {
                name: r[0].as_str().unwrap_or_default().to_owned(),
                args: r[1].clone(),
                id: r[2].as_str().unwrap_or_default().to_owned(),
            })
            .collect()
    }

    /// One method call; `using` follows from the method (Identity and
    /// EmailSubmission add submission).
    pub async fn call(&self, method: &str, args: Value) -> Invocation {
        let mut r = self
            .request(using_for(method), vec![(method, args, "0")])
            .await;
        assert!(!r.is_empty(), "gatewaytest: {method}: no response");
        r.remove(0)
    }

    /// [`Client::call`] that fails the test unless the response is the method's
    /// own (not an error), and returns its arguments.
    pub async fn must(&self, method: &str, args: Value) -> Value {
        let r = self.call(method, args).await;
        assert!(
            r.name == method,
            "gatewaytest: {method}: {} {}",
            r.name,
            r.args
        );
        r.args
    }

    /// Uploads a blob for account and returns the upload response (blobId, type,
    /// size).
    pub async fn upload(&self, account: &str, data: Vec<u8>) -> Value {
        let url = self.url("uploadUrl").replace("{accountId}", account);
        let res = self
            .http
            .post(url)
            .basic_auth(&self.user, Some(&self.password))
            .header("Content-Type", "application/octet-stream")
            .body(data)
            .send()
            .await
            .unwrap_or_else(|e| panic!("gatewaytest: upload: {e}"));
        let status = res.status();
        let raw = res.text().await.unwrap_or_default();
        assert!(
            status.is_success(),
            "gatewaytest: upload: HTTP {status} {raw}"
        );
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("gatewaytest: upload {raw}: {e}"))
    }

    /// Downloads a blob of account, as go-jmap asks for it.
    pub async fn download(&self, account: &str, blob_id: &str) -> Vec<u8> {
        let (status, body) = self.download_status(account, blob_id).await;
        assert!(
            status == 200,
            "gatewaytest: download {blob_id}: HTTP {status} {}",
            String::from_utf8_lossy(&body)
        );
        body
    }

    /// [`Client::download`] returning the HTTP status instead of failing.
    pub async fn download_status(&self, account: &str, blob_id: &str) -> (u16, Vec<u8>) {
        let url = self
            .url("downloadUrl")
            .replace("{accountId}", account)
            .replace("{blobId}", blob_id)
            .replace("{type}", "application/octet-stream")
            .replace("{name}", "filename");
        let res = self
            .http
            .get(url)
            .basic_auth(&self.user, Some(&self.password))
            .send()
            .await
            .unwrap_or_else(|e| panic!("gatewaytest: download: {e}"));
        let status = res.status().as_u16();
        let body = res.bytes().await.unwrap_or_default().to_vec();
        (status, body)
    }
}

fn using_for(method: &str) -> &'static [&'static str] {
    if method.starts_with("Identity/") || method.starts_with("EmailSubmission/") {
        USING_SUBMISSION
    } else if method.starts_with("Core/") {
        &[CORE]
    } else {
        USING_MAIL
    }
}

/// The `changed` map of one StateChange: account id → type → state.
pub type Changed = HashMap<String, HashMap<String, String>>;

/// An open EventSource stream; it is closed when dropped.
pub struct Events {
    rx: mpsc::Receiver<Changed>,
    task: JoinHandle<()>,
}

impl Drop for Events {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Events {
    pub(super) async fn open(url: &str, user: &str, password: &str) -> Events {
        let res = http_client(None, false)
            .get(url)
            .basic_auth(user, Some(password))
            .send()
            .await
            .unwrap_or_else(|e| panic!("gatewaytest: eventsource: {e}"));
        assert!(
            res.status() == 200,
            "gatewaytest: eventsource: HTTP {}",
            res.status()
        );
        let (tx, rx) = mpsc::channel(16);
        let task = tokio::spawn(read_events(res, tx));
        Events { rx, task }
    }

    /// The next StateChange with something in it; None once the stream ended.
    pub async fn recv(&mut self) -> Option<Changed> {
        self.rx.recv().await
    }

    /// [`Events::recv`] waiting at most `d`: None on timeout, Some(None) once the
    /// stream ended.
    pub async fn recv_within(&mut self, d: Duration) -> Option<Option<Changed>> {
        tokio::time::timeout(d, self.rx.recv()).await.ok()
    }
}

async fn read_events(mut res: reqwest::Response, tx: mpsc::Sender<Changed>) {
    let mut buf: Vec<u8> = Vec::new();
    while let Ok(Some(chunk)) = res.chunk().await {
        buf.extend_from_slice(&chunk);
        while let Some(i) = buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buf.drain(..=i).collect();
            let line = String::from_utf8_lossy(&line);
            let line = line.trim_end_matches(['\r', '\n']);
            let Some(data) = line.strip_prefix("data: ") else {
                continue;
            };
            let Ok(ev) = serde_json::from_str::<Value>(data) else {
                continue;
            };
            let Ok(changed) = serde_json::from_value::<Changed>(ev["changed"].clone()) else {
                continue;
            };
            if !changed.is_empty() && tx.send(changed).await.is_err() {
                return;
            }
        }
    }
}
