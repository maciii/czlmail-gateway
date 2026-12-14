//! Upstreams through the admin API.

use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Value, json};

use super::{Credentials, Gateway};
use crate::pkg::imaptest;
use crate::pkg::smtptest::ENV_SMTP_ADDR;

/// An upstream as the admin API returns it (the fields tests use).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Upstream {
    pub id: String,
    pub name: String,
    pub is_default: bool,
    pub paused: bool,
    pub status: UpstreamStatus,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct UpstreamStatus {
    pub state: String,
    pub code: Option<i64>,
    pub detail: String,
    pub initial_sync: Option<InitialSync>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct InitialSync {
    pub done: i64,
    pub total: i64,
}

/// Splits host:port.
pub fn split_addr(addr: &str) -> (String, u16) {
    let (h, p) = addr.rsplit_once(':').unwrap_or((addr, "0"));
    (
        h.trim_start_matches('[').trim_end_matches(']').to_owned(),
        p.parse().unwrap_or(0),
    )
}

/// The create request for a Dovecot user (plaintext, no proxy), with SMTP at
/// Mailpit when it is configured.
pub fn imap_upstream_body(mbox: &imaptest::User) -> Value {
    let (host, port) = split_addr(&mbox.server.addr);
    let mut body = json!({
        "name": mbox.name,
        "email": format!("{}@imaptest.invalid", mbox.name),
        "imap": {"host": host, "port": port, "tls": "plain", "username": mbox.name, "password": mbox.password},
        "proxy": {"mode": "none"},
    });
    let addr = std::env::var(ENV_SMTP_ADDR).unwrap_or_default();
    if !addr.is_empty() {
        let (h, p) = split_addr(&addr);
        body["smtp"] =
            json!({"host": h, "port": p, "tls": "plain", "username": mbox.name, "password": "any"});
    }
    body
}

impl Gateway {
    /// Turns on security.allow_private_networks: the test servers listen on loopback.
    pub async fn allow_private_networks(&self) {
        self.owner()
            .await
            .must(
                "PATCH",
                "/api/admin/settings",
                json!({"security.allow_private_networks": true}),
            )
            .await;
    }

    /// Connects a Dovecot mailbox to the user as a JMAP account, waits for its
    /// first sync and returns its accountId.
    pub async fn add_imap_upstream(&self, cred: &Credentials, mbox: &imaptest::User) -> String {
        self.allow_private_networks().await;
        let id = self.create_upstream(cred, imap_upstream_body(mbox)).await;
        self.wait_upstream(cred, &id, "ok", Duration::from_secs(30))
            .await;
        id
    }

    /// Posts an upstream for cred's user and returns its id without waiting.
    pub async fn create_upstream(&self, cred: &Credentials, body: Value) -> String {
        let data = self
            .user_admin(cred)
            .await
            .must("POST", "/api/admin/upstreams", body)
            .await;
        data["id"].as_str().unwrap_or_default().to_owned()
    }

    /// Reads one upstream through the admin API.
    pub async fn get_upstream(&self, cred: &Credentials, id: &str) -> Upstream {
        let data = self
            .user_admin(cred)
            .await
            .must("GET", &format!("/api/admin/upstreams/{id}"), Value::Null)
            .await;
        serde_json::from_value(data).expect("gatewaytest: upstream JSON")
    }

    /// Waits until the upstream reports state.
    pub async fn wait_upstream(
        &self,
        cred: &Credentials,
        id: &str,
        state: &str,
        timeout: Duration,
    ) -> Upstream {
        let deadline = Instant::now() + timeout;
        loop {
            let u = self.get_upstream(cred, id).await;
            if u.status.state == state {
                return u;
            }
            assert!(
                Instant::now() < deadline,
                "gatewaytest: upstream {id} is {:?} ({}), want {state:?}",
                u.status.state,
                u.status.detail
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}
