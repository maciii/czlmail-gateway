use std::time::Duration;

use serde::Deserialize;

/// Environment variables naming the Mailpit endpoints.
pub const ENV_SMTP_ADDR: &str = "GATEWAY_TEST_SMTP_ADDR";
pub const ENV_MAILPIT_URL: &str = "GATEWAY_TEST_MAILPIT_URL";

/// The SMTP sink plus its API.
#[derive(Clone, Debug)]
pub struct Mailpit {
    pub smtp_addr: String,
    pub api_url: String,
    http: reqwest::Client,
}

/// A mailbox in a Mailpit message summary.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct Address {
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "Address", default)]
    pub address: String,
}

/// Mailpit's message summary.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct Message {
    #[serde(rename = "ID", default)]
    pub id: String,
    #[serde(rename = "MessageID", default)]
    pub message_id: String,
    #[serde(rename = "From", default)]
    pub from: Option<Address>,
    #[serde(rename = "To", default)]
    pub to: Option<Vec<Address>>,
    #[serde(rename = "Cc", default)]
    pub cc: Option<Vec<Address>>,
    #[serde(rename = "Bcc", default)]
    pub bcc: Option<Vec<Address>>,
    #[serde(rename = "Subject", default)]
    pub subject: String,
    #[serde(rename = "Size", default)]
    pub size: i64,
}

#[derive(Deserialize)]
struct SearchResult {
    #[serde(default)]
    messages: Option<Vec<Message>>,
}

/// The Mailpit endpoints, or `None` (the test should return: skipped) when
/// they are not configured.
pub fn mailpit() -> Option<Mailpit> {
    let smtp = std::env::var(ENV_SMTP_ADDR)
        .unwrap_or_default()
        .trim()
        .to_owned();
    let api = std::env::var(ENV_MAILPIT_URL)
        .unwrap_or_default()
        .trim()
        .trim_end_matches('/')
        .to_owned();
    if smtp.is_empty() || api.is_empty() {
        eprintln!(
            "{ENV_SMTP_ADDR} / {ENV_MAILPIT_URL} not set; start docker-compose.test.yml to run this test"
        );
        return None;
    }
    // reqwest builds its TLS stack even for plain http. ring is the only
    // crypto provider the image may carry; it has no post-quantum key
    // exchange, which is what the deprecation is about.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let _ = provider.install_default();
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap_or_else(|e| panic!("smtptest: http client: {e}"));
    Some(Mailpit {
        smtp_addr: smtp,
        api_url: api,
        http,
    })
}

/// A recipient address no other test uses.
pub fn unique_address(local: &str) -> String {
    let mut b = [0u8; 6];
    if let Err(e) = getrandom::fill(&mut b) {
        panic!("smtptest: random: {e}");
    }
    format!("{local}-{}@mailpit.test", hex::encode(b))
}

impl Mailpit {
    /// Host and port of the SMTP sink.
    pub fn smtp_host_port(&self) -> (String, u16) {
        let (h, p) = self
            .smtp_addr
            .rsplit_once(':')
            .unwrap_or((&self.smtp_addr, "25"));
        (h.to_owned(), p.parse().unwrap_or(25))
    }

    /// Runs a Mailpit search such as "to:x@y"; newest first.
    pub async fn search(&self, query: &str) -> Vec<Message> {
        let q: String = form_urlencoded::byte_serialize(query.as_bytes()).collect();
        let body = self.get(&format!("/api/v1/search?query={q}")).await;
        let res: SearchResult = serde_json::from_slice(&body)
            .unwrap_or_else(|e| panic!("smtptest: decode search: {e}"));
        res.messages.unwrap_or_default()
    }

    /// Polls [`Mailpit::search`] until it returns `n` messages or `timeout`
    /// passes.
    pub async fn wait_for(&self, query: &str, n: usize, timeout: Duration) -> Vec<Message> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let msgs = self.search(query).await;
            if msgs.len() >= n {
                return msgs;
            }
            if tokio::time::Instant::now() > deadline {
                panic!(
                    "smtptest: {query:?}: {} messages after {timeout:?}, want {n}",
                    msgs.len()
                );
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// The message source as delivered.
    pub async fn raw(&self, id: &str) -> Vec<u8> {
        let id: String = form_urlencoded::byte_serialize(id.as_bytes()).collect();
        self.get(&format!("/api/v1/message/{id}/raw")).await
    }

    async fn get(&self, path: &str) -> Vec<u8> {
        let url = format!("{}{path}", self.api_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .unwrap_or_else(|e| panic!("smtptest: GET {path}: {e}"));
        let status = resp.status();
        let body = resp
            .bytes()
            .await
            .unwrap_or_else(|e| panic!("smtptest: GET {path}: {e}"));
        assert!(
            status.is_success(),
            "smtptest: GET {path}: {status} {body:?}"
        );
        body.to_vec()
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use super::*;

    async fn expect(r: &mut BufReader<tokio::net::TcpStream>, code: &str) {
        loop {
            let mut line = String::new();
            r.read_line(&mut line).await.unwrap();
            assert!(line.starts_with(code), "want {code}, got {line:?}");
            if line.as_bytes().get(3) != Some(&b'-') {
                return;
            }
        }
    }

    #[tokio::test]
    async fn test_mailpit_receives() {
        let Some(mp) = mailpit() else { return };
        let to = unique_address("smoke");
        let c = tokio::net::TcpStream::connect(&mp.smtp_addr).await.unwrap();
        let mut r = BufReader::new(c);
        expect(&mut r, "220").await;
        let cmds = [
            ("EHLO test".to_owned(), "250"),
            // Mailpit accepts any credentials over plaintext.
            ("AUTH PLAIN AHVzZXIAc2VjcmV0".to_owned(), "235"),
            ("MAIL FROM:<gw@example.test>".to_owned(), "250"),
            (format!("RCPT TO:<{to}>"), "250"),
            ("DATA".to_owned(), "354"),
            (
                format!(
                    "From: gw@example.test\r\nTo: {to}\r\nSubject: smtptest smoke\r\n\r\nhi\r\n."
                ),
                "250",
            ),
            ("QUIT".to_owned(), "221"),
        ];
        for (cmd, code) in cmds {
            r.get_mut()
                .write_all(format!("{cmd}\r\n").as_bytes())
                .await
                .unwrap();
            expect(&mut r, code).await;
        }
        let got = mp
            .wait_for(&format!("to:{to}"), 1, Duration::from_secs(5))
            .await;
        assert_eq!(got[0].subject, "smtptest smoke");
        let raw = mp.raw(&got[0].id).await;
        assert!(String::from_utf8_lossy(&raw).contains("hi"), "raw {raw:?}");
    }
}
